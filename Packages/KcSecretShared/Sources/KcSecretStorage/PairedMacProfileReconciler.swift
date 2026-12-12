import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol

/// Automatically projects paired Macs (discovered via CloudKit or manual QR pairing) into
/// `RemoteHostRegistry` without overwriting existing Keychain passwords, bound vault keys, or trust policies.
public enum PairedMacProfileReconciler {
    /// Heuristic + explicit metadata check deciding whether a trusted peer represents a Mac host.
    public static func isPairedMac(_ descriptor: DeviceKeyDescriptor) -> Bool {
        if let deviceClass = descriptor.remoteEndpoint?.deviceClass?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased(),
           !deviceClass.isEmpty {
            return deviceClass == "mac"
        }

        let lowered = descriptor.deviceName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lowered.isEmpty else { return false }
        if lowered.contains("iphone") || lowered.contains("ipad") || lowered.contains("watch") {
            return false
        }
        return lowered.contains("mac")
    }

    /// Reconciles remote Mac descriptors into `registry`, returning the updated sorted host list.
    @discardableResult
    public static func reconcile(
        discoveredDevices: [DeviceKeyDescriptor],
        registry: RemoteHostRegistry
    ) throws -> [RemoteHostProfile] {
        let existingProfiles = try registry.list()

        for device in discoveredDevices where isPairedMac(device) {
            let endpoint = device.remoteEndpoint
            guard let host = endpoint?.preferredHost?.trimmingCharacters(in: .whitespacesAndNewlines),
                  !host.isEmpty
            else {
                // Keep any pre-existing linked profile if the Mac has not published a routable host yet.
                if let matched = existingProfiles.first(where: { $0.pairedDeviceID == device.deviceID }),
                   let screenSharing = endpoint?.screenSharingEnabled,
                   matched.screenSharingEnabled != screenSharing {
                    var updated = matched
                    updated.screenSharingEnabled = screenSharing
                    try registry.save(profile: updated, password: nil)
                }
                continue
            }

            let loweredHost = host.lowercased()
            let existing = existingProfiles.first(where: { $0.pairedDeviceID == device.deviceID })
                ?? existingProfiles.first(where: { $0.host.lowercased() == loweredHost })

            if var updated = existing {
                if updated.name.isEmpty || updated.pairedDeviceID == device.deviceID {
                    updated.name = device.deviceName
                }
                updated.host = host
                if let port = endpoint?.rfbPort, port > 0, updated.port == RemoteHostProfile.defaultPort {
                    updated.port = port
                }
                if updated.username.isEmpty,
                   let macUser = endpoint?.macUsername?.trimmingCharacters(in: .whitespacesAndNewlines),
                   !macUser.isEmpty {
                    updated.username = macUser
                }
                updated.pairedDeviceID = device.deviceID
                if let screenSharing = endpoint?.screenSharingEnabled {
                    updated.screenSharingEnabled = screenSharing
                }
                try registry.save(profile: updated, password: nil)
            } else {
                let port = (endpoint?.rfbPort ?? 0) > 0 ? (endpoint?.rfbPort ?? RemoteHostProfile.defaultPort) : RemoteHostProfile.defaultPort
                let username = endpoint?.macUsername?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let created = RemoteHostProfile(
                    name: device.deviceName,
                    host: host,
                    port: port,
                    authKind: .appleAccountARD,
                    username: username,
                    trustRequirement: .strictAppleARD,
                    requireTailscalePeer: RemoteHostAddressClassifier.isTailscaleHost(host),
                    vaultKeyName: nil,
                    pairedDeviceID: device.deviceID,
                    screenSharingEnabled: endpoint?.screenSharingEnabled
                )
                try registry.save(profile: created, password: nil)
            }
        }

        return try registry.list()
    }

    /// Reconciles a confirmed manual pairing invite into `registry` when it includes a routable endpoint.
    @discardableResult
    public static func reconcileManualInvite(
        _ invite: PairingInvitePayload,
        registry: RemoteHostRegistry
    ) throws -> RemoteHostProfile? {
        let host: String? = {
            if let preferred = invite.remoteEndpoint?.preferredHost?.trimmingCharacters(in: .whitespacesAndNewlines),
               !preferred.isEmpty {
                return preferred
            }
            let dns = invite.hostDNSName.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !dns.isEmpty else { return nil }
            if RemoteHostAddressClassifier.isTailscaleHost(dns) || dns.contains(".") {
                return dns
            }
            return nil
        }()

        guard let host else { return nil }

        let existingProfiles = try registry.list()
        let loweredHost = host.lowercased()
        let endpoint = invite.remoteEndpoint

        if var updated = existingProfiles.first(where: { $0.host.lowercased() == loweredHost }) {
            if updated.name.isEmpty {
                updated.name = invite.hostDisplayName
            }
            if updated.username.isEmpty,
               let macUser = endpoint?.macUsername?.trimmingCharacters(in: .whitespacesAndNewlines),
               !macUser.isEmpty {
                updated.username = macUser
            }
            if let screenSharing = endpoint?.screenSharingEnabled {
                updated.screenSharingEnabled = screenSharing
            }
            try registry.save(profile: updated, password: nil)
            return updated
        }

        let port = (endpoint?.rfbPort ?? 0) > 0 ? (endpoint?.rfbPort ?? RemoteHostProfile.defaultPort) : RemoteHostProfile.defaultPort
        let username = endpoint?.macUsername?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let created = RemoteHostProfile(
            name: invite.hostDisplayName,
            host: host,
            port: port,
            authKind: .appleAccountARD,
            username: username,
            trustRequirement: .strictAppleARD,
            requireTailscalePeer: RemoteHostAddressClassifier.isTailscaleHost(host),
            vaultKeyName: nil,
            pairedDeviceID: nil,
            screenSharingEnabled: endpoint?.screenSharingEnabled
        )
        try registry.save(profile: created, password: nil)
        return created
    }

    /// Saves a Mac connection handed over by another device. An existing profile for the same Mac
    /// (paired device ID, then host) keeps its ID and name; a shared password replaces any vault binding.
    @discardableResult
    public static func reconcileSharedConnection(
        _ connection: SharedMacConnection,
        registry: RemoteHostRegistry
    ) throws -> RemoteHostProfile {
        let shared = connection.profile
        let profiles = try registry.list()
        let existing = shared.pairedDeviceID.flatMap { id in profiles.first { $0.pairedDeviceID == id } }
            ?? profiles.first { $0.host.caseInsensitiveCompare(shared.host) == .orderedSame }
        var saved = shared
        if let existing {
            saved.id = existing.id
            if !existing.name.isEmpty { saved.name = existing.name }
            saved.pairedDeviceID = shared.pairedDeviceID ?? existing.pairedDeviceID
            saved.vaultKeyName = connection.password == nil ? existing.vaultKeyName : nil
            saved.lastConnectedAt = existing.lastConnectedAt
        } else {
            saved.id = UUID()
        }
        try registry.save(profile: saved, password: connection.password)
        return saved
    }
}
