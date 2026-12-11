import Foundation
import KcSecretCrypto
import KcSecretDesign
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import Testing

private final class InMemoryRemoteCredStore: RemoteCredentialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var passwords: [UUID: String] = [:]

    func savePassword(_ password: String, for profileID: UUID) throws {
        lock.withLock { passwords[profileID] = password }
    }

    func loadPassword(for profileID: UUID) throws -> String? {
        lock.withLock { passwords[profileID] }
    }

    func deletePassword(for profileID: UUID) throws {
        lock.withLock { _ = passwords.removeValue(forKey: profileID) }
    }
}

@Suite("Paired Mac Auto-Discovery & Unified Endpoints")
struct PairedMacAutoDiscoveryTests {
    @Test("Legacy DeviceKeyDescriptor JSON without remoteEndpoint decodes safely")
    func legacyDeviceDescriptorDecodes() throws {
        let json = """
        {
          "deviceID": "B0A69DFE-5C41-486C-86AB-A2A0B3AD29CA",
          "deviceName": "oozoofrog Mac mini",
          "pairedAt": "2026-12-08T05:30:45Z",
          "publicKeyX963": "AAAA"
        }
        """
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        let decoded = try dec.decode(DeviceKeyDescriptor.self, from: Data(json.utf8))
        #expect(decoded.deviceName == "oozoofrog Mac mini")
        #expect(decoded.remoteEndpoint == nil)
        #expect(PairedMacProfileReconciler.isPairedMac(decoded))
    }

    @Test("Legacy RemoteHostProfile JSON without pairedDeviceID or screenSharingEnabled decodes")
    func legacyRemoteHostProfileDecodes() throws {
        let json = """
        {
          "id": "11111111-1111-1111-1111-111111111111",
          "name": "Mac mini",
          "host": "100.112.88.120",
          "port": 5900,
          "authKind": "ard",
          "username": "oozoofrog",
          "trustRequirement": "strict_ard",
          "requireTailscalePeer": true
        }
        """
        let decoded = try JSONDecoder().decode(RemoteHostProfile.self, from: Data(json.utf8))
        #expect(decoded.pairedDeviceID == nil)
        #expect(decoded.screenSharingEnabled == nil)
    }

    @Test("RemoteEndpointMetadata preferredHost selects Tailscale IPv4 over MagicDNS, IPv6, and local hostname")
    func preferredHostPrecedence() {
        let full = RemoteEndpointMetadata(
            deviceClass: "mac",
            tailscaleIPs: ["fd7a:115c:a1e0::42", "100.112.88.120"],
            magicDNSName: "macmini.taild65e84.ts.net",
            localHostName: "macmini.local"
        )
        #expect(full.preferredHost == "100.112.88.120")

        let dnsFallback = RemoteEndpointMetadata(
            deviceClass: "mac",
            tailscaleIPs: ["fd7a:115c:a1e0::42"],
            magicDNSName: "macmini.taild65e84.ts.net",
            localHostName: "macmini.local"
        )
        #expect(dnsFallback.preferredHost == "macmini.taild65e84.ts.net")

        let ipv6Fallback = RemoteEndpointMetadata(
            deviceClass: "mac",
            tailscaleIPs: ["fd7a:115c:a1e0::42"],
            magicDNSName: nil,
            localHostName: "macmini.local"
        )
        #expect(ipv6Fallback.preferredHost == "fd7a:115c:a1e0::42")

        let localFallback = RemoteEndpointMetadata(
            deviceClass: "mac",
            tailscaleIPs: [],
            magicDNSName: nil,
            localHostName: "macmini.local"
        )
        #expect(localFallback.preferredHost == "macmini.local")
    }

    @Test("PairingInviteCodec accepts remote-sudo, froloth-remote, and kc-secret schemes and preserves remoteEndpoint")
    func pairingInviteDualSchemeDecode() throws {
        let ep = RemoteEndpointMetadata(
            deviceClass: "mac",
            tailscaleIPs: ["100.112.88.120"],
            magicDNSName: "macmini.taild65e84.ts.net",
            rfbPort: 5900,
            macUsername: "oozoofrog",
            screenSharingEnabled: true
        )
        let invite = PairingInvitePayload(
            hostDisplayName: "oozoofrog의 Mac mini",
            hostDNSName: "macmini.taild65e84.ts.net",
            hostE2EEPublicKey: Data(repeating: 0x2A, count: 32),
            remoteEndpoint: ep
        )
        let encoded = try PairingInviteCodec.encode(invite)
        #expect(encoded.hasPrefix("remote-sudo://pair#"))

        let decodedPrimary = try PairingInviteCodec.decode(encoded)
        #expect(decodedPrimary.remoteEndpoint == ep)

        let rewrittenFroloth = encoded.replacingOccurrences(of: "remote-sudo://", with: "froloth-remote://")
        let decodedFroloth = try PairingInviteCodec.decode(rewrittenFroloth)
        #expect(decodedFroloth.remoteEndpoint == ep)
        #expect(decodedFroloth.hostDisplayName == "oozoofrog의 Mac mini")

        let rewrittenLegacy = encoded.replacingOccurrences(of: "remote-sudo://", with: "kc-secret://")
        let decodedLegacy = try PairingInviteCodec.decode(rewrittenLegacy)
        #expect(decodedLegacy.remoteEndpoint == ep)
        #expect(decodedLegacy.hostDisplayName == "oozoofrog의 Mac mini")
    }

    @Test("TrustedDeviceDirectory skips duplicate timestamps and republishes when screenSharing changes")
    func trustedDeviceDirectoryRepublishesOnEndpointChange() async throws {
        let relay = InMemoryCloudKitTransport()
        let dir = TrustedDeviceDirectory()
        let id = UUID()
        let pub = Data(repeating: 0x04, count: 65)

        let d1 = DeviceKeyDescriptor(
            deviceID: id,
            deviceName: "Mac mini",
            publicKeyX963: pub,
            remoteEndpoint: RemoteEndpointMetadata(
                deviceClass: "mac",
                tailscaleIPs: ["100.112.88.120"],
                screenSharingEnabled: false,
                updatedAt: Date(timeIntervalSince1970: 100)
            )
        )
        let d2TimestampOnly = DeviceKeyDescriptor(
            deviceID: id,
            deviceName: "Mac mini",
            publicKeyX963: pub,
            remoteEndpoint: RemoteEndpointMetadata(
                deviceClass: "mac",
                tailscaleIPs: ["100.112.88.120"],
                screenSharingEnabled: false,
                updatedAt: Date(timeIntervalSince1970: 200)
            )
        )
        let d3Changed = DeviceKeyDescriptor(
            deviceID: id,
            deviceName: "Mac mini",
            publicKeyX963: pub,
            remoteEndpoint: RemoteEndpointMetadata(
                deviceClass: "mac",
                tailscaleIPs: ["100.112.88.120"],
                screenSharingEnabled: true,
                updatedAt: Date(timeIntervalSince1970: 300)
            )
        )

        #expect(try await dir.publishSelfIfNeeded(d1, via: relay) == true)
        #expect(try await dir.publishSelfIfNeeded(d2TimestampOnly, via: relay) == false)
        #expect(try await dir.publishSelfIfNeeded(d3Changed, via: relay) == true)

        let fetched = try relay.fetchTrustedDevices()
        #expect(fetched.count == 1)
        #expect(fetched.first?.remoteEndpoint?.screenSharingEnabled == true)
    }

    @Test("PairedMacProfileReconciler auto-creates Mac hosts, preserves vaultKeyName & password, and skips iOS devices")
    func reconcilerLifecycle() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("remote-sudo-reconciler-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tmpDir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let creds = InMemoryRemoteCredStore()
        let registry = RemoteHostRegistry(
            storageURL: tmpDir.appendingPathComponent("hosts.json"),
            credentialStore: creds
        )

        let macID = UUID()
        let iphoneID = UUID()
        let initialMac = DeviceKeyDescriptor(
            deviceID: macID,
            deviceName: "oozoofrog의 Mac mini",
            publicKeyX963: Data(repeating: 0x04, count: 65),
            remoteEndpoint: RemoteEndpointMetadata(
                deviceClass: "mac",
                tailscaleIPs: ["100.112.88.120"],
                macUsername: "oozoofrog",
                screenSharingEnabled: true
            )
        )
        let iphone = DeviceKeyDescriptor(
            deviceID: iphoneID,
            deviceName: "Owner iPhone",
            publicKeyX963: Data(repeating: 0x05, count: 65),
            remoteEndpoint: RemoteEndpointMetadata(deviceClass: "iphone")
        )

        let profiles = try PairedMacProfileReconciler.reconcile(
            discoveredDevices: [initialMac, iphone],
            registry: registry
        )
        #expect(profiles.count == 1)
        let created = try #require(profiles.first)
        #expect(created.pairedDeviceID == macID)
        #expect(created.host == "100.112.88.120")
        #expect(created.username == "oozoofrog")
        #expect(created.screenSharingEnabled == true)
        #expect(created.requireTailscalePeer == true)

        // Bind a vault key + save a Keychain fallback password, then update the Mac endpoint.
        var edited = created
        edited.vaultKeyName = "MAC_LOGIN"
        try registry.save(profile: edited, password: "secret-password")

        let updatedMac = DeviceKeyDescriptor(
            deviceID: macID,
            deviceName: "oozoofrog의 Mac mini",
            publicKeyX963: Data(repeating: 0x04, count: 65),
            remoteEndpoint: RemoteEndpointMetadata(
                deviceClass: "mac",
                tailscaleIPs: ["100.112.88.125"],
                macUsername: "ignored_because_user_set",
                screenSharingEnabled: false
            )
        )
        let afterUpdate = try PairedMacProfileReconciler.reconcile(
            discoveredDevices: [updatedMac],
            registry: registry
        )
        #expect(afterUpdate.count == 1)
        let updated = try #require(afterUpdate.first)
        #expect(updated.id == created.id)
        #expect(updated.host == "100.112.88.125")
        #expect(updated.vaultKeyName == "MAC_LOGIN")
        #expect(updated.screenSharingEnabled == false)
        #expect(try registry.loadPassword(for: updated.id) == "secret-password")
    }

    @Test("MacRemoteEndpointInspector executes cleanly and DesignTokens load")
    func inspectorAndDesignTokensSmoke() {
        let ep = MacRemoteEndpointInspector.inspect(swiftailFQDN: "macmini.ts.net")
        #expect(ep.deviceClass == "mac")
        #expect(ep.rfbPort == 5900)
        #expect(ep.magicDNSName == "macmini.ts.net")
        #expect(DesignTokens.Spacing.md == 14)
        #expect(DesignTokens.Radius.card == 12)
    }
}
