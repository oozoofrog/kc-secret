import CryptoKit
import Foundation
import os
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage

/// Payload fanned out over CloudKit Private DB (`ApprovalRelayZone`) and Swiftail P2P
/// to all paired same-Apple-Account devices for Any-One-Device-Wins approval.
public struct HybridApprovalDispatchEnvelope: Codable, Equatable, Sendable {
    public let request: ApprovalRequest
    public let challengeNonce: Data
    public let dispatchedAt: Date

    public init(request: ApprovalRequest, challengeNonce: Data, dispatchedAt: Date = Date()) {
        self.request = request
        self.challengeNonce = challengeNonce
        self.dispatchedAt = dispatchedAt
    }

    public init(from decoder: Decoder) throws {
        let shared = try ApprovalRelayEnvelope(from: decoder)
        self.init(
            request: shared.request, challengeNonce: shared.challengeNonce,
            dispatchedAt: shared.dispatchedAt ?? shared.request.createdAt
        )
    }
}

/// Coordinates simultaneous Any-One-Device-Wins approval fan-out across:
/// 1. Local Mac interactive approval / Touch ID
/// 2. CloudKit Private DB `ApprovalRelayZone` (iPhone, iPad, multi-Mac, standalone Apple Watch)
/// 3. Swiftail P2P remote approval channels
/// And supports Zero-Key-When-Locked HPKE single-item DEK release when the local Mac has no cached Master Key.
public final class HybridApprovalOrchestrator: RemoteApprovalChannel, @unchecked Sendable {
    public let channelName = "hybrid_cloudkit_swiftail_v3"

    public let arbiter: ApprovalArbiter
    public let pairedDevicesProvider: @Sendable () -> [DeviceKeyDescriptor]
    public let cloudKitRelay: (any CloudKitApprovalRelayTransport)?
    public let cloudKitRelayProvider: (@Sendable () -> (any CloudKitApprovalRelayTransport)?)?
    public let swiftailDispatcher: (@Sendable (HybridApprovalDispatchEnvelope) -> Void)?
    public let swiftailDismisser: (@Sendable (UUID, [UUID], UUID?) -> Void)?
    public let requesterDeviceID: UUID
    public let pollInterval: TimeInterval
    public let defaultTimeoutSeconds: TimeInterval
    /// Called when a responder missing from the request-time snapshot is found in CloudKit.
    public let onTrustedDeviceDiscovered: (@Sendable (DeviceKeyDescriptor) -> Void)?
    private let lookupLock = NSLock()
    private var lastDeviceLookup: [UUID: Date] = [:]
    private static let deviceLookupInterval: TimeInterval = 10
    private static let log = Logger(subsystem: "dev.oozoofrog.RemoteSudo", category: "approval")

    private func activeCloudKitRelay() -> (any CloudKitApprovalRelayTransport)? {
        cloudKitRelayProvider?() ?? cloudKitRelay
    }

    public var isAvailable: Bool {
        !pairedDevicesProvider().isEmpty
    }

    public init(
        arbiter: ApprovalArbiter = ApprovalArbiter(requireCanonicalDigest: true),
        pairedDevices: @escaping @Sendable () -> [DeviceKeyDescriptor] = { [] },
        cloudKitRelay: (any CloudKitApprovalRelayTransport)? = nil,
        swiftailDispatcher: (@Sendable (HybridApprovalDispatchEnvelope) -> Void)? = nil,
        swiftailDismisser: (@Sendable (UUID, [UUID], UUID?) -> Void)? = nil,
        requesterDeviceID: UUID = UUID(),
        pollInterval: TimeInterval = 0.05,
        defaultTimeoutSeconds: TimeInterval = 30,
        cloudKitRelayProvider: (@Sendable () -> (any CloudKitApprovalRelayTransport)?)? = nil,
        onTrustedDeviceDiscovered: (@Sendable (DeviceKeyDescriptor) -> Void)? = nil
    ) {
        self.onTrustedDeviceDiscovered = onTrustedDeviceDiscovered
        self.arbiter = arbiter
        self.pairedDevicesProvider = pairedDevices
        self.cloudKitRelay = cloudKitRelay
        self.cloudKitRelayProvider = cloudKitRelayProvider
        self.swiftailDispatcher = swiftailDispatcher
        self.swiftailDismisser = swiftailDismisser
        self.requesterDeviceID = requesterDeviceID
        self.pollInterval = pollInterval
        self.defaultTimeoutSeconds = defaultTimeoutSeconds
    }

    public func requestApproval(_ request: ApprovalRequest) throws -> ApprovalDecision {
        try requestApprovalWithSignedResponse(request).decision
    }

    /// Cancels an in-flight approval request and dismisses remote devices (e.g., when local Mac won the race).
    public func cancelPending(requestID: UUID) {
        _ = arbiter.timeoutIfPending(requestID: requestID)
    }

    /// CloudKit has no per-device targeting: every trusted device reads the same request record and gets the
    /// same subscription push. The log names the devices the arbiter will accept answers from.
    private func publish(
        _ payload: Data,
        requestID: UUID,
        to devices: [DeviceKeyDescriptor],
        via relay: any CloudKitApprovalRelayTransport
    ) {
        let id = requestID.uuidString
        let targets = Self.describe(devices)
        do {
            try relay.publishApprovalRequest(payload, requestID: requestID)
            Self.log.notice("Published approval request \(id, privacy: .public) to CloudKit for \(targets, privacy: .public)")
        } catch {
            Self.log.error("CloudKit publish failed for approval request \(id, privacy: .public) (\(targets, privacy: .public)): \(error.localizedDescription, privacy: .public)")
        }
    }

    private func logMissingRelay(requestID: UUID, devices: [DeviceKeyDescriptor]) {
        Self.log.error("No CloudKit relay for approval request \(requestID.uuidString, privacy: .public); only Swiftail peers can see it (\(Self.describe(devices), privacy: .public))")
    }

    private static func describe(_ devices: [DeviceKeyDescriptor]) -> String {
        devices.map { "\($0.deviceName) [\($0.deviceID.uuidString.prefix(8))]" }
            .joined(separator: ", ")
    }

    /// Submits a CloudKit response. A responder unknown at request time is looked up in CloudKit (at most every 10 s
    /// per device): a device deleted and re-registered, or launched for the first time, publishes itself just before
    /// answering, while the local device list only catches up on the next sync. Its committed response would
    /// otherwise block every other device (CAS) until the request times out.
    private func submit(_ response: SignedRemoteApprovalResponse, relay: (any CloudKitApprovalRelayTransport)?) {
        guard case let .rejectedInvalidResponse(error) = arbiter.submitRemoteResponse(response) else { return }
        // The same committed response comes back on every poll; act and log at most every 10 s per device.
        let now = Date()
        let throttled = lookupLock.withLock {
            if let last = lastDeviceLookup[response.deviceID], now.timeIntervalSince(last) < Self.deviceLookupInterval {
                return true
            }
            lastDeviceLookup[response.deviceID] = now
            return false
        }
        guard !throttled else { return }
        let requestID = response.requestID.uuidString
        guard case let .unknownDevice(deviceID)? = error as? RemoteApprovalVerificationError,
              deviceID != requesterDeviceID,
              let relay else {
            Self.log.error("Rejected approval response for \(requestID, privacy: .public) from \(response.deviceID.uuidString, privacy: .public): \(String(describing: error), privacy: .public)")
            return
        }
        guard let descriptor = (try? relay.fetchTrustedDevices())?.first(where: { $0.deviceID == deviceID }) else {
            Self.log.error("Rejected approval response for \(requestID, privacy: .public) from unregistered device \(deviceID.uuidString, privacy: .public)")
            return
        }
        Self.log.notice("Trusting \(descriptor.deviceName, privacy: .public) (\(deviceID.uuidString, privacy: .public)) found in CloudKit while answering \(requestID, privacy: .public)")
        onTrustedDeviceDiscovered?(descriptor)
        if arbiter.addTrustedDevice(descriptor, toRequest: response.requestID) {
            _ = arbiter.submitRemoteResponse(response)
        }
    }

    /// Fans out `request` to CloudKit + Swiftail and waits on `ApprovalArbiter` for the first valid terminal decision.
    /// Returns both the `ApprovalDecision` and the winning `SignedRemoteApprovalResponse` (containing HPKE DEK boxes if locked).
    public func requestApprovalWithSignedResponse(
        _ request: ApprovalRequest,
        timeoutSeconds: TimeInterval? = nil
    ) throws -> (decision: ApprovalDecision, response: SignedRemoteApprovalResponse?) {
        let activeDevices = pairedDevicesProvider()
        guard !activeDevices.isEmpty else {
            return (.unavailable("No paired Apple devices registered."), nil)
        }

        let challengeNonce = try TOTPAuth.randomBytes(count: 32)
        let relay = activeCloudKitRelay()
        let p2pDismisser = swiftailDismisser
        let reqID = request.id

        arbiter.registerPendingRequest(
            request,
            challengeNonce: challengeNonce,
            pairedDevices: activeDevices,
            onDismissLosingDevices: { losers, winner in
                try? relay?.dismissApprovalRequest(requestID: reqID)
                p2pDismisser?(reqID, losers, winner)
            }
        )

        let envelope = HybridApprovalDispatchEnvelope(
            request: request,
            challengeNonce: challengeNonce,
            dispatchedAt: request.createdAt
        )
        if let relay {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let payload = try encoder.encode(envelope)
            publish(payload, requestID: request.id, to: activeDevices, via: relay)
        } else {
            logMissingRelay(requestID: request.id, devices: activeDevices)
        }
        swiftailDispatcher?(envelope)

        let maxWait = min(
            timeoutSeconds ?? defaultTimeoutSeconds,
            max(0.05, request.expiresAt.timeIntervalSince(Date()))
        )
        let deadline = Date().addingTimeInterval(maxWait)

        while Date() < deadline {
            if let existing = arbiter.currentDecision(for: request.id) {
                return existing
            }
            if let relay,
               let (respData, _) = try? relay.fetchApprovalResponse(requestID: request.id) {
                let decoder = JSONDecoder()
                decoder.dateDecodingStrategy = .iso8601
                if let signed = try? decoder.decode(SignedRemoteApprovalResponse.self, from: respData) {
                    submit(signed, relay: relay)
                    if let won = arbiter.currentDecision(for: request.id) {
                        return won
                    }
                }
            }
            Thread.sleep(forTimeInterval: pollInterval)
        }

        _ = arbiter.timeoutIfPending(requestID: request.id)
        return arbiter.currentDecision(for: request.id) ?? (.timedOut, nil)
    }

    /// Asynchronously waits for the first valid response and cancels the pending request with its task.
    public func requestApprovalAsync(
        _ request: ApprovalRequest,
        timeoutSeconds: TimeInterval? = nil
    ) async throws -> (decision: ApprovalDecision, response: SignedRemoteApprovalResponse?) {
        try await withTaskCancellationHandler {
            try Task.checkCancellation()
            let devices = pairedDevicesProvider()
            guard !devices.isEmpty else {
                return (.unavailable("No paired Apple devices registered."), nil)
            }

            let nonce = try TOTPAuth.randomBytes(count: 32)
            let relay = activeCloudKitRelay()
            let requestID = request.id
            let dismissPeers = swiftailDismisser
            let dispatchFinished = DispatchGroup()
            let dismissalFinished = DispatchGroup()
            dispatchFinished.enter()
            dismissalFinished.enter()
            arbiter.registerPendingRequest(
                request, challengeNonce: nonce, pairedDevices: devices,
                onDismissLosingDevices: { losers, winner in
                    // If cancellation arrives during dispatch, dismiss only after that dispatch returns.
                    dispatchFinished.notify(queue: .global()) {
                        defer { dismissalFinished.leave() }
                        try? relay?.dismissApprovalRequest(requestID: requestID)
                        dismissPeers?(requestID, losers, winner)
                    }
                }
            )

            func dispatch() throws {
                defer { dispatchFinished.leave() }
                try Task.checkCancellation()
                if let relay {
                    let payload = try ApprovalRelayCodec.encode(ApprovalRelayEnvelope(
                        request: request, challengeNonce: nonce, dispatchedAt: request.createdAt
                    ))
                    publish(payload, requestID: requestID, to: devices, via: relay)
                } else {
                    logMissingRelay(requestID: requestID, devices: devices)
                }
                try Task.checkCancellation()
                swiftailDispatcher?(HybridApprovalDispatchEnvelope(
                    request: request, challengeNonce: nonce, dispatchedAt: request.createdAt
                ))
            }

            do {
                try dispatch()
                let maxWait = min(timeoutSeconds ?? defaultTimeoutSeconds, max(0.05, request.expiresAt.timeIntervalSinceNow))
                let deadline = Date().addingTimeInterval(maxWait)
                let decoder = JSONDecoder()
                decoder.dateDecodingStrategy = .iso8601
                while Date() < deadline {
                    try Task.checkCancellation()
                    if let existing = arbiter.currentDecision(for: requestID) { return existing }
                    if let data = try? relay?.fetchApprovalResponse(requestID: requestID)?.data,
                       let response = try? decoder.decode(SignedRemoteApprovalResponse.self, from: data) {
                        try Task.checkCancellation()
                        submit(response, relay: relay)
                        if let winner = arbiter.currentDecision(for: requestID) { return winner }
                    }
                    try await Task.sleep(for: .seconds(max(0.001, min(pollInterval, deadline.timeIntervalSinceNow))))
                }

                try Task.checkCancellation()
                cancelPending(requestID: requestID)
                return arbiter.currentDecision(for: requestID) ?? (.timedOut, nil)
            } catch {
                cancelPending(requestID: requestID)
                await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
                    dismissalFinished.notify(queue: .global()) { continuation.resume() }
                }
                throw error
            }
        } onCancel: {
            self.cancelPending(requestID: request.id)
        }
    }

    /// Zero-Key-When-Locked path:
    /// When the Mac daemon has no cached/unlocked Master Key, generates an ephemeral X25519 keypair,
    /// attaches wrapped DEK descriptors for ONLY the requested keys, races remote devices for approval + HPKE-sealed DEKs,
    /// decrypts ONLY those requested items in memory, and immediately wipes the 32-byte DEKs.
    public func resolveLockedSecretsViaHPKE(
        keys: [String],
        vault: EncryptedVaultStore,
        action: String,
        domain: String? = nil,
        reason: String? = nil,
        commandSummary: String? = nil,
        callerProcess: String? = nil,
        callerIdentityDigest: String? = nil,
        workingDirectory: String? = nil,
        requiredAuthLevel: SecretAuthLevel = .standard,
        leaseScopeDigest: String? = nil,
        isPlaintextEquivalentExec: Bool = false,
        allowWatchHighRiskApprovals: Bool = false,
        timeoutSeconds: TimeInterval? = nil
    ) throws -> (decision: ApprovalDecision, secrets: [String: String]) {
        var descriptors: [WrappedDEKDescriptor] = []
        for keyName in keys {
            guard let desc = try vault.wrappedDEKDescriptor(forLookupName: keyName) else {
                throw EnvelopeCryptoError.decryptionFailed
            }
            descriptors.append(desc)
        }

        let macEphemeralPrivate = Curve25519.KeyAgreement.PrivateKey()
        let request = ApprovalRequest(
            keys: keys,
            action: action,
            domain: domain,
            reason: reason,
            commandSummary: commandSummary,
            callerProcess: callerProcess,
            callerIdentityDigest: callerIdentityDigest,
            workingDirectory: workingDirectory,
            requiredAuthLevel: requiredAuthLevel,
            allowRemoteUnlock: true,
            preferRemoteUnlock: true,
            requesterDeviceID: requesterDeviceID,
            macEphemeralPublicKey: macEphemeralPrivate.publicKey.rawRepresentation,
            leaseScopeDigest: leaseScopeDigest,
            wrappedDEKs: descriptors,
            isPlaintextEquivalentExec: isPlaintextEquivalentExec,
            allowWatchHighRiskApprovals: allowWatchHighRiskApprovals
        )

        let (decision, signedResponse) = try requestApprovalWithSignedResponse(request, timeoutSeconds: timeoutSeconds)
        guard decision.isApproved, let signedResponse else {
            return (decision, [:])
        }

        guard let requestDigest = signedResponse.requestDigest,
              let hpkeBoxes = signedResponse.unwrappedDEKs,
              !hpkeBoxes.isEmpty else {
            return (.unavailable("Remote responder approved request without Zero-Key-When-Locked HPKE DEK release."), [:])
        }

        var boxByRecordID: [UUID: HPKEDEKBox] = [:]
        for box in hpkeBoxes {
            boxByRecordID[box.recordID] = box
        }

        var decryptedSecrets: [String: String] = [:]
        for desc in descriptors {
            guard let hpkeBox = boxByRecordID[desc.recordID] else {
                return (.unavailable("Missing HPKE DEK box for key '\(desc.lookupName)'."), [:])
            }
            var rawDEK = try HPKEDEKCrypto.openDEK(
                hpkeBox,
                macEphemeralPrivateKey: macEphemeralPrivate,
                requestDigest: requestDigest,
                responderDeviceID: signedResponse.deviceID
            )
            defer { MemoryZeroizer.zeroize(&rawDEK) }

            guard let value = try vault.openWithUnwrappedDEK(name: desc.lookupName, dekData: rawDEK) else {
                return (.unavailable("Failed to open Vault item '\(desc.lookupName)' with HPKE DEK."), [:])
            }
            decryptedSecrets[desc.lookupName] = value
        }

        return (decision, decryptedSecrets)
    }
}
