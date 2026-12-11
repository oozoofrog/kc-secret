import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain

public enum ApprovalArbiterSubmitResult: Sendable {
    case won(
        decision: ApprovalDecision,
        signedResponse: SignedRemoteApprovalResponse,
        dismissedDeviceIDs: [UUID]
    )
    case ignoredLateDecision(winnerDeviceID: UUID?)
    case rejectedInvalidResponse(Error)
    case requestNotFound
}

/// Single-owner "Any-One-Device-Wins" arbiter conforming to `AnyOneDeviceWins.tla`:
/// - Broadcasts requests simultaneously across all paired Apple devices / transports.
/// - Atomically commits the first cryptographically valid terminal decision (approve or deny).
/// - Dismisses all losing devices immediately and ignores any subsequent late arrivals.
public final class ApprovalArbiter: @unchecked Sendable {
    private enum RequestLifecycle {
        case pending
        case decided(winnerDeviceID: UUID?, decision: ApprovalDecision, response: SignedRemoteApprovalResponse?)
        case timedOut
    }

    private struct TrackedRequest {
        let request: ApprovalRequest
        let challengeNonce: Data
        var pairedDevices: [UUID: DeviceKeyDescriptor]
        let onDismiss: @Sendable ([UUID], UUID?) -> Void
        var lifecycle: RequestLifecycle
    }

    private let lock = NSLock()
    private var tracked: [UUID: TrackedRequest] = [:]
    private let requireCanonicalDigest: Bool
    private let now: @Sendable () -> Date

    public init(
        requireCanonicalDigest: Bool = true,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.requireCanonicalDigest = requireCanonicalDigest
        self.now = now
    }

    public func registerPendingRequest(
        _ request: ApprovalRequest,
        challengeNonce: Data,
        pairedDevices: [DeviceKeyDescriptor],
        onDismissLosingDevices: @escaping @Sendable ([UUID], UUID?) -> Void = { _, _ in }
    ) {
        var map: [UUID: DeviceKeyDescriptor] = [:]
        for dev in pairedDevices {
            map[dev.deviceID] = dev
        }
        lock.lock()
        tracked[request.id] = TrackedRequest(
            request: request,
            challengeNonce: challengeNonce,
            pairedDevices: map,
            onDismiss: onDismissLosingDevices,
            lifecycle: .pending
        )
        lock.unlock()
    }

    /// Adds a device that became trusted after the request went out (e.g. it re-registered in CloudKit).
    /// Only pending requests accept new devices; returns false otherwise.
    @discardableResult
    public func addTrustedDevice(_ descriptor: DeviceKeyDescriptor, toRequest requestID: UUID) -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard var entry = tracked[requestID], case .pending = entry.lifecycle else { return false }
        entry.pairedDevices[descriptor.deviceID] = descriptor
        tracked[requestID] = entry
        return true
    }

    public func submitRemoteResponse(_ response: SignedRemoteApprovalResponse) -> ApprovalArbiterSubmitResult {
        lock.lock()
        guard let entry = tracked[response.requestID] else {
            lock.unlock()
            return .requestNotFound
        }

        switch entry.lifecycle {
        case let .decided(winnerDeviceID, _, _):
            lock.unlock()
            return .ignoredLateDecision(winnerDeviceID: winnerDeviceID)
        case .timedOut:
            lock.unlock()
            return .ignoredLateDecision(winnerDeviceID: nil)
        case .pending:
            break
        }
        let snapshotRequest = entry.request
        let snapshotChallenge = entry.challengeNonce
        let paired = entry.pairedDevices[response.deviceID]
        lock.unlock()

        guard let pairedDevice = paired else {
            return .rejectedInvalidResponse(RemoteApprovalVerificationError.unknownDevice(response.deviceID))
        }

        let decision: ApprovalDecision
        do {
            decision = try RemoteApprovalVerifier.verify(
                response: response,
                expectedRequest: snapshotRequest,
                expectedChallengeNonce: snapshotChallenge,
                pairedDevice: pairedDevice,
                requireCanonicalDigest: requireCanonicalDigest,
                now: now()
            )
        } catch {
            return .rejectedInvalidResponse(error)
        }

        lock.lock()
        guard var currentEntry = tracked[response.requestID] else {
            lock.unlock()
            return .requestNotFound
        }
        switch currentEntry.lifecycle {
        case let .decided(winnerDeviceID, _, _):
            lock.unlock()
            return .ignoredLateDecision(winnerDeviceID: winnerDeviceID)
        case .timedOut:
            lock.unlock()
            return .ignoredLateDecision(winnerDeviceID: nil)
        case .pending:
            currentEntry.lifecycle = .decided(
                winnerDeviceID: response.deviceID,
                decision: decision,
                response: response
            )
            tracked[response.requestID] = currentEntry
            let losers = currentEntry.pairedDevices.keys.filter { $0 != response.deviceID }
            let dismiss = currentEntry.onDismiss
            lock.unlock()
            dismiss(losers, response.deviceID)
            return .won(decision: decision, signedResponse: response, dismissedDeviceIDs: losers)
        }
    }

    @discardableResult
    public func submitLocalDecision(requestID: UUID, decision: ApprovalDecision) -> Bool {
        lock.lock()
        guard var entry = tracked[requestID] else {
            lock.unlock()
            return false
        }
        guard case .pending = entry.lifecycle else {
            lock.unlock()
            return false
        }
        entry.lifecycle = .decided(winnerDeviceID: nil, decision: decision, response: nil)
        tracked[requestID] = entry
        let allRemotes = Array(entry.pairedDevices.keys)
        let dismiss = entry.onDismiss
        lock.unlock()

        dismiss(allRemotes, nil)
        return true
    }

    @discardableResult
    public func timeoutIfPending(requestID: UUID) -> Bool {
        lock.lock()
        guard var entry = tracked[requestID] else {
            lock.unlock()
            return false
        }
        guard case .pending = entry.lifecycle else {
            lock.unlock()
            return false
        }
        entry.lifecycle = .timedOut
        tracked[requestID] = entry
        let allRemotes = Array(entry.pairedDevices.keys)
        let dismiss = entry.onDismiss
        lock.unlock()

        dismiss(allRemotes, nil)
        return true
    }

    public func currentDecision(for requestID: UUID) -> (decision: ApprovalDecision, response: SignedRemoteApprovalResponse?)? {
        lock.lock()
        defer { lock.unlock() }
        guard let entry = tracked[requestID] else { return nil }
        switch entry.lifecycle {
        case let .decided(_, decision, response):
            return (decision, response)
        case .timedOut:
            return (.timedOut, nil)
        case .pending:
            return nil
        }
    }
}
