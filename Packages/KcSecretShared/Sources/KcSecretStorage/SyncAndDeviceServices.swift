import Foundation
import KcSecretCrypto

public actor CloudKitSyncGate {
    public typealias Outcome = Result<VaultSyncSummary, Error>
    public typealias Operation = @Sendable (Bool) async throws -> VaultSyncSummary

    private struct Batch {
        var forceUploadAll: Bool
        let operation: Operation
        var waiters: [CheckedContinuation<Outcome, Never>]
    }

    private var isRunning = false
    private var trailing: Batch?
    var queuedRequestCount: Int { trailing?.waiters.count ?? 0 }

    public init() {}

    /// Calls made during a run join the next run. One forced request upgrades its entire batch.
    public func request(forceUploadAll: Bool = false, _ operation: @escaping Operation) async -> Outcome {
        await withCheckedContinuation { continuation in
            let incoming = Batch(forceUploadAll: forceUploadAll, operation: operation, waiters: [continuation])
            guard isRunning else {
                isRunning = true
                Task { await drain(startingWith: incoming) }
                return
            }
            if var queued = trailing {
                queued.forceUploadAll = queued.forceUploadAll || forceUploadAll
                queued.waiters.append(continuation)
                trailing = queued
            } else {
                trailing = incoming
            }
        }
    }

    private func drain(startingWith first: Batch) async {
        var next: Batch? = first
        while let batch = next {
            let result: Outcome
            do {
                result = .success(try await batch.operation(batch.forceUploadAll))
            } catch {
                result = .failure(error)
            }
            for waiter in batch.waiters {
                waiter.resume(returning: result)
            }
            next = trailing
            trailing = nil
        }
        isRunning = false
    }
}

public actor TrustedDeviceDirectory {
    private var publishedDescriptors: [UUID: DeviceKeyDescriptor] = [:]

    public init() {}

    @discardableResult
    public func publishSelfIfNeeded(
        _ descriptor: DeviceKeyDescriptor,
        force: Bool = false,
        via transport: any CloudKitApprovalRelayTransport
    ) throws -> Bool {
        if !force,
           let previous = publishedDescriptors[descriptor.deviceID],
           previous.isPublishEquivalent(to: descriptor) {
            return false
        }
        try transport.publishTrustedDevice(descriptor)
        publishedDescriptors[descriptor.deviceID] = descriptor
        return true
    }

    public func discoverRemoteDevices(
        excluding localDeviceID: UUID,
        via transport: any CloudKitApprovalRelayTransport
    ) throws -> [DeviceKeyDescriptor] {
        try transport.fetchTrustedDevices().filter { $0.deviceID != localDeviceID }
    }

    /// Deletes a device from the shared CloudKit directory. A still-running device publishes itself
    /// again on its next session, so this is meant for stale or retired devices.
    public func removeDevice(
        _ deviceID: UUID,
        via transport: any CloudKitApprovalRelayTransport
    ) throws {
        try transport.deleteTrustedDevice(deviceID: deviceID)
        publishedDescriptors[deviceID] = nil
    }
}

public final class RelayTransportSelector: @unchecked Sendable {
    private let lock = NSLock()
    private var enabled: Bool
    public let cloudKitTransport: CloudKitPrivateDatabaseTransport?
    private let testingTransport: (any CloudKitApprovalRelayTransport)?

    public init(
        isCloudKitEnabled: Bool = true,
        cloudKitTransport: CloudKitPrivateDatabaseTransport? = nil,
        testingTransport: (any CloudKitApprovalRelayTransport)? = nil
    ) {
        self.enabled = isCloudKitEnabled
        self.cloudKitTransport = cloudKitTransport
        self.testingTransport = testingTransport
    }

    public var isCloudKitEnabled: Bool {
        get { lock.withLock { enabled } }
        set { lock.withLock { enabled = newValue } }
    }

    public func activeTransport() -> (any CloudKitApprovalRelayTransport)? {
        guard isCloudKitEnabled else { return nil }
        return cloudKitTransport ?? testingTransport
    }
}
