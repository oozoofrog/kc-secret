import Foundation
import KcSecretCrypto
import KcSecretProtocol
#if canImport(CloudKit)
import CloudKit
#endif

public enum CloudKitTransportError: Error, LocalizedError, Equatable, CustomStringConvertible {
    case serverRecordChanged
    case notAuthenticated
    case unavailable(String)
    case invalidRecord(String)

    public var errorDescription: String? { description }

    public var description: String {
        switch self {
        case .serverRecordChanged:
            return "CloudKit CAS conflict: another device already modified or claimed this record."
        case .notAuthenticated:
            return "iCloud account is not signed in or CloudKit container is unavailable."
        case let .unavailable(reason):
            return "CloudKit transport unavailable: \(reason)"
        case let .invalidRecord(reason):
            return "Invalid CloudKit record payload: \(reason)"
        }
    }
}

/// Relay transport extension over CloudKit `ApprovalRelayZone` implementing CAS `.ifServerRecordUnchanged`
/// so Any-One-Device-Wins race conditions resolve atomically across iPhone, iPad, Mac, and Apple Watch.
public protocol CloudKitApprovalRelayTransport: CloudKitEnvelopeTransport, Sendable {
    func publishApprovalRequest(_ payloadData: Data, requestID: UUID) throws
    func fetchPendingApprovalRequests(since: Date?) throws -> [Data]
    func commitApprovalResponseCAS(
        requestID: UUID,
        responseData: Data,
        expectedChangeTag: String?
    ) throws -> String
    func fetchApprovalResponse(requestID: UUID) throws -> (data: Data, changeTag: String)?
    func dismissApprovalRequest(requestID: UUID) throws
    func registerSilentSubscriptions() throws
    func publishTrustedDevice(_ descriptor: DeviceKeyDescriptor) throws
    func fetchTrustedDevices() throws -> [DeviceKeyDescriptor]
    /// Removes the `TrustedDeviceKey` record so the device stops reappearing on every sync.
    /// Deleting a record that does not exist succeeds.
    func deleteTrustedDevice(deviceID: UUID) throws
}

/// Deterministic offline/OSS CloudKit Private DB test double enforcing exact `ifServerRecordUnchanged` CAS.
public final class InMemoryCloudKitTransport: CloudKitApprovalRelayTransport, @unchecked Sendable {
    private struct StoredBlob {
        var data: Data
        var updatedAt: Date
        var changeTag: String
    }

    private struct StoredApprovalRequest {
        var data: Data
        var createdAt: Date
        var dismissed: Bool
    }

    private struct StoredDecision {
        var data: Data
        var changeTag: String
    }

    private let lock = NSLock()
    private let now: @Sendable () -> Date
    private var vaultBlobs: [UUID: StoredBlob] = [:]
    private var approvalRequests: [UUID: StoredApprovalRequest] = [:]
    private var approvalDecisions: [UUID: StoredDecision] = [:]
    private var trustedDevices: [UUID: DeviceKeyDescriptor] = [:]
    private var tagCounter: Int = 0
    public private(set) var registeredSubscriptions: Int = 0
    public private(set) var dismissedRequestIDs: [UUID] = []

    public init(now: @escaping @Sendable () -> Date = { Date() }) {
        self.now = now
    }

    public func uploadEncryptedBlobs(_ blobs: [UUID: Data]) throws {
        guard !blobs.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        let timestamp = now()
        for (id, data) in blobs {
            tagCounter += 1
            vaultBlobs[id] = StoredBlob(data: data, updatedAt: timestamp, changeTag: "v-\(tagCounter)")
        }
    }

    public func fetchEncryptedBlobs(since: Date?) throws -> [Data] {
        lock.lock()
        defer { lock.unlock() }
        return vaultBlobs.values.compactMap { entry in
            if let since, entry.updatedAt <= since { return nil }
            return entry.data
        }
    }

    public func publishApprovalRequest(_ payloadData: Data, requestID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        approvalRequests[requestID] = StoredApprovalRequest(data: payloadData, createdAt: now(), dismissed: false)
    }

    public func fetchPendingApprovalRequests(since: Date?) throws -> [Data] {
        lock.lock()
        defer { lock.unlock() }
        return approvalRequests.compactMap { id, req in
            if req.dismissed || approvalDecisions[id] != nil { return nil }
            if let since, req.createdAt <= since { return nil }
            return req.data
        }
    }

    public func commitApprovalResponseCAS(
        requestID: UUID,
        responseData: Data,
        expectedChangeTag: String?
    ) throws -> String {
        lock.lock()
        defer { lock.unlock() }
        if let existing = approvalDecisions[requestID] {
            guard expectedChangeTag == existing.changeTag else {
                throw CloudKitTransportError.serverRecordChanged
            }
            tagCounter += 1
            let nextTag = "d-\(tagCounter)"
            approvalDecisions[requestID] = StoredDecision(data: responseData, changeTag: nextTag)
            return nextTag
        }
        guard expectedChangeTag == nil else {
            throw CloudKitTransportError.serverRecordChanged
        }
        tagCounter += 1
        let nextTag = "d-\(tagCounter)"
        approvalDecisions[requestID] = StoredDecision(data: responseData, changeTag: nextTag)
        return nextTag
    }

    public func fetchApprovalResponse(requestID: UUID) throws -> (data: Data, changeTag: String)? {
        lock.lock()
        defer { lock.unlock() }
        guard let dec = approvalDecisions[requestID] else { return nil }
        return (dec.data, dec.changeTag)
    }

    public func dismissApprovalRequest(requestID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        if var req = approvalRequests[requestID] {
            req.dismissed = true
            approvalRequests[requestID] = req
        }
        dismissedRequestIDs.append(requestID)
    }

    public func registerSilentSubscriptions() throws {
        lock.lock()
        defer { lock.unlock() }
        registeredSubscriptions += 3
    }

    public func publishTrustedDevice(_ descriptor: DeviceKeyDescriptor) throws {
        lock.lock()
        defer { lock.unlock() }
        trustedDevices[descriptor.deviceID] = descriptor
    }

    public func fetchTrustedDevices() throws -> [DeviceKeyDescriptor] {
        lock.lock()
        defer { lock.unlock() }
        return Array(trustedDevices.values)
    }

    public func deleteTrustedDevice(deviceID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        trustedDevices[deviceID] = nil
    }
}

#if canImport(CloudKit)
/// Production CloudKit Private Database transport using atomic custom zones (`VaultZone`, `ApprovalRelayZone`)
/// and `.ifServerRecordUnchanged` CAS saves for multi-device sync & Any-One-Device-Wins relay.
public final class CloudKitPrivateDatabaseTransport: CloudKitApprovalRelayTransport, @unchecked Sendable {
    public static let vaultZoneID = CKRecordZone.ID(zoneName: "VaultZone", ownerName: CKCurrentUserDefaultName)
    public static let relayZoneID = CKRecordZone.ID(zoneName: "ApprovalRelayZone", ownerName: CKCurrentUserDefaultName)

    public static func resolveContainerIdentifier(
        bundle: Bundle = .main,
        fallback: String = "iCloud.io.kc-secret.vault"
    ) -> String {
        if let raw = bundle.object(forInfoDictionaryKey: "KCSecretCloudKitContainerIdentifier") as? String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty, !trimmed.contains("$(") {
                return trimmed
            }
        }
        return fallback
    }

    public let containerIdentifier: String
    private let lock = NSLock()
    private let zoneSetupLock = NSLock()
    private var _database: CKDatabase?
    private var ensuredZones = false

    private var database: CKDatabase {
        lock.lock()
        defer { lock.unlock() }
        if let db = _database { return db }
        let db = CKContainer(identifier: containerIdentifier).privateCloudDatabase
        _database = db
        return db
    }

    public init(containerIdentifier: String = CloudKitPrivateDatabaseTransport.resolveContainerIdentifier()) {
        self.containerIdentifier = containerIdentifier
    }

    private func ensureZonesIfNeeded() throws {
        lock.lock()
        let already = ensuredZones
        lock.unlock()
        if already { return }

        zoneSetupLock.lock()
        defer { zoneSetupLock.unlock() }

        lock.lock()
        let alreadyAfterWait = ensuredZones
        lock.unlock()
        if alreadyAfterWait { return }

        let op = CKModifyRecordZonesOperation(
            recordZonesToSave: [CKRecordZone(zoneID: Self.vaultZoneID), CKRecordZone(zoneID: Self.relayZoneID)],
            recordZoneIDsToDelete: nil
        )
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var error: Error? }
        let box = Box()
        op.modifyRecordZonesResultBlock = { result in
            if case let .failure(err) = result { box.error = err }
            sem.signal()
        }
        database.add(op)
        guard sem.wait(timeout: .now() + 15) == .success else {
            op.cancel()
            throw CloudKitTransportError.unavailable("CloudKit 영역 초기화 시간이 초과되었습니다.")
        }
        if let err = box.error {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
        lock.lock()
        ensuredZones = true
        lock.unlock()
    }

    public func uploadEncryptedBlobs(_ blobs: [UUID: Data]) throws {
        guard !blobs.isEmpty else { return }
        try ensureZonesIfNeeded()

        let records: [CKRecord] = blobs.map { id, data in
            let recID = CKRecord.ID(recordName: "vault-\(id.uuidString)", zoneID: Self.vaultZoneID)
            let record = CKRecord(recordType: "VaultItemEnvelope", recordID: recID)
            record["payload"] = data as NSData
            record["updatedAt"] = Date() as NSDate
            return record
        }
        try modifyRecordsCAS(records, savePolicy: .changedKeys)
    }

    public func fetchEncryptedBlobs(since: Date?) throws -> [Data] {
        try ensureZonesIfNeeded()
        let records = try fetchZoneRecords(zoneID: Self.vaultZoneID, recordType: "VaultItemEnvelope")
        return try records.compactMap { rec in
            if let since, let updated = rec["updatedAt"] as? Date, updated <= since {
                return nil
            }
            guard let payload = rec["payload"] as? Data else {
                throw CloudKitTransportError.invalidRecord("Missing encrypted vault payload.")
            }
            return payload
        }
    }

    public func publishApprovalRequest(_ payloadData: Data, requestID: UUID) throws {
        try ensureZonesIfNeeded()
        let recID = CKRecord.ID(recordName: "req-\(requestID.uuidString)", zoneID: Self.relayZoneID)
        let record = CKRecord(recordType: "ApprovalRelayRequest", recordID: recID)
        record["payload"] = payloadData as NSData
        record["requestID"] = requestID.uuidString as NSString
        record["dismissed"] = 0 as NSNumber
        record["createdAt"] = Date() as NSDate
        try modifyRecordsCAS([record], savePolicy: .ifServerRecordUnchanged)
    }

    public func fetchPendingApprovalRequests(since: Date?) throws -> [Data] {
        try ensureZonesIfNeeded()
        let records = try fetchZoneRecords(
            zoneID: Self.relayZoneID,
            recordTypes: ["ApprovalRelayRequest", "ApprovalRelayResponse", "ApprovalRelayDismissal"]
        )
        var resolvedRequestIDs: Set<String> = []
        for rec in records {
            if rec.recordType == "ApprovalRelayResponse" || rec.recordType == "ApprovalRelayDismissal" {
                if let reqID = rec["requestID"] as? String {
                    resolvedRequestIDs.insert(reqID)
                }
            }
        }
        return records.compactMap { rec in
            guard rec.recordType == "ApprovalRelayRequest" else { return nil }
            let dismissed = (rec["dismissed"] as? NSNumber)?.intValue ?? 0
            guard dismissed == 0 else { return nil }
            if let reqID = rec["requestID"] as? String, resolvedRequestIDs.contains(reqID) {
                return nil
            }
            if let since, let created = rec["createdAt"] as? Date, created <= since {
                return nil
            }
            return rec["payload"] as? Data
        }
    }

    public func commitApprovalResponseCAS(
        requestID: UUID,
        responseData: Data,
        expectedChangeTag: String?
    ) throws -> String {
        try ensureZonesIfNeeded()
        let recID = CKRecord.ID(recordName: "resp-\(requestID.uuidString)", zoneID: Self.relayZoneID)
        if expectedChangeTag != nil {
            // If updating with an explicit expectedChangeTag, fetch first & verify changeTag match
            let existing = try fetchRecord(id: recID)
            if existing?.recordChangeTag != expectedChangeTag {
                throw CloudKitTransportError.serverRecordChanged
            }
            let target = existing ?? CKRecord(recordType: "ApprovalRelayResponse", recordID: recID)
            target["payload"] = responseData as NSData
            target["requestID"] = requestID.uuidString as NSString
            let saved = try modifyRecordsCAS([target], savePolicy: .ifServerRecordUnchanged)
            return saved.first?.recordChangeTag ?? ""
        } else {
            let record = CKRecord(recordType: "ApprovalRelayResponse", recordID: recID)
            record["payload"] = responseData as NSData
            record["requestID"] = requestID.uuidString as NSString
            let saved = try modifyRecordsCAS([record], savePolicy: .ifServerRecordUnchanged)
            return saved.first?.recordChangeTag ?? ""
        }
    }

    public func fetchApprovalResponse(requestID: UUID) throws -> (data: Data, changeTag: String)? {
        try ensureZonesIfNeeded()
        let recID = CKRecord.ID(recordName: "resp-\(requestID.uuidString)", zoneID: Self.relayZoneID)
        guard let record = try fetchRecord(id: recID),
              let data = record["payload"] as? Data else {
            return nil
        }
        return (data, record.recordChangeTag ?? "")
    }

    public func dismissApprovalRequest(requestID: UUID) throws {
        try ensureZonesIfNeeded()
        // Write a separate ApprovalRelayDismissal record instead of mutating ApprovalRelayRequest,
        // so the alert subscription on ApprovalRelayRequest fires exactly once (on creation) and
        // losing devices receive a silent dismissal push with zero extra alert banners.
        let recID = CKRecord.ID(recordName: "dismiss-\(requestID.uuidString)", zoneID: Self.relayZoneID)
        let record = CKRecord(recordType: "ApprovalRelayDismissal", recordID: recID)
        record["requestID"] = requestID.uuidString as NSString
        record["dismissedAt"] = Date() as NSDate
        _ = try? modifyRecordsCAS([record], savePolicy: .changedKeys)
    }

    public func registerSilentSubscriptions() throws {
        try ensureZonesIfNeeded()

        // Best-effort cleanup of legacy v3 zone-wide subscription so TrustedDeviceKey updates don't fire duplicate pushes.
        let cleanupOp = CKModifySubscriptionsOperation(
            subscriptionsToSave: nil,
            subscriptionIDsToDelete: ["kc-secret-approval-relay-zone-v3"]
        )
        let cleanupSem = DispatchSemaphore(value: 0)
        cleanupOp.modifySubscriptionsResultBlock = { _ in cleanupSem.signal() }
        database.add(cleanupOp)
        _ = cleanupSem.wait(timeout: .now() + 8)

        let alertSubID = "kc-secret-approval-request-alert-v4"
        let dismissSubID = "kc-secret-approval-dismiss-silent-v4"

        let dismissSub = CKRecordZoneSubscription(zoneID: Self.relayZoneID, subscriptionID: dismissSubID)
        dismissSub.recordType = "ApprovalRelayDismissal"
        let dismissInfo = CKSubscription.NotificationInfo()
        dismissInfo.shouldSendContentAvailable = true
        dismissSub.notificationInfo = dismissInfo

        var toSave: [CKSubscription] = [dismissSub]

        #if !os(watchOS)
        let alertSub = CKRecordZoneSubscription(zoneID: Self.relayZoneID, subscriptionID: alertSubID)
        alertSub.recordType = "ApprovalRelayRequest"
        let alertInfo = CKSubscription.NotificationInfo()
        alertInfo.title = "RemoteSudo 승인 요청"
        alertInfo.alertBody = "Mac에서 보안 키 접근 승인을 요청했습니다. 눌러서 확인하세요."
        alertInfo.soundName = "default"
        alertInfo.category = "KC_SECRET_APPROVAL"
        alertInfo.shouldSendContentAvailable = true
        alertInfo.shouldSendMutableContent = true
        alertSub.notificationInfo = alertInfo
        toSave.append(alertSub)
        #else
        // A failed or unfinished read cannot establish that the rich alert subscription is missing.
        final class SubscriptionCheck: @unchecked Sendable { var isMissing = false }
        let check = SubscriptionCheck()
        let checkSem = DispatchSemaphore(value: 0)
        database.fetch(withSubscriptionID: alertSubID) { _, error in
            check.isMissing = (error as? CKError)?.code == .unknownItem
            checkSem.signal()
        }
        if checkSem.wait(timeout: .now() + 8) == .success && check.isMissing {
            let alertSub = CKRecordZoneSubscription(zoneID: Self.relayZoneID, subscriptionID: alertSubID)
            alertSub.recordType = "ApprovalRelayRequest"
            let alertInfo = CKSubscription.NotificationInfo()
            alertInfo.alertBody = "Mac에서 보안 키 접근 승인을 요청했습니다."
            alertInfo.soundName = "default"
            alertInfo.shouldSendContentAvailable = true
            alertSub.notificationInfo = alertInfo
            toSave.append(alertSub)
        }
        #endif

        let vaultSub = CKRecordZoneSubscription(
            zoneID: Self.vaultZoneID,
            subscriptionID: "kc-secret-vault-zone-silent-sub"
        )
        let vaultInfo = CKSubscription.NotificationInfo()
        vaultInfo.shouldSendContentAvailable = true
        vaultSub.notificationInfo = vaultInfo
        toSave.append(vaultSub)

        let op = CKModifySubscriptionsOperation(subscriptionsToSave: toSave, subscriptionIDsToDelete: nil)
        let sem = DispatchSemaphore(value: 0)
        final class Box: @unchecked Sendable { var error: Error? }
        let box = Box()
        op.modifySubscriptionsResultBlock = { result in
            if case let .failure(err) = result { box.error = err }
            sem.signal()
        }
        database.add(op)
        _ = sem.wait(timeout: .now() + 15)
        if let err = box.error {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
    }

    public func publishTrustedDevice(_ descriptor: DeviceKeyDescriptor) throws {
        try ensureZonesIfNeeded()
        let enc = JSONEncoder()
        enc.dateEncodingStrategy = .iso8601
        let data = try enc.encode(descriptor)
        let recID = CKRecord.ID(recordName: "dev-\(descriptor.deviceID.uuidString)", zoneID: Self.relayZoneID)
        let record = CKRecord(recordType: "TrustedDeviceKey", recordID: recID)
        record["payload"] = data as NSData
        record["updatedAt"] = Date() as NSDate
        try modifyRecordsCAS([record], savePolicy: .changedKeys)
    }

    public func fetchTrustedDevices() throws -> [DeviceKeyDescriptor] {
        try ensureZonesIfNeeded()
        let records = try fetchZoneRecords(zoneID: Self.relayZoneID, recordType: "TrustedDeviceKey")
        let dec = JSONDecoder()
        dec.dateDecodingStrategy = .iso8601
        return records.compactMap { rec in
            guard let data = rec["payload"] as? Data else { return nil }
            return try? dec.decode(DeviceKeyDescriptor.self, from: data)
        }
    }

    public func deleteTrustedDevice(deviceID: UUID) throws {
        try ensureZonesIfNeeded()
        let recID = CKRecord.ID(recordName: "dev-\(deviceID.uuidString)", zoneID: Self.relayZoneID)
        let op = CKModifyRecordsOperation(recordsToSave: nil, recordIDsToDelete: [recID])
        final class Box: @unchecked Sendable { var error: Error? }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        op.modifyRecordsResultBlock = { result in
            if case let .failure(err) = result { box.error = err }
            sem.signal()
        }
        database.add(op)
        guard sem.wait(timeout: .now() + 20) == .success else {
            op.cancel()
            throw CloudKitTransportError.unavailable("CloudKit did not confirm the device deletion.")
        }
        if let ckErr = box.error as? CKError {
            let missing = ckErr.code == .unknownItem
                || ckErr.partialErrorsByItemID?.values.allSatisfy { ($0 as? CKError)?.code == .unknownItem } == true
            if missing { return }
        }
        if let err = box.error {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
    }

    @discardableResult
    private func modifyRecordsCAS(_ records: [CKRecord], savePolicy: CKModifyRecordsOperation.RecordSavePolicy) throws -> [CKRecord] {
        let op = CKModifyRecordsOperation(recordsToSave: records, recordIDsToDelete: nil)
        op.savePolicy = savePolicy
        op.isAtomic = true

        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var saved: [CKRecord] = []
            var error: Error?
        }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        op.perRecordSaveBlock = { _, result in
            if case let .success(rec) = result {
                box.lock.lock()
                box.saved.append(rec)
                box.lock.unlock()
            }
        }
        op.modifyRecordsResultBlock = { result in
            if case let .failure(err) = result {
                box.lock.lock()
                box.error = err
                box.lock.unlock()
            }
            sem.signal()
        }
        database.add(op)
        guard sem.wait(timeout: .now() + 20) == .success else {
            throw CloudKitTransportError.unavailable("CloudKit did not confirm the write.")
        }
        if let ckErr = box.error as? CKError,
           ckErr.code == .serverRecordChanged || ckErr.partialErrorsByItemID?.values.contains(where: {
               ($0 as? CKError)?.code == .serverRecordChanged
           }) == true {
            throw CloudKitTransportError.serverRecordChanged
        }
        if let err = box.error {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
        guard box.saved.count == records.count else {
            throw CloudKitTransportError.unavailable("CloudKit did not confirm every record write.")
        }
        return box.saved
    }

    private func fetchRecord(id: CKRecord.ID) throws -> CKRecord? {
        final class Box: @unchecked Sendable {
            var record: CKRecord?
            var error: Error?
        }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)
        database.fetch(withRecordID: id) { record, error in
            box.record = record
            box.error = error
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 15)
        if let ckErr = box.error as? CKError, ckErr.code == .unknownItem {
            return nil
        }
        if let err = box.error {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
        return box.record
    }

    private func fetchZoneRecords(zoneID: CKRecordZone.ID, recordType: String) throws -> [CKRecord] {
        try fetchZoneRecords(zoneID: zoneID, recordTypes: [recordType])
    }

    private func fetchZoneRecords(zoneID: CKRecordZone.ID, recordTypes: Set<String>) throws -> [CKRecord] {
        // The vault diff treats absent records as pending uploads and requires a complete snapshot.
        let requiresCompleteResults = zoneID == Self.vaultZoneID
        let config = CKFetchRecordZoneChangesOperation.ZoneConfiguration(previousServerChangeToken: nil)
        let op = CKFetchRecordZoneChangesOperation(
            recordZoneIDs: [zoneID],
            configurationsByRecordZoneID: [zoneID: config]
        )

        final class Box: @unchecked Sendable {
            let lock = NSLock()
            var recordsByID: [CKRecord.ID: CKRecord] = [:]
            var deletedIDs: Set<CKRecord.ID> = []
            var recordError: Error?
            var zoneError: Error?
            var opError: Error?
        }
        let box = Box()
        let sem = DispatchSemaphore(value: 0)

        op.recordWasChangedBlock = { _, result in
            box.lock.lock()
            defer { box.lock.unlock() }
            switch result {
            case let .success(rec) where recordTypes.contains(rec.recordType):
                box.deletedIDs.remove(rec.recordID)
                box.recordsByID[rec.recordID] = rec
            case let .failure(err) where requiresCompleteResults:
                box.recordError = err
            default:
                break
            }
        }
        op.recordWithIDWasDeletedBlock = { recID, _ in
            box.lock.lock()
            box.recordsByID.removeValue(forKey: recID)
            box.deletedIDs.insert(recID)
            box.lock.unlock()
        }
        op.recordZoneFetchResultBlock = { _, result in
            if case let .failure(err) = result {
                if !requiresCompleteResults, let ckErr = err as? CKError, ckErr.code == .zoneNotFound {
                    return
                }
                box.lock.lock()
                box.zoneError = err
                box.lock.unlock()
            }
        }
        op.fetchRecordZoneChangesResultBlock = { result in
            if case let .failure(err) = result {
                box.lock.lock()
                box.opError = err
                box.lock.unlock()
            }
            sem.signal()
        }
        database.add(op)
        guard sem.wait(timeout: .now() + 20) == .success else {
            op.cancel()
            throw CloudKitTransportError.unavailable("Timed out fetching CloudKit zone records.")
        }
        if let err = box.opError ?? box.zoneError ?? box.recordError {
            throw CloudKitTransportError.unavailable(err.localizedDescription)
        }
        return Array(box.recordsByID.values)
    }
}
#endif
