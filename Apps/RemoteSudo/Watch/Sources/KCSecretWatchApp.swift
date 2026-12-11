import CloudKit
import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretProtocol
import KcSecretStorage
import LocalAuthentication
import os
import Observation
import SwiftUI
import UserNotifications
import WatchConnectivity
import WatchKit

/// Holds the LAContext from the approval prompt until the device key signs, like the iPhone app does.
private final class WatchAuthContextBox: @unchecked Sendable {
    private let lock = NSLock()
    private var context: LAContext?

    func store(_ context: LAContext) {
        let previous = lock.withLock {
            defer { self.context = context }
            return self.context
        }
        previous?.invalidate()
    }

    func consume() -> LAContext? {
        lock.withLock {
            defer { context = nil }
            return context
        }
    }
}

/// The Secure Enclave key requires user presence, so signing without the authenticated context fails
/// (`DeviceKeyError.signingFailed`).
private struct WatchAuthBoundSigner: DeviceSigningKeyProvider {
    let base: SecureEnclaveDeviceKeyProvider
    let authBox: WatchAuthContextBox

    var usesSecureEnclave: Bool { base.usesSecureEnclave }
    func publicKeyX963() throws -> Data { try base.publicKeyX963() }

    func sign(_ payload: Data) throws -> Data {
        let context = authBox.consume()
        defer { context?.invalidate() }
        return try base.sign(payload, authenticationContext: context)
    }
}

private struct WatchUserPresenceAuthenticator: UserPresenceAuthenticator {
    let authBox: WatchAuthContextBox

    func authenticate(reason: String) async throws -> ApprovalAuthMethod {
        let context = LAContext()
        var error: NSError?
        let policy = LAPolicy.deviceOwnerAuthenticationWithWristDetection
        guard context.canEvaluatePolicy(policy, error: &error) else {
            context.invalidate()
            if let error { throw error }
            throw WatchPresenceError.unsuccessful
        }
        do {
            guard try await context.evaluatePolicy(policy, localizedReason: reason) else {
                throw WatchPresenceError.unsuccessful
            }
            // Authorize the device key's own access control (user presence) on the same context so the
            // signature that follows does not need another prompt.
            if let access = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault,
                kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                [.userPresence, .privateKeyUsage],
                nil
            ) {
                guard try await context.evaluateAccessControl(access, operation: .useKeySign, localizedReason: reason) else {
                    throw WatchPresenceError.unsuccessful
                }
            }
        } catch {
            context.invalidate()
            throw error
        }
        authBox.store(context)
        return .remoteWatchDeviceKey
    }
}

private enum WatchPresenceError: LocalizedError {
    case unsuccessful

    var errorDescription: String? { "Apple Watch에서 본인 인증을 완료하지 못했습니다." }
}

private struct WatchSecretClipboard: SecretClipboard {
    func copy(_ secret: String, clearAfterSeconds: Int) {}
    func clear() {}
}

private struct WatchDeviceSettingsStore: DeviceSettingsStore {
    private static let settingsKey = "kc_secret.watch.device_settings"
    private static let legacySyncKey = "kc_secret.watch.cloudkit_enabled"
    private static let legacyHighRiskKey = "kc_secret.watch.allow_high_risk"

    func load() -> DeviceSettings {
        let defaults = UserDefaults.standard
        if let data = defaults.data(forKey: Self.settingsKey),
           let settings = try? JSONDecoder().decode(DeviceSettings.self, from: data) {
            return settings
        }
        return DeviceSettings(
            cloudKitSyncEnabled: defaults.object(forKey: Self.legacySyncKey) as? Bool ?? true,
            allowWatchHighRiskApprovals: defaults.bool(forKey: Self.legacyHighRiskKey)
        )
    }

    func save(_ settings: DeviceSettings) {
        let defaults = UserDefaults.standard
        if let data = try? JSONEncoder().encode(settings) {
            defaults.set(data, forKey: Self.settingsKey)
        }
        defaults.set(settings.cloudKitSyncEnabled, forKey: Self.legacySyncKey)
        defaults.set(settings.allowWatchHighRiskApprovals, forKey: Self.legacyHighRiskKey)
    }
}

private final class WatchCompanionLink: NSObject, CompanionLink, WCSessionDelegate, @unchecked Sendable {
    let incoming: AsyncStream<CompanionMessage>
    private let continuation: AsyncStream<CompanionMessage>.Continuation

    override init() {
        let stream = AsyncStream<CompanionMessage>.makeStream()
        incoming = stream.stream
        continuation = stream.continuation
        super.init()
    }

    @MainActor func activate() {
        guard WCSession.isSupported() else { return }
        let session = WCSession.default
        session.delegate = self
        session.activate()
    }

    func send(_ message: CompanionMessage) -> Bool {
        guard WCSession.isSupported() else { return false }
        let session = WCSession.default
        guard session.activationState == .activated, session.isCompanionAppInstalled else { return false }

        switch message {
        case .requestSync:
            guard session.isReachable else { return false }
            session.sendMessage(message.toDictionary(), replyHandler: nil, errorHandler: nil)
        default:
            session.transferUserInfo(message.toDictionary())
        }
        return true
    }

    func session(
        _ session: WCSession,
        activationDidCompleteWith activationState: WCSessionActivationState,
        error: Error?
    ) {
        guard activationState == .activated else { return }
        receive(session.receivedApplicationContext)
        updateState(session)
    }

    func sessionReachabilityDidChange(_ session: WCSession) { updateState(session) }
    func sessionCompanionAppInstalledDidChange(_ session: WCSession) { updateState(session) }
    func session(_ session: WCSession, didReceiveApplicationContext applicationContext: [String: Any]) {
        receive(applicationContext)
    }
    func session(_ session: WCSession, didReceiveMessage message: [String: Any]) { receive(message) }
    func session(_ session: WCSession, didReceiveUserInfo userInfo: [String: Any]) { receive(userInfo) }

    private func receive(_ payload: [String: Any]) {
        if let message = CompanionMessage.fromDictionary(payload) { continuation.yield(message) }
    }

    private func updateState(_ session: WCSession) {
        let reachable = session.isReachable
        Task { @MainActor in
            KCSecretWatchModel.shared?.updateCompanionState(reachable: reachable)
        }
    }
}

@MainActor @Observable
final class KCSecretWatchModel {
    static weak var shared: KCSecretWatchModel?

    let core: AppCore
    private(set) var companionReachable = false
    private let identity: DeviceIdentity
    private let relay: CloudKitPrivateDatabaseTransport
    private let companion: WatchCompanionLink
    private let companionListener: Task<Void, Never>
    private var isRegisteringSubscriptions = false
    private var hasRegisteredSubscriptions = false
    private var hasSentIdentityToCompanion = false
    private var lastDecisions: [UUID: RemoteApprovalAction] = [:]
    private var notifiedRequestIDs: Set<UUID> = []
    private(set) var lastPushAt: Date?
    var pushRegistration = "확인 전"
    private(set) var notificationStatus: UNAuthorizationStatus = .notDetermined
    static let log = Logger(subsystem: "dev.oozoofrog.RemoteSudo", category: "watch")

    init() {
        let group = KeychainMasterKeyringStore.resolveAccessGroup()
        // Keychain-backed so a bundle ID rename does not register the Watch as a new device.
        let id = SharedDeviceIdentityStore(accessGroup: group)
            .resolveDeviceID(migratingFrom: .standard, legacyKey: "kc_secret.watch.device_id")
        let keyring = KeychainMasterKeyringStore(accessGroup: group, allowLocalOSSFallback: true)
        #if targetEnvironment(simulator)
        let keyProvider = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: true)
        #else
        let keyProvider = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: false)
        #endif
        let authBox = WatchAuthContextBox()
        let signer = WatchAuthBoundSigner(base: keyProvider, authBox: authBox)
        let identity = DeviceIdentity(id: id, name: WKInterfaceDevice.current().name, deviceClass: .watch, signer: signer)
        let relay = CloudKitPrivateDatabaseTransport()
        let companion = WatchCompanionLink()
        self.identity = identity
        self.relay = relay
        self.companion = companion
        let core = AppCore(
            vault: EncryptedVaultStore(keyringStore: keyring),
            identity: identity,
            authenticator: WatchUserPresenceAuthenticator(authBox: authBox),
            clipboard: WatchSecretClipboard(),
            settingsStore: WatchDeviceSettingsStore(),
            transportSelector: RelayTransportSelector(cloudKitTransport: relay),
            companion: companion
        )
        self.core = core
        companionListener = Task { await core.listenToCompanion() }
        Self.shared = self
        companion.activate()
    }

    deinit { companionListener.cancel() }

    var cloudKitSyncEnabled: Bool {
        get { core.settings.cloudKitSyncEnabled }
        set { core.settings.cloudKitSyncEnabled = newValue }
    }

    var allowWatchHighRiskApprovals: Bool {
        get { core.settings.allowWatchHighRiskApprovals }
        set { core.settings.allowWatchHighRiskApprovals = newValue }
    }

    var nextApprovalExpiry: Date? {
        core.inbox.items.map(\.envelope.request.expiresAt).min()
    }

    var deviceIDPrefix: String { String(identity.id.uuidString.prefix(8)) }

    var notificationStatusText: String {
        switch notificationStatus {
        case .authorized, .provisional, .ephemeral: "켜짐"
        case .denied: "꺼짐 · iPhone Watch 앱에서 허용"
        case .notDetermined: "확인 전"
        @unknown default: "알 수 없음"
        }
    }

    var appVersionDisplay: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.4.0"
        if let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String, !build.isEmpty {
            return "\(short) (\(build))"
        }
        return short
    }

    func start() async {
        async let initialSync = sync(.launch)
        _ = try? await UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound])
        await refreshNotificationStatus()
        _ = await initialSync
    }

    fileprivate func updateCompanionState(reachable: Bool) {
        companionReachable = reachable
        if !hasSentIdentityToCompanion, let descriptor = try? identity.descriptor() {
            hasSentIdentityToCompanion = companion.send(.registerDevice(descriptor))
        }
        if reachable { _ = companion.send(.requestSync) }
    }

    func refreshNotificationStatus() async {
        notificationStatus = await UNUserNotificationCenter.current().notificationSettings().authorizationStatus
    }

    private func registerSilentSubscriptionsIfNeeded() {
        guard cloudKitSyncEnabled, !hasRegisteredSubscriptions, !isRegisteringSubscriptions else { return }
        isRegisteringSubscriptions = true
        Task {
            defer { isRegisteringSubscriptions = false }
            do {
                try await Task.detached { [relay] in try relay.registerSilentSubscriptions() }.value
                hasRegisteredSubscriptions = true
            } catch {
                // The next sync can retry registration.
                Self.log.error("CloudKit subscription registration failed: \(error.localizedDescription, privacy: .public)")
            }
        }
    }

    @discardableResult
    func sync(_ trigger: SyncTrigger) async -> WKBackgroundFetchResult {
        guard cloudKitSyncEnabled else { return .noData }
        registerSilentSubscriptionsIfNeeded()
        do {
            let outcome = try await core.sync.request(trigger)
            guard !outcome.skippedBecauseDisabled else { return .noData }
            return outcome.receivedCount > 0 ? .newData : .noData
        } catch {
            return .failed
        }
    }

    @discardableResult
    func refreshApprovals(trigger: SyncTrigger) async -> WKBackgroundFetchResult {
        if trigger == .userInitiated { updateCompanionState(reachable: companionReachable) }
        guard cloudKitSyncEnabled else { return .noData }

        let previous = core.inbox.items
        do {
            let forced = trigger == .push || trigger == .userInitiated
            try await core.inbox.refresh(forceTrailing: forced)
            // CloudKit can push before the new record is queryable; one late retry keeps the alert.
            if trigger == .push, core.inbox.items.isEmpty {
                try await Task.sleep(for: .milliseconds(1200))
                try await core.inbox.refresh(forceTrailing: true)
            }
            guard cloudKitSyncEnabled else { return .noData }
            return core.inbox.items == previous ? .noData : .newData
        } catch is CancellationError {
            return .noData
        } catch {
            Self.log.error("Approval refresh (\(String(describing: trigger), privacy: .public)) failed: \(error.localizedDescription, privacy: .public)")
            if trigger == .userInitiated {
                core.status.post(.error, "승인 요청을 불러오지 못했습니다. \(error.localizedDescription)")
            }
            return .failed
        }
    }

    /// Handles a CloudKit approval push on the Watch.
    func handleApprovalPush(isDismissal: Bool) async -> WKBackgroundFetchResult {
        lastPushAt = Date()
        let result = await refreshApprovals(trigger: .push)
        let center = UNUserNotificationCenter.current()
        if isDismissal || (result != .failed && core.inbox.items.isEmpty) {
            center.removeAllDeliveredNotifications()
            Self.log.notice("Approval push: nothing pending, cleared notifications")
            return result
        }
        await notifyUnseenApprovals(center: center)
        return result
    }

    /// CloudKit sends the same alert to the iPhone and the Watch, and the system shows it on only one of them
    /// (the iPhone whenever its screen is on). A local notification from the Watch app always stays on the
    /// Watch, so post one for each new request whose remote alert did not land here.
    private func notifyUnseenApprovals(center: UNUserNotificationCenter) async {
        let delivered = await center.deliveredNotifications()
        for item in core.inbox.items where !notifiedRequestIDs.contains(item.id) {
            notifiedRequestIDs.insert(item.id)
            let request = item.envelope.request
            let since = (item.envelope.dispatchedAt ?? request.createdAt).addingTimeInterval(-5)
            let remoteShownHere = delivered.contains {
                $0.request.trigger is UNPushNotificationTrigger && $0.date >= since
            }
            Self.log.notice("Approval push for \(request.id.uuidString, privacy: .public): remote alert on Watch \(remoteShownHere, privacy: .public)")
            guard !remoteShownHere, request.expiresAt > Date() else { continue }
            let content = UNMutableNotificationContent()
            content.title = "RemoteSudo 승인 요청"
            content.body = item.presentation.actionTitle
            content.sound = .default
            content.interruptionLevel = .timeSensitive
            try? await center.add(UNNotificationRequest(
                identifier: "approval-\(request.id.uuidString)", content: content, trigger: nil
            ))
        }
        let pending = Set(core.inbox.items.map(\.id))
        notifiedRequestIDs.formIntersection(pending)
    }

    func expireApprovals(at deadline: Date) async {
        do {
            while deadline > Date() {
                try await Task.sleep(for: .seconds(max(0, deadline.timeIntervalSinceNow)))
            }
            try Task.checkCancellation()
            guard nextApprovalExpiry == deadline else { return }
            // Reapply the current snapshot so the shared policy removes expired requests offline too.
            core.inbox.receive(core.inbox.items.compactMap { try? ApprovalRelayCodec.encode($0.envelope) })
        } catch {}
    }

    func approvalBlockReason(for item: InboxItem) -> String? {
        item.presentation.blockReason(deviceClass: .watch, settings: core.settings)
    }

    func responseAction(for id: UUID) -> RemoteApprovalAction? { lastDecisions[id] }

    func removeFinishedDecisions() {
        let pendingIDs = Set(core.inbox.items.map(\.id))
        lastDecisions = lastDecisions.filter { pendingIDs.contains($0.key) }
    }

    func respond(to item: InboxItem, action: RemoteApprovalAction) async {
        guard let current = core.inbox.items.first(where: { $0.id == item.id }),
              current.envelope == item.envelope, current.submissionState != .submitting,
              current.submissionState != .waitingRelay else { return }
        lastDecisions[item.id] = action
        await core.inbox.respond(id: item.id, action: action)
    }
}

final class KCSecretWatchDelegate: NSObject, WKApplicationDelegate, UNUserNotificationCenterDelegate {
    func applicationDidFinishLaunching() {
        UNUserNotificationCenter.current().delegate = self
        WKApplication.shared().registerForRemoteNotifications()
    }

    func didRegisterForRemoteNotifications(withDeviceToken deviceToken: Data) {
        KCSecretWatchModel.log.notice("Registered for remote notifications")
        Task { @MainActor in KCSecretWatchModel.shared?.pushRegistration = "등록됨" }
    }

    func didFailToRegisterForRemoteNotificationsWithError(_ error: Error) {
        KCSecretWatchModel.log.error("Remote notification registration failed: \(error.localizedDescription, privacy: .public)")
        Task { @MainActor in KCSecretWatchModel.shared?.pushRegistration = "실패 · \(error.localizedDescription)" }
    }

    func didReceiveRemoteNotification(_ userInfo: [AnyHashable: Any]) async -> WKBackgroundFetchResult {
        let kind = CloudKitNotificationRouter.classify(userInfo: userInfo)
        let isDismissal = CKNotification(fromRemoteNotificationDictionary: userInfo)?.subscriptionID
            == "kc-secret-approval-dismiss-silent-v4"
        guard let model = KCSecretWatchModel.shared else {
            if isDismissal { UNUserNotificationCenter.current().removeAllDeliveredNotifications() }
            return .noData
        }
        if kind == .vaultChanged { return await model.sync(.push) }
        return await model.handleApprovalPush(isDismissal: isDismissal)
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        Task { @MainActor in _ = await KCSecretWatchModel.shared?.refreshApprovals(trigger: .push) }
        completionHandler([.banner, .sound, .list])
    }
}

private struct WatchApprovalCard: View {
    let model: KCSecretWatchModel
    let item: InboxItem

    var body: some View {
        let presentation = item.presentation
        let blockReason = model.approvalBlockReason(for: item)
        VStack(alignment: .leading, spacing: 6) {
            Label(presentation.actionTitle, systemImage: presentation.systemImage)
                .font(.headline)
                .foregroundStyle(item.envelope.request.isPermanentLease ? .red : .primary)
            if !presentation.targetSummary.isEmpty {
                Text(presentation.targetSummary).font(.caption)
            }
            LabeledContent("요청 기기", value: presentation.requesterLabel)
                .font(.caption2)
                .foregroundStyle(.secondary)

            if let blockReason {
                Text(blockReason).font(.caption2).foregroundStyle(.secondary)
            }

            switch item.submissionState {
            case .idle:
                decisionButtons(blockReason: blockReason)
            case .submitting:
                ProgressView("응답 처리 중")
                decisionButtons(blockReason: blockReason).disabled(true)
            case .waitingRelay:
                Label("iPhone 전달 대기 중", systemImage: "iphone.and.arrow.forward")
                    .font(.caption2.weight(.semibold))
            case .failed(let reason):
                Label(reason, systemImage: "exclamationmark.circle")
                    .font(.caption2)
                    .foregroundStyle(.red)
                if let action = model.responseAction(for: item.id) {
                    Button("다시 시도") { Task { await model.respond(to: item, action: action) } }
                        .disabled(action != .deny && blockReason != nil)
                }
                decisionButtons(blockReason: blockReason)
            }
        }
        .padding(.vertical, 4)
    }

    private func decisionButtons(blockReason: String?) -> some View {
        HStack {
            Button("거절", role: .destructive) { Task { await model.respond(to: item, action: .deny) } }
            Button("승인") { Task { await model.respond(to: item, action: .approve) } }
                .disabled(blockReason != nil)
        }
        .buttonStyle(.bordered)
    }
}

@main
struct KCSecretWatchApp: App {
    @WKApplicationDelegateAdaptor(KCSecretWatchDelegate.self) private var watchDelegate
    @Environment(\.scenePhase) private var scenePhase
    @State private var model = KCSecretWatchModel()

    var body: some Scene {
        @Bindable var model = model
        WindowGroup {
            NavigationStack {
                List {
                    if let message = model.core.status.current {
                        Text(message.text).font(.caption).foregroundStyle(.secondary)
                    }
                    Section("승인 대기") {
                        if model.core.inbox.items.isEmpty {
                            if let error = model.core.inbox.lastRefreshError {
                                VStack(alignment: .leading, spacing: 4) {
                                    Label("불러오기 실패", systemImage: "exclamationmark.icloud")
                                        .font(.caption.weight(.semibold))
                                    Text(error)
                                        .font(.caption2)
                                        .foregroundStyle(.secondary)
                                }
                            } else if model.core.inbox.lastRefreshedAt == nil && model.core.inbox.isRefreshing {
                                ProgressView("요청 확인 중")
                            } else {
                                VStack(alignment: .leading, spacing: 2) {
                                    Text("대기 중인 요청이 없습니다.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    if let checkedAt = model.core.inbox.lastRefreshedAt {
                                        Text("마지막 확인 \(checkedAt.formatted(date: .omitted, time: .shortened))")
                                            .font(.caption2)
                                            .foregroundStyle(.tertiary)
                                    }
                                }
                            }
                        } else {
                            ForEach(model.core.inbox.items) { item in WatchApprovalCard(model: model, item: item) }
                        }
                    }

                    Section("CloudKit") {
                        Toggle(
                            model.cloudKitSyncEnabled ? "자동 동기화 켜짐" : "자동 동기화 꺼짐",
                            isOn: $model.cloudKitSyncEnabled
                        )
                        LabeledContent("등록 기기", value: registeredDevices)
                        LabeledContent("마지막 동기화 시각", value: lastSyncTime)
                        if case .failed(let reason) = model.core.sync.phase, model.cloudKitSyncEnabled {
                            Label(reason, systemImage: "exclamationmark.icloud").font(.caption2)
                        }
                        Button("지금 동기화") {
                            Task {
                                await model.sync(.userInitiated)
                                await model.refreshApprovals(trigger: .userInitiated)
                            }
                        }
                        .disabled(!model.cloudKitSyncEnabled || model.core.sync.phase == .syncing)
                    }

                    Section("연동 및 정책") {
                        Label(
                            model.companionReachable ? "iPhone 연결됨" : "iPhone 연결 대기",
                            systemImage: "iphone"
                        )
                        Toggle("고위험 승인 허용", isOn: $model.allowWatchHighRiskApprovals)
                        LabeledContent("알림", value: model.notificationStatusText).font(.caption2)
                        LabeledContent("푸시 등록", value: model.pushRegistration).font(.caption2)
                        LabeledContent("기기 ID", value: model.deviceIDPrefix).font(.caption2.monospaced())
                        LabeledContent(
                            "마지막 푸시",
                            value: model.lastPushAt?.formatted(date: .omitted, time: .shortened) ?? "없음"
                        ).font(.caption2)
                        Text("버전 v\(model.appVersionDisplay)").font(.caption2.monospaced())
                    }
                }
                .navigationTitle("RemoteSudo")
                .task { await model.start() }
                .onChange(of: scenePhase) { _, phase in
                    if phase == .active {
                        Task { await model.sync(.foreground) }
                        Task { await model.refreshNotificationStatus() }
                    }
                }
                .onChange(of: model.cloudKitSyncEnabled) { _, enabled in
                    if enabled {
                        Task { await model.sync(.foreground) }
                        Task { await model.refreshApprovals(trigger: .foreground) }
                    } else {
                        model.core.status.dismiss()
                    }
                }
                .onChange(of: model.core.inbox.items.map(\.id)) { _, _ in
                    model.removeFinishedDecisions()
                }
                .task(id: model.nextApprovalExpiry) {
                    if let deadline = model.nextApprovalExpiry { await model.expireApprovals(at: deadline) }
                }
                .task {
                    while !Task.isCancelled {
                        await model.refreshApprovals(trigger: .periodic)
                        do { try await Task.sleep(for: .seconds(4)) } catch { return }
                    }
                }
            }
        }
    }

    private var registeredDevices: String {
        guard let outcome = model.core.sync.lastOutcome, !outcome.skippedBecauseDisabled else { return "확인 전" }
        return "\(outcome.discoveredDevices.count + 1)대"
    }

    private var lastSyncTime: String {
        model.core.sync.lastCompletedAt?.formatted(date: .abbreviated, time: .shortened) ?? "기록 없음"
    }
}
