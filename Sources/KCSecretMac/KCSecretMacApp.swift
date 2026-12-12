import AppKit
import CoreGraphics
import CryptoKit
import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDesign
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import Observation
import SwiftUI

/// Mac composition root.
///
/// `AppCore` is the single owner of vault session/lock, CloudKit sync, the remote approval inbox, proxy auth and the
/// status feed. This model only owns what is Mac-specific: the daemon + IPC server, Swiftail, the login.keychain-db
/// bridge, passkeys, the local `ApprovalQueueController`, the floating approval panel and OS lock/sleep observers.
@MainActor
final class KCSecretMacAppModel: ObservableObject {
    private enum DefaultsKey {
        static let localMacDeviceID = "io.kc-secret.mac.device-id.v3"
    }

    // MARK: Mac-only presentation state

    @Published var isWaitingForRemoteUnlock: Bool = false
    /// Set by "+ 새 항목"; consumed by `VaultWorkspaceTab` once it is mounted and unlocked.
    @Published var pendingOpenNewComposer: Bool = false
    @Published var selectedWindowTab: Int = 0
    @Published private(set) var recentlyCopiedRecordID: UUID?
    @Published private(set) var protectedItemCount: Int = 0
    @Published private(set) var pendingApprovals: [PendingApprovalItem] = [] {
        didSet { updateApprovalPanel() }
    }
    @Published var auditEntries: [AuditEntry] = []
    @Published var passkeys: [PasskeyCredentialDescriptor] = []
    @Published var bridgedItems: [LoginKeychainBridgeEntry] = []
    @Published var pairedDevices: [DeviceKeyDescriptor] = []
    @Published var activeLeaseCount: Int = 0
    @Published var activeLeases: [CapabilityLeaseRecord] = []
    @Published var swiftailSnapshot: SwiftailNodeSnapshot = SwiftailNodeSnapshot()
    /// Live Tailscale / hostname / RFB / Screen Sharing facts for this Mac. `nil` until the first off-main inspection.
    @Published private(set) var localRemoteEndpoint: RemoteEndpointMetadata?
    @Published private(set) var isRefreshingLocalRemoteEndpoint: Bool = false
    @Published var pairingQRImage: CGImage?
    @Published var pairingLinkPreview: String?
    @Published var activePairingInvite: PairingInvitePayload?
    @Published var pairingSASCode: String?
    @Published var didCopyPairingLink: Bool = false
    @Published private(set) var pendingManualPeer: PendingManualPeer?

    // MARK: Core + Mac runtime

    let core: AppCore
    let vault: EncryptedVaultStore
    let passkeyStore: PasskeyCredentialStore
    let deviceKeyStore: DeviceKeyStore
    let identity: DeviceIdentity
    let loginBridgeStore: LoginKeychainBridgeStore
    let hybridOrchestrator: HybridApprovalOrchestrator
    let auditLog: AuditLogStore
    let swiftailProvider: SwiftailTransportProvider
    let approvalQueue: ApprovalQueueController
    let daemonService: DaemonService
    let ipcServer: UnixSocketIPCServer
    let clipboardManager: AutoClearingClipboardManager
    let approvalPanel = MacApprovalPanelController()

    var localDeviceID: UUID { identity.id }

    private let authRecorder: MacAuthMethodRecorder
    private let remoteEndpointCache: MacRemoteEndpointCache
    private var activePairingPrivateKey: Curve25519.KeyAgreement.PrivateKey?
    private let displayControl = MacDisplayControl()
    private var displayListener: SealedFrameListener<DisplayControl.Packet>?
    @Published private(set) var displayControlEnabled = false
    @Published private(set) var startingDisplayControl = false

    func setDisplayControl(_ enabled: Bool) async {
        guard enabled else { stopDisplayControl(); return }
        guard displayListener == nil else { return }
        startingDisplayControl = true
        defer { startingDisplayControl = false }
        let listener = SealedFrameListener<DisplayControl.Packet>(
            reusable: true, connectionTimeout: 6,
            open: { try JSONDecoder().decode(DisplayControl.Packet.self, from: $0) },
            handler: { [weak self] packet in
                await self?.displayReply(packet) ?? SealedFrameReply(false, finishes: false)
            }
        )
        displayListener = listener
        do {
            _ = try await listener.start(port: DisplayControl.port)
            guard displayListener === listener else { return }
            displayControlEnabled = true
        } catch {
            stopDisplayControl()
            setBanner(.error, "해상도 변경 요청을 받을 수 없습니다. 포트 \(DisplayControl.port)을 확인하세요.")
        }
    }

    private func displayReply(_ packet: DisplayControl.Packet) -> SealedFrameReply {
        guard displayControlEnabled,
              let request = try? packet.request(mac: localDeviceID, lookup: { id in
                  deviceKeyStore.list().first { $0.deviceID == id && id != localDeviceID }?.publicKeyX963
              }),
              let reply = try? DisplayControl.Packet(
                  DisplayControl.Reply(request, result: displayControl.handle(request)), signer: identity.signer
              ) else { return SealedFrameReply(false, finishes: false) }
        return SealedFrameReply(reply, finishes: false)
    }

    private func stopDisplayControl() {
        displayControlEnabled = false
        displayListener?.stop()
        displayListener = nil
        displayControl.stop()
    }

    private var pairingListener: PairingKeyListener?
    private var pairingExpiryTask: Task<Void, Never>?
    private let localHostName: String
    private var dismissedPanelRequestIDs: Set<UUID> = []
    private var lastPanelRequestIDs: Set<UUID> = []
    private var lastProcessedSyncCompletion: Date?
    private var lastSeenVaultModificationDate: Date?
    private var remoteUnlockTask: Task<Void, Never>?
    private var didPrepareForQuit = false
    private nonisolated(unsafe) var lockObservers: [NSObjectProtocol] = []
    private nonisolated(unsafe) var foregroundObserver: NSObjectProtocol?
    private nonisolated(unsafe) var periodicSyncTask: Task<Void, Never>?

    private static let foregroundSyncThrottle: TimeInterval = 5
    private static let periodicCheckInterval: TimeInterval = 60
    /// Even when `vault.v2.json` is unchanged, pull remote changes at least this often.
    private static let periodicPullInterval: TimeInterval = 300

    init() {
        // The Keychain copy survives bundle ID renames; per-bundle defaults alone produced a second Mac identity.
        let identityStore = SharedDeviceIdentityStore()
        let deviceID = identityStore.resolveDeviceID(
            migratingFrom: .standard,
            legacyKey: DefaultsKey.localMacDeviceID
        )
        let signingKey = Self.loadOrCreateSigningKey(in: identityStore)

        let settingsStore = MacDeviceSettingsStore()
        let loadedSettings = settingsStore.load()
        let hostName = Host.current().localizedName ?? "Mac"

        let keyring = KeychainMasterKeyringStore(
            accessGroup: KeychainMasterKeyringStore.resolveAccessGroup(),
            allowLocalOSSFallback: true
        )
        let vault = EncryptedVaultStore(keyringStore: keyring)
        let migratingStore = MigratingSecretStore.withDefaultLegacyFallback(primary: vault)
        let auditLog = AuditLogStore()
        let localAuth = SystemLocalAuthenticator()
        let swiftail = SwiftailTransportProvider()
        let deviceStore = DeviceKeyStore()
        let bridgeStore = LoginKeychainBridgeStore(
            allowlistFileURL: LoginKeychainBridgeStore.defaultAllowlistURL(),
            backend: SystemMacLoginKeychainBackend()
        )

        let selector = RelayTransportSelector(
            isCloudKitEnabled: loadedSettings.cloudKitSyncEnabled,
            cloudKitTransport: CloudKitPrivateDatabaseTransport()
        )
        let endpointCache = MacRemoteEndpointCache()
        let identity = DeviceIdentity(
            id: deviceID,
            name: hostName,
            deviceClass: .mac,
            signer: SoftwareDeviceKeyProvider(privateKey: signingKey),
            remoteEndpointProvider: { endpointCache.current }
        )
        let orchestrator = HybridApprovalOrchestrator(
            pairedDevices: { deviceStore.list().filter { $0.deviceID != deviceID } },
            requesterDeviceID: deviceID,
            pollInterval: 1.5,
            defaultTimeoutSeconds: 95,
            cloudKitRelayProvider: { selector.activeTransport() },
            onTrustedDeviceDiscovered: { device in
                if device.deviceID != deviceID { deviceStore.save(device) }
            }
        )

        let clipboard = AutoClearingClipboardManager(
            autoClearDelaySeconds: 30,
            writeAction: { value in
                DispatchQueue.main.async {
                    let pb = NSPasteboard.general
                    pb.clearContents()
                    pb.setString(value, forType: .string)
                }
            },
            clearAction: {
                DispatchQueue.main.async {
                    NSPasteboard.general.clearContents()
                }
            }
        )

        let recorder = MacAuthMethodRecorder()
        let remoteAuthSettingsBox = MacWeakBox<KCSecretMacAppModel>()
        let localOnlyAuthenticator = MacUserPresenceAuthenticator(
            local: localAuth,
            recorder: recorder,
            isScreenLocked: { KCSecretMacAppModel.isScreenLocked() },
            remoteApproval: nil
        )
        let core = AppCore(
            vault: vault,
            identity: identity,
            authenticator: MacUserPresenceAuthenticator(
                local: localAuth,
                recorder: recorder,
                isScreenLocked: { KCSecretMacAppModel.isScreenLocked() },
                remoteApproval: { reason in
                    let shouldUseRemote = await MainActor.run { () -> Bool in
                        guard let model = remoteAuthSettingsBox.object else { return false }
                        let ok = model.core.settings.cloudKitSyncEnabled
                            && model.core.settings.allowRemoteIOSUnlock
                            && orchestrator.isAvailable
                        if ok {
                            model.setBanner(.info, "iPhone Face ID 승인을 요청했습니다: \(reason)")
                        }
                        return ok
                    }
                    guard shouldUseRemote else {
                        return .unavailable("Remote iPhone approval unavailable.")
                    }
                    let actionKind: ApprovalActionKind = reason.contains("보기") || reason.contains("표시")
                        ? .revealSecret
                        : .clipboardCopy
                    let req = ApprovalRequest(
                        keys: [reason],
                        action: actionKind.rawValue,
                        reason: reason,
                        commandSummary: reason,
                        callerProcess: "KCSecretMac",
                        requiredAuthLevel: .strict,
                        allowRemoteUnlock: true,
                        preferRemoteUnlock: true,
                        requesterDeviceID: deviceID,
                        allowWatchHighRiskApprovals: false
                    )
                    return try await orchestrator.requestApprovalAsync(req).decision
                }
            ),
            approvalAuthenticator: localOnlyAuthenticator,
            clipboard: MacSecretClipboard(manager: clipboard),
            settingsStore: settingsStore,
            transportSelector: selector,
            onBeforeSync: { _ = try? vault.rewrapLegacyMasterKeyRecordsIfNeeded() },
            requestProxyApproval: { request in try await orchestrator.requestApprovalAsync(request).decision }
        )

        self.core = core
        self.vault = vault
        self.passkeyStore = PasskeyCredentialStore()
        self.deviceKeyStore = deviceStore
        self.identity = identity
        self.loginBridgeStore = bridgeStore
        self.hybridOrchestrator = orchestrator
        self.auditLog = auditLog
        self.swiftailProvider = swiftail
        self.clipboardManager = clipboard
        self.authRecorder = recorder
        self.remoteEndpointCache = endpointCache
        self.localHostName = hostName

        let queue = ApprovalQueueController(localAuthenticator: localAuth, timeoutSeconds: 95)
        self.approvalQueue = queue

        let modelBox = MacWeakBox<KCSecretMacAppModel>()
        let permanentLeaseStore = EncryptedPermanentLeaseStore(
            keyProvider: KeychainPermanentLeaseKeyProvider(
                accessGroup: KeychainMasterKeyringStore.resolveAccessGroup()
            )
        )
        let leaseRegistry = CapabilityLeaseRegistry(persistence: permanentLeaseStore)
        let daemon = DaemonService(
            store: migratingStore,
            auditLog: auditLog,
            localAuthenticator: localAuth,
            remoteChannel: orchestrator,
            swiftailProvider: swiftail,
            interactiveApproval: queue,
            interactiveSecretEntry: NativeGUIEntryAdapter(),
            leaseRegistry: leaseRegistry,
            loginBridgeStore: bridgeStore,
            masterKeyringStore: keyring,
            settings: MacDeviceSettingsStore.remoteSecuritySettings(from: loadedSettings),
            initiallyUnlocked: false,
            onVaultDidMutate: {
                // Daemon/CLI vault mutations: reload the visible list and request a coalesced sync through the core.
                Task { @MainActor in modelBox.object?.handleDaemonVaultMutation() }
            },
            onLeaseDidMutate: {
                Task { @MainActor in modelBox.object?.refreshLeases() }
            }
        )
        self.daemonService = daemon
        self.ipcServer = UnixSocketIPCServer(onClientDisconnect: { daemon.handleClientDisconnect($0) }) { request, peer in
            daemon.handle(request, peer: peer)
        }
        modelBox.object = self
        remoteAuthSettingsBox.object = self

        // One owner for the daemon lock flag: it follows `core.vault.lockState`, never a parallel boolean.
        core.vault.onLockStateChanged = { [weak self] unlocked in
            self?.vaultLockStateDidChange(unlocked: unlocked)
        }

        queue.setQueueObserver { [weak self] items in
            Task { @MainActor [weak self] in
                self?.pendingApprovals = items
            }
        }

        swiftail.setSnapshotObserver { [weak self] snapshot in
            Task { @MainActor [weak self] in
                guard let self else { return }
                let previous = self.swiftailSnapshot
                self.swiftailSnapshot = snapshot
                if previous.state != snapshot.state || previous.fqdn != snapshot.fqdn {
                    await self.refreshLocalRemoteEndpoint()
                }
            }
        }

        installSystemObservers()

        startIPCServer()
        refresh()
        Task { [weak self] in await self?.refreshLocalRemoteEndpoint() }
        observeCore()
        if loadedSettings.cloudKitSyncEnabled {
            registerCloudKitSubscriptions()
            refreshRemoteRelayRequests(silent: true)
            requestSync(.launch)
        } else {
            Task.detached { [vault] in
                _ = try? vault.rewrapLegacyMasterKeyRecordsIfNeeded()
            }
        }
        startPeriodicSyncFallback()
    }

    deinit {
        periodicSyncTask?.cancel()
        for obs in lockObservers {
            NSWorkspace.shared.notificationCenter.removeObserver(obs)
            DistributedNotificationCenter.default().removeObserver(obs)
        }
        if let foregroundObserver {
            NotificationCenter.default.removeObserver(foregroundObserver)
        }
    }

    // MARK: - Derived state (all read from core)

    var isUnlocked: Bool { core.vault.isUnlocked }
    var isUnlocking: Bool { core.vault.lockState == .unlocking }
    var cloudKitSyncEnabled: Bool { core.settings.cloudKitSyncEnabled }
    var statusBanner: MacStatusBannerMessage? { core.status.current.map(MacStatusBannerMessage.init) }
    var pendingApprovalCount: Int { pendingApprovals.count + core.inbox.items.count }

    var searchText: String {
        get { core.vault.query.text }
        set { core.vault.query.text = newValue }
    }

    var cloudKitStatus: MacCloudKitStatusSummary {
        MacCloudKitStatusSummary(
            autoSyncEnabled: core.settings.cloudKitSyncEnabled,
            deviceCount: pairedDevices.count,
            lastSuccessAt: core.sync.lastCompletedAt,
            phase: core.sync.phase
        )
    }

    var isRequestingProxyAuth: Bool {
        if case .waiting = core.proxyAuth.state { return true }
        return false
    }

    var proxyAuthStatusText: String? {
        switch core.proxyAuth.state {
        case .idle: return nil
        case .waiting: return "응답 대기 중"
        case .approved(let deviceName): return "'\(deviceName)'에서 대리인증 완료"
        case .denied(let reason): return reason
        case .timedOut: return "대리인증 요청 시간이 초과되었습니다."
        case .failed(let message): return "대리인증 요청 실패: \(message)"
        }
    }

    func setBanner(_ kind: MacStatusBannerKind, _ text: String) {
        core.status.post(kind.statusKind, text)
    }

    func dismissBanner() {
        core.status.dismiss()
    }

    /// True while the Mac login screen is showing (screen locked).
    nonisolated static func isScreenLocked() -> Bool {
        guard let dict = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
        return (dict["CGSSessionScreenIsLocked"] as? Bool) ?? false
    }

    // MARK: - Core observation

    /// Re-arming observation of the core pieces the Mac runtime must react to (sync completion, inbox changes).
    private func observeCore() {
        withObservationTracking {
            _ = core.sync.lastCompletedAt
            _ = core.sync.lastOutcome
            _ = core.inbox.items
        } onChange: { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.coreDidChange()
                self.observeCore()
            }
        }
    }

    private func coreDidChange() {
        if let completed = core.sync.lastCompletedAt, completed != lastProcessedSyncCompletion {
            lastProcessedSyncCompletion = completed
            // The daemon's approval orchestrator verifies against `deviceKeyStore`; keep it fed from CloudKit discovery.
            if let outcome = core.sync.lastOutcome, !outcome.skippedBecauseDisabled {
                applyDiscoveredDevices(outcome.discoveredDevices.filter { $0.deviceID != localDeviceID })
            }
            refresh(reloadVault: false)
        }
        updateApprovalPanel()
    }

    private func vaultLockStateDidChange(unlocked: Bool) {
        daemonService.setUnlocked(unlocked)
        if !unlocked {
            recentlyCopiedRecordID = nil
        }
        refreshProtectedItemCount()
    }

    private func installSystemObservers() {
        // Immediately zeroize cached Master Keys and revoke active Capability Leases when the Mac locks or sleeps.
        let wsObs = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.screensDidSleepNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in self?.lock() }
        }
        let resignObs = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.sessionDidResignActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in self?.lock() }
        }
        let distObs = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsLocked"), object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                // Revoke UI automation leases first and explicitly; the existing vault lock below is unchanged.
                self?.daemonService.revokeUIAppLeases(reason: "Mac screen locked")
                self?.lock()
                self?.approvalPanel.close()
            }
        }
        let unlockObs = DistributedNotificationCenter.default().addObserver(
            forName: Notification.Name("com.apple.screenIsUnlocked"), object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.core.settings.cloudKitSyncEnabled else { return }
                self.refreshRemoteRelayRequests(silent: true)
            }
        }
        self.lockObservers = [wsObs, resignObs, distObs, unlockObs]

        self.foregroundObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in self?.syncOnForegroundIfNeeded() }
        }
    }

    // MARK: - Sync triggers (single-flight coalescing lives in `core.sync`)

    /// Requests a background sync through the core. No-op while auto-sync is off.
    func requestSync(_ trigger: SyncTrigger) {
        guard core.settings.cloudKitSyncEnabled else { return }
        // Captured before the sync runs, so a CLI write that lands mid-sync still differs from this value.
        lastSeenVaultModificationDate = currentVaultModificationDate()
        Task { [weak self, core] in
            // The first publish must carry live endpoint metadata, so seed the cache before the sync reads it.
            if let self, self.remoteEndpointCache.current == nil {
                await self.refreshLocalRemoteEndpoint(resync: false)
            }
            _ = try? await core.sync.request(trigger)
        }
    }

    /// User-initiated sync: reports the truthful outcome, including "not synced because auto-sync is off".
    func syncNow() {
        guard core.settings.cloudKitSyncEnabled else {
            core.status.post(.info, "자동 동기화가 꺼져 있어 CloudKit과 동기화하지 않았습니다.")
            return
        }
        lastSeenVaultModificationDate = currentVaultModificationDate()
        Task { [core] in
            guard let outcome = try? await core.sync.request(.userInitiated), !outcome.skippedBecauseDisabled else {
                return // Failures are posted by `SyncService`; a skipped sync must not claim success.
            }
            core.status.post(
                .success,
                "CloudKit E2EE 동기화 완료 (업로드 \(outcome.uploadedCount) · 수신 \(outcome.receivedCount) · 다른 기기 \(outcome.discoveredDevices.count)대 확인)"
            )
        }
    }

    func handleDaemonVaultMutation() {
        if core.vault.isUnlocked { core.vault.reload() }
        refreshProtectedItemCount()
        requestSync(.localWrite)
    }

    private func registerCloudKitSubscriptions() {
        guard let relay = core.transportSelector.cloudKitTransport else { return }
        Task.detached {
            do {
                try relay.registerSilentSubscriptions()
            } catch {
                fputs("[RemoteSudo] CloudKit registerSilentSubscriptions failed: \(error.localizedDescription)\n", stderr)
            }
        }
    }

    private func syncOnForegroundIfNeeded() {
        guard core.settings.cloudKitSyncEnabled else { return }
        if let last = core.sync.lastCompletedAt, Date().timeIntervalSince(last) < Self.foregroundSyncThrottle { return }
        requestSync(.foreground)
    }

    private func currentVaultModificationDate() -> Date? {
        let attrs = try? FileManager.default.attributesOfItem(atPath: vault.vaultURL.path)
        return attrs?[.modificationDate] as? Date
    }

    /// Every 60 s: sync when `vault.v2.json` changed since the last sync (standalone CLI writes)
    /// or when the last sync is older than `periodicPullInterval` (missed push).
    private func startPeriodicSyncFallback() {
        periodicSyncTask?.cancel()
        periodicSyncTask = Task { @MainActor [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(Self.periodicCheckInterval))
                guard !Task.isCancelled, let self else { return }
                // Tailscale.app or Screen Sharing can change without any event this app observes;
                // a changed endpoint triggers a sync that republishes the device descriptor.
                await self.refreshLocalRemoteEndpoint()
                guard self.core.settings.cloudKitSyncEnabled else { continue }
                self.refreshRemoteRelayRequests(silent: true)
                guard self.core.sync.phase != .syncing else { continue }
                let changed = self.currentVaultModificationDate() != self.lastSeenVaultModificationDate
                let stale = self.core.sync.lastCompletedAt
                    .map { Date().timeIntervalSince($0) >= Self.periodicPullInterval } ?? true
                if changed || stale {
                    self.requestSync(.periodic)
                }
            }
        }
    }

    // MARK: - Refresh

    func startIPCServer() {
        do {
            try ipcServer.start()
        } catch {
            setBanner(.error, "로컬 연결 서버를 시작하지 못했습니다: \(error.localizedDescription)")
        }
    }

    func refresh(reloadVault: Bool = true) {
        if reloadVault, core.vault.isUnlocked { core.vault.reload() }
        refreshProtectedItemCount()
        passkeys = passkeyStore.list()
        bridgedItems = loginBridgeStore.list()
        pairedDevices = deviceKeyStore.list().filter { $0.deviceID != localDeviceID }
        refreshLeases()
        auditEntries = auditLog.recentEntries(limit: 100)
        pendingApprovals = approvalQueue.pendingItems()
        swiftailSnapshot = swiftailProvider.currentSnapshot()
    }

    /// Metadata count shown while the vault is locked (`core.vault.records` is empty then).
    private func refreshProtectedItemCount() {
        protectedItemCount = core.vault.isUnlocked ? core.vault.records.count : ((try? vault.listRecords().count) ?? 0)
    }

    func deletePasskey(_ descriptor: PasskeyCredentialDescriptor) {
        _ = passkeyStore.delete(credentialID: descriptor.credentialID)
        setBanner(.info, "'\(descriptor.label)' 패스키를 삭제했습니다.")
        refresh()
    }

    // MARK: - Lock / unlock (via core.vault)

    func unlock() {
        guard core.vault.lockState == .locked else { return }
        authRecorder.markPreferLocalNext()
        Task {
            do {
                try await core.vault.unlock(reason: "RemoteSudo 보관함 잠금 해제")
                core.status.dismiss()
                refresh(reloadVault: false)
            } catch {
                reportFailure("잠금 해제에 실패했습니다", error)
            }
        }
    }

    /// Unlocks solely via an iPhone Face ID signature. `core.vault.lockGeneration` rejects a late response
    /// if the user locked again while the request was pending.
    func unlockWithRemoteIOS() {
        guard core.vault.lockState == .locked, !isWaitingForRemoteUnlock else { return }
        guard core.settings.cloudKitSyncEnabled else {
            setBanner(.error, "자동 동기화가 꺼져 있어 iPhone 잠금 해제를 요청할 수 없습니다. 기기 및 원격 제어에서 켜 주세요.")
            return
        }
        guard hybridOrchestrator.isAvailable else {
            setBanner(.error, "등록된 iPhone 신뢰 기기가 없습니다. 먼저 iPhone에서 CloudKit 동기화를 실행해 주세요.")
            return
        }
        isWaitingForRemoteUnlock = true
        setBanner(.info, "iPhone으로 Face ID 잠금 해제 푸시를 보냈습니다. iPhone에서 승인해 주세요.")
        let orchestrator = hybridOrchestrator
        let requesterID = localDeviceID
        remoteUnlockTask = Task { [weak self] in
            guard let self else { return }
            var lastDecision: ApprovalDecision?
            do {
                try await core.vault.unlockRemotely {
                    let request = ApprovalRequest(
                        keys: ["RemoteSudo"],
                        action: ApprovalActionKind.unlockMacVault.rawValue,
                        reason: "Mac 보관함 잠금 해제 (iPhone Face ID)",
                        commandSummary: "RemoteSudo 보관함 열기",
                        callerProcess: "KCSecretMac",
                        requiredAuthLevel: .standard,
                        allowRemoteUnlock: true,
                        preferRemoteUnlock: true,
                        requesterDeviceID: requesterID,
                        allowWatchHighRiskApprovals: false
                    )
                    let decision = try await orchestrator.requestApprovalAsync(request).decision
                    lastDecision = decision
                    return decision
                }
                setBanner(.success, "iPhone Face ID 인증으로 Mac 보관함 잠금을 해제했습니다.")
                refresh(reloadVault: false)
            } catch is CancellationError {
                setBanner(.info, "iPhone 잠금 해제 요청을 취소했습니다.")
            } catch {
                switch lastDecision {
                case .denied(let reason)?:
                    setBanner(.error, "iPhone에서 잠금 해제가 거절되었습니다: \(reason ?? "사용자 취소")")
                case .timedOut?:
                    setBanner(.error, "iPhone Face ID 승인 대기 시간이 초과되었습니다.")
                case .unavailable(let reason)?:
                    setBanner(.error, "원격 잠금 해제 불가: \(reason)")
                default:
                    setBanner(.error, "원격 잠금 해제 오류: \(error.localizedDescription)")
                }
            }
            isWaitingForRemoteUnlock = false
            remoteUnlockTask = nil
        }
    }

    func cancelRemoteUnlock() {
        remoteUnlockTask?.cancel()
    }

    func lock() {
        core.vault.lock()
    }

    // MARK: - Vault operations (UUID-exact, via core.vault)

    /// Saves through `core.vault`. Throws so the composer can keep its input and show the error inline.
    @discardableResult
    func saveSecret(_ draft: SecretDraft, preservingID: UUID?) throws -> SecretRecordMetadata {
        let saved = try core.vault.save(draft, preservingID: preservingID)
        auditLog.record(AuditEntry(
            action: preservingID == nil ? "vault_save" : "vault_update",
            keys: [saved.envKey ?? saved.title],
            callerProcess: "KCSecretMac",
            outcome: .saved
        ))
        lastSeenVaultModificationDate = currentVaultModificationDate()
        auditEntries = auditLog.recentEntries(limit: 100)
        protectedItemCount = core.vault.records.count
        let verb = preservingID == nil ? "저장했습니다" : "수정했습니다"
        let syncNote = core.settings.cloudKitSyncEnabled ? " (CloudKit 동기화 요청됨)" : ""
        setBanner(.success, "'\(saved.title)' 항목을 \(verb).\(syncNote)")
        return saved
    }

    func deleteRecord(_ record: SecretRecordMetadata) {
        do {
            guard try core.vault.delete(id: record.id) else {
                setBanner(.error, "'\(record.title)' 항목을 찾지 못했습니다. 이미 삭제되었거나 다른 기기에서 변경되었을 수 있습니다.")
                return
            }
            auditLog.record(AuditEntry(
                action: "vault_delete",
                keys: [record.primaryLookupName],
                callerProcess: "KCSecretMac",
                outcome: .deleted
            ))
            lastSeenVaultModificationDate = currentVaultModificationDate()
            auditEntries = auditLog.recentEntries(limit: 100)
            protectedItemCount = core.vault.records.count
            setBanner(.info, "'\(record.title)' 항목을 삭제했습니다.")
        } catch {
            reportFailure("삭제하지 못했습니다", error)
        }
    }

    func copySecret(_ record: SecretRecordMetadata) {
        Task {
            authRecorder.reset()
            do {
                try await core.vault.copy(id: record.id)
                auditLog.record(AuditEntry(
                    action: "clipboard_copy",
                    keys: [record.primaryLookupName],
                    callerProcess: "KCSecretMac",
                    outcome: .copied,
                    authMethod: authRecorder.last ?? .cachedSession
                ))
                auditEntries = auditLog.recentEntries(limit: 100)
                recentlyCopiedRecordID = record.id
                setBanner(.success, "'\(record.title)' 복사됨 · 30초 후 클립보드 자동 삭제")
                try? await Task.sleep(for: .seconds(3))
                if recentlyCopiedRecordID == record.id { recentlyCopiedRecordID = nil }
            } catch {
                reportFailure("복사하지 못했습니다", error)
            }
        }
    }

    func revealSecret(for record: SecretRecordMetadata) async -> String? {
        do {
            return try await core.vault.reveal(id: record.id)
        } catch {
            reportFailure("값을 불러오지 못했습니다", error)
            return nil
        }
    }

    private func reportFailure(_ prefix: String, _ error: Error) {
        if error is CancellationError || (error as? MacAuthError)?.isCancellation == true {
            setBanner(.info, "\(prefix): 인증이 취소되었습니다.")
        } else {
            setBanner(.error, "\(prefix): \(error.localizedDescription)")
        }
    }

    // MARK: - Approval panel + local approvals

    func presentPendingApprovalPanelIfNeeded() {
        approvalPanel.show(model: self)
    }

    fileprivate func dismissPendingApprovalPanel() {
        dismissedPanelRequestIDs = activePanelRequestIDs
    }

    private var activePanelRequestIDs: Set<UUID> {
        Set(pendingApprovals.map(\.id)).union(core.inbox.items.map(\.id))
    }

    private func updateApprovalPanel() {
        let activeIDs = activePanelRequestIDs
        let previousIDs = lastPanelRequestIDs
        lastPanelRequestIDs = activeIDs
        dismissedPanelRequestIDs.formIntersection(activeIDs)
        let hasNewRequest = activeIDs.contains { !previousIDs.contains($0) && !dismissedPanelRequestIDs.contains($0) }
        if activeIDs.isEmpty || Self.isScreenLocked() {
            approvalPanel.close()
        } else if hasNewRequest {
            approvalPanel.show(model: self)
        }
    }

    func resolveApproval(_ item: PendingApprovalItem, action: ApprovalCardAction) {
        Task.detached { [approvalQueue] in
            _ = approvalQueue.resolve(requestID: item.id, action: action)
            await MainActor.run {
                self.refresh(reloadVault: false)
            }
        }
    }

    func resolveApprovalWithSecret(_ item: PendingApprovalItem, secret: String) {
        let initialPayload = Data(secret.utf8)
        Task.detached { [approvalQueue, initialPayload] in
            var localBytes = initialPayload
            defer { MemoryZeroizer.zeroize(&localBytes) }
            _ = approvalQueue.resolveWithSecret(requestID: item.id, secretBytes: &localBytes)
            await MainActor.run {
                self.refresh(reloadVault: false)
            }
        }
    }

    // MARK: - Settings (core.settings is the single source)

    func settingBinding(_ keyPath: WritableKeyPath<DeviceSettings, Bool>) -> Binding<Bool> {
        Binding(
            get: { self.core.settings[keyPath: keyPath] },
            set: { newValue in
                var next = self.core.settings
                next[keyPath: keyPath] = newValue
                self.applySettings(next)
            }
        )
    }

    private func applySettings(_ next: DeviceSettings) {
        let previous = core.settings
        guard next != previous else { return }
        core.settings = next
        daemonService.updateSettings(MacDeviceSettingsStore.remoteSecuritySettings(from: next))
        if next.cloudKitSyncEnabled && !previous.cloudKitSyncEnabled {
            registerCloudKitSubscriptions()
            refreshRemoteRelayRequests(silent: true)
            requestSync(.launch)
        } else if !next.cloudKitSyncEnabled && previous.cloudKitSyncEnabled {
            core.inbox.receive([])
            core.proxyAuth.cancel()
            setBanner(.info, "CloudKit 자동 동기화를 껐습니다. 이 Mac은 더 이상 동기화·원격 승인을 요청하지 않습니다.")
        }
    }

    func refreshLeases() {
        let live = daemonService.leaseRegistry.activeLeases()
        activeLeases = live
        activeLeaseCount = live.count
    }

    func revokeLease(_ leaseID: UUID) {
        do {
            _ = try daemonService.leaseRegistry.revokeLease(leaseID: leaseID, callerDigest: nil, reason: "owner_manual_revoke")
            refresh(reloadVault: false)
            setBanner(.info, "Capability Lease(\(leaseID.uuidString.prefix(8)))를 즉시 폐기했습니다.")
        } catch {
            setBanner(.error, "리스 폐기 실패: \(error.localizedDescription)")
        }
    }

    func revokeAllLeases() {
        daemonService.leaseRegistry.revokeAll(reason: "owner_manual_revoke_all", includePermanent: true)
        refresh(reloadVault: false)
        setBanner(.info, "모든 활성 Capability Lease(영구 리스 포함)를 즉시 폐기했습니다.")
    }

    // MARK: - login.keychain-db bridge / devices

    func enrollBridgeItem(vaultKeyName: String, service: String, account: String, itemClass: String) {
        guard isUnlocked else {
            setBanner(.error, "보관함 잠금을 먼저 해제하세요.")
            return
        }
        do {
            _ = try loginBridgeStore.enroll(
                vaultKeyName: vaultKeyName,
                service: service,
                account: account,
                itemClass: itemClass,
                vaultStore: vault,
                isUnlocked: true
            )
            refresh()
            setBanner(.success, "macOS 로그인 키체인 '\(service)' 항목을 브리지 허용 목록에 추가했습니다.")
        } catch {
            setBanner(.error, "키체인 브리지 등록 실패: \(error.localizedDescription)")
        }
    }

    func syncBridgeDrift() {
        do {
            let res = try loginBridgeStore.detectAndSyncDrift(vaultStore: vault, isUnlocked: isUnlocked)
            refresh()
            setBanner(.success, "키체인 변경 검사 완료 (감지 \(res.driftCount)건, 동기화 \(res.syncedCount)건).")
        } catch {
            setBanner(.error, "브리지 동기화 실패: \(error.localizedDescription)")
        }
    }

    func removeBridgeItem(_ entry: LoginKeychainBridgeEntry) {
        do {
            try loginBridgeStore.remove(vaultKeyName: entry.vaultKeyName)
            refresh()
            setBanner(.info, "'\(entry.vaultKeyName)' 브리지 연결을 해제했습니다.")
        } catch {
            setBanner(.error, "해제 실패: \(error.localizedDescription)")
        }
    }

    /// Persisted P-256 key so the published public key stays stable across launches.
    private static func loadOrCreateSigningKey(in store: SharedDeviceIdentityStore) -> P256.Signing.PrivateKey {
        if let raw = store.loadSigningKeyRaw(), let key = try? P256.Signing.PrivateKey(rawRepresentation: raw) {
            return key
        }
        let key = P256.Signing.PrivateKey()
        store.saveSigningKeyRaw(key.rawRepresentation)
        return key
    }

    /// Removes the device locally and from CloudKit; local-only removal came back on the next sync.
    func removePairedDevice(_ device: DeviceKeyDescriptor) {
        _ = deviceKeyStore.delete(deviceID: device.deviceID)
        forgetCloudKitDeviceID(device.deviceID)
        refresh(reloadVault: false)
        guard let transport = core.transportSelector.activeTransport() else {
            setBanner(.info, "'\(device.deviceName)' 기기를 이 Mac에서 해제했습니다. iCloud 동기화가 꺼져 있어 다른 기기 목록에는 남아 있습니다.")
            return
        }
        Task { [weak self] in
            guard let self else { return }
            do {
                try await core.trustedDirectory.removeDevice(device.deviceID, via: transport)
                setBanner(.info, "'\(device.deviceName)' 기기를 신뢰 기기 목록과 iCloud에서 삭제했습니다.")
            } catch {
                setBanner(.error, "'\(device.deviceName)' 기기를 iCloud에서 삭제하지 못했습니다. 다음 동기화 때 다시 나타날 수 있습니다. \(error.localizedDescription)")
            }
        }
    }

    // MARK: CloudKit device pruning

    private static let cloudKitDeviceIDsKey = "io.kc-secret.mac.cloudkit-device-ids.v1"

    /// IDs last seen in CloudKit. Only these are pruned when they vanish, so manual QR pairings stay.
    private var cloudKitDeviceIDs: Set<UUID> {
        get {
            Set((UserDefaults.standard.stringArray(forKey: Self.cloudKitDeviceIDsKey) ?? []).compactMap(UUID.init(uuidString:)))
        }
        set {
            UserDefaults.standard.set(newValue.map(\.uuidString).sorted(), forKey: Self.cloudKitDeviceIDsKey)
        }
    }

    private func forgetCloudKitDeviceID(_ id: UUID) {
        cloudKitDeviceIDs.remove(id)
    }

    /// Mirrors a complete CloudKit device list into `deviceKeyStore`, dropping devices deleted elsewhere.
    private func applyDiscoveredDevices(_ devices: [DeviceKeyDescriptor]) {
        let current = Set(devices.map(\.deviceID))
        for staleID in cloudKitDeviceIDs.subtracting(current) {
            deviceKeyStore.delete(deviceID: staleID)
        }
        for device in devices { deviceKeyStore.save(device) }
        cloudKitDeviceIDs = current
    }

    // MARK: - Remote approvals (core.inbox) and proxy auth (core.proxyAuth)

    /// Refreshes the remote inbox. The Mac's own device key is published at most once per session
    /// (`core.trustedDirectory` policy), never on every 60 s tick.
    func refreshRemoteRelayRequests(silent: Bool = false) {
        guard core.settings.cloudKitSyncEnabled else {
            if !silent { setBanner(.info, "자동 동기화가 꺼져 있어 교차 기기 요청을 확인하지 않았습니다.") }
            return
        }
        Task { [weak self] in
            guard let self else { return }
            do {
                var discoveredCount = 0
                if let transport = core.transportSelector.activeTransport() {
                    if let descriptor = try? identity.descriptor() {
                        _ = try? await core.trustedDirectory.publishSelfIfNeeded(descriptor, via: transport)
                    }
                    let devices = try await core.trustedDirectory.discoverRemoteDevices(
                        excluding: localDeviceID, via: transport
                    )
                    applyDiscoveredDevices(devices)
                    discoveredCount = devices.count
                    pairedDevices = deviceKeyStore.list().filter { $0.deviceID != localDeviceID }
                }
                try await core.inbox.refresh()
                if !silent {
                    setBanner(
                        .info,
                        "교차 기기 대기 요청 \(core.inbox.items.count)건을 확인했습니다 (CloudKit 기기 \(discoveredCount)대 확인)."
                    )
                }
            } catch {
                if !silent { setBanner(.error, "교차 기기 요청 확인 실패: \(error.localizedDescription)") }
            }
        }
    }

    func respondToRemoteRequest(_ item: InboxItem, approve: Bool) {
        Task { await core.inbox.respond(id: item.id, action: approve ? .approve : .deny) }
    }

    func respondToRemoteRequestWithSecret(_ item: InboxItem, secret: String) {
        Task { await core.inbox.respond(id: item.id, action: .submitSecret, secret: secret) }
    }

    func requestProxyAuthFromOtherDevice(reason: String) {
        guard !isRequestingProxyAuth else { return }
        guard core.settings.cloudKitSyncEnabled, hybridOrchestrator.isAvailable else {
            setBanner(.error, "CloudKit 자동 동기화가 켜져 있고 신뢰 기기가 등록되어 있어야 합니다.")
            return
        }
        Task {
            let state = await core.proxyAuth.request(
                domain: localHostName, reason: reason, callerProcess: "KCSecretMac"
            )
            switch state {
            case .approved(let deviceName): setBanner(.success, "'\(deviceName)'에서 대리인증 완료")
            case .denied: setBanner(.info, "다른 기기에서 대리인증 요청을 거절했습니다.")
            case .timedOut: setBanner(.info, "대리인증 요청 시간이 초과되었습니다.")
            case .failed(let message): setBanner(.error, "대리인증 요청 실패: \(message)")
            case .idle, .waiting: break
            }
        }
    }

    func cancelProxyAuthRequest() {
        guard isRequestingProxyAuth else { return }
        core.proxyAuth.cancel()
        setBanner(.info, "대리인증 요청을 취소했습니다.")
    }

    // MARK: - Remote-control readiness (this Mac)

    /// Inspects Tailscale addresses, hostname, user and the local RFB listener off the MainActor, then publishes the
    /// result to the UI and to the CloudKit trusted-device descriptor provider.
    func refreshLocalRemoteEndpoint(resync: Bool = true) async {
        guard !isRefreshingLocalRemoteEndpoint else { return }
        isRefreshingLocalRemoteEndpoint = true
        defer { isRefreshingLocalRemoteEndpoint = false }

        let fqdn = swiftailSnapshot.fqdn
        let inspected = await Task.detached(priority: .utility) {
            MacRemoteEndpointInspector.inspect(swiftailFQDN: fqdn)
        }.value

        let previous = remoteEndpointCache.current
        remoteEndpointCache.store(inspected)
        localRemoteEndpoint = inspected

        if resync, let previous, !previous.isEquivalentIgnoringTimestamp(to: inspected) {
            requestSync(.localWrite)
        }
    }

    /// Opens System Settings › General › Sharing; falls back to the legacy Sharing pane, then System Settings itself.
    func openScreenSharingSettings() {
        let candidates = [
            "x-apple.systempreferences:com.apple.Sharing-Settings.extension",
            "x-apple.systempreferences:com.apple.preference.sharing",
        ]
        for candidate in candidates {
            if let url = URL(string: candidate), NSWorkspace.shared.open(url) { return }
        }
        NSWorkspace.shared.open(URL(fileURLWithPath: "/System/Applications/System Settings.app"))
    }

    /// Copies non-secret connection facts (IP, host, port, user). Never used for vault values.
    func copyEndpointValue(_ value: String, label: String) {
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(value, forType: .string)
        setBanner(.success, "\(label)을(를) 복사했습니다.")
    }

    // MARK: - Swiftail / manual pairing

    func toggleSwiftail() {
        if swiftailSnapshot.state == .stopped || swiftailSnapshot.state == .failed {
            do {
                try swiftailProvider.start()
                setBanner(.info, "원격 연결을 시작하고 있습니다...")
            } catch {
                setBanner(.error, "원격 연결을 시작하지 못했습니다: \(error.localizedDescription)")
            }
        } else {
            swiftailProvider.stop()
            setBanner(.info, "원격 연결을 중지했습니다.")
        }
    }

    func generatePairingInvite() {
        Task { [weak self] in
            // Attach fresh endpoint metadata so the scanning device can add a one-tap remote-control Mac.
            await self?.refreshLocalRemoteEndpoint(resync: false)
            await self?.buildPairingInvite()
        }
    }

    /// True while the invite's key listener is open, so the scanning device can return its key automatically.
    var isAwaitingPairingKey: Bool {
        pairingListener != nil && pendingManualPeer == nil && activePairingInvite?.isExpired() == false
    }

    private func buildPairingInvite() async {
        stopPairingListener()
        let dnsName = swiftailSnapshot.fqdn ?? swiftailProvider.configuration.hostname
        let keyPair = E2EEChannelCrypto.generateKeyPair()
        let pairingID = UUID()

        // Opens only for this invite; the scanning iPhone/iPad sends its P-256 key here so both screens show the code.
        let listener = PairingKeyListener(pairingID: pairingID, privateKey: keyPair) { [weak self] submission in
            guard let self else { return PairingKeyReceipt(accepted: false, message: "Mac 앱이 종료되었습니다.") }
            return await self.receivePairingSubmission(submission)
        }
        let port = try? await listener.start()
        if port != nil { pairingListener = listener }

        let invite = PairingInvitePayload(
            pairingID: pairingID,
            hostDisplayName: localHostName,
            hostDNSName: dnsName,
            hostE2EEPublicKey: keyPair.publicKey.rawRepresentation,
            remoteEndpoint: localRemoteEndpoint,
            pairingPort: port
        )
        do {
            let link = try PairingInviteCodec.encode(invite)
            activePairingPrivateKey = keyPair
            activePairingInvite = invite
            pairingLinkPreview = link
            pendingManualPeer = nil
            pairingSASCode = port == nil ? "공개 키 입력 대기" : "iPhone 스캔 대기 중"
            pairingQRImage = PairingQRCodeRenderer.render(text: link, pixelSize: 512, quietZoneModules: 4)
            didCopyPairingLink = false
            schedulePairingExpiry(for: invite)
            setBanner(
                .success,
                port == nil
                    ? "QR을 만들었지만 자동 전달 포트를 열지 못했습니다. iPhone 공개 키를 아래에 붙여넣으세요."
                    : "새 연결 QR을 만들었습니다. 5분 안에 iPhone이나 iPad에서 스캔하세요."
            )
        } catch {
            stopPairingListener()
            setBanner(.error, "연결 초대 생성 실패: \(error.localizedDescription)")
        }
    }

    /// Called by `PairingKeyListener` with a decrypted submission. Nothing is stored until the user confirms the code.
    private func receivePairingSubmission(_ submission: PairingKeySubmission) -> PairingKeyReceipt {
        guard let invite = activePairingInvite, invite.pairingID == submission.pairingID, !invite.isExpired() else {
            return PairingKeyReceipt(accepted: false, message: "초대가 만료되었습니다. Mac에서 초대를 다시 만드세요.")
        }
        guard pendingManualPeer == nil else {
            return PairingKeyReceipt(accepted: false, message: "Mac이 이미 다른 기기의 코드를 확인하고 있습니다.")
        }
        guard submission.deviceID != localDeviceID,
              let sas = try? invite.computeBilateralSAS(iosPublicKey: submission.publicKeyX963) else {
            return PairingKeyReceipt(accepted: false, message: "기기 공개 키를 확인하지 못했습니다.")
        }
        let name = String(submission.deviceName.trimmingCharacters(in: .whitespacesAndNewlines).prefix(64))
        let peer = PendingManualPeer(
            deviceID: submission.deviceID,
            deviceName: name.isEmpty ? "iPhone" : name,
            publicKeyX963: submission.publicKeyX963,
            formattedSASCode: PairingInviteCodec.formatSAS(sas),
            hostDisplayName: invite.hostDisplayName
        )
        pendingManualPeer = peer
        pairingListener = nil
        setBanner(.info, "'\(peer.deviceName)'에서 공개 키를 받았습니다. 두 화면의 6자리 코드가 같은지 확인하세요.")
        return PairingKeyReceipt(accepted: true)
    }

    private func schedulePairingExpiry(for invite: PairingInvitePayload) {
        pairingExpiryTask?.cancel()
        pairingExpiryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(max(1, invite.expiresAt.timeIntervalSinceNow)))
            guard !Task.isCancelled, let self, self.activePairingInvite == invite else { return }
            self.pairingListener?.stop()
            self.pairingListener = nil
            if self.pendingManualPeer == nil { self.pairingSASCode = "만료됨 · 초대를 다시 만드세요" }
        }
    }

    private func stopPairingListener() {
        pairingExpiryTask?.cancel()
        pairingExpiryTask = nil
        pairingListener?.stop()
        pairingListener = nil
    }

    /// Drops the invite entirely. Used when the codes did not match: whoever sent that key may still hold the QR.
    private func discardPairingInvite() {
        stopPairingListener()
        activePairingInvite = nil
        activePairingPrivateKey = nil
        pairingLinkPreview = nil
        pairingQRImage = nil
        pairingSASCode = nil
        didCopyPairingLink = false
    }

    /// Step 1 of manual pairing: parse and compute the 6-digit code. Nothing is persisted yet.
    @discardableResult
    func stageManualPeer(deviceName: String, rawPublicKey: String) -> Bool {
        guard let invite = activePairingInvite else {
            setBanner(.error, "먼저 QR 초대를 생성해 주세요.")
            return false
        }
        guard !invite.isExpired() else {
            setBanner(.error, "초대가 만료되었습니다. 초대를 다시 만들어 주세요.")
            return false
        }
        do {
            let parsed = try ManualPeerKeyInput.parse(rawPublicKey)
            let sas = PairingInviteCodec.formatSAS(try invite.computeBilateralSAS(iosPublicKey: parsed.publicKeyX963))
            let trimmedName = deviceName.trimmingCharacters(in: .whitespacesAndNewlines)
            pendingManualPeer = PendingManualPeer(
                deviceID: parsed.deviceID,
                deviceName: trimmedName.isEmpty ? "iPhone" : trimmedName,
                publicKeyX963: parsed.publicKeyX963,
                formattedSASCode: sas,
                hostDisplayName: invite.hostDisplayName
            )
            return true
        } catch {
            pendingManualPeer = nil
            setBanner(.error, "공개키를 확인하지 못했습니다: \(error.localizedDescription)")
            return false
        }
    }

    /// Step 2: the user confirmed that both screens show the same code.
    func confirmManualPeer() {
        guard let peer = pendingManualPeer else { return }
        pendingManualPeer = nil
        deviceKeyStore.save(DeviceKeyDescriptor(
            deviceID: peer.deviceID, deviceName: peer.deviceName, publicKeyX963: peer.publicKeyX963
        ))
        refresh(reloadVault: false)
        stopPairingListener()
        pairingSASCode = peer.formattedSASCode
        setBanner(.success, "'\(peer.deviceName)' 기기를 등록했습니다 (확인 코드 \(peer.formattedSASCode)).")
    }

    func cancelManualPeer() {
        let hadPeer = pendingManualPeer != nil
        pendingManualPeer = nil
        if hadPeer {
            discardPairingInvite()
            setBanner(.info, "코드가 달라 초대를 폐기했습니다. 필요하면 초대를 다시 만드세요.")
        }
    }

    func copyPairingLink() {
        guard let link = pairingLinkPreview, !link.isEmpty else { return }
        let pb = NSPasteboard.general
        pb.clearContents()
        pb.setString(link, forType: .string)
        didCopyPairingLink = true
        setBanner(.success, "초대 링크를 클립보드에 복사했습니다. iPhone에서 붙여넣어 연결하세요.")
    }

    // MARK: - Quit

    /// Stops Mac-only runtime pieces and locks the vault. Idempotent; also called from `applicationWillTerminate`.
    func prepareForQuit() {
        guard !didPrepareForQuit else { return }
        didPrepareForQuit = true
        stopDisplayControl()
        periodicSyncTask?.cancel()
        remoteUnlockTask?.cancel()
        core.proxyAuth.cancel()
        stopPairingListener()
        approvalPanel.close()
        ipcServer.stop()
        swiftailProvider.stop()
        core.vault.lock()
    }
}

/// Thread-safe holder read by `DeviceIdentity.remoteEndpointProvider` from background sync work.
final class MacRemoteEndpointCache: @unchecked Sendable {
    private let lock = NSLock()
    private var value: RemoteEndpointMetadata?

    var current: RemoteEndpointMetadata? { lock.withLock { value } }

    func store(_ metadata: RemoteEndpointMetadata) {
        lock.withLock { value = metadata }
    }
}

private struct NativeGUIEntryAdapter: InteractiveSecretEntryHandler {
    private let prompt = NativeSecurePromptProvider()

    func requestSecretEntry(keyName: String, reason: String?, peer: IPCPeerContext) -> String? {
        let contextReason = [
            reason,
            "요청 앱: \(peer.processName) (PID \(peer.pid))",
        ].compactMap { $0 }.joined(separator: "\n")
        return try? prompt.promptSecret(keyName: keyName, reason: contextReason)
    }
}

private final class FocusableApprovalPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

/// Floating panel that shows pending approvals so they can be approved with Touch ID,
/// Apple Watch, or one-time Mac password input without opening the menu-bar popover.
@MainActor
final class MacApprovalPanelController: NSObject, NSWindowDelegate {
    private var panel: NSPanel?
    private weak var model: KCSecretMacAppModel?

    func show(model: KCSecretMacAppModel) {
        guard model.pendingApprovalCount > 0, !KCSecretMacAppModel.isScreenLocked() else { return }
        self.model = model
        let panel = panel ?? makePanel(model: model)
        self.panel = panel
        if !panel.isVisible { panel.center() }
        let needsTextInput = model.pendingApprovals.contains { $0.request.requiresEphemeralSecretInput }
            || model.core.inbox.items.contains { $0.envelope.request.requiresEphemeralSecretInput }
        if needsTextInput {
            NSApp.activate(ignoringOtherApps: true)
            panel.makeKeyAndOrderFront(nil)
        } else {
            panel.orderFrontRegardless()
        }
    }

    func close() {
        panel?.orderOut(nil)
    }

    func windowWillClose(_ notification: Notification) {
        model?.dismissPendingApprovalPanel()
    }

    private func makePanel(model: KCSecretMacAppModel) -> NSPanel {
        let panel = FocusableApprovalPanel(
            contentRect: NSRect(x: 0, y: 0, width: 440, height: 340),
            styleMask: [.titled, .closable, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        panel.title = "RemoteSudo 승인 요청"
        panel.delegate = self
        panel.level = .floating
        panel.becomesKeyOnlyIfNeeded = false
        panel.isReleasedWhenClosed = false
        panel.hidesOnDeactivate = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.contentView = NSHostingView(rootView: MacApprovalPanelView(model: model))
        return panel
    }
}

private struct MacApprovalPanelView: View {
    @ObservedObject var model: KCSecretMacAppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Touch ID, Apple Watch 또는 Mac 암호로 승인할 수 있습니다.")
                .font(.caption)
                .foregroundStyle(.secondary)
            if let banner = model.statusBanner {
                MacStatusBannerView(banner: banner) {
                    model.dismissBanner()
                }
            }
            ScrollView {
                VStack(spacing: 8) {
                    ForEach(model.pendingApprovals) { item in
                        MacApprovalCardView(item: item, model: model)
                    }
                    ForEach(model.core.inbox.items) { item in
                        RemoteApprovalCardView(item: item, model: model)
                    }
                }
            }
        }
        .padding(14)
        .frame(width: 420)
        .frame(minHeight: 160, maxHeight: 480)
    }
}

/// The model is injected after launch through `attach(_:)`; there is no global model singleton.
@MainActor
final class KCSecretMacAppDelegate: NSObject, NSApplicationDelegate {
    private weak var model: KCSecretMacAppModel?

    func attach(_ model: KCSecretMacAppModel) {
        self.model = model
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        KCSecretMacBrandIcon.applyApplicationIcon()
        NSApplication.shared.registerForRemoteNotifications()
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        model?.presentPendingApprovalPanelIfNeeded()
        return true
    }

    func applicationWillTerminate(_ notification: Notification) {
        model?.prepareForQuit()
    }

    func application(_ application: NSApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        fputs("[RemoteSudo] Remote notification registration failed: \(error.localizedDescription)\n", stderr)
    }

    func application(_ application: NSApplication, didReceiveRemoteNotification userInfo: [String: Any]) {
        guard let model else { return }
        switch CloudKitNotificationRouter.classify(userInfo: userInfo) {
        case .vaultChanged, .unknown:
            model.requestSync(.push)
        case .approvalRelayChanged:
            model.refreshRemoteRelayRequests(silent: true)
        }
    }
}

@main
struct KCSecretMacApp: App {
    @NSApplicationDelegateAdaptor(KCSecretMacAppDelegate.self) private var appDelegate
    @StateObject private var model: KCSecretMacAppModel

    init() {
        let model = KCSecretMacAppModel()
        _model = StateObject(wrappedValue: model)
        appDelegate.attach(model)
    }

    var body: some Scene {
        MenuBarExtra {
            MenuBarPopoverView(model: model)
                .frame(minWidth: 380, idealWidth: 380, maxWidth: 380, minHeight: 480, idealHeight: 480, maxHeight: 480)
        } label: {
            Label(
                model.pendingApprovalCount == 0 ? "RemoteSudo" : "RemoteSudo (\(model.pendingApprovalCount))",
                systemImage: model.pendingApprovalCount == 0 ? "key.fill" : "exclamationmark.shield.fill"
            )
            // Without this, VoiceOver reads the `key.fill` symbol name ("Passwords").
            .accessibilityLabel(
                model.pendingApprovalCount == 0 ? "RemoteSudo" : "RemoteSudo, 승인 대기 \(model.pendingApprovalCount)건"
            )
            // Idempotent fallback in case the delegate instance was not reachable during `init()`.
            .onAppear { appDelegate.attach(model) }
        }
        .menuBarExtraStyle(.window)

        Window("RemoteSudo 보관함 및 설정", id: "vault-window") {
            VaultAndSettingsView(model: model)
                .frame(minWidth: 840, minHeight: 580)
        }
        .defaultSize(width: 940, height: 640)
    }
}
