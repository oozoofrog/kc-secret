import CloudKit
import CryptoKit
import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import LocalAuthentication
import Observation
import OSLog
import SwiftUI
import UIKit
import UniformTypeIdentifiers
import UserNotifications
import WatchConnectivity

enum IOSAppTab: Int, Hashable, CaseIterable, Identifiable {
    case macs
    case approvals
    case vault

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .macs: "내 Mac"
        case .approvals: "승인"
        case .vault: "보관함"
        }
    }

    var systemImage: String {
        switch self {
        case .macs: "desktopcomputer"
        case .approvals: "checkmark.shield"
        case .vault: "key.fill"
        }
    }

    /// `⌘1`, `⌘2`, `⌘3` on a hardware keyboard.
    var shortcutKey: KeyEquivalent {
        switch self {
        case .macs: "1"
        case .approvals: "2"
        case .vault: "3"
        }
    }
}

/// One Mac on the `내 Mac` hub: a saved host profile, a paired device descriptor, or both.
/// Progress of returning this device's P-256 key to the Mac after scanning its QR.
enum PairingKeyDelivery: Equatable {
    case idle
    case sending
    case delivered(host: String)
    case failed(String)
    /// The invite came from a Mac without the key listener (older build).
    case unsupported
}

struct PairedMacEntry: Identifiable, Equatable {
    let id: UUID
    let profile: RemoteHostProfile?
    let device: DeviceKeyDescriptor?

    var title: String {
        profile?.displayTitle ?? device?.deviceName ?? "Mac"
    }

    var isPaired: Bool { device != nil || profile?.pairedDeviceID != nil }
}

private enum IOSPresenceError: LocalizedError {
    case unavailable
    case unsuccessful

    var errorDescription: String? {
        switch self {
        case .unavailable: "Face ID 또는 기기 암호를 사용할 수 없습니다."
        case .unsuccessful: "본인 인증을 완료하지 못했습니다."
        }
    }
}

private final class SingleUseAuthContextBox: @unchecked Sendable {
    private let lock = NSLock()
    private var context: LAContext?

    func store(_ context: LAContext) {
        let previous = lock.withLock {
            let old = self.context
            self.context = context
            return old
        }
        previous?.invalidate()
    }

    func consume() -> LAContext? {
        lock.withLock {
            defer { context = nil }
            return context
        }
    }

    func invalidate() {
        consume()?.invalidate()
    }
}

private struct AuthBoundSecureEnclaveSigner: DeviceSigningKeyProvider {
    let base: SecureEnclaveDeviceKeyProvider
    let authBox: SingleUseAuthContextBox

    var usesSecureEnclave: Bool { base.usesSecureEnclave }
    func publicKeyX963() throws -> Data { try base.publicKeyX963() }

    func sign(_ payload: Data) throws -> Data {
        let context = authBox.consume()
        defer { context?.invalidate() }
        return try base.sign(payload, authenticationContext: context)
    }
}

private struct IOSUserPresenceAuthenticator: UserPresenceAuthenticator {
    let authBox: SingleUseAuthContextBox?

    func authenticate(reason: String) async throws -> ApprovalAuthMethod {
        do {
            let context = try await evaluate(.deviceOwnerAuthenticationWithBiometrics, reason: reason)
            if let authBox {
                authBox.store(context)
            } else {
                context.invalidate()
            }
            return .localBiometrics
        } catch let error as LAError where [
            .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .userFallback
        ].contains(error.code) {
            try Task.checkCancellation()
            let context = try await evaluate(.deviceOwnerAuthentication, reason: reason)
            if let authBox {
                authBox.store(context)
            } else {
                context.invalidate()
            }
            return .localPasscode
        }
    }

    private func evaluate(_ policy: LAPolicy, reason: String) async throws -> LAContext {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            context.invalidate()
            if let error { throw error }
            throw IOSPresenceError.unavailable
        }
        do {
            guard try await context.evaluatePolicy(policy, localizedReason: reason) else {
                context.invalidate()
                throw IOSPresenceError.unsuccessful
            }
            return context
        } catch {
            context.invalidate()
            throw error
        }
    }
}

@MainActor
private final class IOSSecretClipboard: SecretClipboard {
    private var copiedChangeCount: Int?

    // VaultSession calls the synchronous port on the main actor.
    nonisolated func copy(_ secret: String, clearAfterSeconds: Int) {
        MainActor.assumeIsolated {
            let pasteboard = UIPasteboard.general
            pasteboard.setItems(
                [[UTType.utf8PlainText.identifier: secret]],
                options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(TimeInterval(clearAfterSeconds))]
            )
            copiedChangeCount = pasteboard.changeCount
        }
    }

    nonisolated func clear() {
        MainActor.assumeIsolated {
            let pasteboard = UIPasteboard.general
            if pasteboard.changeCount == copiedChangeCount { pasteboard.items = [] }
            copiedChangeCount = nil
        }
    }
}

private struct UserDefaultsDeviceSettingsStore: DeviceSettingsStore, @unchecked Sendable {
    private static let settingsKey = "kc_secret.ios.device_settings"
    private static let legacySyncKey = "kc_secret.ios.cloudkit_enabled"
    let defaults: UserDefaults
    let sharedStore: SharedDeviceIdentityStore

    func load() -> DeviceSettings {
        let settings: DeviceSettings
        if let data = defaults.data(forKey: Self.settingsKey),
           let decoded = try? JSONDecoder().decode(DeviceSettings.self, from: data) {
            settings = decoded
        } else {
            settings = DeviceSettings(cloudKitSyncEnabled: defaults.object(forKey: Self.legacySyncKey) as? Bool ?? true)
        }
        _ = sharedStore.saveDeviceSettings(settings)
        return settings
    }

    func save(_ settings: DeviceSettings) {
        if let data = try? JSONEncoder().encode(settings) {
            defaults.set(data, forKey: Self.settingsKey)
        }
        defaults.set(settings.cloudKitSyncEnabled, forKey: Self.legacySyncKey)
        _ = sharedStore.saveDeviceSettings(settings)
    }
}

private final class IOSCompanionLink: NSObject, CompanionLink, WCSessionDelegate, @unchecked Sendable {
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
        updateState(session)
    }

    func send(_ message: CompanionMessage) -> Bool {
        guard WCSession.isSupported() else { return false }
        let session = WCSession.default
        guard session.activationState == .activated, session.isPaired, session.isWatchAppInstalled else { return false }
        let payload = message.toDictionary()
        switch message {
        case .syncState:
            do {
                try session.updateApplicationContext(payload)
                return true
            } catch {
                return false
            }
        default:
            session.transferUserInfo(payload)
            return true
        }
    }

    func session(
        _ session: WCSession,
        activationDidCompleteWith activationState: WCSessionActivationState,
        error: Error?
    ) {
        updateState(session)
    }

    func sessionDidBecomeInactive(_ session: WCSession) {}
    func sessionDidDeactivate(_ session: WCSession) { session.activate() }
    func sessionWatchStateDidChange(_ session: WCSession) { updateState(session) }
    func sessionReachabilityDidChange(_ session: WCSession) { updateState(session) }
    func session(_ session: WCSession, didReceiveMessage message: [String: Any]) { receive(message) }
    func session(_ session: WCSession, didReceiveUserInfo userInfo: [String: Any]) { receive(userInfo) }

    private func receive(_ payload: [String: Any]) {
        if let message = CompanionMessage.fromDictionary(payload) { continuation.yield(message) }
    }

    private func updateState(_ session: WCSession) {
        let paired = session.isPaired
        let installed = session.isWatchAppInstalled
        let reachable = session.isReachable
        let activated = session.activationState == .activated
        Task { @MainActor in
            KCSecretIOSAppModel.shared?.updateWatchState(
                paired: paired, installed: installed, reachable: reachable, activated: activated
            )
        }
    }
}

@MainActor @Observable
final class KCSecretIOSAppModel {
    static weak var shared: KCSecretIOSAppModel?

    private enum DefaultsKey {
        static let deviceID = "kc_secret.ios.device_id"
        static let pairedMacName = "kc_secret.ios.paired_mac_name"
        static let pairedHostDNS = "kc_secret.ios.paired_host_dns"
        static let pairedAt = "kc_secret.ios.paired_at"
        static let pairedMacDescriptors = "kc_secret.ios.paired_mac_descriptors"
    }

    let core: AppCore
    let deviceID: UUID
    let deviceName: String
    let approvalDeviceClass: AppleDeviceClass
    let watchSupported = WCSession.isSupported()
    var selectedTab: IOSAppTab = .macs
    /// Mac highlighted in the iPad sidebar / detail column.
    var selectedMacID: UUID?
    /// Presents the `+ Mac 연결` QR · SAS panel (sheet on compact, popover on regular width).
    var isPresentingMacConnect = false
    let remoteHosts: RemoteHostListModel
    /// Paired Macs from the last CloudKit discovery (cached so the hub fills in before sync finishes).
    private(set) var pairedMacDevices: [DeviceKeyDescriptor] = []
    @ObservationIgnored private var lastReconciledMacs: [DeviceKeyDescriptor]?
    private(set) var unlockError: String?
    var pairingLinkInput = ""
    private(set) var pairingSASCode: String?
    private(set) var parsedInvite: PairingInvitePayload?
    private(set) var pairingKeyDelivery: PairingKeyDelivery = .idle
    @ObservationIgnored private var pairingDeliveryTask: Task<Void, Never>?
    var pairingErrorMessage: String?
    private(set) var isConfirmingPairing = false
    /// A Mac connection another device is handing over (scanned `remote-sudo://share#…`).
    private(set) var incomingShare: IncomingMacShare?
    @ObservationIgnored private var shareReceiveTask: Task<Void, Never>?
    private(set) var pairedMacName: String?
    private(set) var pairedHostDNS: String?
    private(set) var pairedAt: Date?
    private(set) var watchPaired = false
    private(set) var watchAppInstalled = false
    private(set) var watchReachable = false
    private(set) var pushAuthorizationStatus = "확인 중"
    var apnsRegistrationStatus = "등록 대기 중"
    private(set) var pendingApprovalPromptFromPush = false

    private let authBox: SingleUseAuthContextBox
    private let authenticator: IOSUserPresenceAuthenticator
    func displayRequest(_ action: DisplayControl.Action, profile: RemoteHostProfile) async throws -> DisplayControl.Result {
        guard let mac = pairedMacDevices.first(where: { $0.deviceID == profile.pairedDeviceID }),
              !profile.requireTailscalePeer || profile.isTailscaleHost else { throw DisplayControl.Failure.untrusted }
        let request = DisplayControl.Request(mac: mac.deviceID, device: deviceID, action: action)
        let signer = deviceKeyProvider
        let packet = try await Task.detached(priority: .userInitiated) {
            try DisplayControl.Packet(request, signer: signer)
        }.value
        try Task.checkCancellation()
        return try await packet.send(host: profile.host, request: request, macKey: mac.publicKeyX963)
    }

    private let deviceKeyProvider: SecureEnclaveDeviceKeyProvider
    private let cloudKitRelay: CloudKitPrivateDatabaseTransport
    private let companion: IOSCompanionLink
    private let companionListener: Task<Void, Never>
    private let defaults: UserDefaults
    private var isRegisteringSubscriptions = false
    private var hasRegisteredSubscriptions = false

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        let group = KeychainMasterKeyringStore.resolveAccessGroup()
        let keyring = KeychainMasterKeyringStore(accessGroup: group, allowLocalOSSFallback: true)
        let sharedStore = SharedDeviceIdentityStore(accessGroup: group)
        #if targetEnvironment(simulator)
        let baseSigner = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: true)
        #else
        let baseSigner = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: false)
        #endif
        let storedID = defaults.string(forKey: DefaultsKey.deviceID).flatMap { UUID(uuidString: $0) }
            ?? sharedStore.loadDeviceID()
        let id = storedID ?? UUID()
        defaults.set(id.uuidString, forKey: DefaultsKey.deviceID)
        _ = sharedStore.saveDeviceID(id)

        let name = UIDevice.current.name
        let deviceClass: AppleDeviceClass = UIDevice.current.userInterfaceIdiom == .pad ? .iPad : .iPhone
        let authBox = SingleUseAuthContextBox()
        let authenticator = IOSUserPresenceAuthenticator(authBox: nil)
        let approvalAuthenticator = IOSUserPresenceAuthenticator(authBox: authBox)
        let signer = AuthBoundSecureEnclaveSigner(base: baseSigner, authBox: authBox)
        let relay = CloudKitPrivateDatabaseTransport()
        let companion = IOSCompanionLink()
        self.deviceID = id
        self.deviceName = name
        self.approvalDeviceClass = deviceClass
        self.authBox = authBox
        self.deviceKeyProvider = baseSigner
        self.authenticator = authenticator
        self.cloudKitRelay = relay
        self.companion = companion
        let core = AppCore(
            vault: EncryptedVaultStore(keyringStore: keyring),
            identity: DeviceIdentity(id: id, name: name, deviceClass: deviceClass, signer: signer),
            authenticator: authenticator,
            approvalAuthenticator: approvalAuthenticator,
            clipboard: IOSSecretClipboard(),
            settingsStore: UserDefaultsDeviceSettingsStore(defaults: defaults, sharedStore: sharedStore),
            transportSelector: RelayTransportSelector(cloudKitTransport: relay),
            companion: companion
        )
        self.core = core
        self.remoteHosts = RemoteHostListModel(vault: core.vault)
        companionListener = Task { await core.listenToCompanion() }

        if let savedMac = defaults.string(forKey: DefaultsKey.pairedMacName), !savedMac.isEmpty {
            pairedMacName = savedMac
            pairedHostDNS = defaults.string(forKey: DefaultsKey.pairedHostDNS)
            pairedAt = defaults.object(forKey: DefaultsKey.pairedAt) as? Date
        }
        if let data = defaults.data(forKey: DefaultsKey.pairedMacDescriptors),
           let cached = try? JSONDecoder().decode([DeviceKeyDescriptor].self, from: data) {
            pairedMacDevices = cached
        }
        apnsRegistrationStatus = KCSecretIOSAppDelegate.cachedAPNSStatus ?? apnsRegistrationStatus
        Self.shared = self
        companion.activate()
    }

    deinit { companionListener.cancel() }

    var cloudKitSyncEnabled: Bool {
        get { core.settings.cloudKitSyncEnabled }
        set {
            guard cloudKitSyncEnabled != newValue else { return }
            core.settings.cloudKitSyncEnabled = newValue
            if newValue {
                registerSilentSubscriptionsIfNeeded()
                Task { _ = await sync(.foreground) }
                Task { _ = await refreshApprovals() }
            } else {
                core.proxyAuth.cancel()
                core.inbox.receive([])
                core.status.dismiss()
            }
            sendWatchSnapshot()
        }
    }

    var publicKeyFingerprint: String {
        guard let key = try? deviceKeyProvider.publicKeyX963() else { return "확인할 수 없음" }
        return SHA256.hash(data: key).prefix(8).map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    var appVersionDisplay: String {
        let short = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.4.0"
        if let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String, !build.isEmpty {
            return "\(short) (\(build))"
        }
        return short
    }

    // MARK: 내 Mac

    /// Saved hosts first (sorted by name), then paired Macs that have not published a routable host yet.
    var macEntries: [PairedMacEntry] {
        let profiles = remoteHosts.profiles
        let linkedIDs = Set(profiles.compactMap(\.pairedDeviceID))
        var entries = profiles.map { profile in
            PairedMacEntry(
                id: profile.id,
                profile: profile,
                device: profile.pairedDeviceID.flatMap { id in pairedMacDevices.first { $0.deviceID == id } }
            )
        }
        for device in pairedMacDevices where !linkedIDs.contains(device.deviceID) {
            entries.append(PairedMacEntry(id: device.deviceID, profile: nil, device: device))
        }
        return entries
    }

    /// Reconciles paired Mac descriptors into `RemoteHostRegistry` whenever trusted devices change.
    func reconcilePairedMacs(_ devices: [DeviceKeyDescriptor]) {
        let macs = devices.filter { PairedMacProfileReconciler.isPairedMac($0) && !removedDeviceIDs.contains($0.deviceID) }
        // Skip redundant registry writes when several sync paths report the same device set,
        // unless a routable Mac lost its saved profile (it would otherwise stay "주소 미확인").
        let linkedIDs = Set(remoteHosts.profiles.compactMap(\.pairedDeviceID))
        let missingProfile = macs.contains { mac in
            !linkedIDs.contains(mac.deviceID)
                && !(mac.remoteEndpoint?.preferredHost?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "").isEmpty
        }
        guard macs != lastReconciledMacs || missingProfile else { return }
        lastReconciledMacs = macs
        if macs != pairedMacDevices {
            pairedMacDevices = macs
            if let data = try? JSONEncoder().encode(macs) {
                defaults.set(data, forKey: DefaultsKey.pairedMacDescriptors)
            }
        }
        remoteHosts.reconcile(pairedDevices: macs)
        if selectedMacID == nil || !macEntries.contains(where: { $0.id == selectedMacID }) {
            selectedMacID = macEntries.first?.id
        }
    }

    /// Devices deleted on this device; hidden until a sync no longer returns them.
    private(set) var removedDeviceIDs: Set<UUID> = []

    /// Other devices from the last CloudKit sync, for the settings device list.
    var registeredRemoteDevices: [DeviceKeyDescriptor] {
        guard let outcome = core.sync.lastOutcome, !outcome.skippedBecauseDisabled else { return [] }
        return outcome.discoveredDevices
            .filter { $0.deviceID != deviceID && !removedDeviceIDs.contains($0.deviceID) }
            .sorted { $0.deviceName.localizedStandardCompare($1.deviceName) == .orderedAscending }
    }

    /// `내 Mac` delete: removes the saved host and the paired Mac itself, including its CloudKit record.
    /// Deleting only the host left a profile-less card that could no longer be deleted.
    func deleteMac(_ entry: PairedMacEntry) async {
        if let profile = entry.profile {
            remoteHosts.delete(profile)
        }
        guard let pairedID = entry.device?.deviceID ?? entry.profile?.pairedDeviceID else {
            core.status.post(.info, "‘\(entry.title)’ 연결 정보를 삭제했습니다.")
            return
        }
        await removeTrustedDevice(pairedID, name: entry.title)
    }

    /// Deletes a remote device from CloudKit and from every local list that mirrors it.
    func removeTrustedDevice(_ id: UUID, name: String) async {
        guard id != deviceID else { return }
        removedDeviceIDs.insert(id)
        if pairedMacDevices.contains(where: { $0.deviceID == id }) {
            pairedMacDevices.removeAll { $0.deviceID == id }
            if let data = try? JSONEncoder().encode(pairedMacDevices) {
                defaults.set(data, forKey: DefaultsKey.pairedMacDescriptors)
            }
        }
        for profile in remoteHosts.profiles where profile.pairedDeviceID == id {
            remoteHosts.delete(profile)
        }
        lastReconciledMacs = nil
        if let selectedMacID, !macEntries.contains(where: { $0.id == selectedMacID }) {
            self.selectedMacID = macEntries.first?.id
        }

        guard let transport = core.transportSelector.activeTransport() else {
            core.status.post(.info, "‘\(name)’을(를) 이 기기에서 삭제했습니다. iCloud 동기화가 꺼져 있어 다른 기기에는 남아 있습니다.")
            return
        }
        do {
            try await core.trustedDirectory.removeDevice(id, via: transport)
            core.status.post(.success, "‘\(name)’을(를) 신뢰 기기 목록과 iCloud에서 삭제했습니다.")
        } catch {
            removedDeviceIDs.remove(id)
            core.status.post(.error, "‘\(name)’을(를) iCloud에서 삭제하지 못했습니다. 다음 동기화 때 다시 나타날 수 있습니다. \(error.localizedDescription)")
        }
    }

    /// Picks up devices discovered by any sync (launch, push, foreground, manual).
    func reconcileFromLastSync() {
        guard let outcome = core.sync.lastOutcome, !outcome.skippedBecauseDisabled else { return }
        reconcilePairedMacs(outcome.discoveredDevices)
    }

    /// `⌘R`: refreshes whatever the current section shows.
    func refreshCurrentSection() async {
        guard core.vault.isUnlocked else { return }
        switch selectedTab {
        case .macs:
            for profile in remoteHosts.profiles where !(profile.requireTailscalePeer && !profile.isTailscaleHost) {
                remoteHosts.startProbe(profile)
            }
            _ = await sync(.userInitiated)
        case .approvals:
            _ = await refreshApprovals(manual: true)
        case .vault:
            core.vault.reload()
            _ = await sync(.userInitiated)
        }
    }

    /// First pending Mac vault unlock request raised by `profile`'s paired Mac, if any.
    func pendingUnlockRequest(for entry: PairedMacEntry) -> InboxItem? {
        let deviceID = entry.device?.deviceID ?? entry.profile?.pairedDeviceID
        let unlocks = core.inbox.items.filter { $0.envelope.request.actionKind == .unlockMacVault }
        if let deviceID, let match = unlocks.first(where: { $0.envelope.request.requesterDeviceID == deviceID }) {
            return match
        }
        // Single-Mac setups often publish requests without a requester ID.
        return macEntries.count == 1 ? unlocks.first : nil
    }

    func start() async {
        remoteHosts.reload()
        reconcilePairedMacs(pairedMacDevices)
        configurePushNotifications(promptUser: true, reregisterSubscriptions: false)
        let openedFromPush = KCSecretIOSAppDelegate.consumePendingOpenApprovalsFromPush()
        if openedFromPush { openApprovalsFromNotification() }
        async let initialSync: UIBackgroundFetchResult = sync(.launch)
        if openedFromPush {
            _ = await initialSync
        } else {
            async let initialRefresh: UIBackgroundFetchResult = refreshApprovals()
            _ = await (initialSync, initialRefresh)
        }
    }

    func unlock() async {
        guard core.vault.lockState == .locked else { return }
        unlockError = nil
        do {
            try await core.vault.unlock(reason: "RemoteSudo 보관함 잠금 해제")
            if core.vault.isUnlocked { pendingApprovalPromptFromPush = false }
        } catch is CancellationError {
            return
        } catch {
            unlockError = error.localizedDescription
        }
    }

    func lock() {
        core.vault.lock()
        core.status.dismiss()
        unlockError = nil
    }

    @discardableResult
    func sync(_ trigger: SyncTrigger) async -> UIBackgroundFetchResult {
        guard cloudKitSyncEnabled else { return .noData }
        registerSilentSubscriptionsIfNeeded()
        do {
            let outcome = try await core.sync.request(trigger)
            guard !outcome.skippedBecauseDisabled else { return .noData }
            // Keep hiding a deleted device until CloudKit stops returning it (an in-flight sync may predate the delete).
            removedDeviceIDs.formIntersection(outcome.discoveredDevices.map(\.deviceID))
            reconcilePairedMacs(outcome.discoveredDevices)
            return outcome.receivedCount > 0 ? .newData : .noData
        } catch {
            return .failed
        }
    }

    @discardableResult
    func refreshApprovals(
        manual: Bool = false,
        retryIfEmpty: Bool = false,
        fromPush: Bool = false
    ) async -> UIBackgroundFetchResult {
        guard cloudKitSyncEnabled else { return .noData }
        let previous = core.inbox.items.map(\.id)
        do {
            try await core.inbox.refresh(forceTrailing: manual || fromPush)
            if retryIfEmpty, core.inbox.items.isEmpty {
                try await Task.sleep(for: .milliseconds(1200))
                try await core.inbox.refresh(forceTrailing: true)
            }
            guard cloudKitSyncEnabled else { return .noData }
            sendWatchSnapshot()
            let items = core.inbox.items
            if fromPush, items.isEmpty {
                core.status.post(.info, "도착한 승인 요청이 이미 처리되었거나 만료되었습니다.")
            } else if manual {
                core.status.post(
                    .info,
                    items.isEmpty ? "확인 완료 · 대기 중인 승인 요청이 없습니다." : "대기 요청 \(items.count)건을 확인했습니다."
                )
            }
            return items.map(\.id) == previous ? .noData : .newData
        } catch is CancellationError {
            return .noData
        } catch {
            if manual || fromPush {
                core.status.post(.error, "승인 요청을 불러오지 못했습니다. \(error.localizedDescription)")
            }
            return .failed
        }
    }

    func respond(to item: InboxItem, action: RemoteApprovalAction, secret: String?) async -> Bool {
        guard core.vault.isUnlocked, let current = core.inbox.items.first(where: { $0.id == item.id }),
              current.envelope.request == item.envelope.request,
              current.envelope.challengeNonce == item.envelope.challengeNonce else { return false }
        defer { authBox.invalidate() }
        await core.inbox.respond(id: item.id, action: action, secret: secret)
        sendWatchSnapshot()
        return !core.inbox.items.contains { $0.id == item.id }
    }

    func requestProxyAuthFromOtherDevice(reason: String) async {
        guard cloudKitSyncEnabled else { return }
        if case .waiting = core.proxyAuth.state { return }
        await core.proxyAuth.request(domain: deviceName, reason: reason, callerProcess: deviceName, timeoutSeconds: 90)
    }

    func copyPublicKey() {
        do {
            let key = try deviceKeyProvider.publicKeyX963().base64EncodedString()
            UIPasteboard.general.string = "\(deviceID.uuidString):\(key)"
            core.status.post(.info, "기기 ID와 P-256 공개 키를 복사했습니다.")
        } catch {
            pairingErrorMessage = "기기 공개 키를 읽지 못했습니다. \(error.localizedDescription)"
        }
    }

    func handleIncomingURL(_ url: URL) {
        guard let scheme = url.scheme?.lowercased(), PairingInviteCodec.supportedSchemes.contains(scheme) else { return }
        selectedTab = .macs
        isPresentingMacConnect = true
        applyPairingLink(url.absoluteString)
    }

    /// Korean recovery copy for invite parse failures (never exposes the internal URL scheme).
    static func pairingMessage(for error: PairingInviteParseError) -> String {
        switch error {
        case .emptyInput:
            return "초대 링크가 비어 있습니다. Mac의 QR을 스캔하거나 초대 링크를 붙여넣으세요."
        case .invalidURL, .unsupportedScheme:
            return "RemoteSudo 초대 링크가 아닙니다. Mac에서 초대 링크를 다시 복사하세요."
        case .missingPayload, .corruptedPayload:
            return "초대 링크가 잘렸거나 손상되었습니다. Mac에서 초대 링크를 다시 복사하세요."
        case .expired:
            return "만료됨 · Mac에서 초대를 다시 만드세요."
        }
    }

    func applyPairingLink(_ rawLink: String) {
        if MacShareCodec.isShareLink(rawLink) { return receiveMacShare(rawLink) }
        pairingLinkInput = rawLink.trimmingCharacters(in: .whitespacesAndNewlines)
        pairingErrorMessage = nil
        parsedInvite = nil
        pairingSASCode = nil
        pairingDeliveryTask?.cancel()
        pairingKeyDelivery = .idle
        do {
            let invite = try PairingInviteCodec.decode(pairingLinkInput)
            let sas = try invite.computeBilateralSAS(iosPublicKey: deviceKeyProvider.publicKeyX963())
            parsedInvite = invite
            pairingSASCode = PairingInviteCodec.formatSAS(sas)
            sendPairingKeyToMac()
        } catch let error as PairingInviteParseError {
            pairingErrorMessage = Self.pairingMessage(for: error)
        } catch {
            pairingErrorMessage = "초대 링크를 처리하지 못했습니다. \(error.localizedDescription)"
        }
    }

    /// Sends this device's public key to the Mac's invite listener so the Mac can show the same 6-digit code.
    /// The key is public; the code comparison on both screens is what detects tampering.
    func sendPairingKeyToMac() {
        pairingDeliveryTask?.cancel()
        guard let invite = parsedInvite else { return }
        guard let port = invite.pairingPort else {
            pairingKeyDelivery = .unsupported
            return
        }
        let submission: PairingKeySubmission
        do {
            submission = PairingKeySubmission(
                pairingID: invite.pairingID,
                deviceID: deviceID,
                deviceName: deviceName,
                publicKeyX963: try deviceKeyProvider.publicKeyX963()
            )
        } catch {
            pairingKeyDelivery = .failed("기기 공개 키를 읽지 못했습니다. \(error.localizedDescription)")
            return
        }
        pairingKeyDelivery = .sending
        pairingDeliveryTask = Task { [weak self] in
            do {
                let host = try await PairingKeySender.deliver(submission, to: invite, port: port)
                guard let self, self.parsedInvite == invite else { return }
                self.pairingKeyDelivery = .delivered(host: host)
            } catch is CancellationError {
                return
            } catch {
                guard let self, self.parsedInvite == invite else { return }
                let message = (error as? PairingKeyExchangeError)?.description ?? PairingKeyExchangeError.noReachableHost.description
                self.pairingKeyDelivery = .failed(message)
            }
        }
    }

    func pastePairingLinkFromClipboard() {
        guard let text = UIPasteboard.general.string?.trimmingCharacters(in: .whitespacesAndNewlines),
              !text.isEmpty else {
            pairingErrorMessage = "Mac에서 초대 링크를 복사한 뒤 다시 시도하세요."
            return
        }
        applyPairingLink(text)
    }

    func confirmPairing() async {
        guard !isConfirmingPairing, let invite = parsedInvite else { return }
        isConfirmingPairing = true
        pairingErrorMessage = nil
        defer { isConfirmingPairing = false }
        do {
            guard !invite.isExpired() else { throw PairingInviteParseError.expired(expiredAt: invite.expiresAt) }
            let lockGeneration = core.vault.lockGeneration
            _ = try await authenticator.authenticate(reason: "\(invite.hostDisplayName) 연결 확인")
            try Task.checkCancellation()
            guard parsedInvite == invite, core.vault.isUnlocked, core.vault.lockGeneration == lockGeneration else { return }
            guard !invite.isExpired() else { throw PairingInviteParseError.expired(expiredAt: invite.expiresAt) }

            // The legacy invite carries an ephemeral X25519 key, not a CloudKit signing descriptor.
            let now = Date()
            pairedMacName = invite.hostDisplayName
            pairedHostDNS = invite.hostDNSName
            pairedAt = now
            defaults.set(invite.hostDisplayName, forKey: DefaultsKey.pairedMacName)
            defaults.set(invite.hostDNSName, forKey: DefaultsKey.pairedHostDNS)
            defaults.set(now, forKey: DefaultsKey.pairedAt)
            let profile = remoteHosts.reconcile(invite: invite)
            if let profile { selectedMacID = profile.id }
            clearPairingDraft()
            isPresentingMacConnect = false
            core.status.post(.success, "\(invite.hostDisplayName) 연결됨")
            Task { _ = await sync(.userInitiated) }
        } catch let error as PairingInviteParseError {
            pairingErrorMessage = Self.pairingMessage(for: error)
        } catch is CancellationError {
            return
        } catch {
            guard parsedInvite == invite else { return }
            pairingErrorMessage = "연결 확인을 완료하지 못했습니다. \(error.localizedDescription)"
        }
    }

    func disconnectPairedMac() {
        pairedMacName = nil
        pairedHostDNS = nil
        pairedAt = nil
        defaults.removeObject(forKey: DefaultsKey.pairedMacName)
        defaults.removeObject(forKey: DefaultsKey.pairedHostDNS)
        defaults.removeObject(forKey: DefaultsKey.pairedAt)
        clearPairingDraft()
        core.status.post(.info, "수동 연결 정보를 삭제했습니다.")
    }

    /// Asks for Face ID / passcode, e.g. before handing a Mac password to another device.
    func confirmOwner(reason: String) async throws {
        Logger.macShare.notice("owner check started")
        do {
            _ = try await authenticator.authenticate(reason: reason)
            Logger.macShare.notice("owner check passed")
        } catch {
            Logger.macShare.error("owner check failed: \(String(describing: error), privacy: .public)")
            throw error
        }
    }

    /// Receiving side of Mac sharing: shows the code and waits until the sharing device confirms it.
    func receiveMacShare(_ rawLink: String) {
        Logger.macShare.notice("receive: share link opened (QR scan or pasted link)")
        clearPairingDraft()
        let invite: MacShareInvite
        do {
            invite = try MacShareCodec.decode(rawLink)
        } catch let error as PairingInviteParseError {
            Logger.macShare.notice("receive: QR rejected: \(String(describing: error), privacy: .public)")
            if case .expired = error {
                pairingErrorMessage = "공유 QR이 만료되었습니다. 공유하는 기기에서 새 QR을 만드세요."
            } else {
                pairingErrorMessage = "Mac 공유 QR을 읽지 못했습니다. 공유하는 기기에서 새 QR을 만드세요."
            }
            return
        } catch {
            Logger.macShare.notice("receive: QR unreadable: \(String(describing: error), privacy: .public)")
            pairingErrorMessage = "Mac 공유 QR을 읽지 못했습니다. \(error.localizedDescription)"
            return
        }
        Logger.macShare.notice("receive: from \(invite.sharerName, privacy: .public) for \(invite.macName, privacy: .public), hosts \(invite.hosts, privacy: .public) port \(invite.port)")
        startReceiving(invite)
    }

    /// `다시 시도` on the incoming share card: same QR, new one-time key (and so a new code).
    func retryMacShare() {
        guard let invite = incomingShare?.invite else { return }
        guard !invite.isExpired() else {
            Logger.macShare.notice("receive: retry refused, QR expired")
            incomingShare?.failure = "공유 QR이 만료되었습니다. 공유하는 기기에서 새 QR을 만드세요."
            incomingShare?.canRetry = false
            return
        }
        Logger.macShare.notice("receive: retry")
        shareReceiveTask?.cancel()
        startReceiving(invite)
    }

    private func startReceiving(_ invite: MacShareInvite) {
        let key = Curve25519.KeyAgreement.PrivateKey()
        // Each attempt has its own key and code; results of an older attempt must not touch this one.
        let code = MacShareExchange.code(
            sharerKey: invite.sharerKey, receiverKey: key.publicKey.rawRepresentation, shareID: invite.shareID
        )
        incomingShare = IncomingMacShare(invite: invite, code: code)
        let deviceName = deviceName
        shareReceiveTask = Task { [weak self] in
            do {
                let connection = try await MacShareExchange.receive(invite, deviceName: deviceName, receiverPrivateKey: key)
                guard let self, self.incomingShare?.code == code else {
                    Logger.macShare.notice("receive: connection arrived after this attempt was cancelled; ignored")
                    return
                }
                guard let saved = self.remoteHosts.saveShared(connection) else {
                    Logger.macShare.error("receive: saving the connection failed")
                    self.incomingShare?.failure = self.remoteHosts.lastErrorMessage ?? "받은 연결 정보를 저장하지 못했습니다."
                    return
                }
                Logger.macShare.notice("receive: saved \(saved.displayTitle, privacy: .public) (password included: \(connection.password != nil))")
                self.incomingShare = nil
                self.isPresentingMacConnect = false
                let note = connection.password == nil ? "" : " (접속 암호 포함)"
                self.core.status.post(.success, "\(invite.sharerName)에서 \(saved.displayTitle) 연결을 받았습니다\(note).")
            } catch is CancellationError {
                Logger.macShare.notice("receive: cancelled")
                return
            } catch {
                Logger.macShare.error("receive: failed: \(String(describing: error), privacy: .public)")
                guard let self, self.incomingShare?.code == code else { return }
                self.incomingShare?.failure = Self.shareReceiveMessage(for: error)
                // A refusal or an unreadable reply ends this QR; a missed connection can be tried again.
                self.incomingShare?.canRetry = !(error is MacShareError) && !invite.isExpired()
            }
        }
    }

    static func shareReceiveMessage(for error: any Error) -> String {
        switch error {
        case let error as MacShareError:
            return error.description
        case PairingKeyExchangeError.timedOut:
            return "공유하는 기기에서 코드를 확인하지 않아 공유가 끝났습니다. 새 QR로 다시 시도하세요."
        default:
            return "공유하는 기기에 연결하지 못했습니다. 두 기기가 같은 Wi-Fi나 Tailscale에 연결되어 있는지 확인하세요."
        }
    }

    func cancelMacShare() {
        if incomingShare != nil { Logger.macShare.notice("receive: share cancelled on this device") }
        shareReceiveTask?.cancel()
        shareReceiveTask = nil
        incomingShare = nil
    }

    func clearPairingDraft() {
        cancelMacShare()
        pairingDeliveryTask?.cancel()
        pairingDeliveryTask = nil
        pairingKeyDelivery = .idle
        pairingLinkInput = ""
        parsedInvite = nil
        pairingSASCode = nil
        pairingErrorMessage = nil
    }

    fileprivate func updateWatchState(paired: Bool, installed: Bool, reachable: Bool, activated: Bool) {
        watchPaired = paired
        watchAppInstalled = installed
        watchReachable = reachable
        if activated && installed { sendWatchSnapshot() }
    }

    @discardableResult
    func sendWatchSnapshot() -> Bool {
        let envelopes = cloudKitSyncEnabled ? core.inbox.items.compactMap { try? ApprovalRelayCodec.encode($0.envelope) } : []
        return companion.send(.syncState(
            pendingEnvelopes: envelopes, cloudKitEnabled: cloudKitSyncEnabled,
            vaultSyncTimestamp: core.sync.lastCompletedAt?.timeIntervalSince1970
        ))
    }

    private func registerSilentSubscriptionsIfNeeded(force: Bool = false) {
        guard cloudKitSyncEnabled, !isRegisteringSubscriptions, force || !hasRegisteredSubscriptions else { return }
        isRegisteringSubscriptions = true
        Task {
            defer { isRegisteringSubscriptions = false }
            do {
                try await Task.detached { [cloudKitRelay] in try cloudKitRelay.registerSilentSubscriptions() }.value
                hasRegisteredSubscriptions = true
            } catch {
                if force { core.status.post(.error, "CloudKit 알림 구독을 등록하지 못했습니다. \(error.localizedDescription)") }
            }
        }
    }

    func configurePushNotifications(promptUser: Bool, reregisterSubscriptions: Bool = true) {
        KCSecretIOSAppDelegate.registerApprovalNotificationCategories()
        Task {
            let center = UNUserNotificationCenter.current()
            if promptUser { _ = try? await center.requestAuthorization(options: [.alert, .sound, .badge]) }
            switch await center.notificationSettings().authorizationStatus {
            case .authorized, .provisional, .ephemeral: pushAuthorizationStatus = "허용됨"
            case .denied: pushAuthorizationStatus = "거부됨"
            case .notDetermined: pushAuthorizationStatus = "권한 요청 전"
            @unknown default: pushAuthorizationStatus = "알 수 없음"
            }
            UIApplication.shared.registerForRemoteNotifications()
            registerSilentSubscriptionsIfNeeded(force: reregisterSubscriptions)
        }
    }

    func openApprovalsFromNotification() {
        pendingApprovalPromptFromPush = !core.vault.isUnlocked
        selectedTab = .approvals
        Task { _ = await refreshApprovals(retryIfEmpty: true, fromPush: true) }
        Task { await unlock() }
    }
}

final class KCSecretIOSAppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    @MainActor private static var pendingOpenApprovalsFromPush = false
    @MainActor static var cachedAPNSStatus: String?

    @MainActor static func consumePendingOpenApprovalsFromPush() -> Bool {
        defer { pendingOpenApprovalsFromPush = false }
        return pendingOpenApprovalsFromPush
    }

    static func registerApprovalNotificationCategories() {
        // KCSecretNCE renders policy-aware interactive controls (Face ID approve / session / deny / open app)
        // directly inside the long-press notification sheet so actions never duplicate or fire in background.
        let category = UNNotificationCategory(
            identifier: PushApprovalNotification.categoryID,
            actions: [],
            intentIdentifiers: [],
            options: [.hiddenPreviewsShowTitle]
        )
        UNUserNotificationCenter.current().setNotificationCategories([category])
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        Self.registerApprovalNotificationCategories()
        application.registerForRemoteNotifications()
        return true
    }

    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        let status = "APNs 등록됨"
        Self.cachedAPNSStatus = status
        KCSecretIOSAppModel.shared?.apnsRegistrationStatus = status
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        let status = "APNs 등록 오류. \(error.localizedDescription)"
        Self.cachedAPNSStatus = status
        KCSecretIOSAppModel.shared?.apnsRegistrationStatus = status
    }

    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any]
    ) async -> UIBackgroundFetchResult {
        let kind = CloudKitNotificationRouter.classify(userInfo: userInfo)
        let isDismissal = kind == .approvalRelayChanged
            && CKNotification(fromRemoteNotificationDictionary: userInfo)?.subscriptionID == "kc-secret-approval-dismiss-silent-v4"
        guard let model = KCSecretIOSAppModel.shared else {
            if isDismissal { UNUserNotificationCenter.current().removeAllDeliveredNotifications() }
            return .noData
        }
        switch kind {
        case .vaultChanged:
            return await model.sync(.push)
        case .approvalRelayChanged:
            let result = await model.refreshApprovals(retryIfEmpty: !isDismissal)
            if isDismissal || (result != .failed && model.core.inbox.items.isEmpty) {
                UNUserNotificationCenter.current().removeAllDeliveredNotifications()
            }
            return result
        case .unknown:
            async let approvals = model.refreshApprovals()
            let results = await (model.sync(.push), approvals)
            if results.0 == .newData || results.1 == .newData { return .newData }
            return results.0 == .failed || results.1 == .failed ? .failed : .noData
        }
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        Task { @MainActor in _ = await KCSecretIOSAppModel.shared?.refreshApprovals(retryIfEmpty: true) }
        completionHandler([.banner, .sound, .list])
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let actionID = PushApprovalActionID(rawValue: response.actionIdentifier)
        nonisolated(unsafe) let finish = completionHandler
        Task { @MainActor in
            defer { finish() }
            if let model = KCSecretIOSAppModel.shared {
                model.openApprovalsFromNotification()
            } else {
                Self.pendingOpenApprovalsFromPush = true
            }
            // Background fallback actions (e.g. Watch mirror or non-NCE tap) cannot present Face ID
            // while backgrounded; post a clear follow-up notice instead of silently dropping the tap.
            if let actionID, actionID != .openApp, UIApplication.shared.applicationState != .active {
                let content = UNMutableNotificationContent()
                content.title = "RemoteSudo에서 승인 필요"
                content.body = "백그라운드에서 Face ID를 실행할 수 없습니다. 눌러서 앱에서 승인을 완료하세요."
                content.sound = .default
                content.categoryIdentifier = PushApprovalNotification.categoryID
                let req = UNNotificationRequest(
                    identifier: "remote-sudo-bg-fallback-\(UUID().uuidString)",
                    content: content,
                    trigger: nil
                )
                try? await UNUserNotificationCenter.current().add(req)
            }
        }
    }
}

@main
struct KCSecretIOSApp: App {
    @UIApplicationDelegateAdaptor(KCSecretIOSAppDelegate.self) private var appDelegate
    @Environment(\.scenePhase) private var scenePhase
    @State private var model = KCSecretIOSAppModel()

    var body: some Scene {
        WindowGroup {
            IOSRootView(model: model)
                .task { await model.start() }
                .onOpenURL { model.handleIncomingURL($0) }
                .onChange(of: scenePhase) { _, phase in
                    guard phase == .active else { return }
                    if model.core.sync.lastCompletedAt.map({ Date().timeIntervalSince($0) >= 3 }) ?? true {
                        Task { await model.sync(.foreground) }
                    }
                    if KCSecretIOSAppDelegate.consumePendingOpenApprovalsFromPush() {
                        model.openApprovalsFromNotification()
                    } else {
                        Task { await model.refreshApprovals() }
                    }
                }
                .onChange(of: model.core.sync.lastCompletedAt) { _, _ in
                    model.reconcileFromLastSync()
                }
        }
        .commands {
            CommandMenu("이동") {
                ForEach(IOSAppTab.allCases) { tab in
                    Button(tab.title) { model.selectedTab = tab }
                        .keyboardShortcut(tab.shortcutKey, modifiers: .command)
                        .disabled(!model.core.vault.isUnlocked)
                }
                Divider()
                Button("새로 고침") { Task { await model.refreshCurrentSection() } }
                    .keyboardShortcut("r", modifiers: .command)
                    .disabled(!model.core.vault.isUnlocked)
                Button("Mac 연결") {
                    model.selectedTab = .macs
                    model.isPresentingMacConnect = true
                }
                .keyboardShortcut("n", modifiers: .command)
                .disabled(!model.core.vault.isUnlocked)
            }
        }
    }
}
