import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import LocalAuthentication
import Observation
import SwiftUI
import UIKit
import UserNotifications
import UserNotificationsUI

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

private enum NCEPresenceError: LocalizedError {
    case unavailable
    case unsuccessful

    var errorDescription: String? {
        switch self {
        case .unavailable: "Face ID 또는 기기 암호를 사용할 수 없습니다."
        case .unsuccessful: "본인 인증을 완료하지 못했습니다."
        }
    }
}

private struct NCEUserPresenceAuthenticator: UserPresenceAuthenticator {
    let authBox: SingleUseAuthContextBox

    func authenticate(reason: String) async throws -> ApprovalAuthMethod {
        do {
            let context = try await evaluate(.deviceOwnerAuthenticationWithBiometrics, reason: reason)
            authBox.store(context)
            return .localBiometrics
        } catch let error as LAError where [
            .biometryNotAvailable, .biometryNotEnrolled, .biometryLockout, .userFallback
        ].contains(error.code) {
            try Task.checkCancellation()
            let context = try await evaluate(.deviceOwnerAuthentication, reason: reason)
            authBox.store(context)
            return .localPasscode
        }
    }

    private func evaluate(_ policy: LAPolicy, reason: String) async throws -> LAContext {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(policy, error: &error) else {
            context.invalidate()
            if let error { throw error }
            throw NCEPresenceError.unavailable
        }
        do {
            guard try await context.evaluatePolicy(policy, localizedReason: reason) else {
                context.invalidate()
                throw NCEPresenceError.unsuccessful
            }
            return context
        } catch {
            context.invalidate()
            throw error
        }
    }
}

@MainActor @Observable
final class PushApprovalExtensionModel {
    enum Phase: Equatable {
        case loading
        case needsSetup
        case syncDisabled
        case empty
        case loadFailed(String)
        case ready(InboxItem)
        case authenticating(InboxItem, RemoteApprovalAction)
        case completed(title: String, detail: String, isPositive: Bool)
    }

    var phase: Phase = .loading
    var inlineError: String?
    var fallbackTitle: String = "RemoteSudo 승인 요청"
    var fallbackBody: String = "Mac에서 보안 키 접근 승인을 요청했습니다."

    private let deviceClass: AppleDeviceClass = UIDevice.current.userInterfaceIdiom == .pad ? .iPad : .iPhone
    private let identityStore = SharedDeviceIdentityStore()
    private let authBox = SingleUseAuthContextBox()
    private var settings = DeviceSettings()
    private var inbox: ApprovalInbox?
    private var statusFeed: StatusFeed?
    private var loadTask: Task<Void, Never>?

    var onDismissRequested: (() -> Void)?
    var onOpenAppRequested: (() -> Void)?
    var onLayoutChanged: (() -> Void)?

    func load(notification: UNNotification) {
        let content = notification.request.content
        if !content.title.isEmpty { fallbackTitle = content.title }
        if !content.body.isEmpty { fallbackBody = content.body }
        reload()
    }

    func reload() {
        loadTask?.cancel()
        inlineError = nil
        phase = .loading
        onLayoutChanged?()

        loadTask = Task { [weak self] in
            guard let self else { return }
            await self.performLoad()
        }
    }

    private func performLoad() async {
        guard let deviceID = identityStore.loadDeviceID() else {
            phase = .needsSetup
            onLayoutChanged?()
            return
        }
        let loadedSettings = identityStore.loadDeviceSettings() ?? DeviceSettings()
        settings = loadedSettings
        guard loadedSettings.cloudKitSyncEnabled else {
            phase = .syncDisabled
            onLayoutChanged?()
            return
        }

        let inbox = ensureInbox(deviceID: deviceID)
        do {
            try await inbox.refresh(forceTrailing: true)
            if inbox.items.isEmpty {
                try await Task.sleep(for: .milliseconds(900))
                try await inbox.refresh(forceTrailing: true)
            }
            if let first = inbox.items.first {
                phase = .ready(first)
            } else {
                phase = .empty
            }
        } catch is CancellationError {
            return
        } catch {
            phase = .loadFailed(inbox.lastRefreshError ?? error.localizedDescription)
        }
        onLayoutChanged?()
    }

    func availableActions(for item: InboxItem) -> [PushApprovalActionID] {
        var actions = PushApprovalActionID.availableActions(
            for: item.presentation, deviceClass: deviceClass, settings: settings
        )
        if inlineError != nil, !actions.contains(.openApp) {
            actions.append(.openApp)
        }
        return actions
    }

    func triggerAction(_ actionID: PushApprovalActionID) {
        if actionID == .openApp {
            onOpenAppRequested?()
            return
        }
        Task { [weak self] in
            guard let self else { return }
            if await self.handleAction(actionID) {
                self.onDismissRequested?()
            }
        }
    }

    func handleAction(_ actionID: PushApprovalActionID) async -> Bool {
        if let loadTask { await loadTask.value }
        guard let remoteAction = actionID.remoteAction else { return false }

        let targetItem: InboxItem? = switch phase {
        case .ready(let item): item
        default: inbox?.items.first
        }
        guard let item = targetItem, let inbox else {
            phase = .empty
            onLayoutChanged?()
            return true
        }

        inlineError = nil
        phase = .authenticating(item, remoteAction)
        onLayoutChanged?()
        defer { authBox.invalidate() }

        await inbox.respond(id: item.id, action: remoteAction)

        if !inbox.items.contains(where: { $0.id == item.id }) {
            let statusText = statusFeed?.current?.text
            let title: String
            let detail: String
            let isPositive: Bool
            if statusText == "다른 기기에서 먼저 응답했습니다." {
                title = "이미 처리된 요청"
                detail = "다른 기기에서 먼저 응답했습니다."
                isPositive = true
            } else if remoteAction == .deny {
                title = "요청을 거절했습니다"
                detail = "Mac에 거절 응답을 전달했습니다."
                isPositive = false
            } else {
                title = remoteAction == .approveForSession ? "5분간 허용 완료" : "FIDO 승인 완료"
                detail = "Secure Enclave 서명을 Mac에 전달했습니다."
                isPositive = true
            }
            phase = .completed(title: title, detail: detail, isPositive: isPositive)
            onLayoutChanged?()
            let generator = UINotificationFeedbackGenerator()
            generator.notificationOccurred(isPositive ? .success : .warning)
            UNUserNotificationCenter.current().removeAllDeliveredNotifications()
            try? await Task.sleep(for: .milliseconds(1000))
            return true
        }

        let updated = inbox.items.first(where: { $0.id == item.id }) ?? item
        if case .failed(let reason) = updated.submissionState {
            inlineError = reason
        } else {
            inlineError = "본인 인증이 취소되었거나 완료되지 않았습니다."
        }
        UINotificationFeedbackGenerator().notificationOccurred(.error)
        phase = .ready(updated)
        onLayoutChanged?()
        return false
    }

    func blockReason(for item: InboxItem) -> String? {
        item.presentation.blockReason(deviceClass: deviceClass, settings: settings)
    }

    private func ensureInbox(deviceID: UUID) -> ApprovalInbox {
        if let inbox { return inbox }
        let group = KeychainMasterKeyringStore.resolveAccessGroup()
        let keyring = KeychainMasterKeyringStore(accessGroup: group, allowLocalOSSFallback: true)
        #if targetEnvironment(simulator)
        let baseSigner = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: true)
        #else
        let baseSigner = SecureEnclaveDeviceKeyProvider(accessGroup: group, allowSoftwareFallback: false)
        #endif
        let signer = AuthBoundSecureEnclaveSigner(base: baseSigner, authBox: authBox)
        let identity = DeviceIdentity(
            id: deviceID,
            name: UIDevice.current.name,
            deviceClass: deviceClass,
            signer: signer
        )
        let relay = CloudKitPrivateDatabaseTransport()
        let status = StatusFeed()
        let created = ApprovalInbox(
            vault: EncryptedVaultStore(keyringStore: keyring),
            identity: identity,
            authenticator: NCEUserPresenceAuthenticator(authBox: authBox),
            trustedDirectory: TrustedDeviceDirectory(),
            transportSelector: RelayTransportSelector(cloudKitTransport: relay),
            settings: { [weak self] in self?.settings ?? DeviceSettings() },
            status: status
        )
        self.statusFeed = status
        self.inbox = created
        return created
    }
}

private struct PushApprovalCardView: View {
    let model: PushApprovalExtensionModel

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            switch model.phase {
            case .loading:
                loadingView
            case .needsSetup:
                VStack(alignment: .leading, spacing: 10) {
                    infoView(
                        icon: "iphone.badge.exclamationmark",
                        tint: .orange,
                        title: "초기 동기화가 필요합니다",
                        detail: "RemoteSudo 앱을 한 번 열어 기기 식별자를 연결하면 푸시에서 바로 승인할 수 있습니다."
                    )
                    openAppButton
                }
            case .syncDisabled:
                VStack(alignment: .leading, spacing: 10) {
                    infoView(
                        icon: "icloud.slash",
                        tint: .secondary,
                        title: "CloudKit 동기화 꺼짐",
                        detail: "앱의 Mac 연결 탭에서 CloudKit 자동 동기화를 켜세요."
                    )
                    openAppButton
                }
            case .empty:
                infoView(
                    icon: "checkmark.shield",
                    tint: .secondary,
                    title: "대기 중인 요청이 없습니다",
                    detail: "이미 처리되었거나 시간이 만료된 요청입니다."
                )
            case .loadFailed(let reason):
                VStack(alignment: .leading, spacing: 10) {
                    infoView(
                        icon: "exclamationmark.icloud",
                        tint: .red,
                        title: "승인 요청을 불러오지 못했습니다",
                        detail: reason
                    )
                    HStack(spacing: 8) {
                        Button {
                            model.reload()
                        } label: {
                            Label("다시 불러오기", systemImage: "arrow.clockwise")
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)

                        openAppButton
                    }
                }
            case .ready(let item):
                approvalCard(item: item, busyMessage: nil)
            case .authenticating(let item, let action):
                approvalCard(
                    item: item,
                    busyMessage: action == .deny ? "거절 응답 전송 중…" : "Face ID · FIDO 서명 중…"
                )
            case let .completed(title, detail, isPositive):
                infoView(
                    icon: isPositive ? "checkmark.seal.fill" : "hand.raised.fill",
                    tint: isPositive ? .green : .orange,
                    title: title,
                    detail: detail
                )
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(16)
    }

    private var loadingView: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(model.fallbackTitle).font(.headline)
            Text(model.fallbackBody).font(.subheadline).foregroundStyle(.secondary)
            HStack(spacing: 8) {
                ProgressView()
                Text("승인 요청 세부 정보를 불러오는 중…")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .padding(.top, 4)
        }
    }

    private func infoView(icon: String, tint: Color, title: String, detail: String) -> some View {
        HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon)
                .font(.title2)
                .foregroundStyle(tint)
            VStack(alignment: .leading, spacing: 4) {
                Text(title).font(.headline)
                Text(detail).font(.subheadline).foregroundStyle(.secondary)
            }
        }
    }

    private func approvalCard(item: InboxItem, busyMessage: String?) -> some View {
        let presentation = item.presentation
        let request = item.envelope.request
        return VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .center, spacing: 8) {
                Image(systemName: presentation.systemImage)
                    .font(.title3)
                    .foregroundStyle(.indigo)
                Text(presentation.actionTitle)
                    .font(.headline)
                Spacer()
                if request.requiresHighAssuranceApproval {
                    Text("엄격")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Color.orange.opacity(0.16), in: Capsule())
                        .foregroundStyle(.orange)
                }
            }

            if !presentation.targetSummary.isEmpty {
                Text(presentation.targetSummary)
                    .font(.subheadline.weight(.medium))
                    .lineLimit(3)
            }

            VStack(alignment: .leading, spacing: 4) {
                metaRow("요청 기기", presentation.requesterLabel)
                if let caller = request.callerProcess, !caller.isEmpty {
                    metaRow("요청 앱", caller)
                }
                if let directory = request.workingDirectory, !directory.isEmpty {
                    metaRow("작업 경로", directory)
                }
                HStack {
                    Text("남은 시간").font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Text(request.expiresAt, style: .relative)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }

            if let block = model.blockReason(for: item) {
                Label(block, systemImage: "lock.fill")
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }

            if let error = model.inlineError {
                Label(error, systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote)
                    .foregroundStyle(.red)
            }

            if let busyMessage {
                HStack(spacing: 8) {
                    ProgressView()
                    Text(busyMessage).font(.footnote.weight(.medium))
                }
                .padding(.top, 4)
            } else {
                actionButtons(for: item)
                    .padding(.top, 4)
            }
        }
    }

    @ViewBuilder
    private func actionButtons(for item: InboxItem) -> some View {
        let actions = model.availableActions(for: item)
        VStack(spacing: 8) {
            if actions.contains(.approve) {
                Button {
                    model.triggerAction(.approve)
                } label: {
                    Label(PushApprovalActionID.approve.title, systemImage: PushApprovalActionID.approve.systemImage)
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .tint(.indigo)
                .controlSize(.regular)
            }

            HStack(spacing: 8) {
                if actions.contains(.approveSession) {
                    Button {
                        model.triggerAction(.approveSession)
                    } label: {
                        Label(
                            PushApprovalActionID.approveSession.title,
                            systemImage: PushApprovalActionID.approveSession.systemImage
                        )
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.regular)
                }

                if actions.contains(.openApp) {
                    Button {
                        model.triggerAction(.openApp)
                    } label: {
                        Label(
                            PushApprovalActionID.openApp.title,
                            systemImage: PushApprovalActionID.openApp.systemImage
                        )
                        .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.regular)
                }

                if actions.contains(.deny) {
                    Button(role: .destructive) {
                        model.triggerAction(.deny)
                    } label: {
                        Label(PushApprovalActionID.deny.title, systemImage: PushApprovalActionID.deny.systemImage)
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.regular)
                }
            }
        }
    }

    private var openAppButton: some View {
        Button {
            model.triggerAction(.openApp)
        } label: {
            Label(PushApprovalActionID.openApp.title, systemImage: PushApprovalActionID.openApp.systemImage)
        }
        .buttonStyle(.bordered)
        .controlSize(.small)
    }

    private func metaRow(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Text(label).font(.caption).foregroundStyle(.secondary)
            Spacer(minLength: 8)
            Text(value)
                .font(.caption)
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }
}

@MainActor
final class NotificationViewController: UIViewController, @MainActor UNNotificationContentExtension {
    private let model = PushApprovalExtensionModel()
    private var hostingController: UIHostingController<PushApprovalCardView>?

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .systemBackground

        model.onDismissRequested = { [weak self] in
            self?.extensionContext?.dismissNotificationContentExtension()
        }
        model.onOpenAppRequested = { [weak self] in
            self?.extensionContext?.performNotificationDefaultAction()
        }
        model.onLayoutChanged = { [weak self] in
            DispatchQueue.main.async {
                self?.updatePreferredHeight()
            }
        }

        let host = UIHostingController(rootView: PushApprovalCardView(model: model))
        host.view.backgroundColor = .clear
        host.view.translatesAutoresizingMaskIntoConstraints = false
        addChild(host)
        view.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.topAnchor.constraint(equalTo: view.topAnchor),
            host.view.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            host.view.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        host.didMove(toParent: self)
        hostingController = host
        preferredContentSize = CGSize(width: view.bounds.width, height: 220)
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        updatePreferredHeight()
    }

    func didReceive(_ notification: UNNotification) {
        model.load(notification: notification)
        updatePreferredHeight()
    }

    func didReceive(
        _ response: UNNotificationResponse,
        completionHandler completion: @escaping (UNNotificationContentExtensionResponseOption) -> Void
    ) {
        guard let actionID = PushApprovalActionID(rawValue: response.actionIdentifier) else {
            completion(.dismissAndForwardAction)
            return
        }
        if actionID == .openApp {
            extensionContext?.performNotificationDefaultAction()
            completion(.dismiss)
            return
        }

        Task { @MainActor [weak self] in
            guard let self else {
                completion(.dismiss)
                return
            }
            let shouldDismiss = await self.model.handleAction(actionID)
            self.updatePreferredHeight()
            completion(shouldDismiss ? .dismiss : .doNotDismiss)
        }
    }

    private func updatePreferredHeight() {
        guard let hostView = hostingController?.view else { return }
        let width = view.bounds.width > 0 ? view.bounds.width : 360
        let target = hostView.systemLayoutSizeFitting(
            CGSize(width: width, height: UIView.layoutFittingCompressedSize.height),
            withHorizontalFittingPriority: .required,
            verticalFittingPriority: .fittingSizeLevel
        )
        let clampedHeight = min(max(target.height, 130), 380)
        if abs(preferredContentSize.height - clampedHeight) > 1 {
            preferredContentSize = CGSize(width: width, height: clampedHeight)
        }
    }
}
