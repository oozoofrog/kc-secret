import CoreImage.CIFilterBuiltins
import CryptoKit
import KcSecretDesign
import KcSecretDomain
import KcSecretProtocol
import Observation
import OSLog
import SwiftUI
import UIKit

extension Logger {
    /// Mac connection sharing on both devices; see also `sealed-frame-listener` / `sealed-frame-client`.
    static let macShare = Logger(subsystem: "dev.oozoofrog.RemoteSudo", category: "mac-share")
}

/// A Mac connection another device is handing to this one.
struct IncomingMacShare: Equatable {
    let invite: MacShareInvite
    let code: String
    var failure: String?
    var canRetry = false
}

/// Sharing side: shows a QR, waits for one device, and sends the connection after the user confirms the code.
/// Owned by `MacHubView` for as long as the sheet is presented, so view refreshes never restart it.
@MainActor @Observable
final class MacShareSession: Identifiable {
    enum Phase: Equatable {
        case preparing
        case waiting(MacShareInvite, link: String)
        case confirming(MacShareInvite, deviceName: String, code: String)
        case sending
        case sent(deviceName: String)
        case failed(String)

        var logDescription: String {
            switch self {
            case .preparing: "preparing"
            case let .waiting(invite, _): "waiting (port \(invite.port), hosts \(invite.hosts))"
            case let .confirming(_, deviceName, _): "confirming code with \(deviceName)"
            case .sending: "sending (owner check)"
            case let .sent(deviceName): "sent to \(deviceName)"
            case let .failed(message): "failed: \(message)"
            }
        }
    }

    private static var log: Logger { .macShare }

    private(set) var phase: Phase = .preparing {
        didSet { Self.log.notice("share screen: \(self.phase.logDescription, privacy: .public)") }
    }
    let profile: RemoteHostProfile
    let includesPassword: Bool
    private let model: KCSecretIOSAppModel
    @ObservationIgnored private var listener: SealedFrameListener<MacShareRequest>?
    @ObservationIgnored private var decision: CheckedContinuation<Bool, Never>?
    @ObservationIgnored private var expiryTask: Task<Void, Never>?
    /// Bumped by every `start()` and `stop()`; work from an older QR must not overwrite the current screen.
    @ObservationIgnored private var generation = 0
    @ObservationIgnored private var hasStarted = false

    init(profile: RemoteHostProfile, model: KCSecretIOSAppModel) {
        self.profile = profile
        self.model = model
        includesPassword = profile.authKind.requiresPassword && model.remoteHosts.hasUsableCredential(profile)
    }

    /// First presentation only; `restart()` makes a new QR on request.
    func startIfNeeded() async {
        guard !hasStarted else { return }
        hasStarted = true
        await start()
    }

    func restart() async {
        Self.log.notice("user tapped 새 QR 만들기")
        await start()
    }

    private func start() async {
        stop()
        let current = generation
        phase = .preparing
        let hosts = LocalNetworkAddresses.current()
        guard !hosts.isEmpty else {
            Self.log.notice("share: no reachable address")
            phase = .failed("이 기기가 Wi-Fi나 Tailscale에 연결되어 있지 않습니다. 연결한 뒤 새 QR을 만드세요.")
            return
        }
        let key = Curve25519.KeyAgreement.PrivateKey()
        let draft = MacShareInvite(
            macName: profile.displayTitle,
            sharerName: model.deviceName,
            sharerKey: key.publicKey.rawRepresentation,
            hosts: hosts,
            port: 0
        )
        let listener = SealedFrameListener<MacShareRequest>(invite: draft, sharerPrivateKey: key) { [weak self] request in
            guard let self else { return MacShareReply(accepted: false, message: "공유하는 기기에서 화면을 닫았습니다.") }
            return await self.decide(request, generation: current)
        }
        do {
            let port = try await listener.start()
            guard current == generation else { return listener.stop() }
            let invite = MacShareInvite(
                shareID: draft.shareID, macName: draft.macName, sharerName: draft.sharerName,
                sharerKey: draft.sharerKey, hosts: hosts, port: port, expiresAt: draft.expiresAt
            )
            self.listener = listener
            phase = .waiting(invite, link: try MacShareCodec.encode(invite))
            scheduleExpiry(invite, generation: current)
            Self.log.notice("share \(current): listening on port \(port) with \(hosts.count) address(es)")
        } catch {
            listener.stop()
            guard current == generation else { return }
            Self.log.error("share \(current): listener failed: \(String(describing: error), privacy: .public)")
            phase = .failed("공유를 준비하지 못했습니다. \(error.localizedDescription)")
        }
    }

    /// Runs when a device scans the QR; returns only after the user decides (or the share ends).
    private func decide(_ request: MacShareRequest, generation current: Int) async -> MacShareReply {
        guard current == generation, case let .waiting(invite, _) = phase, !invite.isExpired() else {
            Self.log.notice("share \(current): request refused, share no longer waiting")
            return MacShareReply(accepted: false, message: "공유가 끝났습니다. 공유하는 기기에서 새 QR을 만드세요.")
        }
        let code = MacShareExchange.code(sharerKey: invite.sharerKey, receiverKey: request.receiverKey, shareID: invite.shareID)
        phase = .confirming(invite, deviceName: request.deviceName, code: code)
        Self.log.notice("share \(current): request received, waiting for the code check")
        let confirmed = await withCheckedContinuation { decision = $0 }
        Self.log.notice("share \(current): code check \(confirmed ? "confirmed" : "declined", privacy: .public)")
        guard confirmed else {
            if current == generation, case .confirming = phase {
                phase = .failed("공유를 취소했습니다. 다시 공유하려면 새 QR을 만드세요.")
            }
            return MacShareReply(accepted: false, message: "공유하는 기기에서 공유를 취소했습니다.")
        }
        phase = .sending
        do {
            try await model.confirmOwner(reason: "\(profile.displayTitle) 연결을 \(request.deviceName)에 공유")
            let password = includesPassword ? try await model.remoteHosts.resolvePassword(for: profile) : nil
            let sealed = try MacShareExchange.sealConnection(SharedMacConnection(profile: profile, password: password), for: request)
            Self.log.notice("share \(current): sending connection (password included: \(password != nil))")
            if current == generation { phase = .sent(deviceName: request.deviceName) }
            return MacShareReply(accepted: true, sealedConnection: sealed)
        } catch {
            Self.log.error("share \(current): owner check or password failed: \(String(describing: error), privacy: .public)")
            if current == generation { phase = .failed("공유하지 못했습니다. \(error.localizedDescription)") }
            return MacShareReply(accepted: false, message: "공유하는 기기에서 본인 인증이나 암호 확인을 마치지 못했습니다.")
        }
    }

    func confirm() {
        Self.log.notice("user tapped 코드 일치 · 공유 (pending request: \(self.decision != nil))")
        resolve(true)
    }

    func decline() {
        Self.log.notice("user tapped 코드가 다름 · 취소 (pending request: \(self.decision != nil))")
        resolve(false)
    }

    func stop() {
        if listener != nil { Self.log.notice("share \(self.generation): stopped") }
        generation += 1
        resolve(false)
        expiryTask?.cancel()
        expiryTask = nil
        listener?.stop()
        listener = nil
    }

    private func resolve(_ value: Bool) {
        decision?.resume(returning: value)
        decision = nil
    }

    private func scheduleExpiry(_ invite: MacShareInvite, generation current: Int) {
        expiryTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(max(1, invite.expiresAt.timeIntervalSinceNow)))
            guard !Task.isCancelled, let self, current == self.generation else { return }
            switch self.phase {
            case .waiting, .confirming:
                Self.log.notice("share \(current): expired")
                self.stop()
                self.phase = .failed("QR이 만료되었습니다. 새 QR을 만드세요.")
            default:
                break
            }
        }
    }
}

/// `다른 기기에 공유`: QR → code comparison → Face ID → sent.
struct MacShareSheet: View {
    let session: MacShareSession
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
                    content
                }
                .padding(DesignTokens.Spacing.lg)
            }
            .remoteSudoCanvas()
            .navigationTitle("\(session.profile.displayTitle) 공유")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("닫기") {
                        Logger.macShare.notice("user tapped 닫기 on the share screen")
                        dismiss()
                    }
                    .accessibilityIdentifier("mac-share-close")
                }
            }
            .task { await session.startIfNeeded() }
            .onAppear { Logger.macShare.notice("share screen appeared") }
            .onDisappear { Logger.macShare.notice("share screen disappeared") }
        }
    }

    @ViewBuilder
    private var content: some View {
        switch session.phase {
        case .preparing:
            ProgressView("QR 준비 중…")
                .frame(maxWidth: .infinity, minHeight: 200)
        case let .waiting(invite, link):
            waitingCard(invite: invite, link: link)
        case let .confirming(invite, deviceName, code):
            confirmCard(invite: invite, deviceName: deviceName, code: code)
        case .sending:
            ProgressView("본인 인증 중…")
                .frame(maxWidth: .infinity, minHeight: 200)
        case let .sent(deviceName):
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
                Label("\(deviceName)에 \(session.profile.displayTitle) 연결을 보냈습니다.", systemImage: "checkmark.circle.fill")
                    .font(DesignTokens.Typography.headline)
                Button("닫기") {
                    Logger.macShare.notice("user tapped 닫기 after sending")
                    dismiss()
                }
                .remoteSudoPrimaryAction()
                .accessibilityIdentifier("mac-share-done")
            }
            .remoteSudoCard()
        case let .failed(message):
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
                StatusBannerView(kind: .error, text: message)
                Button {
                    Task { await session.restart() }
                } label: {
                    RemoteSudoActionLabel("새 QR 만들기", systemImage: "qrcode")
                }
                .remoteSudoPrimaryAction()
                .accessibilityIdentifier("mac-share-restart")
            }
        }
    }

    private func waitingCard(invite: MacShareInvite, link: String) -> some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            RemoteSudoSectionHeader(title: "받을 기기에서 스캔")
            if let image = QRImageRenderer.image(for: link) {
                Image(uiImage: image)
                    .interpolation(.none)
                    .resizable()
                    .scaledToFit()
                    .frame(maxWidth: 280)
                    .frame(maxWidth: .infinity)
                    .accessibilityLabel("\(invite.macName) 공유 QR 코드")
            }
            Text("받을 iPhone이나 iPad의 RemoteSudo에서 ‘Mac 연결 › QR 코드 스캔’으로 찍으세요. 두 기기가 같은 Wi-Fi나 Tailscale에 있어야 합니다.")
                .font(DesignTokens.Typography.footnote)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            Label(
                session.includesPassword ? "주소·사용자 이름·접속 암호를 보냅니다." : "주소와 사용자 이름을 보냅니다. 저장된 접속 암호가 없습니다.",
                systemImage: session.includesPassword ? "key.fill" : "key.slash"
            )
            .font(DesignTokens.Typography.footnote)
            expiryLabel(invite)
        }
        .remoteSudoCard(elevated: true)
    }

    private func confirmCard(invite: MacShareInvite, deviceName: String, code: String) -> some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            RemoteSudoSectionHeader(title: "코드 대조")
            Text("\(deviceName) 화면에 보이는 코드와 같은지 확인하세요.")
                .font(DesignTokens.Typography.callout)
            Text(code)
                .font(DesignTokens.Typography.display.weight(.bold).monospaced())
                .monospacedDigit()
                .frame(maxWidth: .infinity)
                .accessibilityLabel("확인 코드 \(code.map(String.init).joined(separator: " "))")
            Button(action: session.confirm) {
                RemoteSudoActionLabel("코드 일치 · 공유", systemImage: "checkmark.shield")
            }
            .remoteSudoPrimaryAction()
            .accessibilityIdentifier("mac-share-confirm")
            Button(role: .cancel, action: session.decline) {
                RemoteSudoActionLabel("코드가 다름 · 취소", systemImage: "xmark")
            }
            .remoteSudoSecondaryAction()
            .accessibilityIdentifier("mac-share-decline")
            expiryLabel(invite)
        }
        .remoteSudoCard(elevated: true, emphasized: true)
    }

    private func expiryLabel(_ invite: MacShareInvite) -> some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            let remaining = invite.remainingSeconds(asOf: context.date)
            Label("\(remaining / 60):\(String(format: "%02d", remaining % 60)) 후 만료", systemImage: "clock")
                .monospacedDigit()
                .font(DesignTokens.Typography.caption)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
        }
    }
}

/// Receiving side card inside `Mac 연결`.
struct IncomingMacShareCard: View {
    let share: IncomingMacShare
    let onRetry: () -> Void
    let onCancel: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            RemoteSudoSectionHeader(title: "Mac 연결 받기")
            LabeledContent("Mac", value: share.invite.macName)
                .font(DesignTokens.Typography.callout)
            LabeledContent("보내는 기기", value: share.invite.sharerName)
                .font(DesignTokens.Typography.callout)
            Text(share.code)
                .font(DesignTokens.Typography.display.weight(.bold).monospaced())
                .monospacedDigit()
                .frame(maxWidth: .infinity)
                .accessibilityLabel("확인 코드 \(share.code.map(String.init).joined(separator: " "))")
            if let failure = share.failure {
                StatusBannerView(kind: .error, text: failure)
                if share.canRetry {
                    Button {
                        Logger.macShare.notice("user tapped 다시 시도 on the incoming share card")
                        onRetry()
                    } label: {
                        RemoteSudoActionLabel("다시 시도", systemImage: "arrow.clockwise")
                    }
                    .remoteSudoPrimaryAction()
                    .accessibilityIdentifier("mac-share-receive-retry")
                }
            } else {
                HStack(spacing: DesignTokens.Spacing.sm) {
                    ProgressView()
                    Text("\(share.invite.sharerName)에서 같은 코드를 확인하고 ‘코드 일치 · 공유’를 누르면 연결이 저장됩니다.")
                }
                .font(DesignTokens.Typography.footnote)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
            Button(role: .cancel) {
                Logger.macShare.notice("user tapped \(share.failure == nil ? "취소" : "닫기", privacy: .public) on the incoming share card")
                onCancel()
            } label: {
                RemoteSudoActionLabel(share.failure == nil ? "취소" : "닫기", systemImage: "xmark")
            }
            .remoteSudoSecondaryAction()
            .accessibilityIdentifier("mac-share-receive-cancel")
        }
        .remoteSudoCard(elevated: true, emphasized: true)
    }
}

enum QRImageRenderer {
    static func image(for text: String) -> UIImage? {
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(text.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 10, y: 10)),
              let cgImage = CIContext().createCGImage(output, from: output.extent) else { return nil }
        return UIImage(cgImage: cgImage)
    }
}
