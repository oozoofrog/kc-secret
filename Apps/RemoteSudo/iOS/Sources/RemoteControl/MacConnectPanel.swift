import KcSecretDesign
import KcSecretProtocol
import SwiftUI

/// `+ Mac 연결`: QR scan, invite link paste, and 6-digit SAS confirmation.
/// Presented as a `.sheet` on compact width and an anchored `.popover` on regular width.
struct MacConnectPanel: View {
    @Bindable var model: KCSecretIOSAppModel
    let startsWithScanner: Bool
    @Environment(\.dismiss) private var dismiss
    @State private var showingScanner = false
    @State private var showingHelp = false

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
                    if let share = model.incomingShare {
                        IncomingMacShareCard(share: share, onRetry: model.retryMacShare, onCancel: model.cancelMacShare)
                    } else if let invite = model.parsedInvite, let sas = model.pairingSASCode {
                        sasCard(invite: invite, sas: sas)
                    } else {
                        entryCard
                        iCloudCard
                    }

                    // Errors stay inside the panel and keep the typed link so the user can retry.
                    if let error = model.pairingErrorMessage {
                        StatusBannerView(kind: .error, text: error)
                    }
                }
                .padding(DesignTokens.Spacing.lg)
            }
            .remoteSudoCanvas()
            .navigationTitle("Mac 연결")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("닫기") { dismiss() }
                        .keyboardShortcut(.cancelAction)
                }
                ToolbarItem(placement: .primaryAction) {
                    Button { showingHelp = true } label: {
                        Label("연결 도움말", systemImage: "questionmark.circle")
                    }
                }
            }
            .sheet(isPresented: $showingScanner) {
                QRCodeScannerSheet(
                    onScanned: { model.applyPairingLink($0) },
                    onPasteFromClipboard: { model.pastePairingLinkFromClipboard() }
                )
            }
            .sheet(isPresented: $showingHelp) { IOSPairingHelpSheetView() }
            .onAppear {
                if startsWithScanner, model.parsedInvite == nil, model.incomingShare == nil { showingScanner = true }
            }
        }
    }

    // MARK: Entry

    private var entryCard: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            RemoteSudoSectionHeader(title: "QR · 초대 링크")

            Button { showingScanner = true } label: {
                RemoteSudoActionLabel("QR 코드 스캔", systemImage: "qrcode.viewfinder")
            }
            .remoteSudoPrimaryAction()
            .disabled(model.isConfirmingPairing)

            Button(action: model.pastePairingLinkFromClipboard) {
                RemoteSudoActionLabel("클립보드 붙여넣기", systemImage: "doc.on.clipboard")
            }
            .remoteSudoSecondaryAction()
            .disabled(model.isConfirmingPairing)

            TextField("Mac 초대 링크", text: $model.pairingLinkInput)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .font(DesignTokens.Typography.callout)
                .padding(DesignTokens.Spacing.sm)
                .frame(minHeight: IOSLayout.minTapTarget)
                .background(
                    DesignTokens.Colors.surfaceElevated,
                    in: RoundedRectangle(cornerRadius: DesignTokens.Radius.lg, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: DesignTokens.Radius.lg, style: .continuous)
                        .strokeBorder(DesignTokens.Colors.border, lineWidth: IOSLayout.cardBorderWidth)
                )
                .submitLabel(.go)
                .onSubmit { model.applyPairingLink(model.pairingLinkInput) }
                .disabled(model.isConfirmingPairing)
                .accessibilityIdentifier("mac-connect-link-field")

            Button("6자리 코드 확인") { model.applyPairingLink(model.pairingLinkInput) }
                .remoteSudoSecondaryAction()
                .disabled(model.pairingLinkInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                          || model.isConfirmingPairing)

            Button(action: model.copyPublicKey) {
                Label("공개 키 복사", systemImage: "key.horizontal")
                    .frame(minHeight: IOSLayout.minTapTarget)
            }
            .buttonStyle(.borderless)
            .font(DesignTokens.Typography.footnote.weight(.semibold))
        }
        .remoteSudoCard()
    }

    private var iCloudCard: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
            RemoteSudoSectionHeader(title: "iCloud 자동 연결")
            Text("같은 Apple 계정으로 로그인한 Mac은 동기화 후 내 Mac에 자동으로 추가됩니다.")
                .font(DesignTokens.Typography.footnote)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            Button {
                Task { await model.sync(.userInitiated) }
            } label: {
                if model.core.sync.phase == .syncing {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        ProgressView()
                        Text("동기화 중…")
                    }
                    .frame(maxWidth: .infinity, minHeight: IOSLayout.minTapTarget)
                } else {
                    RemoteSudoActionLabel("지금 동기화", systemImage: "arrow.clockwise.icloud")
                }
            }
            .remoteSudoSecondaryAction()
            .disabled(!model.cloudKitSyncEnabled || model.core.sync.phase == .syncing)
        }
        .remoteSudoCard()
    }

    // MARK: SAS

    /// Tells the user whether the Mac has this device's key, i.e. whether a code can appear on the Mac at all.
    @ViewBuilder
    private var keyDeliveryStatus: some View {
        switch model.pairingKeyDelivery {
        case .idle, .sending:
            HStack(spacing: DesignTokens.Spacing.sm) {
                ProgressView()
                Text("Mac으로 이 기기의 공개 키를 보내는 중…")
            }
            .font(DesignTokens.Typography.footnote)
            .foregroundStyle(DesignTokens.Colors.textSecondary)
        case .delivered:
            Label("Mac에 공개 키를 보냈습니다. Mac 화면에 나타난 6자리 코드와 같은지 확인하세요.", systemImage: "checkmark.circle.fill")
                .font(DesignTokens.Typography.footnote)
                .foregroundStyle(DesignTokens.Colors.textPrimary)
        case let .failed(message):
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
                Label(message, systemImage: "exclamationmark.triangle.fill")
                    .font(DesignTokens.Typography.footnote)
                    .foregroundStyle(DesignTokens.Colors.danger)
                Button("다시 보내기", systemImage: "arrow.clockwise", action: model.sendPairingKeyToMac)
                    .remoteSudoSecondaryAction()
                manualKeyFallback
            }
        case .unsupported:
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
                Text("이 Mac의 RemoteSudo는 공개 키 자동 전달을 지원하지 않습니다.")
                    .font(DesignTokens.Typography.footnote)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                manualKeyFallback
            }
        }
    }

    private var manualKeyFallback: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
            Button("공개 키 복사", systemImage: "doc.on.doc", action: model.copyPublicKey)
                .remoteSudoSecondaryAction()
            Text("Mac의 ‘공개 키 직접 입력’ 칸에 붙여넣으면 Mac에도 코드가 나타납니다.")
                .font(DesignTokens.Typography.caption)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
        }
    }

    private func sasCard(invite: PairingInvitePayload, sas: String) -> some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            RemoteSudoSectionHeader(title: "코드 대조")
            LabeledContent("대상 Mac", value: invite.hostDisplayName)
                .font(DesignTokens.Typography.callout)
            if let endpoint = invite.remoteEndpoint, let host = endpoint.preferredHost {
                LabeledContent("화면 공유 주소") {
                    Text("\(host):\(endpoint.rfbPort)")
                        .font(DesignTokens.Typography.captionMono)
                }
                .font(DesignTokens.Typography.callout)
            }

            keyDeliveryStatus

            Text(sas)
                .font(DesignTokens.Typography.display.weight(.bold).monospaced())
                .monospacedDigit()
                .foregroundStyle(DesignTokens.Colors.textPrimary)
                .frame(maxWidth: .infinity)
                .accessibilityLabel("확인 코드 \(sas.map(String.init).joined(separator: " "))")

            TimelineView(.periodic(from: .now, by: 1)) { context in
                let remaining = invite.remainingSeconds(asOf: context.date)
                Label {
                    Text(remaining > 0
                         ? "\(remaining / 60):\(String(format: "%02d", remaining % 60)) 후 만료"
                         : "만료됨 · Mac에서 초대를 다시 만드세요")
                        .monospacedDigit()
                } icon: {
                    Image(systemName: remaining > 0 ? "clock" : "clock.badge.exclamationmark")
                }
                .font(DesignTokens.Typography.caption)
                .foregroundStyle(remaining > 0 ? DesignTokens.Colors.textSecondary : DesignTokens.Colors.danger)
            }

            Button {
                Task { await model.confirmPairing() }
            } label: {
                if model.isConfirmingPairing {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        ProgressView()
                        Text("본인 인증 중…")
                    }
                    .frame(maxWidth: .infinity, minHeight: IOSLayout.minTapTarget)
                } else {
                    RemoteSudoActionLabel("코드 일치 · 확인", systemImage: "checkmark.shield")
                }
            }
            .remoteSudoPrimaryAction()
            .disabled(model.isConfirmingPairing)

            Text("코드가 같으면 Mac에서도 ‘코드 일치 · 기기 등록’을 누르세요. 다르면 양쪽 모두 취소하세요.")
                .font(DesignTokens.Typography.caption)
                .foregroundStyle(DesignTokens.Colors.textSecondary)

            Button(role: .cancel, action: model.clearPairingDraft) {
                RemoteSudoActionLabel("취소", systemImage: "xmark")
            }
            .remoteSudoSecondaryAction()
            .disabled(model.isConfirmingPairing)
        }
        .remoteSudoCard(elevated: true, emphasized: true)
    }
}
