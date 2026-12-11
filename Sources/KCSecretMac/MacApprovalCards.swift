import KcSecretAppCore
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretDesign
import SwiftUI

/// A labelled value that clamps to two lines by default and can be expanded, so long commands and paths
/// stay readable instead of being truncated for good.
struct ExpandableDetailRow: View {
    let label: String
    let text: String
    var monospaced: Bool = true
    var collapsedLineLimit: Int = 2

    @State private var isExpanded = false

    private var isLong: Bool {
        text.count > 72 || text.contains("\n")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(label)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .frame(width: 44, alignment: .leading)
                Text(text)
                    .font(monospaced ? .caption.monospaced() : .caption)
                    .lineLimit(isExpanded ? nil : collapsedLineLimit)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            if isLong {
                Button(isExpanded ? "접기" : "전체 보기") {
                    isExpanded.toggle()
                }
                .buttonStyle(.link)
                .font(.caption2)
                .padding(.leading, 50)
                .accessibilityLabel(isExpanded ? "\(label) 접기" : "\(label) 전체 보기")
            }
        }
    }
}

/// `요청 동작 · 대상 · 발신 기기` — the three facts a user needs before approving.
struct ApprovalIdentityBlock: View {
    let actionTitle: String
    let systemImage: String
    let target: String
    let sender: String
    var tint: Color = .orange

    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Label(actionTitle, systemImage: systemImage)
                .font(.callout.bold())
                .foregroundStyle(tint)
            ExpandableDetailRow(label: "대상", text: target.isEmpty ? "지정되지 않음" : target)
            ExpandableDetailRow(label: "발신", text: sender, monospaced: false)
        }
    }
}

/// Approval card for requests that originate on this Mac (CLI, agents), shared by the popover and the floating panel.
struct MacApprovalCardView: View {
    let item: PendingApprovalItem
    @ObservedObject var model: KCSecretMacAppModel
    @State private var ephemeralSecretInput = ""

    private var request: ApprovalRequest { item.request }

    private var presentation: ApprovalPresentation {
        ApprovalPresentation(request: request, trustedDevices: model.pairedDevices)
    }

    private var target: String {
        let parts: [String?] = [
            request.domain,
            request.keys.isEmpty ? nil : request.keys.joined(separator: ", "),
        ]
        let joined = parts.compactMap { $0 }.filter { !$0.isEmpty }.joined(separator: " · ")
        if !joined.isEmpty { return joined }
        return request.commandSummary ?? ""
    }

    private var sender: String {
        let device = (request.requesterDeviceID == nil || request.requesterDeviceID == model.localDeviceID)
            ? "이 Mac" : presentation.requesterLabel
        if let caller = request.callerProcess, !caller.isEmpty { return "\(device) · \(caller)" }
        return device
    }

    private var showsSessionCache: Bool {
        !request.keys.isEmpty && request.requiredAuthLevel == .standard
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ApprovalIdentityBlock(
                actionTitle: presentation.actionTitle,
                systemImage: presentation.systemImage,
                target: target,
                sender: sender,
                tint: request.isPermanentLease ? .red : .orange
            )
            if request.isPermanentLease {
                Label("영구 리스 승인 시 RemoteSudo 재시작 후에도 유지되며, 직접 폐기할 때까지 만료·횟수 제한 없이 실행됩니다.", systemImage: "exclamationmark.triangle.fill")
                    .font(.caption2)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let reason = request.reason, !reason.isEmpty, reason != request.commandSummary {
                ExpandableDetailRow(label: "사유", text: reason, monospaced: false)
            }
            if let command = request.commandSummary, !command.isEmpty, command != target {
                ExpandableDetailRow(label: "명령", text: command)
            }
            if let cwd = request.workingDirectory, !cwd.isEmpty {
                ExpandableDetailRow(label: "경로", text: cwd)
            }
            if request.requiresEphemeralSecretInput {
                SecureField(
                    request.actionKind == .hostGate
                        ? "Mac 관리자 암호 (1회 전달 · 저장 안 됨)"
                        : "1회 전달할 비밀 값",
                    text: $ephemeralSecretInput
                )
                .textFieldStyle(.roundedBorder)
                .onSubmit {
                    guard !ephemeralSecretInput.isEmpty else { return }
                    let submitted = ephemeralSecretInput
                    ephemeralSecretInput = ""
                    model.resolveApprovalWithSecret(item, secret: submitted)
                }
                HStack(spacing: 6) {
                    Button {
                        let submitted = ephemeralSecretInput
                        ephemeralSecretInput = ""
                        model.resolveApprovalWithSecret(item, secret: submitted)
                    } label: {
                        Label("1회 암호로 승인", systemImage: "lock.shield")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(ephemeralSecretInput.isEmpty)

                    Button("거절", role: .destructive) {
                        ephemeralSecretInput = ""
                        model.resolveApproval(item, action: .deny)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            } else {
                HStack(spacing: 6) {
                    Button {
                        model.resolveApproval(item, action: .approveOnce)
                    } label: {
                        Label("Mac 인증으로 승인", systemImage: "touchid")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .help("Touch ID · Apple Watch · Mac 암호 (LAContext.deviceOwnerAuthentication)")

                    if showsSessionCache {
                        Button("5분간 허용") {
                            model.resolveApproval(item, action: .approveWithSessionCache)
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }

                    Button("거절", role: .destructive) {
                        model.resolveApproval(item, action: .deny)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background((request.isPermanentLease ? Color.red : Color.orange).opacity(0.1), in: RoundedRectangle(cornerRadius: 10))
        .accessibilityElement(children: .contain)
        .onChange(of: item.id) { _, _ in ephemeralSecretInput = "" }
        .onDisappear { ephemeralSecretInput = "" }
    }
}

/// Card for approval requests that other devices published to this Mac through `core.inbox`.
struct RemoteApprovalCardView: View {
    let item: InboxItem
    @ObservedObject var model: KCSecretMacAppModel
    @State private var ephemeralSecretInput = ""

    private var presentation: ApprovalPresentation { item.presentation }
    private var request: ApprovalRequest { item.envelope.request }

    private var blockReason: String? {
        presentation.blockReason(deviceClass: .mac, settings: model.core.settings)
    }

    private var isBusy: Bool {
        switch item.submissionState {
        case .submitting, .waitingRelay: return true
        case .idle, .failed: return false
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ApprovalIdentityBlock(
                actionTitle: presentation.actionTitle,
                systemImage: presentation.systemImage,
                target: presentation.targetSummary,
                sender: presentation.requesterLabel,
                tint: item.envelope.request.isPermanentLease ? DesignTokens.Colors.danger : DesignTokens.Colors.accent
            )
            if let reason = request.reason, !reason.isEmpty, reason != request.commandSummary {
                ExpandableDetailRow(label: "사유", text: reason, monospaced: false)
            }
            if let caller = request.callerProcess, !caller.isEmpty {
                ExpandableDetailRow(label: "요청 앱", text: caller, monospaced: false)
            }

            if let blockReason {
                Label(blockReason, systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }

            switch item.submissionState {
            case .submitting:
                HStack(spacing: 6) {
                    ProgressView().controlSize(.small)
                    Text("인증 및 응답 전송 중…").font(.caption)
                }
            case .waitingRelay:
                Label("전달 대기 중", systemImage: "hourglass")
                    .font(.caption)
            case .failed(let message):
                Label(message, systemImage: "xmark.octagon.fill")
                    .font(.caption)
                    .foregroundStyle(.red)
                    .fixedSize(horizontal: false, vertical: true)
            case .idle:
                EmptyView()
            }

            if request.requiresEphemeralSecretInput {
                SecureField(
                    request.actionKind == .hostGate
                        ? "대상 Mac 관리자 암호 (E2EE 1회 전달 · 저장 안 됨)"
                        : "암호화해 전달할 값",
                    text: $ephemeralSecretInput
                )
                .textFieldStyle(.roundedBorder)
                .disabled(blockReason != nil || isBusy)
                .onSubmit {
                    guard !ephemeralSecretInput.isEmpty, blockReason == nil, !isBusy else { return }
                    let submitted = ephemeralSecretInput
                    ephemeralSecretInput = ""
                    model.respondToRemoteRequestWithSecret(item, secret: submitted)
                }
                HStack(spacing: 6) {
                    Button {
                        let submitted = ephemeralSecretInput
                        ephemeralSecretInput = ""
                        model.respondToRemoteRequestWithSecret(item, secret: submitted)
                    } label: {
                        Label("인증 후 E2EE 전송", systemImage: "lock.shield")
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(ephemeralSecretInput.isEmpty || blockReason != nil || isBusy)

                    Button("거절", role: .destructive) {
                        ephemeralSecretInput = ""
                        model.respondToRemoteRequest(item, approve: false)
                    }
                    .buttonStyle(.bordered)
                    .disabled(isBusy)
                }
                .controlSize(.small)
            } else {
                HStack(spacing: 6) {
                    Button {
                        model.respondToRemoteRequest(item, approve: true)
                    } label: {
                        Label(
                            item.submissionState.isFailed ? "다시 시도" : "Mac 인증으로 승인",
                            systemImage: "touchid"
                        )
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(blockReason != nil || isBusy)

                    Button("거절", role: .destructive) {
                        model.respondToRemoteRequest(item, approve: false)
                    }
                    .buttonStyle(.bordered)
                    .disabled(isBusy)
                }
                .controlSize(.small)
            }
        }
        .padding(10)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            DesignTokens.Colors.surfaceElevated,
            in: RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
                .strokeBorder(DesignTokens.Colors.border, lineWidth: DesignTokens.Border.width)
        )
        .accessibilityElement(children: .contain)
        .onChange(of: item.envelope) { _, _ in ephemeralSecretInput = "" }
        .onDisappear { ephemeralSecretInput = "" }
    }
}

private extension InboxItemSubmissionState {
    var isFailed: Bool {
        if case .failed = self { return true }
        return false
    }
}
