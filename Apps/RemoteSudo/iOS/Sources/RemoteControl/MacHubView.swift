import KcSecretAppCore
import KcSecretDesign
import KcSecretDomain
import OSLog
import RFBKit
import SwiftUI

/// Editor presentation request: a saved host, or a draft seeded from a paired Mac.
struct MacEditorRequest: Identifiable {
    let id = UUID()
    let profile: RemoteHostProfile?
    let isNew: Bool
    let notice: String?
}

/// Recovery guidance shown when Screen Sharing is off or the Mac does not answer.
struct MacRecoveryRequest: Identifiable {
    enum Kind {
        case screenSharingOff
        case offline
    }

    let id = UUID()
    let kind: Kind
    let profile: RemoteHostProfile
}

/// `내 Mac`: one hub for paired Macs, trust state, and remote screen control.
///
/// Compact width shows a card stack. Regular width (iPad detail column) shows the selected Mac's
/// detail, or the card grid when `내 Mac` itself is selected in the sidebar.
struct MacHubView: View {
    @Bindable var model: KCSecretIOSAppModel
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @State private var editorRequest: MacEditorRequest?
    @State private var recoveryRequest: MacRecoveryRequest?
    @State private var activeSessionProfile: RemoteHostProfile?
    @State private var pendingDeletion: PairedMacEntry?
    /// The presented share and the one to stop when its sheet goes away (the item is already nil by then).
    @State private var shareSession: MacShareSession?
    @State private var runningShare: MacShareSession?
    @State private var showingSettings = false
    @State private var connectStartsWithScanner = false

    private var hosts: RemoteHostListModel { model.remoteHosts }
    private var isRegular: Bool { horizontalSizeClass == .regular }

    private var selectedEntry: PairedMacEntry? {
        guard isRegular, let id = model.selectedMacID else { return nil }
        return model.macEntries.first { $0.id == id }
    }

    var body: some View {
        NavigationStack {
            Group {
                if let entry = selectedEntry {
                    MacDetailView(
                        entry: entry,
                        status: status(for: entry),
                        model: model,
                        actions: actions(for: entry)
                    )
                    .navigationTitle(entry.title)
                } else {
                    overview
                        .navigationTitle("내 Mac")
                }
            }
            .navigationBarTitleDisplayMode(isRegular ? .inline : .large)
            .toolbar { toolbar }
            .sheet(isPresented: compactConnectBinding) {
                MacConnectPanel(model: model, startsWithScanner: connectStartsWithScanner)
                    .presentationDetents([.medium, .large])
            }
            .sheet(item: $editorRequest) { request in
                RemoteHostEditorSheet(
                    model: hosts,
                    profile: request.profile,
                    isNew: request.isNew,
                    notice: request.notice
                )
            }
            .sheet(item: $recoveryRequest) { request in
                MacRecoveryGuideView(
                    request: request,
                    onProbe: { hosts.startProbe(request.profile) },
                    onConnectAnyway: { launch(request.profile) }
                )
                .presentationDetents([.medium, .large])
            }
            .sheet(isPresented: $showingSettings) {
                IOSDeviceSettingsView(model: model)
            }
            .sheet(item: $shareSession, onDismiss: {
                Logger.macShare.notice("share sheet dismissed; stopping the share")
                runningShare?.stop()
                runningShare = nil
            }) { session in
                MacShareSheet(session: session)
            }
            .fullScreenCover(item: $activeSessionProfile) { profile in
                VNCSessionView(
                    profile: profile,
                    passwordProvider: { try await hosts.resolvePassword(for: $0) },
                    onConnected: { hosts.markConnected($0) },
                    onClose: { activeSessionProfile = nil }
                )
            }
            .confirmationDialog(
                pendingDeletion.map(deletionTitle) ?? "Mac 삭제",
                isPresented: Binding(
                    get: { pendingDeletion != nil },
                    set: { if !$0 { pendingDeletion = nil } }
                ),
                titleVisibility: .visible,
                presenting: pendingDeletion
            ) { entry in
                Button("삭제", role: .destructive) { Task { await model.deleteMac(entry) } }
                Button("취소", role: .cancel) {}
            } message: { entry in
                Text(deletionMessage(for: entry))
            }
            .task(id: model.macEntries.map(\.id)) { probeUncheckedMacs() }
        }
    }

    // MARK: Overview

    private var overview: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.rowGap) {
                banners

                if model.macEntries.isEmpty {
                    MacEmptyStateCard(
                        isSyncing: model.core.sync.phase == .syncing,
                        cloudKitEnabled: model.cloudKitSyncEnabled,
                        onSync: { Task { await model.sync(.userInitiated) } },
                        onScan: {
                            connectStartsWithScanner = true
                            model.isPresentingMacConnect = true
                        },
                        onManualAdd: { editorRequest = MacEditorRequest(profile: nil, isNew: true, notice: nil) }
                    )
                } else {
                    RemoteSudoSectionHeader(title: "연결된 Mac", trailing: "\(model.macEntries.count)")
                    LazyVGrid(
                        columns: [GridItem(.adaptive(minimum: IOSLayout.cardMinWidth), spacing: DesignTokens.Spacing.rowGap)],
                        alignment: .leading,
                        spacing: DesignTokens.Spacing.rowGap
                    ) {
                        ForEach(model.macEntries) { entry in
                            MacCardView(
                                entry: entry,
                                status: status(for: entry),
                                credential: credential(for: entry),
                                hasPendingUnlock: model.pendingUnlockRequest(for: entry) != nil,
                                actions: actions(for: entry)
                            )
                        }
                    }

                    Button {
                        editorRequest = MacEditorRequest(profile: nil, isNew: true, notice: nil)
                    } label: {
                        RemoteSudoActionLabel("수동 Mac 추가", systemImage: "plus.rectangle.on.rectangle")
                    }
                    .remoteSudoSecondaryAction()
                }
            }
            .padding(DesignTokens.Spacing.lg)
        }
        .remoteSudoCanvas()
        .refreshable {
            hosts.reload()
            _ = await model.sync(.userInitiated)
        }
    }

    @ViewBuilder
    private var banners: some View {
        if let status = model.core.status.current {
            StatusBannerView(status, onDismiss: model.core.status.dismiss)
        }
        if let error = hosts.lastErrorMessage {
            StatusBannerView(kind: .error, text: error)
        }
        if case .failed(let reason) = model.core.sync.phase, model.cloudKitSyncEnabled {
            SyncRecoveryCard(
                reason: reason,
                onSync: { Task { await model.sync(.userInitiated) } },
                onManualQR: {
                    connectStartsWithScanner = false
                    model.isPresentingMacConnect = true
                }
            )
        }
    }

    // MARK: Toolbar

    @ToolbarContentBuilder
    private var toolbar: some ToolbarContent {
        ToolbarItemGroup(placement: .topBarLeading) {
            Button(action: model.lock) { Label("잠금", systemImage: "lock.fill") }
            Button { showingSettings = true } label: { Label("설정", systemImage: "gearshape") }
        }
        ToolbarItem(placement: .primaryAction) {
            Button {
                connectStartsWithScanner = false
                model.isPresentingMacConnect = true
            } label: {
                Label("Mac 연결", systemImage: "plus")
                    .labelStyle(.titleAndIcon)
            }
            .popover(isPresented: regularConnectBinding, arrowEdge: .top) {
                MacConnectPanel(model: model, startsWithScanner: connectStartsWithScanner)
                    .frame(minWidth: IOSLayout.popoverWidth, idealWidth: IOSLayout.popoverWidth)
            }
        }
    }

    /// `.sheet` on compact width.
    private var compactConnectBinding: Binding<Bool> {
        Binding(
            get: { !isRegular && model.isPresentingMacConnect },
            set: { model.isPresentingMacConnect = $0 }
        )
    }

    /// Anchored `.popover` on regular width so the hub stays visible.
    private var regularConnectBinding: Binding<Bool> {
        Binding(
            get: { isRegular && model.isPresentingMacConnect },
            set: { model.isPresentingMacConnect = $0 }
        )
    }

    // MARK: Actions

    private func status(for entry: PairedMacEntry) -> MacConnectionStatus {
        guard let profile = entry.profile else { return .hostUnresolved }
        return hosts.status(for: profile)
    }

    private func credential(for entry: PairedMacEntry) -> MacCredentialSummary {
        MacCredentialSummary(profile: entry.profile, hasStoredPassword: entry.profile.map(hosts.hasStoredCredential) ?? false)
    }

    private func actions(for entry: PairedMacEntry) -> MacCardActions {
        MacCardActions(
            control: { control(entry) },
            unlock: { unlock(entry) },
            probe: {
                if let profile = entry.profile {
                    hosts.startProbe(profile)
                } else {
                    editDraft(for: entry)
                }
            },
            cancelProbe: { hosts.cancelProbe(entry.id) },
            edit: {
                if let profile = entry.profile {
                    editorRequest = MacEditorRequest(profile: profile, isNew: false, notice: nil)
                } else {
                    editDraft(for: entry)
                }
            },
            delete: { pendingDeletion = entry },
            share: entry.profile.map { profile in { share(profile) } },
            showGuide: {
                guard let profile = entry.profile else { return editDraft(for: entry) }
                let kind: MacRecoveryRequest.Kind = status(for: entry) == .screenSharingOff ? .screenSharingOff : .offline
                recoveryRequest = MacRecoveryRequest(kind: kind, profile: profile)
            }
        )
    }

    private func share(_ profile: RemoteHostProfile) {
        Logger.macShare.notice("user tapped 다른 기기에 공유 for \(profile.displayTitle, privacy: .public)")
        runningShare?.stop()
        let session = MacShareSession(profile: profile, model: model)
        runningShare = session
        shareSession = session
    }

    /// `화면 제어`: connect directly when possible, otherwise route to the matching recovery path.
    private func control(_ entry: PairedMacEntry) {
        guard let profile = entry.profile else { return editDraft(for: entry) }
        switch hosts.status(for: profile) {
        case .screenSharingOff:
            recoveryRequest = MacRecoveryRequest(kind: .screenSharingOff, profile: profile)
        case .tailscaleBlocked:
            editorRequest = MacEditorRequest(
                profile: profile,
                isNew: false,
                notice: "Tailscale 주소가 아니어서 연결을 막았습니다. Tailscale IP나 MagicDNS 이름으로 바꾸세요."
            )
        default:
            if hosts.hasUsableCredential(profile) {
                launch(profile)
            } else {
                editorRequest = MacEditorRequest(
                    profile: profile,
                    isNew: false,
                    notice: "화면 제어에 쓸 macOS 계정 암호를 저장하거나 보관함 항목을 연결하세요."
                )
            }
        }
    }

    private func launch(_ profile: RemoteHostProfile) {
        recoveryRequest = nil
        activeSessionProfile = profile
    }

    /// `잠금 해제`: approves this Mac's pending vault unlock request, or opens `승인` to check for one.
    private func unlock(_ entry: PairedMacEntry) {
        if let item = model.pendingUnlockRequest(for: entry),
           item.presentation.blockReason(deviceClass: model.approvalDeviceClass, settings: model.core.settings) == nil {
            Task { _ = await model.respond(to: item, action: .approve, secret: nil) }
        } else {
            model.selectedTab = .approvals
            Task { _ = await model.refreshApprovals(manual: true) }
        }
    }

    private func editDraft(for entry: PairedMacEntry) {
        let endpoint = entry.device?.remoteEndpoint
        let draft = RemoteHostProfile(
            name: entry.title,
            host: endpoint?.preferredHost ?? "",
            port: endpoint?.rfbPort ?? RemoteHostProfile.defaultPort,
            username: endpoint?.macUsername ?? "",
            pairedDeviceID: entry.device?.deviceID,
            screenSharingEnabled: endpoint?.screenSharingEnabled
        )
        editorRequest = MacEditorRequest(
            profile: draft,
            isNew: true,
            notice: "이 Mac은 아직 접속 주소를 알려주지 않았습니다. Tailscale IP나 MagicDNS 이름을 입력하세요."
        )
    }

    private func probeUncheckedMacs() {
        for profile in hosts.profiles where hosts.probeStates[profile.id] == nil {
            guard !(profile.requireTailscalePeer && !profile.isTailscaleHost) else { continue }
            hosts.startProbe(profile)
        }
    }

    /// Carries the short device ID; the dialog may anchor away from the card being deleted.
    private func deletionTitle(for entry: PairedMacEntry) -> String {
        guard let id = entry.device?.deviceID ?? entry.profile?.pairedDeviceID else { return "\(entry.title) 삭제" }
        return "\(entry.title) (\(String(id.uuidString.prefix(8)))) 삭제"
    }

    private func deletionMessage(for entry: PairedMacEntry) -> String {
        var text = entry.profile == nil
            ? "‘\(entry.title)’을(를) 내 Mac 목록에서 삭제합니다."
            : "‘\(entry.title)’ 연결 정보와 이 기기 Keychain에 저장된 암호를 삭제합니다."
        if entry.isPaired {
            text += " iCloud 신뢰 기기 목록에서도 지웁니다. 그 Mac에서 RemoteSudo를 다시 실행하면 다시 나타납니다."
        }
        return text
    }
}

// MARK: - Card

struct MacCardActions {
    let control: () -> Void
    let unlock: () -> Void
    let probe: () -> Void
    let cancelProbe: () -> Void
    let edit: () -> Void
    let delete: (() -> Void)?
    /// `다른 기기에 공유`: only once the Mac has a saved connection to hand over.
    let share: (() -> Void)?
    let showGuide: () -> Void
}

/// Which credential a session would use, phrased for the card.
struct MacCredentialSummary: Equatable {
    let title: String
    let systemImage: String
    let tone: RemoteSudoStatusTone

    init(profile: RemoteHostProfile?, hasStoredPassword: Bool) {
        guard let profile else {
            self.init(title: "자격 증명 없음", systemImage: "key", tone: .neutral)
            return
        }
        if !profile.authKind.requiresPassword {
            self.init(title: "인증 없음", systemImage: "lock.open", tone: .warning)
        } else if let key = profile.vaultKeyName?.trimmingCharacters(in: .whitespacesAndNewlines), !key.isEmpty {
            self.init(title: "보관함: \(key)", systemImage: "key.fill", tone: .success)
        } else if hasStoredPassword {
            self.init(title: "Keychain 암호 저장됨", systemImage: "key.horizontal.fill", tone: .success)
        } else {
            self.init(title: "암호 없음", systemImage: "lock.trianglebadge.exclamationmark", tone: .warning)
        }
    }

    private init(title: String, systemImage: String, tone: RemoteSudoStatusTone) {
        self.title = title
        self.systemImage = systemImage
        self.tone = tone
    }
}

struct MacCardView: View {
    let entry: PairedMacEntry
    let status: MacConnectionStatus
    let credential: MacCredentialSummary
    let hasPendingUnlock: Bool
    let actions: MacCardActions
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private var profile: RemoteHostProfile? { entry.profile }

    private var endpointText: String {
        if let profile { return profile.endpointSummary }
        if let host = entry.device?.remoteEndpoint?.preferredHost {
            return "\(host):\(entry.device?.remoteEndpoint?.rfbPort ?? RemoteHostProfile.defaultPort)"
        }
        return "접속 주소 없음"
    }

    var body: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            header
            pills
            probeLine
            recovery
            actionButtons
        }
        .remoteSudoCard(emphasized: status == .probing || isReachable)
        .designMotion(trigger: status)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("\(entry.title), \(status.pillTitle)")
    }

    private var shortIDSuffix: String {
        guard let id = entry.device?.deviceID ?? entry.profile?.pairedDeviceID else { return "" }
        return " (\(String(id.uuidString.prefix(8))))"
    }

    private var isReachable: Bool {
        if case .reachable = status { return true }
        return false
    }

    private var header: some View {
        HStack(alignment: .top, spacing: DesignTokens.Spacing.md) {
            Image(systemName: "desktopcomputer")
                .font(DesignTokens.Typography.title)
                .foregroundStyle(DesignTokens.Colors.accent)
                .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
                Text(entry.title)
                    .font(DesignTokens.Typography.headline)
                    .foregroundStyle(DesignTokens.Colors.textPrimary)
                Text(endpointText)
                    .font(DesignTokens.Typography.captionMono)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                // Tells apart two cards for the same Mac name (e.g. an old and a new device ID).
                if let pairedID = entry.device?.deviceID ?? entry.profile?.pairedDeviceID {
                    Text("기기 ID \(String(pairedID.uuidString.prefix(8)))")
                        .font(DesignTokens.Typography.captionMono)
                        .foregroundStyle(DesignTokens.Colors.textSecondary)
                        .accessibilityLabel("기기 아이디 \(String(pairedID.uuidString.prefix(8)))")
                }
            }

            Spacer(minLength: DesignTokens.Spacing.sm)

            Menu {
                Button("편집", systemImage: "pencil", action: actions.edit)
                if let share = actions.share {
                    Button("다른 기기에 공유", systemImage: "square.and.arrow.up", action: share)
                }
                if let delete = actions.delete {
                    Divider()
                    Button("삭제", systemImage: "trash", role: .destructive, action: delete)
                }
            } label: {
                Image(systemName: "ellipsis.circle")
                    .font(DesignTokens.Typography.title)
                    .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
            }
            // Includes the short device ID: two cards can share a Mac name (old and new identity).
            .accessibilityLabel("\(entry.title)\(shortIDSuffix) 추가 작업")
            .accessibilityIdentifier("mac-card-more-\(entry.id.uuidString)")
        }
    }

    private var pills: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: DesignTokens.Spacing.sm) { pillContent }
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) { pillContent }
        }
    }

    @ViewBuilder
    private var pillContent: some View {
        RemoteSudoStatusPill(status.pillTitle, systemImage: status.pillSymbol, tone: status.tone)
        if let profile {
            if profile.isTailscaleHost {
                RemoteSudoStatusPill("Tailscale", systemImage: "network.badge.shield.half.filled", tone: .success)
            }
            RemoteSudoStatusPill(credential.title, systemImage: credential.systemImage, tone: credential.tone)
        }
        if hasPendingUnlock {
            RemoteSudoStatusPill("잠금 해제 요청 대기", systemImage: "bell.badge.fill", tone: .warning)
        }
    }

    @ViewBuilder
    private var probeLine: some View {
        switch status {
        case .probing:
            HStack(spacing: DesignTokens.Spacing.sm) {
                ProgressView().controlSize(.small)
                Text("RFB 핸드셰이크 진행 중…")
                    .font(DesignTokens.Typography.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
        case .reachable(let result?):
            Text(RemoteProbeSummary.line(for: result))
                .font(DesignTokens.Typography.captionMono)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
        default:
            if let banner = profile?.lastProbeBanner {
                Text("최근 확인 · \(banner) · \(RemoteSecurityTypeName.ardSummary(profile?.lastProbeSecurityTypes ?? []))")
                    .font(DesignTokens.Typography.captionMono)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
        }
    }

    @ViewBuilder
    private var recovery: some View {
        switch status {
        case .screenSharingOff:
            MacRecoveryInline(
                systemImage: "exclamationmark.triangle.fill",
                tone: .warning,
                text: "Mac에서 시스템 설정 › 일반 › 공유 › 화면 공유를 켜세요.",
                primaryTitle: "Mac 설정 안내",
                primaryAction: actions.showGuide,
                secondaryTitle: "연결 확인",
                secondaryAction: actions.probe
            )
        case .offline(let message):
            MacRecoveryInline(
                systemImage: "wifi.slash",
                tone: .danger,
                text: message,
                primaryTitle: "다시 확인",
                primaryAction: actions.probe,
                secondaryTitle: "Mac 설정 안내",
                secondaryAction: actions.showGuide
            )
        case .tailscaleBlocked:
            MacRecoveryInline(
                systemImage: "network.slash",
                tone: .danger,
                text: "Tailscale 주소가 아니어서 연결을 막았습니다.",
                primaryTitle: "주소 편집",
                primaryAction: actions.edit,
                secondaryTitle: nil,
                secondaryAction: nil
            )
        case .hostUnresolved:
            MacRecoveryInline(
                systemImage: "questionmark.diamond",
                tone: .warning,
                text: "Mac이 아직 접속 주소를 알려주지 않았습니다. Mac에서 RemoteSudo를 열거나 주소를 직접 입력하세요.",
                primaryTitle: "주소 입력",
                primaryAction: actions.edit,
                secondaryTitle: nil,
                secondaryAction: nil
            )
        case .notChecked, .probing, .reachable:
            EmptyView()
        }
    }

    private var actionButtons: some View {
        VStack(spacing: DesignTokens.Spacing.sm) {
            Button(action: actions.control) {
                RemoteSudoActionLabel("화면 제어", systemImage: "play.display")
            }
            .remoteSudoPrimaryAction()
            .accessibilityHint("\(entry.title) 화면을 전체 화면으로 엽니다")

            let layout = dynamicTypeSize.isAccessibilitySize
                ? AnyLayout(VStackLayout(spacing: DesignTokens.Spacing.sm))
                : AnyLayout(HStackLayout(spacing: DesignTokens.Spacing.sm))
            layout {
                Button(action: actions.unlock) {
                    RemoteSudoActionLabel("잠금 해제", systemImage: "lock.open")
                }
                .remoteSudoSecondaryAction()

                if status == .probing {
                    Button(role: .cancel, action: actions.cancelProbe) {
                        RemoteSudoActionLabel("취소", systemImage: "xmark")
                    }
                    .remoteSudoSecondaryAction()
                } else {
                    Button(action: actions.probe) {
                        RemoteSudoActionLabel("연결 확인", systemImage: "antenna.radiowaves.left.and.right")
                    }
                    .remoteSudoSecondaryAction()
                }
            }
        }
    }
}

/// Inline Failure / Blocked recovery strip with a visible next step.
private struct MacRecoveryInline: View {
    let systemImage: String
    let tone: RemoteSudoStatusTone
    let text: String
    let primaryTitle: String
    let primaryAction: () -> Void
    let secondaryTitle: String?
    let secondaryAction: (() -> Void)?

    var body: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
            Label {
                Text(text)
                    .font(DesignTokens.Typography.footnote)
                    .foregroundStyle(DesignTokens.Colors.textPrimary)
                    .fixedSize(horizontal: false, vertical: true)
            } icon: {
                Image(systemName: systemImage)
                    .foregroundStyle(tone.foregroundColor)
            }
            HStack(spacing: DesignTokens.Spacing.sm) {
                Button(primaryTitle, action: primaryAction)
                    .remoteSudoSecondaryAction()
                if let secondaryTitle, let secondaryAction {
                    Button(secondaryTitle, action: secondaryAction)
                        .buttonStyle(.borderless)
                }
            }
            .font(DesignTokens.Typography.footnote.weight(.semibold))
        }
        .padding(DesignTokens.Spacing.md)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
            DesignTokens.Colors.surfaceElevated,
            in: RoundedRectangle(cornerRadius: DesignTokens.Radius.lg, style: .continuous)
        )
        .overlay(
            RoundedRectangle(cornerRadius: DesignTokens.Radius.lg, style: .continuous)
                .strokeBorder(tone.borderColor, lineWidth: IOSLayout.cardBorderWidth)
        )
    }
}

// MARK: - Empty / sync recovery

/// Empty state: no paired Macs yet. Shows the three connection paths directly.
private struct MacEmptyStateCard: View {
    let isSyncing: Bool
    let cloudKitEnabled: Bool
    let onSync: () -> Void
    let onScan: () -> Void
    let onManualAdd: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
            Label("연결된 Mac이 없습니다", systemImage: "desktopcomputer")
                .font(DesignTokens.Typography.headline)
                .foregroundStyle(DesignTokens.Colors.textPrimary)
            Text("같은 Apple 계정으로 로그인한 Mac은 동기화 후 여기에 나타납니다.")
                .font(DesignTokens.Typography.footnote)
                .foregroundStyle(DesignTokens.Colors.textSecondary)

            Button(action: onSync) {
                if isSyncing {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        ProgressView()
                        Text("동기화 중…")
                    }
                    .frame(maxWidth: .infinity, minHeight: IOSLayout.minTapTarget)
                } else {
                    RemoteSudoActionLabel("iCloud 자동 연결", systemImage: "icloud")
                }
            }
            .remoteSudoPrimaryAction()
            .disabled(isSyncing || !cloudKitEnabled)

            Button(action: onScan) {
                RemoteSudoActionLabel("QR 코드 스캔", systemImage: "qrcode.viewfinder")
            }
            .remoteSudoSecondaryAction()

            Button(action: onManualAdd) {
                RemoteSudoActionLabel("수동 Mac 추가", systemImage: "plus.rectangle.on.rectangle")
            }
            .remoteSudoSecondaryAction()

            if !cloudKitEnabled {
                Label("iCloud 동기화가 꺼져 있습니다. 설정에서 켜면 Mac이 자동으로 추가됩니다.", systemImage: "icloud.slash")
                    .font(DesignTokens.Typography.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
        }
        .remoteSudoCard()
    }
}

/// CloudKit failure banner with the cause in one line and direct alternatives.
private struct SyncRecoveryCard: View {
    let reason: String
    let onSync: () -> Void
    let onManualQR: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
            RemoteSudoStatusPill("iCloud 동기화 실패", systemImage: "exclamationmark.icloud", tone: .warning)
            Text(reason)
                .font(DesignTokens.Typography.footnote)
                .foregroundStyle(DesignTokens.Colors.textSecondary)
                .lineLimit(2)
            HStack(spacing: DesignTokens.Spacing.sm) {
                Button("지금 동기화", action: onSync).remoteSudoSecondaryAction()
                Button("수동 QR로 연결", action: onManualQR).buttonStyle(.borderless)
            }
            .font(DesignTokens.Typography.footnote.weight(.semibold))
        }
        .remoteSudoCard()
    }
}

// MARK: - Recovery guide

struct MacRecoveryGuideView: View {
    let request: MacRecoveryRequest
    let onProbe: () -> Void
    let onConnectAnyway: () -> Void
    @Environment(\.dismiss) private var dismiss

    private var title: String {
        switch request.kind {
        case .screenSharingOff: "화면 공유가 꺼져 있습니다"
        case .offline: "Mac에 연결할 수 없습니다"
        }
    }

    private var steps: [(String, String)] {
        switch request.kind {
        case .screenSharingOff:
            [
                ("gearshape", "Mac에서 시스템 설정 › 일반 › 공유 › 화면 공유를 켜세요."),
                ("person.crop.circle.badge.checkmark", "화면 공유의 ⓘ에서 이 Mac에 로그인할 사용자를 허용하세요."),
                ("antenna.radiowaves.left.and.right", "아래 연결 확인을 눌러 포트 \(request.profile.port)이 열렸는지 확인하세요."),
            ]
        case .offline:
            [
                ("power", "Mac이 켜져 있고 잠자기 상태가 아닌지 확인하세요."),
                ("network", "Mac과 이 기기가 같은 Tailscale 네트워크에 연결되어 있는지 확인하세요."),
                ("gearshape", "Mac에서 시스템 설정 › 일반 › 공유 › 화면 공유가 켜져 있는지 확인하세요."),
            ]
        }
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        RemoteSudoStatusPill(
                            request.kind == .screenSharingOff ? "화면 공유 꺼짐" : "오프라인",
                            systemImage: request.kind == .screenSharingOff ? "exclamationmark.triangle.fill" : "wifi.slash",
                            tone: request.kind == .screenSharingOff ? .warning : .danger
                        )
                        Text(request.profile.endpointSummary)
                            .font(DesignTokens.Typography.captionMono)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                    }

                    VStack(alignment: .leading, spacing: DesignTokens.Spacing.md) {
                        ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
                            Label {
                                Text(step.1)
                                    .font(DesignTokens.Typography.callout)
                                    .foregroundStyle(DesignTokens.Colors.textPrimary)
                                    .fixedSize(horizontal: false, vertical: true)
                            } icon: {
                                Image(systemName: step.0)
                                    .foregroundStyle(DesignTokens.Colors.accent)
                            }
                            .accessibilityLabel("\(index + 1)단계. \(step.1)")
                        }
                    }
                    .remoteSudoCard()

                    Button {
                        onProbe()
                        dismiss()
                    } label: {
                        RemoteSudoActionLabel("연결 확인", systemImage: "antenna.radiowaves.left.and.right")
                    }
                    .remoteSudoPrimaryAction()

                    Button(action: onConnectAnyway) {
                        RemoteSudoActionLabel("그래도 화면 제어", systemImage: "play.display")
                    }
                    .remoteSudoSecondaryAction()
                }
                .padding(DesignTokens.Spacing.lg)
            }
            .remoteSudoCanvas()
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("닫기") { dismiss() }
                }
            }
        }
    }
}

// MARK: - iPad detail

/// Regular-width detail column for one Mac: hero card, live probe, credential binding, recent activity.
private struct MacDetailView: View {
    let entry: PairedMacEntry
    let status: MacConnectionStatus
    let model: KCSecretIOSAppModel
    let actions: MacCardActions

    private var hosts: RemoteHostListModel { model.remoteHosts }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.lg) {
                if let current = model.core.status.current {
                    StatusBannerView(current, onDismiss: model.core.status.dismiss)
                }

                MacCardView(
                    entry: entry,
                    status: status,
                    credential: MacCredentialSummary(
                        profile: entry.profile,
                        hasStoredPassword: entry.profile.map(hosts.hasStoredCredential) ?? false
                    ),
                    hasPendingUnlock: model.pendingUnlockRequest(for: entry) != nil,
                    actions: actions
                )

                if let profile = entry.profile {
                    probeCard(profile)
                    credentialCard(profile)
                }
                activityCard
            }
            .padding(DesignTokens.Spacing.xl)
        }
        .remoteSudoCanvas()
    }

    private func probeCard(_ profile: RemoteHostProfile) -> some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
            RemoteSudoSectionHeader(title: "실시간 연결 확인", trailing: profile.endpointSummary)
            switch hosts.probeStates[profile.id] {
            case .running:
                HStack(spacing: DesignTokens.Spacing.sm) {
                    ProgressView()
                    Text("RFB 핸드셰이크 진행 중…")
                        .font(DesignTokens.Typography.callout)
                    Spacer()
                    Button("취소", action: actions.cancelProbe).remoteSudoSecondaryAction()
                }
            case .succeeded(let result):
                RemoteProbeResultView(result: result)
            case .failed(let failure):
                Label(failure.message, systemImage: "xmark.octagon.fill")
                    .font(DesignTokens.Typography.callout)
                    .foregroundStyle(DesignTokens.Colors.danger)
            case nil:
                Text("아직 확인하지 않았습니다.")
                    .font(DesignTokens.Typography.callout)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
        }
        .remoteSudoCard()
    }

    private func credentialCard(_ profile: RemoteHostProfile) -> some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
            RemoteSudoSectionHeader(title: "자격 증명")
            LabeledContent("인증 방식", value: profile.authKind.koreanTitle)
            if !profile.username.isEmpty {
                LabeledContent("macOS 사용자", value: profile.username)
            }
            LabeledContent("보안 정책", value: profile.trustRequirement.koreanTitle)
            let summary = MacCredentialSummary(profile: profile, hasStoredPassword: hosts.hasStoredCredential(profile))
            HStack {
                RemoteSudoStatusPill(summary.title, systemImage: summary.systemImage, tone: summary.tone)
                Spacer()
                if let share = actions.share {
                    Button("공유", action: share).remoteSudoSecondaryAction()
                }
                Button("편집", action: actions.edit).remoteSudoSecondaryAction()
            }
        }
        .font(DesignTokens.Typography.callout)
        .remoteSudoCard()
    }

    private var activityCard: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.sm) {
            RemoteSudoSectionHeader(title: "최근 활동")
            if let date = entry.profile?.lastConnectedAt {
                activityRow("마지막 화면 제어", date: date)
            }
            if let banner = entry.profile?.lastProbeBanner {
                LabeledContent("마지막 확인") {
                    Text(banner).font(DesignTokens.Typography.captionMono)
                }
            }
            if let paired = entry.device?.pairedAt {
                activityRow("페어링", date: paired)
            }
            if let updated = entry.device?.remoteEndpoint?.updatedAt {
                activityRow("Mac 정보 갱신", date: updated)
            }
            if entry.profile?.lastConnectedAt == nil, entry.profile?.lastProbeBanner == nil, entry.device == nil {
                Text("기록이 없습니다.")
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
        }
        .font(DesignTokens.Typography.callout)
        .remoteSudoCard()
    }

    private func activityRow(_ title: String, date: Date) -> some View {
        LabeledContent(title) {
            Text(date.formatted(date: .abbreviated, time: .shortened))
                .monospacedDigit()
        }
    }
}
