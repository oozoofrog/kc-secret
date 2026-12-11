import KcSecretAppCore
import KcSecretDesign
import SwiftUI

/// Root: biometric lock screen until the vault opens, then the adaptive iOS / iPadOS shell.
struct IOSRootView: View {
    let model: KCSecretIOSAppModel

    var body: some View {
        Group {
            if model.core.vault.isUnlocked {
                IOSAdaptiveShell(model: model)
                    .transition(.opacity)
            } else {
                LockScreenView(model: model)
                    .transition(.opacity)
            }
        }
        .tint(DesignTokens.Colors.accent)
        .designMotion(trigger: model.core.vault.isUnlocked)
    }
}

/// Compact width → 3-tab `TabView`. Regular width (iPadOS) → 2-column `NavigationSplitView`.
/// Slide Over and narrow Split View automatically converge to the tab layout.
struct IOSAdaptiveShell: View {
    @Bindable var model: KCSecretIOSAppModel
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass

    var body: some View {
        if horizontalSizeClass == .regular {
            IOSSplitShell(model: model)
        } else {
            IOSTabShell(model: model)
        }
    }
}

private struct IOSTabShell: View {
    @Bindable var model: KCSecretIOSAppModel

    var body: some View {
        TabView(selection: $model.selectedTab) {
            Tab(IOSAppTab.macs.title, systemImage: IOSAppTab.macs.systemImage, value: IOSAppTab.macs) {
                MacHubView(model: model)
            }

            Tab(IOSAppTab.approvals.title, systemImage: IOSAppTab.approvals.systemImage, value: IOSAppTab.approvals) {
                ApprovalInboxView(model: model)
            }
            .badge(model.core.inbox.items.count)

            Tab(IOSAppTab.vault.title, systemImage: IOSAppTab.vault.systemImage, value: IOSAppTab.vault) {
                IOSVaultView(model: model)
            }
        }
    }
}

// MARK: - iPadOS split view

private enum SidebarItem: Hashable {
    case section(IOSAppTab)
    case mac(UUID)
}

private struct IOSSplitShell: View {
    @Bindable var model: KCSecretIOSAppModel
    @State private var columnVisibility: NavigationSplitViewVisibility = .all

    var body: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            sidebar
                .navigationSplitViewColumnWidth(
                    min: IOSLayout.sidebarMinWidth,
                    ideal: IOSLayout.sidebarIdealWidth,
                    max: IOSLayout.sidebarMaxWidth
                )
        } detail: {
            detail
        }
        .navigationSplitViewStyle(.balanced)
        .onAppear {
            // Regular width opens on the first Mac so the detail column is never empty.
            if model.selectedTab == .macs, model.selectedMacID == nil {
                model.selectedMacID = model.macEntries.first?.id
            }
        }
    }

    private var selection: Binding<SidebarItem?> {
        Binding(
            get: {
                if model.selectedTab == .macs, let id = model.selectedMacID {
                    return .mac(id)
                }
                return .section(model.selectedTab)
            },
            set: { item in
                switch item {
                case .section(let tab):
                    model.selectedTab = tab
                    if tab == .macs { model.selectedMacID = nil }
                case .mac(let id):
                    model.selectedTab = .macs
                    model.selectedMacID = id
                case nil:
                    break
                }
            }
        )
    }

    private var activeVaultCount: Int {
        model.core.vault.records.filter { !$0.isDeleted }.count
    }

    private var sidebar: some View {
        List(selection: selection) {
            Section {
                ForEach(IOSAppTab.allCases) { tab in
                    Label(tab.title, systemImage: tab.systemImage)
                        .font(DesignTokens.Typography.body)
                        .badge(badgeCount(for: tab))
                        .tag(SidebarItem.section(tab))
                        .accessibilityHint("⌘\(tab.rawValue + 1)")
                }
            }

            Section("연결된 Mac") {
                if model.macEntries.isEmpty {
                    Button {
                        model.selectedTab = .macs
                        model.isPresentingMacConnect = true
                    } label: {
                        Label("Mac 연결", systemImage: "plus.circle")
                    }
                } else {
                    ForEach(model.macEntries) { entry in
                        SidebarMacRow(entry: entry, status: status(for: entry))
                            .tag(SidebarItem.mac(entry.id))
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .navigationTitle("RemoteSudo")
        .safeAreaInset(edge: .bottom) { syncFooter }
    }

    private func badgeCount(for tab: IOSAppTab) -> Int {
        switch tab {
        case .macs: 0
        case .approvals: model.core.inbox.items.count
        case .vault: activeVaultCount
        }
    }

    private func status(for entry: PairedMacEntry) -> MacConnectionStatus {
        guard let profile = entry.profile else { return .hostUnresolved }
        return model.remoteHosts.status(for: profile)
    }

    private var syncFooter: some View {
        HStack(spacing: DesignTokens.Spacing.sm) {
            switch model.core.sync.phase {
            case .syncing:
                ProgressView().controlSize(.small)
                Text("동기화 중…")
            case .failed:
                Image(systemName: "exclamationmark.icloud")
                    .foregroundStyle(DesignTokens.Colors.warning)
                Text("동기화 실패")
            case .idle:
                Image(systemName: model.cloudKitSyncEnabled ? "checkmark.icloud" : "icloud.slash")
                    .foregroundStyle(model.cloudKitSyncEnabled ? DesignTokens.Colors.success : DesignTokens.Colors.textSecondary)
                if !model.cloudKitSyncEnabled {
                    Text("iCloud 동기화 꺼짐")
                } else if let date = model.core.sync.lastCompletedAt {
                    Text("최근 동기화 \(date.formatted(.relative(presentation: .named)))")
                        .monospacedDigit()
                } else {
                    Text("iCloud 동기화 대기")
                }
            }
            Spacer(minLength: 0)
            Button {
                Task { await model.sync(.userInitiated) }
            } label: {
                Image(systemName: "arrow.clockwise")
                    .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
            }
            .buttonStyle(.borderless)
            .disabled(!model.cloudKitSyncEnabled || model.core.sync.phase == .syncing)
            .accessibilityLabel("지금 동기화")
        }
        .font(DesignTokens.Typography.caption)
        .foregroundStyle(DesignTokens.Colors.textSecondary)
        .padding(.horizontal, DesignTokens.Spacing.md)
        .background(DesignTokens.Colors.surface)
        .overlay(alignment: .top) {
            Rectangle()
                .fill(DesignTokens.Colors.border)
                .frame(height: IOSLayout.cardBorderWidth)
        }
    }

    @ViewBuilder
    private var detail: some View {
        switch model.selectedTab {
        case .macs:
            MacHubView(model: model)
        case .approvals:
            ApprovalInboxView(model: model)
        case .vault:
            IOSVaultView(model: model)
        }
    }
}

private struct SidebarMacRow: View {
    let entry: PairedMacEntry
    let status: MacConnectionStatus

    var body: some View {
        HStack(spacing: DesignTokens.Spacing.sm) {
            Image(systemName: status.pillSymbol)
                .foregroundStyle(status.tone.foregroundColor)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs / 2) {
                Text(entry.title)
                    .font(DesignTokens.Typography.callout)
                    .lineLimit(1)
                Text(status.pillTitle)
                    .font(DesignTokens.Typography.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
        }
        .accessibilityElement(children: .combine)
    }
}
