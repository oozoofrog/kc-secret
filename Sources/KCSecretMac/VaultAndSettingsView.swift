import AppKit
import KcSecretAppCore
import KcSecretDesign
import KcSecretDomain
import SwiftUI

enum MacWindowSection: Int, CaseIterable, Identifiable {
    case vault = 0
    case activity = 1
    case devicesAndSettings = 2

    var id: Int { rawValue }

    var title: String {
        switch self {
        case .vault: return "보관함"
        case .activity: return "활동 기록"
        case .devicesAndSettings: return "기기 및 원격 제어"
        }
    }

    var systemImage: String {
        switch self {
        case .vault: return "key.fill"
        case .activity: return "list.bullet.rectangle"
        case .devicesAndSettings: return "iphone.and.arrow.forward"
        }
    }
}

extension VaultItemKind {
    /// Mac-only presentation tint; title and symbol come from `KcSecretDomain`.
    var tint: Color {
        switch self {
        case .personal: return DesignTokens.Colors.warning
        case .apiKey: return DesignTokens.Colors.accent
        case .webLogin: return DesignTokens.Colors.textSecondary
        }
    }
}

struct VaultAndSettingsView: View {
    @ObservedObject var model: KCSecretMacAppModel

    private var activeSection: MacWindowSection {
        MacWindowSection(rawValue: model.selectedWindowTab) ?? .vault
    }

    var body: some View {
        VStack(spacing: 0) {
            topNavigationBar

            if let banner = model.statusBanner {
                MacStatusBannerView(banner: banner) {
                    model.dismissBanner()
                }
                .padding(.horizontal, 16)
                .padding(.top, 10)
            }

            Divider()
                .padding(.top, model.statusBanner == nil ? 0 : 10)

            Group {
                switch activeSection {
                case .vault:
                    VaultWorkspaceTab(model: model)
                case .activity:
                    AuditLogTab(model: model)
                case .devicesAndSettings:
                    DevicesAndSettingsTab(model: model)
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .background(DesignTokens.Colors.canvas)
        .onAppear {
            if model.selectedWindowTab > 2 {
                model.selectedWindowTab = 2
            }
            model.refresh()
        }
    }

    private var itemCountForTab: Int {
        model.isUnlocked ? model.core.vault.records.count : model.protectedItemCount
    }

    private var topNavigationBar: some View {
        HStack(spacing: 12) {
            HStack(spacing: 8) {
                if let icon = KCSecretMacBrandIcon.nsImage {
                    Image(nsImage: icon)
                        .resizable()
                        .scaledToFit()
                        .scaledSquare(24, relativeTo: .headline)
                        .clipShape(RoundedRectangle(cornerRadius: DesignTokens.Radius.lg, style: .continuous))
                }
                Text("RemoteSudo")
                    .font(DesignTokens.Typography.headline)
                    .foregroundStyle(DesignTokens.Colors.textPrimary)
            }

            Picker("화면 선택", selection: Binding(
                get: { activeSection },
                set: { model.selectedWindowTab = $0.rawValue }
            )) {
                ForEach(MacWindowSection.allCases) { section in
                    if section == .vault {
                        Text("\(section.title) (\(itemCountForTab))").tag(section)
                    } else {
                        Text(section.title).tag(section)
                    }
                }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .frame(minWidth: 280, maxWidth: 360)

            Spacer()

            MacCloudKitStatusPill(summary: model.cloudKitStatus)

            Button {
                model.syncNow()
            } label: {
                if model.core.sync.phase == .syncing {
                    HStack(spacing: 5) {
                        ProgressView()
                            .controlSize(.small)
                        Text("동기화 중")
                    }
                } else {
                    Label("동기화", systemImage: "arrow.triangle.2.circlepath")
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(model.core.sync.phase == .syncing || !model.cloudKitSyncEnabled)
            .keyboardShortcut("r", modifiers: .command)
            .help(model.cloudKitSyncEnabled
                ? "CloudKit E2EE 보관함 및 신뢰 기기 동기화 (⌘R)"
                : "CloudKit 자동 동기화가 꺼져 있습니다. 기기 및 원격 제어에서 켜 주세요.")

            if model.isUnlocked {
                Button {
                    model.lock()
                } label: {
                    Label("잠금", systemImage: "lock.fill")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .help("보관함 즉시 잠금")
            } else if model.cloudKitSyncEnabled && !model.pairedDevices.isEmpty {
                if model.isWaitingForRemoteUnlock {
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("iPhone 대기 중…").font(.caption)
                        Button("취소") { model.cancelRemoteUnlock() }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                    }
                } else {
                    Button {
                        model.unlockWithRemoteIOS()
                    } label: {
                        Label("iPhone 잠금 해제", systemImage: "faceid")
                    }
                    .buttonStyle(.borderedProminent)
                    .controlSize(.small)
                    .disabled(model.isUnlocking)
                }
            } else {
                Button {
                    model.unlock()
                } label: {
                    Label("잠금 해제", systemImage: "lock.open.fill")
                }
                .buttonStyle(.borderedProminent)
                .controlSize(.small)
                .disabled(model.isUnlocking)
            }
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
    }
}
