import KcSecretDesign
import KcSecretDomain
import RFBKit
import SwiftUI

/// Fullscreen remote Mac session view hosting the Metal viewport, status HUD, error/reconnect
/// overlays, and the compact on-screen modifier bar. HUD chrome is the only place that uses materials.
struct VNCSessionView: View {
    @State private var session: VNCSessionController
    @State private var isToolbarHidden = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    let onClose: () -> Void

    init(
        profile: RemoteHostProfile,
        passwordProvider: @escaping @MainActor (RemoteHostProfile) async throws -> String,
        onConnected: @escaping @MainActor (UUID) -> Void,
        onClose: @escaping () -> Void
    ) {
        self._session = State(
            initialValue: VNCSessionController(
                profile: profile,
                passwordProvider: passwordProvider,
                onConnected: onConnected
            )
        )
        self.onClose = onClose
    }

    var body: some View {
        ZStack {
            DesignTokens.Colors.canvas
                .ignoresSafeArea()

            VNCViewportView(session: session)
                .ignoresSafeArea()

            statusOverlay

            VStack(spacing: DesignTokens.Spacing.sm) {
                topStatusBar
                if let debugLine = session.debugTelemetrySummary {
                    HStack(spacing: DesignTokens.Spacing.sm) {
                        Text(debugLine)
                            .font(DesignTokens.Typography.caption2Mono)
                            .foregroundStyle(DesignTokens.Colors.textSecondary)
                            .multilineTextAlignment(.leading)
                        Spacer(minLength: DesignTokens.Spacing.xs)
                        Button("Zlib") {
                            session.switchEncodingsAndRefresh([.zlib, .copyRect, .raw])
                        }
                        .font(DesignTokens.Typography.caption2Mono)
                        .buttonStyle(.bordered)
                        Button("Raw") {
                            session.switchEncodingsAndRefresh([.raw, .copyRect])
                        }
                        .font(DesignTokens.Typography.caption2Mono)
                        .buttonStyle(.bordered)
                        Button("ZRLE") {
                            session.switchEncodingsAndRefresh([.zrle, .copyRect, .raw])
                        }
                        .font(DesignTokens.Typography.caption2Mono)
                        .buttonStyle(.bordered)
                    }
                    .padding(.horizontal, DesignTokens.Spacing.md)
                    .padding(.vertical, DesignTokens.Spacing.xs)
                    .background(.ultraThinMaterial)
                    .clipShape(RoundedRectangle(cornerRadius: DesignTokens.Radius.md, style: .continuous))
                    .padding(.horizontal, DesignTokens.Spacing.lg)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                Spacer()
                if !isToolbarHidden {
                    VNCModifierBar(session: session) {
                        session.disconnect()
                        onClose()
                    }
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
        }
        .environment(\.colorScheme, .dark)
        .statusBarHidden(true)
        .persistentSystemOverlays(.hidden)
        .designMotion(trigger: session.lastClipboardNotice)
        .onAppear {
            session.connect()
        }
        .onDisappear {
            session.disconnect()
        }
    }

    private var stateTone: RemoteSudoStatusTone {
        switch session.connectionState {
        case .connected: return .success
        case .connecting, .authenticating: return .neutral
        case .failed: return .danger
        case .disconnected: return .warning
        }
    }

    private var stateSymbol: String {
        switch session.connectionState {
        case .connected: return "checkmark.circle.fill"
        case .connecting, .authenticating: return "arrow.triangle.2.circlepath"
        case .failed: return "exclamationmark.triangle.fill"
        case .disconnected: return "bolt.slash.fill"
        }
    }

    private var topStatusBar: some View {
        HStack(spacing: DesignTokens.Spacing.rowGap) {
            HStack(spacing: DesignTokens.Spacing.sm) {
                Image(systemName: stateSymbol)
                    .foregroundStyle(stateTone.foregroundColor)
                    .accessibilityHidden(true)
                Text(session.profile.displayTitle)
                    .font(DesignTokens.Typography.subheadline.weight(.semibold))
                    .lineLimit(1)
                Text("·")
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                Text(session.statusLabel)
                    .font(DesignTokens.Typography.caption)
                    .monospacedDigit()
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .lineLimit(1)
            }
            .padding(.horizontal, DesignTokens.Spacing.md)
            .padding(.vertical, DesignTokens.Spacing.sm)
            .background(.ultraThinMaterial)
            .clipShape(Capsule())
            .accessibilityElement(children: .combine)

            if let notice = session.lastClipboardNotice {
                Label(notice, systemImage: "doc.on.clipboard.fill")
                    .font(DesignTokens.Typography.caption.weight(.medium))
                    .padding(.horizontal, DesignTokens.Spacing.md)
                    .padding(.vertical, DesignTokens.Spacing.sm)
                    .background(.ultraThinMaterial)
                    .clipShape(Capsule())
                    .transition(.opacity)
            }

            Spacer()

            if session.isConnected {
                Button {
                    session.requestFullRefresh()
                } label: {
                    Label("화면 새로고침", systemImage: "arrow.clockwise.circle.fill")
                        .labelStyle(.iconOnly)
                        .font(DesignTokens.Typography.title)
                        .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
                        .background(.ultraThinMaterial)
                        .clipShape(Circle())
                }
            }

            Button {
                withAnimation(DesignTokens.Motion.standard(reduceMotion: reduceMotion)) {
                    isToolbarHidden.toggle()
                }
            } label: {
                Label(
                    isToolbarHidden ? "HUD 보기" : "HUD 숨기기",
                    systemImage: isToolbarHidden ? "chevron.up.circle.fill" : "chevron.down.circle.fill"
                )
                .labelStyle(.iconOnly)
                .font(DesignTokens.Typography.title)
                .frame(minWidth: IOSLayout.minTapTarget, minHeight: IOSLayout.minTapTarget)
                .background(.ultraThinMaterial)
                .clipShape(Circle())
            }
            // No Esc shortcut here: hardware Esc must reach the remote Mac.
        }
        .padding(.horizontal, DesignTokens.Spacing.lg)
        .padding(.top, DesignTokens.Spacing.md)
    }

    @ViewBuilder
    private var statusOverlay: some View {
        switch session.connectionState {
        case .connecting, .authenticating:
            overlayPanel {
                ProgressView()
                    .controlSize(.large)
                Text(session.statusLabel)
                    .font(DesignTokens.Typography.headline)
                    .multilineTextAlignment(.center)
                Button("취소") {
                    session.disconnect()
                    onClose()
                }
                .buttonStyle(.bordered)
            }

        case .failed(let message):
            overlayPanel {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(DesignTokens.Typography.display)
                    .foregroundStyle(DesignTokens.Colors.warning)
                Text("연결하지 못했습니다")
                    .font(DesignTokens.Typography.headline)
                Text(message)
                    .font(DesignTokens.Typography.subheadline)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: IOSLayout.popoverWidth)
                Text("화면 공유가 꺼져 있다면 Mac의 시스템 설정 › 일반 › 공유 › 화면 공유를 켜세요.")
                    .font(DesignTokens.Typography.caption)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: IOSLayout.popoverWidth)
                recoveryButtons
            }

        case .disconnected:
            overlayPanel {
                Image(systemName: "bolt.slash.fill")
                    .font(DesignTokens.Typography.display)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
                Text("연결이 끊겼습니다")
                    .font(DesignTokens.Typography.headline)
                recoveryButtons
            }

        case .connected:
            EmptyView()
        }
    }

    private var recoveryButtons: some View {
        HStack(spacing: DesignTokens.Spacing.md) {
            Button("호스트 목록") {
                session.disconnect()
                onClose()
            }
            .buttonStyle(.bordered)
            Button("재연결") {
                session.connect()
            }
            .buttonStyle(.borderedProminent)
            .tint(DesignTokens.Colors.accent)
        }
    }

    private func overlayPanel<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(spacing: DesignTokens.Spacing.md, content: content)
            .padding(DesignTokens.Spacing.xl)
            .background(.regularMaterial)
            .clipShape(RoundedRectangle(cornerRadius: DesignTokens.Radius.sheet, style: .continuous))
    }
}
