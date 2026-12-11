import KcSecretDesign
import RFBKit
import SwiftUI

/// Compact iPadOS on-screen modifier and utility bar positioned along the bottom edge of the VNC session.
struct VNCModifierBar: View {
    @Bindable var session: VNCSessionController
    let onDisconnect: () -> Void
    @ScaledMetric(relativeTo: .subheadline) private var dividerHeight: CGFloat = 22

    var body: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: DesignTokens.Spacing.sm) {
                // Sticky Modifier Keys
                Group {
                    modifierButton("⌘ Cmd", modifier: .command)
                    modifierButton("⌥ Opt", modifier: .option)
                    modifierButton("⌃ Ctrl", modifier: .control)
                    modifierButton("⇧ Shift", modifier: .shift)
                }

                Divider()
                    .frame(height: dividerHeight)
                    .overlay(DesignTokens.Colors.border)

                // Special & Arrow Keys
                Group {
                    keyButton("Esc", keySym: RFBKeySym.escape)
                    keyButton("Tab", keySym: RFBKeySym.tab)
                    keyButton("⌫", keySym: RFBKeySym.backSpace)
                    keyButton("←", keySym: RFBKeySym.left)
                    keyButton("↑", keySym: RFBKeySym.up)
                    keyButton("↓", keySym: RFBKeySym.down)
                    keyButton("→", keySym: RFBKeySym.right)
                }

                Divider()
                    .frame(height: dividerHeight)
                    .overlay(DesignTokens.Colors.border)

                // Input Mode, Keyboard, Zoom, Clipboard, Disconnect
                Button {
                    session.inputMode = session.inputMode == .trackpad ? .directTouch : .trackpad
                } label: {
                    Label(session.inputMode.label, systemImage: session.inputMode.systemImage)
                        .font(DesignTokens.Typography.subheadline.weight(.medium))
                }
                .buttonStyle(VNCBarButtonStyle(isActive: session.inputMode == .directTouch))

                Button {
                    session.isSoftwareKeyboardVisible.toggle()
                } label: {
                    Label("키보드", systemImage: session.isSoftwareKeyboardVisible ? "keyboard.chevron.compact.down" : "keyboard")
                        .font(DesignTokens.Typography.subheadline.weight(.medium))
                }
                .buttonStyle(VNCBarButtonStyle(isActive: session.isSoftwareKeyboardVisible))
                .accessibilityLabel(session.isSoftwareKeyboardVisible ? "화면 키보드 숨기기" : "화면 키보드 보기")

                if session.renderer.transform.zoomScale > 1.02 {
                    Button {
                        session.resetZoom()
                    } label: {
                        Label("화면 맞춤", systemImage: "arrow.down.right.and.arrow.up.left")
                            .font(DesignTokens.Typography.subheadline.weight(.medium))
                    }
                    .buttonStyle(VNCBarButtonStyle(isActive: false))
                }

                Button {
                    session.pushLocalClipboardToRemote()
                } label: {
                    Label("클립보드", systemImage: "doc.on.clipboard")
                        .font(DesignTokens.Typography.subheadline.weight(.medium))
                }
                .buttonStyle(VNCBarButtonStyle(isActive: false))

                Button(role: .destructive) {
                    onDisconnect()
                } label: {
                    Label("연결 종료", systemImage: "xmark.circle.fill")
                        .font(DesignTokens.Typography.subheadline.weight(.semibold))
                }
                .buttonStyle(VNCBarButtonStyle(isActive: false, isDestructive: true))
            }
            .padding(.horizontal, DesignTokens.Spacing.md)
            .padding(.vertical, DesignTokens.Spacing.sm)
        }
        .background(.ultraThinMaterial)
        .clipShape(Capsule())
        .overlay(
            Capsule()
                .strokeBorder(DesignTokens.Colors.border, lineWidth: IOSLayout.cardBorderWidth)
        )
        .padding(.horizontal, DesignTokens.Spacing.lg)
        .padding(.bottom, DesignTokens.Spacing.rowGap)
    }

    private func modifierButton(_ title: String, modifier: StickyModifiers) -> some View {
        Button(title) {
            session.toggleModifier(modifier)
        }
        .font(DesignTokens.Typography.subheadline.weight(.medium))
        .buttonStyle(VNCBarButtonStyle(isActive: session.stickyModifiers.contains(modifier)))
        .accessibilityAddTraits(session.stickyModifiers.contains(modifier) ? .isSelected : [])
    }

    private func keyButton(_ title: String, keySym: UInt32) -> some View {
        Button(title) {
            session.tapKey(keySym: keySym)
        }
        .font(DesignTokens.Typography.subheadline.monospaced().weight(.medium))
        .buttonStyle(VNCBarButtonStyle(isActive: false))
    }
}

private struct VNCBarButtonStyle: ButtonStyle {
    let isActive: Bool
    var isDestructive: Bool = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .padding(.horizontal, DesignTokens.Spacing.rowGap)
            .padding(.vertical, DesignTokens.Spacing.sm)
            .frame(minHeight: IOSLayout.minTapTarget)
            .foregroundStyle(foregroundColor)
            .background(backgroundColor(pressed: configuration.isPressed))
            .clipShape(RoundedRectangle(cornerRadius: DesignTokens.Radius.lg, style: .continuous))
    }

    private var foregroundColor: Color {
        if isDestructive { return DesignTokens.Colors.danger }
        return isActive ? DesignTokens.Colors.accentForeground : DesignTokens.Colors.textPrimary
    }

    private func backgroundColor(pressed: Bool) -> Color {
        if isDestructive {
            return DesignTokens.Colors.danger.opacity(pressed ? 0.28 : 0.14)
        }
        if isActive {
            return DesignTokens.Colors.accent.opacity(pressed ? 0.8 : 1.0)
        }
        return DesignTokens.Colors.textPrimary.opacity(pressed ? 0.18 : 0.08)
    }
}
