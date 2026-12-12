import KcSecretDesign
import RFBKit
import SwiftUI

/// Compact iPadOS on-screen modifier and utility bar positioned along the bottom edge of the VNC session.
struct VNCModifierBar: View {
    @State private var showPadSettings = false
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

                if session.inputMode == .trackpad {
                    Button {
                        showPadSettings = true
                    } label: {
                        Label("트랙패드 설정", systemImage: "slider.horizontal.3")
                            .labelStyle(.iconOnly)
                    }
                    .buttonStyle(VNCBarButtonStyle(isActive: false))
                }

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
        .sheet(isPresented: $showPadSettings) {
            TrackpadSettings()
                .presentationDetents([.medium, .large])
        }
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

private struct TrackpadSettings: View {
    @Environment(\.dismiss) private var dismiss
    @AppStorage("vnc.trackpad.speed") private var speed = 1.0
    @AppStorage("vnc.trackpad.momentum") private var momentum = true
    @AppStorage("vnc.trackpad.drag") private var drag = false

    var body: some View {
        NavigationStack {
            Form {
                Section("한 손가락") {
                    LabeledContent("포인터 속도", value: speed.formatted(.percent))
                    Slider(value: $speed, in: 0.5...2, step: 0.1)
                        .accessibilityLabel("포인터 속도")
                        .accessibilityValue(speed.formatted(.percent))
                    Text("탭하면 클릭합니다. 길게 누른 뒤 움직이면 드래그합니다. 두 번 탭하면서 두 번째 탭을 유지한 채 움직여도 됩니다.")
                }
                Section("두 손가락") {
                    Toggle("관성 스크롤", isOn: $momentum)
                    Text("탭하면 오른쪽 클릭합니다. 위아래나 좌우로 쓸어 스크롤하고, 다시 터치하면 멈춥니다.")
                    Text("벌리거나 오므리면 원격 화면이 확대되거나 축소됩니다. 그 상태로 두 손가락을 움직여 화면 위치를 조절하세요.")
                }
                Section("세 손가락") {
                    Toggle("세 손가락으로 드래그", isOn: $drag)
                    if !drag {
                        Text("좌우로 쓸면 데스크톱을 전환합니다. 위로 쓸면 Mission Control, 아래로 쓸면 현재 앱의 창이 표시됩니다. Mac에서 Control과 방향 키 단축키가 켜져 있어야 합니다.")
                    }
                }
            }
            .navigationTitle("트랙패드 설정")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("완료") { dismiss() }
                }
            }
        }
    }
}
