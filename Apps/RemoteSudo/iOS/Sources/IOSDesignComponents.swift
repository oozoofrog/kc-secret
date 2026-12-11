import KcSecretDesign
import SwiftUI

/// Layout constants shared by the iOS / iPadOS shell. Everything else comes from `DesignTokens`.
enum IOSLayout {
    /// HIG minimum touch target.
    static let minTapTarget: CGFloat = 44
    /// iPadOS regular-width sidebar column.
    static let sidebarMinWidth: CGFloat = 260
    static let sidebarIdealWidth: CGFloat = 280
    static let sidebarMaxWidth: CGFloat = 320
    /// Anchored `+ Mac 연결` popover on regular width.
    static let popoverWidth: CGFloat = 360
    /// Width of an overview card column on regular width.
    static let cardMinWidth: CGFloat = 320
    /// Opaque content cards use a hairline border; emphasis uses `DesignTokens.Border.strongWidth`.
    static let cardBorderWidth: CGFloat = 1
}

/// Opaque content-layer card: `surface` fill, `Radius.card`, 1pt `border`. No materials or vibrancy.
private struct RemoteSudoCardModifier: ViewModifier {
    let elevated: Bool
    let emphasized: Bool

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: DesignTokens.Radius.card, style: .continuous)
        content
            .padding(DesignTokens.Spacing.panelPadding)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(elevated ? DesignTokens.Colors.surfaceElevated : DesignTokens.Colors.surface, in: shape)
            .overlay(
                shape.strokeBorder(
                    emphasized ? DesignTokens.Colors.borderStrong : DesignTokens.Colors.border,
                    lineWidth: emphasized ? DesignTokens.Border.strongWidth : IOSLayout.cardBorderWidth
                )
            )
    }
}

extension View {
    func remoteSudoCard(elevated: Bool = false, emphasized: Bool = false) -> some View {
        modifier(RemoteSudoCardModifier(elevated: elevated, emphasized: emphasized))
    }

    /// Canvas background for scrolling content screens.
    func remoteSudoCanvas() -> some View {
        background(DesignTokens.Colors.canvas.ignoresSafeArea())
    }

    /// Prominent accent action filling the available width with a 44pt minimum target.
    func remoteSudoPrimaryAction() -> some View {
        buttonStyle(.borderedProminent)
            .tint(DesignTokens.Colors.accent)
            .foregroundStyle(DesignTokens.Colors.accentForeground)
    }

    func remoteSudoSecondaryAction() -> some View {
        buttonStyle(.bordered)
            .tint(DesignTokens.Colors.accent)
    }
}

/// Full-width label used inside card buttons so every action keeps a 44pt target.
struct RemoteSudoActionLabel: View {
    let title: String
    let systemImage: String

    init(_ title: String, systemImage: String) {
        self.title = title
        self.systemImage = systemImage
    }

    var body: some View {
        Label(title, systemImage: systemImage)
            .font(DesignTokens.Typography.callout.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: IOSLayout.minTapTarget)
    }
}

/// Section header used inside scrolling card stacks.
struct RemoteSudoSectionHeader: View {
    let title: String
    var trailing: String?

    var body: some View {
        HStack {
            Text(title)
                .font(DesignTokens.Typography.footnote.weight(.semibold))
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            Spacer()
            if let trailing {
                Text(trailing)
                    .font(DesignTokens.Typography.captionMono)
                    .foregroundStyle(DesignTokens.Colors.textSecondary)
            }
        }
        .padding(.horizontal, DesignTokens.Spacing.xs)
        .accessibilityAddTraits(.isHeader)
    }
}
