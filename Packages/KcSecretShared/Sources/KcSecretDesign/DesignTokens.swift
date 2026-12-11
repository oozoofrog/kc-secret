import SwiftUI

/// Shared design tokens compiled from `.design-env/tokens.json` (`hardware-vault-shield`).
///
/// Colors are loaded from the `KcSecretDesign` SwiftPM resource bundle so macOS, iOS, iPadOS,
/// watchOS, and test targets resolve Light, Dark, and High-Contrast variants consistently.
public enum DesignTokens {
    public enum Colors {
        public static let canvas = Color("DWCanvas", bundle: .module)
        public static let surface = Color("DWSurface", bundle: .module)
        public static let surfaceElevated = Color("DWSurfaceElevated", bundle: .module)
        public static let textPrimary = Color("DWTextPrimary", bundle: .module)
        public static let textSecondary = Color("DWTextSecondary", bundle: .module)
        public static let border = Color("DWBorder", bundle: .module)
        public static let borderStrong = Color("DWBorderStrong", bundle: .module)
        public static let accent = Color("DWAccent", bundle: .module)
        public static let accentForeground = Color("DWAccentForeground", bundle: .module)
        public static let danger = Color("DWDanger", bundle: .module)
        public static let success = Color("DWSuccess", bundle: .module)
        public static let warning = Color("DWWarning", bundle: .module)
    }

    public enum Typography {
        public static let design: Font.Design = .default

        /// Always use Dynamic Type semantic text styles instead of fixed point sizes.
        public static let caption: Font = .system(.caption, design: design)
        public static let caption2: Font = .system(.caption2, design: design)
        public static let footnote: Font = .system(.footnote, design: design)
        public static let subheadline: Font = .system(.subheadline, design: design)
        public static let body: Font = .system(.body, design: design)
        public static let callout: Font = .system(.callout, design: design)
        public static let headline: Font = .system(.headline, design: design)
        public static let title: Font = .system(.title2, design: design)
        public static let display: Font = .system(.largeTitle, design: design)
        public static let metricMono: Font = .system(.body, design: .monospaced).monospacedDigit()
        public static let captionMono: Font = .system(.caption, design: .monospaced).monospacedDigit()
        public static let caption2Mono: Font = .system(.caption2, design: .monospaced).monospacedDigit()
    }

    public enum Spacing {
        public static let xs: CGFloat = 4
        public static let sm: CGFloat = 8
        public static let md: CGFloat = 14
        public static let lg: CGFloat = 20
        public static let xl: CGFloat = 28
        public static let xxl: CGFloat = 40
        public static let panelPadding: CGFloat = 18
        public static let rowGap: CGFloat = 10
    }

    public enum Radius {
        public static let none: CGFloat = 0
        public static let sm: CGFloat = 2
        public static let md: CGFloat = 4
        public static let lg: CGFloat = 6
        public static let card: CGFloat = 12
        public static let sheet: CGFloat = 16
        public static let pill: CGFloat = 999
    }

    public enum Border {
        public static let width: CGFloat = 1.5
        public static let strongWidth: CGFloat = 2
        public static let focusRingWidth: CGFloat = 2
    }

    public enum Motion {
        public static let durationFast: Double = 0.092
        public static let durationBase: Double = 0.158
        public static let durationSlow: Double = 0.258
        public static let springResponse: Double = 0.25
        public static let springDamping: Double = 0.89

        public static func standard(reduceMotion: Bool) -> Animation? {
            reduceMotion ? nil : .spring(duration: springResponse, bounce: max(0, 1 - springDamping))
        }

        public static func subtleFade(reduceMotion: Bool) -> Animation? {
            reduceMotion ? .linear(duration: 0.01) : .easeOut(duration: durationFast)
        }
    }
}

public enum RemoteSudoStatusTone: Sendable {
    case success
    case warning
    case danger
    case neutral

    public var foregroundColor: Color {
        switch self {
        case .success: return DesignTokens.Colors.success
        case .warning: return DesignTokens.Colors.warning
        case .danger: return DesignTokens.Colors.danger
        case .neutral: return DesignTokens.Colors.textSecondary
        }
    }

    public var borderColor: Color {
        switch self {
        case .success: return DesignTokens.Colors.borderStrong
        case .warning: return DesignTokens.Colors.warning
        case .danger: return DesignTokens.Colors.danger
        case .neutral: return DesignTokens.Colors.border
        }
    }
}

/// Accessible status pill combining an SF Symbol, text label, and semantic border.
public struct RemoteSudoStatusPill: View {
    public let title: String
    public let systemImage: String
    public let tone: RemoteSudoStatusTone

    public init(_ title: String, systemImage: String, tone: RemoteSudoStatusTone) {
        self.title = title
        self.systemImage = systemImage
        self.tone = tone
    }

    public var body: some View {
        Label(title, systemImage: systemImage)
            .labelStyle(.titleAndIcon)
            .font(DesignTokens.Typography.caption2.weight(.semibold))
            .foregroundStyle(tone.foregroundColor)
            .padding(.horizontal, DesignTokens.Spacing.sm)
            .padding(.vertical, DesignTokens.Spacing.xs)
            .background(
                DesignTokens.Colors.surfaceElevated,
                in: RoundedRectangle(cornerRadius: DesignTokens.Radius.pill, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: DesignTokens.Radius.pill, style: .continuous)
                    .strokeBorder(tone.borderColor.opacity(0.65), lineWidth: DesignTokens.Border.width)
            )
    }
}

public struct DesignMotionModifier<Value: Equatable>: ViewModifier {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    public let trigger: Value

    public init(trigger: Value) {
        self.trigger = trigger
    }

    public func body(content: Content) -> some View {
        content.animation(DesignTokens.Motion.standard(reduceMotion: reduceMotion), value: trigger)
    }
}

public extension View {
    func designMotion<Value: Equatable>(trigger: Value) -> some View {
        modifier(DesignMotionModifier(trigger: trigger))
    }
}
