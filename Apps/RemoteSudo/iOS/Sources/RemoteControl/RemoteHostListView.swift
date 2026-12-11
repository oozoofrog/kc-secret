import KcSecretDesign
import KcSecretDomain
import RFBKit
import SwiftUI

// Shared remote-control presentation helpers used by the `내 Mac` hub, the iPad detail column,
// and the host editor. The hub itself lives in `MacHubView.swift`.

// MARK: - Korean labels for domain enums

extension RemoteAuthKind {
    var koreanTitle: String {
        switch self {
        case .appleAccountARD: return "Apple 계정 (ARD)"
        case .vncPassword: return "VNC 암호 (레거시)"
        case .none: return "인증 없음"
        }
    }

    var koreanHelper: String {
        switch self {
        case .appleAccountARD:
            return "macOS 사용자 이름과 암호로 Apple Remote Desktop 인증을 사용합니다."
        case .vncPassword:
            return "오래된 VNC 암호 방식입니다. 신뢰하는 네트워크에서만 사용하세요."
        case .none:
            return "자격 증명 없이 연결합니다. Tailscale 안에서만 접근 가능한 Mac에만 사용하세요."
        }
    }
}

extension RemoteTrustRequirement {
    var koreanTitle: String {
        switch self {
        case .strictAppleARD: return "엄격 (ARD만 허용)"
        case .allowLegacyVNC: return "레거시 VNC 허용"
        case .allowUnauthenticated: return "인증 없는 연결 허용"
        }
    }

    var koreanHelper: String {
        switch self {
        case .strictAppleARD:
            return "Mac이 Apple Remote Desktop 인증을 제공하지 않으면 연결하지 않습니다."
        case .allowLegacyVNC:
            return "ARD가 없을 때 약한 VNC 암호 방식을 허용합니다."
        case .allowUnauthenticated:
            return "인증 없이 열린 Mac에도 연결합니다. 권장하지 않습니다."
        }
    }
}

// MARK: - Trust pills

/// Tailscale and authentication trust pills for a profile (icon + text + semantic border).
struct RemoteTrustBadges: View {
    let profile: RemoteHostProfile

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: DesignTokens.Spacing.sm) { pills }
            VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) { pills }
        }
    }

    @ViewBuilder
    private var pills: some View {
        if profile.isTailscaleHost {
            RemoteSudoStatusPill("Tailscale", systemImage: "network.badge.shield.half.filled", tone: .success)
        } else if profile.requireTailscalePeer {
            RemoteSudoStatusPill("Tailscale 아님 · 차단", systemImage: "network.slash", tone: .danger)
        } else {
            RemoteSudoStatusPill("모든 네트워크", systemImage: "network", tone: .warning)
        }

        switch profile.trustRequirement {
        case .strictAppleARD:
            RemoteSudoStatusPill("Apple ARD", systemImage: "lock.shield.fill", tone: .success)
        case .allowLegacyVNC:
            RemoteSudoStatusPill("레거시 VNC", systemImage: "exclamationmark.shield", tone: .warning)
        case .allowUnauthenticated:
            RemoteSudoStatusPill("인증 없음", systemImage: "shield.slash", tone: .danger)
        }
    }
}

// MARK: - Probe presentation

enum RemoteProbeSummary {
    /// `RFB 003.889 · 26ms · Apple ARD`
    static func line(for result: RFBProbeResult) -> String {
        "\(result.protocolBanner) · \(result.latencyMilliseconds)ms · \(result.supportsAppleARD ? "Apple ARD" : "ARD 미지원")"
    }
}

/// Live probe details: RFB banner, latency, offered security types, Apple ARD availability.
struct RemoteProbeResultView: View {
    let result: RFBProbeResult

    var body: some View {
        VStack(alignment: .leading, spacing: DesignTokens.Spacing.xs) {
            Label {
                Text(RemoteProbeSummary.line(for: result))
                    .font(DesignTokens.Typography.captionMono)
            } icon: {
                Image(systemName: "checkmark.circle.fill")
                    .foregroundStyle(DesignTokens.Colors.success)
            }
            Text("제공 인증: \(RemoteSecurityTypeName.list(result.offeredSecurityTypes))")
                .foregroundStyle(DesignTokens.Colors.textSecondary)
            Label(
                result.supportsAppleARD ? "Apple ARD (유형 30) 사용 가능" : "Apple ARD를 제공하지 않음",
                systemImage: result.supportsAppleARD ? "lock.shield.fill" : "exclamationmark.shield.fill"
            )
            .foregroundStyle(result.supportsAppleARD ? DesignTokens.Colors.success : DesignTokens.Colors.warning)
            if result.allowsUnauthenticated {
                Label("인증 없는 연결을 허용하는 Mac입니다", systemImage: "shield.slash")
                    .foregroundStyle(DesignTokens.Colors.danger)
            }
        }
        .font(DesignTokens.Typography.caption)
    }
}

enum RemoteSecurityTypeName {
    static func name(_ type: UInt8) -> String {
        switch type {
        case RFBSecurityType.none.rawValue: return "인증 없음 (1)"
        case RFBSecurityType.vncAuthentication.rawValue: return "VNC (2)"
        case RFBSecurityType.appleDH.rawValue: return "Apple ARD (30)"
        default: return "유형 \(type)"
        }
    }

    static func list(_ types: [UInt8]) -> String {
        types.isEmpty ? "없음" : types.map(name).joined(separator: ", ")
    }

    static func ardSummary(_ types: [UInt8]) -> String {
        types.contains(RFBSecurityType.appleDH.rawValue) ? "Apple ARD" : "ARD 미지원"
    }
}
