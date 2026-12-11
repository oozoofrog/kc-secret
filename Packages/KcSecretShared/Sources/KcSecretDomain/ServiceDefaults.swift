import Foundation

/// Default Keychain and Vault service namespace helpers shared across modules.
///
/// Service resolution order (first non-empty wins):
/// 1. `REMOTE_SUDO_SERVICE` (RemoteSudo rename)
/// 2. `FROLOTH_REMOTE_SERVICE` (FrolothRemote rename alias)
/// 3. `KC_SECRET_SERVICE` (kc-secret v0.x / v2 override)
/// 4. `defaultService` (`io.kc-secret.cli`)
///
/// `defaultService` is intentionally unchanged: every derived Keychain namespace
/// (`.vault-master`, `.vault-keyring`, `.device-identity`, ...) hangs off it, so renaming it
/// would orphan existing master keys and device identities.
public enum KcSecretServiceDefaults {
    public static let defaultService = "io.kc-secret.cli"

    /// Pre-v0.1 Keychain service used by early `oozoofrog/kc-secret` builds.
    public static let legacyOozoofrogService = "dev.oozoofrog.kc-secret"

    /// Target RemoteSudo CLI service namespace (opt-in via `REMOTE_SUDO_SERVICE`).
    public static let remoteSudoService = "io.remotesudo.cli"

    /// Legacy FrolothRemote CLI service namespace (opt-in alias via `FROLOTH_REMOTE_SERVICE`).
    public static let frolothService = "io.froloth.remote.cli"

    public static let remoteSudoServiceEnvironmentKey = "REMOTE_SUDO_SERVICE"
    public static let frolothServiceEnvironmentKey = "FROLOTH_REMOTE_SERVICE"
    public static let kcSecretServiceEnvironmentKey = "KC_SECRET_SERVICE"

    /// Legacy Keychain services searched (in order) for read fallback and migration.
    public static let legacyFallbackServices: [String] = [defaultService, legacyOozoofrogService]

    public static func resolvedService(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> String {
        for key in [remoteSudoServiceEnvironmentKey, frolothServiceEnvironmentKey, kcSecretServiceEnvironmentKey] {
            if let override = environment[key]?.trimmingCharacters(in: .whitespacesAndNewlines),
               !override.isEmpty {
                return override
            }
        }
        return defaultService
    }

    /// Ordered, de-duplicated Keychain services to search for legacy secrets:
    /// the resolved service first, then `io.kc-secret.cli`, then `dev.oozoofrog.kc-secret`.
    public static func resolvedLegacyServices(
        environment: [String: String] = ProcessInfo.processInfo.environment
    ) -> [String] {
        var seen = Set<String>()
        return ([resolvedService(environment: environment)] + legacyFallbackServices)
            .filter { seen.insert($0).inserted }
    }
}
