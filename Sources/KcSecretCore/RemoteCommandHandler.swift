import Foundation
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretStorage
import RFBKit

/// Executes `remote …` CLI subcommands (available on both `remote-sudo` and `kc-secret`).
///
/// Zero-plaintext by construction: no code path reads, accepts, or prints a password. The registry,
/// probe, and environment are injected so unit tests are deterministic and never touch the network,
/// the real Keychain, or the user's registry file.
struct RemoteCommandHandler {
    let registry: RemoteHostRegistry
    let probe: RemoteHostProbe
    let output: any CLIOutput
    let environment: [String: String]

    func run(_ command: RemoteSubcommand) -> Int32 {
        switch command {
        case let .probe(host, port, timeoutSeconds, json):
            return runProbe(host: host, port: port, timeoutSeconds: timeoutSeconds, json: json)
        case let .hostsList(json):
            return runList(json: json)
        case let .hostsAdd(name, host, port, authKind, username, trust, allowNonTailscale, vaultKey, json):
            return runAdd(
                name: name, host: host, port: port, authKind: authKind, username: username,
                trust: trust, allowNonTailscale: allowNonTailscale, vaultKey: vaultKey, json: json
            )
        case let .hostsRemove(selector, json):
            return runRemove(selector: selector, json: json)
        case let .status(json):
            return runStatus(json: json)
        }
    }

    // MARK: probe

    private func runProbe(host: String, port: UInt16?, timeoutSeconds: Int?, json: Bool) -> Int32 {
        let resolvedPort = port ?? RemoteHostProfile.defaultPort
        let timeout = timeoutSeconds.map(TimeInterval.init) ?? RemoteProbeSupport.defaultTimeoutSeconds
        let probe = self.probe
        let result: RFBProbeResult
        do {
            result = try RemoteProbeSupport.runBlocking { try await probe(host, resolvedPort, timeout) }
        } catch {
            return fail(code: "probe_failed", message: "RFB probe of \(host):\(resolvedPort) failed: \(error)", exit: 1, json: json)
        }

        let selector = port.map { "\(host):\($0)" } ?? host
        let recorded = RemoteProbeSupport.recordIfSaved(result, registry: registry, selector: selector)
            ?? RemoteProbeSupport.recordIfSaved(result, registry: registry, selector: host)

        if json {
            var payload = RemoteProbeSupport.dictionary(result)
            payload["ok"] = true
            if let recorded { payload["recorded_profile_id"] = recorded.uuidString }
            output.writeStdout(Self.encode(payload))
        } else {
            output.writeStdout("Probe \(host):\(result.port)")
            output.writeStdout("  protocol_banner:        \(result.protocolBanner)")
            output.writeStdout("  offered_security_types: \(result.offeredSecurityTypes.map(String.init).joined(separator: ","))")
            output.writeStdout("  supports_apple_ard:     \(result.supportsAppleARD)")
            output.writeStdout("  allows_weak_vnc:        \(result.allowsWeakVNC)")
            output.writeStdout("  allows_unauthenticated: \(result.allowsUnauthenticated)")
            output.writeStdout("  is_tailscale_host:      \(result.isTailscaleHost)")
            output.writeStdout("  latency_ms:             \(result.latencyMilliseconds)")
            output.writeStdout("  satisfies_strict_ard:   \(RemoteProbeSupport.satisfiesStrictARD(result))")
            if let recorded { output.writeStdout("  recorded_profile_id:    \(recorded.uuidString)") }
        }
        return 0
    }

    // MARK: hosts

    private func runList(json: Bool) -> Int32 {
        let summaries: [RemoteHostSummary]
        do { summaries = try registry.summaries() } catch {
            return fail(code: "remote_registry_error", message: "\(error)", exit: 1, json: json)
        }
        if json {
            guard let hosts = Self.jsonObjects(summaries) else {
                return fail(code: "encoding_error", message: "Cannot encode host summaries.", exit: 1, json: json)
            }
            output.writeStdout(Self.encode(["ok": true, "count": hosts.count, "hosts": hosts]))
            return 0
        }
        if summaries.isEmpty {
            output.writeStdout("No saved remote hosts. Add one with: remote-sudo remote hosts add --name <NAME> --host <HOST>")
            return 0
        }
        for s in summaries {
            let credential = s.hasStoredCredential ? "credential:stored" : "credential:none"
            let tailscale = s.isTailscaleHost ? "tailscale" : "non-tailscale"
            output.writeStdout("\(s.name)\t\(s.host):\(s.port)\t\(s.authKind.rawValue)\t\(s.trustRequirement.rawValue)\t\(tailscale)\t\(credential)\t\(s.id.uuidString)")
        }
        return 0
    }

    private func runAdd(
        name: String, host: String, port: UInt16?, authKind: RemoteAuthKind, username: String?,
        trust: RemoteTrustRequirement, allowNonTailscale: Bool, vaultKey: String?, json: Bool
    ) -> Int32 {
        // Fail closed: profiles default to requiring a Tailscale peer, so a non-Tailscale host needs explicit opt-out.
        if !allowNonTailscale, !RemoteHostAddressClassifier.isTailscaleHost(host) {
            return fail(
                code: "non_tailscale_host",
                message: "Host '\(host)' is not a Tailscale address. Pass --allow-non-tailscale to save it anyway.",
                exit: 2, json: json
            )
        }
        let profile = RemoteHostProfile(
            name: name,
            host: host,
            port: port ?? RemoteHostProfile.defaultPort,
            authKind: authKind,
            username: username ?? "",
            trustRequirement: trust,
            requireTailscalePeer: !allowNonTailscale,
            vaultKeyName: vaultKey
        )
        do {
            try registry.save(profile: profile) // never passes a password
        } catch {
            return fail(code: "remote_registry_error", message: "\(error)", exit: 1, json: json)
        }
        let summary = RemoteHostSummary(profile: profile, hasStoredCredential: (try? registry.credentialStore.hasPassword(for: profile.id)) ?? false)
        if json {
            let host = Self.jsonObjects([summary])?.first ?? [:]
            output.writeStdout(Self.encode(["ok": true, "host": host]))
        } else {
            output.writeStdout("Saved remote host '\(profile.name)' (\(profile.endpointSummary), auth=\(authKind.rawValue), trust=\(trust.rawValue)) id=\(profile.id.uuidString)")
            output.writeStdout("  Password is not stored by this command; enter it in the RemoteSudo app (Keychain) or bind --vault-key.")
        }
        return 0
    }

    private func runRemove(selector: String, json: Bool) -> Int32 {
        do {
            guard let profile = try registry.profile(matchingHostOrName: selector) else {
                return fail(code: "profile_not_found", message: "No saved remote host matches '\(selector)'.", exit: 1, json: json)
            }
            try registry.delete(id: profile.id) // also deletes the Keychain credential
            if json {
                output.writeStdout(Self.encode(["ok": true, "removed_id": profile.id.uuidString, "removed_name": profile.name]))
            } else {
                output.writeStdout("Removed remote host '\(profile.name)' (\(profile.endpointSummary)) and its stored credential.")
            }
            return 0
        } catch {
            return fail(code: "remote_registry_error", message: "\(error)", exit: 1, json: json)
        }
    }

    // MARK: status

    private func runStatus(json: Bool) -> Int32 {
        let count: Int
        do { count = try registry.list().count } catch {
            return fail(code: "remote_registry_error", message: "\(error)", exit: 1, json: json)
        }
        let services = KcSecretServiceDefaults.resolvedLegacyServices(environment: environment)
        let resolved = KcSecretServiceDefaults.resolvedService(environment: environment)
        if json {
            output.writeStdout(Self.encode([
                "ok": true,
                "saved_host_count": count,
                "default_trust_policy": RemoteTrustRequirement.strictAppleARD.rawValue,
                "resolved_service": resolved,
                "legacy_keychain_services": services,
                "binaries": ["remote-sudo", "kc-secret"],
                "kc_secret_compatible": true,
                "registry_path": registry.storageURL.path,
            ]))
        } else {
            output.writeStdout("RemoteSudo status")
            output.writeStdout("  Saved hosts:          \(count)")
            output.writeStdout("  Default trust policy: \(RemoteTrustRequirement.strictAppleARD.rawValue)")
            output.writeStdout("  Keychain service:     \(resolved)")
            output.writeStdout("  Legacy service chain: \(services.joined(separator: " -> "))")
            output.writeStdout("  Binaries:             remote-sudo, kc-secret (same command set; kc-secret remains fully compatible)")
            output.writeStdout("  Registry:             \(registry.storageURL.path)")
        }
        return 0
    }

    // MARK: helpers

    private func fail(code: String, message: String, exit: Int32, json: Bool) -> Int32 {
        if json {
            output.writeStdout(Self.encode(["ok": false, "error": code, "message": message]))
        } else {
            output.writeStderr("Error: \(message)")
        }
        return exit
    }

    private static func jsonObjects(_ summaries: [RemoteHostSummary]) -> [[String: Any]]? {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        guard let data = try? encoder.encode(summaries),
              let objects = try? JSONSerialization.jsonObject(with: data) as? [[String: Any]]
        else { return nil }
        return objects
    }

    private static func encode(_ object: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes]),
              let string = String(data: data, encoding: .utf8)
        else { return "{}" }
        return string
    }
}
