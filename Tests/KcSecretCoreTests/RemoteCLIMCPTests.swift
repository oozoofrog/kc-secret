import Foundation
import KcSecretCore
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import RFBKit
import Testing

/// Wave 2: `remote …` CLI subcommands (remote-sudo + kc-secret) and the zero-plaintext
/// `list_remote_hosts` / `probe_remote_host` MCP tools. No network, no real Keychain.
@Suite("RemoteSudo CLI + MCP")
struct RemoteCLIMCPTests {
    // MARK: Fixtures

    
    static let ardResult = RFBProbeResult(
        host: "100.112.88.120", port: 5900,
        protocolVersionMajor: 3, protocolVersionMinor: 889,
        protocolBanner: "RFB 003.889",
        offeredSecurityTypes: [30, 35, 36],
        supportsAppleARD: true, allowsWeakVNC: false, allowsUnauthenticated: false,
        isTailscaleHost: true, latencyMilliseconds: 12
    )

    static func weakResult(host: String = "192.168.1.5") -> RFBProbeResult {
        RFBProbeResult(
            host: host, port: 5900, protocolVersionMajor: 3, protocolVersionMinor: 8,
            protocolBanner: "RFB 003.008", offeredSecurityTypes: [2, 30],
            supportsAppleARD: true, allowsWeakVNC: true, allowsUnauthenticated: false,
            isTailscaleHost: false, latencyMilliseconds: 3
        )
    }

    /// Records probe invocations so tests can assert host/port/timeout plumbing.
    final class ProbeRecorder: @unchecked Sendable {
        private let lock = NSLock()
        private var _calls: [(host: String, port: UInt16, timeout: TimeInterval)] = []
        var calls: [(host: String, port: UInt16, timeout: TimeInterval)] { lock.withLock { _calls } }
        func record(_ host: String, _ port: UInt16, _ timeout: TimeInterval) { lock.withLock { _calls.append((host, port, timeout)) } }
    }

    struct ProbeFailure: Error, CustomStringConvertible { var description: String { "connection refused (test)" } }

    struct UnreachableDaemon: DaemonIPCClient {
        func isDaemonReachable() -> Bool { false }
        func send(_ request: IPCRequestEnvelope) throws -> IPCResponseEnvelope { throw ProbeFailure() }
    }

    struct Fixture {
        let runner: AppRunner
        let output: CapturedOutput
        let registry: RemoteHostRegistry
        let credentials: InMemoryRemoteCredentialStore
        let probe: ProbeRecorder
        let directory: URL

        /// The probe bridge blocks its calling thread on a semaphore, so run it on a GCD thread instead of
        /// a Swift-concurrency pool thread (avoids starving the cooperative pool shared with other tests).
        func run(_ arguments: [String]) async -> Int32 {
            nonisolated(unsafe) let runner = runner
            return await offPool { runner.run(arguments: arguments) }
        }
    }

    func makeFixture(
        result: RFBProbeResult = RemoteCLIMCPTests.ardResult,
        probeError: (any Error)? = nil,
        environment: [String: String] = [:]
    ) -> Fixture {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent("remote-sudo-cli-\(UUID().uuidString)", isDirectory: true)
        let credentials = InMemoryRemoteCredentialStore()
        let registry = RemoteHostRegistry(
            storageURL: directory.appendingPathComponent("remote-hosts.json"),
            credentialStore: credentials
        )
        let recorder = ProbeRecorder()
        let output = CapturedOutput()
        let runner = AppRunner(
            store: InMemorySecretStore(),
            authStore: InMemoryOwnerAuthStore(),
            output: output,
            remoteHostRegistry: registry,
            remoteProbe: { host, port, timeout in
                recorder.record(host, port, timeout)
                if let probeError { throw probeError }
                return RFBProbeResult(
                    host: host, port: port,
                    protocolVersionMajor: result.protocolVersionMajor, protocolVersionMinor: result.protocolVersionMinor,
                    protocolBanner: result.protocolBanner, offeredSecurityTypes: result.offeredSecurityTypes,
                    supportsAppleARD: result.supportsAppleARD, allowsWeakVNC: result.allowsWeakVNC,
                    allowsUnauthenticated: result.allowsUnauthenticated,
                    isTailscaleHost: result.isTailscaleHost, latencyMilliseconds: result.latencyMilliseconds
                )
            },
            environment: environment
        )
        return Fixture(runner: runner, output: output, registry: registry, credentials: credentials, probe: recorder, directory: directory)
    }

    func json(_ text: String) throws -> [String: Any] {
        try #require(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }

    // MARK: Parsing

    @Test("remote probe parses host, host:port, [ipv6]:port, --port, --timeout, --json")
    func parseProbe() throws {
        #expect(try CLIParser.parse(["remote", "probe", "100.112.88.120", "--json"])
            == .remote(.probe(host: "100.112.88.120", port: nil, timeoutSeconds: nil, jsonOutput: true)))
        #expect(try CLIParser.parse(["remote", "probe", "mini.tail1234.ts.net:5901", "--timeout", "3"])
            == .remote(.probe(host: "mini.tail1234.ts.net", port: 5901, timeoutSeconds: 3, jsonOutput: false)))
        #expect(try CLIParser.parse(["remote", "probe", "[fd7a:115c:a1e0::1]:5902"])
            == .remote(.probe(host: "fd7a:115c:a1e0::1", port: 5902, timeoutSeconds: nil, jsonOutput: false)))
        #expect(try CLIParser.parse(["remote", "probe", "fd7a:115c:a1e0::1"])
            == .remote(.probe(host: "fd7a:115c:a1e0::1", port: nil, timeoutSeconds: nil, jsonOutput: false)))
        #expect(try CLIParser.parse(["remote", "probe", "host", "--port=5903"])
            == .remote(.probe(host: "host", port: 5903, timeoutSeconds: nil, jsonOutput: false)))
        #expect(throws: CLIParseError.conflictingOptions("<HOST>:5901", "--port 5902")) {
            try CLIParser.parse(["remote", "probe", "host:5901", "--port", "5902"])
        }
        #expect(throws: CLIParseError.invalidPort("0")) { try CLIParser.parse(["remote", "probe", "host", "--port", "0"]) }
        #expect(throws: CLIParseError.invalidTimeout("0")) { try CLIParser.parse(["remote", "probe", "host", "--timeout", "0"]) }
        #expect(throws: CLIParseError.missingRequiredOption("<HOST>", subcommand: "remote probe")) {
            try CLIParser.parse(["remote", "probe", "--json"])
        }
        #expect(throws: CLIParseError.unknownSubcommand("remote nope")) { try CLIParser.parse(["remote", "nope"]) }
    }

    @Test("remote hosts add rejects --password in every spelling (fail closed)")
    func parseAddRejectsPassword() {
        for flag in [["--password", "hunter2"], ["--password=hunter2"], ["--passwd", "x"], ["--pass=x"]] {
            #expect(throws: CLIParseError.secretPassedAsArgument) {
                try CLIParser.parse(["remote", "hosts", "add", "--name", "n", "--host", "100.64.0.1"] + flag)
            }
        }
        #expect(throws: CLIParseError.secretPassedAsArgument) {
            try CLIParser.parse(["remote", "probe", "host", "--password", "hunter2"])
        }
    }

    @Test("remote hosts add enforces matching trust for weaker auth kinds")
    func parseAddTrustMatrix() throws {
        let base = ["remote", "hosts", "add", "--name", "n", "--host", "100.64.0.1"]
        #expect(throws: CLIParseError.remoteTrustMismatch(auth: "vnc", required: "allow_legacy_vnc")) {
            try CLIParser.parse(base + ["--auth", "vnc"])
        }
        #expect(throws: CLIParseError.remoteTrustMismatch(auth: "none", required: "allow_unauthenticated")) {
            try CLIParser.parse(base + ["--auth", "none", "--trust", "allow_legacy_vnc"])
        }
        #expect(throws: CLIParseError.invalidRemoteAuth("kerberos")) { try CLIParser.parse(base + ["--auth", "kerberos"]) }
        #expect(throws: CLIParseError.invalidRemoteTrust("yolo")) { try CLIParser.parse(base + ["--trust", "yolo"]) }
        let ok = try CLIParser.parse(base + ["--auth", "vnc", "--trust", "allow_legacy_vnc", "--port", "5901", "--vault-key", "MINI_PW", "--allow-non-tailscale", "--username", "me", "--json"])
        #expect(ok == .remote(.hostsAdd(
            name: "n", host: "100.64.0.1", port: 5901, authKind: .vncPassword, username: "me",
            trust: .allowLegacyVNC, allowNonTailscale: true, vaultKeyName: "MINI_PW", jsonOutput: true
        )))
        #expect(throws: CLIParseError.missingRequiredOption("--name", subcommand: "remote hosts add")) {
            try CLIParser.parse(["remote", "hosts", "add", "--host", "h"])
        }
        #expect(throws: CLIParseError.missingRequiredOption("--host", subcommand: "remote hosts add")) {
            try CLIParser.parse(["remote", "hosts", "add", "--name", "n"])
        }
    }

    @Test("Backward compat: legacy subcommands still parse unchanged alongside remote")
    func backwardCompatParsing() throws {
        let run = try CLIParser.parse(["run", "-k", "API_KEY", "--", "/usr/bin/env"])
        guard case .run = run else { Issue.record("expected .run, got \(run)"); return }
        #expect(try CLIParser.parse(["list", "--json"]) == .listJSON)
        #expect(try CLIParser.parse(["mcp"]) == .mcp)
        #expect(try CLIParser.parse(["doctor"]) == .doctor(jsonOutput: false))
        #expect(try CLIParser.parse(["remote", "hosts", "list"]) == .remote(.hostsList(jsonOutput: false)))
        #expect(try CLIParser.parse(["remote", "status", "--json"]) == .remote(.status(jsonOutput: true)))
        #expect(try CLIParser.parse(["remote", "hosts", "remove", "mini"]) == .remote(.hostsRemove(selector: "mini", jsonOutput: false)))
    }

    // MARK: Execution

    @Test("remote probe --json reports banner, flags, latency and strict-ARD verdict")
    func probeJSON() async throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        let code = (await fx.run(["remote", "probe", "100.112.88.120", "--timeout", "3", "--json"]))
        #expect(code == 0)
        let payload = try json(fx.output.stdout)
        #expect(payload["ok"] as? Bool == true)
        #expect(payload["protocol_banner"] as? String == "RFB 003.889")
        #expect(payload["supports_apple_ard"] as? Bool == true)
        #expect(payload["allows_weak_vnc"] as? Bool == false)
        #expect(payload["allows_unauthenticated"] as? Bool == false)
        #expect(payload["is_tailscale_host"] as? Bool == true)
        #expect(payload["latency_ms"] as? Int == 12)
        #expect(payload["satisfies_strict_ard"] as? Bool == true)
        #expect(payload["offered_security_types"] as? [Int] == [30, 35, 36])
        #expect(fx.probe.calls.count == 1)
        #expect(fx.probe.calls[0].host == "100.112.88.120")
        #expect(fx.probe.calls[0].port == 5900)
        #expect(fx.probe.calls[0].timeout == 3)
    }

    @Test("remote probe flags weak VNC as not satisfying strict ARD; plain output lists fields")
    func probeWeakVNCPlain() async {
        let fx = makeFixture(result: Self.weakResult())
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        let code = (await fx.run(["remote", "probe", "192.168.1.5:5901"]))
        #expect(code == 0)
        #expect(fx.output.stdout.contains("allows_weak_vnc:        true"))
        #expect(fx.output.stdout.contains("satisfies_strict_ard:   false"))
        #expect(fx.probe.calls.first?.port == 5901)
    }

    @Test("remote probe records banner and security types on a matching saved profile")
    func probeRecordsOnSavedProfile() async throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        let profile = RemoteHostProfile(name: "mini", host: "100.112.88.120")
        try fx.registry.save(profile: profile)
        #expect((await fx.run(["remote", "probe", "100.112.88.120", "--json"])) == 0)
        let payload = try json(fx.output.stdout)
        #expect(payload["recorded_profile_id"] as? String == profile.id.uuidString)
        let stored = try #require(try fx.registry.profile(id: profile.id))
        #expect(stored.lastProbeBanner == "RFB 003.889")
        #expect(stored.lastProbeSecurityTypes == [30, 35, 36])
    }

    @Test("remote probe failure exits 1 with a structured error")
    func probeFailure() async throws {
        let fx = makeFixture(probeError: ProbeFailure())
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        let code = (await fx.run(["remote", "probe", "10.0.0.1", "--json"]))
        #expect(code == 1)
        let payload = try json(fx.output.stdout)
        #expect(payload["ok"] as? Bool == false)
        #expect(payload["error"] as? String == "probe_failed")
    }

    @Test("remote hosts add/list/remove round-trip; no password is stored or printed")
    func hostsLifecycle() async throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }

        #expect((await fx.run(["remote", "hosts", "list", "--json"])) == 0)
        #expect(try json(fx.output.stdout)["count"] as? Int == 0)
        fx.output.stdoutLines.removeAll()

        #expect((await fx.run(["remote", "hosts", "add", "--name", "Mac mini", "--host", "100.112.88.120", "--username", "oozoofrog", "--json"])) == 0)
        let added = try #require(try json(fx.output.stdout)["host"] as? [String: Any])
        #expect(added["name"] as? String == "Mac mini")
        #expect(added["port"] as? Int == 5900)
        #expect(added["authKind"] as? String == "ard")
        #expect(added["trustRequirement"] as? String == "strict_ard")
        #expect(added["requireTailscalePeer"] as? Bool == true)
        #expect(added["hasStoredCredential"] as? Bool == false)
        #expect(fx.credentials.storedCount == 0)
        fx.output.stdoutLines.removeAll()

        #expect((await fx.run(["remote", "hosts", "list", "--json"])) == 0)
        let listed = try json(fx.output.stdout)
        #expect(listed["count"] as? Int == 1)
        let raw = try String(contentsOf: fx.registry.storageURL, encoding: .utf8)
        #expect(!raw.localizedCaseInsensitiveContains("password\":"))
        fx.output.stdoutLines.removeAll()

        // Selector resolves by name (case-insensitive); the stored credential is deleted with the profile.
        let saved = try #require(try fx.registry.list().first)
        try fx.credentials.savePassword("ARD-secret-never-printed", for: saved.id)
        #expect(fx.credentials.storedCount == 1)
        #expect((await fx.run(["remote", "hosts", "list"])) == 0)
        #expect(fx.output.stdout.contains("credential:stored"))
        #expect(!fx.output.stdout.contains("ARD-secret-never-printed"))
        fx.output.stdoutLines.removeAll()

        #expect((await fx.run(["remote", "hosts", "remove", "mac MINI", "--json"])) == 0)
        #expect(try json(fx.output.stdout)["removed_id"] as? String == saved.id.uuidString)
        #expect(try fx.registry.list().isEmpty)
        #expect(fx.credentials.storedCount == 0)
        fx.output.stdoutLines.removeAll()

        #expect((await fx.run(["remote", "hosts", "remove", "mac mini", "--json"])) == 1)
        #expect(try json(fx.output.stdout)["error"] as? String == "profile_not_found")
    }

    @Test("remote hosts add rejects non-Tailscale hosts unless --allow-non-tailscale")
    func addNonTailscaleGate() async throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        #expect((await fx.run(["remote", "hosts", "add", "--name", "LAN", "--host", "192.168.1.5"])) == 2)
        #expect(fx.output.stderr.contains("--allow-non-tailscale"))
        #expect(try fx.registry.list().isEmpty)

        #expect((await fx.run(["remote", "hosts", "add", "--name", "LAN", "--host", "192.168.1.5", "--allow-non-tailscale", "--auth", "vnc", "--trust", "allow_legacy_vnc"])) == 0)
        let stored = try #require(try fx.registry.list().first)
        #expect(stored.requireTailscalePeer == false)
        #expect(stored.authKind == .vncPassword)
        #expect(stored.trustRequirement == .allowLegacyVNC)
    }

    @Test("run() with --password never reaches the registry and exits 2")
    func addPasswordRejectedAtRunner() async throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        let code = (await fx.run(["remote", "hosts", "add", "--name", "n", "--host", "100.64.0.1", "--password", "hunter2"]))
        #expect(code == 2)
        #expect(fx.output.stderr.contains("Secrets cannot be passed as CLI arguments"))
        #expect(!fx.output.stderr.contains("hunter2"))
        #expect(!fx.output.stdout.contains("hunter2"))
        #expect(try fx.registry.list().isEmpty)
        #expect(fx.credentials.storedCount == 0)
    }

    @Test("remote status reports host count, strict default trust, legacy service chain and binaries")
    func statusReport() async throws {
        let fx = makeFixture(environment: ["REMOTE_SUDO_SERVICE": "io.remotesudo.cli"])
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        try fx.registry.save(profile: RemoteHostProfile(name: "a", host: "100.64.0.1"))
        try fx.registry.save(profile: RemoteHostProfile(name: "b", host: "100.64.0.2"))
        #expect((await fx.run(["remote", "status", "--json"])) == 0)
        let payload = try json(fx.output.stdout)
        #expect(payload["saved_host_count"] as? Int == 2)
        #expect(payload["default_trust_policy"] as? String == "strict_ard")
        #expect(payload["legacy_keychain_services"] as? [String]
            == ["io.remotesudo.cli", "io.kc-secret.cli", "dev.oozoofrog.kc-secret"])
        #expect(payload["binaries"] as? [String] == ["remote-sudo", "kc-secret"])
        #expect(payload["kc_secret_compatible"] as? Bool == true)
    }

    @Test("--help and agent-guide mention remote-sudo, kc-secret compatibility and remote commands")
    func helpAndAgentGuide() async throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        #expect((await fx.run(["--help"])) == 0)
        #expect(fx.output.stdout.contains("remote-sudo"))
        #expect(fx.output.stdout.contains("kc-secret remote probe"))
        #expect(fx.output.stdout.contains("kc-secret remote hosts add"))
        fx.output.stdoutLines.removeAll()

        #expect((await fx.run(["agent-guide", "--json"])) == 0)
        let guide = try json(fx.output.stdout)
        #expect(guide["binaries"] as? [String] == ["remote-sudo", "kc-secret"])
        let workflow = try #require(guide["workflow"] as? [String])
        #expect(workflow.contains { $0.contains("remote probe") })
        #expect((guide["exit_codes"] as? [String: String])?.count == 9) // 0...8 preserved
        #expect(guide["mcp_remote_tools"] as? [String] == ["list_remote_hosts", "probe_remote_host"])
    }

    // MARK: MCP

    func makeMCP(_ fx: Fixture) -> ZeroPlaintextMCPServer {
        let recorder = fx.probe
        return ZeroPlaintextMCPServer(
            ipcClient: UnreachableDaemon(),
            remoteRegistry: fx.registry,
            remoteProbe: { host, port, timeout in
                recorder.record(host, port, timeout)
                return Self.ardResult
            }
        )
    }

    func call(_ mcp: ZeroPlaintextMCPServer, _ name: String, _ args: [String: Any]) async throws -> (payload: [String: Any], isError: Bool, text: String) {
        nonisolated(unsafe) let request: [String: Any] = [
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": ["name": name, "arguments": args],
        ]
        nonisolated(unsafe) let server = mcp
        let response = try #require(await offPool { server.handleJSONRPCObject(request) })
        let result = try #require(response["result"] as? [String: Any])
        let text = try #require((result["content"] as? [[String: Any]])?.first?["text"] as? String)
        return (try json(text), result["isError"] as? Bool ?? false, text)
    }

    @Test("MCP tools/list advertises list_remote_hosts and probe_remote_host with schemas")
    func mcpToolList() throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        let mcp = makeMCP(fx)
        let response = try #require(mcp.handleJSONRPCObject(["jsonrpc": "2.0", "id": 2, "method": "tools/list"]))
        let tools = try #require((response["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        let probe = try #require(tools.first { $0["name"] as? String == "probe_remote_host" })
        #expect(((probe["inputSchema"] as? [String: Any])?["required"] as? [String]) == ["host"])
        #expect(tools.contains { $0["name"] as? String == "list_remote_hosts" })
    }

    @Test("MCP list_remote_hosts returns zero-plaintext summaries without needing the daemon")
    func mcpListRemoteHosts() async throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        let profile = RemoteHostProfile(name: "mini", host: "100.112.88.120", username: "oozoofrog")
        try fx.registry.save(profile: profile, password: "ARD-never-in-mcp-output")

        let mcp = makeMCP(fx)
        let out = try await call(mcp, "list_remote_hosts", [:])
        #expect(!out.isError)
        #expect(!out.text.contains("ARD-never-in-mcp-output"))
        let hosts = try #require(out.payload["hosts"] as? [[String: Any]])
        #expect(out.payload["count"] as? Int == 1)
        #expect(hosts.first?["name"] as? String == "mini")
        #expect(hosts.first?["hasStoredCredential"] as? Bool == true)
        #expect(hosts.first?["id"] as? String == profile.id.uuidString)
        #expect(hosts.first?["password"] == nil)
    }

    @Test("MCP probe_remote_host returns structured non-secret JSON and records saved profiles")
    func mcpProbeRemoteHost() async throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        let profile = RemoteHostProfile(name: "mini", host: "100.112.88.120")
        try fx.registry.save(profile: profile)
        let mcp = makeMCP(fx)

        let out = try await call(mcp, "probe_remote_host", ["host": "100.112.88.120", "port": 5901, "timeout_seconds": 2.5])
        #expect(!out.isError)
        #expect(out.payload["protocol_banner"] as? String == "RFB 003.889")
        #expect(out.payload["supports_apple_ard"] as? Bool == true)
        #expect(out.payload["allows_weak_vnc"] as? Bool == false)
        #expect(out.payload["is_tailscale_host"] as? Bool == true)
        #expect(out.payload["satisfies_strict_ard"] as? Bool == true)
        #expect(out.payload["recorded_profile_id"] as? String == profile.id.uuidString)
        #expect(fx.probe.calls.last?.host == "100.112.88.120")
        #expect(fx.probe.calls.last?.port == 5901)
        #expect(fx.probe.calls.last?.timeout == 2.5)

        let defaults = try await call(mcp, "probe_remote_host", ["host": "100.112.88.120"])
        #expect(!defaults.isError)
        #expect(fx.probe.calls.last?.port == 5900)
        #expect(fx.probe.calls.last?.timeout == 5)
    }

    @Test("MCP probe_remote_host validates arguments and surfaces probe failures as tool errors")
    func mcpProbeValidation() async throws {
        let fx = makeFixture()
        defer { try? FileManager.default.removeItem(at: fx.directory) }
        let mcp = makeMCP(fx)
        #expect(try await call(mcp, "probe_remote_host", [:]).isError)
        #expect(try await call(mcp, "probe_remote_host", ["host": "h", "port": 0]).isError)
        #expect(try await call(mcp, "probe_remote_host", ["host": "h", "port": 70000]).isError)
        #expect(try await call(mcp, "probe_remote_host", ["host": "h", "timeout_seconds": -1]).isError)
        #expect(try await call(mcp, "probe_remote_host", ["host": "h", "timeout_seconds": 600]).isError)
        #expect(fx.probe.calls.isEmpty)

        let failing = ZeroPlaintextMCPServer(
            ipcClient: UnreachableDaemon(),
            remoteRegistry: fx.registry,
            remoteProbe: { _, _, _ in throw ProbeFailure() }
        )
        let out = try await call(failing, "probe_remote_host", ["host": "10.0.0.1"])
        #expect(out.isError)
        #expect(out.payload["error"] as? String == "probe_failed")
    }
}

private struct UncheckedBox<T>: @unchecked Sendable { let value: T }

/// Runs blocking synchronous work on a GCD thread and resumes the awaiting test when it finishes.
private func offPool<T>(_ work: @escaping @Sendable () -> T) async -> T {
    let box: UncheckedBox<T> = await withCheckedContinuation { continuation in
        DispatchQueue.global(qos: .userInitiated).async { continuation.resume(returning: UncheckedBox(value: work())) }
    }
    return box.value
}
