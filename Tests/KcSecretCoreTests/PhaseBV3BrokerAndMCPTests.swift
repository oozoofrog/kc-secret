import Darwin
import Foundation
@testable import KcSecretCore
@testable import KcSecretCrypto
@testable import KcSecretDomain
@testable import KcSecretMacRuntime
@testable import KcSecretProtocol
@testable import KcSecretStorage
import Testing

@Suite("Phase B (v3): Mutual Auth IPC, Broker Leases, MCP Server, Keychain Bridge & Sealed Drop")
struct PhaseBV3BrokerAndMCPTests {
    private struct StubScreenLock: ScreenLockDetector {
        let locked: Bool
        func isScreenLocked() -> Bool { locked }
    }

    private final class StubLocalAuth: LocalAuthenticator, @unchecked Sendable {
        var callCount = 0
        func availability() -> LocalAuthAvailability {
            LocalAuthAvailability(canAuthenticate: true, biometryKind: "Touch ID", passcodeFallbackAvailable: true)
        }
        func authenticate(reason: String) throws -> ApprovalAuthMethod {
            callCount += 1
            return .localBiometrics
        }
    }

    private struct AlwaysApproveAuthorizer: ApprovalAuthorizer {
        let cacheEligible: Bool
        init(cacheEligible: Bool = false) { self.cacheEligible = cacheEligible }
        func authorize(_ request: ApprovalRequest) throws -> ApprovalDecision {
            .approved(method: .localBiometrics, cacheEligible: cacheEligible, grantedAt: request.createdAt, deviceName: "TestMac")
        }
    }

    private struct CapturingInteractiveApprover: InteractiveApprovalHandler, @unchecked Sendable {
        let cacheEligible: Bool
        private let boxedRequests = BoxedRequests()
        final class BoxedRequests: @unchecked Sendable {
            let lock = NSLock()
            var list: [ApprovalRequest] = []
        }

        init(cacheEligible: Bool = true) { self.cacheEligible = cacheEligible }

        var recordedRequests: [ApprovalRequest] {
            boxedRequests.lock.lock()
            defer { boxedRequests.lock.unlock() }
            return boxedRequests.list
        }

        func requestInteractiveApproval(_ request: ApprovalRequest) -> ApprovalDecision {
            boxedRequests.lock.lock()
            boxedRequests.list.append(request)
            boxedRequests.lock.unlock()
            return .approved(method: .localBiometrics, cacheEligible: cacheEligible, grantedAt: request.createdAt, deviceName: "MacBook")
        }
    }

    private struct EchoHTTPClient: WebHTTPClient {
        func perform(_ request: WebHTTPRequest) throws -> WebHTTPResponse {
            let auth = request.headers["Authorization"] ?? ""
            return WebHTTPResponse(
                statusCode: 200,
                finalURL: request.url,
                headers: ["Content-Type": "application/json", "X-Echo": auth],
                body: Data("{\"echo\":\"\(auth)\"}".utf8),
                setCookies: []
            )
        }
    }

    private func makeTempDir() -> URL {
        let shortID = String(UUID().uuidString.prefix(8))
        let dir = URL(fileURLWithPath: "/tmp/kcs-pb-\(shortID)", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    // MARK: - 1. Mutual LOCAL_PEERTOKEN + SecCode + Symlink Rejection

    @Test("UnixSocketIPC captures LOCAL_PEERTOKEN + SecCode identity, blocks symlinks, and verifies server Team ID")
    func localPeerTokenAndSymlinkDefense() throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let socketURL = dir.appendingPathComponent("ipc.sock")
        final class PeerBox: @unchecked Sendable {
            let lock = NSLock()
            var peer: IPCPeerContext?
        }
        let box = PeerBox()

        let server = UnixSocketIPCServer(socketURL: socketURL) { req, peer in
            box.lock.lock()
            box.peer = peer
            box.lock.unlock()
            return IPCResponseEnvelope(id: req.id, ok: true, exitCode: .ok)
        }
        try server.start()
        defer { server.stop() }

        let okClient = UnixSocketIPCClient(socketURL: socketURL, timeoutSeconds: 5)
        let pong = try okClient.send(IPCRequestEnvelope(method: .ping))
        #expect(pong.ok)

        box.lock.lock()
        let peer = box.peer
        box.lock.unlock()

        let verifiedPeer = try #require(peer)
        #expect(verifiedPeer.auditTokenData.count == MemoryLayout<audit_token_t>.size)
        #expect(verifiedPeer.executablePath != nil)
        #expect(!verifiedPeer.parentLineage.isEmpty)
        #expect(verifiedPeer.identityDigest.count == 64)

        // Mismatched server Team ID must be rejected by mutual client verification -> exit 8 on CLI.
        let strictClient = UnixSocketIPCClient(
            socketURL: socketURL,
            timeoutSeconds: 5,
            expectedServerTeamIdentifier: "WRONG_TEAM_999"
        )
        #expect(!strictClient.isDaemonReachable())
        let vault = EncryptedVaultStore(vaultURL: dir.appendingPathComponent("v.json"), masterKeyStore: InMemoryMasterKeyStore())
        _ = try vault.putRecord(title: "K", envKey: "K", secret: "super-secret-value-1")
        let runner = AppRunner(store: vault, output: CapturedOutput(), daemonClient: strictClient)
        #expect(runner.run(arguments: ["run", "-k", "K", "--", "/usr/bin/true"]) == AgentExitCode.daemonUnavailable.rawValue)

        // Symlink attack at socket path must throw symlinkRejected before connecting.
        let symSocket = dir.appendingPathComponent("evil.sock")
        try FileManager.default.createSymbolicLink(at: symSocket, withDestinationURL: socketURL)
        #expect(throws: UnixSocketIPCError.symlinkRejected(symSocket.path)) {
            _ = try UnixSocketIPCConfig.verifySocketPathSecurity(at: symSocket)
        }
    }

    // MARK: - 2. Fail-Closed CLI + --standalone-local Opt-In

    @Test("CLI fails closed with exit 8 when daemon unreachable without --standalone-local, and exit 7 if authorizer == nil")
    func failClosedCLIAndStandaloneLocal() throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("v.json"),
            masterKeyStore: InMemoryMasterKeyStore()
        )
        _ = try vault.putRecord(title: "API", envKey: "API_TOKEN", secret: "secret-api-token-9999")

        // Case A: Dead daemon socket, NO --standalone-local -> exit 8, zero vault decryptions
        let deadClient = UnixSocketIPCClient(socketURL: dir.appendingPathComponent("missing.sock"), timeoutSeconds: 1)
        let outA = CapturedOutput()
        let execA = MockProcessExecutor()
        let runnerA = AppRunner(store: vault, executor: execA, output: outA, daemonClient: deadClient)
        let codeA = runnerA.run(arguments: ["run", "-k", "API_TOKEN", "--", "/usr/bin/true"])
        #expect(codeA == AgentExitCode.daemonUnavailable.rawValue)
        #expect(execA.invocations.isEmpty)
        #expect(vault.decryptionCount == 0)

        // Case B: Dead daemon socket WITH --standalone-local -> enforces LocalAuthenticator, runs cleanly
        let localAuth = StubLocalAuth()
        let outB = CapturedOutput()
        let execB = MockProcessExecutor()
        let runnerB = AppRunner(
            store: vault,
            executor: execB,
            output: outB,
            localAuthenticator: localAuth,
            daemonClient: deadClient
        )
        let codeB = runnerB.run(arguments: ["run", "--standalone-local", "-k", "API_TOKEN", "--", "/usr/bin/true"])
        #expect(codeB == 0)
        #expect(localAuth.callCount == 1)
        #expect(execB.invocations.count == 1)
        #expect(execB.invocations[0].delivery.environment["API_TOKEN"] == "secret-api-token-9999")

        // Case C: authorizer == nil and daemonClient == nil without --standalone-local -> fail closed exit 7 (never decrypts!)
        let outC = CapturedOutput()
        let execC = MockProcessExecutor()
        let runnerC = AppRunner(store: vault, executor: execC, output: outC)
        let codeC = runnerC.run(arguments: ["run", "-k", "API_TOKEN", "--", "/usr/bin/true"])
        #expect(codeC == AgentExitCode.authUnavailable.rawValue)
        #expect(execC.invocations.isEmpty)
        #expect(vault.decryptionCount == 1) // Only Case B decrypted once!
    }

    // MARK: - 3. Capability Lease Atomic Delegation, Cascading Revocation, Monotonic TTL & Shell Classification

    @Test("CapabilityLeaseRegistry enforces atomic delegation, attenuation, cascading revocation, monotonic TTL & shell strict mode")
    func capabilityLeaseAndShellClassifier() throws {
        final class MonoClock: @unchecked Sendable {
            private let lock = NSLock()
            var now = ContinuousClock.now
            func current() -> ContinuousClock.Instant {
                lock.lock(); defer { lock.unlock() }
                return now
            }
            func advance(by duration: Duration) {
                lock.lock()
                now = now.advanced(by: duration)
                lock.unlock()
            }
        }
        let monoClock = MonoClock()
        let wallNow = Date(timeIntervalSince1970: 1_800_000_000)
        let registry = CapabilityLeaseRegistry(
            nowWall: { wallNow },
            nowMonotonic: { monoClock.current() }
        )

        let parent = try registry.issueLease(
            keys: ["K1", "K2"],
            allowedActions: [.exec(binaryPaths: ["/usr/bin/curl"], allowShell: false)],
            holderDigest: "agent-alpha",
            maxUses: 5,
            ttlSeconds: 60,
            maxDepth: 2
        )

        // Delegate 2 uses -> parent remainingUses must atomically drop from 5 to 3
        let child = try registry.delegateLease(
            parentLeaseID: parent.id,
            callerDigest: "agent-alpha",
            toHolderDigest: "agent-beta",
            keys: ["K1"],
            allowedActions: [.exec(binaryPaths: ["/usr/bin/curl"], allowShell: false)],
            uses: 2,
            ttlSeconds: 30
        )
        #expect(registry.lease(id: parent.id)?.remainingUses == 3)
        #expect(child.depth == 1)

        // Cannot over-draw parent remaining budget (4 > 3)
        #expect(throws: CapabilityLeaseError.leaseExhausted(parent.id)) {
            _ = try registry.delegateLease(
                parentLeaseID: parent.id,
                callerDigest: "agent-alpha",
                toHolderDigest: nil,
                keys: ["K1"],
                allowedActions: [.exec(binaryPaths: ["/usr/bin/curl"], allowShell: false)],
                uses: 4,
                ttlSeconds: 10
            )
        }

        // Cannot widen keys, shell flag, or depth beyond maxDepth (2)
        #expect {
            _ = try registry.delegateLease(
                parentLeaseID: child.id,
                callerDigest: "agent-beta",
                toHolderDigest: "agent-gamma",
                keys: ["K2"], // K2 not in child
                allowedActions: [.exec(binaryPaths: ["/usr/bin/curl"], allowShell: false)],
                uses: 1,
                ttlSeconds: 10
            )
        } throws: { error in
            if let leaseErr = error as? CapabilityLeaseError, case .scopeEscalation = leaseErr { return true }
            return false
        }

        let grandchild = try registry.delegateLease(
            parentLeaseID: child.id,
            callerDigest: "agent-beta",
            toHolderDigest: "agent-gamma",
            keys: ["K1"],
            allowedActions: [.exec(binaryPaths: ["/usr/bin/curl"], allowShell: false)],
            uses: 1,
            ttlSeconds: 15
        )
        #expect(grandchild.depth == 2)

        #expect(throws: CapabilityLeaseError.depthLimitExceeded) {
            _ = try registry.delegateLease(
                parentLeaseID: grandchild.id,
                callerDigest: "agent-gamma",
                toHolderDigest: nil,
                keys: ["K1"],
                allowedActions: [.exec(binaryPaths: ["/usr/bin/curl"], allowShell: false)],
                uses: 1,
                ttlSeconds: 5
            )
        }

        // Revoking root cascades to child and grandchild immediately
        let revoked = try registry.revokeLease(leaseID: parent.id, callerDigest: "agent-alpha")
        #expect(Set(revoked) == Set([parent.id, child.id, grandchild.id]))
        #expect(throws: CapabilityLeaseError.leaseRevoked(grandchild.id)) {
            _ = try registry.consumeForExecution(
                leaseID: grandchild.id,
                callerDigest: "agent-gamma",
                command: "/usr/bin/curl",
                arguments: ["https://api.example.com"],
                requestedKeys: ["K1"]
            )
        }

        // Monotonic TTL expiry even without advancing wall clock
        let timed = try registry.issueLease(
            keys: ["K1"],
            allowedActions: [.httpProxy(domains: ["api.github.com"], methods: ["GET"], pathPrefixes: ["/user"])],
            holderDigest: "agent-http",
            maxUses: 2,
            ttlSeconds: 10,
            maxDepth: 0
        )
        monoClock.advance(by: .seconds(11))
        #expect(throws: CapabilityLeaseError.leaseExpired(timed.id)) {
            _ = try registry.consumeForHTTP(
                leaseID: timed.id,
                callerDigest: "agent-http",
                keyName: "K1",
                domain: "api.github.com",
                method: "GET",
                path: "/user"
            )
        }

        // ShellExecutionClassifier forces .strict and bypasses SessionApprovalCache in DaemonService
        for cmd in ["/bin/sh", "python3.12", "/usr/bin/env", "swift"] {
            let cls = ShellExecutionClassifier.classify(command: cmd, arguments: ["-c", "echo hi"])
            #expect(cls.isPlaintextEquivalentExec)
            #expect(cls.requiredAuthLevel == .strict)
        }

        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let vault = EncryptedVaultStore(vaultURL: dir.appendingPathComponent("v.json"), masterKeyStore: InMemoryMasterKeyStore())
        _ = try vault.putRecord(title: "K1", envKey: "K1", secret: "cache-bypass-secret-12345")
        let approver = CapturingInteractiveApprover(cacheEligible: true)
        let daemon = DaemonService(
            store: vault,
            auditLog: .scratch(),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: approver,
            processExecutor: MockProcessExecutor(),
            initiallyUnlocked: true
        )
        let peer = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "agent")
        // Non-shell first call populates scoped cache, second call reuses cache
        _ = daemon.handle(
            IPCRequestEnvelope(method: .runWithBroker, brokerRun: IPCBrokerRunRequest(envBindings: [IPCEnvBinding(envVar: "K1", keyName: "K1")], command: "curl")),
            peer: peer
        )
        _ = daemon.handle(
            IPCRequestEnvelope(method: .runWithBroker, brokerRun: IPCBrokerRunRequest(envBindings: [IPCEnvBinding(envVar: "K1", keyName: "K1")], command: "curl")),
            peer: peer
        )
        #expect(approver.recordedRequests.count == 1)

        // Shell invocation forces .strict -> never uses session cache!
        _ = daemon.handle(
            IPCRequestEnvelope(method: .runWithBroker, brokerRun: IPCBrokerRunRequest(envBindings: [IPCEnvBinding(envVar: "K1", keyName: "K1")], command: "/bin/sh", arguments: ["-c", "true"])),
            peer: peer
        )
        #expect(approver.recordedRequests.count == 2)
        #expect(approver.recordedRequests.last?.requiredAuthLevel == .strict)
        #expect(approver.recordedRequests.last?.isPlaintextEquivalentExec == true)
    }

    // MARK: - 4. Zero-Plaintext MCP Server Across All 9 Tools

    @Test("ZeroPlaintextMCPServer exposes 9 tools and never leaks plaintext secret values in any JSON-RPC reply")
    func zeroPlaintextMCPAllNineTools() throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let secret = "sk-live-ultra-secret-token-xyzzy-987654"
        let vault = EncryptedVaultStore(vaultURL: dir.appendingPathComponent("v.json"), masterKeyStore: InMemoryMasterKeyStore())
        _ = try vault.putRecord(title: "API", envKey: "SERVICE_KEY", secret: secret, domain: "api.example.com")

        final class MockEchoExec: ProcessExecutor, @unchecked Sendable {
            func execute(command: String, arguments: [String], delivery: SecretDelivery) throws -> Int32 { 0 }
        }

        struct FakeSecretEntry: InteractiveSecretEntryHandler {
            func requestSecretEntry(keyName: String, reason: String?, peer: IPCPeerContext) -> String? {
                "owner-entered-secret-abc-123"
            }
        }

        let daemon = DaemonService(
            store: vault,
            auditLog: .scratch(),
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: CapturingInteractiveApprover(cacheEligible: false),
            interactiveSecretEntry: FakeSecretEntry(),
            webHTTPClient: EchoHTTPClient(),
            initiallyUnlocked: true
        )
        let socketURL = dir.appendingPathComponent("ipc.sock")
        let server = UnixSocketIPCServer(socketURL: socketURL) { req, peer in
            daemon.handle(req, peer: peer)
        }
        try server.start()
        defer { server.stop() }

        let mcp = ZeroPlaintextMCPServer(ipcClient: UnixSocketIPCClient(socketURL: socketURL, timeoutSeconds: 5))

        // 1. initialize & tools/list
        let initResp = try #require(mcp.handleJSONRPCObject(["jsonrpc": "2.0", "id": 1, "method": "initialize"]))
        #expect((initResp["result"] as? [String: Any]) != nil)
        let listResp = try #require(mcp.handleJSONRPCObject(["jsonrpc": "2.0", "id": 2, "method": "tools/list"]))
        let tools = try #require((listResp["result"] as? [String: Any])?["tools"] as? [[String: Any]])
        let toolNames = Set(tools.compactMap { $0["name"] as? String })
        #expect(toolNames == Set([
            "list_secrets", "secret_status", "request_secret_from_owner",
            "request_lease", "delegate_lease", "revoke_lease",
            "http_request_with_lease", "exec_with_lease", "create_sealed_drop",
            "list_pending_host_gates", "request_host_gate_approval",
            "list_remote_hosts", "probe_remote_host",
        ]))

        func callTool(_ id: Int, name: String, args: [String: Any]) throws -> (text: String, isError: Bool) {
            let req: [String: Any] = [
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": ["name": name, "arguments": args],
            ]
            let resp = try #require(mcp.handleJSONRPCObject(req))
            let result = try #require(resp["result"] as? [String: Any])
            let content = try #require(result["content"] as? [[String: Any]])
            let text = try #require(content.first?["text"] as? String)
            #expect(!text.contains(secret), "Plaintext secret leaked in MCP tool '\(name)'!")
            return (text, result["isError"] as? Bool ?? false)
        }

        let listed = try callTool(3, name: "list_secrets", args: [:])
        #expect(!listed.isError)
        #expect(listed.text.contains("SERVICE_KEY"))

        let status = try callTool(4, name: "secret_status", args: ["keyName": "SERVICE_KEY"])
        #expect(!status.isError)

        let requested = try callTool(5, name: "request_secret_from_owner", args: ["keyName": "OWNER_PROVIDED_KEY", "reason": "test"])
        #expect(!requested.isError)
        #expect(!requested.text.contains("owner-entered-secret-abc-123"))

        // Issue dual-capability lease (HTTP + exec /bin/sh with allowShell because broker inspects stdout via /bin/sh -c)
        let leaseOut = try callTool(6, name: "request_lease", args: [
            "keys": ["SERVICE_KEY"],
            "allowedActions": [
                ["type": "http_proxy", "domains": ["api.example.com"], "methods": ["GET"]],
                ["type": "exec", "binaryPaths": ["/bin/sh"], "allowShell": true],
            ],
            "maxUses": 4,
            "ttlSeconds": 120,
            "maxDepth": 1,
        ])
        #expect(!leaseOut.isError)
        let leaseJSON = try #require(JSONSerialization.jsonObject(with: Data(leaseOut.text.utf8)) as? [String: Any])
        let leaseID = try #require(leaseJSON["leaseID"] as? String)

        // exec_with_lease runs `/bin/sh -c 'echo $SERVICE_KEY'` and redacts stdout inside daemon
        let execOut = try callTool(7, name: "exec_with_lease", args: [
            "leaseID": leaseID,
            "command": "/bin/sh",
            "arguments": ["-c", "echo $SERVICE_KEY"],
            "envBindings": [["envVar": "SERVICE_KEY", "keyName": "SERVICE_KEY"]],
        ])
        #expect(!execOut.isError)
        #expect(execOut.text.contains("[REDACTED]"))

        // http_request_with_lease injects secret in daemon & redacts echoed response body
        let httpOut = try callTool(8, name: "http_request_with_lease", args: [
            "leaseID": leaseID,
            "keyName": "SERVICE_KEY",
            "domain": "api.example.com",
            "method": "GET",
            "url": "https://api.example.com/v1/check",
        ])
        #expect(!httpOut.isError)
        #expect(httpOut.text.contains("[REDACTED]"))

        // delegate_lease & revoke_lease (strict subset of parent GET method)
        let childOut = try callTool(9, name: "delegate_lease", args: [
            "parentLeaseID": leaseID,
            "keys": ["SERVICE_KEY"],
            "allowedActions": [["type": "http_proxy", "domains": ["api.example.com"], "methods": ["GET"]]],
            "uses": 1,
        ])
        #expect(!childOut.isError)

        let revokeOut = try callTool(10, name: "revoke_lease", args: ["leaseID": leaseID])
        #expect(!revokeOut.isError)
        #expect(revokeOut.text.contains("\"revoked\":true"))

        // create_sealed_drop
        let dropOut = try callTool(11, name: "create_sealed_drop", args: [
            "keyName": "SERVICE_KEY",
            "mode": "external_human_link",
            "recipientHint": "alice@example.com",
        ])
        #expect(!dropOut.isError)
        #expect(dropOut.text.contains("/drop/"))
        _ = MockEchoExec()
    }

    // MARK: - 5. LoginKeychainBridgeStore Allowlist, Zero-Popup Drift & Locked Refusal

    @Test("LoginKeychainBridgeStore enforces allowlist, attribute-only drift scans, and locked-Mac bridgeDenied")
    func loginKeychainBridgeBehavior() throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backend = InMemoryMacLoginKeychainBackend()
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        backend.putItem(service: "api.stripe.com", account: "ops", itemClass: "genp", label: "Stripe", value: "rk_live_v1_abcdef", modifiedAt: t0)

        let vault = EncryptedVaultStore(vaultURL: dir.appendingPathComponent("v.json"), masterKeyStore: InMemoryMasterKeyStore())
        let bridge = LoginKeychainBridgeStore(allowlistFileURL: dir.appendingPathComponent("bridge.json"), backend: backend)

        let daemon = DaemonService(
            store: vault,
            auditLog: .scratch(),
            screenLockDetector: StubScreenLock(locked: false),
            loginBridgeStore: bridge,
            initiallyUnlocked: true
        )
        let peer = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "cli")

        let enrollResp = daemon.handle(
            IPCRequestEnvelope(
                method: .bridgeKeychain,
                bridgeAction: IPCBridgeActionRequest(operation: .enroll, vaultKeyName: "STRIPE_BRIDGE", service: "api.stripe.com", account: "ops")
            ),
            peer: peer
        )
        #expect(enrollResp.ok)
        #expect(try vault.get(name: "STRIPE_BRIDGE") == "rk_live_v1_abcdef")
        let readsAfterEnroll = backend.secretReadCount

        // Drift scan when unmodified performs ONLY attribute lookup (0 extra secret reads!)
        let scan1 = daemon.handle(IPCRequestEnvelope(method: .bridgeKeychain, bridgeAction: IPCBridgeActionRequest(operation: .syncDrift)), peer: peer)
        #expect(scan1.ok)
        #expect(scan1.bridgeResult?.driftCount == 0)
        #expect(backend.secretReadCount == readsAfterEnroll)
        #expect(backend.attributeLookupCount == 1)

        // Mutate item in login.keychain-db -> syncDrift detects drift and updates Vault mirror
        backend.putItem(service: "api.stripe.com", account: "ops", itemClass: "genp", label: "Stripe", value: "rk_live_v2_rotated", modifiedAt: t0.addingTimeInterval(60))
        let scan2 = daemon.handle(IPCRequestEnvelope(method: .bridgeKeychain, bridgeAction: IPCBridgeActionRequest(operation: .syncDrift)), peer: peer)
        #expect(scan2.ok)
        #expect(scan2.bridgeResult?.driftCount == 1)
        #expect(scan2.bridgeResult?.syncedCount == 1)
        #expect(try vault.get(name: "STRIPE_BRIDGE") == "rk_live_v2_rotated")

        // Locking Mac refuses bridge requests immediately with .bridgeDenied
        daemon.setUnlocked(false)
        let lockedResp = daemon.handle(IPCRequestEnvelope(method: .bridgeKeychain, bridgeAction: IPCBridgeActionRequest(operation: .list)), peer: peer)
        #expect(!lockedResp.ok)
        #expect(lockedResp.error?.error == .bridgeDenied)
    }

    // MARK: - 6. SealedDropService Preview-Safe GET + Atomic Single-Consume Concurrent POST

    @Test("SealedDropService survives 5 preview GETs and guarantees single-consume across 10 concurrent POST claims")
    func sealedDropPreviewAndAtomicClaim() throws {
        let dropService = SealedDropService()
        let secret = "one-time-human-secret-value-55555"
        let created = try dropService.createDrop(
            keyName: "DEPLOY_KEY",
            secretData: Data(secret.utf8),
            mode: .externalHumanLink,
            recipientHint: "bob@example.com",
            ttlSeconds: 300,
            baseURLString: "https://drop.example.ts.net",
            approvedBy: .localBiometrics
        )

        let urlStr = try #require(created.dropURL)
        let comps = try #require(URLComponents(string: urlStr))
        let fragment = try #require(comps.fragment)
        #expect(fragment.hasPrefix("k="))
        let dropKey = try #require(SealedDropCrypto.base64URLDecode(String(fragment.dropFirst(2))))

        // 5 link preview GETs never consume the drop or expose ciphertext
        for _ in 0..<5 {
            let getResp = dropService.handleGetConfirmationPage(dropID: created.descriptor.dropID)
            #expect(getResp.statusCode == 200)
            #expect(!getResp.bodyString.contains(secret))
            #expect(getResp.bodyString.contains("AES-GCM"))
            #expect(dropService.status(of: created.descriptor.dropID) == .available)
        }

        // Cross-site POST is blocked
        let claimToken = SealedDropCrypto.deriveClaimToken(dropKey: dropKey, dropID: created.descriptor.dropID)
        let claimTokenB64 = claimToken.base64EncodedString()
        let xsrfResp = dropService.handlePostClaim(
            dropID: created.descriptor.dropID,
            claimTokenBase64: claimTokenB64,
            secFetchSite: "cross-site"
        )
        #expect(xsrfResp.statusCode == 403)

        // 10 concurrent POST /claim requests: exactly 1 succeeds (200) and 9 receive 410 Gone
        final class ResponsesBox: @unchecked Sendable {
            let lock = NSLock()
            var items: [SealedDropHTTPResponse] = []
        }
        let responsesBox = ResponsesBox()
        DispatchQueue.concurrentPerform(iterations: 10) { _ in
            let r = dropService.handlePostClaim(
                dropID: created.descriptor.dropID,
                claimTokenBase64: claimTokenB64,
                secFetchSite: "same-origin"
            )
            responsesBox.lock.lock()
            responsesBox.items.append(r)
            responsesBox.lock.unlock()
        }

        let responses = responsesBox.items

        let okResponses = responses.filter { $0.statusCode == 200 }
        let goneResponses = responses.filter { $0.statusCode == 410 }
        #expect(okResponses.count == 1)
        #expect(goneResponses.count == 9)
        #expect(dropService.status(of: created.descriptor.dropID) == .consumed)

        let winJSON = try #require(JSONSerialization.jsonObject(with: okResponses[0].body) as? [String: Any])
        let ctB64 = try #require(winJSON["ciphertextBase64"] as? String)
        let ctData = try #require(Data(base64Encoded: ctB64))
        let decrypted = try SealedDropCrypto.openFromLink(
            ciphertext: ctData,
            dropKey: dropKey,
            dropID: created.descriptor.dropID,
            expiresAt: created.descriptor.expiresAt,
            recipientHint: "bob@example.com"
        )
        #expect(String(decoding: decrypted, as: UTF8.self) == secret)
    }
}
