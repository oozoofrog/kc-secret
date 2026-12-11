import CryptoKit
import Foundation
@testable import KcSecretCore
import KcSecretCrypto
@testable import KcSecretDomain
@testable import KcSecretMacRuntime
@testable import KcSecretProtocol
import Testing

@Suite("Action authorization collaboration: authorize_action / consume_action / revoke_all_leases")
struct ActionAuthorizationCollaborationTests {
    // MARK: - Fixtures

    private final class MutableScreenLock: ScreenLockDetector, @unchecked Sendable {
        private let lock = NSLock()
        private var locked: Bool
        init(locked: Bool = false) { self.locked = locked }
        func isScreenLocked() -> Bool {
            lock.lock()
            defer { lock.unlock() }
            return locked
        }
        func set(_ value: Bool) {
            lock.lock()
            locked = value
            lock.unlock()
        }
    }

    private final class Approver: InteractiveApprovalHandler, @unchecked Sendable {
        private let lock = NSLock()
        private var requests: [ApprovalRequest] = []
        private let approve: Bool
        private let cacheEligible: Bool
        /// Runs inside `requestInteractiveApproval`, i.e. while the owner is still "deciding".
        var duringApproval: (@Sendable () -> Void)?
        init(approve: Bool = true, cacheEligible: Bool = true) {
            self.approve = approve
            self.cacheEligible = cacheEligible
        }
        var recorded: [ApprovalRequest] {
            lock.lock()
            defer { lock.unlock() }
            return requests
        }
        func requestInteractiveApproval(_ request: ApprovalRequest) -> ApprovalDecision {
            lock.lock()
            requests.append(request)
            lock.unlock()
            duringApproval?()
            if approve {
                return .approved(
                    method: .localBiometrics,
                    cacheEligible: cacheEligible,
                    grantedAt: request.createdAt,
                    deviceName: "TestMac"
                )
            }
            return .denied(reason: "owner rejected")
        }
    }

    private final class MonotonicBox: @unchecked Sendable {
        private let lock = NSLock()
        private let base = ContinuousClock.now
        private var offset: Duration = .zero
        func advance(seconds: Int) {
            lock.lock()
            offset += .seconds(seconds)
            lock.unlock()
        }
        func now() -> ContinuousClock.Instant {
            lock.lock()
            defer { lock.unlock() }
            return base.advanced(by: offset)
        }
    }

    private static let digest = String(repeating: "ab", count: 32)

    private static func pinnedPeer(
        signingIdentifier: String = "com.kakao.mac-cu",
        teamIdentifier: String? = "HY47J4787Q",
        isAdHoc: Bool = false,
        isAppleGenericSigned: Bool = true,
        cdHash: String = "cdhash-1"
    ) -> IPCPeerContext {
        IPCPeerContext(
            uid: getuid(),
            pid: getpid(),
            processName: "mac-cu",
            signingIdentifier: signingIdentifier,
            teamIdentifier: teamIdentifier,
            cdHashHex: cdHash,
            isAdHoc: isAdHoc,
            isAppleGenericSigned: isAppleGenericSigned
        )
    }

    private func makeDaemon(
        approver: Approver = Approver(),
        screenLock: MutableScreenLock = MutableScreenLock(),
        registry: CapabilityLeaseRegistry = CapabilityLeaseRegistry(),
        peerPolicy: (@Sendable (IPCPeerContext) -> Bool)? = nil
    ) -> DaemonService {
        let auditURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("kc-action-auth-\(UUID().uuidString).json")
        return DaemonService(
            store: InMemorySecretStore(),
            auditLog: AuditLogStore(fileURL: auditURL),
            screenLockDetector: screenLock,
            interactiveApproval: approver,
            leaseRegistry: registry,
            initiallyUnlocked: true,
            privilegedActionPeerPolicy: peerPolicy ?? DaemonService.defaultPrivilegedActionPeerPolicy
        )
    }

    private func authorizeRequest(
        kind: IPCActionKind = .macUIApp,
        subject: String = "com.apple.TextEdit",
        operation: String = "observe_and_act",
        digest: String = ActionAuthorizationCollaborationTests.digest,
        ttl: Int = 600,
        uses: Int = 5,
        risk: String = "standard"
    ) -> IPCRequestEnvelope {
        IPCRequestEnvelope(
            method: .authorizeAction,
            authorizeAction: IPCAuthorizeActionRequest(
                kind: kind,
                subject: subject,
                operation: operation,
                summary: "Type a note",
                parametersDigest: digest,
                onBehalfOf: "Oozoofrog agent",
                requestedTTLSeconds: ttl,
                requestedMaxUses: uses,
                risk: risk
            )
        )
    }

    // MARK: - Wire contract

    @Test("Wire contract: method raw values, action kinds and envelopes round-trip with iso8601 dates")
    func wireContractRoundTrip() throws {
        #expect(IPCMethod.authorizeAction.rawValue == "authorize_action")
        #expect(IPCMethod.consumeAction.rawValue == "consume_action")
        #expect(IPCMethod.revokeAllLeases.rawValue == "revoke_all_leases")
        #expect(IPCActionKind.macUIApp.rawValue == "mac_ui_app")
        #expect(IPCActionKind.agentTool.rawValue == "agent_tool")

        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        let request = authorizeRequest()
        let decodedRequest = try decoder.decode(IPCRequestEnvelope.self, from: encoder.encode(request))
        #expect(decodedRequest == request)

        let response = IPCResponseEnvelope(
            id: UUID(),
            ok: true,
            actionAuthorized: IPCActionAuthorizedResult(
                leaseId: UUID(),
                kind: .agentTool,
                subject: "web_search",
                operation: "exec_tool",
                parametersDigest: Self.digest,
                expiresAt: Date(timeIntervalSince1970: 1_800_000_000),
                remainingUses: 3,
                authMethod: "local_biometrics",
                approvedByDevice: "iPhone"
            ),
            actionConsumed: IPCActionConsumedResult(
                leaseId: UUID(),
                remainingUses: 2,
                expiresAt: Date(timeIntervalSince1970: 1_800_000_000)
            ),
            revokeAllResult: IPCRevokeAllLeasesResult(revokedCount: 4, sessionCacheInvalidated: true)
        )
        let decodedResponse = try decoder.decode(IPCResponseEnvelope.self, from: encoder.encode(response))
        #expect(decodedResponse == response)

        let kinds: [CapabilityActionKind] = [
            .uiApp(bundleIDs: ["com.apple.TextEdit"], operations: ["observe_and_act"]),
            .uiApp(bundleIDs: ["com.apple.TextEdit"], operations: ["observe_and_act"], parametersDigest: Self.digest),
            .agentTool(tools: ["web_search"], operations: ["exec_tool"], parametersDigest: nil),
            .agentTool(tools: ["web_search"], operations: ["exec_tool"], parametersDigest: Self.digest),
        ]
        for kind in kinds {
            let round = try decoder.decode(CapabilityActionKind.self, from: encoder.encode(kind))
            #expect(round == kind)
        }
        #expect(kinds[0].summaryDescription == "ui_app(com.apple.TextEdit,ops=observe_and_act)")
        #expect(kinds[1].summaryDescription == "ui_app(com.apple.TextEdit,ops=observe_and_act,params=\(Self.digest.prefix(12)))")
        #expect(kinds[2].summaryDescription == "agent_tool(web_search,ops=exec_tool,params=*)")
    }

    // MARK: - Registry

    @Test("Registry: empty keys are valid only for non-secret actions")
    func emptyKeysOnlyForNonSecretActions() throws {
        let registry = CapabilityLeaseRegistry()
        let secretActions: [CapabilityActionKind] = [
            .exec(binaryPaths: ["/usr/bin/curl"], allowShell: false),
            .httpProxy(domains: ["api.example.com"], methods: [], pathPrefixes: []),
            .webLogin(domains: ["example.com"]),
            .webRequest(domains: ["example.com"]),
        ]
        for action in secretActions {
            #expect(throws: CapabilityLeaseError.self) {
                _ = try registry.issueLease(keys: [], allowedActions: [action], holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0)
            }
        }
        // Mixed secret + non-secret with no keys is still rejected.
        #expect(throws: CapabilityLeaseError.self) {
            _ = try registry.issueLease(
                keys: [],
                allowedActions: [.uiApp(bundleIDs: ["a.b"], operations: []), .exec(binaryPaths: [], allowShell: false)],
                holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0
            )
        }
        // No actions at all is rejected.
        #expect(throws: CapabilityLeaseError.self) {
            _ = try registry.issueLease(keys: [], allowedActions: [], holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0)
        }
        // Non-secret actions accept empty keys.
        let ui = try registry.issueLease(
            keys: [], allowedActions: [.uiApp(bundleIDs: ["a.b"], operations: ["x"])],
            holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0
        )
        let tool = try registry.issueLease(
            keys: [], allowedActions: [.agentTool(tools: ["t"], parametersDigest: nil)],
            holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0
        )
        #expect(ui.allowedKeys.isEmpty)
        #expect(tool.allowedKeys.isEmpty)
        // Secret actions with keys still work.
        _ = try registry.issueLease(
            keys: ["K"], allowedActions: [.webRequest(domains: ["example.com"])],
            holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0
        )
    }

    @Test("Registry: consumeForAction enforces holder, scope, bound digest, budget, revocation and expiry")
    func consumeForActionEnforcement() throws {
        let clock = MonotonicBox()
        let registry = CapabilityLeaseRegistry(nowMonotonic: { clock.now() })
        let ui = try registry.issueLease(
            keys: [], allowedActions: [.uiApp(bundleIDs: ["com.apple.TextEdit"], operations: ["observe_and_act"])],
            holderDigest: "holder", maxUses: 2, ttlSeconds: 60, maxDepth: 0
        )

        func consumeUI(
            _ id: UUID, caller: String = "holder", subject: String = "COM.APPLE.TEXTEDIT",
            operation: String = "observe_and_act"
        ) throws -> CapabilityLeaseRecord {
            try registry.consumeForAction(
                leaseID: id, callerDigest: caller, kind: .macUIApp, subject: subject,
                operation: operation, parametersDigest: nil, now: Date()
            )
        }

        #expect(throws: CapabilityLeaseError.callerIdentityMismatch) { _ = try consumeUI(ui.id, caller: "intruder") }
        #expect(throws: CapabilityLeaseError.self) { _ = try consumeUI(ui.id, subject: "com.apple.Notes") }
        #expect(throws: CapabilityLeaseError.self) { _ = try consumeUI(ui.id, operation: "exec_tool") }
        #expect(registry.lease(id: ui.id)?.remainingUses == 2)

        #expect(try consumeUI(ui.id).remainingUses == 1)
        #expect(try consumeUI(ui.id).remainingUses == 0)
        #expect(throws: CapabilityLeaseError.leaseExhausted(ui.id)) { _ = try consumeUI(ui.id) }

        // A UI lease cannot satisfy an agent_tool consume, and the reverse.
        let tool = try registry.issueLease(
            keys: [], allowedActions: [.agentTool(tools: ["web_search"], operations: ["exec_tool"], parametersDigest: Self.digest)],
            holderDigest: "holder", maxUses: 3, ttlSeconds: 60, maxDepth: 0
        )
        func consumeTool(_ digest: String?, kind: IPCActionKind = .agentTool) throws -> CapabilityLeaseRecord {
            try registry.consumeForAction(
                leaseID: tool.id, callerDigest: "holder", kind: kind, subject: "web_search",
                operation: "exec_tool", parametersDigest: digest, now: Date()
            )
        }
        #expect(throws: CapabilityLeaseError.self) { _ = try consumeTool(nil) }
        #expect(throws: CapabilityLeaseError.self) { _ = try consumeTool(String(repeating: "cd", count: 32)) }
        #expect(throws: CapabilityLeaseError.self) { _ = try consumeTool(Self.digest, kind: .macUIApp) }
        #expect(registry.lease(id: tool.id)?.remainingUses == 3)
        #expect(try consumeTool(Self.digest).remainingUses == 2)

        // Revocation.
        _ = try registry.revokeLease(leaseID: tool.id)
        #expect(throws: CapabilityLeaseError.leaseRevoked(tool.id)) { _ = try consumeTool(Self.digest) }

        // Monotonic expiry.
        let short = try registry.issueLease(
            keys: [], allowedActions: [.uiApp(bundleIDs: ["a.b"], operations: [])],
            holderDigest: "holder", maxUses: 5, ttlSeconds: 10, maxDepth: 0
        )
        clock.advance(seconds: 11)
        #expect(throws: CapabilityLeaseError.leaseExpired(short.id)) {
            _ = try registry.consumeForAction(
                leaseID: short.id, callerDigest: "holder", kind: .macUIApp, subject: "a.b",
                operation: "anything", parametersDigest: nil, now: Date()
            )
        }
    }

    @Test("Registry: secret-bearing leases cannot be consumed through consumeForAction")
    func secretLeasesNotConsumableAsActions() throws {
        let registry = CapabilityLeaseRegistry()
        let http = try registry.issueLease(
            keys: ["K"], allowedActions: [.httpProxy(domains: ["a.example.com"], methods: [], pathPrefixes: [])],
            holderDigest: "h", maxUses: 3, ttlSeconds: 60, maxDepth: 0
        )
        #expect(throws: CapabilityLeaseError.self) {
            _ = try registry.consumeForAction(
                leaseID: http.id, callerDigest: "h", kind: .agentTool, subject: "a.example.com",
                operation: "exec_tool", parametersDigest: nil, now: Date()
            )
        }
        #expect(registry.lease(id: http.id)?.remainingUses == 3)
    }

    @Test("Registry: revokeUIAppLeases revokes only uiApp leases; revokeAll returns the count")
    func selectiveRevocation() throws {
        let registry = CapabilityLeaseRegistry()
        let ui1 = try registry.issueLease(keys: [], allowedActions: [.uiApp(bundleIDs: ["a.b"], operations: [])], holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0)
        let ui2 = try registry.issueLease(keys: [], allowedActions: [.uiApp(bundleIDs: ["c.d"], operations: [])], holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0)
        let tool = try registry.issueLease(keys: [], allowedActions: [.agentTool(tools: ["t"], parametersDigest: nil)], holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0)
        let http = try registry.issueLease(keys: ["K"], allowedActions: [.httpProxy(domains: ["x.com"], methods: [], pathPrefixes: [])], holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0)
        let exec = try registry.issueLease(keys: ["K"], allowedActions: [.exec(binaryPaths: ["/usr/bin/curl"], allowShell: false)], holderDigest: "h", maxUses: 1, ttlSeconds: 60, maxDepth: 0)

        #expect(registry.revokeUIAppLeases(reason: "Mac screen locked") == 2)
        #expect(registry.lease(id: ui1.id)?.revokedAt != nil)
        #expect(registry.lease(id: ui2.id)?.revocationReason == "Mac screen locked")
        #expect(registry.lease(id: tool.id)?.revokedAt == nil)
        #expect(registry.lease(id: http.id)?.revokedAt == nil)
        #expect(registry.lease(id: exec.id)?.revokedAt == nil)
        #expect(registry.revokeUIAppLeases(reason: "again") == 0)

        #expect(registry.revokeAll(reason: "all") == 3)
        #expect(registry.activeCount() == 0)
    }

    // MARK: - Daemon peer pinning

    @Test("Peer policy rejects ad-hoc, wrong team and unknown identifiers on all three methods before any approval")
    func peerPolicyRejects() {
        let approver = Approver()
        let daemon = makeDaemon(approver: approver)
        let badPeers: [IPCPeerContext] = [
            Self.pinnedPeer(isAdHoc: true),
            Self.pinnedPeer(teamIdentifier: "OTHERTEAM1"),
            Self.pinnedPeer(teamIdentifier: nil),
            Self.pinnedPeer(signingIdentifier: "com.evil.agent"),
            Self.pinnedPeer(isAppleGenericSigned: false),
            IPCPeerContext(uid: getuid(), pid: getpid(), processName: "mac-cu"),
        ]
        let requests: [IPCRequestEnvelope] = [
            authorizeRequest(),
            IPCRequestEnvelope(
                method: .consumeAction,
                consumeAction: IPCConsumeActionRequest(leaseId: UUID(), kind: .macUIApp, subject: "a.b", operation: "x")
            ),
            IPCRequestEnvelope(method: .revokeAllLeases, revokeAllLeases: IPCRevokeAllLeasesRequest(uiOnly: false)),
        ]
        for peer in badPeers {
            for request in requests {
                let response = daemon.handle(request, peer: peer)
                #expect(!response.ok)
                #expect(response.exitCode == .generalError)
                #expect(response.error?.error == .leaseDenied)
            }
        }
        #expect(approver.recorded.isEmpty)
        #expect(daemon.leaseRegistry.activeCount() == 0)
    }

    @Test("Peer policy is configurable and all default first-party identifiers are accepted")
    func peerPolicyConfigurableAndDefaults() {
        let defaults = [
            "com.kakao.mac-cu", "com.oozoofrog.Oozoofrog", "dev.oozoofrog.KCSecretMac",
            "dev.oozoofrog.FrolothRemoteMac", "io.froloth.remote.mac",
            "dev.oozoofrog.RemoteSudoMac", "io.remotesudo.mac",
        ]
        #expect(DaemonService.privilegedActionSigningIDs == Set(defaults))
        for identifier in defaults {
            #expect(DaemonService.defaultPrivilegedActionPeerPolicy(Self.pinnedPeer(signingIdentifier: identifier)))
        }
        #expect(!DaemonService.defaultPrivilegedActionPeerPolicy(Self.pinnedPeer(signingIdentifier: "io.froloth.remote.ios")))
        #expect(!DaemonService.defaultPrivilegedActionPeerPolicy(Self.pinnedPeer(signingIdentifier: "io.remotesudo.ios")))
        let permissive = makeDaemon(peerPolicy: { _ in true })
        let anonymous = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "test")
        #expect(permissive.handle(authorizeRequest(), peer: anonymous).ok)
    }

    // MARK: - authorize_action

    @Test("authorize_action rejects empty subject, operation, digest and unknown risk without prompting")
    func authorizeValidation() {
        let approver = Approver()
        let daemon = makeDaemon(approver: approver)
        let peer = Self.pinnedPeer()
        for request in [
            authorizeRequest(subject: "  "),
            authorizeRequest(operation: ""),
            authorizeRequest(digest: ""),
            authorizeRequest(risk: "yolo"),
        ] {
            let response = daemon.handle(request, peer: peer)
            #expect(!response.ok)
            #expect(response.exitCode == .invalidUsage)
        }
        #expect(approver.recorded.isEmpty)
    }

    @Test("authorize_action rejects protected macOS and self-approval targets case-insensitively")
    func protectedTargets() {
        let approver = Approver()
        let daemon = makeDaemon(approver: approver)
        let peer = Self.pinnedPeer()
        let protected = [
            "com.apple.securityagent", "com.apple.coreautha",
            "com.apple.usernotificationcenter", "com.apple.loginwindow", "com.apple.systempreferences",
            "com.apple.keychainaccess", "com.apple.passwords", "dev.oozoofrog.kcsecretmac", "com.oozoofrog.oozoofrog",
            "com.apple.localauthentication.uiagent", "com.apple.notificationcenterui",
            "com.apple.tcc.authorizationpromptservice", "com.apple.coreservices.uiagent",
            "com.apple.accessibility.universalaccessauthwarn", "com.apple.security.keychain-circle-notification",
            "com.apple.authenticationservices.helper",
            "com.apple.authenticationservicescore.authenticationservicesagent",
            "com.apple.passwordmanagerbrowserextensionhelper", "com.apple.escrowsecurityalert",
            // Prefix denials (case-insensitive), including identifiers that are not in the exact list.
            "com.apple.tcc.somefuturehelper", "COM.APPLE.LocalAuthentication.Whatever",
            "com.apple.AuthenticationServicesFoo", "com.apple.security.newprompt",
            "COM.APPLE.SecurityAgent", "Dev.Oozoofrog.KCSecretMac", "com.oozoofrog.Oozoofrog", "  com.apple.LoginWindow ",
        ]
        for bundleID in protected {
            let response = daemon.handle(authorizeRequest(subject: bundleID), peer: peer)
            #expect(!response.ok, "\(bundleID) must be rejected")
            #expect(response.error?.error == .leaseDenied)
        }
        #expect(approver.recorded.isEmpty)
        #expect(daemon.leaseRegistry.activeCount() == 0)
    }

    @Test("authorize_action fails closed for mac_ui_app while the screen is locked, but not for agent_tool")
    func screenLockedFailClosed() {
        let screen = MutableScreenLock(locked: true)
        let approver = Approver()
        let daemon = makeDaemon(approver: approver, screenLock: screen)
        let peer = Self.pinnedPeer()

        let ui = daemon.handle(authorizeRequest(), peer: peer)
        #expect(!ui.ok)
        #expect(ui.error?.message.contains("Mac screen is locked; UI automation cannot be authorized while locked") == true)
        #expect(approver.recorded.isEmpty)
        #expect(daemon.leaseRegistry.activeCount() == 0)

        screen.set(false)
        #expect(daemon.handle(authorizeRequest(), peer: peer).ok)
    }

    @Test("authorize_action caps TTL and uses, binds the holder, and issues a keyless non-secret lease")
    func ttlAndUsesCaps() throws {
        let approver = Approver()
        let daemon = makeDaemon(approver: approver)
        let peer = Self.pinnedPeer()

        let ui = daemon.handle(authorizeRequest(ttl: 999_999, uses: 9_999), peer: peer)
        let uiResult = try #require(ui.actionAuthorized)
        #expect(uiResult.remainingUses == 100)
        let uiRecord = try #require(daemon.leaseRegistry.lease(id: uiResult.leaseId))
        let uiExpiresAt = try #require(uiRecord.expiresAt)
        #expect(uiExpiresAt.timeIntervalSince(uiRecord.createdAt) <= 1800.5)
        #expect(uiExpiresAt.timeIntervalSince(uiRecord.createdAt) >= 1799.5)
        #expect(uiRecord.allowedKeys.isEmpty)
        #expect(uiRecord.holderDigest == peer.identityDigest)
        #expect(uiRecord.allowedActions == [.uiApp(bundleIDs: ["com.apple.TextEdit"], operations: ["observe_and_act"], parametersDigest: Self.digest)])
        #expect(uiResult.authMethod == "local_biometrics")
        #expect(uiResult.approvedByDevice == "TestMac")
        #expect(uiResult.kind == .macUIApp)

        let tool = daemon.handle(authorizeRequest(kind: .agentTool, subject: "web_search", operation: "exec_tool", ttl: 9_999, uses: 0), peer: peer)
        let toolResult = try #require(tool.actionAuthorized)
        #expect(toolResult.remainingUses == 1)
        let toolRecord = try #require(daemon.leaseRegistry.lease(id: toolResult.leaseId))
        let toolExpiresAt = try #require(toolRecord.expiresAt)
        #expect(toolExpiresAt.timeIntervalSince(toolRecord.createdAt) <= 300.5)
        #expect(toolRecord.allowedActions == [.agentTool(tools: ["web_search"], operations: ["exec_tool"], parametersDigest: Self.digest)])

        let strict = daemon.handle(authorizeRequest(uses: 50, risk: "strict"), peer: peer)
        #expect(strict.actionAuthorized?.remainingUses == 1)
    }

    @Test("authorize_action builds the frozen ApprovalRequest and canonical leaseScopeDigest")
    func approvalRequestShape() throws {
        let approver = Approver()
        let daemon = makeDaemon(approver: approver)
        let peer = Self.pinnedPeer()
        let response = daemon.handle(authorizeRequest(subject: "com.apple.TextEdit", ttl: 600, uses: 5, risk: "standard"), peer: peer)
        #expect(response.ok)

        let approval = try #require(approver.recorded.first)
        #expect(approval.keys.isEmpty)
        #expect(approval.action == "mac_ui_app")
        #expect(approval.domain == "com.apple.TextEdit")
        #expect(approval.commandSummary == "[observe_and_act] Type a note [sha256:\(Self.digest.prefix(12))]")
        #expect(approval.callerProcess == "Oozoofrog agent")
        #expect(approval.callerIdentityDigest == peer.identityDigest)
        #expect(approval.requiredAuthLevel == .standard)

        let material = "mac_ui_app|com.apple.textedit|observe_and_act|\(Self.digest)|ttl=600|uses=5|risk=standard"
        let expected = SHA256.hash(data: Data(material.utf8)).map { String(format: "%02x", $0) }.joined()
        #expect(approval.leaseScopeDigest == expected)

        let strictApprover = Approver()
        let strictDaemon = makeDaemon(approver: strictApprover)
        _ = strictDaemon.handle(authorizeRequest(risk: "strict"), peer: peer)
        #expect(strictDaemon.handle(authorizeRequest(risk: "strict"), peer: peer).ok)
        #expect(strictApprover.recorded.count == 2)
        #expect(strictApprover.recorded.allSatisfy { $0.requiredAuthLevel == .strict })
    }

    private struct ProxyAuthFixture {
        let request: ApprovalRequest
        let nonce = Data(repeating: 0xA5, count: 32)
        let requesterKey = SoftwareDeviceKeyProvider()
        let responderKey = SoftwareDeviceKeyProvider()
        let requester: DeviceKeyDescriptor
        let responder: DeviceKeyDescriptor

        init() throws {
            let requesterID = UUID()
            let domain = "Device A"
            let reason = "Confirm my identity"
            let scope = SHA256.hash(data: Data("proxy_auth|\(domain)|\(reason)".utf8))
                .map { String(format: "%02x", $0) }.joined()
            requester = DeviceKeyDescriptor(
                deviceID: requesterID,
                deviceName: domain,
                publicKeyX963: try requesterKey.publicKeyX963()
            )
            responder = DeviceKeyDescriptor(
                deviceID: UUID(),
                deviceName: "Device B",
                publicKeyX963: try responderKey.publicKeyX963()
            )
            request = ApprovalRequest(
                keys: [],
                action: "proxy_auth",
                domain: domain,
                reason: reason,
                commandSummary: reason,
                callerProcess: "KCSecretMac",
                requiredAuthLevel: .standard,
                allowRemoteUnlock: true,
                preferRemoteUnlock: true,
                requesterDeviceID: requesterID,
                leaseScopeDigest: scope,
                timeoutSeconds: 90
            )
        }

        func tamperedRequest(commandSummary: String? = nil, leaseScopeDigest: String? = nil) -> ApprovalRequest {
            ApprovalRequest(
                id: request.id,
                keys: request.keys,
                action: request.action,
                domain: request.domain,
                reason: request.reason,
                commandSummary: commandSummary ?? request.commandSummary,
                callerProcess: request.callerProcess,
                requiredAuthLevel: request.requiredAuthLevel,
                allowRemoteUnlock: request.allowRemoteUnlock,
                preferRemoteUnlock: request.preferRemoteUnlock,
                requesterDeviceID: request.requesterDeviceID,
                leaseScopeDigest: leaseScopeDigest ?? request.leaseScopeDigest,
                createdAt: request.createdAt,
                timeoutSeconds: request.expiresAt.timeIntervalSince(request.createdAt)
            )
        }

        func sign(_ envelope: HybridApprovalDispatchEnvelope? = nil) throws -> SignedRemoteApprovalResponse {
            try SignedRemoteApprovalResponse.createWYSIWYSSigned(
                for: envelope?.request ?? request,
                deviceID: responder.deviceID,
                deviceClass: .iPhone,
                action: .approve,
                challengeNonce: envelope?.challengeNonce ?? nonce,
                using: responderKey
            )
        }

        func verify(_ response: SignedRemoteApprovalResponse) throws -> ApprovalDecision {
            try RemoteApprovalVerifier.verify(
                response: response,
                expectedRequest: request,
                expectedChallengeNonce: nonce,
                pairedDevice: responder,
                requireCanonicalDigest: true
            )
        }
    }

    @Test("A paired device can sign a wire-round-tripped proxy_auth request")
    func proxyAuthAcceptsOtherDevice() throws {
        let fixture = try ProxyAuthFixture()
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let payload = try encoder.encode(HybridApprovalDispatchEnvelope(
            request: fixture.request,
            challengeNonce: fixture.nonce
        ))
        let incoming = try decoder.decode(HybridApprovalDispatchEnvelope.self, from: payload)
        let signed = try fixture.sign(incoming)
        let response = try decoder.decode(SignedRemoteApprovalResponse.self, from: encoder.encode(signed))
        let decision = try fixture.verify(response)

        guard case .approved(let method, let cacheEligible, _, let deviceName) = decision else {
            Issue.record("Expected authorization from Device B")
            return
        }
        #expect(method == .remoteIOSDeviceKey)
        #expect(!cacheEligible)
        #expect(deviceName == fixture.responder.deviceName)
    }

    @Test("proxy_auth rejects a valid signature from the excluded requester")
    func proxyAuthRejectsSelfApproval() throws {
        let fixture = try ProxyAuthFixture()
        let selfSigned = try SignedRemoteApprovalResponse.createWYSIWYSSigned(
            for: fixture.request,
            deviceID: fixture.requester.deviceID,
            deviceClass: .mac,
            action: .approve,
            challengeNonce: fixture.nonce,
            using: fixture.requesterKey
        )
        let expected = RemoteApprovalVerificationError.unknownDevice(fixture.requester.deviceID)
        #expect(throws: expected) { try fixture.verify(selfSigned) }

        let arbiter = ApprovalArbiter(requireCanonicalDigest: true)
        let trustedDevices = [fixture.requester, fixture.responder]
            .filter { $0.deviceID != fixture.request.requesterDeviceID }
        arbiter.registerPendingRequest(fixture.request, challengeNonce: fixture.nonce, pairedDevices: trustedDevices)
        guard case .rejectedInvalidResponse(let error) = arbiter.submitRemoteResponse(selfSigned) else {
            Issue.record("The requester's response must never win")
            return
        }
        #expect(error as? RemoteApprovalVerificationError == expected)
        #expect(arbiter.currentDecision(for: fixture.request.id) == nil)
    }

    @Test("proxy_auth rejects a response that signs a tampered command summary")
    func proxyAuthRejectsTamperedCommandSummary() throws {
        let fixture = try ProxyAuthFixture()
        let tampered = fixture.tamperedRequest(commandSummary: "A different reason")
        let signed = try fixture.sign(HybridApprovalDispatchEnvelope(request: tampered, challengeNonce: fixture.nonce))
        #expect(throws: RemoteApprovalVerificationError.requestDigestMismatch) { try fixture.verify(signed) }
    }

    @Test("proxy_auth rejects a response that signs a tampered lease scope digest")
    func proxyAuthRejectsTamperedLeaseScope() throws {
        let fixture = try ProxyAuthFixture()
        let tampered = fixture.tamperedRequest(leaseScopeDigest: String(repeating: "0", count: 64))
        let signed = try fixture.sign(HybridApprovalDispatchEnvelope(request: tampered, challengeNonce: fixture.nonce))
        #expect(throws: RemoteApprovalVerificationError.requestDigestMismatch) { try fixture.verify(signed) }
    }

    @Test("proxy_auth rejects a response to a different challenge nonce")
    func proxyAuthRejectsWrongNonce() throws {
        let fixture = try ProxyAuthFixture()
        let envelope = HybridApprovalDispatchEnvelope(
            request: fixture.request,
            challengeNonce: Data(repeating: 0x5A, count: 32)
        )
        let signed = try fixture.sign(envelope)
        #expect(throws: RemoteApprovalVerificationError.challengeMismatch) { try fixture.verify(signed) }
    }

    @Test("authorize_action never reuses the session approval cache, even when the approver marks decisions cache-eligible")
    func noSessionCacheReuse() {
        let approver = Approver(approve: true, cacheEligible: true)
        let daemon = makeDaemon(approver: approver)
        let peer = Self.pinnedPeer()
        for _ in 0 ..< 3 {
            #expect(daemon.handle(authorizeRequest(kind: .agentTool, subject: "web_search", operation: "exec_tool"), peer: peer).ok)
        }
        #expect(approver.recorded.count == 3)
        for _ in 0 ..< 2 {
            #expect(daemon.handle(authorizeRequest(), peer: peer).ok)
        }
        #expect(approver.recorded.count == 5)
    }

    @Test("authorize_action issues no lease when the owner denies approval")
    func deniedIssuesNothing() {
        let approver = Approver(approve: false)
        let daemon = makeDaemon(approver: approver)
        let response = daemon.handle(authorizeRequest(), peer: Self.pinnedPeer())
        #expect(!response.ok)
        #expect(response.exitCode == .approvalDenied)
        #expect(response.actionAuthorized == nil)
        #expect(daemon.leaseRegistry.activeCount() == 0)
    }

    @Test("authorize_action audit entries carry zero keys")
    func auditHasNoKeys() {
        let daemon = makeDaemon()
        _ = daemon.handle(authorizeRequest(), peer: Self.pinnedPeer())
        let entries = daemon.auditLog.recentEntries(limit: 5)
        #expect(entries.contains { $0.action == "mac_ui_app" && $0.outcome == .approved })
        #expect(entries.allSatisfy { $0.keys.isEmpty })
    }

    // MARK: - consume_action

    private func consumeRequest(
        _ leaseId: UUID, kind: IPCActionKind = .macUIApp, subject: String = "com.apple.TextEdit",
        operation: String = "observe_and_act", digest: String? = ActionAuthorizationCollaborationTests.digest
    ) -> IPCRequestEnvelope {
        IPCRequestEnvelope(
            method: .consumeAction,
            consumeAction: IPCConsumeActionRequest(leaseId: leaseId, kind: kind, subject: subject, operation: operation, parametersDigest: digest)
        )
    }

    @Test("consume_action decrements uses, enforces holder identity and scope, then exhausts")
    func consumeViaDaemon() throws {
        let daemon = makeDaemon()
        let peer = Self.pinnedPeer()
        let issued = try #require(daemon.handle(authorizeRequest(uses: 2), peer: peer).actionAuthorized)

        let first = daemon.handle(consumeRequest(issued.leaseId), peer: peer)
        #expect(first.actionConsumed?.remainingUses == 1)
        #expect(first.actionConsumed?.leaseId == issued.leaseId)

        // Different pinned peer identity (different cdhash) cannot use the lease.
        let other = Self.pinnedPeer(cdHash: "cdhash-2")
        #expect(!daemon.handle(consumeRequest(issued.leaseId), peer: other).ok)

        // Wrong subject / operation.
        #expect(!daemon.handle(consumeRequest(issued.leaseId, subject: "com.apple.Notes"), peer: peer).ok)
        #expect(!daemon.handle(consumeRequest(issued.leaseId, operation: "exec_tool"), peer: peer).ok)

        #expect(daemon.handle(consumeRequest(issued.leaseId), peer: peer).actionConsumed?.remainingUses == 0)
        let exhausted = daemon.handle(consumeRequest(issued.leaseId), peer: peer)
        #expect(exhausted.error?.error == .leaseExhausted)
    }

    @Test("consume_action honours a digest-bound agent_tool lease")
    func consumeToolDigestBound() throws {
        let daemon = makeDaemon()
        let peer = Self.pinnedPeer()
        let issued = try #require(daemon.handle(
            authorizeRequest(kind: .agentTool, subject: "web_search", operation: "exec_tool", uses: 3), peer: peer
        ).actionAuthorized)
        let wrong = daemon.handle(consumeRequest(issued.leaseId, kind: .agentTool, subject: "web_search", operation: "exec_tool", digest: String(repeating: "ff", count: 32)), peer: peer)
        #expect(!wrong.ok)
        #expect(wrong.error?.error == .leaseDenied)
        let ok = daemon.handle(consumeRequest(issued.leaseId, kind: .agentTool, subject: "web_search", operation: "exec_tool", digest: Self.digest), peer: peer)
        #expect(ok.actionConsumed?.remainingUses == 2)
    }

    @Test("consume_action revokes UI leases and fails when the screen locks after issuance")
    func consumeWhileScreenLocked() throws {
        let screen = MutableScreenLock(locked: false)
        let daemon = makeDaemon(screenLock: screen)
        let peer = Self.pinnedPeer()
        let ui = try #require(daemon.handle(authorizeRequest(uses: 5), peer: peer).actionAuthorized)
        let tool = try #require(daemon.handle(authorizeRequest(kind: .agentTool, subject: "web_search", operation: "exec_tool", uses: 5), peer: peer).actionAuthorized)

        screen.set(true)
        let blocked = daemon.handle(consumeRequest(ui.leaseId), peer: peer)
        #expect(!blocked.ok)
        #expect(daemon.leaseRegistry.lease(id: ui.leaseId)?.revokedAt != nil)
        #expect(daemon.leaseRegistry.lease(id: tool.leaseId)?.revokedAt == nil)

        screen.set(false)
        #expect(daemon.handle(consumeRequest(ui.leaseId), peer: peer).error?.error == .leaseRevoked)
    }

    // MARK: - revoke_all_leases

    @Test("revoke_all_leases(uiOnly) revokes only UI leases and needs no approval")
    func revokeUIOnly() throws {
        let approver = Approver()
        let daemon = makeDaemon(approver: approver)
        let peer = Self.pinnedPeer()
        let ui = try #require(daemon.handle(authorizeRequest(), peer: peer).actionAuthorized)
        let tool = try #require(daemon.handle(authorizeRequest(kind: .agentTool, subject: "t", operation: "exec_tool"), peer: peer).actionAuthorized)
        let secret = try daemon.leaseRegistry.issueLease(
            keys: ["K"], allowedActions: [.httpProxy(domains: ["x.com"], methods: [], pathPrefixes: [])],
            holderDigest: peer.identityDigest, maxUses: 1, ttlSeconds: 60, maxDepth: 0
        )
        let approvalsBefore = approver.recorded.count

        let response = daemon.handle(
            IPCRequestEnvelope(method: .revokeAllLeases, revokeAllLeases: IPCRevokeAllLeasesRequest(reason: "stop", uiOnly: true)),
            peer: peer
        )
        #expect(response.ok)
        #expect(response.revokeAllResult?.revokedCount == 1)
        #expect(response.revokeAllResult?.sessionCacheInvalidated == false)
        #expect(daemon.leaseRegistry.lease(id: ui.leaseId)?.revokedAt != nil)
        #expect(daemon.leaseRegistry.lease(id: tool.leaseId)?.revokedAt == nil)
        #expect(daemon.leaseRegistry.lease(id: secret.id)?.revokedAt == nil)
        #expect(approver.recorded.count == approvalsBefore)
        #expect(daemon.auditLog.recentEntries(limit: 3).contains { $0.action == "revoke_all_leases" })
    }

    @Test("revoke_all_leases(full) revokes everything and invalidates the session cache")
    func revokeFull() throws {
        let daemon = makeDaemon()
        let peer = Self.pinnedPeer()
        _ = daemon.handle(authorizeRequest(), peer: peer)
        _ = daemon.handle(authorizeRequest(kind: .agentTool, subject: "t", operation: "exec_tool"), peer: peer)
        _ = try daemon.leaseRegistry.issueLease(
            keys: ["K"], allowedActions: [.exec(binaryPaths: ["/usr/bin/curl"], allowShell: false)],
            holderDigest: peer.identityDigest, maxUses: 1, ttlSeconds: 60, maxDepth: 0
        )
        daemon.cache.recordApproval(keys: ["K"], scope: .unscoped, grantedAt: Date())
        #expect(daemon.cache.isAllApproved(keys: ["K"], scope: .unscoped, asOf: Date()))

        let response = daemon.handle(
            IPCRequestEnvelope(method: .revokeAllLeases, revokeAllLeases: IPCRevokeAllLeasesRequest(uiOnly: false)),
            peer: peer
        )
        #expect(response.revokeAllResult?.revokedCount == 3)
        #expect(response.revokeAllResult?.sessionCacheInvalidated == true)
        #expect(daemon.leaseRegistry.activeCount() == 0)
        #expect(!daemon.cache.isAllApproved(keys: ["K"], scope: .unscoped, asOf: Date()))
    }

    @Test("DaemonService.revokeUIAppLeases (screen-lock hook) keeps secret leases intact")
    func screenLockHookKeepsSecretLeases() throws {
        let daemon = makeDaemon()
        let peer = Self.pinnedPeer()
        let ui = try #require(daemon.handle(authorizeRequest(), peer: peer).actionAuthorized)
        let secret = try daemon.leaseRegistry.issueLease(
            keys: ["K"], allowedActions: [.httpProxy(domains: ["x.com"], methods: [], pathPrefixes: [])],
            holderDigest: peer.identityDigest, maxUses: 1, ttlSeconds: 60, maxDepth: 0
        )
        #expect(daemon.revokeUIAppLeases(reason: "Mac screen locked") == 1)
        #expect(daemon.leaseRegistry.lease(id: ui.leaseId)?.revokedAt != nil)
        #expect(daemon.leaseRegistry.lease(id: secret.id)?.revokedAt == nil)
    }

    // MARK: - Review fixes: Apple anchor, issue_lease gate, operation/digest binding, deny-list, revoke races

    @Test("Apple anchor: ad-hoc/self test binary is not Apple-generic signed; requirement strings reject unsafe input")
    func appleAnchorValidation() throws {
        var me: SecCode?
        #expect(SecCodeCopySelf(SecCSFlags(), &me) == errSecSuccess)
        let selfCode = try #require(me)
        #expect(!UnixSocketIPCConfig.isAppleGenericAnchored(code: selfCode))
        #expect(!UnixSocketIPCConfig.verifyAppleSignedRequirement(
            code: selfCode, expectedTeamID: "HY47J4787Q", expectedSigningID: "com.kakao.mac-cu"
        ))

        #expect(
            UnixSocketIPCConfig.appleSignedRequirementString(expectedTeamID: "HY47J4787Q", expectedSigningID: "com.kakao.mac-cu")
                == #"anchor apple generic and certificate leaf[subject.OU] = "HY47J4787Q" and identifier "com.kakao.mac-cu""#
        )
        for (team, id) in [("HY47\"", "a.b"), ("HY47J4787Q", "a\" or anchor apple"), ("", "a.b"), ("HY47J4787Q", "")] {
            #expect(UnixSocketIPCConfig.appleSignedRequirementString(expectedTeamID: team, expectedSigningID: id) == nil)
            #expect(!UnixSocketIPCConfig.verifyAppleSignedRequirement(code: selfCode, expectedTeamID: team, expectedSigningID: id))
        }

        // Positive control: launchd is Apple-signed.
        var launchd: SecCode?
        let attrs = [kSecGuestAttributePid as String: 1] as CFDictionary
        if SecCodeCopyGuestWithAttributes(nil, attrs, SecCSFlags(), &launchd) == errSecSuccess, let launchd {
            #expect(UnixSocketIPCConfig.isAppleGenericAnchored(code: launchd))
            // Pinning to the wrong team/identifier must still fail for an Apple-signed binary.
            #expect(!UnixSocketIPCConfig.verifyAppleSignedRequirement(
                code: launchd, expectedTeamID: "HY47J4787Q", expectedSigningID: "com.kakao.mac-cu"
            ))
        }
    }

    @Test("Peer policy requires isAppleGenericSigned; the flag defaults to false")
    func peerPolicyRequiresAppleGeneric() {
        let unsigned = IPCPeerContext(
            uid: getuid(), pid: getpid(), processName: "x",
            signingIdentifier: "com.kakao.mac-cu", teamIdentifier: "HY47J4787Q", isAdHoc: false
        )
        #expect(unsigned.isAppleGenericSigned == false)
        #expect(!DaemonService.defaultPrivilegedActionPeerPolicy(unsigned))
        #expect(DaemonService.defaultPrivilegedActionPeerPolicy(Self.pinnedPeer()))
        #expect(!DaemonService.defaultPrivilegedActionPeerPolicy(Self.pinnedPeer(isAppleGenericSigned: false)))
        #expect(!DaemonService.defaultPrivilegedActionPeerPolicy(Self.pinnedPeer(isAdHoc: true)))
    }

    @Test("issue_lease rejects .uiApp and .agentTool actions, including mixed with secret actions")
    func issueLeaseRejectsNonSecretActions() {
        let daemon = makeDaemon()
        let peer = Self.pinnedPeer()
        let rejected: [[CapabilityActionKind]] = [
            [.uiApp(bundleIDs: ["com.apple.TextEdit"], operations: ["x"])],
            [.agentTool(tools: ["t"], operations: ["exec_tool"])],
            [.exec(binaryPaths: ["/usr/bin/curl"], allowShell: false), .uiApp(bundleIDs: ["a.b"], operations: ["x"])],
        ]
        for actions in rejected {
            let response = daemon.handle(
                IPCRequestEnvelope(
                    method: .issueLease,
                    leaseIssue: IPCLeaseIssueRequest(keys: ["K"], allowedActions: actions)
                ),
                peer: peer
            )
            #expect(!response.ok)
            #expect(response.exitCode == .invalidUsage)
            #expect(response.error?.error == .invalidUsage)
            #expect(response.error?.message == "Non-secret action leases must be issued via authorize_action.")
        }
        #expect(daemon.leaseRegistry.activeCount() == 0)
    }

    @Test("consumeForAction fails closed on operation and parametersDigest for both uiApp and agentTool")
    func operationAndDigestBinding() throws {
        let registry = CapabilityLeaseRegistry()
        let ui = try registry.issueLease(
            keys: [], allowedActions: [.uiApp(bundleIDs: ["a.b"], operations: ["click"], parametersDigest: Self.digest)],
            holderDigest: "h", maxUses: 10, ttlSeconds: 60, maxDepth: 0
        )
        let tool = try registry.issueLease(
            keys: [], allowedActions: [.agentTool(tools: ["t"], operations: ["run"], parametersDigest: Self.digest)],
            holderDigest: "h", maxUses: 10, ttlSeconds: 60, maxDepth: 0
        )
        let noOps = try registry.issueLease(
            keys: [], allowedActions: [.agentTool(tools: ["t"])],
            holderDigest: "h", maxUses: 10, ttlSeconds: 60, maxDepth: 0
        )
        let unboundDigest = try registry.issueLease(
            keys: [], allowedActions: [.uiApp(bundleIDs: ["a.b"], operations: ["click"])],
            holderDigest: "h", maxUses: 10, ttlSeconds: 60, maxDepth: 0
        )

        func consume(_ id: UUID, _ kind: IPCActionKind, _ subject: String, _ op: String, _ digest: String?) throws {
            _ = try registry.consumeForAction(
                leaseID: id, callerDigest: "h", kind: kind, subject: subject, operation: op,
                parametersDigest: digest, now: Date()
            )
        }
        // Both kinds: wrong operation, wrong digest and missing digest are denied; exact match succeeds.
        for (id, kind, subject, op) in [(ui.id, IPCActionKind.macUIApp, "a.b", "click"), (tool.id, .agentTool, "t", "run")] {
            #expect(throws: CapabilityLeaseError.self) { try consume(id, kind, subject, "Click", Self.digest) }
            #expect(throws: CapabilityLeaseError.self) { try consume(id, kind, subject, "other", Self.digest) }
            #expect(throws: CapabilityLeaseError.self) { try consume(id, kind, subject, op, nil) }
            #expect(throws: CapabilityLeaseError.self) { try consume(id, kind, subject, op, String(repeating: "cd", count: 32)) }
            #expect(registry.lease(id: id)?.remainingUses == 10)
            try consume(id, kind, subject, op, Self.digest)
            #expect(registry.lease(id: id)?.remainingUses == 9)
        }
        // A lease with no listed operations never authorizes anything.
        #expect(throws: CapabilityLeaseError.self) { try consume(noOps.id, .agentTool, "t", "run", nil) }
        // A lease without a bound digest accepts any (or no) digest, but still needs the operation.
        try consume(unboundDigest.id, .macUIApp, "a.b", "click", nil)
        try consume(unboundDigest.id, .macUIApp, "a.b", "click", Self.digest)
        #expect(throws: CapabilityLeaseError.self) { try consume(unboundDigest.id, .macUIApp, "a.b", "type", nil) }
    }

    @Test("authorize_action stores operation and parametersDigest on both kinds; consume_action enforces them end-to-end")
    func authorizeBindsOperationAndDigest() throws {
        let daemon = makeDaemon()
        let peer = Self.pinnedPeer()
        for (kind, subject) in [(IPCActionKind.macUIApp, "com.apple.TextEdit"), (.agentTool, "web_search")] {
            let issued = try #require(daemon.handle(
                authorizeRequest(kind: kind, subject: subject, operation: "do_it"), peer: peer
            ).actionAuthorized)
            let wrongOp = daemon.handle(consumeRequest(issued.leaseId, kind: kind, subject: subject, operation: "other", digest: Self.digest), peer: peer)
            #expect(!wrongOp.ok)
            let missing = daemon.handle(consumeRequest(issued.leaseId, kind: kind, subject: subject, operation: "do_it", digest: nil), peer: peer)
            #expect(!missing.ok)
            let ok = daemon.handle(consumeRequest(issued.leaseId, kind: kind, subject: subject, operation: "do_it", digest: Self.digest), peer: peer)
            #expect(ok.ok)
        }
    }

    @Test("Protected-target prefixes deny OS surfaces but exempt Safari")
    func protectedPrefixes() {
        for id in ["com.apple.tcc.x", "COM.APPLE.TCC.Y", "com.apple.localauthentication.z",
                   "com.apple.authenticationservices", "com.apple.AuthenticationServicesCore.Agent",
                   "com.apple.security.anything", " com.apple.Security.Foo "] {
            #expect(DaemonService.isProtectedUIAppBundleID(id), "\(id) must be protected")
        }
        for id in ["com.apple.safari", "com.apple.Safari", "com.apple.TextEdit", "com.apple.notes", "com.example.tcc."] {
            #expect(!DaemonService.isProtectedUIAppBundleID(id), "\(id) must not be protected")
        }
        // Safari is still authorizable end to end.
        let daemon = makeDaemon()
        #expect(daemon.handle(authorizeRequest(subject: "com.apple.Safari"), peer: Self.pinnedPeer()).ok)
    }

    @Test("A revoke that lands while approval is pending blocks the late lease issue (revoke_all and uiOnly)")
    func revokeGenerationBlocksLateIssue() throws {
        let peer = Self.pinnedPeer()
        func scenario(
            kind: IPCActionKind, subject: String, revoke: IPCRevokeAllLeasesRequest, expectBlocked: Bool
        ) {
            let approver = Approver()
            let daemon = makeDaemon(approver: approver)
            approver.duringApproval = { [unowned daemon] in
                _ = daemon.handle(IPCRequestEnvelope(method: .revokeAllLeases, revokeAllLeases: revoke), peer: peer)
            }
            let response = daemon.handle(authorizeRequest(kind: kind, subject: subject, operation: "op"), peer: peer)
            if expectBlocked {
                #expect(!response.ok)
                #expect(response.exitCode == .approvalDenied)
                #expect(response.error?.error == .approvalDenied)
                #expect(response.error?.message == "Authorization superseded by revoke_all_leases")
                #expect(response.actionAuthorized == nil)
                #expect(daemon.leaseRegistry.activeCount() == 0)
            } else {
                #expect(response.ok)
                #expect(daemon.leaseRegistry.activeCount() == 1)
            }
        }
        scenario(kind: .macUIApp, subject: "com.apple.TextEdit", revoke: IPCRevokeAllLeasesRequest(uiOnly: false), expectBlocked: true)
        scenario(kind: .agentTool, subject: "web_search", revoke: IPCRevokeAllLeasesRequest(uiOnly: false), expectBlocked: true)
        scenario(kind: .macUIApp, subject: "com.apple.TextEdit", revoke: IPCRevokeAllLeasesRequest(uiOnly: true), expectBlocked: true)
        // uiOnly revoke does not affect an agent_tool authorization in flight.
        scenario(kind: .agentTool, subject: "web_search", revoke: IPCRevokeAllLeasesRequest(uiOnly: true), expectBlocked: false)

        // The screen-lock hook and daemon lock also bump the epoch.
        let approver = Approver()
        let daemon = makeDaemon(approver: approver)
        approver.duringApproval = { [unowned daemon] in _ = daemon.revokeUIAppLeases(reason: "Mac screen locked") }
        #expect(!daemon.handle(authorizeRequest(), peer: peer).ok)
        approver.duringApproval = { [unowned daemon] in daemon.setUnlocked(false) }
        #expect(!daemon.handle(authorizeRequest(kind: .agentTool, subject: "t", operation: "op"), peer: peer).ok)
        #expect(daemon.leaseRegistry.activeCount() == 0)
    }

    private final class BlockingApprover: InteractiveApprovalHandler, @unchecked Sendable {
        private let lock = NSLock()
        private let started = DispatchSemaphore(value: 0)
        private let cancelled = DispatchSemaphore(value: 0)
        private var cancelledIDs: [UUID] = []
        private var seenIDs: [UUID] = []
        func waitUntilStarted() -> Bool { started.wait(timeout: .now() + 5) == .success }
        var cancelled_: [UUID] { lock.lock(); defer { lock.unlock() }; return cancelledIDs }
        var seen: [UUID] { lock.lock(); defer { lock.unlock() }; return seenIDs }
        func requestInteractiveApproval(_ request: ApprovalRequest) -> ApprovalDecision {
            lock.lock(); seenIDs.append(request.id); lock.unlock()
            started.signal()
            if cancelled.wait(timeout: .now() + 5) == .success {
                return .denied(reason: "cancelled")
            }
            // Would have been approved had the cancel not arrived.
            return .approved(method: .localBiometrics, cacheEligible: false, grantedAt: request.createdAt, deviceName: "TestMac")
        }
        func cancelPendingApproval(requestID: UUID) {
            lock.lock(); cancelledIDs.append(requestID); lock.unlock()
            cancelled.signal()
        }
    }

    @Test("Client disconnect cancels the pending approval and never issues a lease")
    func clientDisconnectCancelsApproval() async throws {
        let approver = BlockingApprover()
        let auditURL = FileManager.default.temporaryDirectory.appendingPathComponent("kc-action-auth-\(UUID().uuidString).json")
        let daemon = DaemonService(
            store: InMemorySecretStore(),
            auditLog: AuditLogStore(fileURL: auditURL),
            screenLockDetector: MutableScreenLock(),
            interactiveApproval: approver,
            initiallyUnlocked: true,
            privilegedActionPeerPolicy: DaemonService.defaultPrivilegedActionPeerPolicy
        )
        let peer = Self.pinnedPeer()
        let request = authorizeRequest()
        let task = Task.detached { daemon.handle(request, peer: peer) }

        #expect(approver.waitUntilStarted())
        daemon.handleClientDisconnect(request)
        let response = await task.value
        #expect(!response.ok)
        #expect(approver.cancelled_ == approver.seen)
        #expect(response.actionAuthorized == nil)
        #expect(daemon.leaseRegistry.activeCount() == 0)

        // Non-authorize requests are ignored by the disconnect hook.
        daemon.handleClientDisconnect(IPCRequestEnvelope(method: .ping))
    }

    @Test("ClientDisconnectMonitor fires on peer close and stays silent after stop()")
    func disconnectMonitor() {
        func makePair() -> (Int32, Int32) {
            var fds: [Int32] = [0, 0]
            #expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
            return (fds[0], fds[1])
        }

        let (serverFD, clientFD) = makePair()
        let fired = DispatchSemaphore(value: 0)
        let monitor = ClientDisconnectMonitor(fd: serverFD, pollIntervalMillis: 20) { fired.signal() }
        #expect(monitor != nil)
        Darwin.close(clientFD)
        #expect(fired.wait(timeout: .now() + 5) == .success)
        monitor?.stop()
        Darwin.close(serverFD)

        // After stop(), a later peer close must not invoke the callback.
        let (serverFD2, clientFD2) = makePair()
        let firedLate = DispatchSemaphore(value: 0)
        let monitor2 = ClientDisconnectMonitor(fd: serverFD2, pollIntervalMillis: 20) { firedLate.signal() }
        monitor2?.stop()
        Darwin.close(clientFD2)
        #expect(firedLate.wait(timeout: .now() + 0.3) == .timedOut)
        Darwin.close(serverFD2)
    }

    @Test("UnixSocketIPCServer reports a client that hangs up while its request is still being handled")
    func serverReportsDisconnect() throws {
        let dir = URL(fileURLWithPath: "/tmp").appendingPathComponent("kcipc-\(UUID().uuidString.prefix(6))")
        let socketURL = dir.appendingPathComponent("s.sock")
        let disconnected = DispatchSemaphore(value: 0)
        let handlerEntered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        let server = UnixSocketIPCServer(
            socketURL: socketURL,
            onClientDisconnect: { _ in disconnected.signal() }
        ) { request, _ in
            handlerEntered.signal()
            _ = release.wait(timeout: .now() + 5)
            return IPCResponseEnvelope(id: request.id, ok: true, exitCode: .ok)
        }
        try server.start()
        defer {
            release.signal()
            server.stop()
            try? FileManager.default.removeItem(at: dir)
        }

        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        #expect(fd >= 0)
        var (addr, len) = try UnixSocketIPCConfig.makeSockAddr(path: socketURL.path)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.connect(fd, $0, len) }
        }
        #expect(rc == 0)
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        try UnixSocketIPCConfig.writeFrame(encoder.encode(IPCRequestEnvelope(method: .ping)), to: fd)
        #expect(handlerEntered.wait(timeout: .now() + 5) == .success)
        Darwin.close(fd)
        #expect(disconnected.wait(timeout: .now() + 5) == .success)
    }

    @Test("revokedCount counts only leases that were still active (not expired, exhausted or already revoked)")
    func accurateRevokedCount() throws {
        let clock = MonotonicBox()
        let registry = CapabilityLeaseRegistry(nowMonotonic: { clock.now() })
        func issue(_ name: String, uses: Int = 3, ttl: Int = 600) throws -> CapabilityLeaseRecord {
            try registry.issueLease(
                keys: [], allowedActions: [.uiApp(bundleIDs: [name], operations: ["op"])],
                holderDigest: "h", maxUses: uses, ttlSeconds: ttl, maxDepth: 0
            )
        }
        let live = try issue("live.app")
        let exhausted = try issue("exhausted.app", uses: 1)
        _ = try registry.consumeForAction(
            leaseID: exhausted.id, callerDigest: "h", kind: .macUIApp, subject: "exhausted.app",
            operation: "op", parametersDigest: nil, now: Date()
        )
        let expired = try issue("expired.app", ttl: 5)
        let alreadyRevoked = try issue("revoked.app")
        _ = try registry.revokeLease(leaseID: alreadyRevoked.id)
        clock.advance(seconds: 10)
        let stillLive = try issue("live2.app")

        #expect(registry.revokeUIAppLeases(reason: "lock") == 2)
        #expect(registry.lease(id: live.id)?.revokedAt != nil)
        #expect(registry.lease(id: stillLive.id)?.revokedAt != nil)
        // Dead leases are still marked revoked so they cannot be revived, but are not counted.
        #expect(registry.lease(id: expired.id)?.revokedAt != nil)
        #expect(registry.lease(id: exhausted.id)?.revokedAt != nil)

        let registry2 = CapabilityLeaseRegistry(nowMonotonic: { clock.now() })
        _ = try registry2.issueLease(keys: [], allowedActions: [.agentTool(tools: ["t"], operations: ["op"])], holderDigest: "h", maxUses: 1, ttlSeconds: 5, maxDepth: 0)
        let live3 = try registry2.issueLease(keys: [], allowedActions: [.agentTool(tools: ["t"], operations: ["op"])], holderDigest: "h", maxUses: 1, ttlSeconds: 600, maxDepth: 0)
        clock.advance(seconds: 6)
        #expect(registry2.revokeAll(reason: "all") == 1)
        #expect(registry2.lease(id: live3.id)?.revokedAt != nil)
        #expect(registry2.revokeAll(reason: "again") == 0)
    }
}
