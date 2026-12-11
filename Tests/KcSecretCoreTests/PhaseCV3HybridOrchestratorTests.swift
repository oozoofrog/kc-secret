import CryptoKit
import Foundation
@testable import KcSecretCore
@testable import KcSecretCrypto
@testable import KcSecretDomain
@testable import KcSecretMacRuntime
@testable import KcSecretProtocol
@testable import KcSecretStorage
import Testing

@Suite("Phase C (v3): Hybrid CloudKit/Swiftail Arbiter, Locked-Mac HPKE, Live WebAuthn HTTP Server & Bilateral SAS")
struct PhaseCV3HybridOrchestratorTests {
    private struct StubScreenLock: ScreenLockDetector {
        let locked: Bool
        func isScreenLocked() -> Bool { locked }
    }

    private final class LockedKeyringStore: MasterKeyringStore, @unchecked Sendable {
        struct LockedError: Error {}
        func activeMasterKey() throws -> (id: UUID, key: SymmetricKey) { throw LockedError() }
        func loadMasterKey(id: UUID) throws -> SymmetricKey? { nil }
        func allKeyIDs() throws -> [UUID] { [] }
        func importMasterKey(id: UUID, key: SymmetricKey) throws { throw LockedError() }
        func evictCachedKeys() {}
    }

    private func makeTempDir() -> URL {
        let dir = URL(fileURLWithPath: "/tmp/kcs-pc-\(UUID().uuidString.prefix(8))", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    // MARK: - 1. Any-One-Device-Wins Race + Losing Device Dismissal + Late Arrival Ignored

    @Test("ApprovalArbiter + HybridApprovalOrchestrator commit first valid decision, dismiss losers, and ignore late votes")
    func anyOneDeviceWinsRace() throws {
        let arbiter = ApprovalArbiter(requireCanonicalDigest: true)
        let relay = InMemoryCloudKitTransport()

        let iphoneKey = SoftwareDeviceKeyProvider()
        let ipadKey = SoftwareDeviceKeyProvider()
        let mac2Key = SoftwareDeviceKeyProvider()

        let iphone = DeviceKeyDescriptor(deviceID: UUID(), deviceName: "Owner iPhone", publicKeyX963: try iphoneKey.publicKeyX963())
        let ipad = DeviceKeyDescriptor(deviceID: UUID(), deviceName: "Owner iPad", publicKeyX963: try ipadKey.publicKeyX963())
        let mac2 = DeviceKeyDescriptor(deviceID: UUID(), deviceName: "Office Mac", publicKeyX963: try mac2Key.publicKeyX963())

        final class DismissedBox: @unchecked Sendable {
            let lock = NSLock()
            var dismissedLosers: [UUID] = []
            var winnerID: UUID?
            var dispatchedEnvelope: HybridApprovalDispatchEnvelope?
            var lateResult: ApprovalArbiterSubmitResult?
        }
        let box = DismissedBox()

        let orchestrator = HybridApprovalOrchestrator(
            arbiter: arbiter,
            pairedDevices: { [iphone, ipad, mac2] },
            cloudKitRelay: relay,
            swiftailDispatcher: { envelope in
                box.lock.lock()
                box.dispatchedEnvelope = envelope
                box.lock.unlock()

                DispatchQueue.global().async {
                    // iPad approves first via WYSIWYS canonical transcript
                    if let ipadWin = try? SignedRemoteApprovalResponse.createWYSIWYSSigned(
                        for: envelope.request,
                        deviceID: ipad.deviceID,
                        deviceClass: .iPad,
                        action: .approve,
                        challengeNonce: envelope.challengeNonce,
                        using: ipadKey
                    ) {
                        _ = arbiter.submitRemoteResponse(ipadWin)
                    }
                    // iPhone arrives slightly later with .deny -> MUST be ignored!
                    if let iphoneLate = try? SignedRemoteApprovalResponse.createWYSIWYSSigned(
                        for: envelope.request,
                        deviceID: iphone.deviceID,
                        deviceClass: .iPhone,
                        action: .deny,
                        challengeNonce: envelope.challengeNonce,
                        using: iphoneKey
                    ) {
                        let res = arbiter.submitRemoteResponse(iphoneLate)
                        box.lock.lock()
                        box.lateResult = res
                        box.lock.unlock()
                    }
                }
            },
            swiftailDismisser: { _, losers, winner in
                box.lock.lock()
                box.dismissedLosers = losers
                box.winnerID = winner
                box.lock.unlock()
            },
            pollInterval: 0.01,
            defaultTimeoutSeconds: 5
        )

        let req = ApprovalRequest(keys: ["PROD_KEY"], action: "run_with_broker", callerProcess: "agent", requiredAuthLevel: .standard)
        let (decision, signedResp) = try orchestrator.requestApprovalWithSignedResponse(req, timeoutSeconds: 5)

        guard case let .approved(method, _, _, deviceName) = decision else {
            Issue.record("Expected iPad approval win, got \(decision)")
            return
        }
        #expect(method == .remoteIOSDeviceKey)
        #expect(deviceName == "Owner iPad")
        #expect(signedResp?.deviceID == ipad.deviceID)

        // Small wait to let iPhone late thread finish submitting
        Thread.sleep(forTimeInterval: 0.05)

        box.lock.lock()
        let losers = Set(box.dismissedLosers)
        let winID = box.winnerID
        let late = box.lateResult
        box.lock.unlock()

        #expect(winID == ipad.deviceID)
        #expect(losers == Set([iphone.deviceID, mac2.deviceID]))
        #expect(relay.dismissedRequestIDs == [req.id])
        if case let .ignoredLateDecision(wID) = late {
            #expect(wID == ipad.deviceID)
        } else {
            Issue.record("Expected late vote to be ignored")
        }

        // Verify local Mac decision also dismisses all remote devices when local wins first
        let req2 = ApprovalRequest(keys: ["LOCAL_KEY"], action: "run", requiredAuthLevel: .standard)
        let localLoserBox = DismissedBox()
        arbiter.registerPendingRequest(
            req2,
            challengeNonce: Data(repeating: 0x11, count: 32),
            pairedDevices: [iphone, ipad]
        ) { losers, winner in
            localLoserBox.lock.lock()
            localLoserBox.dismissedLosers = losers
            localLoserBox.winnerID = winner
            localLoserBox.lock.unlock()
        }
        let wonLocal = arbiter.submitLocalDecision(
            requestID: req2.id,
            decision: .approved(method: .localBiometrics, cacheEligible: false, grantedAt: Date(), deviceName: nil)
        )
        #expect(wonLocal)
        #expect(Set(localLoserBox.dismissedLosers) == Set([iphone.deviceID, ipad.deviceID]))
        #expect(localLoserBox.winnerID == nil)
    }

    // MARK: - 2. Zero-Key-When-Locked End-to-End via DaemonService + HybridApprovalOrchestrator

    @Test("Locked Mac holds zero Master Keys and unwraps ONLY approved target secret via HPKE DEK release")
    func zeroKeyWhenLockedDaemonEndToEnd() throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let vaultURL = dir.appendingPathComponent("vault.v2.json")
        let unlockedKeyring = InMemoryMasterKeyringStore()
        let unlockedVault = EncryptedVaultStore(vaultURL: vaultURL, keyringStore: unlockedKeyring)
        _ = try unlockedVault.putRecord(title: "Target", envKey: "TARGET_API_KEY", secret: "hpke-target-secret-777")
        _ = try unlockedVault.putRecord(title: "Other", envKey: "UNRELATED_KEY", secret: "other-secret-must-stay-locked")

        // Locked Mac uses the SAME vault file on disk, backed by LockedKeyringStore (zero Master Key access!).
        let lockedKeyring = LockedKeyringStore()
        let lockedVault = EncryptedVaultStore(vaultURL: vaultURL, keyringStore: lockedKeyring)
        #expect(throws: (any Error).self) {
            _ = try lockedVault.get(name: "UNRELATED_KEY")
        }

        let iphoneKey = SoftwareDeviceKeyProvider()
        let iphone = DeviceKeyDescriptor(deviceID: UUID(), deviceName: "Owner iPhone", publicKeyX963: try iphoneKey.publicKeyX963())
        let relay = InMemoryCloudKitTransport()

        let orchestrator = HybridApprovalOrchestrator(
            arbiter: ApprovalArbiter(requireCanonicalDigest: true),
            pairedDevices: { [iphone] },
            cloudKitRelay: relay,
            swiftailDispatcher: { envelope in
                DispatchQueue.global().async {
                    do {
                        guard let macPub = envelope.request.macEphemeralPublicKey else { return }
                        let digest = CanonicalRequestDigest.compute(for: envelope.request, challengeNonce: envelope.challengeNonce)
                        var dekBoxes: [HPKEDEKBox] = []
                        for desc in envelope.request.wrappedDEKs {
                            guard var rawDEK = try unlockedVault.unwrapDEK(for: desc.recordID, descriptor: desc) else { continue }
                            defer { MemoryZeroizer.zeroize(&rawDEK) }
                            let box = try HPKEDEKCrypto.sealDEK(
                                dekData: rawDEK,
                                recordID: desc.recordID,
                                masterKeyID: desc.masterKeyID,
                                macEphemeralPublicKey: macPub,
                                requestDigest: digest,
                                responderDeviceID: iphone.deviceID
                            )
                            dekBoxes.append(box)
                        }
                        let resp = try SignedRemoteApprovalResponse.createWYSIWYSSigned(
                            for: envelope.request,
                            deviceID: iphone.deviceID,
                            deviceClass: .iPhone,
                            action: .approve,
                            challengeNonce: envelope.challengeNonce,
                            unwrappedDEKs: dekBoxes,
                            using: iphoneKey
                        )
                        let enc = JSONEncoder()
                        enc.dateEncodingStrategy = .iso8601
                        _ = try relay.commitApprovalResponseCAS(
                            requestID: envelope.request.id,
                            responseData: try enc.encode(resp),
                            expectedChangeTag: nil
                        )
                    } catch {
                        Issue.record("iPhone mock responder failed: \(error)")
                    }
                }
            },
            pollInterval: 0.01,
            defaultTimeoutSeconds: 5
        )

        let exec = MockProcessExecutor()
        let daemon = DaemonService(
            store: lockedVault,
            auditLog: .scratch(),
            remoteChannel: orchestrator,
            screenLockDetector: StubScreenLock(locked: true),
            processExecutor: exec,
            masterKeyringStore: lockedKeyring,
            initiallyUnlocked: false
        )

        let peer = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "agent")
        let response = daemon.handle(
            IPCRequestEnvelope(
                method: .runWithBroker,
                brokerRun: IPCBrokerRunRequest(
                    envBindings: [IPCEnvBinding(envVar: "API_KEY", keyName: "TARGET_API_KEY")],
                    command: "/usr/bin/curl"
                )
            ),
            peer: peer
        )

        #expect(response.ok)
        #expect(response.execResult?.childExitCode == 0)
        #expect(exec.invocations.count == 1)
        #expect(exec.invocations[0].delivery.environment["API_KEY"] == "hpke-target-secret-777")
        // Unrelated Vault secret remains completely inaccessible on the locked Mac!
        #expect(throws: (any Error).self) {
            _ = try lockedVault.get(name: "UNRELATED_KEY")
        }
    }

    // MARK: - 3. CloudKit CAS Race

    @Test("CloudKitApprovalRelayTransport enforces atomic ifServerRecordUnchanged CAS across racing devices")
    func cloudKitCASRace() throws {
        let relay = InMemoryCloudKitTransport()
        let reqID = UUID()
        try relay.publishApprovalRequest(Data("req".utf8), requestID: reqID)

        let tag1 = try relay.commitApprovalResponseCAS(
            requestID: reqID,
            responseData: Data("device-a".utf8),
            expectedChangeTag: nil
        )
        #expect(!tag1.isEmpty)

        // Second device racing with expectedChangeTag == nil fails with .serverRecordChanged
        #expect(throws: CloudKitTransportError.serverRecordChanged) {
            _ = try relay.commitApprovalResponseCAS(
                requestID: reqID,
                responseData: Data("device-b".utf8),
                expectedChangeTag: nil
            )
        }
    }

    // MARK: - 4. Live RemoteWebHTTPServer (WebAuthn HTML + JS + Passkey Register/Verify + SealedDrop)

    @Test("RemoteWebHTTPServer serves live WebAuthn JS UI, verifies Passkey E2EE submission, and hosts SealedDrop HTTP routes")
    func liveRemoteWebHTTPServerLoopback() async throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let passkeyStore = PasskeyCredentialStore(fileURL: dir.appendingPathComponent("passkeys.json"))
        let rpID = "localhost"
        let origin = "https://localhost"
        let session = try RemoteWebSessionV2(
            keyName: "LIVE_API_SECRET",
            reason: "Passkey WebAuthn verification",
            rpID: rpID,
            expectedOrigin: origin,
            passkeyStore: passkeyStore,
            passwordGuard: RemotePasswordFallbackGuard(isEnabled: { false })
        )
        let dropService = SealedDropService()
        let dropSecret = "drop-loopback-secret-4242"
        let createdDrop = try dropService.createDrop(
            keyName: "LIVE_API_SECRET",
            secretData: Data(dropSecret.utf8),
            mode: .externalHumanLink,
            approvedBy: .localBiometrics
        )

        final class SavedBox: @unchecked Sendable {
            private let lock = NSLock()
            private var value: String?
            func set(_ next: String) {
                lock.lock(); value = next; lock.unlock()
            }
            func get() -> String? {
                lock.lock(); defer { lock.unlock() }; return value
            }
        }
        let saved = SavedBox()

        let server = RemoteWebHTTPServer(
            session: session,
            sealedDropService: dropService,
            bindAddress: "127.0.0.1",
            port: 0,
            onVerifiedSecret: { s in
                saved.set(s)
            }
        )
        try server.start()
        defer { server.stop() }

        let baseURL = "http://127.0.0.1:\(server.port)"

        // 1. GET session HTML page
        let (htmlData, htmlRespAny) = try await URLSession.shared.data(from: URL(string: "\(baseURL)\(session.basePath)")!)
        let htmlResp = try #require(htmlRespAny as? HTTPURLResponse)
        #expect(htmlResp.statusCode == 200)
        #expect((htmlResp.value(forHTTPHeaderField: "Content-Security-Policy") ?? "").contains("script-src 'nonce-"))
        let htmlText = String(decoding: htmlData, as: UTF8.self)
        #expect(htmlText.contains("navigator.credentials.create"))
        #expect(htmlText.contains("navigator.credentials.get"))

        // 2. Register WebAuthn Passkey over real HTTP POST
        let passkeyPriv = P256.Signing.PrivateKey()
        let credID = Data([1, 2, 3, 4, 5, 6, 7, 8])
        let regChallenge = session.activeChallenge
        let regClientData = try JSONSerialization.data(withJSONObject: ["type": "webauthn.create", "challenge": regChallenge, "origin": origin])
        var regAuthData = Data(SHA256.hash(data: Data(rpID.utf8)))
        regAuthData.append(0x45)
        var c1 = UInt32(1).bigEndian
        regAuthData.append(Data(bytes: &c1, count: 4))
        regAuthData.append(Data(repeating: 0xBB, count: 16))
        var credLen = UInt16(credID.count).bigEndian
        regAuthData.append(Data(bytes: &credLen, count: 2))
        regAuthData.append(credID)
        regAuthData.append(try CBORCodec.encodeCOSEES256PublicKey(x963: passkeyPriv.publicKey.x963Representation))
        let attObj = CBORCodec.encode(.map([(.text("fmt"), .text("none")), (.text("attStmt"), .map([])), (.text("authData"), .bytes(regAuthData))]))

        var regReq = URLRequest(url: URL(string: "\(baseURL)\(session.basePath)/passkey/register")!)
        regReq.httpMethod = "POST"
        regReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        regReq.httpBody = try JSONSerialization.data(withJSONObject: [
            "csrf": session.csrfToken,
            "label": "TestMacBook",
            "attestationObject": RemoteWebSessionV2.base64URLEncode(attObj),
            "clientDataJSON": RemoteWebSessionV2.base64URLEncode(regClientData),
        ])
        let (regData, regRespAny) = try await URLSession.shared.data(for: regReq)
        #expect((regRespAny as? HTTPURLResponse)?.statusCode == 200)
        let regJSON = try #require(JSONSerialization.jsonObject(with: regData) as? [String: Any])
        let nextChallenge = try #require(regJSON["next_challenge"] as? String)

        // 3. Submit E2EE secret signed with WebAuthn Passkey assertion
        let assertClientData = try JSONSerialization.data(withJSONObject: ["type": "webauthn.get", "challenge": nextChallenge, "origin": origin])
        var assertAuthData = Data(SHA256.hash(data: Data(rpID.utf8)))
        assertAuthData.append(0x05)
        var c2 = UInt32(2).bigEndian
        assertAuthData.append(Data(bytes: &c2, count: 4))
        var sigInput = Data(assertAuthData)
        sigInput.append(Data(SHA256.hash(data: assertClientData)))
        let assertionSig = try passkeyPriv.signature(for: sigInput).derRepresentation

        let secretToSubmit = "real-http-webauthn-secret-8888"
        let sealed = try E2EEChannelCrypto.sealForPeer(
            plaintext: try JSONSerialization.data(withJSONObject: ["secret": secretToSubmit]),
            recipientPublicKeyData: session.ephemeralPublicKeyData,
            contextInfo: RemoteWebSessionV2.e2eeContextInfo
        )
        let sealedObj = try JSONSerialization.jsonObject(with: try JSONEncoder().encode(sealed))

        var verifyReq = URLRequest(url: URL(string: "\(baseURL)\(session.basePath)/passkey/verify")!)
        verifyReq.httpMethod = "POST"
        verifyReq.setValue("application/json", forHTTPHeaderField: "Content-Type")
        verifyReq.httpBody = try JSONSerialization.data(withJSONObject: [
            "csrf": session.csrfToken,
            "credentialID": RemoteWebSessionV2.base64URLEncode(credID),
            "authenticatorData": RemoteWebSessionV2.base64URLEncode(assertAuthData),
            "clientDataJSON": RemoteWebSessionV2.base64URLEncode(assertClientData),
            "signature": RemoteWebSessionV2.base64URLEncode(assertionSig),
            "encryptedPayload": sealedObj,
        ])
        let (_, verifyRespAny) = try await URLSession.shared.data(for: verifyReq)
        #expect((verifyRespAny as? HTTPURLResponse)?.statusCode == 200)
        let recordedSecret = saved.get()
        #expect(recordedSecret == secretToSubmit)
        if case .completed = server.waitUntilFinished(timeoutSeconds: 2) {
            // Expected
        } else {
            Issue.record("Expected server state .completed")
        }

        // 4. SealedDrop GET / POST over the same live HTTP server
        let rawDropURL = try #require(createdDrop.dropURL)
        let dropComps = try #require(URLComponents(string: rawDropURL))
        let dropFragment = try #require(dropComps.fragment)
        let dropKey = try #require(SealedDropCrypto.base64URLDecode(String(dropFragment.dropFirst(2))))
        let dropIDStr = createdDrop.descriptor.dropID.uuidString.lowercased()

        let (_, dropGetResp) = try await URLSession.shared.data(from: URL(string: "\(baseURL)/drop/\(dropIDStr)")!)
        #expect((dropGetResp as? HTTPURLResponse)?.statusCode == 200)

        var claimReq = URLRequest(url: URL(string: "\(baseURL)/drop/\(dropIDStr)/claim")!)
        claimReq.httpMethod = "POST"
        claimReq.setValue("same-origin", forHTTPHeaderField: "Sec-Fetch-Site")
        claimReq.httpBody = try JSONSerialization.data(withJSONObject: [
            "claimTokenBase64": SealedDropCrypto.deriveClaimToken(dropKey: dropKey, dropID: createdDrop.descriptor.dropID).base64EncodedString(),
        ])
        let (claimData1, claimResp1) = try await URLSession.shared.data(for: claimReq)
        #expect((claimResp1 as? HTTPURLResponse)?.statusCode == 200)
        let claimJSON = try #require(JSONSerialization.jsonObject(with: claimData1) as? [String: Any])
        let ctB64 = try #require(claimJSON["ciphertextBase64"] as? String)
        let ct = try #require(Data(base64Encoded: ctB64))
        let openedDrop = try SealedDropCrypto.openFromLink(ciphertext: ct, dropKey: dropKey, dropID: createdDrop.descriptor.dropID, expiresAt: createdDrop.descriptor.expiresAt)
        #expect(String(decoding: openedDrop, as: UTF8.self) == dropSecret)

        // Second claim HTTP 410 Gone
        let (_, claimResp2) = try await URLSession.shared.data(for: claimReq)
        #expect((claimResp2 as? HTTPURLResponse)?.statusCode == 410)
    }

    // MARK: - 5. Bilateral Pairing SAS Verification

    @Test("Bilateral PairingHandshakeSAS rejects mismatched iOS keys and matches identical Mac+iOS transcripts")
    func bilateralSASCheck() throws {
        let macKey = Data(repeating: 0xAA, count: 32)
        let iosKey = Data(repeating: 0xBB, count: 65)
        let mitmKey = Data(repeating: 0xCC, count: 65)
        let pairingID = UUID()

        let sasMac = try PairingHandshakeSAS.compute(macPublicKey: macKey, iosPublicKey: iosKey, pairingID: pairingID)
        let sasIOS = try PairingHandshakeSAS.compute(macPublicKey: macKey, iosPublicKey: iosKey, pairingID: pairingID)
        let sasMITM = try PairingHandshakeSAS.compute(macPublicKey: macKey, iosPublicKey: mitmKey, pairingID: pairingID)

        #expect(sasMac == sasIOS)
        #expect(sasMac.count == 6)
        #expect(sasMac != sasMITM)
    }

    // MARK: - 6. CloudKit Trusted Device Auto-Sync + Dynamic Relay Provider

    @Test("CloudKit trusted device round-trip preserves exact deviceID and dynamic cloudKitRelayProvider activates immediately")
    func trustedDeviceSyncAndDynamicRelayProvider() throws {
        let relay = InMemoryCloudKitTransport()
        let iosKey = SoftwareDeviceKeyProvider()
        let watchKey = SoftwareDeviceKeyProvider()
        let iosID = UUID()
        let watchID = UUID()

        try relay.publishTrustedDevice(DeviceKeyDescriptor(
            deviceID: iosID,
            deviceName: "Owner iPhone",
            publicKeyX963: try iosKey.publicKeyX963()
        ))
        try relay.publishTrustedDevice(DeviceKeyDescriptor(
            deviceID: watchID,
            deviceName: "Apple Watch",
            publicKeyX963: try watchKey.publicKeyX963()
        ))

        let discovered = try relay.fetchTrustedDevices()
        #expect(discovered.count == 2)
        #expect(Set(discovered.map(\.deviceID)) == Set([iosID, watchID]))

        try relay.deleteTrustedDevice(deviceID: watchID)
        try relay.deleteTrustedDevice(deviceID: UUID())
        #expect(try relay.fetchTrustedDevices().map(\.deviceID) == [iosID])
        try relay.publishTrustedDevice(DeviceKeyDescriptor(
            deviceID: watchID,
            deviceName: "Apple Watch",
            publicKeyX963: try watchKey.publicKeyX963()
        ))

        final class FlagBox: @unchecked Sendable {
            var useCloudKit = false
        }
        let flag = FlagBox()
        let fallbackRelay = InMemoryCloudKitTransport()
        let orchestrator = HybridApprovalOrchestrator(
            arbiter: ApprovalArbiter(requireCanonicalDigest: true),
            pairedDevices: { discovered },
            cloudKitRelay: fallbackRelay,
            pollInterval: 0.01,
            defaultTimeoutSeconds: 1.5,
            cloudKitRelayProvider: { flag.useCloudKit ? relay : fallbackRelay }
        )

        flag.useCloudKit = true
        let req = ApprovalRequest(
            keys: ["DEPLOY_KEY"],
            action: "run",
            reason: "Trusted device auto-sync test",
            requiredAuthLevel: .standard,
            createdAt: Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970) + 0.89),
            timeoutSeconds: 60
        )

        let worker = DispatchQueue(label: "test.trusted.device.relay")
        worker.async {
            for _ in 0..<50 {
                if let raw = (try? relay.fetchPendingApprovalRequests(since: nil))?.first {
                    let dec = JSONDecoder()
                    dec.dateDecodingStrategy = .iso8601
                    if let env = try? dec.decode(HybridApprovalDispatchEnvelope.self, from: raw),
                       let signed = try? SignedRemoteApprovalResponse.createWYSIWYSSigned(
                        for: env.request,
                        deviceID: watchID,
                        deviceClass: .watch,
                        action: .approve,
                        challengeNonce: env.challengeNonce,
                        using: watchKey
                       ) {
                        let enc = JSONEncoder()
                        enc.dateEncodingStrategy = .iso8601
                        _ = try? relay.commitApprovalResponseCAS(
                            requestID: env.request.id,
                            responseData: try enc.encode(signed),
                            expectedChangeTag: nil
                        )
                        return
                    }
                }
                Thread.sleep(forTimeInterval: 0.01)
            }
        }

        let decision = try orchestrator.requestApproval(req)
        guard case let .approved(_, _, _, deviceName) = decision else {
            Issue.record("Expected Watch approval via dynamically enabled CloudKit relay, got \(decision)")
            return
        }
        #expect(deviceName == "Apple Watch")
    }

    @Test("Response from a device that registered after the request was sent is trusted via CloudKit lookup")
    func lateRegisteredDeviceResponseIsAcceptedAfterCloudKitLookup() throws {
        let relay = InMemoryCloudKitTransport()
        let watchKey = SoftwareDeviceKeyProvider()
        let watchID = UUID()
        final class SeenBox: @unchecked Sendable {
            let lock = NSLock()
            var devices: [UUID] = []
        }
        let seen = SeenBox()
        let iphone = DeviceKeyDescriptor(
            deviceID: UUID(),
            deviceName: "iPhone",
            publicKeyX963: try SoftwareDeviceKeyProvider().publicKeyX963()
        )
        // The Mac's local list has only the iPhone; the Watch re-registered before the next sync.
        let orchestrator = HybridApprovalOrchestrator(
            arbiter: ApprovalArbiter(requireCanonicalDigest: true),
            pairedDevices: { [iphone] },
            cloudKitRelay: relay,
            pollInterval: 0.01,
            defaultTimeoutSeconds: 1.5,
            onTrustedDeviceDiscovered: { device in
                seen.lock.withLock { seen.devices.append(device.deviceID) }
            }
        )
        let req = ApprovalRequest(
            keys: ["DEPLOY_KEY"],
            action: "run",
            reason: "Late-registered Watch",
            requiredAuthLevel: .standard,
            createdAt: Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970) + 0.89),
            timeoutSeconds: 60
        )

        DispatchQueue(label: "test.late.watch").async {
            for _ in 0..<50 {
                if let raw = (try? relay.fetchPendingApprovalRequests(since: nil))?.first {
                    let dec = JSONDecoder()
                    dec.dateDecodingStrategy = .iso8601
                    if let env = try? dec.decode(HybridApprovalDispatchEnvelope.self, from: raw),
                       let signed = try? SignedRemoteApprovalResponse.createWYSIWYSSigned(
                        for: env.request,
                        deviceID: watchID,
                        deviceClass: .watch,
                        action: .approve,
                        challengeNonce: env.challengeNonce,
                        using: watchKey
                       ) {
                        try? relay.publishTrustedDevice(DeviceKeyDescriptor(
                            deviceID: watchID,
                            deviceName: "Apple Watch",
                            publicKeyX963: try watchKey.publicKeyX963()
                        ))
                        let enc = JSONEncoder()
                        enc.dateEncodingStrategy = .iso8601
                        _ = try? relay.commitApprovalResponseCAS(
                            requestID: env.request.id,
                            responseData: try enc.encode(signed),
                            expectedChangeTag: nil
                        )
                        return
                    }
                }
                Thread.sleep(forTimeInterval: 0.01)
            }
        }

        let decision = try orchestrator.requestApproval(req)
        guard case let .approved(_, _, _, deviceName) = decision else {
            Issue.record("Expected late-registered Watch approval, got \(decision)")
            return
        }
        #expect(deviceName == "Apple Watch")
        #expect(seen.lock.withLock { seen.devices } == [watchID])
    }

    @Test("Response from a device missing from CloudKit stays rejected")
    func unregisteredDeviceResponseStaysRejected() throws {
        let relay = InMemoryCloudKitTransport()
        let strangerKey = SoftwareDeviceKeyProvider()
        let iphone = DeviceKeyDescriptor(
            deviceID: UUID(),
            deviceName: "iPhone",
            publicKeyX963: try SoftwareDeviceKeyProvider().publicKeyX963()
        )
        let orchestrator = HybridApprovalOrchestrator(
            arbiter: ApprovalArbiter(requireCanonicalDigest: true),
            pairedDevices: { [iphone] },
            cloudKitRelay: relay,
            pollInterval: 0.01,
            defaultTimeoutSeconds: 0.5
        )
        let req = ApprovalRequest(
            keys: ["DEPLOY_KEY"],
            action: "run",
            reason: "Unregistered device",
            requiredAuthLevel: .standard,
            createdAt: Date(timeIntervalSince1970: floor(Date().timeIntervalSince1970) + 0.89),
            timeoutSeconds: 60
        )
        DispatchQueue(label: "test.stranger").async {
            for _ in 0..<50 {
                if let raw = (try? relay.fetchPendingApprovalRequests(since: nil))?.first {
                    let dec = JSONDecoder()
                    dec.dateDecodingStrategy = .iso8601
                    if let env = try? dec.decode(HybridApprovalDispatchEnvelope.self, from: raw),
                       let signed = try? SignedRemoteApprovalResponse.createWYSIWYSSigned(
                        for: env.request,
                        deviceID: UUID(),
                        deviceClass: .watch,
                        action: .approve,
                        challengeNonce: env.challengeNonce,
                        using: strangerKey
                       ) {
                        let enc = JSONEncoder()
                        enc.dateEncodingStrategy = .iso8601
                        _ = try? relay.commitApprovalResponseCAS(
                            requestID: env.request.id,
                            responseData: try enc.encode(signed),
                            expectedChangeTag: nil
                        )
                        return
                    }
                }
                Thread.sleep(forTimeInterval: 0.01)
            }
        }
        let decision = try orchestrator.requestApproval(req)
        guard case .timedOut = decision else {
            Issue.record("Unregistered device must not decide the request, got \(decision)")
            return
        }
    }

    @Test("Legacy v0.1 key on unlocked Mac bypasses HPKE error 4, races local+remote, and fails clearly when screen-locked")
    func legacyKeyOnUnlockedMacRacesLocalAndRemoteWithoutHPKEError4() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kc-legacy-hpke-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let keyring = InMemoryMasterKeyringStore(initialKey: SymmetricKey(data: Data(repeating: 0x33, count: 32)))
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.v2.json"),
            keyringStore: keyring
        )
        let legacyStore = InMemorySecretStore()
        try legacyStore.set(name: "GEMINI_API_KEY", secret: "legacy-gemini-secret-xyz", policy: SecretPolicy())
        let migratingStore = MigratingSecretStore(primary: vault, legacy: legacyStore)

        let iphoneID = UUID()
        let iphoneKey = SoftwareDeviceKeyProvider()
        let iphoneDescriptor = DeviceKeyDescriptor(
            deviceID: iphoneID,
            deviceName: "Owner iPhone",
            publicKeyX963: try iphoneKey.publicKeyX963()
        )
        let relay = InMemoryCloudKitTransport()
        let orchestrator = HybridApprovalOrchestrator(
            arbiter: ApprovalArbiter(requireCanonicalDigest: true),
            pairedDevices: { [iphoneDescriptor] },
            cloudKitRelay: relay,
            swiftailDispatcher: { envelope in
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.03) {
                    if let signed = try? SignedRemoteApprovalResponse.createWYSIWYSSigned(
                        for: envelope.request,
                        deviceID: iphoneID,
                        deviceClass: .iPhone,
                        action: .approve,
                        challengeNonce: envelope.challengeNonce,
                        using: iphoneKey
                    ) {
                        let enc = JSONEncoder()
                        enc.dateEncodingStrategy = .iso8601
                        _ = try? relay.commitApprovalResponseCAS(
                            requestID: envelope.request.id,
                            responseData: try enc.encode(signed),
                            expectedChangeTag: nil
                        )
                    }
                }
            },
            pollInterval: 0.01,
            defaultTimeoutSeconds: 2.0
        )

        // Local approval queue waits patiently (nobody sitting at desk) until cancelled when iPhone wins!
        let localQueue = ApprovalQueueController(timeoutSeconds: 10)
        let exec = MockProcessExecutor()
        let unlockedScreenDaemon = DaemonService(
            store: migratingStore,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit-unlocked.json")),
            remoteChannel: orchestrator,
            screenLockDetector: StubScreenLock(locked: false),
            interactiveApproval: localQueue,
            processExecutor: exec,
            masterKeyringStore: keyring,
            initiallyUnlocked: false
        )

        let peer = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "python3")
        let response = unlockedScreenDaemon.handle(
            IPCRequestEnvelope(
                method: .runWithBroker,
                brokerRun: IPCBrokerRunRequest(
                    envBindings: [IPCEnvBinding(envVar: "GEMINI_API_KEY", keyName: "GEMINI_API_KEY")],
                    command: "/usr/bin/python3",
                    arguments: ["-c", "print('ok')"]
                )
            ),
            peer: peer
        )

        #expect(response.ok)
        #expect(response.execResult?.childExitCode == 0)
        #expect(exec.invocations.count == 1)
        #expect(exec.invocations[0].delivery.environment["GEMINI_API_KEY"] == "legacy-gemini-secret-xyz")
        #expect(localQueue.pendingItems().isEmpty)

        // Case B: When Mac screen IS locked, legacy v0.1 key fails cleanly with migration guidance (NOT EnvelopeCryptoError 4)
        let lockedScreenDaemon = DaemonService(
            store: migratingStore,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit-locked.json")),
            remoteChannel: orchestrator,
            screenLockDetector: StubScreenLock(locked: true),
            processExecutor: MockProcessExecutor(),
            masterKeyringStore: keyring,
            initiallyUnlocked: false
        )
        let lockedResp = lockedScreenDaemon.handle(
            IPCRequestEnvelope(
                method: .runWithBroker,
                brokerRun: IPCBrokerRunRequest(
                    envBindings: [IPCEnvBinding(envVar: "GEMINI_API_KEY", keyName: "GEMINI_API_KEY")],
                    command: "/usr/bin/python3"
                )
            ),
            peer: peer
        )
        #expect(!lockedResp.ok)
        #expect(lockedResp.error?.message.contains("kc-secret migrate") == true)
        #expect(lockedResp.error?.message.contains("EnvelopeCryptoError") != true)
    }

    @Test("MacScreenLockDetector treats unlocked CGSession (nil CGSSessionScreenIsLocked + onConsole=1 + loginDone=1) as unlocked and fails closed otherwise")
    func macScreenLockDetectorHandlesOmittedLockKey() {
        // Unlocked macOS GUI session omits CGSSessionScreenIsLocked while setting
        // kCGSSessionOnConsoleKey=1 (double S) and kCGSessionLoginDoneKey=1 (single S).
        #expect(MacScreenLockDetector.evaluateSessionDictionary([
            "kCGSSessionOnConsoleKey": NSNumber(value: 1),
            "kCGSessionLoginDoneKey": NSNumber(value: 1),
        ]) == false)

        // Explicit false also unlocked
        #expect(MacScreenLockDetector.evaluateSessionDictionary([
            "kCGSSessionOnConsoleKey": true,
            "kCGSessionLoginDoneKey": true,
            "CGSSessionScreenIsLocked": false,
        ]) == false)

        // Explicit locked (Bool or NSNumber)
        #expect(MacScreenLockDetector.evaluateSessionDictionary([
            "kCGSSessionOnConsoleKey": NSNumber(value: 1),
            "kCGSessionLoginDoneKey": NSNumber(value: 1),
            "CGSSessionScreenIsLocked": NSNumber(value: 1),
        ]) == true)

        // Fail-closed cases: nil dict, off-console, or login not done
        #expect(MacScreenLockDetector.evaluateSessionDictionary(nil) == true)
        #expect(MacScreenLockDetector.evaluateSessionDictionary([
            "kCGSSessionOnConsoleKey": NSNumber(value: 0),
            "kCGSessionLoginDoneKey": NSNumber(value: 1),
        ]) == true)
        #expect(MacScreenLockDetector.evaluateSessionDictionary([
            "kCGSSessionOnConsoleKey": NSNumber(value: 1),
            "kCGSessionLoginDoneKey": NSNumber(value: 0),
        ]) == true)
    }

    @Test("Remote iPhone Face ID E2EE secret entry works with zero Mac auth code or TOTP even when Mac is locked")
    func remoteIPhoneSecretEntryWorksWithoutMacAuthCode() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("kc-remote-entry-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let keyring = InMemoryMasterKeyringStore(initialKey: SymmetricKey(data: Data(repeating: 0x44, count: 32)))
        let vault = EncryptedVaultStore(
            vaultURL: dir.appendingPathComponent("vault.v2.json"),
            keyringStore: keyring
        )

        let iphoneID = UUID()
        let iphoneKey = SoftwareDeviceKeyProvider()
        let iphoneDescriptor = DeviceKeyDescriptor(
            deviceID: iphoneID,
            deviceName: "Owner iPhone",
            publicKeyX963: try iphoneKey.publicKeyX963()
        )
        let relay = InMemoryCloudKitTransport()
        let orchestrator = HybridApprovalOrchestrator(
            arbiter: ApprovalArbiter(requireCanonicalDigest: true),
            pairedDevices: { [iphoneDescriptor] },
            cloudKitRelay: relay,
            swiftailDispatcher: { envelope in
                DispatchQueue.global(qos: .userInitiated).asyncAfter(deadline: .now() + 0.02) {
                    guard let macPub = envelope.request.macEphemeralPublicKey else { return }
                    if let sealed = try? E2EEChannelCrypto.sealForPeer(
                        plaintext: Data("iphone-fido-submitted-token-42".utf8),
                        recipientPublicKeyData: macPub,
                        contextInfo: Data("kc-secret-ios-handoff-v3".utf8),
                        aad: Data(envelope.request.id.uuidString.utf8)
                    ),
                       let signed = try? SignedRemoteApprovalResponse.createWYSIWYSSigned(
                        for: envelope.request,
                        deviceID: iphoneID,
                        deviceClass: .iPhone,
                        action: .submitSecret,
                        challengeNonce: envelope.challengeNonce,
                        encryptedSecret: sealed,
                        using: iphoneKey
                       ) {
                        let enc = JSONEncoder()
                        enc.dateEncodingStrategy = .iso8601
                        _ = try? relay.commitApprovalResponseCAS(
                            requestID: envelope.request.id,
                            responseData: try enc.encode(signed),
                            expectedChangeTag: nil
                        )
                    }
                }
            },
            pollInterval: 0.01,
            defaultTimeoutSeconds: 2.0
        )

        let daemon = DaemonService(
            store: vault,
            auditLog: AuditLogStore(fileURL: dir.appendingPathComponent("audit.json")),
            remoteChannel: orchestrator,
            screenLockDetector: StubScreenLock(locked: true),
            masterKeyringStore: keyring,
            initiallyUnlocked: false
        )

        let peer = IPCPeerContext(uid: getuid(), pid: getpid(), processName: "kc-secret")
        let resp = daemon.handle(
            IPCRequestEnvelope(
                method: .requestSecretEntry,
                secretEntry: IPCSecretEntryRequest(
                    keyName: "NEW_API_TOKEN",
                    reason: "Enter token from iPhone Face ID",
                    preferRemote: true
                )
            ),
            peer: peer
        )

        #expect(resp.ok)
        #expect(resp.entryResult?.keyName == "NEW_API_TOKEN")
        #expect(resp.entryResult?.byteCount == "iphone-fido-submitted-token-42".utf8.count)
        #expect(try vault.get(name: "NEW_API_TOKEN") == "iphone-fido-submitted-token-42")
    }
}
