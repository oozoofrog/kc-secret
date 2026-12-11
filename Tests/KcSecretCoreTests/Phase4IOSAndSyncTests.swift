import CryptoKit
import Foundation
import KcSecretCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
import KcSecretStorage
import Testing

private final class InMemoryCloudKitTransport: CloudKitEnvelopeTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var blobs: [UUID: Data] = [:]

    func uploadEncryptedBlobs(_ incoming: [UUID: Data]) throws {
        lock.lock()
        for (id, data) in incoming {
            blobs[id] = data
        }
        lock.unlock()
    }

    func fetchEncryptedBlobs(since: Date?) throws -> [Data] {
        lock.lock()
        defer { lock.unlock() }
        return Array(blobs.values)
    }

    func allRawBytes() -> Data {
        lock.lock()
        defer { lock.unlock() }
        var combined = Data()
        for data in blobs.values { combined.append(data) }
        return combined
    }
}

@Suite("Phase 4: P-256 Device Pairing, Remote iPhone Approval, CloudKit E2EE Sync & Agent Guide")
struct Phase4IOSAndSyncTests {
    private func makeTempDir() -> URL {
        URL(fileURLWithPath: "/tmp/kcsec-p4-\(UUID().uuidString.prefix(8))", isDirectory: true)
    }

    @Test("PairingSASGenerator produces deterministic 6-digit SAS and detects key mismatch")
    func pairingSASDeterminismAndMismatch() throws {
        let macPK = E2EEChannelCrypto.generateKeyPair().publicKey.rawRepresentation
        let iosKey = SoftwareDeviceKeyProvider()
        let iosPK = try iosKey.publicKeyX963()
        let mitmPK = try SoftwareDeviceKeyProvider().publicKeyX963()
        let pairingID = UUID()

        let sas1 = PairingSASGenerator.compute6DigitSAS(macPublicKey: macPK, iosPublicKey: iosPK, pairingID: pairingID)
        let sas2 = PairingSASGenerator.compute6DigitSAS(macPublicKey: macPK, iosPublicKey: iosPK, pairingID: pairingID)
        let mitmSAS = PairingSASGenerator.compute6DigitSAS(macPublicKey: macPK, iosPublicKey: mitmPK, pairingID: pairingID)

        #expect(sas1.count == 6)
        let isAllDigits = sas1.allSatisfy(\.isNumber)
        #expect(isAllDigits)
        #expect(sas1 == sas2)
        #expect(sas1 != mitmSAS)
    }

    @Test("PairedDeviceRemoteApprovalChannel verifies P-256 signed iPhone approval + E2EE secret and rejects forged signatures")
    func signedRemoteIPhoneApprovalRoundTrip() throws {
        let dir = makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let deviceStore = DeviceKeyStore(fileURL: dir.appendingPathComponent("devices.json"))
        let iosKey = SoftwareDeviceKeyProvider()
        let deviceID = UUID()
        let paired = DeviceKeyDescriptor(
            deviceID: deviceID,
            deviceName: "Owner iPhone 16 Pro",
            publicKeyX963: try iosKey.publicKeyX963()
        )
        deviceStore.save(paired)

        // 1. Valid signed approval with E2EE secret payload
        let macE2EEKey = E2EEChannelCrypto.generateKeyPair()
        let secretValue = "sk-ios-handoff-secret-99999"
        let channel = PairedDeviceRemoteApprovalChannel(
            pairedDevices: { deviceStore.list() },
            roundTrip: { request, nonce in
                let sealed = try E2EEChannelCrypto.sealForPeer(
                    plaintext: Data(secretValue.utf8),
                    recipientPublicKeyData: macE2EEKey.publicKey.rawRepresentation,
                    contextInfo: Data("kc-secret-ios-handoff-v2".utf8)
                )
                let signed = try SignedRemoteApprovalResponse.createSigned(
                    requestID: request.id,
                    deviceID: deviceID,
                    action: .approveForSession,
                    challengeNonce: nonce,
                    encryptedSecret: sealed,
                    using: iosKey
                )
                // Verify E2EE payload decrypts on Mac
                let opened = try E2EEChannelCrypto.openFromPeer(
                    sealed,
                    recipientPrivateKey: macE2EEKey,
                    contextInfo: Data("kc-secret-ios-handoff-v2".utf8)
                )
                #expect(String(data: opened, encoding: .utf8) == secretValue)
                return signed
            }
        )

        #expect(channel.isAvailable)
        let req = ApprovalRequest(keys: ["OPENAI_API_KEY"], commandSummary: "swift test", requiredAuthLevel: .standard)
        let decision = try channel.requestApproval(req)
        if case let .approved(method, cacheEligible, _, deviceName) = decision {
            #expect(method == .remoteIOSDeviceKey)
            #expect(cacheEligible == true)
            #expect(deviceName == "Owner iPhone 16 Pro")
        } else {
            Issue.record("Expected remoteIOSDeviceKey approval, got \(decision)")
        }

        // 2. Forged signature from wrong key is rejected
        let rogueKey = SoftwareDeviceKeyProvider()
        let forgedChannel = PairedDeviceRemoteApprovalChannel(
            pairedDevices: { deviceStore.list() },
            roundTrip: { request, nonce in
                try SignedRemoteApprovalResponse.createSigned(
                    requestID: request.id,
                    deviceID: deviceID,
                    action: .approve,
                    challengeNonce: nonce,
                    using: rogueKey
                )
            }
        )
        let forgedDecision = try forgedChannel.requestApproval(req)
        if case .denied = forgedDecision {
            // expected
        } else {
            Issue.record("Expected forged signature to be denied")
        }
    }

    @Test("CloudKitSyncProvider uploads only E2EE ciphertext blobs and resolves version conflicts safely")
    func cloudKitE2EESyncAndConflictResolution() throws {
        let masterKey = EnvelopeCrypto.generateMasterKey()
        let transport = InMemoryCloudKitTransport()
        let sync = CloudKitSyncProvider(isEnabled: false, transport: transport)

        let secretA = "sk-cloudkit-secret-alpha-12345"
        let secretB = "sk-cloudkit-secret-beta-67890"
        let recordID = UUID()
        let aad = Data("\(recordID.uuidString)|1".utf8)

        let envA = try EnvelopeCrypto.seal(plaintext: Data(secretA.utf8), masterKey: masterKey, aad: aad)
        let envB = try EnvelopeCrypto.seal(plaintext: Data(secretB.utf8), masterKey: masterKey, aad: aad)

        let t1 = Date(timeIntervalSince1970: 1_800_000_000)
        let t2 = Date(timeIntervalSince1970: 1_800_000_060)

        let recLocal = SyncRecordEnvelope(recordID: recordID, version: 2, updatedAt: t1, encryptedPayload: envA)
        let recRemoteSameVer = SyncRecordEnvelope(recordID: recordID, version: 2, updatedAt: t2, encryptedPayload: envB)
        let recRemoteHigherVer = SyncRecordEnvelope(recordID: recordID, version: 3, updatedAt: t2, encryptedPayload: envB)

        // Disabled by default -> no-op
        try sync.push(envelopes: [recLocal])
        #expect(try sync.pull(since: nil).isEmpty)

        // Enable -> uploads ONLY ciphertext (zero plaintext leakage)
        sync.setEnabled(true)
        try sync.push(envelopes: [recLocal])
        let rawUploaded = String(decoding: transport.allRawBytes(), as: UTF8.self)
        #expect(!rawUploaded.contains(secretA))

        let pulled = try sync.pull(since: nil)
        #expect(pulled == [recLocal])

        // Conflict resolution: higher version wins
        #expect(VaultSyncConflictResolver.resolve(local: recLocal, remote: recRemoteHigherVer) == .acceptRemote(recRemoteHigherVer))

        // Equal version with divergent payloads preserves BOTH (winner + conflict copy)
        let res = VaultSyncConflictResolver.resolve(local: recLocal, remote: recRemoteSameVer)
        if case let .keepWinnerWithConflictCopy(winner, copy) = res {
            #expect(winner == recRemoteSameVer)
            #expect(copy.encryptedPayload == recLocal.encryptedPayload)
            #expect(copy.recordID != recLocal.recordID)
        } else {
            Issue.record("Expected conflict copy preservation")
        }
    }

    @Test("kc-secret agent-guide outputs structured contract in text and JSON")
    func agentGuideCLI() throws {
        let textOut = CapturedOutput()
        let runner = AppRunner(store: InMemorySecretStore(), output: textOut)
        #expect(runner.run(arguments: ["agent-guide"]) == 0)
        #expect(textOut.stdout.contains("kc-secret v2 Agent-First Security Guide"))
        #expect(textOut.stdout.contains("skills/kc-secret/SKILL.md"))

        let jsonOut = CapturedOutput()
        let jsonRunner = AppRunner(store: InMemorySecretStore(), output: jsonOut)
        #expect(jsonRunner.run(arguments: ["agent-guide", "--json"]) == 0)
        let data = try #require(jsonOut.stdout.data(using: .utf8))
        let parsed = try #require(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        #expect(parsed["ok"] as? Bool == true)
        #expect(parsed["skill_path"] as? String == "skills/kc-secret/SKILL.md")
    }

    @Test("PairingInviteCodec round-trips invite links, matches 6-digit SAS, and rejects expired or malformed links")
    func pairingInviteCodecAndValidation() throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let macKey = E2EEChannelCrypto.generateKeyPair().publicKey.rawRepresentation
        let invite = PairingInvitePayload(
            hostDisplayName: "Studio Mac",
            hostDNSName: "kc-secret-mac.tailnet.ts.net",
            hostE2EEPublicKey: macKey,
            issuedAt: now,
            expiresAt: now.addingTimeInterval(300)
        )

        let link = try PairingInviteCodec.encode(invite)
        #expect(link.hasPrefix("remote-sudo://pair#"))

        // Round-trip with surrounding whitespace (clipboard copy/paste)
        let decoded = try PairingInviteCodec.decode("  \n\(link)\n  ", now: now.addingTimeInterval(60))
        #expect(decoded.pairingID == invite.pairingID)
        #expect(decoded.hostDisplayName == "Studio Mac")
        #expect(decoded.hostDNSName == "kc-secret-mac.tailnet.ts.net")
        #expect(decoded.hostE2EEPublicKey == macKey)
        #expect(decoded.sasCode == invite.sasCode)
        #expect(decoded.sasCode.count == 6)
        #expect(decoded.formattedSASCode.count == 7)
        #expect(decoded.formattedSASCode.contains(" "))

        // Expired link rejected with user-friendly message
        #expect(throws: PairingInviteParseError.expired(expiredAt: invite.expiresAt)) {
            _ = try PairingInviteCodec.decode(link, now: now.addingTimeInterval(301))
        }

        // Empty, wrong scheme, missing payload, corrupted payload
        #expect(throws: PairingInviteParseError.emptyInput) {
            _ = try PairingInviteCodec.decode("   ", now: now)
        }
        #expect(throws: PairingInviteParseError.unsupportedScheme("https")) {
            _ = try PairingInviteCodec.decode("https://example.com#abc", now: now)
        }
        #expect(throws: PairingInviteParseError.missingPayload) {
            _ = try PairingInviteCodec.decode("kc-secret://pair", now: now)
        }
        #expect(throws: PairingInviteParseError.corruptedPayload) {
            _ = try PairingInviteCodec.decode("kc-secret://pair#not-valid-json", now: now)
        }
    }

    @Test("PairingHelpGuide provides 4-step checklist and troubleshooting FAQs")
    func pairingHelpGuideCompleteness() {
        #expect(PairingHelpGuide.steps.count == 4)
        #expect(PairingHelpGuide.steps.map(\.number) == [1, 2, 3, 4])
        #expect(PairingHelpGuide.faqs.count == 3)
        let combinedFAQ = PairingHelpGuide.faqs.map { "\($0.question) \($0.answer)" }.joined(separator: " ")
        #expect(combinedFAQ.contains("Tailscale"))
        #expect(combinedFAQ.contains("카메라"))
        #expect(combinedFAQ.contains("만료"))
    }
}
