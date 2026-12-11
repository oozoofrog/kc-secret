import CryptoKit
import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretMacRuntime
import KcSecretProtocol
@testable import KcSecretStorage
import Testing

@Suite("App Core Shape B")
struct AppCoreShapeBTests {
    @Test func proxyAuthGoldenVectorAndTamperedScope() throws {
        let original = ApprovalRequest.proxyAuth(
            domain: "example.com", reason: "Open vault", requesterDeviceID: UUID(), callerProcess: "Fixture",
            now: fixtureDate
        )
        #expect(original.leaseScopeDigest == "688b8eaee3a2cf0e8edb37eab6bc4d9bb55c652649d888477220856f5fd38973")
        #expect(original.actionKind == .proxyAuth)
        #expect(original.hasValidProxyAuthScope)
        #expect(original.expiresAt == fixtureDate.addingTimeInterval(120))

        let badDEK = WrappedDEKDescriptor(
            recordID: UUID(), lookupName: "TEST_KEY", masterKeyID: nil, wrappedDEK: Data([1]), aadHeader: nil
        )
        let raw = try JSONEncoder().encode(original)
        let changes: [[String: Any]] = [
            ["domain": "other.example"],
            ["reason": "Other reason", "commandSummary": "Other reason"],
            ["commandSummary": "Other reason"],
            ["keys": ["TEST_KEY"]],
            ["macEphemeralPublicKey": Data([42]).base64EncodedString()],
            ["wrappedDEKs": try JSONSerialization.jsonObject(with: JSONEncoder().encode([badDEK]))]
        ]
        for change in changes {
            var object = try #require(JSONSerialization.jsonObject(with: raw) as? [String: Any])
            for (key, value) in change { object[key] = value }
            let tampered = try JSONDecoder().decode(
                ApprovalRequest.self, from: JSONSerialization.data(withJSONObject: object)
            )
            #expect(!tampered.hasValidProxyAuthScope)
        }
    }

    @Test func relayEnvelopeDecodesLegacyAndDatedPayloads() throws {
        let request = ApprovalRequest(keys: ["KEY"], createdAt: fixtureDate)
        let legacy = LegacyEnvelope(request: request, challengeNonce: Data([42]))
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        let legacyData = try encoder.encode(legacy)
        let dated = HybridApprovalDispatchEnvelope(
            request: request, challengeNonce: legacy.challengeNonce, dispatchedAt: fixtureDate
        )
        let datedData = try encoder.encode(dated)
        let decoded = ApprovalRelayCodec.decodeAdmitted([legacyData, datedData], policy: .init(), now: fixtureDate)

        #expect(decoded.count == 2)
        #expect(decoded.first?.request == request)
        #expect(decoded.first?.challengeNonce == Data([42]))
        #expect(decoded.first?.dispatchedAt == nil)
        #expect(decoded.last?.dispatchedAt == fixtureDate)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        #expect(try decoder.decode(HybridApprovalDispatchEnvelope.self, from: legacyData).dispatchedAt == fixtureDate)
    }

    @Test func highAssuranceCoversBothSealedDropActions() {
        #expect(ApprovalRequest(keys: [], action: "sealed_drop").requiresHighAssuranceApproval)
        #expect(ApprovalRequest(keys: [], action: "create_sealed_drop").requiresHighAssuranceApproval)
        #expect(ApprovalRequest(keys: [], requiredAuthLevel: .strict).requiresHighAssuranceApproval)
        #expect(ApprovalRequest(keys: [], isPlaintextEquivalentExec: true).requiresHighAssuranceApproval)
        #expect(!ApprovalRequest(keys: [], action: "run").requiresHighAssuranceApproval)
    }

    @Test func exactUUIDLookupAndEncryptedDeletionSurviveCollidingNames() throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let first = try fixture.vault.putRecord(title: "Shared", envKey: "ALPHA", secret: "first fixture")
        let second = try fixture.vault.putRecord(title: "Shared", envKey: "BETA", secret: "second fixture")
        let third = try fixture.vault.putRecord(title: "ALPHA", secret: "lookup collision")
        #expect(try fixture.vault.recordMetadata(id: second.id) == second)
        #expect(try fixture.vault.get(id: second.id) == "second fixture")
        #expect(try fixture.vault.get(id: first.id) == "first fixture")
        #expect(try fixture.vault.get(id: UUID()) == nil)
        #expect(try fixture.vault.delete(id: first.id))
        #expect(try !fixture.vault.delete(id: first.id))
        #expect(try fixture.vault.get(id: first.id) == nil)
        #expect(try fixture.vault.recordMetadata(id: first.id) == nil)
        #expect(try fixture.vault.get(id: second.id) == "second fixture")
        #expect(try fixture.vault.get(id: third.id) == "lookup collision")
        let exported = try fixture.vault.exportSyncEnvelopes()
        let tombstone = try #require(exported.first { $0.recordID == first.id })
        #expect(tombstone.isDeleted)
        #expect(tombstone.encryptedPayload != nil)
        #expect(exported.filter(\.isDeleted).count == 1)
    }

    @Test func draftNormalizesMetadataAndPreservesOrChangesExpiryExplicitly() throws {
        let expiresAt = fixtureDate.addingTimeInterval(57)
        let policy = SecretPolicy(expiresAt: expiresAt, oneTime: true, authLevel: .strict)
        var draft = SecretDraft(
            title: "  New title \n", envKey: " TEST_KEY ", secret: " preserve literal whitespace\n",
            domain: " https://Example.COM/path ", username: " user ", tags: "alpha, beta\n gamma, ",
            notes: " notes "
        )
        let kept = try draft.normalized(existingPolicy: policy, now: fixtureDate)
        #expect(kept.title == "New title")
        #expect(kept.envKey == "TEST_KEY")
        #expect(kept.domain == "example.com")
        #expect(kept.username == "user")
        #expect(kept.tags == ["alpha", "beta", "gamma"])
        #expect(kept.notes == "notes")
        #expect(kept.secret == " preserve literal whitespace\n")
        #expect(kept.policy == policy)

        draft.expiryMode = .setTTLMinutes(3)
        #expect(try draft.normalized(existingPolicy: policy, now: fixtureDate).policy.expiresAt
            == fixtureDate.addingTimeInterval(180))
        draft.expiryMode = .clear
        #expect(try draft.normalized(existingPolicy: policy, now: fixtureDate).policy.expiresAt == nil)
    }

    @Test func explicitKindPersistsAcrossEditsAndLegacyMetadataKeepsAAD() throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let legacy = try fixture.vault.putRecord(title: "Legacy API", envKey: "LEGACY", secret: "legacy fixture")
        let rawLegacy = try JSONEncoder().encode(legacy)
        let fields = try #require(JSONSerialization.jsonObject(with: rawLegacy) as? [String: Any])
        #expect(fields["kind"] == nil)
        #expect(try JSONDecoder().decode(SecretRecordMetadata.self, from: rawLegacy) == legacy)
        var explicit = fields
        explicit["kind"] = "personal"
        let withKind = try JSONDecoder().decode(
            SecretRecordMetadata.self, from: JSONSerialization.data(withJSONObject: explicit)
        )
        #expect(ImmutableAADHeader(from: withKind).canonicalBytes() == ImmutableAADHeader(from: legacy).canonicalBytes())
        #expect(VaultItemKind.infer(from: legacy) == .apiKey)
        #expect(try fixture.vault.get(id: legacy.id) == "legacy fixture")

        let record = try fixture.vault.putRecord(
            title: "Name", envKey: "EXAMPLE", secret: "fixture secret", domain: "example.org", username: "owner",
            tags: ["WorkLabel"], notes: "Customer number", kind: .personal
        )
        let edited = try fixture.vault.putRecord(
            title: record.title, envKey: record.envKey, secret: "updated fixture", tags: record.tags,
            notes: record.notes, preservingID: record.id
        )
        let persisted = try #require(try fixture.vault.recordMetadata(id: edited.id))
        #expect(persisted.kind == .personal)
        #expect(VaultItemKind.infer(from: persisted) == .personal)
        for text in [" name ", "example", ".org", "owner", "workla", "CUSTOMER"] {
            #expect(VaultRecordQuery(text: text).matches(persisted))
        }
        #expect(VaultRecordQuery(text: "customer", tag: "worklabel", kind: .personal).matches(persisted))
        #expect(!VaultRecordQuery(text: "customer", tag: "missing").matches(persisted))
        #expect(!VaultRecordQuery(kind: .webLogin).matches(persisted))
    }

    @Test func responderFailsClosedForDamagedWrappedDEKAndCommitsFirstResponse() throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let first = try fixture.vault.putRecord(title: "First", secret: "first fixture")
        let second = try fixture.vault.putRecord(title: "Second", secret: "second fixture")
        let firstDEK = try #require(try fixture.vault.wrappedDEKDescriptor(forLookupName: first.title))
        let secondDEK = try #require(try fixture.vault.wrappedDEKDescriptor(forLookupName: second.title))
        let invalid = WrappedDEKDescriptor(
            recordID: secondDEK.recordID, lookupName: secondDEK.lookupName, masterKeyID: secondDEK.masterKeyID,
            wrappedDEK: Data(repeating: 0, count: secondDEK.wrappedDEK.count), aadHeader: secondDEK.aadHeader
        )
        let recipient = Curve25519.KeyAgreement.PrivateKey()
        let signer = SoftwareDeviceKeyProvider()
        let identity = DeviceIdentity(id: UUID(), name: "Fixture iPhone", deviceClass: .iPhone, signer: signer)
        let responder = ApprovalResponder(vault: fixture.vault, signer: signer, deviceID: identity.id, deviceClass: .iPhone)
        func envelope(_ descriptors: [WrappedDEKDescriptor], publicKey: Data?) -> ApprovalRelayEnvelope {
            ApprovalRelayEnvelope(
                request: ApprovalRequest(
                    keys: [first.title, second.title], action: "run", macEphemeralPublicKey: publicKey,
                    wrappedDEKs: descriptors, createdAt: fixtureDate
                ),
                challengeNonce: Data(repeating: 7, count: 32)
            )
        }

        let damagedRequest = envelope([firstDEK, invalid], publicKey: recipient.publicKey.rawRepresentation)
        #expect(throws: (any Error).self) {
            try responder.makeResponse(for: damagedRequest, action: .approve, now: fixtureDate)
        }
        #expect(throws: EnvelopeCryptoError.invalidPublicKey) {
            try responder.makeResponse(for: envelope([firstDEK], publicKey: nil), action: .approve, now: fixtureDate)
        }
        let goodRequest = envelope([firstDEK, secondDEK], publicKey: recipient.publicKey.rawRepresentation)
        let data = try responder.makeResponse(for: goodRequest, action: .approve, now: fixtureDate)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let signed = try decoder.decode(SignedRemoteApprovalResponse.self, from: data)
        #expect(try RemoteApprovalVerifier.verify(
            response: signed, expectedRequest: goodRequest.request, expectedChallengeNonce: goodRequest.challengeNonce,
            pairedDevice: identity.descriptor(), requireCanonicalDigest: true, now: fixtureDate
        ).isApproved)
        let boxes = try #require(signed.unwrappedDEKs)
        #expect(Set(boxes.map(\.recordID)) == [first.id, second.id])
        let box = try #require(boxes.first { $0.recordID == first.id })
        let digest = try #require(signed.requestDigest)
        let opened = try HPKEDEKCrypto.openDEK(
            box, macEphemeralPrivateKey: recipient, requestDigest: digest, responderDeviceID: identity.id
        )
        #expect(try fixture.vault.openWithUnwrappedDEK(name: first.title, dekData: opened) == "first fixture")

        let transport = InMemoryCloudKitTransport()
        #expect(try responder.commit(data, requestID: signed.requestID, via: transport) == .committed)
        #expect(try responder.commit(Data([0]), requestID: signed.requestID, via: transport) == .alreadyAnswered)
        #expect(try transport.fetchApprovalResponse(requestID: signed.requestID)?.data == data)
        let denial = try responder.makeResponse(for: damagedRequest, action: .deny, now: fixtureDate)
        #expect(try decoder.decode(SignedRemoteApprovalResponse.self, from: denial).unwrappedDEKs == nil)
    }

    @Test func inboxPolicyRejectsSelfExpiredAndTamperedProxyRequests() throws {
        let local = UUID()
        let remote = UUID()
        let good = ApprovalRequest.proxyAuth(
            domain: "remote", reason: "Unlock", requesterDeviceID: remote, callerProcess: "Fixture", now: fixtureDate
        )
        let expired = ApprovalRequest(
            keys: [], requesterDeviceID: remote, createdAt: fixtureDate.addingTimeInterval(-120)
        )
        let selfOriginated = ApprovalRequest(keys: [], requesterDeviceID: local, createdAt: fixtureDate)
        let tampered = ApprovalRequest(
            keys: [], action: "proxy_auth", domain: "remote", reason: "Unlock", commandSummary: "Unlock",
            requesterDeviceID: remote, leaseScopeDigest: "wrong", createdAt: fixtureDate
        )
        func wrap(_ request: ApprovalRequest) -> ApprovalRelayEnvelope {
            .init(request: request, challengeNonce: Data([42]))
        }
        let policy = RelayInboxPolicy(localDeviceID: local)
        for invalid in [selfOriginated, expired, tampered] {
            #expect(!policy.admits(wrap(invalid), now: fixtureDate))
        }
        let unknownOrigin = ApprovalRequest(keys: [], createdAt: fixtureDate)
        #expect(RelayInboxPolicy().admits(wrap(unknownOrigin), now: fixtureDate))
        let payloads = try [good, expired, selfOriginated, tampered].map { try ApprovalRelayCodec.encode(wrap($0)) }
        #expect(ApprovalRelayCodec.decodeAdmitted(payloads + [Data([0])], policy: policy, now: fixtureDate) == [wrap(good)])
    }

    @Test(arguments: [false, true])
    func syncGateReturnsTheTrailingForcedRunToEveryQueuedCaller(fails: Bool) async throws {
        let gate = CloudKitSyncGate()
        let started = AsyncStream<Bool>.makeStream()
        let release = AsyncStream<Void>.makeStream()
        let initial = VaultSyncSummary(uploadedCount: 1, receivedCount: 0, localCount: 1)
        let trailing = VaultSyncSummary(uploadedCount: 4, receivedCount: 2, localCount: 4)
        let operation: CloudKitSyncGate.Operation = { force in
            started.continuation.yield(force)
            if force {
                if fails { throw ShapeBFixtureError.rejected }
                return trailing
            }
            for await _ in release.stream { return initial }
            return initial
        }
        var starts = started.stream.makeAsyncIterator()
        let first = Task { await gate.request(operation) }
        #expect(await starts.next() == false)
        let queued = [false, true, false].map { force in
            Task { await gate.request(forceUploadAll: force, operation) }
        }
        let deadline = ContinuousClock.now.advanced(by: .seconds(2))
        while await gate.queuedRequestCount < queued.count && ContinuousClock.now < deadline {
            await Task.yield()
        }
        #expect(await gate.queuedRequestCount == queued.count)
        release.continuation.yield()
        release.continuation.finish()
        #expect(try await first.value.get() == initial)
        for task in queued {
            let outcome = await task.value
            if fails {
                #expect(throws: ShapeBFixtureError.rejected) { try outcome.get() }
            } else {
                #expect(try outcome.get() == trailing)
            }
        }
        started.continuation.finish()
        #expect(await starts.next() == true)
        #expect(await starts.next() == nil)
    }

    @Test func trustedDirectoryRetriesFailureAndPublishesOnceUntilForced() async throws {
        let transport = ShapeBTestTransport(rejectFirstPublication: true)
        let directory = TrustedDeviceDirectory()
        let local = try fixtureIdentity(.iPhone).descriptor()
        let remote = try fixtureIdentity(.watch).descriptor()
        await #expect(throws: ShapeBFixtureError.rejected) {
            try await directory.publishSelfIfNeeded(local, via: transport)
        }
        #expect(try await directory.publishSelfIfNeeded(local, via: transport))
        #expect(try await !directory.publishSelfIfNeeded(local, via: transport))
        #expect(try await directory.publishSelfIfNeeded(local, force: true, via: transport))
        try transport.publishTrustedDevice(remote)
        #expect(try await directory.discoverRemoteDevices(excluding: local.deviceID, via: transport) == [remote])
    }

    @MainActor
    @Test func disabledSyncSkipsSilentlyAndNeverUsesTheOfflineTransportImplicitly() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let transport = ShapeBTestTransport()
        let selector = RelayTransportSelector(isCloudKitEnabled: false, testingTransport: transport)
        let status = StatusFeed()
        let sync = SyncService(
            vault: fixture.vault, identity: fixtureIdentity(.mac), trustedDirectory: TrustedDeviceDirectory(),
            transportSelector: selector, status: status
        )
        #expect(selector.activeTransport() == nil)
        #expect(selector.cloudKitTransport == nil)
        #expect(try await sync.request(.userInitiated).skippedBecauseDisabled)
        #expect(sync.phase == .idle)
        #expect(status.current == nil)
        #expect(try transport.fetchTrustedDevices().isEmpty)

        selector.isCloudKitEnabled = true
        let outcome = try await sync.request(.userInitiated)
        #expect(!outcome.skippedBecauseDisabled)
        #expect(outcome.publishedSelf)
        #expect(status.current?.kind == .success)
        status.post(.info, "https://example.com/drop#k=secret-fragment")
        #expect(status.current?.text.contains("secret-fragment") == false)
        #expect(status.current?.text.contains("#k=") == false)
    }

    @MainActor
    @Test func vaultSessionReauthenticatesOnlyWhenPolicyRequiresIt() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let standard = try fixture.vault.putRecord(title: "Shared", envKey: "FIRST", secret: "standard fixture")
        let strict = try fixture.vault.putRecord(
            title: "Shared", envKey: "SECOND", secret: "strict fixture", policy: .init(authLevel: .strict)
        )
        let oneTime = try fixture.vault.putRecord(
            title: "One-time", secret: "one-time fixture", policy: .init(oneTime: true)
        )
        let authenticator = ShapeBAuthenticator()
        let clipboard = ShapeBClipboard()
        let session = VaultSession(vault: fixture.vault, authenticator: authenticator, clipboard: clipboard)
        try await session.unlock(reason: "Open")
        #expect(await authenticator.callCount == 1)
        try await session.copy(id: standard.id)
        #expect(clipboard.value == "standard fixture")
        #expect(session.lastCopiedRecordID == standard.id)
        #expect(try await session.reveal(id: standard.id) == "standard fixture")
        #expect(await authenticator.callCount == 1)
        try await session.copy(id: strict.id)
        #expect(clipboard.value == "strict fixture")
        #expect(await authenticator.callCount == 2)
        #expect(try await session.reveal(id: oneTime.id) == "one-time fixture")
        #expect(await authenticator.callCount == 3)
        #expect(try fixture.vault.get(id: oneTime.id) == nil)

        session.lock()
        #expect(clipboard.value == nil)
        #expect(clipboard.clearCount == 1)
        #expect(session.lastCopiedRecordID == nil)
        #expect(try await session.reveal(id: standard.id) == "standard fixture")
        #expect(await authenticator.callCount == 4)
        #expect(session.lockState == .locked)
    }

    @MainActor
    @Test func vaultSessionUnlockFailureResetsStateAndAllowsRetry() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let authenticator = ShapeBAuthenticator(method: .cachedSession)
        let session = VaultSession(vault: fixture.vault, authenticator: authenticator, clipboard: ShapeBClipboard())
        await authenticator.rejectNext()
        await #expect(throws: ShapeBFixtureError.rejected) {
            try await session.unlock(reason: "Open")
        }
        #expect(session.lockState == .locked)
        await #expect(throws: VaultSessionError.freshAuthenticationRequired) {
            try await session.unlock(reason: "Open")
        }
        #expect(session.lockState == .locked)
        await authenticator.setMethod(.localBiometrics)
        try await session.unlock(reason: "Retry")
        #expect(session.isUnlocked)
        #expect(session.loadState == .loaded)
    }

    @MainActor
    @Test func lateRemoteUnlockCannotUndoLockOrReplaceLocalUnlock() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let clipboard = ShapeBClipboard()
        let session = VaultSession(vault: fixture.vault, authenticator: ShapeBAuthenticator(), clipboard: clipboard)
        var transitions: [Bool] = []
        session.onLockStateChanged = { transitions.append($0) }

        for localUnlockWins in [false, true] {
            let started = AsyncStream<Void>.makeStream()
            let release = AsyncStream<Void>.makeStream()
            let remote = Task {
                try await session.unlockRemotely {
                    started.continuation.yield()
                    for await _ in release.stream { break }
                    return .approved(method: .remoteIOSDeviceKey, cacheEligible: false, grantedAt: fixtureDate, deviceName: "iPhone")
                }
            }
            for await _ in started.stream { break }
            #expect(session.lockState == .unlocking)
            if localUnlockWins {
                try await session.unlock(reason: "Local")
            } else {
                session.lock()
            }
            let winningState = session.lockState
            let generation = session.lockGeneration
            release.continuation.yield()
            release.continuation.finish()
            await #expect(throws: VaultSessionError.superseded) { try await remote.value }
            #expect(session.lockState == winningState)
            #expect(session.lockGeneration == generation)
        }
        #expect(transitions == [false, true])
        #expect(clipboard.clearCount == 1)
    }

    @MainActor
    @Test func vaultSessionSavePreservesExpiryAndReloadReportsAStoreError() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let expiration = fixtureDate.addingTimeInterval(600)
        let record = try fixture.vault.putRecord(
            title: "Initial title", envKey: "EDIT_ITEM", secret: "edited fixture", notes: "Fixture note",
            policy: .init(expiresAt: expiration)
        )
        let session = VaultSession(
            vault: fixture.vault, authenticator: ShapeBAuthenticator(), clipboard: ShapeBClipboard(), now: { fixtureDate }
        )
        try await session.unlock(reason: "Open")
        var draft = SecretDraft(record: record)
        draft.title = "Edited title"
        let saved = try session.save(draft, preservingID: record.id)
        #expect(saved.id == record.id)
        #expect(saved.envKey == record.envKey)
        #expect(saved.notes == record.notes)
        #expect(saved.policy.expiresAt == expiration)
        #expect(try fixture.vault.get(id: record.id) == "edited fixture")
        #expect(session.loadState == .loaded)
        session.query = VaultRecordQuery(text: "edited")
        #expect(session.visibleRecords.map(\.id) == [record.id])

        try Data("broken fixture".utf8).write(to: fixture.vault.vaultURL)
        session.reload()
        guard case .failed(let message) = session.loadState else {
            Issue.record("A malformed vault must enter the failed load state.")
            return
        }
        #expect(!message.isEmpty)
        #expect(session.records == [saved])
    }

    @MainActor
    @Test(arguments: [true, false])
    func watchRelayFailureKeepsTheCardWhetherTheCompanionQueuesItOrNot(accepted: Bool) async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let watch = fixtureIdentity(.watch)
        let transport = ShapeBTestTransport(rejectCommit: true)
        let companion = ShapeBCompanion(accepted: accepted)
        let status = StatusFeed()
        let authenticator = ShapeBAuthenticator()
        let inbox = ApprovalInbox(
            vault: fixture.vault, identity: watch, authenticator: authenticator,
            trustedDirectory: TrustedDeviceDirectory(),
            transportSelector: RelayTransportSelector(testingTransport: transport),
            settings: { .init() }, companion: companion, status: status, now: { fixtureDate }
        )
        let request = ApprovalRequest(keys: ["KEY"], requesterDeviceID: UUID(), createdAt: fixtureDate)
        let envelope = ApprovalRelayEnvelope(request: request, challengeNonce: Data([9]))
        inbox.receive([try ApprovalRelayCodec.encode(envelope)])
        await inbox.respond(id: request.id, action: .approve)
        inbox.receive([])
        let item = try #require(inbox.items.first)
        #expect(item.id == request.id)
        switch item.submissionState {
        case .waitingRelay: #expect(accepted)
        case .failed(let reason):
            #expect(!accepted)
            #expect(!reason.isEmpty)
        default: Issue.record("The undelivered response left an invalid inbox state.")
        }
        #expect(status.current == nil)
        #expect(await authenticator.callCount == 1)
        let sent = try #require(companion.sent.first)
        guard case let .approvalResponse(requestID, responseData, needsRelay) = sent else {
            Issue.record("Expected a signed approval response for iPhone relay.")
            return
        }
        #expect(requestID == request.id)
        #expect(needsRelay)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let response = try decoder.decode(SignedRemoteApprovalResponse.self, from: responseData)
        #expect(response.deviceClass == .watch)
        #expect(try RemoteApprovalVerifier.verify(
            response: response, expectedRequest: request, expectedChallengeNonce: envelope.challengeNonce,
            pairedDevice: watch.descriptor(), requireCanonicalDigest: true, now: fixtureDate
        ).isApproved)
        #expect(try transport.fetchApprovalResponse(requestID: request.id) == nil)
    }

    @MainActor
    @Test func watchCardSettlesOnlyAfterItsPairedIPhoneCommitsAndAcknowledges() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let mac = fixtureIdentity(.mac)
        let watch = fixtureIdentity(.watch)
        let watchLink = ShapeBCompanion(accepted: true)
        let phoneLink = ShapeBCompanion(accepted: true)
        let watchCore = AppCore(
            vault: fixture.vault, identity: watch, authenticator: ShapeBAuthenticator(), clipboard: ShapeBClipboard(),
            settingsStore: ShapeBSettingsStore(),
            transportSelector: RelayTransportSelector(testingTransport: ShapeBTestTransport(rejectCommit: true)),
            companion: watchLink
        )
        let cloud = InMemoryCloudKitTransport()
        try cloud.publishTrustedDevice(watch.descriptor())
        let phoneCore = AppCore(
            vault: fixture.vault, identity: fixtureIdentity(.iPhone), authenticator: ShapeBAuthenticator(),
            clipboard: ShapeBClipboard(), settingsStore: ShapeBSettingsStore(),
            transportSelector: RelayTransportSelector(testingTransport: cloud), companion: phoneLink
        )
        let request = ApprovalRequest(keys: ["KEY"], requesterDeviceID: mac.id)
        let envelope = ApprovalRelayEnvelope(request: request, challengeNonce: Data(repeating: 2, count: 32))
        let raw = try ApprovalRelayCodec.encode(envelope)
        try cloud.publishApprovalRequest(raw, requestID: request.id)
        watchCore.inbox.receive([raw])
        await watchCore.inbox.respond(id: request.id, action: .approve)
        #expect(watchCore.inbox.items.first?.submissionState == .waitingRelay)
        #expect(watchCore.status.current == nil)
        #expect(try cloud.fetchApprovalResponse(requestID: request.id) == nil)

        let relayed = try #require(watchLink.sent.first)
        phoneLink.deliver(relayed)
        phoneLink.finishIncoming()
        await phoneCore.listenToCompanion()
        let committed = try #require(try cloud.fetchApprovalResponse(requestID: request.id))
        let acknowledgement = try #require(phoneLink.sent.first)
        #expect(acknowledgement == .approvalResponse(requestID: request.id, responseData: committed.data, needsRelay: false))
        #expect(watchCore.inbox.items.count == 1)

        watchLink.deliver(acknowledgement)
        watchLink.finishIncoming()
        await watchCore.listenToCompanion()
        #expect(watchCore.inbox.items.isEmpty)
        #expect(watchCore.status.current?.kind == .success)
    }

    @Test func approvalPresentationUsesVerifiedDeviceNamesAndBothEndsOfWatchPolicy() throws {
        let requester = try fixtureIdentity(.mac).descriptor()
        let request = ApprovalRequest(
            keys: ["KEY"], action: "create_sealed_drop", domain: "example.com",
            requesterDeviceID: requester.deviceID, allowWatchHighRiskApprovals: true
        )
        let known = ApprovalPresentation(request: request, trustedDevices: [requester])
        let unknown = ApprovalPresentation(request: request)
        #expect(known.requesterLabel == requester.deviceName)
        #expect(unknown.requesterLabel == "Mac (\(requester.deviceID.uuidString.prefix(8)))")
        #expect(known.actionTitle == ApprovalActionKind.createSealedDrop.displayTitle)
        #expect(known.systemImage == ApprovalActionKind.createSealedDrop.systemImage)
        #expect(known.targetSummary == "example.com · KEY")
        #expect(!known.allowsSessionApproval)
        #expect(known.blockReason(deviceClass: .watch, settings: .init()) != nil)
        #expect(known.approvableOn(deviceClass: .watch, settings: .init(allowWatchHighRiskApprovals: true)))
        let withoutRequesterOptIn = ApprovalPresentation(request: ApprovalRequest(keys: [], action: "sealed_drop"))
        #expect(!withoutRequesterOptIn.approvableOn(
            deviceClass: .watch, settings: .init(allowWatchHighRiskApprovals: true)
        ))
    }

    @Test func companionMessagesRoundTripAndAcceptLegacyDictionaryKeys() throws {
        let descriptor = try fixtureIdentity(.watch).descriptor()
        let id = UUID()
        let response = Data([1, 2, 3])
        let sync = CompanionMessage.syncState(pendingEnvelopes: [Data([5])], cloudKitEnabled: true, vaultSyncTimestamp: 25)
        let messages: [CompanionMessage] = [
            sync, .registerDevice(descriptor), .approvalResponse(requestID: id, responseData: response, needsRelay: true),
            .requestSync
        ]
        for message in messages {
            #expect(CompanionMessage.fromDictionary(message.toDictionary()) == message)
            #expect(try JSONDecoder().decode(CompanionMessage.self, from: JSONEncoder().encode(message)) == message)
        }
        #expect(CompanionMessage.fromDictionary([
            "pending_envelopes": [Data([5])], "cloudkit_enabled": true, "vaultSyncTimestamp": 25.0
        ]) == sync)
        let legacyRegister = try #require(CompanionMessage.fromDictionary([
            "watch_device_id": descriptor.deviceID.uuidString,
            "watch_device_name": descriptor.deviceName,
            "watch_public_key_b64": descriptor.publicKeyX963.base64EncodedString()
        ]))
        guard case .registerDevice(let legacyDevice) = legacyRegister else {
            Issue.record("Expected the legacy Watch registration to decode.")
            return
        }
        #expect(legacyDevice.deviceID == descriptor.deviceID)
        #expect(legacyDevice.deviceName == descriptor.deviceName)
        #expect(legacyDevice.publicKeyX963 == descriptor.publicKeyX963)
        #expect(CompanionMessage.fromDictionary([
            "request_id": id.uuidString, "response_b64": response.base64EncodedString(), "needs_relay": true
        ]) == messages[2])
        #expect(CompanionMessage.fromDictionary([
            "type": "watch_approval_response", "requestID": id.uuidString, "responseData": response, "needsRelay": true
        ]) == messages[2])
        #expect(CompanionMessage.fromDictionary(["type": "watch_request_sync"]) == .requestSync)
        var unsupported = CompanionMessage.requestSync.toDictionary()
        unsupported["version"] = 999
        #expect(CompanionMessage.fromDictionary(unsupported) == nil)
    }

    @MainActor
    @Test func manualPairingOnlyPublishesAfterExplicitBilateralConfirmation() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let transport = ShapeBTestTransport()
        let local = fixtureIdentity(.mac)
        let peer = try fixtureIdentity(.iPhone).descriptor()
        let core = AppCore(
            vault: fixture.vault, identity: local, authenticator: ShapeBAuthenticator(), clipboard: ShapeBClipboard(),
            settingsStore: ShapeBSettingsStore(), transportSelector: RelayTransportSelector(testingTransport: transport)
        )
        let pairingID = UUID()
        let expected = try PairingHandshakeSAS.compute(
            macPublicKey: local.signer.publicKeyX963(), iosPublicKey: peer.publicKeyX963, pairingID: pairingID
        )
        let declined = try await core.registerManualPeer(peer, pairingID: pairingID) { code in
            #expect(code == expected)
            return false
        }
        #expect(!declined)
        #expect(try transport.fetchTrustedDevices().isEmpty)
        let confirmed = try await core.registerManualPeer(peer, pairingID: pairingID) { code in
            #expect(code == expected)
            return true
        }
        #expect(confirmed)
        #expect(try transport.fetchTrustedDevices() == [peer])
    }

    @MainActor
    @Test func approvalInboxUsesDedicatedLocalApprovalAuthenticator() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let transport = ShapeBTestTransport()
        let mac = fixtureIdentity(.mac)
        let iPhone = fixtureIdentity(.iPhone)
        let vaultAuth = ShapeBAuthenticator(method: .remoteIOSDeviceKey)
        let localApprovalAuth = ShapeBAuthenticator(method: .localBiometrics)

        let core = AppCore(
            vault: fixture.vault,
            identity: mac,
            authenticator: vaultAuth,
            approvalAuthenticator: localApprovalAuth,
            clipboard: ShapeBClipboard(),
            settingsStore: ShapeBSettingsStore(),
            transportSelector: RelayTransportSelector(testingTransport: transport)
        )

        let request = ApprovalRequest.proxyAuth(
            domain: "example.com",
            reason: "로그인 대리 승인",
            requesterDeviceID: iPhone.id,
            callerProcess: "KCSecretIOS"
        )
        let envelope = ApprovalRelayEnvelope(request: request, challengeNonce: Data(repeating: 0x22, count: 32))
        try transport.publishApprovalRequest(try ApprovalRelayCodec.encode(envelope), requestID: request.id)

        try await core.inbox.refresh()
        #expect(core.inbox.items.count == 1)

        await core.inbox.respond(id: request.id, action: .approve)
        #expect(core.inbox.items.isEmpty)
        #expect(try transport.fetchApprovalResponse(requestID: request.id) != nil)
        #expect(await localApprovalAuth.callCount == 1)
        #expect(await vaultAuth.callCount == 0)
    }

    @MainActor
    @Test func overlappingInboxRefreshesCoalesceAndNeverDiscardFetchedRequest() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let startedFirstFetch = AsyncStream<Void>.makeStream()
        let releaseFirstFetch = DispatchSemaphore(value: 0)
        let transport = ShapeBTestTransport(beforePendingFetch: { attempt in
            if attempt == 1 {
                startedFirstFetch.continuation.yield(())
                _ = releaseFirstFetch.wait(timeout: .now() + 5)
            }
        })
        let core = AppCore(
            vault: fixture.vault,
            identity: fixtureIdentity(.iPhone),
            authenticator: ShapeBAuthenticator(),
            clipboard: ShapeBClipboard(),
            settingsStore: ShapeBSettingsStore(),
            transportSelector: RelayTransportSelector(testingTransport: transport)
        )
        let request = ApprovalRequest(keys: ["GEMINI_API_KEY"], action: "issue_lease", requesterDeviceID: UUID())
        let envelope = ApprovalRelayEnvelope(request: request, challengeNonce: Data(repeating: 0x33, count: 32))
        try transport.publishApprovalRequest(try ApprovalRelayCodec.encode(envelope), requestID: request.id)

        let first = Task { try await core.inbox.refresh() }
        var started = startedFirstFetch.stream.makeAsyncIterator()
        _ = await started.next()
        #expect(core.inbox.isRefreshing)

        let second = Task { try await core.inbox.refresh() }
        try await Task.sleep(for: .milliseconds(50))
        releaseFirstFetch.signal()

        try await first.value
        try await second.value

        #expect(core.inbox.items.map(\.id) == [request.id])
        #expect(!core.inbox.isRefreshing)
        #expect(core.inbox.lastRefreshedAt != nil)
        #expect(core.inbox.lastRefreshError == nil)
        #expect(transport.pendingFetchCount == 1)
    }

    @MainActor
    @Test func inboxRefreshDeliversPendingApprovalsEvenWhenDeviceDiscoveryFails() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let transport = ShapeBTestTransport(failTrustedDeviceFetch: true)
        let core = AppCore(
            vault: fixture.vault,
            identity: fixtureIdentity(.iPhone),
            authenticator: ShapeBAuthenticator(),
            clipboard: ShapeBClipboard(),
            settingsStore: ShapeBSettingsStore(),
            transportSelector: RelayTransportSelector(testingTransport: transport)
        )
        let request = ApprovalRequest(keys: ["GEMINI_API_KEY"], action: "issue_lease", requesterDeviceID: UUID())
        let envelope = ApprovalRelayEnvelope(request: request, challengeNonce: Data(repeating: 0x44, count: 32))
        try transport.publishApprovalRequest(try ApprovalRelayCodec.encode(envelope), requestID: request.id)

        try await core.inbox.refresh()

        #expect(core.inbox.items.map(\.id) == [request.id])
        #expect(!core.inbox.isRefreshing)
        #expect(core.inbox.lastRefreshedAt != nil)
        #expect(core.inbox.lastRefreshError == nil)
    }

    @MainActor
    @Test func inboxRefreshRecordsAndClearsRefreshErrorStateAndSupportsTrailingRefresh() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let startedSecondFetch = AsyncStream<Void>.makeStream()
        let releaseSecondFetch = DispatchSemaphore(value: 0)
        let transport = ShapeBTestTransport(
            failFirstPendingFetch: true,
            beforePendingFetch: { attempt in
                if attempt == 2 {
                    startedSecondFetch.continuation.yield(())
                    _ = releaseSecondFetch.wait(timeout: .now() + 5)
                }
            }
        )
        let core = AppCore(
            vault: fixture.vault,
            identity: fixtureIdentity(.iPhone),
            authenticator: ShapeBAuthenticator(),
            clipboard: ShapeBClipboard(),
            settingsStore: ShapeBSettingsStore(),
            transportSelector: RelayTransportSelector(testingTransport: transport)
        )

        do {
            try await core.inbox.refresh()
            Issue.record("Expected first pending fetch to throw")
        } catch ShapeBFixtureError.rejected {
            // Expected failure
        }
        #expect(!core.inbox.isRefreshing)
        #expect(core.inbox.lastRefreshedAt == nil)
        #expect(core.inbox.lastRefreshError != nil)

        // Start fetch #2, then publish a new request and trigger forceTrailing: true so it runs one follow-up pass.
        let second = Task { try await core.inbox.refresh() }
        var started = startedSecondFetch.stream.makeAsyncIterator()
        _ = await started.next()

        let request = ApprovalRequest(keys: ["GEMINI_API_KEY"], action: "issue_lease", requesterDeviceID: UUID())
        let envelope = ApprovalRelayEnvelope(request: request, challengeNonce: Data(repeating: 0x55, count: 32))
        try transport.publishApprovalRequest(try ApprovalRelayCodec.encode(envelope), requestID: request.id)
        let trailing = Task { try await core.inbox.refresh(forceTrailing: true) }
        try await Task.sleep(for: .milliseconds(30))
        releaseSecondFetch.signal()

        try await second.value
        try await trailing.value

        #expect(core.inbox.items.map(\.id) == [request.id])
        #expect(!core.inbox.isRefreshing)
        #expect(core.inbox.lastRefreshedAt != nil)
        #expect(core.inbox.lastRefreshError == nil)
        #expect(transport.pendingFetchCount == 3)
    }

    @Test func pushApprovalActionCatalogEnforcesPolicyPerRequestKind() {
        let standardRun = ApprovalPresentation(
            request: ApprovalRequest(keys: ["API_KEY"], action: "run", requiredAuthLevel: .standard)
        )
        #expect(
            PushApprovalActionID.availableActions(
                for: standardRun, deviceClass: .iPhone, settings: DeviceSettings()
            ) == [.approve, .approveSession, .deny]
        )

        let strictLease = ApprovalPresentation(
            request: ApprovalRequest(keys: ["API_KEY"], action: "issue_lease", requiredAuthLevel: .strict)
        )
        #expect(
            PushApprovalActionID.availableActions(
                for: strictLease, deviceClass: .iPhone, settings: DeviceSettings()
            ) == [.approve, .deny]
        )

        let secretEntry = ApprovalPresentation(
            request: ApprovalRequest(keys: ["NEW_KEY"], action: "request_secret_entry", requiredAuthLevel: .strict)
        )
        #expect(
            PushApprovalActionID.availableActions(
                for: secretEntry, deviceClass: .iPhone, settings: DeviceSettings()
            ) == [.openApp, .deny]
        )

        let blockedUnlock = ApprovalPresentation(
            request: ApprovalRequest(keys: [], action: "unlock_mac_vault", allowRemoteUnlock: true)
        )
        #expect(
            PushApprovalActionID.availableActions(
                for: blockedUnlock, deviceClass: .iPhone, settings: DeviceSettings(allowRemoteIOSUnlock: false)
            ) == [.openApp, .deny]
        )
    }

    @MainActor
    @Test func pushLongTapApprovalProducesVerifiedSignedResponseWithoutUnlockingVault() async throws {
        let fixture = try ShapeBVaultFixture()
        defer { fixture.clean() }
        let transport = ShapeBTestTransport()
        let iPhone = fixtureIdentity(.iPhone)
        let auth = ShapeBAuthenticator(method: .localBiometrics)
        let inbox = ApprovalInbox(
            vault: fixture.vault,
            identity: iPhone,
            authenticator: auth,
            trustedDirectory: TrustedDeviceDirectory(),
            transportSelector: RelayTransportSelector(testingTransport: transport),
            settings: { DeviceSettings() },
            status: StatusFeed()
        )
        let nonce = Data(repeating: 0x7A, count: 32)
        let request = ApprovalRequest(
            keys: ["GEMINI_API_KEY"],
            action: "issue_lease",
            requiredAuthLevel: .strict,
            requesterDeviceID: UUID()
        )
        let envelope = ApprovalRelayEnvelope(request: request, challengeNonce: nonce)
        try transport.publishApprovalRequest(try ApprovalRelayCodec.encode(envelope), requestID: request.id)

        try await inbox.refresh(forceTrailing: true)
        #expect(inbox.items.count == 1)
        let item = try #require(inbox.items.first)
        let actions = PushApprovalActionID.availableActions(
            for: item.presentation, deviceClass: .iPhone, settings: DeviceSettings()
        )
        #expect(actions == [.approve, .deny])

        let remoteAction = try #require(PushApprovalActionID.approve.remoteAction)
        await inbox.respond(id: item.id, action: remoteAction)

        #expect(inbox.items.isEmpty)
        #expect(await auth.callCount == 1)
        let rawResponse = try #require(try transport.fetchApprovalResponse(requestID: request.id)?.data)
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let signed = try decoder.decode(SignedRemoteApprovalResponse.self, from: rawResponse)
        #expect(signed.requestID == request.id)
        #expect(signed.deviceID == iPhone.id)
        #expect(signed.action == .approve)
        let decision = try RemoteApprovalVerifier.verify(
            response: signed,
            expectedRequest: request,
            expectedChallengeNonce: nonce,
            pairedDevice: try iPhone.descriptor(),
            requireCanonicalDigest: true
        )
        guard case .approved(method: .remoteIOSDeviceKey, _, _, _) = decision else {
            Issue.record("Expected verified remoteIOSDeviceKey approval, got \(decision)")
            return
        }
    }

    @Test(arguments: [false, true])
    func hybridAsyncCancellationDismissesThePendingRequest(duringPublish: Bool) async throws {
        let dispatched = AsyncStream<UUID>.makeStream()
        let dismissed = AsyncStream<UUID>.makeStream()
        let releasePublication = DispatchSemaphore(value: 0)
        let request = ApprovalRequest(keys: [], action: "proxy_auth")
        let transport = ShapeBTestTransport(beforePublication: {
            if duringPublish {
                dispatched.continuation.yield(request.id)
                _ = releasePublication.wait(timeout: .now() + 5)
            }
        })
        let peer = try fixtureIdentity(.iPhone).descriptor()
        let orchestrator = HybridApprovalOrchestrator(
            pairedDevices: { [peer] }, cloudKitRelay: transport,
            swiftailDispatcher: { dispatched.continuation.yield($0.request.id) },
            swiftailDismisser: { id, _, _ in dismissed.continuation.yield(id) },
            pollInterval: 10
        )
        let waiter = Task { try await orchestrator.requestApprovalAsync(request) }
        var dispatchEvents = dispatched.stream.makeAsyncIterator()
        #expect(await dispatchEvents.next() == request.id)
        #expect(try transport.fetchPendingApprovalRequests(since: nil).count == (duringPublish ? 0 : 1))
        waiter.cancel()
        releasePublication.signal()
        await #expect(throws: CancellationError.self) { try await waiter.value }
        #expect(orchestrator.arbiter.currentDecision(for: request.id)?.decision == .timedOut)
        #expect(try transport.fetchPendingApprovalRequests(since: nil).isEmpty)
        dismissed.continuation.finish()
        var dismissalEvents = dismissed.stream.makeAsyncIterator()
        #expect(await dismissalEvents.next() == request.id)
        #expect(await dismissalEvents.next() == nil)
        dispatched.continuation.finish()
        #expect(await dispatchEvents.next() == nil)
    }

    @MainActor
    @Test func proxyAuthCancellationPropagatesWithoutOverwritingTheNextRequest() async throws {
        let started = AsyncStream<ApprovalRequest>.makeStream()
        let client = ProxyAuthClient(identity: fixtureIdentity(.mac)) { request in
            started.continuation.yield(request)
            if request.reason == "first" {
                try await Task.sleep(for: .seconds(10))
            }
            return .approved(method: .remoteIOSDeviceKey, cacheEligible: false, grantedAt: fixtureDate, deviceName: "iPhone")
        }
        var iterator = started.stream.makeAsyncIterator()
        let first = Task { await client.request(domain: "Mac", reason: "first", callerProcess: "Fixture") }
        let firstRequest = try #require(await iterator.next())
        #expect(client.state == .waiting(requestID: firstRequest.id))
        client.cancel()
        #expect(client.state == .idle)
        #expect(await client.request(domain: "Mac", reason: "second", callerProcess: "Fixture") == .approved(deviceName: "iPhone"))
        #expect(await first.value == .idle)
        #expect(client.state == .approved(deviceName: "iPhone"))
        started.continuation.finish()
    }
}

private let fixtureDate = Date(timeIntervalSince1970: 1_765_000_000)

private struct LegacyEnvelope: Codable {
    let request: ApprovalRequest
    let challengeNonce: Data
}

private struct ShapeBVaultFixture {
    let directory: URL
    let vault: EncryptedVaultStore

    init() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        vault = EncryptedVaultStore(
            vaultURL: directory.appendingPathComponent("vault.v2.json"), keyringStore: InMemoryMasterKeyringStore(),
            now: { fixtureDate }
        )
    }

    func clean() {
        try? FileManager.default.removeItem(at: directory)
    }
}

private func fixtureIdentity(_ deviceClass: AppleDeviceClass) -> DeviceIdentity {
    DeviceIdentity(id: UUID(), name: "Fixture \(deviceClass.rawValue)", deviceClass: deviceClass, signer: SoftwareDeviceKeyProvider())
}

private actor ShapeBAuthenticator: UserPresenceAuthenticator {
    private var method: ApprovalAuthMethod
    private(set) var callCount = 0
    private var rejectsNext = false

    init(method: ApprovalAuthMethod = .localBiometrics) {
        self.method = method
    }

    func setMethod(_ method: ApprovalAuthMethod) {
        self.method = method
    }

    func rejectNext() {
        rejectsNext = true
    }

    func authenticate(reason: String) async throws -> ApprovalAuthMethod {
        callCount += 1
        if rejectsNext {
            rejectsNext = false
            throw ShapeBFixtureError.rejected
        }
        return method
    }
}

private final class ShapeBClipboard: SecretClipboard, @unchecked Sendable {
    private let lock = NSLock()
    private var copiedValue: String?
    private var clears = 0

    var value: String? { lock.withLock { copiedValue } }
    var clearCount: Int { lock.withLock { clears } }

    func copy(_ secret: String, clearAfterSeconds: Int) {
        lock.withLock { copiedValue = secret }
    }

    func clear() {
        lock.withLock {
            copiedValue = nil
            clears += 1
        }
    }
}

private final class ShapeBCompanion: CompanionLink, @unchecked Sendable {
    let incoming: AsyncStream<CompanionMessage>
    private let continuation: AsyncStream<CompanionMessage>.Continuation
    private let accepted: Bool
    private let lock = NSLock()
    private var messages: [CompanionMessage] = []

    init(accepted: Bool) {
        self.accepted = accepted
        let (stream, continuation) = AsyncStream<CompanionMessage>.makeStream()
        incoming = stream
        self.continuation = continuation
    }

    func deliver(_ message: CompanionMessage) { continuation.yield(message) }
    func finishIncoming() { continuation.finish() }

    var sent: [CompanionMessage] { lock.withLock { messages } }

    func send(_ message: CompanionMessage) -> Bool {
        lock.withLock { messages.append(message) }
        return accepted
    }
}

private final class ShapeBSettingsStore: DeviceSettingsStore, @unchecked Sendable {
    private let lock = NSLock()
    private var settings = DeviceSettings()

    func load() -> DeviceSettings { lock.withLock { settings } }
    func save(_ settings: DeviceSettings) { lock.withLock { self.settings = settings } }
}

private enum ShapeBFixtureError: Error, Equatable {
    case rejected
}

private final class ShapeBTestTransport: CloudKitApprovalRelayTransport, @unchecked Sendable {
    private let relay = InMemoryCloudKitTransport()
    private let lock = NSLock()
    private let rejectCommit: Bool
    private var rejectFirstPublication: Bool
    private var failFirstPendingFetch: Bool
    private let failTrustedDeviceFetch: Bool
    private let beforePublication: @Sendable () -> Void
    private let beforePendingFetch: @Sendable (Int) -> Void
    private var pendingFetches = 0

    var pendingFetchCount: Int { lock.withLock { pendingFetches } }

    init(
        rejectCommit: Bool = false,
        rejectFirstPublication: Bool = false,
        failFirstPendingFetch: Bool = false,
        failTrustedDeviceFetch: Bool = false,
        beforePublication: @escaping @Sendable () -> Void = {},
        beforePendingFetch: @escaping @Sendable (Int) -> Void = { _ in }
    ) {
        self.rejectCommit = rejectCommit
        self.rejectFirstPublication = rejectFirstPublication
        self.failFirstPendingFetch = failFirstPendingFetch
        self.failTrustedDeviceFetch = failTrustedDeviceFetch
        self.beforePublication = beforePublication
        self.beforePendingFetch = beforePendingFetch
    }

    func uploadEncryptedBlobs(_ blobs: [UUID: Data]) throws { try relay.uploadEncryptedBlobs(blobs) }
    func fetchEncryptedBlobs(since: Date?) throws -> [Data] { try relay.fetchEncryptedBlobs(since: since) }
    func publishApprovalRequest(_ payloadData: Data, requestID: UUID) throws {
        beforePublication()
        try relay.publishApprovalRequest(payloadData, requestID: requestID)
    }
    func fetchPendingApprovalRequests(since: Date?) throws -> [Data] {
        let (attempt, shouldFail) = lock.withLock {
            pendingFetches += 1
            let fail = failFirstPendingFetch
            failFirstPendingFetch = false
            return (pendingFetches, fail)
        }
        beforePendingFetch(attempt)
        if shouldFail { throw ShapeBFixtureError.rejected }
        return try relay.fetchPendingApprovalRequests(since: since)
    }
    func commitApprovalResponseCAS(requestID: UUID, responseData: Data, expectedChangeTag: String?) throws -> String {
        if rejectCommit { throw ShapeBFixtureError.rejected }
        return try relay.commitApprovalResponseCAS(
            requestID: requestID, responseData: responseData, expectedChangeTag: expectedChangeTag
        )
    }
    func fetchApprovalResponse(requestID: UUID) throws -> (data: Data, changeTag: String)? {
        try relay.fetchApprovalResponse(requestID: requestID)
    }
    func dismissApprovalRequest(requestID: UUID) throws { try relay.dismissApprovalRequest(requestID: requestID) }
    func registerSilentSubscriptions() throws { try relay.registerSilentSubscriptions() }

    func publishTrustedDevice(_ descriptor: DeviceKeyDescriptor) throws {
        let reject = lock.withLock {
            let reject = rejectFirstPublication
            rejectFirstPublication = false
            return reject
        }
        if reject { throw ShapeBFixtureError.rejected }
        try relay.publishTrustedDevice(descriptor)
    }

    func fetchTrustedDevices() throws -> [DeviceKeyDescriptor] {
        if failTrustedDeviceFetch { throw ShapeBFixtureError.rejected }
        return try relay.fetchTrustedDevices()
    }

    func deleteTrustedDevice(deviceID: UUID) throws { try relay.deleteTrustedDevice(deviceID: deviceID) }
}
