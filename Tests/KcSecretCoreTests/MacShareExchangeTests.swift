import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import Network
import Testing

@Suite("Sharing a Mac connection with another device")
struct MacShareExchangeTests {
    private let mac = RemoteHostProfile(
        name: "Studio Mac",
        host: "100.112.88.120",
        username: "owner",
        vaultKeyName: "MAC_PASSWORD",
        pairedDeviceID: UUID(),
        lastConnectedAt: Date(timeIntervalSince1970: 1_000)
    )

    private func makeInvite(port: UInt16 = 1, expiresIn: TimeInterval = 60)
        -> (MacShareInvite, Curve25519.KeyAgreement.PrivateKey) {
        let key = E2EEChannelCrypto.generateKeyPair()
        let invite = MacShareInvite(
            macName: mac.name,
            sharerName: "iPhone",
            sharerKey: key.publicKey.rawRepresentation,
            hosts: ["127.0.0.1"],
            port: port,
            expiresAt: Date().addingTimeInterval(expiresIn)
        )
        return (invite, key)
    }

    private func makeRegistry() -> RemoteHostRegistry {
        RemoteHostRegistry(
            storageURL: FileManager.default.temporaryDirectory.appendingPathComponent("hosts-\(UUID().uuidString).json"),
            credentialStore: InMemoryRemoteCredentialStore()
        )
    }

    @Test("Share links round-trip and are never mistaken for Mac pairing invites")
    func codecSeparatesShareAndPairLinks() throws {
        let (invite, _) = makeInvite(port: 50_000)
        let link = try MacShareCodec.encode(invite)
        #expect(link.hasPrefix("remote-sudo://share#"))
        #expect(MacShareCodec.isShareLink(link))
        #expect(try MacShareCodec.decode(link) == invite)
        #expect(throws: (any Error).self) { _ = try PairingInviteCodec.decode(link) }

        let pairLink = try PairingInviteCodec.encode(PairingInvitePayload(
            hostDisplayName: "Mac", hostDNSName: "mac.tail.ts.net", hostE2EEPublicKey: invite.sharerKey
        ))
        #expect(!MacShareCodec.isShareLink(pairLink))

        let (expired, _) = makeInvite(expiresIn: -1)
        #expect(throws: PairingInviteParseError.self) {
            _ = try MacShareCodec.decode(try MacShareCodec.encode(expired))
        }
    }

    @Test("Only the sharing device reads the request, only the receiver reads the connection")
    func sealing() throws {
        let (invite, sharerKey) = makeInvite()
        let receiverKey = E2EEChannelCrypto.generateKeyPair()
        let request = MacShareRequest(shareID: invite.shareID, deviceName: "iPad", receiverKey: receiverKey.publicKey.rawRepresentation)

        let sealedRequest = try MacShareExchange.sealRequest(request, for: invite)
        #expect(try MacShareExchange.openRequest(sealedRequest, shareID: invite.shareID, sharerPrivateKey: sharerKey) == request)
        #expect(throws: (any Error).self) {
            _ = try MacShareExchange.openRequest(sealedRequest, shareID: UUID(), sharerPrivateKey: sharerKey)
        }

        let connection = SharedMacConnection(profile: mac, password: "hunter2")
        let sealedConnection = try MacShareExchange.sealConnection(connection, for: request)
        #expect(try MacShareExchange.openConnection(
            sealedConnection, shareID: invite.shareID, receiverPrivateKey: receiverKey
        ) == connection)
        #expect(throws: (any Error).self) {
            _ = try MacShareExchange.openConnection(
                sealedConnection, shareID: invite.shareID, receiverPrivateKey: E2EEChannelCrypto.generateKeyPair()
            )
        }
        // The vault binding and history stay on the sharing device.
        #expect(connection.profile.vaultKeyName == nil)
        #expect(connection.profile.lastConnectedAt == nil)
    }

    @Test("Both devices compute the same code, and a swapped key changes it")
    func codeMatchesOnBothSides() {
        let sharer = E2EEChannelCrypto.generateKeyPair().publicKey.rawRepresentation
        let receiver = E2EEChannelCrypto.generateKeyPair().publicKey.rawRepresentation
        let id = UUID()
        let code = MacShareExchange.code(sharerKey: sharer, receiverKey: receiver, shareID: id)
        #expect(code.filter(\.isNumber).count == 6)
        #expect(code == MacShareExchange.code(sharerKey: sharer, receiverKey: receiver, shareID: id))
        let attacker = E2EEChannelCrypto.generateKeyPair().publicKey.rawRepresentation
        #expect(code != MacShareExchange.code(sharerKey: sharer, receiverKey: attacker, shareID: id))
    }

    @Test("The receiver gets the connection over loopback after the sharer confirms the same code")
    func confirmedShareOverLoopback() async throws {
        let (draft, sharerKey) = makeInvite()
        final class Box: @unchecked Sendable { var sharerCode: String? }
        let box = Box()
        let listener = SealedFrameListener<MacShareRequest>(invite: draft, sharerPrivateKey: sharerKey) { request in
            box.sharerCode = MacShareExchange.code(sharerKey: draft.sharerKey, receiverKey: request.receiverKey, shareID: draft.shareID)
            let sealed = try? MacShareExchange.sealConnection(SharedMacConnection(profile: mac, password: "hunter2"), for: request)
            return MacShareReply(accepted: true, sealedConnection: sealed)
        }
        let port = try await listener.start()
        defer { listener.stop() }
        let invite = MacShareInvite(
            shareID: draft.shareID, macName: draft.macName, sharerName: draft.sharerName,
            sharerKey: draft.sharerKey, hosts: ["127.0.0.1"], port: port, expiresAt: draft.expiresAt
        )
        let receiverKey = E2EEChannelCrypto.generateKeyPair()
        let received = try await MacShareExchange.receive(invite, deviceName: "iPad", receiverPrivateKey: receiverKey)

        #expect(received.password == "hunter2")
        #expect(received.profile.host == mac.host)
        #expect(box.sharerCode == MacShareExchange.code(
            sharerKey: invite.sharerKey, receiverKey: receiverKey.publicKey.rawRepresentation, shareID: invite.shareID
        ))
        // One share per QR: the listener is closed now.
        await #expect(throws: (any Error).self) {
            _ = try await MacShareExchange.receive(invite, deviceName: "iPad", receiverPrivateKey: receiverKey, connectTimeout: 1)
        }
    }

    @Test("A declined share reaches the receiver as a refusal with the sharer's message")
    func declinedShare() async throws {
        let (draft, sharerKey) = makeInvite()
        let listener = SealedFrameListener<MacShareRequest>(invite: draft, sharerPrivateKey: sharerKey) { _ in
            MacShareReply(accepted: false, message: "코드가 달라 공유를 취소했습니다.")
        }
        let port = try await listener.start()
        defer { listener.stop() }
        let invite = MacShareInvite(
            shareID: draft.shareID, macName: draft.macName, sharerName: draft.sharerName,
            sharerKey: draft.sharerKey, hosts: ["127.0.0.1"], port: port, expiresAt: draft.expiresAt
        )
        await #expect(throws: MacShareError.declined("코드가 달라 공유를 취소했습니다.")) {
            _ = try await MacShareExchange.receive(invite, deviceName: "iPad", receiverPrivateKey: E2EEChannelCrypto.generateKeyPair())
        }
    }

    @Test("Closing the share while the sharer is still deciding ends the receiver's wait at once")
    func stoppedShareFailsFast() async throws {
        let (draft, sharerKey) = makeInvite(expiresIn: 120)
        let listener = SealedFrameListener<MacShareRequest>(invite: draft, sharerPrivateKey: sharerKey) { _ in
            // The sharer never answers (e.g. its screen was closed during Face ID).
            try? await Task.sleep(for: .seconds(120))
            return MacShareReply(accepted: false)
        }
        let port = try await listener.start()
        let invite = MacShareInvite(
            shareID: draft.shareID, macName: draft.macName, sharerName: draft.sharerName,
            sharerKey: draft.sharerKey, hosts: ["127.0.0.1"], port: port, expiresAt: draft.expiresAt
        )
        Task {
            try? await Task.sleep(for: .milliseconds(500))
            listener.stop()
        }
        let started = Date()
        await #expect(throws: (any Error).self) {
            _ = try await MacShareExchange.receive(invite, deviceName: "iPad", receiverPrivateKey: E2EEChannelCrypto.generateKeyPair())
        }
        #expect(Date().timeIntervalSince(started) < 10)
    }

    @Test("Only addresses another device on the same Wi-Fi or tailnet can reach go into the QR")
    func shareableAddresses() {
        #expect(LocalNetworkAddresses.isShareable("172.30.1.19", interface: "en0"))
        #expect(LocalNetworkAddresses.isShareable("100.121.106.96", interface: "utun4"))
        #expect(!LocalNetworkAddresses.isShareable("192.0.0.2", interface: "en0"))
        #expect(!LocalNetworkAddresses.isShareable("10.20.30.40", interface: "pdp_ip0"))
        #expect(!LocalNetworkAddresses.isShareable("169.254.3.4", interface: "en0"))
    }

    @Test("Only a pending Local Network permission keeps a connection waiting; other waits move to the next host")
    func localNetworkPermissionWait() {
        #expect(SealedFrameClient.isLocalNetworkPermissionPending(.dns(-65570)))
        #expect(!SealedFrameClient.isLocalNetworkPermissionPending(.posix(.ENETDOWN)))
        #expect(!SealedFrameClient.isLocalNetworkPermissionPending(.dns(-65554)))
    }

    @Test("A received connection updates the same Mac in place and stores its password")
    func receiverMergesIntoExistingProfile() throws {
        let registry = makeRegistry()
        let existing = RemoteHostProfile(
            name: "내 작업 Mac", host: "old-host.local", vaultKeyName: "OLD_KEY", pairedDeviceID: mac.pairedDeviceID
        )
        try registry.save(profile: existing)

        let saved = try PairedMacProfileReconciler.reconcileSharedConnection(
            SharedMacConnection(profile: mac, password: "hunter2"), registry: registry
        )
        #expect(saved.id == existing.id)
        #expect(saved.name == "내 작업 Mac")
        #expect(saved.host == mac.host)
        #expect(saved.username == "owner")
        #expect(saved.vaultKeyName == nil)
        #expect(try registry.list().count == 1)
        #expect(try registry.loadPassword(for: existing.id) == "hunter2")

        let fresh = makeRegistry()
        let created = try PairedMacProfileReconciler.reconcileSharedConnection(
            SharedMacConnection(profile: mac, password: nil), registry: fresh
        )
        #expect(created.id != mac.id)
        #expect(created.name == mac.name)
        #expect(try fresh.loadPassword(for: created.id) == nil)
    }
}
