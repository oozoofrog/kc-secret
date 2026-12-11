import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretProtocol
import Testing

@Suite("Manual QR pairing key exchange")
struct PairingKeyExchangeTests {
    private func makeInvite(port: UInt16? = nil) -> (PairingInvitePayload, Curve25519.KeyAgreement.PrivateKey) {
        let key = E2EEChannelCrypto.generateKeyPair()
        let invite = PairingInvitePayload(
            hostDisplayName: "Test Mac",
            hostDNSName: "127.0.0.1",
            hostE2EEPublicKey: key.publicKey.rawRepresentation,
            pairingPort: port
        )
        return (invite, key)
    }

    private func makeSubmission(for invite: PairingInvitePayload) -> PairingKeySubmission {
        PairingKeySubmission(
            pairingID: invite.pairingID,
            deviceID: UUID(),
            deviceName: "Test iPhone",
            publicKeyX963: P256.Signing.PrivateKey().publicKey.x963Representation
        )
    }

    @Test("Sealed submission opens only with the invite's private key and pairing ID")
    func sealOpenRoundTrip() throws {
        let (invite, key) = makeInvite()
        let submission = makeSubmission(for: invite)
        let sealed = try PairingKeyExchange.seal(submission, for: invite)

        #expect(try PairingKeyExchange.open(sealed, pairingID: invite.pairingID, privateKey: key) == submission)
        #expect(throws: (any Error).self) {
            try PairingKeyExchange.open(sealed, pairingID: UUID(), privateKey: key)
        }
        #expect(throws: (any Error).self) {
            try PairingKeyExchange.open(sealed, pairingID: invite.pairingID, privateKey: E2EEChannelCrypto.generateKeyPair())
        }
    }

    @Test("Frames carry a 4-byte big-endian length and reject oversize bodies")
    func framing() throws {
        let framed = try PairingKeyExchange.frame(Data(repeating: 7, count: 300))
        #expect(framed.count == 304)
        #expect(try PairingKeyExchange.frameLength(framed.prefix(4)) == 300)
        #expect(throws: PairingKeyExchangeError.frameTooLarge) {
            try PairingKeyExchange.frame(Data(count: PairingKeyExchange.maxFrameBytes + 1))
        }
        #expect(throws: PairingKeyExchangeError.frameTooLarge) {
            try PairingKeyExchange.frameLength(Data([0xFF, 0xFF, 0xFF, 0xFF]))
        }
    }

    @Test("Invite round-trips the pairing port and older invites decode without it")
    func invitePortCodable() throws {
        let (invite, _) = makeInvite(port: 51234)
        let decoded = try PairingInviteCodec.decode(try PairingInviteCodec.encode(invite))
        #expect(decoded.pairingPort == 51234)

        let (legacy, _) = makeInvite()
        #expect(try PairingInviteCodec.decode(try PairingInviteCodec.encode(legacy)).pairingPort == nil)
    }

    @Test("Listener receives the key over loopback and stops after accepting it")
    func loopbackDelivery() async throws {
        let (draft, key) = makeInvite()
        final class Box: @unchecked Sendable { var received: PairingKeySubmission? }
        let box = Box()
        let listener = PairingKeyListener(pairingID: draft.pairingID, privateKey: key) { submission in
            box.received = submission
            return PairingKeyReceipt(accepted: true)
        }
        let port = try await listener.start()
        defer { listener.stop() }

        let invite = PairingInvitePayload(
            pairingID: draft.pairingID,
            hostDisplayName: draft.hostDisplayName,
            hostDNSName: draft.hostDNSName,
            hostE2EEPublicKey: draft.hostE2EEPublicKey,
            pairingPort: port
        )
        let submission = makeSubmission(for: invite)
        let host = try await PairingKeySender.deliver(submission, to: invite, port: port)

        #expect(host == "127.0.0.1")
        #expect(box.received == submission)
        await #expect(throws: (any Error).self) {
            _ = try await PairingKeySender.deliver(submission, to: invite, port: port, perHostTimeout: 1)
        }
    }

    @Test("A refused submission surfaces the Mac's message")
    func refusedDelivery() async throws {
        let (draft, key) = makeInvite()
        let listener = PairingKeyListener(pairingID: draft.pairingID, privateKey: key) { _ in
            PairingKeyReceipt(accepted: false, message: "초대가 만료되었습니다.")
        }
        let port = try await listener.start()
        defer { listener.stop() }
        let invite = PairingInvitePayload(
            pairingID: draft.pairingID,
            hostDisplayName: draft.hostDisplayName,
            hostDNSName: draft.hostDNSName,
            hostE2EEPublicKey: draft.hostE2EEPublicKey,
            pairingPort: port
        )
        await #expect(throws: PairingKeyExchangeError.refused("초대가 만료되었습니다.")) {
            _ = try await PairingKeySender.deliver(self.makeSubmission(for: invite), to: invite, port: port)
        }
    }
}
