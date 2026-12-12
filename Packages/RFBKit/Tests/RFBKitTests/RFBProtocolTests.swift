import CryptoKit
import Foundation
import os
import Testing
@testable import RFBKit

/// Deterministic in-memory mock transport for end-to-end RFB protocol testing without sockets.
final class MockRFBTransport: RFBTransport, @unchecked Sendable {
    private struct State {
        var incomingChunks: [Data] = []
        var writtenData = Data()
        var isClosed = false
        var waitingReader: CheckedContinuation<Data, any Error>?
        var writeObservers: [(minBytes: Int, continuation: CheckedContinuation<Data, Never>)] = []
    }

    private let lock = OSAllocatedUnfairLock(initialState: State())
    private let fragmentSize: Int?

    init(fragmentSize: Int? = nil) {
        self.fragmentSize = fragmentSize
    }

    func enqueueServerBytes(_ data: Data) {
        guard !data.isEmpty else { return }
        let chunks: [Data]
        if let frag = fragmentSize, frag > 0 {
            var split: [Data] = []
            var idx = data.startIndex
            while idx < data.endIndex {
                let end = min(data.index(idx, offsetBy: frag), data.endIndex)
                split.append(Data(data[idx..<end]))
                idx = end
            }
            chunks = split
        } else {
            chunks = [data]
        }

        let reader = lock.withLock { state -> CheckedContinuation<Data, any Error>? in
            state.incomingChunks.append(contentsOf: chunks)
            if let cont = state.waitingReader, !state.incomingChunks.isEmpty {
                state.waitingReader = nil
                return cont
            }
            return nil
        }

        if let reader {
            let next = lock.withLock { $0.incomingChunks.removeFirst() }
            reader.resume(returning: next)
        }
    }

    func finishServerStream() {
        let reader = lock.withLock { state -> CheckedContinuation<Data, any Error>? in
            state.isClosed = true
            let cont = state.waitingReader
            state.waitingReader = nil
            return cont
        }
        reader?.resume(returning: Data())
    }

    func capturedClientWrites() -> Data {
        lock.withLock { $0.writtenData }
    }

    func waitForClientBytes(atLeast count: Int) async -> Data {
        await withCheckedContinuation { continuation in
            let ready: Data? = lock.withLock { state in
                if state.writtenData.count >= count {
                    return state.writtenData
                }
                state.writeObservers.append((count, continuation))
                return nil
            }
            if let ready {
                continuation.resume(returning: ready)
            }
        }
    }

    func connect() async throws {}

    func readChunk(maxBytes: Int) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            let immediate: Data? = lock.withLock { state in
                if !state.incomingChunks.isEmpty {
                    return state.incomingChunks.removeFirst()
                }
                if state.isClosed {
                    return Data()
                }
                state.waitingReader = continuation
                return nil
            }
            if let immediate {
                continuation.resume(returning: immediate)
            }
        }
    }

    func write(_ data: Data) async throws {
        let fulfilled = lock.withLock { state -> [(CheckedContinuation<Data, Never>, Data)] in
            state.writtenData.append(data)
            var ready: [(CheckedContinuation<Data, Never>, Data)] = []
            state.writeObservers.removeAll { observer in
                if state.writtenData.count >= observer.minBytes {
                    ready.append((observer.continuation, state.writtenData))
                    return true
                }
                return false
            }
            return ready
        }
        for (cont, snapshot) in fulfilled {
            cont.resume(returning: snapshot)
        }
    }

    func close() async {
        finishServerStream()
    }
}

@Suite("RFB Protocol, Handshake, Input & Session Tests")
struct RFBProtocolTests {
    private func buildServerInit(width: UInt16, height: UInt16, name: String) -> Data {
        var data = Data()
        data.appendBigEndian(width)
        data.appendBigEndian(height)
        data.append(RFBPixelFormat.bgra32.encode())
        let nameBytes = Data(name.utf8)
        data.appendBigEndian(UInt32(nameBytes.count))
        data.append(nameBytes)
        return data
    }

    @Test("Negotiates RFB 003.889 (macOS screensharingd) down to RFB 003.008 with VNC Auth Type 2")
    func handshakeMacOSBannerAndVNCAuth() async throws {
        // Deliver server bytes 1 byte at a time to stress-test RFBBufferedStream reassembly.
        let transport = MockRFBTransport(fragmentSize: 1)
        let challenge = Data((0..<16).map { UInt8($0) })

        var serverStream = Data("RFB 003.889\n".utf8)
        serverStream.append(contentsOf: [2, 30, 2]) // offers Apple DH (30) and VNC Auth (2)
        serverStream.append(challenge)
        serverStream.appendBigEndian(UInt32(0)) // SecurityResult: OK
        serverStream.append(buildServerInit(width: 1920, height: 1080, name: "Mac Studio"))
        transport.enqueueServerBytes(serverStream)

        let client = RFBClient(
            transport: transport,
            configuration: RFBClientConfiguration(authMethod: .vncPassword("password"))
        )

        let info = try await client.connect()
        #expect(info.protocolVersion == RFBProtocolVersion(major: 3, minor: 889))
        #expect(info.negotiatedSecurityType == .vncAuthentication)
        #expect(info.name == "Mac Studio")
        #expect(info.width == 1920)
        #expect(info.height == 1080)

        // Verify exact client wire transcript:
        // 12B version + 1B security type + 16B DES response + 1B ClientInit + 20B SetPixelFormat + 20B SetEncodings + 10B FBUpdateReq
        let written = transport.capturedClientWrites()
        #expect(written.prefix(12) == Data("RFB 003.008\n".utf8))
        #expect(written[12] == RFBSecurityType.vncAuthentication.rawValue)
        let expectedDES = try RFBCrypto.vncAuthResponse(challenge: challenge, password: "password")
        #expect(Data(written[13..<29]) == expectedDES)
        #expect(written[29] == 1) // sharedSession = true

        await client.disconnect()
    }

    @Test("Performs end-to-end Apple Diffie-Hellman (ARD Type 30) authentication and server verifies credentials")
    func handshakeAppleDHType30EndToEnd() async throws {
        let transport = MockRFBTransport()

        // 16-byte prime (p = 2^127 - 1, Mersenne prime) for fast end-to-end server-side verification
        let prime = Data([
            0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ])
        let p = BigUInt(bigEndianData: prime)
        let generator: UInt16 = 3
        let serverPriv = BigUInt(0x1357_9BDF_2468_ACE1)
        let serverPub = BigUInt(UInt64(generator)).modExp(exponent: serverPriv, modulus: p).bigEndianData(paddedLength: 16)

        var serverHandshake = Data("RFB 003.889\n".utf8)
        serverHandshake.append(contentsOf: [1, 30]) // offers only Apple DH (30)
        serverHandshake.appendBigEndian(generator)
        serverHandshake.appendBigEndian(UInt16(16)) // keyLength = 16
        serverHandshake.append(prime)
        serverHandshake.append(serverPub)
        serverHandshake.appendBigEndian(UInt32(0)) // SecurityResult: OK
        serverHandshake.append(buildServerInit(width: 800, height: 600, name: "MacBook Pro"))
        transport.enqueueServerBytes(serverHandshake)

        let client = RFBClient(
            transport: transport,
            configuration: RFBClientConfiguration(
                authMethod: .appleDH(username: "alice", password: "mac-password-42")
            )
        )

        let info = try await client.connect()
        #expect(info.negotiatedSecurityType == .appleDH)
        #expect(info.name == "MacBook Pro")

        // Server-side verification of what client transmitted:
        // [0..<12]: RFB 003.008\n
        // [12]: 30
        // [13..<141]: 128-byte AES-128-ECB ciphertext
        // [141..<157]: 16-byte clientPublicKey
        let written = transport.capturedClientWrites()
        #expect(written[12] == 30)
        let ciphertext = Data(written[13..<141])
        let clientPubData = Data(written[141..<157])

        // Recompute shared secret on server side: clientPub^serverPriv mod p
        let serverShared = BigUInt(bigEndianData: clientPubData)
            .modExp(exponent: serverPriv, modulus: p)
            .bigEndianData(paddedLength: 16)
        let aesKey = Data(Insecure.MD5.hash(data: serverShared))
        let decrypted = try RFBCrypto.decryptECB(algorithm: 0 /* kCCAlgorithmAES */, key: aesKey, ciphertext: ciphertext)

        let expectedPlain = RFBCrypto.encodeARDCredentialsBlock(username: "alice", password: "mac-password-42")
        #expect(decrypted == expectedPlain)

        await client.disconnect()
    }

    @Test("Handles Raw, CopyRect, ZRLE, DesktopSize, Bell, and ServerCutText in live session loop")
    func sessionFramebufferAndEvents() async throws {
        let transport = MockRFBTransport()

        var initial = Data("RFB 003.008\n".utf8)
        initial.append(contentsOf: [1, 1]) // Security None
        initial.appendBigEndian(UInt32(0)) // SecurityResult OK
        initial.append(buildServerInit(width: 4, height: 4, name: "TestMac"))

        // Server FramebufferUpdate #1: 3 rects (Raw, CopyRect, ZRLE solid)
        var update1 = Data([0, 0]) // msgType 0, padding
        update1.appendBigEndian(UInt16(3))
        // Rect 1: Raw 1x1 at (0,0) -> BGRA (0x11, 0x22, 0x33, 0x00)
        update1.appendBigEndian(UInt16(0)); update1.appendBigEndian(UInt16(0))
        update1.appendBigEndian(UInt16(1)); update1.appendBigEndian(UInt16(1))
        update1.appendBigEndian(RFBEncoding.raw.rawValue)
        update1.append(contentsOf: [0x11, 0x22, 0x33, 0x00])
        // Rect 2: CopyRect 1x1 from (0,0) to (1,0)
        update1.appendBigEndian(UInt16(1)); update1.appendBigEndian(UInt16(0))
        update1.appendBigEndian(UInt16(1)); update1.appendBigEndian(UInt16(1))
        update1.appendBigEndian(RFBEncoding.copyRect.rawValue)
        update1.appendBigEndian(UInt16(0)); update1.appendBigEndian(UInt16(0))
        // Rect 3: ZRLE solid 2x2 at (2,2) -> CPIXEL (0xAA, 0xBB, 0xCC)
        let zrlePayload = try RFBZlibHelper.compressZlib(Data([1, 0xAA, 0xBB, 0xCC]))
        update1.appendBigEndian(UInt16(2)); update1.appendBigEndian(UInt16(2))
        update1.appendBigEndian(UInt16(2)); update1.appendBigEndian(UInt16(2))
        update1.appendBigEndian(RFBEncoding.zrle.rawValue)
        update1.appendBigEndian(UInt32(zrlePayload.count))
        update1.append(zrlePayload)

        // Server Bell (2)
        let bell = Data([2])

        // ServerCutText (3)
        let clipText = Data("Hello from Mac".utf8)
        var cutText = Data([3, 0, 0, 0])
        cutText.appendBigEndian(UInt32(clipText.count))
        cutText.append(clipText)

        // Server FramebufferUpdate #2: DesktopSize (-223) resize to 12x8
        var update2 = Data([0, 0])
        update2.appendBigEndian(UInt16(1))
        update2.appendBigEndian(UInt16(0)); update2.appendBigEndian(UInt16(0))
        update2.appendBigEndian(UInt16(12)); update2.appendBigEndian(UInt16(8))
        update2.appendBigEndian(RFBEncoding.desktopSize.rawValue)

        // Enqueue initial + update1 + bell + cutText first; enqueue DesktopSize resize only AFTER
        // verifying update1's pixels so the receive loop cannot resize/clear the framebuffer early.
        transport.enqueueServerBytes(initial + update1 + bell + cutText)

        let client = RFBClient(
            transport: transport,
            configuration: RFBClientConfiguration(authMethod: .none)
        )
        let events = await client.events()

        _ = try await client.connect()

        var sawUpdate = false
        var sawBell = false
        var sawClipboard: String?
        var sawResizeTo12x8 = false
        var sentResize = false

        for await event in events {
            switch event {
            case .framebufferUpdated(let rects):
                if rects.count == 3 {
                    #expect(client.framebuffer.pixel(x: 0, y: 0)! == (0x11, 0x22, 0x33, 0xFF))
                    #expect(client.framebuffer.pixel(x: 1, y: 0)! == (0x11, 0x22, 0x33, 0xFF))
                    #expect(client.framebuffer.pixel(x: 3, y: 3)! == (0xAA, 0xBB, 0xCC, 0xFF))
                    sawUpdate = true
                }
            case .bell:
                sawBell = true
            case .clipboardUpdated(let text):
                sawClipboard = text
            case .framebufferResized(let w, let h):
                if w == 12 && h == 8 {
                    sawResizeTo12x8 = true
                }
            case .stateChanged:
                break
            }
            if sawUpdate && sawBell && sawClipboard == "Hello from Mac" && !sentResize {
                sentResize = true
                transport.enqueueServerBytes(update2)
            }
            if sawUpdate && sawBell && sawClipboard == "Hello from Mac" && sawResizeTo12x8 {
                break
            }
        }

        #expect(sawUpdate)
        #expect(sawBell)
        #expect(sawClipboard == "Hello from Mac")
        #expect(sawResizeTo12x8)
        #expect(client.framebuffer.size.width == 12)
        #expect(client.framebuffer.size.height == 8)

        // Verify the client sent a non-incremental FramebufferUpdateRequest for 12x8 after DesktopSize.
        let expectedResizeReq = RFBWireCodec.encodeFramebufferUpdateRequest(
            incremental: false,
            x: 0,
            y: 0,
            width: 12,
            height: 8
        )
        let allWrites = await transport.waitForClientBytes(atLeast: 68)
        #expect(allWrites.range(of: expectedResizeReq) != nil)

        await client.disconnect()
    }

    @Test("Input & clipboard wire encodings and X11 KeySym mapping match RFC 6143")
    func wireEncodingAndKeySyms() {
        let keyDown = RFBWireCodec.encodeKeyEvent(keySym: RFBKeySym.returnKey, down: true)
        #expect(keyDown == Data([4, 1, 0, 0, 0x00, 0x00, 0xFF, 0x0D]))

        let pointer = RFBWireCodec.encodePointerEvent(buttons: [.left, .right], x: 512, y: 384)
        #expect(pointer == Data([5, 0x05, 0x02, 0x00, 0x01, 0x80]))

        let cut = RFBWireCodec.encodeClientCutText("Hi\r\nMac")
        #expect(cut == Data([6, 0, 0, 0, 0, 0, 0, 6]) + Data("Hi\nMac".utf8))

        // HID usage mapping checks
        #expect(RFBKeySym.fromHIDUsage(RFBKeySym.HIDUsage.keyboardEscape.rawValue) == RFBKeySym.escape)
        #expect(RFBKeySym.fromHIDUsage(RFBKeySym.HIDUsage.keyboardLeftGUI.rawValue) == RFBKeySym.commandLeft)
        #expect(RFBKeySym.fromHIDUsage(RFBKeySym.HIDUsage.keyboardLeftAlt.rawValue) == RFBKeySym.optionLeft)
        #expect(RFBKeySym.fromHIDUsage(RFBKeySym.HIDUsage.keyboardUpArrow.rawValue) == RFBKeySym.up)
        #expect(RFBKeySym.fromHIDUsage(0x04, characters: "A") == 0x0041)
        #expect(RFBKeySym.fromHIDUsage(0x04, characters: nil) == 0x0061) // Ctrl/Cmd+a fallback
        #expect(RFBKeySym.fromUnicodeScalar("한") == UInt32(0x0100_D55C))
    }

    @Test("EOF distinguishes pre-login, credential response, and post-login desktop setup")
    func interruptedHandshake() async {
        let offer = Data("RFB 003.889\n".utf8) + Data([1, 2])
        let challenge = offer + Data(repeating: 0, count: 16)
        let cases: [(Data, RFBClient.HandshakeStage, Int)] = [
            (Data(), .banner, 0),
            (Data("RFB 003.889\n".utf8), .securityOffer, 12),
            (offer, .challenge, 13),
            (challenge, .loginResult, 29),
            (challenge + Data(repeating: 0, count: 4), .desktop, 30)
        ]
        for (reply, stage, byteCount) in cases {
            let transport = MockRFBTransport(fragmentSize: 2)
            transport.enqueueServerBytes(reply)
            transport.finishServerStream()
            let client = RFBClient(transport: transport, configuration: .init(authMethod: .vncPassword("test")))
            await #expect(throws: RFBError.unexpectedEOF) {
                try await client.connect()
            }
            #expect(await client.handshakeStage == stage)
            #expect(transport.capturedClientWrites().count == byteCount)
        }
    }

    @Test("A rejected login remains an authentication failure when the Mac closes without a reason")
    func rejectedWithoutReason() async {
        let transport = MockRFBTransport(fragmentSize: 1)
        var reply = Data("RFB 003.889\n".utf8)
        reply.append(contentsOf: [1, 2])
        reply.append(Data(repeating: 0, count: 16))
        reply.appendBigEndian(UInt32(1))
        transport.enqueueServerBytes(reply)
        transport.finishServerStream()
        let client = RFBClient(transport: transport, configuration: .init(authMethod: .vncPassword("test")))
        await #expect(throws: RFBError.authenticationFailed("")) {
            try await client.connect()
        }
    }

    @Test("Reports explicit errors on unsupported security types and authentication failures")
    func errorReporting() async {
        // Case 1: Server offers only type 30, client requests VNC Password (type 2)
        let t1 = MockRFBTransport()
        t1.enqueueServerBytes(Data("RFB 003.889\n".utf8) + Data([1, 30]))
        let c1 = RFBClient(transport: t1, configuration: RFBClientConfiguration(authMethod: .vncPassword("pw")))
        await #expect(throws: RFBError.unsupportedSecurityTypes(offered: [30], requested: .vncAuthentication)) {
            try await c1.connect()
        }

        // Case 2: Authentication rejected with reason string
        let t2 = MockRFBTransport()
        var reject = Data("RFB 003.008\n".utf8)
        reject.append(contentsOf: [1, 1])
        reject.appendBigEndian(UInt32(1)) // Failed
        let msg = Data("Invalid credentials".utf8)
        reject.appendBigEndian(UInt32(msg.count))
        reject.append(msg)
        t2.enqueueServerBytes(reject)
        let c2 = RFBClient(transport: t2, configuration: RFBClientConfiguration(authMethod: .none))
        await #expect(throws: RFBError.authenticationFailed("Invalid credentials")) {
            try await c2.connect()
        }
    }
}
