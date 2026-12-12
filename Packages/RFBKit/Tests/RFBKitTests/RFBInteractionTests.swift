import Foundation
import Testing
@testable import RFBKit

@Suite("Interactive remote desktop")
struct RFBInteractionTests {
    @Test("Motion coalesces between drag, click and keyboard boundaries")
    func motion() {
        var queue = RFBInputQueue()
        for i in 0..<1000 { queue.append(.motion([], i, 1)) }
        queue.append(.pointer(.left, 999, 1))
        for i in 0..<1000 { queue.append(.motion(.left, 999, i)) }
        queue.append(.pointer([], 999, 999))
        queue.append(.key(65, true))
        queue.append(.key(65, false))
        #expect(queue.drain() == [.motion([], 999, 1), .pointer(.left, 999, 1), .motion(.left, 999, 999),
                                 .pointer([], 999, 999), .key(65, true), .key(65, false)])
        #expect(queue.isEmpty)
    }

    @Test("The next update request and user input can leave before the previous pixels arrive")
    func pipelining() async throws {
        let transport = MockRFBTransport()
        var handshake = Data("RFB 003.008\n".utf8)
        handshake.append(contentsOf: [1, 1, 0, 0, 0, 0, 0, 4, 0, 4])
        handshake.append(RFBPixelFormat.bgra32.encode())
        handshake.appendBigEndian(UInt32(0))
        transport.enqueueServerBytes(handshake)
        let client = RFBClient(transport: transport, configuration: .init(authMethod: .none))
        try await client.connect()
        let start = transport.capturedClientWrites().count
        transport.enqueueServerBytes(Data([0, 0, 0, 1, 0, 0, 0, 0, 0, 4, 0, 4, 0, 0, 0, 0]))
        for _ in 0..<100 where transport.capturedClientWrites().count == start {
            try await Task.sleep(for: .milliseconds(5))
        }
        try await client.sendInput([.pointer(.left, 8, -1), .pointer([], 8, -1), .key(65, true), .key(65, false)])
        let messages = Data(transport.capturedClientWrites().dropFirst(start))
        #expect(messages == Data([3,1,0,0,0,0,0,4,0,4,
                                  5,1,0,3,0,0, 5,0,0,3,0,0,
                                  4,1,0,0,0,0,0,65, 4,0,0,0,0,0,0,65]))
        var pad = RFBTrackpad()
        _ = pad.begin([.zero, .zero, .zero], at: 0)
        let swipe = pad.move(Array(repeating: CGPoint(x: 0, y: -60), count: 3), at: 0.1)
        guard case let .controlArrow(key) = swipe.first else {
            Issue.record("Swipe did not trigger Mission Control")
            await client.disconnect()
            return
        }
        #expect(RFBTrackpad.shortcut(key, controlHeld: true) == [.key(RFBKeySym.up, true), .key(RFBKeySym.up, false)])
        let offset = transport.capturedClientWrites().count
        try await client.sendInput(RFBTrackpad.shortcut(key, controlHeld: false))
        #expect(Data(transport.capturedClientWrites().dropFirst(offset)) == Data([
            4,1,0,0,0,0,0xff,0xe3, 4,1,0,0,0,0,0xff,0x52,
            4,0,0,0,0,0,0xff,0x52, 4,0,0,0,0,0,0xff,0xe3
        ]))
        await client.disconnect()
    }
}
