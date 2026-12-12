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
        await client.disconnect()
    }
}
