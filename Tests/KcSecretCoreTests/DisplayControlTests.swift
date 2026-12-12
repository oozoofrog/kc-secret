import Foundation
import KcSecretCrypto
import KcSecretProtocol
@testable import KcSecretMacRuntime
import Testing

@Suite("Remote display")
struct DisplayControlTests {
    typealias Control = DisplayControl
    let mac = UUID()
    let phone = UUID()

    @Test("A signed request targets a specific Mac and signed responses cannot be swapped")
    func signatures() async throws {
        let key = SoftwareDeviceKeyProvider()
        let other = SoftwareDeviceKeyProvider()
        let pub = try key.publicKeyX963()
        let request = Control.Request(mac: mac, device: phone, action: .list)
        let packet = try Control.Packet(request, signer: key)
        #expect(throws: Control.Failure.untrusted) { try packet.request(mac: UUID()) { _ in pub } }
        #expect(throws: Control.Failure.untrusted) { try packet.request(mac: mac) { _ in nil } }
        #expect(throws: Control.Failure.untrusted) { try packet.request(mac: mac) { _ in try? other.publicKeyX963() } }
        let reply = try Control.Packet(Control.Reply(request, result: .done), signer: other)
        #expect(throws: Control.Failure.untrusted) { try reply.result(for: request, macKey: pub) }
        #expect(throws: Control.Failure.stale) {
            try reply.result(for: Control.Request(mac: mac, device: phone, action: .list), macKey: other.publicKeyX963())
        }
        let listener = SealedFrameListener<Control.Packet>(reusable: true, open: {
            try JSONDecoder().decode(Control.Packet.self, from: $0)
        }) { message in
            let valid = try? message.request(mac: mac) { $0 == phone ? pub : nil }
            guard let valid, let response = try? Control.Packet(Control.Reply(valid, result: .done), signer: other)
            else { return SealedFrameReply(false, finishes: false) }
            return SealedFrameReply(response, finishes: false)
        }
        defer { listener.stop() }
        let port = try await listener.start()
        let bytes = try PairingKeyExchange.frame(JSONEncoder().encode(packet))
        for _ in 0..<10 {
            let wire = try await SealedFrameClient.send(bytes, hosts: ["127.0.0.1"], port: port, connectTimeout: 2, replyTimeout: 2)
            let received = try JSONDecoder().decode(Control.Packet.self, from: wire.reply)
            guard case .done = try received.result(for: request, macKey: other.publicKeyX963()) else {
                Issue.record("Expected verified reply")
                return
            }
        }
    }

    @MainActor
    @Test("Preview is single use, owner-bound and reverts on timeout or stop")
    func preview() async throws {
        let high = Control.Mode(id: 1, width: 1920, height: 1080, pixelWidth: 3840, pixelHeight: 2160, hz: 60)
        let low = Control.Mode(id: 2, width: 1280, height: 720, pixelWidth: 1280, pixelHeight: 720, hz: 60)
        var active = high
        let display = MacDisplayControl(timeout: .milliseconds(60), read: {
            .init(id: 8, current: active, options: [high, low])
        }, apply: { _, id in active = id == 2 ? low : high; return true })
        func send(_ action: Control.Action) -> Control.Result {
            display.handle(.init(mac: mac, device: phone, action: action))
        }
        for step in 0...2 {
            guard case let .modes(token, _, _) = send(.list),
                  case .failed = send(.preview(token: token, mode: 999)),
                  case let .previewing(ticket) = send(.preview(token: token, mode: 2)) else {
                Issue.record("Expected a valid preview")
                return
            }
            #expect(active == low)
            guard case .failed = display.handle(.init(mac: mac, device: UUID(), action: .keep(token: ticket))) else {
                Issue.record("Another device kept this preview")
                return
            }
            switch step {
            case 0: try await Task.sleep(for: .milliseconds(180))
            case 1: display.stop()
            default:
                _ = send(.keep(token: ticket))
                display.stop()
            }
            #expect(active == (step == 2 ? low : high))
            if case .previewing = send(.preview(token: token, mode: 2)) { Issue.record("Replayed preview") }
        }
    }
}

#if os(macOS)
import CoreGraphics

@MainActor
@Test("Read the real main display without changing its mode", .enabled(if: ProcessInfo.processInfo.environment["REMOTESUDO_READ_DISPLAY"] == "1"))
func readDisplayModes() throws {
    let service = MacDisplayControl()
    let display = CGMainDisplayID()
    let before = try #require(CGDisplayCopyDisplayMode(display))
    let request = DisplayControl.Request(mac: UUID(), device: UUID(), action: .list)
    guard case let .modes(_, current, options) = service.handle(request) else {
        Issue.record("Could not read current display")
        return
    }
    #expect(current == before.ioDisplayModeID)
    #expect(options.contains { $0.id == current })
    #expect(CGDisplayCopyDisplayMode(display)?.ioDisplayModeID == current)
    print("Display options: \(options.count), current: \(before.width)×\(before.height)")
}
#endif

#if os(macOS)
@MainActor
@Test("Explicit live preview restores the original display mode",
      .enabled(if: ProcessInfo.processInfo.environment["REMOTESUDO_LIVE_DISPLAY_PREVIEW"] == "1"))
func liveDisplayPreview() async throws {
    let service = MacDisplayControl(timeout: .seconds(2), read: MacDisplayControl.mainScreen, apply: MacDisplayControl.switchMode)
    let display = CGMainDisplayID()
    let before = try #require(CGDisplayCopyDisplayMode(display))
    let mac = UUID(), device = UUID()
    func send(_ action: DisplayControl.Action) -> DisplayControl.Result {
        service.handle(.init(mac: mac, device: device, action: action))
    }
    guard case let .modes(token, _, options) = send(.list) else {
        Issue.record("No display modes")
        return
    }
    let target = try #require(options.first { $0.width == 1280 && $0.height == 720 && $0.pixelWidth == 1280 && $0.hz == 60 })
    print("Before: \(before.width)×\(before.height) #\(before.ioDisplayModeID)")
    defer {
        service.stop()
        if CGDisplayCopyDisplayMode(display)?.ioDisplayModeID == target.id {
            #expect(CGDisplaySetDisplayMode(display, before, nil) == .success)
        }
    }
    guard case .previewing = send(.preview(token: token, mode: target.id)) else {
        Issue.record("Preview unavailable")
        return
    }
    try await Task.sleep(for: .milliseconds(600))
    let during = try #require(CGDisplayCopyDisplayMode(display))
    print("During: \(during.width)×\(during.height) #\(during.ioDisplayModeID)")
    #expect(during.ioDisplayModeID == target.id)
    try await Task.sleep(for: .seconds(3))
    let after = try #require(CGDisplayCopyDisplayMode(display))
    print("After: \(after.width)×\(after.height) #\(after.ioDisplayModeID)")
    #expect(after.ioDisplayModeID == before.ioDisplayModeID)
}
#endif
