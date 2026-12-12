import Foundation
import Testing
@testable import RFBKit

@Suite("Trackpad contacts")
struct RFBTrackpadTests {
    private func fingers(_ count: Int, x: CGFloat = 0, y: CGFloat = 0) -> [CGPoint] {
        (0..<count).map { CGPoint(x: x + CGFloat($0) * 60, y: y) }
    }

    @Test func clicksAndDrag() {
        var pad = RFBTrackpad()
        _ = pad.begin(fingers(1), at: 0)
        #expect(pad.end(at: 0.05) == [.click])
        _ = pad.begin(fingers(1), at: 0.15)
        #expect(pad.end(at: 0.2) == [.click])
        _ = pad.begin(fingers(1), at: 0.3)
        #expect(pad.move(fingers(1, x: 12), at: 0.32).first == .press)
        #expect(pad.end(at: 0.4) == [.release])
        #expect(pad.end(at: 0.41).isEmpty)
        _ = pad.begin(fingers(1), at: 1)
        #expect(pad.hold() == [.press])
        #expect(pad.cancel() == [.release])
        #expect(pad.cancel().isEmpty)
    }

    @Test func secondaryClickAndPinch() {
        var pad = RFBTrackpad()
        _ = pad.begin(fingers(1), at: 0)
        _ = pad.begin(fingers(2), at: 0.02)
        #expect(pad.hold().isEmpty)
        #expect(pad.end(at: 0.12) == [.secondaryClick])
        _ = pad.begin(fingers(2), at: 1)
        #expect(pad.move([CGPoint(x: -30, y: 0), CGPoint(x: 90, y: 0)], at: 1.02) ==
                [.zoom(anchor: CGPoint(x: 30, y: 0), center: CGPoint(x: 30, y: 0), scale: 2)])
        #expect(pad.move(fingers(2, y: 70), at: 1.05) ==
                [.zoom(anchor: CGPoint(x: 30, y: 0), center: CGPoint(x: 30, y: 70), scale: 1)])
        #expect(pad.end(at: 1.1).isEmpty)
        #expect(!pad.coasting)
    }

    @Test func scrollDistanceAndBrake() {
        var pad = RFBTrackpad()
        _ = pad.begin(fingers(2), at: 0)
        #expect(pad.move(fingers(2, x: 1, y: -40), at: 0.02) == [.wheel(horizontal: false, ticks: -2)])
        #expect(pad.move(fingers(2, x: 2, y: -42), at: 0.03) == [.wheel(horizontal: false, ticks: -1)])
        #expect(pad.end(at: 0.04).isEmpty)
        #expect(pad.coasting)
        #expect(!pad.coast(seconds: 0.035).isEmpty)
        _ = pad.begin(fingers(1), at: 0.1)
        #expect(pad.end(at: 0.12).isEmpty)
        #expect(!pad.coasting)
        _ = pad.begin(fingers(2), at: 1)
        #expect(pad.move(fingers(2, x: 42, y: 5), at: 1.02) == [.wheel(horizontal: true, ticks: 3)])
        _ = pad.end(at: 1.03, momentum: false)
        #expect(!pad.coasting)
    }

    @Test func swipeOrDrag() {
        var pad = RFBTrackpad()
        for (x, y, key) in [(0,-60,RFBKeySym.up), (0,60,RFBKeySym.down), (-60,0,RFBKeySym.right), (60,0,RFBKeySym.left)] {
            _ = pad.begin(fingers(3), at: 0)
            #expect(pad.move(fingers(3, x: CGFloat(x), y: CGFloat(y)), at: 0.1) == [.controlArrow(key)])
            #expect(pad.move(fingers(3, x: 120), at: 0.2).isEmpty)
            #expect(pad.end(at: 0.25).isEmpty)
        }
        pad.threeFingerDrag = true
        _ = pad.begin(fingers(3), at: 1)
        #expect(pad.move(fingers(3, x: 60), at: 1.1).first == .press)
        #expect(pad.begin(fingers(4), at: 1.2) == [.release])
        #expect(pad.threeFingerDrag)
    }

    @Test func interruptedDragDoesNotRightClick() {
        var pad = RFBTrackpad()
        _ = pad.begin(fingers(1), at: 0)
        #expect(pad.hold() == [.press])
        #expect(pad.begin(fingers(2), at: 0.5) == [.release])
        #expect(pad.end(at: 0.55).isEmpty)
    }

    @Test func speedAndMomentum() {
        func distance(_ duration: Double) -> CGFloat {
            var pad = RFBTrackpad()
            _ = pad.begin(fingers(1), at: 0)
            guard case .move(let delta) = pad.move(fingers(1, x: 10), at: duration).first else { return 0 }
            return delta.width
        }
        #expect(distance(0.1) > 0)
        #expect(distance(0.01) > distance(0.1))
        var pad = RFBTrackpad()
        _ = pad.begin(fingers(2), at: 0)
        _ = pad.move(fingers(2, y: 30), at: 0.02)
        _ = pad.end(at: 0.03)
        #expect(pad.coasting)
        for _ in 0..<120 { _ = pad.coast(seconds: 1.0 / 120) }
        #expect(!pad.coasting)
    }
}
