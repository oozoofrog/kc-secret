import Foundation

/// Converts a complete set of contacts in view points into relative input.
/// Once a gesture commits, lifting fingers in sequence cannot turn it into a tap.
public struct RFBTrackpad {
    public enum Action: Equatable {
        case click, secondaryClick, press, release
        case move(CGSize)
        case wheel(horizontal: Bool, ticks: Int)
        case zoom(anchor: CGPoint, center: CGPoint, scale: CGFloat)
        case controlArrow(UInt32)
    }

    private struct Sample {
        let count: Int
        let center: CGPoint
        let span: CGFloat
        let time: TimeInterval

        init(_ points: [CGPoint], _ time: TimeInterval) {
            count = points.count
            let sum = points.reduce(CGPoint.zero) { CGPoint(x: $0.x + $1.x, y: $0.y + $1.y) }
            center = CGPoint(x: sum.x / CGFloat(count), y: sum.y / CGFloat(count))
            span = count == 2 ? hypot(points[0].x - points[1].x, points[0].y - points[1].y) : 0
            self.time = time
        }
    }

    private enum Phase { case pending, moving, dragging, scrolling, pinching, consumed }
    private var phase = Phase.pending
    private var origin: Sample?
    private var previous: Sample?
    private var lastTap: Sample?
    private var secondTap = false
    private var suppressTap = false
    private var horizontal = false
    private var remainder: CGFloat = 0
    private var velocity: CGFloat = 0
    public var threeFingerDrag = false
    public private(set) var coasting = false

    public init() {}

    public mutating func begin(_ points: [CGPoint], at time: TimeInterval) -> [Action] {
        guard (1...3).contains(points.count) else { return cancel() }
        let sample = Sample(points, time)
        let release = phase == .dragging
        // A new contact can brake momentum or interrupt an ongoing drag.
        // Neither transition should click the item underneath the pointer.
        suppressTap = coasting || (origin != nil && (suppressTap || phase != .pending))
        coasting = false
        velocity = 0
        remainder = 0
        secondTap = false
        if let tap = lastTap, points.count == 1 {
            secondTap = time - tap.time < 0.28 &&
                hypot(sample.center.x - tap.center.x, sample.center.y - tap.center.y) < 36
        }
        lastTap = nil
        origin = sample
        previous = sample
        phase = .pending
        return release ? [.release] : []
    }

    public mutating func hold() -> [Action] {
        guard origin?.count == 1, phase == .pending, !suppressTap else { return [] }
        phase = .dragging
        return [.press]
    }

    public mutating func move(_ points: [CGPoint], at time: TimeInterval) -> [Action] {
        guard let start = origin, let last = previous, points.count == start.count, phase != .consumed else { return [] }
        let sample = Sample(points, time)
        let x = sample.center.x - start.center.x, y = sample.center.y - start.center.y
        let dx = sample.center.x - last.center.x, dy = sample.center.y - last.center.y
        let dt = max(1.0 / 240, time - last.time)
        var actions: [Action] = []
        switch (points.count, threeFingerDrag) {
        case (1, _), (3, true):
            if phase == .pending {
                guard hypot(x, y) >= 3 else { return [] }
                if start.count == 3 {
                    phase = .dragging
                    actions = [.press]
                } else if secondTap { actions = hold() }
                if phase == .pending { phase = .moving }
            }
            let speed = hypot(dx, dy) / dt
            let gain = 0.46 + 1.65 * min(1, speed / 850)
            actions.append(.move(CGSize(width: dx * gain, height: dy * gain)))
        case (2, _):
            if phase == .pending {
                let separation = abs(sample.span - start.span)
                if separation >= 6 && separation > hypot(x, y) {
                    phase = .pinching
                } else if max(abs(x), abs(y)) >= 7 {
                    horizontal = abs(x) > abs(y)
                    phase = .scrolling
                } else { return [] }
            }
            if phase == .pinching {
                actions = [.zoom(anchor: start.center, center: sample.center, scale: sample.span / max(1, start.span))]
            } else {
                let distance = horizontal ? dx : dy
                let instantaneous = min(1800, max(-1800, distance / dt))
                velocity = velocity * 0.55 + instantaneous * 0.45
                actions = wheel(distance)
            }
        case (3, false):
            guard max(abs(x), abs(y)) >= 48 else { return [] }
            phase = .consumed
            let key = abs(x) > abs(y) ? (x < 0 ? RFBKeySym.right : RFBKeySym.left)
                                       : (y < 0 ? RFBKeySym.up : RFBKeySym.down)
            actions = [.controlArrow(key)]
        default: break
        }
        previous = sample
        return actions
    }

    public mutating func end(at time: TimeInterval, momentum: Bool = true) -> [Action] {
        guard let start = origin, let last = previous else { return [] }
        defer { origin = nil; previous = nil; phase = .pending }
        switch phase {
        case .pending where time - start.time < 0.32 && !suppressTap:
            if start.count == 2 { return [.secondaryClick] }
            if start.count == 1 {
                lastTap = Sample([start.center], time)
                return [.click]
            }
        case .dragging: return [.release]
        case .scrolling:
            coasting = momentum && abs(velocity) >= 180 && time - last.time < 0.075
        default: break
        }
        return []
    }

    public mutating func coast(seconds: TimeInterval) -> [Action] {
        guard coasting else { return [] }
        guard seconds > 0, seconds < 0.1 else { coasting = false; return [] }
        let next = velocity * exp(-7 * seconds)
        let distance = (velocity - next) / 7
        velocity = next
        if abs(next) < 40 { coasting = false }
        return wheel(distance)
    }

    private mutating func wheel(_ distance: CGFloat) -> [Action] {
        remainder += distance
        let ticks = Int(remainder / 14)
        remainder -= CGFloat(ticks) * 14
        guard ticks != 0 else { return [] }
        return [.wheel(horizontal: horizontal, ticks: min(12, max(-12, ticks)))]
    }

    /// A swipe must send a balanced shortcut without releasing a held Control key.
    public static func shortcut(_ key: UInt32, controlHeld: Bool) -> [RFBInputQueue.Event] {
        let pair: [RFBInputQueue.Event] = [.key(key, true), .key(key, false)]
        if controlHeld { return pair }
        return [.key(RFBKeySym.controlLeft, true)] + pair + [.key(RFBKeySym.controlLeft, false)]
    }

    public mutating func cancel() -> [Action] {
        let release = phase == .dragging
        let drag = threeFingerDrag
        self = Self()
        threeFingerDrag = drag
        return release ? [.release] : []
    }
}
