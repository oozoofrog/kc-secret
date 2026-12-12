import Foundation

/// Only consecutive motion samples may supersede one another. Presses, releases,
/// scroll pulses and keyboard events are ordering barriers.
public struct RFBInputQueue: Sendable {
    public enum Event: Sendable, Equatable {
        case motion(RFBPointerButtonMask, Int, Int)
        case pointer(RFBPointerButtonMask, Int, Int)
        case key(UInt32, Bool)
    }
    private var events: [Event] = []
    public init() {}
    public var isEmpty: Bool { events.isEmpty }

    public mutating func append(_ event: Event) {
        if case .motion(let mask, _, _) = event,
           case .motion(let previous, _, _) = events.last, previous == mask {
            events[events.count - 1] = event
        } else {
            events.append(event)
        }
    }

    public mutating func drain() -> [Event] {
        let batch = events
        events = []
        return batch
    }
}
