import CoreGraphics
import Foundation
import KcSecretProtocol

@MainActor
public final class MacDisplayControl {
    typealias Mode = DisplayControl.Mode
    struct Screen {
        let id: CGDirectDisplayID
        let current: Mode
        let options: [Mode]
    }
    private struct Offer {
        let token: UUID
        let screen: Screen
        let expires: ContinuousClock.Instant
    }
    private struct Preview {
        let token: UUID
        let owner: UUID
        let screen: Screen
        let selected: Int32
    }
    private var offers: [UUID: Offer] = [:]
    private var preview: Preview?
    private var timer: Task<Void, Never>?
    private let read: () -> Screen?
    private let apply: (CGDirectDisplayID, Int32) -> Bool
    private let timeout: Duration

    public convenience init() {
        self.init(timeout: .seconds(30), read: Self.mainScreen, apply: Self.switchMode)
    }

    init(timeout: Duration, read: @escaping () -> Screen?, apply: @escaping (CGDirectDisplayID, Int32) -> Bool) {
        self.timeout = timeout
        self.read = read
        self.apply = apply
    }

    public func handle(_ request: DisplayControl.Request) -> DisplayControl.Result {
        let owner = request.device
        switch request.action {
        case .list:
            guard preview == nil, let screen = read() else { return .failed("Mac에서 다른 해상도를 적용 중이거나 화면을 찾지 못했습니다.") }
            let token = UUID()
            offers[owner] = Offer(token: token, screen: screen, expires: .now + .seconds(120))
            return .modes(token: token, current: screen.current.id, options: screen.options)
        case let .preview(token, mode):
            guard preview == nil, let offer = offers[owner], offer.token == token, offer.expires > .now,
                  let current = read(), current.id == offer.screen.id, current.current.id == offer.screen.current.id,
                  offer.screen.options.contains(where: { $0.id == mode }), current.options.contains(where: { $0.id == mode })
            else { return .failed("화면 정보가 변경됐습니다. 목록을 다시 여세요.") }
            offers.removeAll()
            guard apply(current.id, mode) else { return .failed("Mac에서 이 해상도를 적용하지 못했습니다.") }
            let ticket = UUID()
            preview = Preview(token: ticket, owner: owner, screen: current, selected: mode)
            timer = Task { [weak self, timeout] in
                do { try await Task.sleep(for: timeout) } catch { return }
                guard self?.preview?.token == ticket else { return }
                _ = self?.finish(restore: true)
            }
            return .previewing(token: ticket)
        case let .keep(token), let .restore(token):
            guard let preview, preview.token == token, preview.owner == owner else {
                return .failed("확인 시간이 지났습니다. 현재 해상도를 다시 확인하세요.")
            }
            let restore: Bool
            if case .restore = request.action { restore = true } else { restore = false }
            return finish(restore: restore) ? .done : .failed("Mac에서 현재 해상도를 확인하세요.")
        }
    }

    public func stop() {
        offers.removeAll()
        _ = finish(restore: true)
    }

    private func finish(restore: Bool) -> Bool {
        timer?.cancel()
        timer = nil
        guard let pending = preview else { return false }
        preview = nil
        // Don't undo an independent change made locally or on a newly attached monitor.
        guard let screen = read(), screen.id == pending.screen.id, screen.current.id == pending.selected else { return false }
        return !restore || apply(screen.id, pending.screen.current.id)
    }

    private static func describe(_ mode: CGDisplayMode) -> Mode {
        Mode(id: mode.ioDisplayModeID, width: mode.width, height: mode.height,
             pixelWidth: mode.pixelWidth, pixelHeight: mode.pixelHeight, hz: Int(mode.refreshRate.rounded()))
    }

    // The default list can omit the active HiDPI mode if a 1× mode shares its logical size.
    private static func allModes(_ id: CGDirectDisplayID) -> [CGDisplayMode]? {
        let options = [kCGDisplayShowDuplicateLowResolutionModes as String: true] as CFDictionary
        return CGDisplayCopyAllDisplayModes(id, options) as? [CGDisplayMode]
    }

    static func mainScreen() -> Screen? {
        let id = CGMainDisplayID()
        guard let active = CGDisplayCopyDisplayMode(id),
              let modes = allModes(id) else { return nil }
        let current = describe(active)
        let candidates = modes.filter { $0.isUsableForDesktopGUI() }.map(describe)
        guard candidates.contains(where: { $0.id == current.id }) else { return nil }
        var options: [Mode] = [current]
        for mode in candidates.sorted(by: { $0.hz > $1.hz }) {
            if !options.contains(where: { $0.width == mode.width && $0.height == mode.height &&
                $0.pixelWidth == mode.pixelWidth && $0.pixelHeight == mode.pixelHeight }) {
                options.append(mode)
            }
        }
        return Screen(id: id, current: current, options: options.sorted { $0.pixelWidth * $0.pixelHeight < $1.pixelWidth * $1.pixelHeight })
    }

    static func switchMode(_ display: CGDirectDisplayID, _ id: Int32) -> Bool {
        guard display == CGMainDisplayID(),
              let modes = allModes(display),
              let mode = modes.first(where: { $0.ioDisplayModeID == id && $0.isUsableForDesktopGUI() })
        else { return false }
        return CGDisplaySetDisplayMode(display, mode, nil) == .success
    }
}
