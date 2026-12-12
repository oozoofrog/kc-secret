import MetalKit
import RFBKit
import SwiftUI
import UIKit

/// SwiftUI bridge hosting the Metal framebuffer view, multi-touch Trackpad/Direct Touch gestures,
/// pinch-to-zoom/pan, and hardware + software keyboard input.
struct VNCViewportView: UIViewRepresentable {
    let session: VNCSessionController
    @AppStorage("vnc.trackpad.speed") private var speed = 1.0
    @AppStorage("vnc.trackpad.momentum") private var momentum = true
    @AppStorage("vnc.trackpad.drag") private var drag = false

    func makeUIView(context: Context) -> VNCInteractiveCanvasView {
        let view = VNCInteractiveCanvasView(session: session)
        return view
    }

    func updateUIView(_ uiView: VNCInteractiveCanvasView, context: Context) {
        uiView.syncFromSession(speed: speed, momentum: momentum, drag: drag)
    }
}

/// Interactive UIKit canvas owning the `MTKView`, gesture recognizers, virtual trackpad cursor,
/// and hardware/software keyboard event handlers.
@MainActor
final class VNCInteractiveCanvasView: UIView, UIGestureRecognizerDelegate, UIKeyInput {
    private let session: VNCSessionController
    private let mtkView = MTKView(frame: .zero, device: MTLCreateSystemDefaultDevice())
    private let cursorLayer = CAShapeLayer()

    private var pad = RFBTrackpad()
    private var chordEnded = false
    private var pointerSpeed: CGFloat = 1
    private var momentumEnabled = true
    private var contacts = Set<UITouch>()
    private var holding: Task<Void, Never>?
    private var momentumLink: CADisplayLink?
    private var lastTick: CFTimeInterval = 0
    private var padTransform = VNCViewportTransform()
    private var lastPanPoint: CGPoint = .zero
    private var lastScrollAccum: CGPoint = .zero
    private var pinchBaseZoom: CGFloat = 1.0
    private var pinchAnchorPoint: CGPoint = .zero
    private var pinchBasePan: CGSize = .zero
    private var allowSoftwareKeyboard = false

    // MARK: - UITextInputTraits (keep software keyboard raw & predictable for remote macOS)

    var autocorrectionType: UITextAutocorrectionType = .no
    var autocapitalizationType: UITextAutocapitalizationType = .none
    var spellCheckingType: UITextSpellCheckingType = .no
    var smartQuotesType: UITextSmartQuotesType = .no
    var smartDashesType: UITextSmartDashesType = .no
    var smartInsertDeleteType: UITextSmartInsertDeleteType = .no

    init(session: VNCSessionController) {
        self.session = session
        super.init(frame: .zero)
        // The SwiftUI session view paints the token canvas behind the Metal layer.
        backgroundColor = .clear
        isMultipleTouchEnabled = true

        mtkView.translatesAutoresizingMaskIntoConstraints = false
        mtkView.isUserInteractionEnabled = false
        addSubview(mtkView)
        NSLayoutConstraint.activate([
            mtkView.leadingAnchor.constraint(equalTo: leadingAnchor),
            mtkView.trailingAnchor.constraint(equalTo: trailingAnchor),
            mtkView.topAnchor.constraint(equalTo: topAnchor),
            mtkView.bottomAnchor.constraint(equalTo: bottomAnchor),
        ])

        session.renderer.attach(to: mtkView)
        setupCursorOverlay()
        setupGestures()
        NotificationCenter.default.addObserver(self, selector: #selector(cancelPad),
            name: UIApplication.willResignActiveNotification, object: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        if window == nil { cancelPad() }
        if let window {
            mtkView.preferredFramesPerSecond = window.windowScene?.screen.maximumFramesPerSecond ?? 60
            session.renderer.requestRender()
            becomeFirstResponder()
        }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        session.renderer.transform.viewSize = bounds.size
        session.renderer.transform.clamp()
        updateCursorOverlay()
    }

    func syncFromSession(speed: Double, momentum: Bool, drag: Bool) {
        pointerSpeed = speed
        momentumEnabled = momentum
        if drag != pad.threeFingerDrag || (!momentum && pad.coasting) { cancelPad() }
        pad.threeFingerDrag = drag
        if !session.isConnected || session.inputMode != .trackpad { cancelPad() }
        if session.isSoftwareKeyboardVisible != allowSoftwareKeyboard {
            allowSoftwareKeyboard = session.isSoftwareKeyboardVisible
            if isFirstResponder {
                reloadInputViews()
            } else if window != nil {
                becomeFirstResponder()
            }
        }
        updateCursorOverlay()
    }

    // MARK: - First Responder & Software Keyboard (UIKeyInput)

    override var canBecomeFirstResponder: Bool { true }
    override var editingInteractionConfiguration: UIEditingInteractionConfiguration { .none }

    /// Hide the on-screen keyboard unless the user explicitly toggled it, while still receiving
    /// hardware keyboard `pressesBegan` / `pressesEnded` events as first responder.
    override var inputView: UIView? {
        allowSoftwareKeyboard ? nil : UIView(frame: .zero)
    }

    var hasText: Bool { true }

    func insertText(_ text: String) {
        session.typeText(text)
    }

    func deleteBackward() {
        session.tapKey(keySym: RFBKeySym.backSpace)
    }

    // MARK: - Hardware Keyboard (`pressesBegan` / `pressesEnded`)

    override func pressesBegan(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        var handled = false
        for press in presses {
            guard let key = press.key else { continue }
            if let sym = RFBKeySym.fromUIKey(
                usage: key.keyCode,
                characters: key.characters,
                charactersIgnoringModifiers: key.charactersIgnoringModifiers
            ) {
                session.sendRawKeyEvent(keySym: sym, down: true)
                handled = true
            }
        }
        if !handled {
            super.pressesBegan(presses, with: event)
        }
    }

    override func pressesEnded(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        var handled = false
        for press in presses {
            guard let key = press.key else { continue }
            if let sym = RFBKeySym.fromUIKey(
                usage: key.keyCode,
                characters: key.characters,
                charactersIgnoringModifiers: key.charactersIgnoringModifiers
            ) {
                session.sendRawKeyEvent(keySym: sym, down: false)
                handled = true
            }
        }
        if !handled {
            super.pressesEnded(presses, with: event)
        }
    }

    override func pressesCancelled(_ presses: Set<UIPress>, with event: UIPressesEvent?) {
        pressesEnded(presses, with: event)
    }

    // MARK: - Virtual Trackpad Cursor Overlay

    private func setupCursorOverlay() {
        let path = UIBezierPath(ovalIn: CGRect(x: -7, y: -7, width: 14, height: 14))
        cursorLayer.path = path.cgPath
        cursorLayer.fillColor = UIColor.white.withAlphaComponent(0.28).cgColor
        cursorLayer.strokeColor = UIColor.white.withAlphaComponent(0.95).cgColor
        cursorLayer.lineWidth = 2.0
        cursorLayer.shadowColor = UIColor.black.cgColor
        cursorLayer.shadowOpacity = 0.65
        cursorLayer.shadowRadius = 3
        cursorLayer.shadowOffset = .zero
        layer.addSublayer(cursorLayer)
    }

    private func updateCursorOverlay() {
        let shouldShow = session.inputMode == .trackpad && session.isConnected && session.remoteSize != .zero
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        cursorLayer.isHidden = !shouldShow
        if shouldShow,
           let viewPt = session.renderer.transform.remotePixelToViewPoint(session.cursorPosition) {
            cursorLayer.position = viewPt
        }
        CATransaction.commit()
    }

    // MARK: - Relative trackpad input

    private var points: [CGPoint] { contacts.map { $0.location(in: self) } }

    override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard session.isConnected, session.inputMode == .trackpad else { return }
        if !isFirstResponder { becomeFirstResponder() }
        stopMomentum()
        holding?.cancel()
        if contacts.isEmpty { chordEnded = false }
        contacts.formUnion(touches)
        guard !chordEnded else { return }
        padTransform = session.renderer.transform
        performPad(pad.begin(points, at: event?.timestamp ?? CACurrentMediaTime()))
        if contacts.count == 1 {
            holding = Task { [weak self] in
                do { try await Task.sleep(for: .milliseconds(320)) } catch { return }
                guard let self, session.inputMode == .trackpad, session.isConnected else { return }
                performPad(pad.hold())
            }
        }
    }

    override func touchesMoved(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard !chordEnded, !contacts.isDisjoint(with: touches) else { return }
        performPad(pad.move(points, at: event?.timestamp ?? CACurrentMediaTime()))
    }

    override func touchesEnded(_ touches: Set<UITouch>, with event: UIEvent?) {
        guard !contacts.isDisjoint(with: touches) else { return }
        holding?.cancel()
        // End the entire chord on first lift. Remaining contacts cannot emit a click.
        contacts.subtract(touches)
        guard !chordEnded else { return }
        chordEnded = true
        performPad(pad.end(at: event?.timestamp ?? CACurrentMediaTime(),
                           momentum: momentumEnabled && !UIAccessibility.isReduceMotionEnabled))
        if pad.coasting {
            let link = CADisplayLink(target: self, selector: #selector(momentumTick(_:)))
            lastTick = CACurrentMediaTime()
            momentumLink = link
            link.add(to: .main, forMode: .common)
        }
    }

    override func touchesCancelled(_ touches: Set<UITouch>, with event: UIEvent?) {
        cancelPad()
    }

    @objc private func cancelPad() {
        stopMomentum()
        holding?.cancel()
        contacts.removeAll()
        performPad(pad.cancel())
    }

    private func stopMomentum() {
        momentumLink?.invalidate()
        momentumLink = nil
    }

    @objc private func momentumTick(_ link: CADisplayLink) {
        guard session.isConnected, session.inputMode == .trackpad else { cancelPad(); return }
        let now = link.targetTimestamp
        performPad(pad.coast(seconds: now - lastTick))
        lastTick = now
        if !pad.coasting { stopMomentum() }
    }

    private func performPad(_ actions: [RFBTrackpad.Action]) {
        guard !actions.isEmpty else { return }
        for action in actions {
            switch action {
            case .click: session.click(button: .left)
            case .secondaryClick: session.click(button: .right)
            case .press:
                session.beginDrag()
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
            case .release: session.endDrag()
            case .move(let delta):
                session.moveCursor(by: CGSize(width: delta.width * pointerSpeed, height: delta.height * pointerSpeed))
            case let .wheel(horizontal, ticks):
                let direction: CGFloat = ticks > 0 ? 1 : -1
                for _ in 0..<abs(ticks) {
                    session.scroll(deltaX: horizontal ? direction : 0, deltaY: horizontal ? 0 : direction)
                }
            case let .zoom(anchor, center, scale):
                let zoom = min(VNCViewportTransform.maxZoom, max(1, padTransform.zoomScale * scale))
                let ratio = zoom / padTransform.zoomScale
                let rect = padTransform.contentRect
                var transform = padTransform
                transform.fillsView = false
                transform.zoomScale = zoom
                transform.panOffset = CGSize(
                    width: center.x - bounds.midX - (anchor.x - rect.midX) * ratio,
                    height: center.y - bounds.midY - (anchor.y - rect.midY) * ratio
                )
                transform.clamp()
                session.renderer.transform = transform
            case .controlArrow(let key):
                session.sendControlArrow(key)
            }
        }
        updateCursorOverlay()
    }

    // MARK: - Direct touch

    private func setupGestures() {
        let singleTap = UITapGestureRecognizer(target: self, action: #selector(handleSingleTap(_:)))
        singleTap.numberOfTapsRequired = 1
        singleTap.numberOfTouchesRequired = 1

        // Deliver each tap immediately. macOS counts consecutive clicks.

        let twoFingerTap = UITapGestureRecognizer(target: self, action: #selector(handleTwoFingerTap(_:)))
        twoFingerTap.numberOfTapsRequired = 1
        twoFingerTap.numberOfTouchesRequired = 2

        let oneFingerPan = UIPanGestureRecognizer(target: self, action: #selector(handleOneFingerPan(_:)))
        oneFingerPan.minimumNumberOfTouches = 1
        oneFingerPan.maximumNumberOfTouches = 1

        let twoFingerPan = UIPanGestureRecognizer(target: self, action: #selector(handleTwoFingerPan(_:)))
        twoFingerPan.minimumNumberOfTouches = 2
        twoFingerPan.maximumNumberOfTouches = 2

        let pinch = UIPinchGestureRecognizer(target: self, action: #selector(handlePinch(_:)))

        for recognizer in [singleTap, twoFingerTap, oneFingerPan, twoFingerPan, pinch] as [UIGestureRecognizer] {
            recognizer.delegate = self
            addGestureRecognizer(recognizer)
        }
    }

    func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldReceive touch: UITouch) -> Bool {
        session.inputMode == .directTouch
    }

    func gestureRecognizer(
        _ gestureRecognizer: UIGestureRecognizer,
        shouldRecognizeSimultaneouslyWith otherGestureRecognizer: UIGestureRecognizer
    ) -> Bool {
        // Allow simultaneous pinch-to-zoom and two-finger pan for smooth viewport navigation.
        if (gestureRecognizer is UIPinchGestureRecognizer && otherGestureRecognizer is UIPanGestureRecognizer)
            || (gestureRecognizer is UIPanGestureRecognizer && otherGestureRecognizer is UIPinchGestureRecognizer) {
            return true
        }
        return false
    }

    @objc private func handleSingleTap(_ gesture: UITapGestureRecognizer) {
        if !isFirstResponder { becomeFirstResponder() }
        if let remote = session.renderer.transform.viewPointToRemotePixel(gesture.location(in: self)) {
            session.click(button: .left, at: remote)
        }
    }

    @objc private func handleTwoFingerTap(_ gesture: UITapGestureRecognizer) {
        if let remote = session.renderer.transform.viewPointToRemotePixel(gesture.location(in: self)) {
            session.click(button: .right, at: remote)
        }
    }

    @objc private func handleOneFingerPan(_ gesture: UIPanGestureRecognizer) {
        if gesture.state == .ended || gesture.state == .cancelled || gesture.state == .failed {
            session.endDrag()
            return
        }
        guard let remote = session.renderer.transform.viewPointToRemotePixel(gesture.location(in: self)) else { return }
        if gesture.state == .began { session.beginDrag(at: remote) }
        if gesture.state == .changed { session.setCursorPosition(remote) }
    }

    @objc private func handleTwoFingerPan(_ gesture: UIPanGestureRecognizer) {
        let translation = gesture.translation(in: self)

        // When zoomed in, two-finger drag pans the viewport smoothly; at 1x zoom it sends RFB scroll wheel events.
        if session.renderer.transform.zoomScale > 1.02 {
            switch gesture.state {
            case .began:
                lastPanPoint = translation
            case .changed:
                let dx = translation.x - lastPanPoint.x
                let dy = translation.y - lastPanPoint.y
                lastPanPoint = translation
                session.renderer.transform.panOffset.width += dx
                session.renderer.transform.panOffset.height += dy
                session.renderer.transform.clamp()
                updateCursorOverlay()
            default:
                break
            }
            return
        }

        switch gesture.state {
        case .began:
            lastScrollAccum = .zero
        case .changed:
            let step: CGFloat = 18
            let dx = translation.x - lastScrollAccum.x
            let dy = translation.y - lastScrollAccum.y
            var scrollX: CGFloat = 0
            var scrollY: CGFloat = 0
            if abs(dx) >= step {
                scrollX = dx > 0 ? 1 : -1
                lastScrollAccum.x = translation.x
            }
            if abs(dy) >= step {
                scrollY = dy > 0 ? 1 : -1
                lastScrollAccum.y = translation.y
            }
            if scrollX != 0 || scrollY != 0 {
                let target = session.inputMode == .directTouch
                    ? session.renderer.transform.viewPointToRemotePixel(gesture.location(in: self))
                    : nil
                session.scroll(deltaX: scrollX, deltaY: scrollY, at: target)
            }
        default:
            break
        }
    }

    @objc private func handlePinch(_ gesture: UIPinchGestureRecognizer) {
        switch gesture.state {
        case .began:
            pinchBaseZoom = session.renderer.transform.zoomScale
            pinchBasePan = session.renderer.transform.panOffset
            pinchAnchorPoint = gesture.location(in: self)
        case .changed:
            let newZoom = min(max(pinchBaseZoom * gesture.scale, VNCViewportTransform.minZoom), VNCViewportTransform.maxZoom)
            let ratio = newZoom / max(pinchBaseZoom, 0.001)
            let center = CGPoint(x: bounds.midX, y: bounds.midY)
            let anchorDeltaX = pinchAnchorPoint.x - center.x
            let anchorDeltaY = pinchAnchorPoint.y - center.y

            session.renderer.transform.fillsView = false
            session.renderer.transform.zoomScale = newZoom
            session.renderer.transform.panOffset = CGSize(
                width: pinchBasePan.width * ratio - anchorDeltaX * (ratio - 1),
                height: pinchBasePan.height * ratio - anchorDeltaY * (ratio - 1)
            )
            session.renderer.transform.clamp()
            updateCursorOverlay()
        default:
            break
        }
    }
}
