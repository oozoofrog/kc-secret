import MetalKit
import RFBKit
import SwiftUI
import UIKit

/// SwiftUI bridge hosting the Metal framebuffer view, multi-touch Trackpad/Direct Touch gestures,
/// pinch-to-zoom/pan, and hardware + software keyboard input.
struct VNCViewportView: UIViewRepresentable {
    let session: VNCSessionController

    func makeUIView(context: Context) -> VNCInteractiveCanvasView {
        let view = VNCInteractiveCanvasView(session: session)
        return view
    }

    func updateUIView(_ uiView: VNCInteractiveCanvasView, context: Context) {
        uiView.syncFromSession()
    }
}

/// Interactive UIKit canvas owning the `MTKView`, gesture recognizers, virtual trackpad cursor,
/// and hardware/software keyboard event handlers.
@MainActor
final class VNCInteractiveCanvasView: UIView, UIGestureRecognizerDelegate, UIKeyInput {
    private let session: VNCSessionController
    private let mtkView = MTKView(frame: .zero, device: MTLCreateSystemDefaultDevice())
    private let cursorLayer = CAShapeLayer()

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
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) {
        fatalError("init(coder:) has not been implemented")
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        if window != nil {
            becomeFirstResponder()
        }
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        session.renderer.transform.viewSize = bounds.size
        session.renderer.transform.clamp()
        updateCursorOverlay()
    }

    func syncFromSession() {
        if session.isSoftwareKeyboardVisible != allowSoftwareKeyboard {
            allowSoftwareKeyboard = session.isSoftwareKeyboardVisible
            if allowSoftwareKeyboard {
                becomeFirstResponder()
            } else {
                resignFirstResponder()
                // Re-acquire hardware keyboard focus without software keyboard inputView.
                DispatchQueue.main.async { [weak self] in
                    self?.becomeFirstResponder()
                }
            }
        }
        updateCursorOverlay()
    }

    // MARK: - First Responder & Software Keyboard (UIKeyInput)

    override var canBecomeFirstResponder: Bool { true }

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

    // MARK: - Gestures (Trackpad Mode, Direct Touch Mode, Two-Finger Scroll/Right-Click, Pinch Zoom & Pan)

    private func setupGestures() {
        let singleTap = UITapGestureRecognizer(target: self, action: #selector(handleSingleTap(_:)))
        singleTap.numberOfTapsRequired = 1
        singleTap.numberOfTouchesRequired = 1

        let doubleTap = UITapGestureRecognizer(target: self, action: #selector(handleDoubleTap(_:)))
        doubleTap.numberOfTapsRequired = 2
        doubleTap.numberOfTouchesRequired = 1
        singleTap.require(toFail: doubleTap)

        let twoFingerTap = UITapGestureRecognizer(target: self, action: #selector(handleTwoFingerTap(_:)))
        twoFingerTap.numberOfTapsRequired = 1
        twoFingerTap.numberOfTouchesRequired = 2

        let oneFingerPan = UIPanGestureRecognizer(target: self, action: #selector(handleOneFingerPan(_:)))
        oneFingerPan.minimumNumberOfTouches = 1
        oneFingerPan.maximumNumberOfTouches = 1

        let longPressDrag = UILongPressGestureRecognizer(target: self, action: #selector(handleLongPressDrag(_:)))
        longPressDrag.minimumPressDuration = 0.32
        longPressDrag.allowableMovement = 14

        let twoFingerPan = UIPanGestureRecognizer(target: self, action: #selector(handleTwoFingerPan(_:)))
        twoFingerPan.minimumNumberOfTouches = 2
        twoFingerPan.maximumNumberOfTouches = 2
        twoFingerPan.delegate = self

        let pinch = UIPinchGestureRecognizer(target: self, action: #selector(handlePinch(_:)))
        pinch.delegate = self

        addGestureRecognizer(singleTap)
        addGestureRecognizer(doubleTap)
        addGestureRecognizer(twoFingerTap)
        addGestureRecognizer(oneFingerPan)
        addGestureRecognizer(longPressDrag)
        addGestureRecognizer(twoFingerPan)
        addGestureRecognizer(pinch)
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
        if !isFirstResponder {
            becomeFirstResponder()
        }
        switch session.inputMode {
        case .trackpad:
            session.click(button: .left, count: 1)
        case .directTouch:
            if let remote = session.renderer.transform.viewPointToRemotePixel(gesture.location(in: self)) {
                session.click(button: .left, at: remote, count: 1)
            }
        }
        updateCursorOverlay()
    }

    @objc private func handleDoubleTap(_ gesture: UITapGestureRecognizer) {
        switch session.inputMode {
        case .trackpad:
            session.click(button: .left, count: 2)
        case .directTouch:
            if let remote = session.renderer.transform.viewPointToRemotePixel(gesture.location(in: self)) {
                session.click(button: .left, at: remote, count: 2)
            }
        }
        updateCursorOverlay()
    }

    @objc private func handleTwoFingerTap(_ gesture: UITapGestureRecognizer) {
        switch session.inputMode {
        case .trackpad:
            session.click(button: .right, count: 1)
        case .directTouch:
            if let remote = session.renderer.transform.viewPointToRemotePixel(gesture.location(in: self)) {
                session.click(button: .right, at: remote, count: 1)
            }
        }
        updateCursorOverlay()
    }

    @objc private func handleOneFingerPan(_ gesture: UIPanGestureRecognizer) {
        let location = gesture.location(in: self)

        switch session.inputMode {
        case .trackpad:
            switch gesture.state {
            case .began:
                lastPanPoint = location
            case .changed:
                let dx = location.x - lastPanPoint.x
                let dy = location.y - lastPanPoint.y
                lastPanPoint = location
                session.moveCursor(by: CGSize(width: dx, height: dy))
                updateCursorOverlay()
            default:
                break
            }

        case .directTouch:
            guard let remote = session.renderer.transform.viewPointToRemotePixel(location) else { return }
            switch gesture.state {
            case .began:
                session.beginDrag(button: .left, at: remote)
            case .changed:
                session.setCursorPosition(remote)
            case .ended, .cancelled, .failed:
                session.endDrag()
            default:
                break
            }
        }
    }

    @objc private func handleLongPressDrag(_ gesture: UILongPressGestureRecognizer) {
        guard session.inputMode == .trackpad else { return }
        let location = gesture.location(in: self)
        switch gesture.state {
        case .began:
            lastPanPoint = location
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            session.beginDrag(button: .left)
        case .changed:
            let dx = location.x - lastPanPoint.x
            let dy = location.y - lastPanPoint.y
            lastPanPoint = location
            session.moveCursor(by: CGSize(width: dx, height: dy))
            updateCursorOverlay()
        case .ended, .cancelled, .failed:
            session.endDrag()
        default:
            break
        }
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
