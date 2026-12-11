import CoreGraphics
import Foundation
import KcSecretDomain
import Observation
import RFBKit
import UIKit

/// Touch interaction mode for the remote desktop viewport.
enum VNCInputMode: String, CaseIterable, Identifiable, Sendable {
    case trackpad
    case directTouch

    var id: String { rawValue }

    var label: String {
        switch self {
        case .trackpad: return "트랙패드"
        case .directTouch: return "직접 터치"
        }
    }

    var systemImage: String {
        switch self {
        case .trackpad: return "hand.draw"
        case .directTouch: return "hand.point.up.left"
        }
    }
}

/// Active modifier keys toggled from the compact on-screen modifier bar.
struct StickyModifiers: OptionSet, Sendable, Equatable {
    let rawValue: UInt8

    static let command = StickyModifiers(rawValue: 1 << 0)
    static let option = StickyModifiers(rawValue: 1 << 1)
    static let control = StickyModifiers(rawValue: 1 << 2)
    static let shift = StickyModifiers(rawValue: 1 << 3)

    var keySyms: [UInt32] {
        var result: [UInt32] = []
        if contains(.command) { result.append(RFBKeySym.commandLeft) }
        if contains(.option) { result.append(RFBKeySym.optionLeft) }
        if contains(.control) { result.append(RFBKeySym.controlLeft) }
        if contains(.shift) { result.append(RFBKeySym.shiftLeft) }
        return result
    }
}

extension RemoteTrustRequirement {
    /// Client-side RFB policy enforced by `RFBClient` before any credential is sent.
    var rfbTrustPolicy: RFBTrustPolicy {
        switch self {
        case .strictAppleARD: return .requireAppleARD
        case .allowLegacyVNC: return .allowVNCAuth
        case .allowUnauthenticated: return .allowUnauthenticated
        }
    }
}

extension RemoteHostProfile {
    func makeRFBAuthMethod(password: String) -> RFBAuthMethod {
        switch authKind {
        case .appleAccountARD:
            return .appleDH(username: username, password: password)
        case .vncPassword:
            return .vncPassword(password)
        case .none:
            return .none
        }
    }
}

/// Manages a live VNC session: connects `RFBClient`, drives `VNCMetalRenderer` partial updates,
/// coordinates Trackpad / Direct Touch pointer state, hardware + on-screen keyboard input, and clipboard sync.
@MainActor
@Observable
final class VNCSessionController {
    static let tailscaleRequiredMessage =
        "Tailscale 주소만 허용하도록 설정되어 연결을 막았습니다. 편집에서 Tailscale 주소로 바꾸거나 ‘Tailscale 주소만 허용’을 끄세요."

    let profile: RemoteHostProfile
    let renderer = VNCMetalRenderer()

    private(set) var connectionState: RFBConnectionState = .disconnected
    private(set) var remoteSize: CGSize = .zero
    private(set) var lastClipboardNotice: String?
    private(set) var framesReceived: Int = 0
    private(set) var rectsReceived: Int = 0
    private(set) var renderedDraws: Int = 0
    private(set) var hasNonBlackPixels: Bool = false
    private(set) var rfbDebugLine: String = ""
    private(set) var serverPixelFormatSummary: String = ""

    var inputMode: VNCInputMode = .trackpad
    var stickyModifiers: StickyModifiers = []
    /// Virtual cursor position in remote framebuffer pixels (used in Trackpad Mode).
    var cursorPosition: CGPoint = .zero
    var isSoftwareKeyboardVisible: Bool = false

    private var client: RFBClient?
    private var eventTask: Task<Void, Never>?
    private var activeButtons: RFBPointerButtonMask = []
    private let passwordProvider: @MainActor (RemoteHostProfile) async throws -> String
    private let onConnected: @MainActor (UUID) -> Void

    init(
        profile: RemoteHostProfile,
        passwordProvider: @escaping @MainActor (RemoteHostProfile) async throws -> String,
        onConnected: @escaping @MainActor (UUID) -> Void
    ) {
        self.profile = profile
        self.passwordProvider = passwordProvider
        self.onConnected = onConnected
    }

    var isConnected: Bool {
        if case .connected = connectionState { return true }
        return false
    }

    var debugTelemetrySummary: String? {
        #if DEBUG
        guard isConnected else { return nil }
        let pso = renderer.hasPipeline ? "PSO:OK" : "PSO:NIL"
        let px = hasNonBlackPixels ? "PX" : "BLK"
        return "F\(framesReceived)/R\(rectsReceived)/D\(renderedDraws) \(px) \(pso) \(serverPixelFormatSummary) | \(rfbDebugLine)"
        #else
        return nil
        #endif
    }

    var statusLabel: String {
        switch connectionState {
        case .disconnected: return "연결 끊김"
        case .connecting: return "\(profile.endpointSummary)에 연결 중…"
        case .authenticating: return "인증 중 · \(profile.authKind.koreanTitle)…"
        case .connected(let info):
            return "연결됨 · \(info.width)×\(info.height)"
        case .failed(let message): return message
        }
    }

    func connect() {
        disconnect()

        // Fail closed before any socket is opened when the host policy demands a Tailscale peer.
        if profile.requireTailscalePeer && !profile.isTailscaleHost {
            connectionState = .failed(Self.tailscaleRequiredMessage)
            return
        }

        connectionState = .connecting
        let profile = profile
        eventTask = Task { [weak self] in
            let password: String
            do {
                password = profile.authKind.requiresPassword
                    ? try await self?.passwordProvider(profile) ?? ""
                    : ""
            } catch {
                guard !Task.isCancelled else { return }
                self?.connectionState = .failed("암호를 가져오지 못했습니다. \(error.localizedDescription)")
                return
            }
            guard !Task.isCancelled, let self else { return }
            await self.run(profile: profile, password: password)
        }
    }

    private func run(profile: RemoteHostProfile, password: String) async {
        let config = RFBClientConfiguration(
            authMethod: profile.makeRFBAuthMethod(password: password),
            sharedSession: true,
            preferredPixelFormat: .bgra32,
            encodings: [.zlib, .copyRect, .raw, .desktopSize],
            trustPolicy: profile.trustRequirement.rfbTrustPolicy
        )

        let newClient = RFBClient(host: profile.host, port: profile.port, configuration: config)
        client = newClient

        let stream = await newClient.events()
        let connectTask = Task {
            try? await newClient.connect()
        }
        for await event in stream {
            guard !Task.isCancelled else { break }
            handleEvent(event, from: newClient)
        }
        connectTask.cancel()
    }

    func disconnect() {
        eventTask?.cancel()
        eventTask = nil
        stickyModifiers = []
        activeButtons = []

        let existing = client
        client = nil
        framesReceived = 0
        rectsReceived = 0
        renderedDraws = 0
        hasNonBlackPixels = false
        rfbDebugLine = ""
        serverPixelFormatSummary = ""
        renderer.clearTexture()
        connectionState = .disconnected

        if let existing {
            Task { await existing.disconnect() }
        }
    }

    func resetZoom() {
        renderer.transform.reset()
    }

    func requestFullRefresh() {
        guard let client else { return }
        Task { [weak self] in
            try? await client.requestFramebufferUpdate(incremental: false)
            try? await Task.sleep(for: .milliseconds(300))
            if let self {
                self.rfbDebugLine = await client.debugSnapshot()
            }
        }
    }

    func switchEncodingsAndRefresh(_ encodings: [RFBEncoding]) {
        guard let client else { return }
        Task { [weak self] in
            try? await client.setEncodings(encodings)
            try? await client.requestFramebufferUpdate(incremental: false)
            try? await Task.sleep(for: .milliseconds(300))
            if let self {
                self.rfbDebugLine = await client.debugSnapshot()
            }
        }
    }

    // MARK: - Pointer & Touch Actions

    func moveCursor(by deltaInViewPoints: CGSize) {
        guard remoteSize.width > 0, remoteSize.height > 0 else { return }
        let contentRect = renderer.transform.contentRect
        let scaleX = contentRect.width > 0 ? remoteSize.width / contentRect.width : 1.0
        let scaleY = contentRect.height > 0 ? remoteSize.height / contentRect.height : 1.0
        // Slight trackpad gain for comfortable full-screen travel.
        let gain: CGFloat = 1.35
        let nextX = min(max(cursorPosition.x + deltaInViewPoints.width * scaleX * gain, 0), remoteSize.width - 1)
        let nextY = min(max(cursorPosition.y + deltaInViewPoints.height * scaleY * gain, 0), remoteSize.height - 1)
        cursorPosition = CGPoint(x: nextX, y: nextY)
        sendPointer(buttons: activeButtons, at: cursorPosition)
    }

    func setCursorPosition(_ remotePoint: CGPoint, buttons: RFBPointerButtonMask? = nil) {
        guard remoteSize.width > 0, remoteSize.height > 0 else { return }
        let clamped = CGPoint(
            x: min(max(remotePoint.x, 0), remoteSize.width - 1),
            y: min(max(remotePoint.y, 0), remoteSize.height - 1)
        )
        cursorPosition = clamped
        if let buttons {
            activeButtons = buttons
        }
        sendPointer(buttons: activeButtons, at: clamped)
    }

    func click(button: RFBPointerButtonMask, at remotePoint: CGPoint? = nil, count: Int = 1) {
        let target = remotePoint ?? cursorPosition
        cursorPosition = target
        Task { [weak self] in
            guard let self, let client = self.client else { return }
            let x = Int(target.x.rounded())
            let y = Int(target.y.rounded())
            for _ in 0..<count {
                try? await client.sendPointerEvent(buttons: button, x: x, y: y)
                try? await Task.sleep(for: .milliseconds(25))
                try? await client.sendPointerEvent(buttons: [], x: x, y: y)
                if count > 1 {
                    try? await Task.sleep(for: .milliseconds(35))
                }
            }
        }
    }

    func beginDrag(button: RFBPointerButtonMask = .left, at remotePoint: CGPoint? = nil) {
        let target = remotePoint ?? cursorPosition
        setCursorPosition(target, buttons: button)
    }

    func endDrag() {
        activeButtons = []
        sendPointer(buttons: [], at: cursorPosition)
    }

    func scroll(deltaX: CGFloat, deltaY: CGFloat, at remotePoint: CGPoint? = nil) {
        let target = remotePoint ?? cursorPosition
        var mask: RFBPointerButtonMask = []
        if deltaY > 0 {
            mask.insert(.scrollUp)
        } else if deltaY < 0 {
            mask.insert(.scrollDown)
        }
        if deltaX > 0 {
            mask.insert(.scrollLeft)
        } else if deltaX < 0 {
            mask.insert(.scrollRight)
        }
        guard !mask.isEmpty else { return }
        Task { [weak self] in
            guard let self, let client = self.client else { return }
            let x = Int(target.x.rounded())
            let y = Int(target.y.rounded())
            try? await client.sendPointerEvent(buttons: mask, x: x, y: y)
            try? await client.sendPointerEvent(buttons: self.activeButtons, x: x, y: y)
        }
    }

    private func sendPointer(buttons: RFBPointerButtonMask, at point: CGPoint) {
        guard let client else { return }
        let x = Int(point.x.rounded())
        let y = Int(point.y.rounded())
        Task {
            try? await client.sendPointerEvent(buttons: buttons, x: x, y: y)
        }
    }

    // MARK: - Keyboard Actions

    func toggleModifier(_ modifier: StickyModifiers) {
        let isNowActive: Bool
        if stickyModifiers.contains(modifier) {
            stickyModifiers.remove(modifier)
            isNowActive = false
        } else {
            stickyModifiers.insert(modifier)
            isNowActive = true
        }
        for sym in modifier.keySyms {
            sendRawKeyEvent(keySym: sym, down: isNowActive)
        }
    }

    func sendRawKeyEvent(keySym: UInt32, down: Bool) {
        guard let client else { return }
        Task {
            try? await client.sendKeyEvent(keySym: keySym, down: down)
        }
    }

    /// Sends a press+release key tap, automatically releasing latched on-screen modifiers afterwards.
    func tapKey(keySym: UInt32) {
        let latched = stickyModifiers
        stickyModifiers = []
        Task { [weak self] in
            guard let self, let client = self.client else { return }
            try? await client.sendKeyEvent(keySym: keySym, down: true)
            try? await Task.sleep(for: .milliseconds(20))
            try? await client.sendKeyEvent(keySym: keySym, down: false)
            for modSym in latched.keySyms {
                try? await client.sendKeyEvent(keySym: modSym, down: false)
            }
        }
    }

    /// Types Unicode text from the software keyboard.
    func typeText(_ text: String) {
        let latched = stickyModifiers
        stickyModifiers = []
        Task { [weak self] in
            guard let self, let client = self.client else { return }
            for scalar in text.unicodeScalars {
                if let sym = RFBKeySym.fromUnicodeScalar(scalar) {
                    try? await client.sendKeyEvent(keySym: sym, down: true)
                    try? await client.sendKeyEvent(keySym: sym, down: false)
                }
            }
            for modSym in latched.keySyms {
                try? await client.sendKeyEvent(keySym: modSym, down: false)
            }
        }
    }

    // MARK: - Clipboard Sync

    func pushLocalClipboardToRemote() {
        guard let text = UIPasteboard.general.string, !text.isEmpty, let client else {
            showClipboardNotice("클립보드가 비어 있습니다")
            return
        }
        Task {
            try? await client.sendClientCutText(text)
        }
        showClipboardNotice("클립보드를 Mac으로 보냈습니다")
    }

    private func showClipboardNotice(_ message: String) {
        lastClipboardNotice = message
        Task { [weak self] in
            try? await Task.sleep(for: .seconds(2.2))
            if self?.lastClipboardNotice == message {
                self?.lastClipboardNotice = nil
            }
        }
    }

    // MARK: - Event Handling

    private func handleEvent(_ event: RFBEvent, from client: RFBClient) {
        switch event {
        case .stateChanged(let newState):
            connectionState = newState
            if case .connected(let info) = newState {
                let pf = info.serverPixelFormat
                serverPixelFormatSummary = "pf:\(pf.bitsPerPixel)b/\(pf.depth)d/\(pf.isBigEndian ? "BE" : "LE")/r\(pf.redShift)g\(pf.greenShift)b\(pf.blueShift)"
                onConnected(profile.id)
                // Poll diagnostics while screen is still black and try Raw fallback if compressed frames are black or missing.
                Task { [weak self] in
                    for tick in 1...30 {
                        try? await Task.sleep(for: .seconds(1))
                        guard let self, self.isConnected, let activeClient = self.client else { return }
                        self.rfbDebugLine = await activeClient.debugSnapshot()
                        if self.hasNonBlackPixels { return }
                        if tick == 3 {
                            try? await activeClient.setEncodings([.raw, .copyRect])
                            try? await activeClient.requestFramebufferUpdate(incremental: false)
                        } else if tick == 7 {
                            let cx = Int(self.remoteSize.width * 0.5)
                            let cy = Int(self.remoteSize.height * 0.5)
                            try? await activeClient.sendPointerEvent(buttons: [], x: cx, y: cy)
                            try? await activeClient.requestFramebufferUpdate(incremental: false)
                        }
                    }
                }
            }

        case .framebufferResized(let width, let height):
            remoteSize = CGSize(width: width, height: height)
            cursorPosition = CGPoint(x: CGFloat(width) * 0.5, y: CGFloat(height) * 0.5)
            renderer.handleResize(width: width, height: height, framebuffer: client.framebuffer)
            renderedDraws = renderer.drawCount

        case .framebufferUpdated(let rects):
            framesReceived &+= 1
            rectsReceived &+= rects.count
            if !hasNonBlackPixels {
                hasNonBlackPixels = client.framebuffer.hasNonBlackSample()
            }
            renderer.uploadDirtyRects(rects, from: client.framebuffer)
            renderedDraws = renderer.drawCount
            Task { [weak self] in
                guard let self else { return }
                self.rfbDebugLine = await client.debugSnapshot()
            }

        case .clipboardUpdated(let text):
            UIPasteboard.general.string = text
            showClipboardNotice("Mac 클립보드를 받았습니다")

        case .bell:
            let generator = UINotificationFeedbackGenerator()
            generator.notificationOccurred(.warning)
        }
    }
}
