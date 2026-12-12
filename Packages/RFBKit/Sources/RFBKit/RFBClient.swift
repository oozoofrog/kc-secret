import Foundation

/// Configuration for an `RFBClient` session.
public struct RFBClientConfiguration: Sendable, Equatable {
    public var authMethod: RFBAuthMethod
    public var sharedSession: Bool
    public var preferredPixelFormat: RFBPixelFormat
    public var encodings: [RFBEncoding]
    /// Optional fixed private key for deterministic Apple DH (Type 30) unit tests.
    public var fixedDHPrivateKey: Data?
    /// Optional client-side security policy. When set, the requested security type must be permitted
    /// by the policy or the connection fails closed before the server's offer is consulted.
    public var trustPolicy: RFBTrustPolicy?

    public init(
        authMethod: RFBAuthMethod,
        sharedSession: Bool = true,
        preferredPixelFormat: RFBPixelFormat = .bgra32,
        encodings: [RFBEncoding] = [.zrle, .zlib, .copyRect, .raw, .desktopSize],
        fixedDHPrivateKey: Data? = nil,
        trustPolicy: RFBTrustPolicy? = nil
    ) {
        self.authMethod = authMethod
        self.sharedSession = sharedSession
        self.preferredPixelFormat = preferredPixelFormat
        self.encodings = encodings
        self.fixedDHPrivateKey = fixedDHPrivateKey
        self.trustPolicy = trustPolicy
    }
}

/// Asynchronous RFB 3.8 VNC client supporting macOS Screen Sharing (ARD Type 30 & VNC Auth Type 2).
public actor RFBClient {
    public nonisolated let framebuffer = RFBFramebuffer()

    private let transport: any RFBTransport
    private let stream: RFBBufferedStream
    private let configuration: RFBClientConfiguration
    private let handshakeTimeoutSeconds: TimeInterval

    private var state: RFBConnectionState = .disconnected
    public enum HandshakeStage: Sendable {
        case banner, securityOffer, challenge, loginResult, desktop
    }

    public private(set) var handshakeStage: HandshakeStage = .banner
    private var handshakeTimedOut = false
    private var serverInfo: RFBServerInfo?
    private var activePixelFormat: RFBPixelFormat = .bgra32
    private var fbWidth: Int = 0
    private var fbHeight: Int = 0
    private var zrleDecompressor: RFBZlibDecompressor?
    private var zlibDecompressor: RFBZlibDecompressor?
    private var receiveTask: Task<Void, Never>?
    private var eventContinuations: [UUID: AsyncStream<RFBEvent>.Continuation] = [:]
    private var debugStage: String = "idle"
    private var debugUpdatesCount: Int = 0
    private var debugLastRectSummary: String = "none"

    public init(
        transport: any RFBTransport,
        configuration: RFBClientConfiguration,
        handshakeTimeoutSeconds: TimeInterval = 20
    ) {
        self.transport = transport
        self.stream = RFBBufferedStream(transport: transport)
        self.configuration = configuration
        self.handshakeTimeoutSeconds = handshakeTimeoutSeconds
    }

    public init(
        host: String,
        port: UInt16 = 5900,
        configuration: RFBClientConfiguration,
        connectTimeoutSeconds: TimeInterval = 15,
        handshakeTimeoutSeconds: TimeInterval = 20
    ) {
        let transport = NWConnectionTransport(
            host: host,
            port: port,
            connectTimeoutSeconds: connectTimeoutSeconds
        )
        self.init(
            transport: transport,
            configuration: configuration,
            handshakeTimeoutSeconds: handshakeTimeoutSeconds
        )
    }

    /// Subscribes to client lifecycle, framebuffer update, resize, bell, and clipboard events.
    public func events() -> AsyncStream<RFBEvent> {
        let id = UUID()
        return AsyncStream { continuation in
            eventContinuations[id] = continuation
            continuation.yield(.stateChanged(state))
            continuation.onTermination = { [weak self] _ in
                Task { await self?.removeEventContinuation(id: id) }
            }
        }
    }

    public func currentState() -> RFBConnectionState {
        state
    }

    /// Compact non-secret diagnostic snapshot of the receive loop and wire progress.
    public func debugSnapshot() async -> String {
        let rxB = await stream.totalBytesRead
        let txB = await stream.totalBytesWritten
        return "st=\(debugStage) upd=\(debugUpdatesCount) last=\(debugLastRectSummary) tx=\(txB) rx=\(rxB)"
    }

    /// Connects, performs RFB 3.8 handshake & authentication, initializes pixel format & encodings,
    /// and starts the background server message receive loop.
    @discardableResult
    public func connect() async throws -> RFBServerInfo {
        handshakeStage = .banner
        handshakeTimedOut = false
        updateState(.connecting)

        let timeoutSeconds = handshakeTimeoutSeconds
        let handshakeWatchdog = Task { [weak self] in
            guard timeoutSeconds > 0 else { return }
            try? await Task.sleep(for: .seconds(timeoutSeconds))
            guard !Task.isCancelled else { return }
            await self?.triggerHandshakeTimeout()
        }
        defer { handshakeWatchdog.cancel() }

        do {
            try await stream.connect()

            // 1. ProtocolVersion handshake (accepts macOS RFB 003.889 and replies RFB 003.008)
            let serverBanner = try await stream.readExactly(12)
            let serverVersion = try RFBProtocolVersion.parse(serverBanner)
            guard serverVersion.major == 3 && serverVersion.minor >= 8 else {
                throw RFBError.unsupportedProtocolVersion(major: serverVersion.major, minor: serverVersion.minor)
            }
            try await stream.write(RFBProtocolVersion.v3_8.wireData)

            // 2. Security negotiation (RFB 3.8)
            handshakeStage = .securityOffer
            updateState(.authenticating)
            let securityTypeCount = Int(try await stream.readUInt8())
            if securityTypeCount == 0 {
                let reason = try await stream.readRFBString()
                throw RFBError.serverRejected(reason)
            }
            let offeredData = try await stream.readExactly(securityTypeCount)
            let offeredTypes = Array(offeredData)
            let chosenType = try selectSecurityType(offered: offeredTypes)
            try await stream.write(Data([chosenType.rawValue]))

            // 3. Perform chosen authentication
            handshakeStage = .challenge
            try await authenticate(securityType: chosenType)

            // 4. SecurityResult (RFC 6143 §7.1.3)
            handshakeStage = .loginResult
            let securityResult = try await stream.readUInt32()
            if securityResult != 0 {
                // SecurityResult already rejected the login. Some servers close
                // without the optional diagnostic text.
                let reason = (try? await stream.readRFBString()) ?? ""
                throw RFBError.authenticationFailed(reason)
            }

            // 5. ClientInit & ServerInit
            handshakeStage = .desktop
            try await stream.write(RFBWireCodec.encodeClientInit(shared: configuration.sharedSession))

            let width = Int(try await stream.readUInt16())
            let height = Int(try await stream.readUInt16())
            try validateDesktop(width: width, height: height)
            let serverPixelFormat = try RFBPixelFormat.decode(from: try await stream.readExactly(16))
            let desktopName = try await stream.readRFBString()

            let info = RFBServerInfo(
                name: desktopName,
                width: width,
                height: height,
                serverPixelFormat: serverPixelFormat,
                protocolVersion: serverVersion,
                negotiatedSecurityType: chosenType
            )
            self.serverInfo = info
            self.fbWidth = width
            self.fbHeight = height
            self.activePixelFormat = configuration.preferredPixelFormat
            self.zrleDecompressor = try RFBZlibDecompressor()
            self.zlibDecompressor = try RFBZlibDecompressor()
            framebuffer.resize(width: width, height: height)

            // 6. Negotiate pixel format (skip redundant SetPixelFormat when server already matches) & encodings
            if serverPixelFormat != activePixelFormat {
                try await stream.write(RFBWireCodec.encodeSetPixelFormat(activePixelFormat))
            }
            try await stream.write(RFBWireCodec.encodeSetEncodings(configuration.encodings))

            updateState(.connected(info))
            emit(.framebufferResized(width: width, height: height))

            // 7. Request initial full framebuffer and start server read loop
            handshakeWatchdog.cancel()
            try await requestFramebufferUpdate(incremental: false)
            startReceiveLoop()

            return info
        } catch {
            await stream.close()
            let finalError: any Error = handshakeTimedOut ? RFBError.connectionTimeout : error
            let message = (finalError as? LocalizedError)?.errorDescription ?? finalError.localizedDescription
            updateState(.failed(message))
            throw finalError
        }
    }

    private func triggerHandshakeTimeout() async {
        switch state {
        case .connecting, .authenticating:
            handshakeTimedOut = true
            await stream.close()
        case .connected, .disconnected, .failed:
            break
        }
    }

    /// Gracefully closes the RFB connection and stops the receive loop.
    public func disconnect() async {
        receiveTask?.cancel()
        receiveTask = nil
        await stream.close()
        zrleDecompressor = nil
        zlibDecompressor = nil
        if case .disconnected = state {
            return
        }
        updateState(.disconnected)
    }

    // MARK: - Client Input & Control Messages

    public func sendInput(_ events: [RFBInputQueue.Event]) async throws {
        guard case .connected = state, !events.isEmpty else { return }
        var batch = Data(capacity: events.count * 8)
        for event in events {
            switch event {
            case let .key(sym, down):
                batch.append(RFBWireCodec.encodeKeyEvent(keySym: sym, down: down))
            case let .motion(mask, x, y), let .pointer(mask, x, y):
                batch.append(RFBWireCodec.encodePointerEvent(
                    buttons: mask, x: UInt16(clamping: min(x, fbWidth - 1)),
                    y: UInt16(clamping: min(y, fbHeight - 1))))
            }
        }
        try await stream.write(batch)
    }

    public func sendKeyEvent(keySym: UInt32, down: Bool) async throws {
        try await sendInput([.key(keySym, down)])
    }

    public func sendPointerEvent(buttons: RFBPointerButtonMask, x: Int, y: Int) async throws {
        try await sendInput([.pointer(buttons, x, y)])
    }

    public func sendClientCutText(_ text: String) async throws {
        guard case .connected = state else { return }
        try await stream.write(RFBWireCodec.encodeClientCutText(text))
    }

    public func setEncodings(_ encodings: [RFBEncoding]) async throws {
        guard case .connected = state else { return }
        try await stream.write(RFBWireCodec.encodeSetEncodings(encodings))
    }

    public func requestFramebufferUpdate(incremental: Bool) async throws {
        guard fbWidth > 0, fbHeight > 0 else { return }
        let msg = RFBWireCodec.encodeFramebufferUpdateRequest(
            incremental: incremental,
            x: 0,
            y: 0,
            width: UInt16(clamping: fbWidth),
            height: UInt16(clamping: fbHeight)
        )
        try await stream.write(msg)
    }

    // MARK: - Authentication Helpers

    private func selectSecurityType(offered: [UInt8]) throws -> RFBSecurityType {
        let requested = configuration.authMethod.securityType
        if let trustPolicy = configuration.trustPolicy, !trustPolicy.permits(requested) {
            throw RFBError.trustPolicyRejected(securityType: requested, policy: trustPolicy)
        }
        if offered.contains(requested.rawValue) {
            return requested
        }
        throw RFBError.unsupportedSecurityTypes(offered: offered, requested: requested)
    }

    private func authenticate(securityType: RFBSecurityType) async throws {
        switch (securityType, configuration.authMethod) {
        case (.none, .none):
            return

        case (.vncAuthentication, .vncPassword(let password)):
            let challenge = try await stream.readExactly(16)
            let response = try RFBCrypto.vncAuthResponse(challenge: challenge, password: password)
            try await stream.write(response)

        case (.appleDH, .appleDH(let username, let password)):
            let generator = try await stream.readUInt16()
            let keyLength = Int(try await stream.readUInt16())
            guard keyLength > 0, keyLength <= 1024 else {
                throw RFBError.invalidData("Invalid Apple DH keyLength: \(keyLength)")
            }
            let prime = try await stream.readExactly(keyLength)
            let serverPublicKey = try await stream.readExactly(keyLength)
            let fixedPrivateKey = configuration.fixedDHPrivateKey
            let dhResult = try await Task.detached(priority: .userInitiated) {
                try Task.checkCancellation()
                return try RFBCrypto.appleDHResponse(
                    generator: generator,
                    keyLength: keyLength,
                    prime: prime,
                    serverPublicKey: serverPublicKey,
                    username: username,
                    password: password,
                    privateKeyData: fixedPrivateKey
                )
            }.value
            try await stream.write(dhResult.wirePayload)

        default:
            throw RFBError.invalidCredentials("Mismatched security type \(securityType.displayName) for configured auth method")
        }
    }

    // MARK: - Server Message Loop

    private func startReceiveLoop() {
        receiveTask?.cancel()
        receiveTask = Task { [weak self] in
            await self?.runReceiveLoop()
        }
    }

    private func runReceiveLoop() async {
        do {
            while !Task.isCancelled {
                debugStage = "wait-msg"
                let messageTypeRaw = try await stream.readUInt8()
                debugStage = "msg(\(messageTypeRaw))"
                guard let messageType = RFBWireCodec.ServerMessageType(rawValue: messageTypeRaw) else {
                    throw RFBError.invalidMessageType(messageTypeRaw)
                }

                switch messageType {
                case .framebufferUpdate:
                    try await handleFramebufferUpdate()

                case .setColorMapEntries:
                    _ = try await stream.readUInt8() // padding
                    _ = try await stream.readUInt16() // firstColor
                    let count = Int(try await stream.readUInt16())
                    if count > 0 {
                        _ = try await stream.readExactly(count * 6)
                    }

                case .bell:
                    emit(.bell)

                case .serverCutText:
                    _ = try await stream.readExactly(3) // padding
                    let text = try await stream.readRFBString()
                    emit(.clipboardUpdated(text))
                }
            }
        } catch is CancellationError {
            return
        } catch {
            if case .disconnected = state {
                return
            }
            await stream.close()
            if case RFBError.unexpectedEOF = error {
                updateState(.disconnected)
            } else if case RFBError.connectionClosed = error {
                updateState(.disconnected)
            } else {
                let message = (error as? LocalizedError)?.errorDescription ?? error.localizedDescription
                updateState(.failed(message))
            }
        }
    }

    // Validate dimensions and payload lengths before reserving transport or texture storage.
    private func validateDesktop(width: Int, height: Int) throws {
        guard width > 0, height > 0, width <= 16_384, height <= 16_384,
              width * height <= 64 * 1024 * 1024 else {
            throw RFBError.invalidData("Unsupported desktop size: \(width)×\(height)")
        }
    }

    private func handleFramebufferUpdate() async throws {
        debugStage = "fbu-hdr"
        _ = try await stream.readUInt8() // padding
        let rectCount = Int(try await stream.readUInt16())
        debugUpdatesCount &+= 1

        var dirtyRects: [RFBRect] = []
        dirtyRects.reserveCapacity(rectCount)
        var didResize = false

        for rectIndex in 0..<rectCount {
            debugStage = "rect-hdr(\(rectIndex + 1)/\(rectCount))"
            let x = Int(try await stream.readUInt16())
            let y = Int(try await stream.readUInt16())
            let width = Int(try await stream.readUInt16())
            let height = Int(try await stream.readUInt16())
            let encodingRaw = try await stream.readInt32()
            debugLastRectSummary = "e\(encodingRaw):\(x),\(y)+\(width)x\(height)"

            guard let encoding = RFBEncoding(rawValue: encodingRaw) else {
                throw RFBError.unsupportedEncoding(encodingRaw)
            }

            let rect = RFBRect(x: x, y: y, width: width, height: height)

            if encoding == .desktopSize {
                try validateDesktop(width: width, height: height)
            } else if x + width > fbWidth || y + height > fbHeight {
                throw RFBError.invalidData("Update outside the current desktop")
            }

            // Overlap the next request's round trip with the current pixel payload.
            // A resize instead needs a full request using the new dimensions.
            if rectIndex == 0 && encoding != .desktopSize {
                try await requestFramebufferUpdate(incremental: true)
            }
            switch encoding {
            case .raw:
                let byteCount = width * height * activePixelFormat.bytesPerPixel
                debugStage = "raw-read(\(byteCount))"
                let rawData = try await stream.readExactly(byteCount)
                debugStage = "raw-apply"
                try framebuffer.applyRaw(rect: rect, data: rawData, pixelFormat: activePixelFormat)
                if !rect.isEmpty {
                    dirtyRects.append(rect)
                }

            case .copyRect:
                debugStage = "copyrect"
                let srcX = Int(try await stream.readUInt16())
                let srcY = Int(try await stream.readUInt16())
                try framebuffer.applyCopyRect(destRect: rect, srcX: srcX, srcY: srcY)
                if !rect.isEmpty {
                    dirtyRects.append(rect)
                }

            case .zlib:
                debugStage = "zlib-len"
                let length = Int(try await stream.readUInt32())
                guard length <= 256 * 1024 * 1024 else { throw RFBError.invalidData("Oversized compressed update") }
                debugStage = "zlib-read(\(length))"
                let compressed = try await stream.readExactly(length)
                guard let decompressor = zlibDecompressor else {
                    throw RFBError.decompressionFailed("Zlib decompressor unavailable")
                }
                debugStage = "zlib-unzip(\(length))"
                let uncompressed = try decompressor.decompress(compressed)
                debugStage = "zlib-apply(\(uncompressed.count))"
                try framebuffer.applyRaw(rect: rect, data: uncompressed, pixelFormat: activePixelFormat)
                if !rect.isEmpty {
                    dirtyRects.append(rect)
                }

            case .zrle:
                debugStage = "zrle-len"
                let length = Int(try await stream.readUInt32())
                guard length <= 256 * 1024 * 1024 else { throw RFBError.invalidData("Oversized compressed update") }
                debugStage = "zrle-read(\(length))"
                let compressed = try await stream.readExactly(length)
                guard let decompressor = zrleDecompressor else {
                    throw RFBError.decompressionFailed("ZRLE decompressor unavailable")
                }
                debugStage = "zrle-unzip(\(length))"
                let uncompressed = try decompressor.decompress(compressed)
                debugStage = "zrle-apply(\(uncompressed.count))"
                try framebuffer.applyZRLE(rect: rect, uncompressedData: uncompressed, pixelFormat: activePixelFormat)
                if !rect.isEmpty {
                    dirtyRects.append(rect)
                }

            case .desktopSize:
                debugStage = "resize(\(width)x\(height))"
                fbWidth = width
                fbHeight = height
                framebuffer.resize(width: width, height: height)
                didResize = true
                dirtyRects.removeAll(keepingCapacity: true)
                emit(.framebufferResized(width: width, height: height))
            }
        }

        debugStage = "fbu-emit(\(dirtyRects.count))"
        if !dirtyRects.isEmpty {
            emit(.framebufferUpdated(rects: dirtyRects))
        }

        // Request the next update immediately (non-incremental after resize, incremental otherwise).
        debugStage = "fbu-req"
        if didResize || rectCount == 0 {
            try await requestFramebufferUpdate(incremental: !didResize)
        }
        debugStage = "fbu-done"
    }

    // MARK: - Event Helpers

    private func updateState(_ newState: RFBConnectionState) {
        state = newState
        emit(.stateChanged(newState))
    }

    private func emit(_ event: RFBEvent) {
        for continuation in eventContinuations.values {
            continuation.yield(event)
        }
    }

    private func removeEventContinuation(id: UUID) {
        eventContinuations.removeValue(forKey: id)
    }
}
