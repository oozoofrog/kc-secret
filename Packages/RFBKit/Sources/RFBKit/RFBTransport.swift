import Foundation
import Network
import os

/// Abstract byte-stream transport for `RFBClient`.
///
/// Production code uses ``NWConnectionTransport`` (`Network.framework`), while unit tests can
/// supply deterministic in-memory transports without opening real sockets.
public protocol RFBTransport: Sendable {
    func connect() async throws
    func readChunk(maxBytes: Int) async throws -> Data
    func write(_ data: Data) async throws
    func close() async
}

/// Buffered binary reader/writer layered over an ``RFBTransport``.
///
/// Coalesces network chunks so small RFB header reads do not perform per-byte transport calls.
public actor RFBBufferedStream {
    private let transport: any RFBTransport
    private var buffer: [UInt8] = []
    private var readOffset: Int = 0
    private var isClosed = false
    public private(set) var totalBytesRead: Int = 0
    public private(set) var totalBytesWritten: Int = 0

    public init(transport: any RFBTransport) {
        self.transport = transport
    }

    public func connect() async throws {
        try await transport.connect()
    }

    public func close() async {
        isClosed = true
        await transport.close()
    }

    public func write(_ data: Data) async throws {
        try await transport.write(data)
        totalBytesWritten &+= data.count
    }

    /// Reads larger than this (beyond what is already buffered) are assembled directly in the
    /// returned `Data` instead of being staged through `buffer` and copied out again.
    static let directReadThreshold = 65_536

    public func readExactly(_ count: Int) async throws -> Data {
        guard count > 0 else { return Data() }

        if count - (buffer.count - readOffset) >= Self.directReadThreshold {
            return try await readLarge(count)
        }

        try await fill(count)
        let start = readOffset
        let result = Data(buffer[start..<(start + count)])
        consume(count)
        return result
    }

    public func readUInt8() async throws -> UInt8 {
        try await fill(1)
        let value = buffer[readOffset]
        consume(1)
        return value
    }

    public func readUInt16() async throws -> UInt16 {
        try await fill(2)
        let i = readOffset
        let value = (UInt16(buffer[i]) << 8) | UInt16(buffer[i + 1])
        consume(2)
        return value
    }

    public func readUInt32() async throws -> UInt32 {
        try await fill(4)
        let i = readOffset
        let value = (UInt32(buffer[i]) << 24)
            | (UInt32(buffer[i + 1]) << 16)
            | (UInt32(buffer[i + 2]) << 8)
            | UInt32(buffer[i + 3])
        consume(4)
        return value
    }

    public func readInt32() async throws -> Int32 {
        Int32(bitPattern: try await readUInt32())
    }

    public func readRFBString() async throws -> String {
        let length = Int(try await readUInt32())
        guard length >= 0, length <= 16 * 1024 * 1024 else {
            throw RFBError.invalidData("Unreasonable RFB string length: \(length)")
        }
        let bytes = try await readExactly(length)
        return String(data: bytes, encoding: .utf8)
            ?? String(data: bytes, encoding: .isoLatin1)
            ?? ""
    }

    /// Reads transport chunks until at least `count` unread bytes are buffered.
    private func fill(_ count: Int) async throws {
        while buffer.count - readOffset < count {
            if isClosed {
                throw RFBError.connectionClosed
            }
            compactIfNeeded()
            let chunkSize = max(65_536, count - (buffer.count - readOffset))
            let chunk = try await transport.readChunk(maxBytes: chunkSize)
            if chunk.isEmpty {
                throw RFBError.unexpectedEOF
            }
            totalBytesRead &+= chunk.count
            buffer.append(contentsOf: chunk)
        }
    }

    /// Marks `count` buffered bytes as read.
    private func consume(_ count: Int) {
        readOffset += count
        if readOffset == buffer.count {
            buffer.removeAll(keepingCapacity: true)
            readOffset = 0
        } else if readOffset > 65_536 {
            compactIfNeeded()
        }
    }

    /// Drains buffered bytes into a preallocated result, then appends transport chunks to it
    /// directly. Bytes received past `count` stay buffered for the next read.
    private func readLarge(_ count: Int) async throws -> Data {
        var result = Data(capacity: count)
        if readOffset < buffer.count {
            result.append(contentsOf: buffer[readOffset..<buffer.count])
        }
        buffer.removeAll(keepingCapacity: true)
        readOffset = 0

        while result.count < count {
            if isClosed {
                throw RFBError.connectionClosed
            }
            let needed = count - result.count
            let chunk = try await transport.readChunk(maxBytes: max(65_536, needed))
            if chunk.isEmpty {
                throw RFBError.unexpectedEOF
            }
            totalBytesRead &+= chunk.count
            if chunk.count <= needed {
                result.append(chunk)
            } else {
                let split = chunk.startIndex + needed
                result.append(chunk[chunk.startIndex..<split])
                buffer.append(contentsOf: chunk[split..<chunk.endIndex])
            }
        }
        return result
    }

    private func compactIfNeeded() {
        guard readOffset > 0 else { return }
        if readOffset >= buffer.count {
            buffer.removeAll(keepingCapacity: true)
        } else {
            buffer.removeFirst(readOffset)
        }
        readOffset = 0
    }
}

/// `Network.framework` TCP transport with `TCP_NODELAY` enabled for low-latency VNC interaction.
public final class NWConnectionTransport: RFBTransport, @unchecked Sendable {
    private let host: String
    private let port: UInt16
    private let connectTimeoutSeconds: TimeInterval
    private let queue: DispatchQueue

    private struct State {
        var connection: NWConnection?
        var connectContinuation: CheckedContinuation<Void, any Error>?
        var timeoutTask: Task<Void, Never>?
        var isClosed = false
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    public init(host: String, port: UInt16 = 5900, connectTimeoutSeconds: TimeInterval = 15) {
        self.host = host
        self.port = port
        self.connectTimeoutSeconds = connectTimeoutSeconds
        self.queue = DispatchQueue(label: "dev.oozoofrog.RFBKit.NWConnection.\(host):\(port)")
    }

    private func takeConnectContinuation() -> CheckedContinuation<Void, any Error>? {
        state.withLock { s in
            s.timeoutTask?.cancel()
            s.timeoutTask = nil
            let cont = s.connectContinuation
            s.connectContinuation = nil
            return cont
        }
    }

    public func connect() async throws {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw RFBError.transportError("Invalid TCP port: \(port)")
        }

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.enableKeepalive = true
        tcpOptions.keepaliveIdle = 30
        tcpOptions.keepaliveInterval = 10
        tcpOptions.keepaliveCount = 3

        let parameters = NWParameters(tls: nil, tcp: tcpOptions)
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: parameters)
        let timeoutSeconds = connectTimeoutSeconds

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            let timeoutTask = Task { [weak self] in
                try? await Task.sleep(for: .seconds(timeoutSeconds))
                guard !Task.isCancelled, let self else { return }
                if let pending = self.takeConnectContinuation() {
                    connection.cancel()
                    pending.resume(throwing: RFBError.connectionTimeout)
                }
            }

            state.withLock { s in
                s.connection = connection
                s.connectContinuation = continuation
                s.timeoutTask = timeoutTask
                s.isClosed = false
            }

            connection.stateUpdateHandler = { [weak self] newState in
                guard let self else { return }
                switch newState {
                case .ready:
                    self.takeConnectContinuation()?.resume(returning: ())

                case .failed(let error):
                    self.takeConnectContinuation()?.resume(throwing: RFBError.transportError(error.localizedDescription))

                case .cancelled:
                    self.takeConnectContinuation()?.resume(throwing: RFBError.connectionClosed)

                case .waiting(let error):
                    if case .posix(let code) = error, code == .ECONNREFUSED {
                        if let pending = self.takeConnectContinuation() {
                            connection.cancel()
                            pending.resume(throwing: RFBError.transportError("Connection refused by \(self.host):\(self.port)"))
                        }
                    }

                default:
                    break
                }
            }

            connection.start(queue: queue)
        }
    }

    public func readChunk(maxBytes: Int) async throws -> Data {
        guard let connection = state.withLock({ $0.connection }) else {
            throw RFBError.connectionClosed
        }

        return try await withCheckedThrowingContinuation { continuation in
            connection.receive(minimumIncompleteLength: 1, maximumLength: max(1, maxBytes)) { data, _, isComplete, error in
                if let error {
                    continuation.resume(throwing: RFBError.transportError(error.localizedDescription))
                    return
                }
                if let data, !data.isEmpty {
                    continuation.resume(returning: data)
                    return
                }
                if isComplete {
                    continuation.resume(returning: Data())
                    return
                }
                continuation.resume(throwing: RFBError.unexpectedEOF)
            }
        }
    }

    public func write(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        guard let connection = state.withLock({ $0.connection }) else {
            throw RFBError.connectionClosed
        }

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, any Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: RFBError.transportError(error.localizedDescription))
                } else {
                    continuation.resume(returning: ())
                }
            })
        }
    }

    public func close() async {
        let (connection, pending) = state.withLock { s -> (NWConnection?, CheckedContinuation<Void, any Error>?) in
            s.isClosed = true
            s.timeoutTask?.cancel()
            s.timeoutTask = nil
            let conn = s.connection
            s.connection = nil
            let cont = s.connectContinuation
            s.connectContinuation = nil
            return (conn, cont)
        }
        pending?.resume(throwing: RFBError.connectionClosed)
        connection?.stateUpdateHandler = nil
        connection?.cancel()
    }
}
