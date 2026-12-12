import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain
#if canImport(Network) && !os(watchOS)
import Network
import OSLog
#endif

/// What the scanning device sends back to the Mac during manual QR pairing.
public struct PairingKeySubmission: Codable, Equatable, Sendable {
    public let pairingID: UUID
    public let deviceID: UUID
    public let deviceName: String
    public let publicKeyX963: Data

    public init(pairingID: UUID, deviceID: UUID, deviceName: String, publicKeyX963: Data) {
        self.pairingID = pairingID
        self.deviceID = deviceID
        self.deviceName = deviceName
        self.publicKeyX963 = publicKeyX963
    }
}

/// The Mac's reply. `accepted == false` means the submission was readable but refused (for example, the invite expired).
public struct PairingKeyReceipt: Codable, Equatable, Sendable {
    public let accepted: Bool
    public let message: String?

    public init(accepted: Bool, message: String? = nil) {
        self.accepted = accepted
        self.message = message
    }
}

public enum PairingKeyExchangeError: Error, Equatable, CustomStringConvertible {
    case pairingIDMismatch
    case invalidPublicKey
    case frameTooLarge
    case malformedFrame
    case noReachableHost
    case refused(String?)
    case timedOut

    public var description: String {
        switch self {
        case .pairingIDMismatch: return "다른 초대에 대한 응답입니다."
        case .invalidPublicKey: return "기기 공개 키 형식이 올바르지 않습니다."
        case .frameTooLarge, .malformedFrame: return "Mac과 주고받은 데이터가 손상되었습니다."
        case .noReachableHost: return "Mac에 연결하지 못했습니다. 같은 네트워크나 Tailscale에 연결되어 있는지 확인하세요."
        case let .refused(message): return message ?? "Mac이 공개 키를 받지 않았습니다."
        case .timedOut: return "Mac이 응답하지 않았습니다."
        }
    }
}

/// Encrypts the submission to the invite's X25519 key, so only the Mac that showed the QR can read it.
/// Tampering in transit is caught by the 6-digit code comparison, not by this layer.
public enum PairingKeyExchange {
    public static let maxFrameBytes = 16 * 1024
    private static let contextInfo = Data("remote-sudo.pairing-key-submission.v1".utf8)

    private static func aad(for pairingID: UUID) -> Data {
        Data("pairing:\(pairingID.uuidString)".utf8)
    }

    public static func seal(_ submission: PairingKeySubmission, for invite: PairingInvitePayload) throws -> Data {
        guard submission.pairingID == invite.pairingID else { throw PairingKeyExchangeError.pairingIDMismatch }
        let box = try E2EEChannelCrypto.sealForPeerBound(
            plaintext: try JSONEncoder().encode(submission),
            recipientPublicKeyData: invite.hostE2EEPublicKey,
            contextInfo: contextInfo,
            aad: aad(for: invite.pairingID)
        )
        return try JSONEncoder().encode(box)
    }

    public static func open(
        _ data: Data,
        pairingID: UUID,
        privateKey: Curve25519.KeyAgreement.PrivateKey
    ) throws -> PairingKeySubmission {
        let box = try JSONDecoder().decode(E2EESealedBox.self, from: data)
        let plaintext = try E2EEChannelCrypto.openFromPeerBound(
            box,
            recipientPrivateKey: privateKey,
            contextInfo: contextInfo,
            aad: aad(for: pairingID)
        )
        let submission = try JSONDecoder().decode(PairingKeySubmission.self, from: plaintext)
        guard submission.pairingID == pairingID else { throw PairingKeyExchangeError.pairingIDMismatch }
        guard (try? P256.Signing.PublicKey(x963Representation: submission.publicKeyX963)) != nil else {
            throw PairingKeyExchangeError.invalidPublicKey
        }
        return submission
    }

    /// 4-byte big-endian length prefix followed by the body.
    public static func frame(_ body: Data) throws -> Data {
        guard body.count <= maxFrameBytes else { throw PairingKeyExchangeError.frameTooLarge }
        var length = UInt32(body.count).bigEndian
        return Data(bytes: &length, count: 4) + body
    }

    public static func frameLength(_ header: Data) throws -> Int {
        guard header.count == 4 else { throw PairingKeyExchangeError.malformedFrame }
        let length = header.reduce(0) { ($0 << 8) | Int($1) }
        guard length > 0, length <= maxFrameBytes else { throw PairingKeyExchangeError.frameTooLarge }
        return length
    }

    /// Hosts to try in order: Tailscale IPv4, MagicDNS, Tailscale IPv6, Bonjour name, then the invite's DNS name.
    public static func candidateHosts(for invite: PairingInvitePayload) -> [String] {
        var hosts: [String] = []
        func add(_ raw: String?) {
            guard let host = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !host.isEmpty,
                  !hosts.contains(where: { $0.caseInsensitiveCompare(host) == .orderedSame }) else { return }
            hosts.append(host)
        }
        if let endpoint = invite.remoteEndpoint {
            add(endpoint.preferredHost)
            endpoint.tailscaleIPs.forEach { add($0) }
            add(endpoint.magicDNSName)
            add(endpoint.localHostName)
        }
        let dns = invite.hostDNSName.trimmingCharacters(in: .whitespacesAndNewlines)
        if dns.contains(".") || RemoteHostAddressClassifier.isTailscaleHost(dns) { add(dns) }
        return hosts
    }
}

#if canImport(Network) && !os(watchOS)

/// What a `SealedFrameListener` handler sends back, and whether the listener closes after sending it.
public struct SealedFrameReply: Sendable {
    public let body: Data
    public let finishes: Bool

    public init(_ value: some Encodable, finishes: Bool) {
        body = (try? JSONEncoder().encode(value)) ?? Data()
        self.finishes = finishes
    }
}

/// A short-lived TCP listener for one framed, sealed request per connection and one framed reply.
/// Used for manual QR pairing (Mac) and for sharing a Mac connection between devices (iPhone/iPad).
public final class SealedFrameListener<Request: Sendable>: @unchecked Sendable {
    public typealias Opener = @Sendable (Data) throws -> Request
    public typealias Handler = @Sendable (Request) async -> SealedFrameReply

    private static var log: Logger { SealedFrameLog.listener }
    private static var kind: String { String(describing: Request.self) }

    private let queue = DispatchQueue(label: "remote-sudo.sealed-frame-listener")
    private let open: Opener
    private let handler: Handler
    private let maxConnections: Int
    private let reusable: Bool
    private let connectionTimeout: TimeInterval
    private var listener: NWListener?
    private var connectionCount = 0
    private var finished = false
    /// Connections whose request is still waiting for the handler; `stop()` closes them so the sender fails at once.
    private var awaitingReply: [ObjectIdentifier: NWConnection] = [:]

    /// `connectionTimeout` must cover the handler, which may wait for the user.
    public init(
        maxConnections: Int = 8,
        reusable: Bool = false,
        connectionTimeout: TimeInterval = 10,
        open: @escaping Opener,
        handler: @escaping Handler
    ) {
        self.maxConnections = maxConnections
        self.reusable = reusable
        self.connectionTimeout = connectionTimeout
        self.open = open
        self.handler = handler
    }

    /// Returns the listening port once ready. Port zero requests an ephemeral port.
    public func start(timeout: TimeInterval = 5, port: UInt16 = 0) async throws -> UInt16 {
        let listener = try NWListener(using: .tcp, on: NWEndpoint.Port(rawValue: port) ?? .any)
        self.listener = listener
        listener.newConnectionHandler = { [weak self] connection in self?.accept(connection) }
        return try await withCheckedThrowingContinuation { continuation in
            let once = ResumeOnce(continuation)
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    Self.log.notice("\(Self.kind, privacy: .public) listener ready on port \(listener.port?.rawValue ?? 0)")
                    if let port = listener.port?.rawValue { once.resume(.success(port)) }
                    else { once.resume(.failure(PairingKeyExchangeError.malformedFrame)) }
                case let .failed(error):
                    Self.log.error("\(Self.kind, privacy: .public) listener failed: \(String(describing: error), privacy: .public)")
                    once.resume(.failure(error))
                case .cancelled:
                    once.resume(.failure(CancellationError()))
                default:
                    break
                }
            }
            listener.start(queue: queue)
            queue.asyncAfter(deadline: .now() + timeout) {
                once.resume(.failure(PairingKeyExchangeError.timedOut))
            }
        }
    }

    public func stop() {
        queue.async { [self] in
            Self.log.notice("\(Self.kind, privacy: .public) listener stopped; closing \(self.awaitingReply.count) connection(s) still waiting for a reply")
            finished = true
            listener?.cancel()
            listener = nil
            for connection in awaitingReply.values { connection.cancel() }
            awaitingReply.removeAll()
        }
    }

    private func accept(_ connection: NWConnection) {
        // Persistent services limit simultaneous connections. One-shot exchanges
        // retain their total attempt limit.
        if reusable {
            guard connectionCount < maxConnections else { connection.cancel(); return }
            connection.stateUpdateHandler = { [weak self] state in
                if case .cancelled = state { self?.connectionCount -= 1 }
            }
        }
        connectionCount += 1
        let peer = String(describing: connection.endpoint)
        guard !finished, connectionCount <= maxConnections else {
            Self.log.notice("\(Self.kind, privacy: .public) refused connection #\(self.connectionCount) from \(peer, privacy: .public) (finished: \(self.finished))")
            connection.cancel()
            if connectionCount > maxConnections { stop() }
            return
        }
        Self.log.notice("\(Self.kind, privacy: .public) accepted connection #\(self.connectionCount) from \(peer, privacy: .public)")
        connection.start(queue: queue)
        let timeout = connectionTimeout
        queue.asyncAfter(deadline: .now() + timeout) {
            if connection.state != .cancelled {
                Self.log.notice("\(Self.kind, privacy: .public) connection from \(peer, privacy: .public) timed out after \(Int(timeout))s")
            }
            connection.cancel()
        }
        connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { [weak self] header, _, _, error in
            guard let self, error == nil, let header, let length = try? PairingKeyExchange.frameLength(header) else {
                Self.log.notice("\(Self.kind, privacy: .public) unreadable frame header from \(peer, privacy: .public): \(String(describing: error), privacy: .public)")
                connection.cancel()
                return
            }
            connection.receive(minimumIncompleteLength: length, maximumLength: length) { body, _, _, error in
                guard error == nil, let body, body.count == length else {
                    Self.log.notice("\(Self.kind, privacy: .public) incomplete frame from \(peer, privacy: .public): \(String(describing: error), privacy: .public)")
                    connection.cancel()
                    return
                }
                self.handle(body, on: connection)
            }
        }
    }

    private func handle(_ body: Data, on connection: NWConnection) {
        guard let request = try? open(body) else {
            // Wrong key or tampered data: close without detail.
            Self.log.notice("\(Self.kind, privacy: .public) request could not be opened (wrong key or tampered); closing")
            connection.cancel()
            return
        }
        Self.log.notice("\(Self.kind, privacy: .public) request opened; waiting for the handler")
        awaitingReply[ObjectIdentifier(connection)] = connection
        let handler = handler
        Task { [weak self] in
            let reply = await handler(request)
            self?.send(reply, on: connection)
        }
    }

    private func send(_ reply: SealedFrameReply, on connection: NWConnection) {
        queue.async { [self] in
            // Already closed by `stop()`: the sender has been told.
            guard awaitingReply.removeValue(forKey: ObjectIdentifier(connection)) != nil else {
                Self.log.notice("\(Self.kind, privacy: .public) reply dropped: the listener was stopped first")
                return
            }
            if reply.finishes {
                finished = true
                listener?.cancel()
                listener = nil
            }
            guard let framed = try? PairingKeyExchange.frame(reply.body) else {
                connection.cancel()
                return
            }
            Self.log.notice("\(Self.kind, privacy: .public) sending reply (\(framed.count) bytes, finishes: \(reply.finishes))")
            connection.send(content: framed, completion: .contentProcessed { error in
                if let error {
                    Self.log.error("\(Self.kind, privacy: .public) reply send failed: \(String(describing: error), privacy: .public)")
                } else {
                    Self.log.notice("\(Self.kind, privacy: .public) reply delivered to the network")
                }
                connection.cancel()
            })
        }
    }
}

/// Mac side of manual QR pairing: lives only while an invite is active and stops after the first accepted key.
public typealias PairingKeyListener = SealedFrameListener<PairingKeySubmission>

public extension SealedFrameListener where Request == PairingKeySubmission {
    convenience init(
        pairingID: UUID,
        privateKey: Curve25519.KeyAgreement.PrivateKey,
        maxConnections: Int = 8,
        handler: @escaping @Sendable (PairingKeySubmission) async -> PairingKeyReceipt
    ) {
        self.init(
            maxConnections: maxConnections,
            open: { try PairingKeyExchange.open($0, pairingID: pairingID, privateKey: privateKey) },
            handler: { submission in
                let receipt = await handler(submission)
                return SealedFrameReply(receipt, finishes: receipt.accepted)
            }
        )
    }
}

/// Client side: sends one framed request to the first reachable host and returns its framed reply.
public enum SealedFrameClient {
    /// `connectTimeout` bounds reaching each host; `replyTimeout` bounds the wait once the request is sent.
    public static func send(
        _ framed: Data,
        hosts: [String],
        port: UInt16,
        connectTimeout: TimeInterval,
        replyTimeout: TimeInterval
    ) async throws -> (host: String, reply: Data) {
        var lastError: Error = PairingKeyExchangeError.noReachableHost
        let log = SealedFrameLog.client
        for host in hosts {
            try Task.checkCancellation()
            log.notice("trying \(host, privacy: .public):\(port)")
            do {
                let reply = try await exchange(
                    framed, host: host, port: port, connectTimeout: connectTimeout, replyTimeout: replyTimeout
                )
                log.notice("reply from \(host, privacy: .public) (\(reply.count) bytes)")
                return (host, reply)
            } catch let error as ReplyWaitError {
                // The host took the request; trying another one would only repeat it.
                log.error("\(host, privacy: .public) took the request but no reply came: \(String(describing: error.underlying), privacy: .public)")
                throw error.underlying
            } catch {
                log.notice("\(host, privacy: .public) unreachable: \(String(describing: error), privacy: .public)")
                lastError = error
            }
        }
        if lastError is PairingKeyExchangeError { throw lastError }
        throw PairingKeyExchangeError.noReachableHost
    }

    private struct ReplyWaitError: Error { let underlying: Error }

    private static func exchange(
        _ framed: Data, host: String, port: UInt16, connectTimeout: TimeInterval, replyTimeout: TimeInterval
    ) async throws -> Data {
        guard let nwPort = NWEndpoint.Port(rawValue: port) else { throw PairingKeyExchangeError.noReachableHost }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: .tcp)
        let queue = DispatchQueue(label: "remote-sudo.sealed-frame-client")
        return try await withCheckedThrowingContinuation { continuation in
            let once = ResumeOnce(continuation)
            let finish: @Sendable (Result<Data, Error>) -> Void = { result in
                once.resume(result)
                connection.cancel()
            }
            let sent = SentFlag()
            let awaitingPermission = SentFlag()
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: framed, completion: .contentProcessed { error in
                        if let error { return finish(.failure(error)) }
                        SealedFrameLog.client.notice("request sent to \(host, privacy: .public); waiting up to \(Int(replyTimeout))s for a reply")
                        sent.set()
                        queue.asyncAfter(deadline: .now() + replyTimeout) {
                            finish(.failure(ReplyWaitError(underlying: PairingKeyExchangeError.timedOut)))
                        }
                        connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { header, _, _, error in
                            guard error == nil, let header, let length = try? PairingKeyExchange.frameLength(header) else {
                                return finish(.failure(ReplyWaitError(underlying: PairingKeyExchangeError.malformedFrame)))
                            }
                            connection.receive(minimumIncompleteLength: length, maximumLength: length) { body, _, _, error in
                                guard error == nil, let body, body.count == length else {
                                    return finish(.failure(ReplyWaitError(underlying: PairingKeyExchangeError.malformedFrame)))
                                }
                                finish(.success(body))
                            }
                        }
                    })
                case let .waiting(error) where SealedFrameClient.isLocalNetworkPermissionPending(error):
                    // First use on this device: iOS is asking for Local Network access. The connection
                    // continues by itself once the user allows it, so keep waiting instead of moving on.
                    if !awaitingPermission.isSet {
                        awaitingPermission.set()
                        SealedFrameLog.client.notice("\(host, privacy: .public): waiting for Local Network permission (up to \(Int(SealedFrameClient.permissionWait))s)")
                    }
                case let .failed(error), let .waiting(error):
                    finish(.failure(error))
                case .cancelled:
                    finish(.failure(PairingKeyExchangeError.noReachableHost))
                default:
                    break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + connectTimeout) {
                guard !sent.isSet else { return }
                guard awaitingPermission.isSet else { return finish(.failure(PairingKeyExchangeError.timedOut)) }
                queue.asyncAfter(deadline: .now() + SealedFrameClient.permissionWait) {
                    if !sent.isSet { finish(.failure(PairingKeyExchangeError.timedOut)) }
                }
            }
        }
    }

    /// How long one host may wait for the user to answer the Local Network permission prompt.
    static let permissionWait: TimeInterval = 30

    /// `kDNSServiceErr_PolicyDenied`: Local Network access has not been granted (yet).
    public static func isLocalNetworkPermissionPending(_ error: NWError) -> Bool {
        if case let .dns(code) = error { return code == -65570 }
        return false
    }
}

/// `log stream --predicate 'subsystem == "dev.oozoofrog.RemoteSudo"'` shows every step of pairing and sharing.
enum SealedFrameLog {
    static let listener = Logger(subsystem: "dev.oozoofrog.RemoteSudo", category: "sealed-frame-listener")
    static let client = Logger(subsystem: "dev.oozoofrog.RemoteSudo", category: "sealed-frame-client")
}

private final class SentFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var isSet: Bool { lock.withLock { value } }
    func set() { lock.withLock { value = true } }
}

/// iPhone/iPad side of manual QR pairing: delivers the sealed key to the first reachable Mac host.
public enum PairingKeySender {
    /// Returns the host that accepted the key.
    public static func deliver(
        _ submission: PairingKeySubmission,
        to invite: PairingInvitePayload,
        port: UInt16,
        perHostTimeout: TimeInterval = 4
    ) async throws -> String {
        let framed = try PairingKeyExchange.frame(try PairingKeyExchange.seal(submission, for: invite))
        let (host, body) = try await SealedFrameClient.send(
            framed,
            hosts: PairingKeyExchange.candidateHosts(for: invite),
            port: port,
            connectTimeout: perHostTimeout,
            replyTimeout: perHostTimeout
        )
        guard let receipt = try? JSONDecoder().decode(PairingKeyReceipt.self, from: body) else {
            throw PairingKeyExchangeError.malformedFrame
        }
        guard receipt.accepted else { throw PairingKeyExchangeError.refused(receipt.message) }
        return host
    }
}

private final class ResumeOnce<T: Sendable>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<T, Error>?

    init(_ continuation: CheckedContinuation<T, Error>) {
        self.continuation = continuation
    }

    func resume(_ result: Result<T, Error>) {
        let pending: CheckedContinuation<T, Error>? = lock.withLock {
            defer { continuation = nil }
            return continuation
        }
        pending?.resume(with: result)
    }
}

#endif
