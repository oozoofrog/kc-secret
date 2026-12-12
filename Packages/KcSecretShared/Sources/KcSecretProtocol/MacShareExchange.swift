import CryptoKit
import Foundation
import KcSecretCrypto
import KcSecretDomain

/// QR payload a device that already has a Mac connection shows to hand that connection to another device.
/// The receiving device sends its one-time key to `hosts:port`; nothing secret is in the QR itself.
public struct MacShareInvite: Codable, Equatable, Sendable {
    public let version: Int
    public let shareID: UUID
    public let macName: String
    public let sharerName: String
    /// The sharing device's one-time X25519 public key.
    public let sharerKey: Data
    /// Addresses of the sharing device, in the order to try.
    public let hosts: [String]
    public let port: UInt16
    public let expiresAt: Date

    public static let defaultTTL: TimeInterval = 5 * 60

    public init(
        shareID: UUID = UUID(),
        macName: String,
        sharerName: String,
        sharerKey: Data,
        hosts: [String],
        port: UInt16,
        expiresAt: Date = Date().addingTimeInterval(MacShareInvite.defaultTTL)
    ) {
        version = 1
        self.shareID = shareID
        self.macName = macName
        self.sharerName = sharerName
        self.sharerKey = sharerKey
        self.hosts = hosts
        self.port = port
        self.expiresAt = expiresAt
    }

    public func isExpired(asOf now: Date = Date()) -> Bool { now >= expiresAt }

    public func remainingSeconds(asOf now: Date = Date()) -> Int {
        max(0, Int(expiresAt.timeIntervalSince(now).rounded(.down)))
    }
}

/// What the receiving device sends to the sharing device, sealed to `MacShareInvite.sharerKey`.
public struct MacShareRequest: Codable, Equatable, Sendable {
    public let shareID: UUID
    public let deviceName: String
    /// The receiving device's one-time X25519 public key; the connection is sealed to it.
    public let receiverKey: Data

    public init(shareID: UUID, deviceName: String, receiverKey: Data) {
        self.shareID = shareID
        self.deviceName = deviceName
        self.receiverKey = receiverKey
    }
}

/// The connection handed over: the Mac's saved host and, when one is stored, its password.
public struct SharedMacConnection: Codable, Equatable, Sendable {
    public let profile: RemoteHostProfile
    public let password: String?

    /// Drops fields that only mean something on the sharing device (vault binding, probe history).
    public init(profile: RemoteHostProfile, password: String?) {
        var portable = profile
        portable.vaultKeyName = nil
        portable.lastConnectedAt = nil
        portable.lastProbeBanner = nil
        portable.lastProbeSecurityTypes = nil
        self.profile = portable
        self.password = password
    }
}

/// The sharing device's answer. `sealedConnection` is present only when the user confirmed the code.
public struct MacShareReply: Codable, Equatable, Sendable {
    public let accepted: Bool
    public let message: String?
    public let sealedConnection: Data?

    public init(accepted: Bool, message: String? = nil, sealedConnection: Data? = nil) {
        self.accepted = accepted
        self.message = message
        self.sealedConnection = sealedConnection
    }
}

public enum MacShareCodec {
    public static let host = "share"

    public static func encode(_ invite: MacShareInvite) throws -> String {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys]
        return "\(PairingInviteCodec.scheme)://\(host)#\(PairingInviteCodec.base64URLEncode(try encoder.encode(invite)))"
    }

    /// True for a `remote-sudo://share#…` link, before any validation.
    public static func isShareLink(_ raw: String) -> Bool {
        guard let components = URLComponents(string: raw.trimmingCharacters(in: .whitespacesAndNewlines)),
              let scheme = components.scheme?.lowercased(),
              PairingInviteCodec.supportedSchemes.contains(scheme) else { return false }
        return components.host?.lowercased() == host
    }

    public static func decode(_ raw: String, now: Date = Date()) throws -> MacShareInvite {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw PairingInviteParseError.emptyInput }
        guard isShareLink(trimmed), let components = URLComponents(string: trimmed) else {
            throw PairingInviteParseError.invalidURL
        }
        guard let fragment = components.fragment, !fragment.isEmpty else { throw PairingInviteParseError.missingPayload }
        guard let data = PairingInviteCodec.base64URLDecode(fragment) else { throw PairingInviteParseError.corruptedPayload }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        guard let invite = try? decoder.decode(MacShareInvite.self, from: data),
              (try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: invite.sharerKey)) != nil,
              !invite.hosts.isEmpty else {
            throw PairingInviteParseError.corruptedPayload
        }
        if invite.isExpired(asOf: now) { throw PairingInviteParseError.expired(expiredAt: invite.expiresAt) }
        return invite
    }
}

public enum MacShareExchange {
    private static let requestContext = Data("remote-sudo.mac-share-request.v1".utf8)
    private static let connectionContext = Data("remote-sudo.mac-share-connection.v1".utf8)

    private static func aad(_ shareID: UUID) -> Data { Data("mac-share:\(shareID.uuidString)".utf8) }

    /// The 6-digit code both screens show. It changes if anyone swaps either one-time key in transit.
    public static func code(sharerKey: Data, receiverKey: Data, shareID: UUID) -> String {
        PairingInviteCodec.formatSAS(
            PairingSASGenerator.compute6DigitSAS(macPublicKey: sharerKey, iosPublicKey: receiverKey, pairingID: shareID)
        )
    }

    public static func sealRequest(_ request: MacShareRequest, for invite: MacShareInvite) throws -> Data {
        guard request.shareID == invite.shareID else { throw PairingKeyExchangeError.pairingIDMismatch }
        let box = try E2EEChannelCrypto.sealForPeerBound(
            plaintext: try JSONEncoder().encode(request),
            recipientPublicKeyData: invite.sharerKey,
            contextInfo: requestContext,
            aad: aad(invite.shareID)
        )
        return try JSONEncoder().encode(box)
    }

    public static func openRequest(
        _ data: Data, shareID: UUID, sharerPrivateKey: Curve25519.KeyAgreement.PrivateKey
    ) throws -> MacShareRequest {
        let box = try JSONDecoder().decode(E2EESealedBox.self, from: data)
        let plaintext = try E2EEChannelCrypto.openFromPeerBound(
            box, recipientPrivateKey: sharerPrivateKey, contextInfo: requestContext, aad: aad(shareID)
        )
        let request = try JSONDecoder().decode(MacShareRequest.self, from: plaintext)
        guard request.shareID == shareID else { throw PairingKeyExchangeError.pairingIDMismatch }
        guard (try? Curve25519.KeyAgreement.PublicKey(rawRepresentation: request.receiverKey)) != nil else {
            throw PairingKeyExchangeError.invalidPublicKey
        }
        return request
    }

    public static func sealConnection(_ connection: SharedMacConnection, for request: MacShareRequest) throws -> Data {
        let box = try E2EEChannelCrypto.sealForPeerBound(
            plaintext: try JSONEncoder().encode(connection),
            recipientPublicKeyData: request.receiverKey,
            contextInfo: connectionContext,
            aad: aad(request.shareID)
        )
        return try JSONEncoder().encode(box)
    }

    public static func openConnection(
        _ data: Data, shareID: UUID, receiverPrivateKey: Curve25519.KeyAgreement.PrivateKey
    ) throws -> SharedMacConnection {
        let box = try JSONDecoder().decode(E2EESealedBox.self, from: data)
        let plaintext = try E2EEChannelCrypto.openFromPeerBound(
            box, recipientPrivateKey: receiverPrivateKey, contextInfo: connectionContext, aad: aad(shareID)
        )
        return try JSONDecoder().decode(SharedMacConnection.self, from: plaintext)
    }
}

public enum MacShareError: Error, Equatable, CustomStringConvertible {
    case declined(String?)
    case unreadableConnection

    public var description: String {
        switch self {
        case let .declined(message): return message ?? "공유하는 기기에서 공유를 취소했습니다."
        case .unreadableConnection: return "받은 연결 정보를 열지 못했습니다. 공유를 다시 시작하세요."
        }
    }
}

/// IPv4 addresses of this device that another device on the same Wi-Fi or tailnet can reach.
/// Local network addresses come first, Tailscale (100.64.0.0/10) after them.
public enum LocalNetworkAddresses {
    public static func current() -> [String] {
        var local: [String] = []
        var tailscale: [String] = []
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0 else { return [] }
        defer { freeifaddrs(head) }
        var cursor = head
        while let entry = cursor?.pointee {
            defer { cursor = entry.ifa_next }
            let flags = Int32(entry.ifa_flags)
            guard let address = entry.ifa_addr, address.pointee.sa_family == UInt8(AF_INET),
                  flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0 else { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(address, socklen_t(address.pointee.sa_len), &host, socklen_t(host.count),
                              nil, 0, NI_NUMERICHOST) == 0 else { continue }
            let ip = String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
            guard isShareable(ip, interface: String(cString: entry.ifa_name)),
                  !local.contains(ip), !tailscale.contains(ip) else { continue }
            if RemoteHostAddressClassifier.isTailscaleHost(ip) { tailscale.append(ip) } else { local.append(ip) }
        }
        return local + tailscale
    }

    /// Cellular (`pdp_ip*`), link-local and 192.0.0.0/24 (cellular 464XLAT) addresses are unreachable from
    /// another device on the same Wi-Fi; listing them first only makes the receiver wait for each to time out.
    public static func isShareable(_ ip: String, interface: String) -> Bool {
        !interface.hasPrefix("pdp_ip") && !ip.hasPrefix("169.254.") && !ip.hasPrefix("192.0.0.")
    }
}

#if canImport(Network) && !os(watchOS)

public extension SealedFrameListener where Request == MacShareRequest {
    /// Sharing side. `decide` runs once per readable request and may wait for the user (up to the invite's life).
    /// The listener closes after the first request it accepts or declines.
    convenience init(
        invite: MacShareInvite,
        sharerPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        decide: @escaping @Sendable (MacShareRequest) async -> MacShareReply
    ) {
        self.init(
            maxConnections: 8,
            connectionTimeout: max(10, invite.expiresAt.timeIntervalSinceNow),
            open: { try MacShareExchange.openRequest($0, shareID: invite.shareID, sharerPrivateKey: sharerPrivateKey) },
            handler: { request in SealedFrameReply(await decide(request), finishes: true) }
        )
    }
}

public extension MacShareExchange {
    /// Receiving side: sends this device's one-time key and waits until the sharing device confirms the code.
    static func receive(
        _ invite: MacShareInvite,
        deviceName: String,
        receiverPrivateKey: Curve25519.KeyAgreement.PrivateKey,
        connectTimeout: TimeInterval = 4
    ) async throws -> SharedMacConnection {
        let request = MacShareRequest(
            shareID: invite.shareID,
            deviceName: deviceName,
            receiverKey: receiverPrivateKey.publicKey.rawRepresentation
        )
        let framed = try PairingKeyExchange.frame(try sealRequest(request, for: invite))
        let (_, body) = try await SealedFrameClient.send(
            framed,
            hosts: invite.hosts,
            port: invite.port,
            connectTimeout: connectTimeout,
            replyTimeout: max(5, invite.expiresAt.timeIntervalSinceNow)
        )
        guard let reply = try? JSONDecoder().decode(MacShareReply.self, from: body) else {
            throw PairingKeyExchangeError.malformedFrame
        }
        guard reply.accepted, let sealed = reply.sealedConnection else { throw MacShareError.declined(reply.message) }
        guard let connection = try? openConnection(sealed, shareID: invite.shareID, receiverPrivateKey: receiverPrivateKey) else {
            throw MacShareError.unreadableConnection
        }
        return connection
    }
}

#endif
