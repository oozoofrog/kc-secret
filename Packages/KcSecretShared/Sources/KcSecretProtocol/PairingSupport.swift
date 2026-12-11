import Foundation
import KcSecretCrypto
import KcSecretDomain

/// Structured payload carried inside a `remote-sudo://pair#<base64url>`, `froloth-remote://pair#<base64url>`, or `kc-secret://pair#<base64url>` invite link.
public struct PairingInvitePayload: Codable, Equatable, Sendable {
    public let version: Int
    public let pairingID: UUID
    public let hostDisplayName: String
    public let hostDNSName: String
    public let hostE2EEPublicKey: Data
    public let issuedAt: Date
    public let expiresAt: Date
    public let remoteEndpoint: RemoteEndpointMetadata?
    /// TCP port of the Mac's `PairingKeyListener` for this invite; nil for invites from older Macs.
    public let pairingPort: UInt16?

    public static let defaultTTL: TimeInterval = 5 * 60

    public init(
        version: Int = 2,
        pairingID: UUID = UUID(),
        hostDisplayName: String,
        hostDNSName: String,
        hostE2EEPublicKey: Data,
        issuedAt: Date = Date(),
        expiresAt: Date? = nil,
        remoteEndpoint: RemoteEndpointMetadata? = nil,
        pairingPort: UInt16? = nil
    ) {
        self.version = version
        self.pairingID = pairingID
        self.hostDisplayName = hostDisplayName
        self.hostDNSName = hostDNSName
        self.hostE2EEPublicKey = hostE2EEPublicKey
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt ?? issuedAt.addingTimeInterval(Self.defaultTTL)
        self.remoteEndpoint = remoteEndpoint
        self.pairingPort = pairingPort
    }

    enum CodingKeys: String, CodingKey {
        case version, pairingID, hostDisplayName, hostDNSName, hostE2EEPublicKey, issuedAt, expiresAt, remoteEndpoint, pairingPort
    }

    public init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        version = try container.decode(Int.self, forKey: .version)
        pairingID = try container.decode(UUID.self, forKey: .pairingID)
        hostDisplayName = try container.decode(String.self, forKey: .hostDisplayName)
        hostDNSName = try container.decode(String.self, forKey: .hostDNSName)
        hostE2EEPublicKey = try container.decode(Data.self, forKey: .hostE2EEPublicKey)
        issuedAt = try container.decode(Date.self, forKey: .issuedAt)
        expiresAt = try container.decode(Date.self, forKey: .expiresAt)
        remoteEndpoint = try container.decodeIfPresent(RemoteEndpointMetadata.self, forKey: .remoteEndpoint)
        pairingPort = try container.decodeIfPresent(UInt16.self, forKey: .pairingPort)
    }

    public func isExpired(asOf now: Date = Date()) -> Bool {
        now >= expiresAt
    }

    public func remainingSeconds(asOf now: Date = Date()) -> Int {
        max(0, Int(expiresAt.timeIntervalSince(now).rounded(.down)))
    }

    /// Deterministic 6-digit preview code derived from the Mac invite only.
    /// SECURITY NOTE: Use `PairingHandshakeSAS.compute(macPublicKey:iosPublicKey:pairingID:)`
    /// after exchanging the peer device's real P-256 public key for actual MITM verification.
    @available(*, deprecated, message: "Use computeBilateralSAS(iosPublicKey:) or PairingHandshakeSAS.compute(...) for true two-party MITM verification.")
    public var sasCode: String {
        PairingSASGenerator.compute6DigitSAS(
            macPublicKey: hostE2EEPublicKey,
            iosPublicKey: Data(hostDNSName.utf8),
            pairingID: pairingID
        )
    }

    /// True two-party Short Authentication String combining Mac's ephemeral X25519 key AND the iPhone/iPad's real P-256 public key.
    public func computeBilateralSAS(iosPublicKey: Data) throws -> String {
        try PairingHandshakeSAS.compute(
            macPublicKey: hostE2EEPublicKey,
            iosPublicKey: iosPublicKey,
            pairingID: pairingID
        )
    }

    /// Human-readable 6-digit preview SAS formatted as `123 456`.
    @available(*, deprecated, message: "Use PairingInviteCodec.formatSAS(try computeBilateralSAS(iosPublicKey:)).")
    public var formattedSASCode: String {
        PairingInviteCodec.formatSAS(sasCode)
    }
}

public enum PairingSASError: Error, Equatable, CustomStringConvertible {
    case missingPeerPublicKey

    public var description: String {
        "Peer device public key is required to compute a bilateral 6-digit SAS."
    }
}

/// Computes true bilateral 6-digit SAS requiring BOTH peers' real public keys after key exchange.
public enum PairingHandshakeSAS {
    public static func compute(
        macPublicKey: Data,
        iosPublicKey: Data,
        pairingID: UUID
    ) throws -> String {
        guard !macPublicKey.isEmpty, !iosPublicKey.isEmpty, macPublicKey != iosPublicKey else {
            throw PairingSASError.missingPeerPublicKey
        }
        return PairingSASGenerator.compute6DigitSAS(
            macPublicKey: macPublicKey,
            iosPublicKey: iosPublicKey,
            pairingID: pairingID
        )
    }
}

public enum PairingInviteParseError: Error, Equatable, CustomStringConvertible {
    case emptyInput
    case invalidURL
    case unsupportedScheme(String)
    case missingPayload
    case corruptedPayload
    case expired(expiredAt: Date)

    public var userMessage: String {
        switch self {
        case .emptyInput:
            return "초대 링크가 비어 있습니다. Mac에서 QR을 스캔하거나 초대 링크를 복사해 붙여넣어 주세요."
        case .invalidURL:
            return "올바른 초대 링크 형식이 아닙니다. `remote-sudo://pair#...` 전체 링크를 붙여넣어 주세요."
        case let .unsupportedScheme(scheme):
            return "지원하지 않는 링크 형식(\(scheme))입니다. RemoteSudo에서 생성한 `remote-sudo://pair#...` (또는 기존 `froloth-remote://`, `kc-secret://`) 링크를 사용해 주세요."
        case .missingPayload:
            return "초대 링크에 페어링 데이터가 빠져 있습니다. 링크 끝의 `#...` 부분이 잘리지 않았는지 확인해 주세요."
        case .corruptedPayload:
            return "초대 링크를 해석할 수 없습니다. Mac에서 초대 링크를 다시 복사하거나 새 QR 코드를 생성해 주세요."
        case .expired:
            return "초대 코드가 만료되었습니다. RemoteSudo 설정에서 [초대 다시 만들기]를 눌러 새 QR·링크를 생성해 주세요."
        }
    }

    public var description: String { userMessage }
}

/// Encodes and decodes `remote-sudo://pair#<base64url>`, `froloth-remote://pair#<base64url>`, and `kc-secret://pair#<base64url>` invite links while keeping key material in the URL fragment.
public enum PairingInviteCodec {
    public static let scheme = "remote-sudo"
    public static let supportedSchemes: Set<String> = ["remote-sudo", "froloth-remote", "kc-secret"]
    public static let host = "pair"

    public static func encode(_ payload: PairingInvitePayload) throws -> String {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        encoder.outputFormatting = [.sortedKeys]
        let raw = try encoder.encode(payload)
        let encoded = base64URLEncode(raw)
        return "\(scheme)://\(host)#\(encoded)"
    }

    public static func decode(_ rawInput: String, now: Date = Date()) throws -> PairingInvitePayload {
        let trimmed = rawInput.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw PairingInviteParseError.emptyInput
        }
        guard let components = URLComponents(string: trimmed) else {
            throw PairingInviteParseError.invalidURL
        }
        guard let urlScheme = components.scheme?.lowercased() else {
            throw PairingInviteParseError.invalidURL
        }
        guard supportedSchemes.contains(urlScheme) else {
            throw PairingInviteParseError.unsupportedScheme(urlScheme)
        }
        let hostMatch = components.host?.lowercased() == host
        let pathMatch = components.path.lowercased() == "/\(host)" || components.path.lowercased() == host
        guard hostMatch || pathMatch else {
            throw PairingInviteParseError.invalidURL
        }
        guard let fragment = components.fragment, !fragment.isEmpty else {
            throw PairingInviteParseError.missingPayload
        }
        guard let data = base64URLDecode(fragment) else {
            throw PairingInviteParseError.corruptedPayload
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .secondsSince1970
        let payload: PairingInvitePayload
        do {
            payload = try decoder.decode(PairingInvitePayload.self, from: data)
        } catch {
            throw PairingInviteParseError.corruptedPayload
        }

        guard !payload.hostDNSName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
              !payload.hostE2EEPublicKey.isEmpty
        else {
            throw PairingInviteParseError.corruptedPayload
        }

        if payload.isExpired(asOf: now) {
            throw PairingInviteParseError.expired(expiredAt: payload.expiresAt)
        }
        return payload
    }

    public static func formatSAS(_ code: String) -> String {
        let digits = code.filter(\.isNumber)
        guard digits.count == 6 else { return code }
        let idx = digits.index(digits.startIndex, offsetBy: 3)
        return "\(digits[..<idx]) \(digits[idx...])"
    }

    private static func base64URLEncode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private static func base64URLDecode(_ string: String) -> Data? {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder > 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        return Data(base64Encoded: base64)
    }
}

/// Shared 4-step checklist item for Mac <-> iPhone pairing help UI.
public struct PairingHelpStep: Identifiable, Equatable, Sendable {
    public let id: Int
    public let number: Int
    public let title: String
    public let detail: String
    public let tip: String?
    public let systemImage: String

    public init(
        number: Int,
        title: String,
        detail: String,
        tip: String? = nil,
        systemImage: String
    ) {
        self.id = number
        self.number = number
        self.title = title
        self.detail = detail
        self.tip = tip
        self.systemImage = systemImage
    }
}

/// Shared troubleshooting FAQ item for Mac <-> iPhone pairing help UI.
public struct PairingFAQItem: Identifiable, Equatable, Sendable {
    public let id: String
    public let question: String
    public let answer: String
    public let systemImage: String

    public init(id: String, question: String, answer: String, systemImage: String) {
        self.id = id
        self.question = question
        self.answer = answer
        self.systemImage = systemImage
    }
}

/// Canonical Korean pairing help guide shared by `RemoteSudo` Mac and iOS apps.
public enum PairingHelpGuide {
    public static let title = "Mac ↔ iPhone 페어링 가이드"
    public static let subtitle = "별도 문서 없이 30초 안에 안전한 E2EE 기기 연결을 마칠 수 있습니다."

    public static let steps: [PairingHelpStep] = [
        PairingHelpStep(
            number: 1,
            title: "Mac 준비",
            detail: "Mac에서 RemoteSudo를 실행하고 설정에서 Swiftail 노드를 시작하세요. 최초 1회 표시되는 Tailscale 로그인 링크로 본인 계정에 로그인합니다.",
            tip: "로그인 완료 후 MagicDNS 주소가 표시되면 준비 끝입니다.",
            systemImage: "laptopcomputer"
        ),
        PairingHelpStep(
            number: 2,
            title: "초대 생성 (Mac)",
            detail: "Mac RemoteSudo 설정의 iPhone 페어링 섹션에서 [페어링 QR / 초대 링크 생성]을 누르고 화면의 6자리 SAS 코드를 확인하세요.",
            tip: "초대 코드는 보안을 위해 5분 뒤 자동 만료됩니다.",
            systemImage: "qrcode"
        ),
        PairingHelpStep(
            number: 3,
            title: "iPhone 연결",
            detail: "iPhone RemoteSudo 앱의 Mac 연결 화면에서 [QR 코드 스캔]으로 Mac 화면을 비추거나, [클립보드 붙여넣기]로 초대 링크를 입력하세요.",
            tip: "Mac에서 [초대 링크 복사]를 누르면 AirDrop이나 유니버설 클립보드로 iPhone에 바로 붙여넣을 수 있습니다.",
            systemImage: "iphone.and.arrow.forward"
        ),
        PairingHelpStep(
            number: 4,
            title: "코드 대조 & 완료",
            detail: "Mac과 iPhone 화면의 6자리 SAS 코드가 같은지 확인한 뒤 Face ID로 승인하면 Secure Enclave 기기 키 등록이 완료됩니다.",
            tip: "이후 Mac이 잠겨 있어도 iPhone Face ID로 원격 승인할 수 있습니다.",
            systemImage: "faceid"
        ),
    ]

    public static let faqs: [PairingFAQItem] = [
        PairingFAQItem(
            id: "tailnet-account",
            question: "연결이 되지 않거나 Mac을 찾을 수 없어요.",
            answer: "Mac의 Swiftail 노드와 iPhone이 같은 Tailscale 계정(Tailnet)에 연결되어 있는지 확인하세요. Mac RemoteSudo 설정에서 Swiftail 상태가 'running'인지도 함께 점검해 주세요.",
            systemImage: "network"
        ),
        PairingFAQItem(
            id: "camera-denied",
            question: "카메라 권한을 거부했거나 QR 스캔이 어려워요.",
            answer: "카메라 없이도 페어링할 수 있습니다. Mac에서 [초대 링크 복사]를 누른 뒤 유니버설 클립보드나 AirDrop으로 iPhone에 전달하고, iPhone RemoteSudo 앱의 [클립보드 붙여넣기] 버튼을 눌러주세요. 필요하면 iOS 설정 > RemoteSudo에서 카메라 권한을 다시 켤 수 있습니다.",
            systemImage: "camera.metering.unknown"
        ),
        PairingFAQItem(
            id: "invite-expired",
            question: "초대 코드가 만료되었다고 나와요.",
            answer: "초대 링크는 보안을 위해 5분 동안만 유효합니다. Mac의 RemoteSudo 설정에서 [초대 재생성] 버튼을 눌러 새 QR 코드와 6자리 SAS 코드를 발급받은 뒤 다시 진행하세요.",
            systemImage: "clock.arrow.circlepath"
        ),
    ]
}
