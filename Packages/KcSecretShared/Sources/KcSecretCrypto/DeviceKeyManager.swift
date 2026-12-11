import CryptoKit
import Foundation
import Security

public enum DeviceKeyError: LocalizedError, Equatable, CustomStringConvertible {
    case keyGenerationFailed(String)
    case publicKeyExportFailed
    case signingFailed(String)
    case invalidPublicKey

    public var description: String {
        switch self {
        case let .keyGenerationFailed(reason):
            return "Failed to create P-256 device key: \(reason)"
        case .publicKeyExportFailed:
            return "Failed to export P-256 public key."
        case let .signingFailed(reason):
            return "Failed to sign payload with P-256 device key: \(reason)"
        case .invalidPublicKey:
            return "Invalid P-256 X9.63 public key."
        }
    }

    public var errorDescription: String? { description }
}

/// Abstract P-256 device signing key provider (Secure Enclave on real hardware, software CryptoKit on simulator/tests).
public protocol DeviceSigningKeyProvider: Sendable {
    var usesSecureEnclave: Bool { get }
    func publicKeyX963() throws -> Data
    func sign(_ payload: Data) throws -> Data
}

public extension DeviceSigningKeyProvider {
    static func verify(signatureDER: Data, for payload: Data, publicKeyX963: Data) -> Bool {
        guard let publicKey = try? P256.Signing.PublicKey(x963Representation: publicKeyX963),
              let signature = try? P256.Signing.ECDSASignature(derRepresentation: signatureDER)
        else {
            return false
        }
        return publicKey.isValidSignature(signature, for: payload)
    }
}

/// Software P-256 signing key provider backed by CryptoKit (used on simulators and unit tests).
public final class SoftwareDeviceKeyProvider: DeviceSigningKeyProvider, @unchecked Sendable {
    private let privateKey: P256.Signing.PrivateKey
    public var usesSecureEnclave: Bool { false }

    public init(privateKey: P256.Signing.PrivateKey = P256.Signing.PrivateKey()) {
        self.privateKey = privateKey
    }

    public func publicKeyX963() throws -> Data {
        privateKey.publicKey.x963Representation
    }

    public func sign(_ payload: Data) throws -> Data {
        do {
            let signature = try privateKey.signature(for: payload)
            return signature.derRepresentation
        } catch {
            throw DeviceKeyError.signingFailed(error.localizedDescription)
        }
    }
}

/// Hardware-backed Secure Enclave P-256 device signing key (`kSecAttrTokenIDSecureEnclave` + `.userPresence` + `.privateKeyUsage`).
/// Fails closed on real hardware when Secure Enclave operations fail; software fallback is permitted only on Simulators
/// or when `allowSoftwareFallback` is explicitly enabled for tests.
public final class SecureEnclaveDeviceKeyProvider: DeviceSigningKeyProvider, @unchecked Sendable {
    public let keyTag: String
    public let accessGroup: String?
    public let allowSoftwareFallback: Bool
    private let lock = NSLock()
    private var softwareFallback: SoftwareDeviceKeyProvider?
    public private(set) var usesSecureEnclave: Bool

    public init(
        keyTag: String = "io.kc-secret.device-key.p256",
        accessGroup: String? = nil,
        allowSoftwareFallback: Bool = {
            #if targetEnvironment(simulator)
            return true
            #else
            return false
            #endif
        }()
    ) {
        self.keyTag = keyTag
        self.accessGroup = accessGroup
        self.allowSoftwareFallback = allowSoftwareFallback
        self.usesSecureEnclave = SecureEnclave.isAvailable
    }

    public func publicKeyX963() throws -> Data {
        do {
            let secKey = try loadOrCreateSecureEnclaveKey()
            guard let pubKey = SecKeyCopyPublicKey(secKey),
                  let cfData = SecKeyCopyExternalRepresentation(pubKey, nil) as Data? else {
                throw DeviceKeyError.publicKeyExportFailed
            }
            return cfData
        } catch {
            if allowSoftwareFallback {
                return try fallbackProvider().publicKeyX963()
            }
            throw error
        }
    }

    public func sign(_ payload: Data) throws -> Data {
        try sign(payload, authenticationContext: nil)
    }

    /// Signs `payload` with the Secure Enclave P-256 key, optionally reusing a freshly evaluated
    /// `LAContext` (`kSecUseAuthenticationContext`) so hardware `.userPresence` does not double-prompt.
    public func sign(_ payload: Data, authenticationContext: AnyObject?) throws -> Data {
        do {
            let secKey = try loadOrCreateSecureEnclaveKey(authenticationContext: authenticationContext)
            var error: Unmanaged<CFError>?
            guard let sig = SecKeyCreateSignature(
                secKey,
                .ecdsaSignatureMessageX962SHA256,
                payload as CFData,
                &error
            ) as Data? else {
                let reason = error?.takeRetainedValue().localizedDescription ?? "Unknown SecKey error"
                throw DeviceKeyError.signingFailed(reason)
            }
            return sig
        } catch {
            if allowSoftwareFallback {
                return try fallbackProvider().sign(payload)
            }
            throw error
        }
    }

    private func fallbackProvider() -> SoftwareDeviceKeyProvider {
        lock.lock()
        defer { lock.unlock() }
        if let existing = softwareFallback {
            return existing
        }
        let created = SoftwareDeviceKeyProvider()
        softwareFallback = created
        usesSecureEnclave = false
        return created
    }

    private func loadOrCreateSecureEnclaveKey(authenticationContext: AnyObject? = nil) throws -> SecKey {
        guard SecureEnclave.isAvailable else {
            throw DeviceKeyError.keyGenerationFailed("Secure Enclave unavailable")
        }

        let tagData = Data(keyTag.utf8)
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tagData,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        if let authenticationContext {
            query[kSecUseAuthenticationContext as String] = authenticationContext
        }
        var item: CFTypeRef?
        let lookupStatus = SecItemCopyMatching(query as CFDictionary, &item)
        if lookupStatus == errSecSuccess,
           let existing = item {
            lock.lock()
            usesSecureEnclave = true
            lock.unlock()
            return existing as! SecKey
        }
        if lookupStatus != errSecItemNotFound {
            throw DeviceKeyError.keyGenerationFailed("Keychain lookup failed (OSStatus \(lookupStatus))")
        }

        var accessError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.userPresence, .privateKeyUsage],
            &accessError
        ) else {
            throw DeviceKeyError.keyGenerationFailed(
                accessError?.takeRetainedValue().localizedDescription ?? "SecAccessControl creation failed"
            )
        }

        var privateKeyAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tagData,
            kSecAttrAccessControl as String: accessControl,
        ]
        if let accessGroup {
            privateKeyAttrs[kSecAttrAccessGroup as String] = accessGroup
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: privateKeyAttrs,
        ]

        var createError: Unmanaged<CFError>?
        guard let created = SecKeyCreateRandomKey(attributes as CFDictionary, &createError) else {
            throw DeviceKeyError.keyGenerationFailed(
                createError?.takeRetainedValue().localizedDescription ?? "SecKeyCreateRandomKey failed"
            )
        }
        lock.lock()
        usesSecureEnclave = true
        lock.unlock()
        return created
    }
}

/// Computes a deterministic 6-digit Short Authentication String (SAS) for TOFU Mac <-> iPhone pairing verification.
public enum PairingSASGenerator {
    public static func compute6DigitSAS(
        macPublicKey: Data,
        iosPublicKey: Data,
        pairingID: UUID
    ) -> String {
        var hasher = SHA256()
        hasher.update(data: Data("kc-secret-pairing-sas-v2|".utf8))
        hasher.update(data: macPublicKey)
        hasher.update(data: Data("|".utf8))
        hasher.update(data: iosPublicKey)
        hasher.update(data: Data("|".utf8))
        hasher.update(data: Data(pairingID.uuidString.utf8))
        let digest = Array(hasher.finalize())
        let value = (UInt32(digest[0]) << 24)
            | (UInt32(digest[1]) << 16)
            | (UInt32(digest[2]) << 8)
            | UInt32(digest[3])
        return String(format: "%06u", value % 1_000_000)
    }
}
