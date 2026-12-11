import Foundation
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import Security

/// Keeps the local device identity (`deviceID`), `DeviceSettings`, and an optional software signing key
/// in the shared Data Protection Keychain Access Group (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`,
/// non-synchronizable). Unlike per-bundle `UserDefaults`, these values survive bundle ID renames and are
/// readable by the app's extensions.
public struct SharedDeviceIdentityStore: Sendable {
    public let service: String
    public let accessGroup: String?

    private static let deviceIDAccount = "local_device_id"
    private static let settingsAccount = "local_device_settings"
    private static let signingKeyAccount = "local_device_signing_key_p256"

    public init(
        service: String = "\(KcSecretServiceDefaults.resolvedService()).device-identity",
        accessGroup: String? = KeychainMasterKeyringStore.resolveAccessGroup()
    ) {
        self.service = service
        self.accessGroup = accessGroup
    }

    public func loadDeviceID() -> UUID? {
        guard let data = readData(account: Self.deviceIDAccount),
              let raw = String(data: data, encoding: .utf8) else {
            return nil
        }
        return UUID(uuidString: raw)
    }

    @discardableResult
    public func saveDeviceID(_ id: UUID) -> Bool {
        writeData(Data(id.uuidString.utf8), account: Self.deviceIDAccount)
    }

    /// Returns the Keychain device ID, else migrates `defaults[legacyKey]`, else creates a new ID.
    /// The result is written back to both stores so older builds keep reading the same ID.
    public func resolveDeviceID(migratingFrom defaults: UserDefaults, legacyKey: String) -> UUID {
        let id = loadDeviceID()
            ?? defaults.string(forKey: legacyKey).flatMap(UUID.init(uuidString:))
            ?? UUID()
        if loadDeviceID() != id { saveDeviceID(id) }
        defaults.set(id.uuidString, forKey: legacyKey)
        return id
    }

    /// Raw P-256 signing key for devices without a Secure Enclave-backed signer (the Mac app).
    public func loadSigningKeyRaw() -> Data? {
        readData(account: Self.signingKeyAccount)
    }

    @discardableResult
    public func saveSigningKeyRaw(_ raw: Data) -> Bool {
        writeData(raw, account: Self.signingKeyAccount)
    }

    public func loadDeviceSettings() -> DeviceSettings? {
        guard let data = readData(account: Self.settingsAccount) else { return nil }
        return try? JSONDecoder().decode(DeviceSettings.self, from: data)
    }

    @discardableResult
    public func saveDeviceSettings(_ settings: DeviceSettings) -> Bool {
        guard let data = try? JSONEncoder().encode(settings) else { return false }
        return writeData(data, account: Self.settingsAccount)
    }

    private func baseQuery(account: String) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain as String: kCFBooleanTrue as Any,
        ]
        if let accessGroup {
            query[kSecAttrAccessGroup as String] = accessGroup
        }
        return query
    }

    private func readData(account: String) -> Data? {
        var query = baseQuery(account: account)
        query[kSecReturnData as String] = kCFBooleanTrue as Any
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }

    private func writeData(_ data: Data, account: String) -> Bool {
        let query = baseQuery(account: account)
        let update: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if updateStatus == errSecSuccess { return true }
        if updateStatus != errSecItemNotFound { return false }

        var add = query
        add[kSecValueData as String] = data
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        return SecItemAdd(add as CFDictionary, nil) == errSecSuccess
    }
}
