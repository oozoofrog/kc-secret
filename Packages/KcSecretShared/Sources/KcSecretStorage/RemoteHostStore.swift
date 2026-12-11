import Foundation
import KcSecretDomain
import Security

// MARK: - Credential store

/// Secret side of a remote host profile. Implementations MUST NOT persist passwords
/// in `UserDefaults`, JSON, or any other plaintext medium.
public protocol RemoteCredentialStore: Sendable {
    func savePassword(_ password: String, for profileID: UUID) throws
    func loadPassword(for profileID: UUID) throws -> String?
    func deletePassword(for profileID: UUID) throws
    /// Presence check. Implementations SHOULD avoid materialising the password.
    func hasPassword(for profileID: UUID) throws -> Bool
}

public extension RemoteCredentialStore {
    func hasPassword(for profileID: UUID) throws -> Bool {
        try loadPassword(for: profileID) != nil
    }
}

/// Keychain-backed remote credential store.
///
/// Writes go to `service` (`io.remotesudo.vnc-credentials`); reads transparently fall back
/// to `io.froloth.remote.vnc-credentials` and the PadVNC MVP service (`dev.oozoofrog.PadVNC.credentials`).
/// Items use `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (same posture as PadVNC; never synced).
public final class KeychainRemoteCredentialStore: RemoteCredentialStore, @unchecked Sendable {
    public static let defaultService = "io.remotesudo.vnc-credentials"
    public static let legacyFrolothRemoteService = "io.froloth.remote.vnc-credentials"
    public static let legacyPadVNCService = "dev.oozoofrog.PadVNC.credentials"

    public let service: String
    public let legacyServices: [String]

    public init(
        service: String = KeychainRemoteCredentialStore.defaultService,
        legacyServices: [String] = [
            KeychainRemoteCredentialStore.legacyFrolothRemoteService,
            KeychainRemoteCredentialStore.legacyPadVNCService,
        ]
    ) {
        self.service = service
        self.legacyServices = legacyServices.filter { $0 != service }
    }

    public func savePassword(_ password: String, for profileID: UUID) throws {
        let account = profileID.uuidString
        let data = Data(password.utf8)
        let baseQuery = Self.baseQuery(service: service, account: account)

        var addQuery = baseQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly

        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        if addStatus == errSecDuplicateItem {
            let update: [String: Any] = [
                kSecValueData as String: data,
                kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            ]
            let updateStatus = SecItemUpdate(baseQuery as CFDictionary, update as CFDictionary)
            guard updateStatus == errSecSuccess else {
                throw Self.makeError(operation: "remote credential update", status: updateStatus)
            }
        } else if addStatus != errSecSuccess {
            throw Self.makeError(operation: "remote credential add", status: addStatus)
        }

        // The primary copy is authoritative now; drop stale PadVNC copies so they cannot shadow it.
        for legacy in legacyServices {
            try Self.deleteItem(service: legacy, account: account)
        }
    }

    public func loadPassword(for profileID: UUID) throws -> String? {
        let account = profileID.uuidString
        for candidate in [service] + legacyServices {
            if let data = try Self.copyData(service: candidate, account: account) {
                guard let value = String(data: data, encoding: .utf8) else {
                    throw SecretStoreError.invalidUTF8(name: account)
                }
                return value
            }
        }
        return nil
    }

    public func deletePassword(for profileID: UUID) throws {
        let account = profileID.uuidString
        for candidate in [service] + legacyServices {
            try Self.deleteItem(service: candidate, account: account)
        }
    }

    public func hasPassword(for profileID: UUID) throws -> Bool {
        let account = profileID.uuidString
        for candidate in [service] + legacyServices {
            // Attributes-only lookup: never returns the password bytes.
            var query = Self.baseQuery(service: candidate, account: account)
            query[kSecReturnAttributes as String] = true
            query[kSecMatchLimit as String] = kSecMatchLimitOne
            var item: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &item)
            if status == errSecSuccess { return true }
            if status != errSecItemNotFound {
                throw Self.makeError(operation: "remote credential lookup", status: status)
            }
        }
        return false
    }

    private static func baseQuery(service: String, account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
    }

    private static func copyData(service: String, account: String) throws -> Data? {
        var query = baseQuery(service: service, account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess else {
            throw makeError(operation: "remote credential read", status: status)
        }
        return item as? Data
    }

    private static func deleteItem(service: String, account: String) throws {
        let status = SecItemDelete(baseQuery(service: service, account: account) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw makeError(operation: "remote credential delete", status: status)
        }
    }

    private static func makeError(operation: String, status: OSStatus) -> SecretStoreError {
        let message = (SecCopyErrorMessageString(status, nil) as String?) ?? "Unknown Keychain error"
        return .keychainError(operation: operation, status: status, message: message)
    }
}

/// Thread-safe in-memory credential store for deterministic unit tests.
public final class InMemoryRemoteCredentialStore: RemoteCredentialStore, @unchecked Sendable {
    private let lock = NSLock()
    private var passwords: [UUID: String] = [:]

    public init() {}

    public func savePassword(_ password: String, for profileID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        passwords[profileID] = password
    }

    public func loadPassword(for profileID: UUID) throws -> String? {
        lock.lock()
        defer { lock.unlock() }
        return passwords[profileID]
    }

    public func deletePassword(for profileID: UUID) throws {
        lock.lock()
        defer { lock.unlock() }
        passwords.removeValue(forKey: profileID)
    }

    public func hasPassword(for profileID: UUID) throws -> Bool {
        lock.lock()
        defer { lock.unlock() }
        return passwords[profileID] != nil
    }

    public var storedCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return passwords.count
    }
}

// MARK: - Registry

public enum RemoteHostRegistryError: Error, Equatable, CustomStringConvertible {
    case invalidHost
    case invalidPort
    case profileNotFound(UUID)

    public var description: String {
        switch self {
        case .invalidHost: return "Remote host must not be empty."
        case .invalidPort: return "Remote port must be in 1...65535."
        case let .profileNotFound(id): return "No remote host profile with id \(id.uuidString)."
        }
    }
}

/// Persists non-secret `RemoteHostProfile`s as a `0600` JSON file and delegates passwords to a
/// `RemoteCredentialStore`.
///
/// Invariant: no password is ever serialised into the JSON file, and `summaries()` never
/// contains plaintext passwords.
public final class RemoteHostRegistry: @unchecked Sendable {
    public static let currentSchemaVersion = 1

    public static var defaultStorageURL: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSHomeDirectory(), isDirectory: true)
                .appendingPathComponent("Library/Application Support", isDirectory: true)
        return base
            .appendingPathComponent("RemoteSudo", isDirectory: true)
            .appendingPathComponent("remote-hosts.json", isDirectory: false)
    }

    public let storageURL: URL
    public let legacyPadVNCStorageURL: URL?
    public let credentialStore: any RemoteCredentialStore
    private let lock = NSLock()

    public init(
        storageURL: URL = RemoteHostRegistry.defaultStorageURL,
        legacyPadVNCStorageURL: URL? = nil,
        credentialStore: any RemoteCredentialStore = KeychainRemoteCredentialStore()
    ) {
        self.storageURL = storageURL
        self.legacyPadVNCStorageURL = legacyPadVNCStorageURL
        self.credentialStore = credentialStore
    }

    // MARK: Queries

    public func list() throws -> [RemoteHostProfile] {
        try withLock { try loadProfiles() }
    }

    public func profile(id: UUID) throws -> RemoteHostProfile? {
        try list().first { $0.id == id }
    }

    /// Resolves a CLI/MCP selector: UUID string, exact name, host, or `host:port` (case-insensitive).
    public func profile(matchingHostOrName query: String) throws -> RemoteHostProfile? {
        let needle = query.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !needle.isEmpty else { return nil }
        let profiles = try list()
        if let uuid = UUID(uuidString: needle), let hit = profiles.first(where: { $0.id == uuid }) {
            return hit
        }
        let lowered = needle.lowercased()
        return profiles.first { $0.name.lowercased() == lowered }
            ?? profiles.first { $0.host.lowercased() == lowered }
            ?? profiles.first { $0.endpointSummary.lowercased() == lowered }
    }

    public func loadPassword(for id: UUID) throws -> String? {
        try credentialStore.loadPassword(for: id)
    }

    public func summaries() throws -> [RemoteHostSummary] {
        try list().map { profile in
            RemoteHostSummary(
                profile: profile,
                hasStoredCredential: try credentialStore.hasPassword(for: profile.id)
            )
        }
    }

    // MARK: Mutations

    /// Inserts or replaces `profile`. A non-nil `password` is written to the credential store
    /// only; `nil` leaves any stored credential unchanged.
    public func save(profile: RemoteHostProfile, password: String? = nil) throws {
        var normalized = profile
        normalized.host = profile.host.trimmingCharacters(in: .whitespacesAndNewlines)
        normalized.name = profile.name.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.host.isEmpty else { throw RemoteHostRegistryError.invalidHost }
        guard normalized.port != 0 else { throw RemoteHostRegistryError.invalidPort }

        try withLock {
            var profiles = try loadProfiles()
            if let index = profiles.firstIndex(where: { $0.id == normalized.id }) {
                profiles[index] = normalized
            } else {
                profiles.append(normalized)
            }
            // Persist the secret first so a profile never claims a credential that failed to save.
            if let password {
                try credentialStore.savePassword(password, for: normalized.id)
            }
            try persist(profiles)
        }
    }

    @discardableResult
    public func delete(id: UUID) throws -> Bool {
        try withLock {
            var profiles = try loadProfiles()
            let before = profiles.count
            profiles.removeAll { $0.id == id }
            try credentialStore.deletePassword(for: id)
            guard profiles.count != before else { return false }
            try persist(profiles)
            return true
        }
    }

    public func markConnected(id: UUID, at date: Date = Date()) throws {
        try mutate(id: id) { $0.lastConnectedAt = date }
    }

    public func recordProbe(id: UUID, banner: String?, securityTypes: [UInt8]?) throws {
        try mutate(id: id) {
            $0.lastProbeBanner = banner
            $0.lastProbeSecurityTypes = securityTypes
        }
    }

    // MARK: Persistence

    private struct Envelope: Codable {
        var schemaVersion: Int
        var profiles: [RemoteHostProfile]
    }

    private func mutate(id: UUID, _ change: (inout RemoteHostProfile) -> Void) throws {
        try withLock {
            var profiles = try loadProfiles()
            guard let index = profiles.firstIndex(where: { $0.id == id }) else {
                throw RemoteHostRegistryError.profileNotFound(id)
            }
            change(&profiles[index])
            try persist(profiles)
        }
    }

    private func withLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    /// Reads the primary file; if absent, falls back to the legacy PadVNC file (read-only).
    private func loadProfiles() throws -> [RemoteHostProfile] {
        let fm = FileManager.default
        let source: URL
        if fm.fileExists(atPath: storageURL.path) {
            source = storageURL
        } else if let legacy = legacyPadVNCStorageURL, fm.fileExists(atPath: legacy.path) {
            source = legacy
        } else {
            return []
        }

        let data: Data
        do {
            data = try Data(contentsOf: source)
        } catch {
            throw SecretStoreError.vaultIOError("Cannot read remote host registry: \(error.localizedDescription)")
        }
        if data.isEmpty { return [] }

        let decoder = Self.makeDecoder()
        if let envelope = try? decoder.decode(Envelope.self, from: data) {
            return envelope.profiles
        }
        do {
            // Legacy PadVNC layout: bare `[RemoteHostProfile]` array.
            return try decoder.decode([RemoteHostProfile].self, from: data)
        } catch {
            throw SecretStoreError.vaultCorrupted("Remote host registry is not valid JSON: \(error)")
        }
    }

    private func persist(_ profiles: [RemoteHostProfile]) throws {
        let fm = FileManager.default
        let directory = storageURL.deletingLastPathComponent()
        let sorted = profiles.sorted {
            let lhs = $0.displayTitle.lowercased(), rhs = $1.displayTitle.lowercased()
            return lhs == rhs ? $0.id.uuidString < $1.id.uuidString : lhs < rhs
        }
        do {
            if !fm.fileExists(atPath: directory.path) {
                try fm.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
            }
            let data = try Self.makeEncoder().encode(Envelope(schemaVersion: Self.currentSchemaVersion, profiles: sorted))
            let tempURL = directory.appendingPathComponent(".\(storageURL.lastPathComponent).\(UUID().uuidString).tmp")
            guard fm.createFile(atPath: tempURL.path, contents: data, attributes: [.posixPermissions: 0o600]) else {
                throw SecretStoreError.vaultIOError("Cannot create temporary registry file.")
            }
            try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: tempURL.path)
            guard rename(tempURL.path, storageURL.path) == 0 else {
                let code = errno
                try? fm.removeItem(at: tempURL)
                throw SecretStoreError.vaultIOError("Atomic rename failed (errno \(code)).")
            }
        } catch let error as SecretStoreError {
            throw error
        } catch {
            throw SecretStoreError.vaultIOError("Cannot write remote host registry: \(error.localizedDescription)")
        }
    }

    private static func makeEncoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    /// Accepts ISO-8601 strings (current format) and `Double` reference-date seconds
    /// (Foundation default, used by PadVNC MVP files).
    private static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            if let seconds = try? container.decode(Double.self) {
                return Date(timeIntervalSinceReferenceDate: seconds)
            }
            let text = try container.decode(String.self)
            let formatter = ISO8601DateFormatter()
            if let date = formatter.date(from: text) { return date }
            formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = formatter.date(from: text) { return date }
            throw DecodingError.dataCorruptedError(in: container, debugDescription: "Unrecognised date: \(text)")
        }
        return decoder
    }
}
