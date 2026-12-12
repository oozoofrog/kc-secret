import Foundation
import KcSecretAppCore
import KcSecretCrypto
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import KcSecretDesign
import Observation
import RFBKit

/// Why a credential-free probe failed, used to pick the recovery path on a Mac card.
enum RemoteProbeFailureKind: Equatable {
    /// The host answered but refused the RFB port: Screen Sharing is most likely off.
    case screenSharingOff
    /// No answer within the timeout: the Mac is asleep, offline, or not on the tailnet.
    case unreachable
    /// Anything else (protocol mismatch, server rejection).
    case other
}

struct RemoteProbeFailure: Equatable {
    let kind: RemoteProbeFailureKind
    let message: String
}

/// Live state of a credential-free `RFBServerProbe` run.
enum RemoteProbeState: Equatable {
    case running
    case succeeded(RFBProbeResult)
    case failed(RemoteProbeFailure)
}

/// Card-level status of one Mac, derived from paired metadata and the latest probe.
enum MacConnectionStatus: Equatable {
    case hostUnresolved
    case tailscaleBlocked
    case notChecked
    case probing
    case reachable(RFBProbeResult?)
    case screenSharingOff
    case offline(String)

    var pillTitle: String {
        switch self {
        case .hostUnresolved: return "주소 미확인"
        case .tailscaleBlocked: return "Tailscale 아님 · 차단"
        case .notChecked: return "확인 전"
        case .probing: return "연결 확인 중…"
        case .reachable: return "연결됨"
        case .screenSharingOff: return "화면 공유 꺼짐"
        case .offline: return "오프라인"
        }
    }

    var pillSymbol: String {
        switch self {
        case .hostUnresolved: return "questionmark.diamond"
        case .tailscaleBlocked: return "network.slash"
        case .notChecked: return "questionmark.circle"
        case .probing: return "arrow.triangle.2.circlepath"
        case .reachable: return "checkmark.circle.fill"
        case .screenSharingOff: return "exclamationmark.triangle.fill"
        case .offline: return "wifi.slash"
        }
    }

    var tone: RemoteSudoStatusTone {
        switch self {
        case .reachable: return .success
        case .screenSharingOff, .hostUnresolved: return .warning
        case .offline, .tailscaleBlocked: return .danger
        case .notChecked, .probing: return .neutral
        }
    }
}

/// How the editor wants the Keychain credential of a profile to change on save.
enum RemoteCredentialChange: Equatable {
    /// Leave any stored Keychain password untouched.
    case keep
    /// Store this password in the Keychain (never in JSON or `UserDefaults`).
    case set(String)
    /// Remove any stored Keychain password (auth kind needs none, or a vault key is bound).
    case clear
}

enum RemoteCredentialError: LocalizedError, Equatable {
    case vaultLocked(String)
    case vaultKeyNotFound(String)
    case missingPassword

    var errorDescription: String? {
        switch self {
        case let .vaultLocked(name):
            return "보관함 잠금을 해제해야 연결된 항목 ‘\(name)’을 사용할 수 있습니다."
        case let .vaultKeyNotFound(name):
            return "보관함에서 ‘\(name)’ 항목을 찾지 못했습니다."
        case .missingPassword:
            return "이 Mac의 암호가 저장되어 있지 않습니다. 편집에서 암호를 추가하세요."
        }
    }
}

/// View model behind the `내 Mac` hub (paired Macs + manual hosts + remote control).
///
/// Non-secret profiles persist through `RemoteHostRegistry` (with a read-only fallback to the
/// legacy PadVNC `hosts.json`). Passwords go only to `KeychainRemoteCredentialStore`, or are
/// resolved on demand from the unlocked `VaultSession` when `vaultKeyName` is bound.
@MainActor
@Observable
final class RemoteHostListModel {
    private(set) var profiles: [RemoteHostProfile] = []
    private(set) var storedCredentialIDs: Set<UUID> = []
    private(set) var probeStates: [UUID: RemoteProbeState] = [:]
    var lastErrorMessage: String?

    @ObservationIgnored let registry: RemoteHostRegistry
    @ObservationIgnored private var probeTasks: [UUID: Task<Void, Never>] = [:]
    @ObservationIgnored let vault: VaultSession?

    init(vault: VaultSession?, registry: RemoteHostRegistry? = nil) {
        self.vault = vault
        self.registry = registry ?? RemoteHostRegistry(
            storageURL: RemoteHostRegistry.defaultStorageURL,
            legacyPadVNCStorageURL: Self.legacyPadVNCStorageURL,
            credentialStore: KeychainRemoteCredentialStore()
        )
    }

    /// `Application Support/PadVNC/hosts.json`, the PadVNC MVP layout (bare profile array).
    static var legacyPadVNCStorageURL: URL? {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first?
            .appendingPathComponent("PadVNC", isDirectory: true)
            .appendingPathComponent("hosts.json", isDirectory: false)
    }

    // MARK: Queries

    func reload() {
        do {
            let summaries = try registry.summaries()
            profiles = try registry.list().sorted {
                $0.displayTitle.localizedCaseInsensitiveCompare($1.displayTitle) == .orderedAscending
            }
            storedCredentialIDs = Set(summaries.filter(\.hasStoredCredential).map(\.id))
            lastErrorMessage = nil
        } catch {
            lastErrorMessage = Self.describe(error)
        }
    }

    func hasStoredCredential(_ profile: RemoteHostProfile) -> Bool {
        storedCredentialIDs.contains(profile.id)
    }

    /// `true` when a session can obtain a password without asking the user to edit the host.
    func hasUsableCredential(_ profile: RemoteHostProfile) -> Bool {
        guard profile.authKind.requiresPassword else { return true }
        if let key = profile.vaultKeyName?.trimmingCharacters(in: .whitespacesAndNewlines), !key.isEmpty {
            return true
        }
        return hasStoredCredential(profile)
    }

    func status(for profile: RemoteHostProfile) -> MacConnectionStatus {
        if profile.requireTailscalePeer && !profile.isTailscaleHost {
            return .tailscaleBlocked
        }
        switch probeStates[profile.id] {
        case .running:
            return .probing
        case let .succeeded(result):
            return .reachable(result)
        case let .failed(failure):
            return failure.kind == .screenSharingOff ? .screenSharingOff : .offline(failure.message)
        case nil:
            if profile.screenSharingEnabled == false { return .screenSharingOff }
            return .notChecked
        }
    }

    // MARK: Paired Mac reconciliation

    /// Projects paired Mac descriptors into saved hosts, keeping passwords, vault bindings, and trust policies.
    func reconcile(pairedDevices: [DeviceKeyDescriptor]) {
        do {
            try PairedMacProfileReconciler.reconcile(discoveredDevices: pairedDevices, registry: registry)
            reload()
        } catch {
            lastErrorMessage = Self.describe(error)
        }
    }

    /// Adds or refreshes the host advertised by a confirmed manual invite.
    @discardableResult
    func reconcile(invite: PairingInvitePayload) -> RemoteHostProfile? {
        do {
            let profile = try PairedMacProfileReconciler.reconcileManualInvite(invite, registry: registry)
            reload()
            return profile
        } catch {
            lastErrorMessage = Self.describe(error)
            return nil
        }
    }

    /// Saves a Mac connection handed over by another device and returns the stored profile.
    @discardableResult
    func saveShared(_ connection: SharedMacConnection) -> RemoteHostProfile? {
        do {
            let profile = try PairedMacProfileReconciler.reconcileSharedConnection(connection, registry: registry)
            reload()
            return profile
        } catch {
            lastErrorMessage = Self.describe(error)
            return nil
        }
    }

    /// Vault items the editor can bind to (only populated while the vault is unlocked).
    var vaultKeyCandidates: [String] {
        guard let vault, vault.isUnlocked else { return [] }
        let names = vault.records.filter { !$0.isDeleted }.map { $0.envKey ?? $0.title }
        return Array(Set(names)).sorted { $0.localizedCaseInsensitiveCompare($1) == .orderedAscending }
    }

    // MARK: Mutations

    @discardableResult
    func save(profile: RemoteHostProfile, credential: RemoteCredentialChange) -> Bool {
        do {
            switch credential {
            case .keep:
                try registry.save(profile: profile, password: nil)
            case let .set(password):
                try registry.save(profile: profile, password: password)
            case .clear:
                try registry.save(profile: profile, password: nil)
                try registry.credentialStore.deletePassword(for: profile.id)
            }
            reload()
            return true
        } catch {
            lastErrorMessage = Self.describe(error)
            return false
        }
    }

    func delete(_ profile: RemoteHostProfile) {
        do {
            try registry.delete(id: profile.id)
            probeStates[profile.id] = nil
            reload()
        } catch {
            lastErrorMessage = Self.describe(error)
        }
    }

    func markConnected(_ id: UUID) {
        do {
            try registry.markConnected(id: id)
            reload()
        } catch {
            lastErrorMessage = Self.describe(error)
        }
    }

    // MARK: Probe

    /// Starts a cancellable probe (`연결 확인`). A second tap restarts it.
    func startProbe(_ profile: RemoteHostProfile) {
        probeTasks[profile.id]?.cancel()
        probeTasks[profile.id] = Task { [weak self] in
            await self?.probe(profile)
            self?.probeTasks[profile.id] = nil
        }
    }

    func cancelProbe(_ id: UUID) {
        probeTasks[id]?.cancel()
        probeTasks[id] = nil
        probeStates[id] = nil
    }

    /// Runs a credential-free probe for a saved profile and records banner + security types.
    func probe(_ profile: RemoteHostProfile) async {
        probeStates[profile.id] = .running
        let state = await Self.runProbe(host: profile.host, port: profile.port)
        guard !Task.isCancelled else { return }
        probeStates[profile.id] = state
        if case let .succeeded(result) = state {
            do {
                try registry.recordProbe(
                    id: profile.id,
                    banner: result.protocolBanner,
                    securityTypes: result.offeredSecurityTypes
                )
                reload()
            } catch {
                lastErrorMessage = Self.describe(error)
            }
        }
    }

    /// Probes an arbitrary endpoint (editor draft). Never sends credentials.
    static func runProbe(host: String, port: UInt16) async -> RemoteProbeState {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return .failed(RemoteProbeFailure(kind: .other, message: "주소를 먼저 입력하세요."))
        }
        do {
            return .succeeded(try await RFBServerProbe.probe(host: trimmed, port: port))
        } catch {
            return .failed(classify(error, port: port))
        }
    }

    /// Maps RFBKit / Network errors onto a Korean message plus a recovery category.
    static func classify(_ error: any Error, port: UInt16) -> RemoteProbeFailure {
        let raw = describe(error).lowercased()
        if let rfb = error as? RFBError {
            switch rfb {
            case .connectionTimeout:
                return RemoteProbeFailure(kind: .unreachable, message: "응답이 없습니다. Mac이 잠자기 상태이거나 같은 Tailscale 네트워크에 없습니다.")
            case .serverRejected:
                return RemoteProbeFailure(kind: .other, message: "Mac이 연결을 거부했습니다.")
            case .unsupportedProtocolVersion, .invalidProtocolVersion:
                return RemoteProbeFailure(kind: .other, message: "포트 \(port)에서 화면 공유가 아닌 서비스가 응답했습니다.")
            case .connectionClosed, .unexpectedEOF:
                return RemoteProbeFailure(kind: .other, message: "화면 공유 정보를 받기 전에 연결이 끊겼습니다. Mac 주소와 포트를 확인하세요.")
            default:
                break
            }
        }
        if raw.contains("refused") || raw.contains("econnrefused") {
            return RemoteProbeFailure(kind: .screenSharingOff, message: "포트 \(port)이 닫혀 있습니다. Mac에서 화면 공유가 꺼져 있습니다.")
        }
        if raw.contains("timed out") || raw.contains("timeout") || raw.contains("unreachable") || raw.contains("no route") {
            return RemoteProbeFailure(kind: .unreachable, message: "응답이 없습니다. Mac이 잠자기 상태이거나 같은 Tailscale 네트워크에 없습니다.")
        }
        return RemoteProbeFailure(kind: .other, message: "연결 확인에 실패했습니다. \(describe(error))")
    }

    // MARK: Credentials

    /// Resolves the session password. A bound vault key is authoritative and fails closed while
    /// the vault is locked; it never falls back to a Keychain copy.
    func resolvePassword(for profile: RemoteHostProfile) async throws -> String {
        if let name = profile.vaultKeyName?.trimmingCharacters(in: .whitespacesAndNewlines), !name.isEmpty {
            guard let vault, vault.isUnlocked else { throw RemoteCredentialError.vaultLocked(name) }
            let active = vault.records.filter { !$0.isDeleted }
            guard let record = active.first(where: { $0.envKey == name }) ?? active.first(where: { $0.title == name }) else {
                throw RemoteCredentialError.vaultKeyNotFound(name)
            }
            return try await vault.reveal(id: record.id)
        }
        guard let password = try registry.loadPassword(for: profile.id) else {
            throw RemoteCredentialError.missingPassword
        }
        return password
    }

    static func describe(_ error: any Error) -> String {
        if let error = error as? LocalizedError, let description = error.errorDescription {
            return description
        }
        return String(describing: error)
    }
}
