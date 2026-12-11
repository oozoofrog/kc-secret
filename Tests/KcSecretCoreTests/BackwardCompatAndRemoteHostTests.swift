import Foundation
import KcSecretCore
import KcSecretDomain
import KcSecretStorage
import Testing

@Suite("Backward compat: kc-secret Keychain services")
struct BackwardCompatServiceTests {
    @Test("resolvedService prefers REMOTE_SUDO_SERVICE, then FROLOTH_REMOTE_SERVICE, then KC_SECRET_SERVICE, then io.kc-secret.cli")
    func resolvedServiceOrder() {
        #expect(KcSecretServiceDefaults.defaultService == "io.kc-secret.cli")
        #expect(KcSecretServiceDefaults.legacyOozoofrogService == "dev.oozoofrog.kc-secret")
        #expect(KcSecretServiceDefaults.remoteSudoService == "io.remotesudo.cli")
        #expect(KcSecretServiceDefaults.frolothService == "io.froloth.remote.cli")
        #expect(KcSecretServiceDefaults.legacyFallbackServices == ["io.kc-secret.cli", "dev.oozoofrog.kc-secret"])

        #expect(KcSecretServiceDefaults.resolvedService(environment: [:]) == "io.kc-secret.cli")
        #expect(KcSecretServiceDefaults.resolvedService(environment: ["KC_SECRET_SERVICE": " custom.kc "]) == "custom.kc")
        #expect(KcSecretServiceDefaults.resolvedService(environment: [
            "REMOTE_SUDO_SERVICE": "io.remotesudo.cli",
            "FROLOTH_REMOTE_SERVICE": "io.froloth.remote.cli",
            "KC_SECRET_SERVICE": "custom.kc",
        ]) == "io.remotesudo.cli")
        #expect(KcSecretServiceDefaults.resolvedService(environment: [
            "FROLOTH_REMOTE_SERVICE": "io.froloth.remote.cli",
            "KC_SECRET_SERVICE": "custom.kc",
        ]) == "io.froloth.remote.cli")
        // Blank overrides are ignored and fall through to the next source.
        #expect(KcSecretServiceDefaults.resolvedService(environment: [
            "REMOTE_SUDO_SERVICE": " ",
            "FROLOTH_REMOTE_SERVICE": "  \n",
            "KC_SECRET_SERVICE": "custom.kc",
        ]) == "custom.kc")
        #expect(KcSecretServiceDefaults.resolvedService(environment: ["KC_SECRET_SERVICE": ""]) == "io.kc-secret.cli")
        #expect(KeychainSecretStore.resolvedDefaultService(environment: ["REMOTE_SUDO_SERVICE": "x.y"]) == "x.y")
        #expect(KeychainSecretStore.resolvedDefaultService(environment: ["FROLOTH_REMOTE_SERVICE": "x.z"]) == "x.z")
    }

    @Test("resolvedLegacyServices is ordered and de-duplicated")
    func resolvedLegacyServicesOrder() {
        #expect(KcSecretServiceDefaults.resolvedLegacyServices(environment: [:])
            == ["io.kc-secret.cli", "dev.oozoofrog.kc-secret"])
        #expect(KcSecretServiceDefaults.resolvedLegacyServices(environment: ["REMOTE_SUDO_SERVICE": "io.remotesudo.cli"])
            == ["io.remotesudo.cli", "io.kc-secret.cli", "dev.oozoofrog.kc-secret"])
        #expect(KcSecretServiceDefaults.resolvedLegacyServices(environment: ["FROLOTH_REMOTE_SERVICE": "io.froloth.remote.cli"])
            == ["io.froloth.remote.cli", "io.kc-secret.cli", "dev.oozoofrog.kc-secret"])
        #expect(KcSecretServiceDefaults.resolvedLegacyServices(environment: ["KC_SECRET_SERVICE": "dev.oozoofrog.kc-secret"])
            == ["dev.oozoofrog.kc-secret", "io.kc-secret.cli"])
        #expect(MultiServiceKeychainStore(services: ["a", "b"]).stores.count == 2)
    }

    @Test("MultiServiceKeychainStore: priority lookup, merged listing, primary-only writes, delete across stores")
    func multiServicePriorityListDelete() throws {
        let current = InMemorySecretStore()   // io.kc-secret.cli
        let oldest = InMemorySecretStore()    // dev.oozoofrog.kc-secret
        try current.set(name: "SHARED", secret: "current-value")
        try current.set(name: "ONLY_CURRENT", secret: "c-only")
        try oldest.set(name: "SHARED", secret: "oldest-value", policy: SecretPolicy(authLevel: .strict))
        try oldest.set(name: "ONLY_OLDEST", secret: "o-only")

        let multi = MultiServiceKeychainStore(stores: [current, oldest])

        #expect(try multi.get(name: "SHARED") == "current-value")
        #expect(try multi.get(name: "ONLY_OLDEST") == "o-only")
        #expect(try multi.get(name: "MISSING") == nil)
        #expect(try multi.metadata(name: "SHARED")?.policy.authLevel == SecretPolicy.persistent.authLevel)
        #expect(try multi.metadata(name: "ONLY_OLDEST")?.name == "ONLY_OLDEST")
        #expect(try multi.metadata(name: "MISSING") == nil)

        let listed = try multi.list()
        #expect(listed.map(\.name) == ["ONLY_CURRENT", "ONLY_OLDEST", "SHARED"])
        // Earlier store wins on name collisions.
        #expect(listed.first { $0.name == "SHARED" }?.policy.authLevel == SecretPolicy.persistent.authLevel)

        try multi.set(name: "NEW", secret: "new-value")
        #expect(current.entries["NEW"]?.secret == "new-value")
        #expect(oldest.entries["NEW"] == nil)

        #expect(try multi.delete(name: "SHARED"))
        #expect(current.entries["SHARED"] == nil)
        #expect(oldest.entries["SHARED"] == nil)
        #expect(try multi.get(name: "SHARED") == nil)
        #expect(try multi.delete(name: "SHARED") == false)
        #expect(try multi.delete(name: "ONLY_OLDEST"))
    }

    @Test("MigratingSecretStore migrates secrets from both io.kc-secret.cli and dev.oozoofrog.kc-secret into the vault")
    func migratesFromBothLegacyServices() throws {
        let vaultDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("kc-compat-migrate-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: vaultDir) }

        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let vault = EncryptedVaultStore(
            vaultURL: vaultDir.appendingPathComponent("vault.v2.json"),
            masterKeyStore: InMemoryMasterKeyStore(),
            now: { now }
        )
        let kcCLI = InMemorySecretStore(now: { now })       // io.kc-secret.cli
        let oozoofrog = InMemorySecretStore(now: { now })   // dev.oozoofrog.kc-secret
        try kcCLI.set(name: "OPENAI_API_KEY", secret: "sk-openai-from-io-kc-secret-cli")
        try kcCLI.set(name: "SHARED_TOKEN", secret: "shared-from-io-kc-secret-cli")
        try oozoofrog.set(name: "GITHUB_TOKEN", secret: "ghp-from-dev-oozoofrog-kc-secret")
        try oozoofrog.set(name: "SHARED_TOKEN", secret: "shared-from-dev-oozoofrog")
        try oozoofrog.set(
            name: "STALE_TOKEN",
            secret: "expired-from-dev-oozoofrog",
            policy: SecretPolicy(expiresAt: now.addingTimeInterval(-60))
        )

        let migrating = MigratingSecretStore(
            primary: vault,
            legacy: MultiServiceKeychainStore(stores: [kcCLI, oozoofrog]),
            now: { now }
        )

        // Transparent read fallback across both services before migration.
        #expect(try migrating.get(name: "GITHUB_TOKEN") == "ghp-from-dev-oozoofrog-kc-secret")
        #expect(try migrating.get(name: "SHARED_TOKEN") == "shared-from-io-kc-secret-cli")
        #expect(try migrating.legacyPendingKeys().map(\.name)
            == ["GITHUB_TOKEN", "OPENAI_API_KEY", "SHARED_TOKEN", "STALE_TOKEN"])

        let report = try migrating.migrateFromLegacy(deleteLegacy: true)
        #expect(report.migratedKeys.sorted() == ["GITHUB_TOKEN", "OPENAI_API_KEY", "SHARED_TOKEN"])
        #expect(report.expiredPurgedKeys == ["STALE_TOKEN"])
        #expect(report.deletedLegacyKeys.sorted() == ["GITHUB_TOKEN", "OPENAI_API_KEY", "SHARED_TOKEN"])

        #expect(try vault.get(name: "OPENAI_API_KEY") == "sk-openai-from-io-kc-secret-cli")
        #expect(try vault.get(name: "GITHUB_TOKEN") == "ghp-from-dev-oozoofrog-kc-secret")
        #expect(try vault.get(name: "SHARED_TOKEN") == "shared-from-io-kc-secret-cli")
        #expect(try vault.get(name: "STALE_TOKEN") == nil)
        #expect(kcCLI.entries.isEmpty)
        #expect(oozoofrog.entries.isEmpty)
        #expect(try migrating.legacyPendingKeys().isEmpty)
    }

    @Test("withDefaultLegacyFallback wires a MultiServiceKeychainStore over the resolved legacy services")
    func defaultLegacyFallbackFactory() throws {
        let vaultDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("kc-compat-factory-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: vaultDir) }
        let vault = EncryptedVaultStore(
            vaultURL: vaultDir.appendingPathComponent("vault.v2.json"),
            masterKeyStore: InMemoryMasterKeyStore()
        )

        // Construction only: no Keychain I/O happens until a read/write is issued.
        let migrating = MigratingSecretStore.withDefaultLegacyFallback(
            primary: vault,
            environment: ["REMOTE_SUDO_SERVICE": "io.remotesudo.cli"]
        )
        let multi = try #require(migrating.legacy as? MultiServiceKeychainStore)
        let services = multi.stores.compactMap { ($0 as? KeychainSecretStore)?.service }
        #expect(services == ["io.remotesudo.cli", "io.kc-secret.cli", "dev.oozoofrog.kc-secret"])
    }
}

@Suite("Remote host domain & zero-plaintext registry")
struct RemoteHostDomainTests {
    private func makeTempDirectory() -> URL {
        FileManager.default.temporaryDirectory
            .appendingPathComponent("remote-sudo-hosts-\(UUID().uuidString)", isDirectory: true)
    }

    @Test(
        "Tailscale host classification",
        arguments: [
            ("100.112.88.120", true),
            ("100.64.0.1", true),
            ("100.127.255.254", true),
            ("100.63.255.255", false),
            ("100.128.0.1", false),
            ("192.168.1.5", false),
            ("oozoofrog-macmini.tailnet.ts.net", true),
            ("OOZOOFROG-MACMINI.TAILNET.TS.NET.", true),
            ("fd7a:115c:a1e0::1", true),
            ("[fd7a:115c:a1e0:ab12:4843:cd96:6258:b240]", true),
            ("fd7a:115c:a1e1::1", false),
            ("ts.net.example.com", false),
            ("", false),
            ("100.64.0", false),
        ]
    )
    func tailscaleClassification(host: String, expected: Bool) {
        #expect(RemoteHostAddressClassifier.isTailscaleHost(host) == expected)
        #expect(RemoteHostProfile(name: "h", host: host).isTailscaleHost == expected)
    }

    @Test("Legacy PadVNC profile JSON decodes with secure defaults")
    func legacyPadVNCDecoding() throws {
        let id = UUID()
        let legacyJSON = """
        {"id":"\(id.uuidString)","name":"Mac mini","host":"100.112.88.120","port":5900,
         "authKind":"ard","username":"oozoofrog","lastConnectedAt":786000000}
        """
        let profile = try JSONDecoder().decode(RemoteHostProfile.self, from: Data(legacyJSON.utf8))
        #expect(profile.id == id)
        #expect(profile.name == "Mac mini")
        #expect(profile.port == 5900)
        #expect(profile.authKind == .appleAccountARD)
        #expect(profile.username == "oozoofrog")
        #expect(profile.trustRequirement == .strictAppleARD)
        #expect(profile.requireTailscalePeer)
        #expect(profile.vaultKeyName == nil)
        #expect(profile.lastProbeBanner == nil)
        #expect(profile.lastProbeSecurityTypes == nil)
        #expect(profile.lastConnectedAt == Date(timeIntervalSinceReferenceDate: 786_000_000))
        #expect(profile.isTailscaleHost)
        #expect(profile.endpointSummary == "100.112.88.120:5900")
        #expect(profile.displayTitle == "Mac mini")

        // Minimal record: missing port/authKind fall back to 5900 / ARD.
        let minimal = try JSONDecoder().decode(RemoteHostProfile.self, from: Data(#"{"host":"fd7a:115c:a1e0::1"}"#.utf8))
        #expect(minimal.port == 5900)
        #expect(minimal.authKind == .appleAccountARD)
        #expect(minimal.displayTitle == "fd7a:115c:a1e0::1")
        #expect(minimal.endpointSummary == "[fd7a:115c:a1e0::1]:5900")

        // Round trip preserves new fields.
        var full = profile
        full.trustRequirement = .allowLegacyVNC
        full.requireTailscalePeer = false
        full.vaultKeyName = "MACMINI_ARD_PASSWORD"
        full.lastProbeBanner = "RFB 003.889"
        full.lastProbeSecurityTypes = [30, 33, 36, 35]
        let decoded = try JSONDecoder().decode(RemoteHostProfile.self, from: JSONEncoder().encode(full))
        #expect(decoded == full)
    }

    @Test("Enum metadata is complete and stable")
    func enumMetadata() {
        #expect(RemoteAuthKind.allCases.map(\.rawValue) == ["ard", "vnc", "none"])
        #expect(RemoteAuthKind.appleAccountARD.requiresUsername)
        #expect(!RemoteAuthKind.vncPassword.requiresUsername)
        #expect(RemoteAuthKind.vncPassword.requiresPassword)
        #expect(!RemoteAuthKind.none.requiresPassword)
        #expect(RemoteTrustRequirement.allCases.map(\.id) == ["strict_ard", "allow_legacy_vnc", "allow_unauthenticated"])
        for kind in RemoteAuthKind.allCases {
            #expect(!kind.displayName.isEmpty && !kind.helperText.isEmpty)
        }
        for trust in RemoteTrustRequirement.allCases {
            #expect(!trust.displayName.isEmpty && !trust.helperText.isEmpty)
        }
    }

    @Test("RemoteHostRegistry CRUD persists 0600 JSON with zero plaintext passwords")
    func registryCRUDAndZeroPlaintext() throws {
        let dir = makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        let storageURL = dir.appendingPathComponent("RemoteSudo/remote-hosts.json")
        let credentials = InMemoryRemoteCredentialStore()
        let registry = RemoteHostRegistry(storageURL: storageURL, credentialStore: credentials)

        #expect(try registry.list().isEmpty)

        let password = "ARD-pa55w0rd-NEVER-ON-DISK-7f3c"
        let macmini = RemoteHostProfile(
            name: "oozoofrog-macmini",
            host: " 100.112.88.120 ",
            username: "oozoofrog"
        )
        try registry.save(profile: macmini, password: password)
        let lan = RemoteHostProfile(name: "Studio LAN", host: "192.168.1.5", authKind: .vncPassword,
                                    trustRequirement: .allowLegacyVNC, requireTailscalePeer: false)
        try registry.save(profile: lan)

        // Persisted file: exists, 0600, and never contains the password bytes.
        let attrs = try FileManager.default.attributesOfItem(atPath: storageURL.path)
        #expect((attrs[.posixPermissions] as? NSNumber)?.intValue == 0o600)
        let raw = try Data(contentsOf: storageURL)
        #expect(raw.range(of: Data(password.utf8)) == nil)
        #expect(!String(decoding: raw, as: UTF8.self).contains(password))

        // Reads (fresh instance proves persistence).
        let reopened = RemoteHostRegistry(storageURL: storageURL, credentialStore: credentials)
        #expect(try reopened.list().map(\.name) == ["oozoofrog-macmini", "Studio LAN"])
        #expect(try reopened.profile(id: macmini.id)?.host == "100.112.88.120")
        #expect(try reopened.profile(matchingHostOrName: "OOZOOFROG-MACMINI")?.id == macmini.id)
        #expect(try reopened.profile(matchingHostOrName: "192.168.1.5")?.id == lan.id)
        #expect(try reopened.profile(matchingHostOrName: "100.112.88.120:5900")?.id == macmini.id)
        #expect(try reopened.profile(matchingHostOrName: macmini.id.uuidString)?.id == macmini.id)
        #expect(try reopened.profile(matchingHostOrName: "nope") == nil)
        #expect(try reopened.loadPassword(for: macmini.id) == password)
        #expect(try reopened.loadPassword(for: lan.id) == nil)

        // Updates.
        let connectedAt = Date(timeIntervalSince1970: 1_800_000_000)
        try reopened.markConnected(id: macmini.id, at: connectedAt)
        try reopened.recordProbe(id: macmini.id, banner: "RFB 003.889", securityTypes: [30, 33, 36, 35])
        let updated = try #require(try reopened.profile(id: macmini.id))
        #expect(updated.lastConnectedAt == connectedAt)
        #expect(updated.lastProbeBanner == "RFB 003.889")
        #expect(updated.lastProbeSecurityTypes == [30, 33, 36, 35])
        #expect(throws: RemoteHostRegistryError.profileNotFound(UUID(uuidString: "00000000-0000-0000-0000-000000000000")!)) {
            try reopened.markConnected(id: UUID(uuidString: "00000000-0000-0000-0000-000000000000")!)
        }
        #expect(throws: RemoteHostRegistryError.invalidHost) {
            try reopened.save(profile: RemoteHostProfile(name: "x", host: "   "))
        }
        #expect(throws: RemoteHostRegistryError.invalidPort) {
            try reopened.save(profile: RemoteHostProfile(name: "x", host: "h", port: 0))
        }

        // Saving without a password keeps the stored credential.
        var renamed = updated
        renamed.name = "Mac mini"
        try reopened.save(profile: renamed)
        #expect(try reopened.loadPassword(for: macmini.id) == password)
        #expect(try reopened.list().count == 2)

        // Summaries: metadata only, never the password.
        let summaries = try reopened.summaries()
        let summary = try #require(summaries.first { $0.id == macmini.id })
        #expect(summary.hasStoredCredential)
        #expect(summary.isTailscaleHost)
        #expect(summary.hasVaultKeyBinding == false)
        #expect(summary.lastProbeSecurityTypes == [30, 33, 36, 35])
        #expect(summaries.first { $0.id == lan.id }?.hasStoredCredential == false)
        #expect(summaries.first { $0.id == lan.id }?.isTailscaleHost == false)
        let summaryJSON = try JSONEncoder().encode(summaries)
        #expect(summaryJSON.range(of: Data(password.utf8)) == nil)
        let persistedAfterUpdates = try Data(contentsOf: storageURL)
        #expect(persistedAfterUpdates.range(of: Data(password.utf8)) == nil)

        // Delete removes the profile and its credential.
        #expect(try reopened.delete(id: macmini.id))
        #expect(try reopened.delete(id: macmini.id) == false)
        #expect(try reopened.profile(id: macmini.id) == nil)
        #expect(try credentials.loadPassword(for: macmini.id) == nil)
        #expect(credentials.storedCount == 0)
        #expect(try reopened.list().map(\.id) == [lan.id])
    }

    @Test("RemoteHostRegistry reads a legacy PadVNC array file when the primary file is absent")
    func registryLegacyPadVNCFallback() throws {
        let dir = makeTempDirectory()
        defer { try? FileManager.default.removeItem(at: dir) }
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let legacyURL = dir.appendingPathComponent("padvnc-profiles.json")
        let storageURL = dir.appendingPathComponent("remote-hosts.json")
        let id = UUID()
        let legacyJSON = """
        [{"id":"\(id.uuidString)","name":"Mac mini","host":"100.112.88.120","port":5900,
          "authKind":"ard","username":"oozoofrog","lastConnectedAt":786000000}]
        """
        try Data(legacyJSON.utf8).write(to: legacyURL)

        let registry = RemoteHostRegistry(
            storageURL: storageURL,
            legacyPadVNCStorageURL: legacyURL,
            credentialStore: InMemoryRemoteCredentialStore()
        )
        let migrated = try #require(try registry.profile(id: id))
        #expect(migrated.trustRequirement == .strictAppleARD)
        #expect(migrated.requireTailscalePeer)
        #expect(!FileManager.default.fileExists(atPath: storageURL.path))

        // First mutation writes the primary file; legacy file is left untouched.
        try registry.markConnected(id: id, at: Date(timeIntervalSince1970: 1_800_000_000))
        #expect(FileManager.default.fileExists(atPath: storageURL.path))
        #expect(try Data(contentsOf: legacyURL) == Data(legacyJSON.utf8))
        #expect(try registry.profile(id: id)?.lastConnectedAt == Date(timeIntervalSince1970: 1_800_000_000))
    }
}
