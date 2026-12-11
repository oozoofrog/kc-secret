# RemoteSudo Architecture

Status: integrated on local branch `feat/froloth-remote` (pending owner approval to merge to `main` and push). Supersedes nothing; extends
[`v2-architecture-design.md`](v2-architecture-design.md).

Legend: **[impl]** integrated and verified on `feat/froloth-remote` · **[planned]** future work not yet built.

Merged verification state (`feat/froloth-remote`):
- `Packages/RFBKit`: 31/31 Swift Testing tests pass; live `RFBServerProbe` verified against `100.112.88.120:5900` (`RFB 003.889`, `[30, 33, 36, 35]`, `supportsAppleARD: true`, `allowsWeakVNC: false`, `isTailscaleHost: true`).
- `Packages/KcSecretShared`: builds cleanly on macOS (and for iOS/watchOS via the Xcode targets).
- Root `RemoteSudo`: 212/212 Swift Testing tests in 24 suites pass on re-run (including 27/27 tests in the 3 new `BackwardCompatAndRemoteHostTests` + `RemoteCLIMCPTests` suites; note 1 initial parallel run hit a pre-existing intermittent timeout flake at `PhaseCV3HybridOrchestratorTests.swift:250` before passing cleanly on re-run). Live CLI smoke checks passed (`remote-sudo remote probe 100.112.88.120 --json`, `remote-sudo remote status --json`, `kc-secret doctor --json`).
- Unified Xcode project (`Apps/RemoteSudo/RemoteSudo.xcodeproj`, evolved from `FrolothRemote.xcodeproj` / `KCSecret.xcodeproj`): shared schemes `RemoteSudoMac` (`platform=macOS`), `RemoteSudoIOS` (`generic/platform=iOS Simulator`, including `CompileMetalFile VNCShaders.metal`; embeds `RemoteSudoNSE`, `RemoteSudoNCE`, `RemoteSudoWatch`), and `RemoteSudoWatch` (`generic/platform=watchOS Simulator`) all build with `CODE_SIGNING_ALLOWED=NO` (`** BUILD SUCCEEDED **`). Build commands:
  - `xcodebuild -project Apps/RemoteSudo/RemoteSudo.xcodeproj -scheme RemoteSudoMac -destination 'platform=macOS' CODE_SIGNING_ALLOWED=NO build`
  - `xcodebuild -project Apps/RemoteSudo/RemoteSudo.xcodeproj -scheme RemoteSudoIOS -destination 'generic/platform=iOS Simulator' CODE_SIGNING_ALLOWED=NO build`
  - `xcodebuild -project Apps/RemoteSudo/RemoteSudo.xcodeproj -scheme RemoteSudoWatch -destination 'generic/platform=watchOS Simulator' CODE_SIGNING_ALLOWED=NO build`
- `not measured`: interactive iOS/iPadOS simulator or device UI execution, live Metal framebuffer streaming, Face ID runtime unlock/reveal, and physical device Apple ARD Type 30 full desktop sessions.

## 1. Project evolution

`oozoofrog/kc-secret` started as a Keychain-backed CLI that injects secrets into agent processes
without exposing plaintext to the agent. It grew an encrypted vault, a daemon with capability
leases, host permission gates, cross-device approval (Mac / iPhone / Watch), and a zero-plaintext
MCP server.

`Froloth/FrolothRemote` keeps that core and adds remote control of Macs (RFB/VNC with Apple ARD
auth) on top of the same trust fabric. The rule for the rename: **no existing secret, master key,
device identity, or saved host may become unreachable.** Module names (`KcSecret*`) and the
`io.kc-secret.cli` Keychain namespace are therefore kept as-is; new names are additive aliases.

## 2. Layers

```
┌─────────────────────────────────────────────────────────────────────┐
│ L3 Remote Control   RFBKit (RFB 3.8, Metal) · iOS/iPadOS viewer ·     │
│                     CLI/MCP host probe & registry                     │
├─────────────────────────────────────────────────────────────────────┤
│ L2 Auth & Trust     P-256 device keys · CloudKit + Swiftail P2P       │
│                     any-one-device-wins approval · ARD/Tailscale      │
│                     trust policy · Keychain credential isolation      │
├─────────────────────────────────────────────────────────────────────┤
│ L1 Secret Vault     KcSecretDomain/Crypto/Storage · DaemonService ·   │
│                     capability leases · host gates · zero-plaintext   │
│                     MCP                                               │
└─────────────────────────────────────────────────────────────────────┘
```

Lower layers never import upper layers. `Packages/KcSecretShared` stays zero-dependency
(Foundation, Security, CryptoKit only) and builds for macOS 15+, iOS 18+, watchOS 11+.

### Layer 1 — Agentic security & secret vault [impl]

| Component | Location | Role |
|---|---|---|
| `KcSecretDomain` | `Packages/KcSecretShared/Sources/KcSecretDomain` | Pure value types: policies, records, redaction, service namespace resolution. |
| `KcSecretCrypto` | `.../KcSecretCrypto` | Envelope encryption, device keys, WebAuthn/TOTP verification. |
| `KcSecretStorage` | `.../KcSecretStorage` | `EncryptedVaultStore` (v2, 0600 file, per-record DEKs), Keychain stores, migration. |
| `DaemonService` | `Sources/KcSecretMacRuntime/DaemonService.swift` | Unix-socket IPC broker; enforces approvals, audit log, lease cache. |
| Capability leases | `CapabilityLeaseRegistry.swift`, `PermanentLeaseStore.swift` | Time-boxed or permanent, caller-bound grants; no secret leaves the broker without one. |
| Host gates | `HostGateBroker.swift` | Ephemeral E2EE approval for privileged host actions (e.g. sudo), password zeroized after use. |
| Zero-plaintext MCP | `MCPServer.swift` | Tools return metadata and redacted output only; secrets are injected into child processes, never into JSON-RPC replies. |

### Layer 2 — Authentication & trust [impl]

- **Device identity.** Each device holds a P-256 key (Secure Enclave where available); approvals are
  signed and verified against the paired device set.
- **Approval transport.** CloudKit and Swiftail (Tailscale-compatible P2P) carry the same signed
  request. `ApprovalArbiter` commits the first valid decision from any paired device and dismisses
  the rest ("any one device wins"); late votes are ignored.
- **Remote host trust policy [impl].** `RemoteTrustRequirement` on each `RemoteHostProfile`:
  - `strict_ard` (default): only RFB security type 30 (Apple Remote Desktop, DH + macOS account).
  - `allow_legacy_vnc`: additionally accept type 2 (DES challenge). Explicit opt-in only.
  - `allow_unauthenticated`: accept type 1. Explicit opt-in only.
  - `requireTailscalePeer` (default `true`): `VNCSessionController` refuses to open a socket when
    `requireTailscalePeer` is true and `RemoteHostAddressClassifier.isTailscaleHost` returns false;
    `remote hosts add` likewise rejects non-Tailscale hosts unless `--allow-non-tailscale` is passed.
    Classification is syntactic (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`); kernel routing
    table verification is not performed (`not measured`).
- **Credential isolation [impl].** `KeychainRemoteCredentialStore` keeps RFB passwords in
  Keychain service `io.remotesudo.vnc-credentials` (with fallback reads for `io.froloth.remote.vnc-credentials` and `dev.oozoofrog.PadVNC.credentials`), account = profile UUID,
  `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (not synced, not in backups). Profiles may
  instead bind `vaultKeyName` to an `EncryptedVaultStore` record so the password is subject to vault
  policy and leases.

### Layer 3 — Remote control

| Component | State | Notes |
|---|---|---|
| `RemoteHostProfile`, `RemoteHostSummary`, `RemoteAuthKind`, `RemoteTrustRequirement`, `RemoteHostAddressClassifier` | [impl] `KcSecretDomain/RemoteHostProfile.swift` | Platform-neutral model shared by CLI, MCP, iOS, Mac. |
| `RemoteHostRegistry` | [impl] `KcSecretStorage/RemoteHostStore.swift` | Non-secret profiles in `~/Library/Application Support/RemoteSudo/remote-hosts.json` (0600, atomic rename, `{schemaVersion, profiles}`). |
| `Packages/RFBKit` | [impl] `Packages/RFBKit` | Pure Swift 6 RFB 3.8 client: version/security negotiation, ARD type 30, framebuffer decoding, credential-free `RFBServerProbe`, and `RFBTrustPolicy`. Wired into root `Package.swift` and `RemoteSudo.xcodeproj`. |
| iOS/iPadOS viewer (`RemoteSudoIOS`) | [impl] `Apps/RemoteSudo/iOS/Sources/RemoteControl/**` & `KCSecretIOSApp.swift` | Viewer UI using `RFBKit` + Metal renderer (`VNCShaders.metal`) + `RemoteHostRegistry` + optional Vault key binding (`VaultSession.reveal`). |
| CLI `remote …` | [impl] `Sources/KcSecretCore/Command.swift` (`RemoteSubcommand`), `RemoteCommandHandler.swift` | `remote probe`, `remote hosts list/add/remove`, `remote status`; on both binaries. Injectable `RemoteHostRegistry` + probe closure for deterministic tests. |
| MCP `list_remote_hosts`, `probe_remote_host` | [impl] `MCPServer.swift` | Zero-plaintext JSON; no daemon round-trip. A probe records `lastProbeBanner` / `lastProbeSecurityTypes` on a matching saved profile. |

CLI/MCP behaviour notes:

- `remote probe` output: `protocol_banner`, `offered_security_types`, `supports_apple_ard`, `allows_weak_vnc`,
  `allows_unauthenticated`, `is_tailscale_host`, `latency_ms`, `satisfies_strict_ard`
  (`supportsAppleARD && !allowsWeakVNC && !allowsUnauthenticated`).
- `remote hosts add` never accepts a password (`--password` → `secretPassedAsArgument`, exit 2). `--auth vnc` /
  `--auth none` require an explicit matching `--trust`; non-Tailscale hosts require `--allow-non-tailscale`
  (profile `requireTailscalePeer = false`).
- `remote hosts remove` resolves via `profile(matchingHostOrName:)` and deletes the Keychain credential with the profile.

## 3. Backward compatibility & migration

### 3.1 Vault / Keychain service namespace [impl]

`KcSecretServiceDefaults.resolvedService` resolution order:

1. `REMOTE_SUDO_SERVICE` (trimmed, non-empty)
2. `FROLOTH_REMOTE_SERVICE` (trimmed, non-empty)
3. `KC_SECRET_SERVICE` (trimmed, non-empty)
4. `io.kc-secret.cli` (`defaultService`, unchanged)

`defaultService` is deliberately not renamed: `.vault-master`, `.vault-keyring`,
`.device-identity`, `.auth`, and `.permanent-leases` Keychain services are derived from it.
`io.remotesudo.cli` (`remoteSudoService`) and `io.froloth.remote.cli` (`frolothService`) are available as explicit opt-ins.

Legacy secret lookup uses `resolvedLegacyServices` — ordered, de-duplicated:
`[resolved, io.kc-secret.cli, dev.oozoofrog.kc-secret]`.

```
MigratingSecretStore.withDefaultLegacyFallback(primary: vault)
  primary: EncryptedVaultStore (v2)
  legacy:  MultiServiceKeychainStore
             ├─ KeychainSecretStore(resolved)
             ├─ KeychainSecretStore("io.kc-secret.cli")
             └─ KeychainSecretStore("dev.oozoofrog.kc-secret")
```

`MultiServiceKeychainStore` semantics: reads return the first hit in priority order; `list()`
merges with earlier-store-wins de-duplication; writes go to `stores[0]` only; `delete` removes the
name from every store so a stale lower-priority copy cannot resurface. `migrateFromLegacy` copies
non-expired items into the vault, purges expired ones, and (with `deleteLegacy`) removes all copies.

### 3.2 Executables

| Item | State |
|---|---|
| `~/.local/bin/kc-secret` | [impl] Remains the canonical install path; all flags and env vars keep working. |
| `remote-sudo` | [impl] Primary RemoteSudo executable target (`Sources/remote-sudo/main.swift`) over the same `KcSecretCore`; same command set, flags, env vars, and exit codes as `kc-secret`. |

Migration path (both are supported; no data migration is needed):

- **Dual binaries:** install `kc-secret` and `remote-sudo` side by side.
- **Alias/symlink:** `ln -sf ~/.local/bin/remote-sudo ~/.local/bin/kc-secret` once `remote-sudo` is installed.

`MigratingSecretStore.withDefaultLegacyFallback` is wired into `AppRunner` (CLI) and `KCSecretMacApp`, so
both binaries and the Mac app read and migrate every legacy service listed in §3.1.

### 3.2a Apps (Xcode project) [impl]

The Xcode project lives at `Apps/RemoteSudo/RemoteSudo.xcodeproj`. Targets and shared schemes
are `RemoteSudoMac` (`RemoteSudo.app`), `RemoteSudoIOS`, `RemoteSudoWatch`, plus the iOS-embedded
`RemoteSudoNSE` and `RemoteSudoNCE` extensions. Target UUIDs are unchanged from the
`KCSecret*` era. Swift module names (`KcSecret*`), SwiftPM core/app targets (`kc-secret`,
`remote-sudo`, `KCSecretMac`, `KcSecretMacRuntime`, `KcSecretCore`) and app source file names
are unchanged; the root package name is `RemoteSudo`.

Compatibility rules kept by the app rebrand:

- OSS defaults (`Base.xcconfig`): `BUNDLE_ID_PREFIX = io.remotesudo`,
  `ICLOUD_CONTAINER_IDENTIFIER = iCloud.io.remotesudo.vault`,
  `KEYCHAIN_ACCESS_GROUP = io.remotesudo.shared`. Existing `kc-secret` / `FrolothRemote` owners upgrading in place
  keep their previous container and access group in the gitignored `Config.xcconfig` to retain their
  CloudKit vault and Keychain data.
- Info.plist keys `KCSecretCloudKitContainerIdentifier` / `KCSecretKeychainAccessGroup` are read by
  code and stay as-is.
- Mac and iOS register `remote-sudo` (`io.remotesudo.pair`), `froloth-remote` (`io.froloth.remote.pair`),
  and legacy `kc-secret` (`io.kc-secret.pair`) URL schemes. Pairing URLs emitted by `PairingSupport` use `remote-sudo://pair#`.
- `RemoteSudoNCE` keeps `UNNotificationExtensionCategory = KC_SECRET_APPROVAL`.
- `DaemonService.privilegedActionSigningIDs` accepts `dev.oozoofrog.RemoteSudoMac` and `io.remotesudo.mac`
  in addition to `dev.oozoofrog.FrolothRemoteMac`, `io.froloth.remote.mac`, `dev.oozoofrog.KCSecretMac`,
  `com.kakao.mac-cu`, and `com.oozoofrog.Oozoofrog`.

### 3.3 PadVNC migration [impl]

- **Hosts.** `RemoteHostRegistry(legacyPadVNCStorageURL:)` reads the PadVNC file (bare JSON array)
  when the primary file is absent. The first mutation writes the primary file; the PadVNC file is
  never modified. Legacy records (`id, name, host, port, authKind, username, lastConnectedAt`)
  decode with secure defaults: `strict_ard`, `requireTailscalePeer = true`, `vaultKeyName = nil`.
  Dates accept both Foundation-default `Double` and ISO-8601.
- **Credentials.** `KeychainRemoteCredentialStore` reads `io.remotesudo.vnc-credentials`, then
  `io.froloth.remote.vnc-credentials`, then `dev.oozoofrog.PadVNC.credentials`. A save writes the primary service and deletes legacy copies;
  a delete clears both.

## 4. Security invariants

1. **No plaintext at rest outside Keychain / vault.** Remote passwords never enter
   `remote-hosts.json`, `UserDefaults`, logs, or `RemoteHostSummary`. Verified by
   `RemoteHostDomainTests.registryCRUDAndZeroPlaintext` (byte search over the persisted file and
   the encoded summaries).
2. **Metadata paths do not touch secrets.** `RemoteHostSummary.hasStoredCredential` uses an
   attributes-only Keychain query (`kSecReturnAttributes`), never `kSecReturnData`.
3. **File permissions.** Registry and vault files are `0600`; registry directory created `0700`;
   writes are temp-file + `rename(2)`.
4. **Secure defaults on decode.** Missing or unknown trust fields resolve to the most restrictive
   option, never the most permissive.
5. **Weak auth is opt-in per host.** RFB type 2 / type 1 require an explicit
   `RemoteTrustRequirement` change on that profile.
6. **No Keychain namespace drift.** Renames are additive; `io.kc-secret.cli` stays the default
   derivation root.

### 4.1 Live verification topology

Verified against this host via both `RFBServerProbe` (`liveMacMiniScreenSharingProbe`) and `remote-sudo remote probe 100.112.88.120 --json` (`macOS Application Firewall` and `oozoofrog-macmini` hostname are host facts provided by the owner, not queried over RFB):

| Property | Value | Source |
|---|---|---|
| Host | `oozoofrog-macmini` | Owner environment |
| Tailscale address | `100.112.88.120:5900` (`is_tailscale_host: true`) | Verified (`100.64.0.0/10`) |
| RFB banner | `RFB 003.889` (`protocolVersionMajor: 3, Minor: 889`) | Verified live probe |
| Offered security types | `[30, 33, 36, 35]` (30 = Apple ARD) | Verified live probe |
| VNC type 2 / Type 1 | `allows_weak_vnc: false`, `allows_unauthenticated: false` | Verified live probe |
| Strict ARD check | `supports_apple_ard: true`, `satisfies_strict_ard: true` | Verified live probe |
| Observed probe latency | 444 ms (`RFBKit` test), 614 ms (`froloth-remote` CLI) | Single measurements |
| macOS Application Firewall | Active | Owner environment |

Expected client behaviour against this host with default profile settings: Tailscale check passes,
type 30 is selected, handshake proceeds; if a future probe shows type 2 only, `strict_ard` refuses.
