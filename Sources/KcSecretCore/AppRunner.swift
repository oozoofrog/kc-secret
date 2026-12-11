import Foundation

public protocol CLIOutput {
    func writeStdout(_ line: String)
    func writeStderr(_ line: String)
}

public struct StandardCLIOutput: CLIOutput {
    public init() {}

    public func writeStdout(_ line: String) {
        if let data = "\(line)\n".data(using: .utf8) {
            FileHandle.standardOutput.write(data)
        }
    }

    public func writeStderr(_ line: String) {
        if let data = "\(line)\n".data(using: .utf8) {
            FileHandle.standardError.write(data)
        }
    }
}

public final class AppRunner {
    private let store: any SecretStore
    private let authStore: any OwnerAuthStore
    private let clipboard: any ClipboardProvider
    private let input: any SecretInputProvider
    private let securePrompt: any SecurePromptProvider
    private let remoteHandoff: any RemoteHandoffRunner
    private let executor: any ProcessExecutor
    private let webClient: any WebHTTPClient
    private let output: any CLIOutput
    private let authorizer: (any ApprovalAuthorizer)?
    private let localAuthenticator: any LocalAuthenticator
    private let remoteApprovalChannel: (any RemoteApprovalChannel)?
    private let remoteSettings: RemoteSecuritySettings
    private let daemonClient: (any DaemonIPCClient)?
    private let approvalEventObserver: ((ApprovalEventPayload) -> Void)?
    private let remoteHostRegistry: RemoteHostRegistry
    private let remoteProbe: RemoteHostProbe
    private let environment: [String: String]
    private let now: () -> Date

    public init(
        // Reads/migrates every known legacy Keychain service (io.kc-secret.cli, dev.oozoofrog.kc-secret,
        // plus REMOTE_SUDO_SERVICE / FROLOTH_REMOTE_SERVICE / KC_SECRET_SERVICE overrides).
        store: any SecretStore = MigratingSecretStore.withDefaultLegacyFallback(primary: EncryptedVaultStore()),
        authStore: any OwnerAuthStore = KeychainOwnerAuthStore(),
        clipboard: any ClipboardProvider = PasteboardClipboard(),
        input: any SecretInputProvider = StandardSecretInputProvider(),
        securePrompt: any SecurePromptProvider = NativeSecurePromptProvider(),
        remoteHandoff: any RemoteHandoffRunner = LoopbackRemoteHandoffRunner(),
        executor: any ProcessExecutor = RedactingProcessExecutor(),
        webClient: any WebHTTPClient = URLSessionWebHTTPClient(),
        output: any CLIOutput = StandardCLIOutput(),
        authorizer: (any ApprovalAuthorizer)? = nil,
        localAuthenticator: any LocalAuthenticator = SystemLocalAuthenticator(),
        remoteApprovalChannel: (any RemoteApprovalChannel)? = nil,
        remoteSettings: RemoteSecuritySettings = RemoteSecuritySettings(),
        daemonClient: (any DaemonIPCClient)? = nil,
        approvalEventObserver: ((ApprovalEventPayload) -> Void)? = nil,
        remoteHostRegistry: RemoteHostRegistry = RemoteHostRegistry(),
        remoteProbe: @escaping RemoteHostProbe = RemoteProbeSupport.liveProbe,
        environment: [String: String] = ProcessInfo.processInfo.environment,
        now: @escaping () -> Date = { Date() }
    ) {
        self.store = store
        self.authStore = authStore
        self.clipboard = clipboard
        self.input = input
        self.securePrompt = securePrompt
        self.remoteHandoff = remoteHandoff
        self.executor = executor
        self.webClient = webClient
        self.output = output
        self.authorizer = authorizer
        self.localAuthenticator = localAuthenticator
        self.remoteApprovalChannel = remoteApprovalChannel
        self.remoteSettings = remoteSettings
        self.daemonClient = daemonClient
        self.approvalEventObserver = approvalEventObserver
        self.remoteHostRegistry = remoteHostRegistry
        self.remoteProbe = remoteProbe
        self.environment = environment
        self.now = now
    }

    public func run(arguments: [String]) -> Int32 {
        let command: CLICommand
        do {
            command = try CLIParser.parse(arguments)
        } catch let error as CLIParseError {
            output.writeStderr("Error: \(error.description)")
            return error.exitCode
        } catch {
            output.writeStderr("Error: \(error)")
            return 2
        }

        do {
            return try execute(command)
        } catch let error as ProcessExecutionError {
            output.writeStderr("Error: \(error.description)")
            return error.suggestedExitCode
        } catch {
            output.writeStderr("Error: \(error)")
            return 1
        }
    }

    public func execute(_ command: CLICommand) throws -> Int32 {
        switch command {
        case .help:
            output.writeStdout(CLIParser.usageText)
            return 0

        case let .importClipboard(keyName, prefix, keepClipboard, ttlSeconds, oneTime, domain, username):
            return try handleImportClipboard(
                keyName: keyName,
                prefix: prefix,
                keepClipboard: keepClipboard,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime,
                domain: domain,
                username: username
            )

        case let .set(keyName, useGUI, ttlSeconds, oneTime, domain, username):
            return try handleInteractiveStore(
                keyName: keyName,
                reason: nil,
                useGUI: useGUI,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime,
                domain: domain,
                username: username
            )

        case let .request(keyName, reason, useGUI, ttlSeconds, oneTime, domain, username):
            return try handleInteractiveStore(
                keyName: keyName,
                reason: reason,
                useGUI: useGUI,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime,
                domain: domain,
                username: username
            )

        case let .requestRemote(keyName, reason, ttlSeconds, oneTime, jsonOutput, domain, username):
            return try handleRequestRemoteV2(
                keyName: keyName,
                reason: reason,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime,
                jsonOutput: jsonOutput,
                domain: domain,
                username: username
            )

        case let .remoteRequest(
            keyName,
            reason,
            ttlSeconds,
            oneTime,
            timeoutSeconds,
            port,
            publicURL,
            tunnelMode,
            jsonOutput,
            domain,
            username
        ):
            return try handleRemoteRequest(
                keyName: keyName,
                reason: reason,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime,
                timeoutSeconds: timeoutSeconds,
                port: port,
                publicURL: publicURL,
                tunnelMode: tunnelMode,
                jsonOutput: jsonOutput,
                domain: domain,
                username: username
            )

        case let .auth(action):
            return try handleAuth(action)

        case let .run(envBindings, fdBindings, stdinKey, executable, arguments):
            return try handleRun(
                envBindings: envBindings,
                fdBindings: fdBindings,
                stdinKey: stdinKey,
                command: executable,
                arguments: arguments,
                preferRemote: false,
                standaloneLocal: false,
                jsonOutput: false
            )

        case let .runRemote(envBindings, fdBindings, stdinKey, executable, arguments, jsonOutput):
            return try handleRun(
                envBindings: envBindings,
                fdBindings: fdBindings,
                stdinKey: stdinKey,
                command: executable,
                arguments: arguments,
                preferRemote: true,
                standaloneLocal: false,
                jsonOutput: jsonOutput
            )

        case let .runStandaloneLocal(envBindings, fdBindings, stdinKey, executable, arguments, preferRemote, jsonOutput):
            return try handleRun(
                envBindings: envBindings,
                fdBindings: fdBindings,
                stdinKey: stdinKey,
                command: executable,
                arguments: arguments,
                preferRemote: preferRemote,
                standaloneLocal: true,
                jsonOutput: jsonOutput
            )

        case .mcp:
            return handleMCP()

        case let .lease(sub):
            return try handleLease(sub)

        case let .gate(sub):
            return try handleGate(sub)

        case let .drop(sub):
            return try handleDrop(sub)

        case let .bridge(sub):
            return try handleBridge(sub)

        case let .remote(sub):
            return RemoteCommandHandler(
                registry: remoteHostRegistry,
                probe: remoteProbe,
                output: output,
                environment: environment
            ).run(sub)

        case let .webLogin(cmd):
            return try handleWebLogin(cmd)

        case let .webRequest(cmd):
            return try handleWebRequest(cmd)

        case let .status(keyName):
            return try handleStatus(keyName: keyName, jsonOutput: false)

        case let .statusJSON(keyName):
            return try handleStatus(keyName: keyName, jsonOutput: true)

        case .list:
            return try handleList(jsonOutput: false)

        case .listJSON:
            return try handleList(jsonOutput: true)

        case let .delete(keyName):
            return try handleDelete(keyName: keyName)

        case let .doctor(jsonOutput):
            return try handleDoctor(jsonOutput: jsonOutput)

        case let .migrate(deleteLegacy, jsonOutput):
            return try handleMigrate(deleteLegacy: deleteLegacy, jsonOutput: jsonOutput)

        case let .agentGuide(jsonOutput):
            return handleAgentGuide(jsonOutput: jsonOutput)
        }
    }

    private func handleImportClipboard(
        keyName: String,
        prefix: String?,
        keepClipboard: Bool,
        ttlSeconds: Int?,
        oneTime: Bool,
        domain: String? = nil,
        username: String? = nil
    ) throws -> Int32 {
        guard let raw = clipboard.readString() else {
            output.writeStderr("Error: Clipboard does not contain text.")
            return 1
        }

        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            output.writeStderr("Error: Clipboard text is empty after trimming whitespace.")
            return 1
        }

        if let prefix, !trimmed.hasPrefix(prefix) {
            output.writeStderr("Error: Clipboard value does not start with required prefix '\(prefix)'.")
            return 1
        }

        let policy = makePolicy(ttlSeconds: ttlSeconds, oneTime: oneTime)
        try store.set(name: keyName, secret: trimmed, policy: policy, domain: domain, username: username)

        let clipboardNote: String
        if keepClipboard {
            clipboardNote = "Clipboard kept."
        } else {
            clipboard.clear()
            clipboardNote = "Clipboard cleared."
        }

        let masked = maskSecret(trimmed)
        let byteCount = trimmed.utf8.count
        let policySuffix = Self.formatPolicySuffix(policy)
        output.writeStdout(
            "Saved \(keyName) to macOS Keychain (\(masked), \(byteCount) bytes\(policySuffix)). \(clipboardNote)"
        )
        return 0
    }

    private func handleInteractiveStore(
        keyName: String,
        reason: String?,
        useGUI: Bool,
        ttlSeconds: Int?,
        oneTime: Bool,
        domain: String? = nil,
        username: String? = nil
    ) throws -> Int32 {
        if useGUI, let daemonClient, daemonClient.isDaemonReachable() {
            let ipcReq = IPCRequestEnvelope(
                method: .requestSecretEntry,
                secretEntry: IPCSecretEntryRequest(
                    keyName: keyName,
                    reason: reason,
                    ttlSeconds: ttlSeconds,
                    oneTime: oneTime,
                    domain: domain,
                    username: username
                )
            )
            let response = try daemonClient.send(ipcReq)
            if response.ok, let result = response.entryResult {
                let policySuffix = Self.formatPolicySuffix(result.policy)
                output.writeStdout(
                    "Saved \(result.keyName) to KCSecretMac Vault (\(result.maskedPreview), \(result.byteCount) bytes\(policySuffix))."
                )
                return 0
            }
            output.writeStderr("Error: \(response.error?.message ?? "Secret entry failed via KCSecretMac.")")
            return response.exitCode.rawValue
        }

        let secret: String
        if useGUI {
            secret = try securePrompt.promptSecret(keyName: keyName, reason: reason)
        } else {
            guard input.isStdinTTY else {
                output.writeStderr("Error: \(SecretInputError.nonTTYBlocked.description)")
                return 1
            }
            if let reason, !reason.isEmpty {
                output.writeStderr("Reason: \(reason)")
            }
            secret = try input.readPassphrase(prompt: "Enter secret for \(keyName): ")
        }

        guard !secret.isEmpty else {
            output.writeStderr("Error: Secret cannot be empty.")
            return 1
        }

        let policy = makePolicy(ttlSeconds: ttlSeconds, oneTime: oneTime)
        try store.set(name: keyName, secret: secret, policy: policy, domain: domain, username: username)

        let masked = maskSecret(secret)
        let byteCount = secret.utf8.count
        let policySuffix = Self.formatPolicySuffix(policy)
        output.writeStdout(
            "Saved \(keyName) to macOS Keychain (\(masked), \(byteCount) bytes\(policySuffix))."
        )
        return 0
    }

    private func handleAuth(_ action: AuthAction) throws -> Int32 {
        output.writeStderr(
            "Warning: TOTP authentication ('kc-secret auth') is deprecated in v2 and will be removed in a future release in favor of Passkey, iPhone Device Key, and macOS system authentication."
        )
        switch action {
        case let .initTOTP(label, force):
            guard input.isStdinTTY else {
                output.writeStderr("Error: 'auth init' requires an interactive TTY so only the human owner can enroll an authenticator.")
                return 1
            }
            if try authStore.hasTOTPSeed(), !force {
                output.writeStderr("Error: Remote owner TOTP is already configured. Pass '--force' to rotate it.")
                return 1
            }
            let seed = try TOTPAuth.generateSecret()
            try authStore.saveTOTPSeed(seed)
            let resolvedLabel = label ?? ProcessInfo.processInfo.hostName
            let uri = TOTPAuth.otpauthURI(secret: seed, label: resolvedLabel)
            let manualBase32 = TOTPAuth.base32Encode(seed)
            output.writeStdout("Configured remote owner TOTP authentication in macOS Keychain.")
            output.writeStdout("Add this key to Apple Passwords, 1Password, or any TOTP authenticator app:")
            output.writeStdout("  URI: \(uri)")
            output.writeStdout("  Manual Base32: \(manualBase32)")
            output.writeStdout("This seed will not be shown again.")
            return 0

        case .status:
            let configured = try authStore.hasTOTPSeed()
            if configured {
                output.writeStdout("Remote owner auth: configured (TOTP)")
            } else {
                output.writeStdout("Remote owner auth: not configured (run 'kc-secret auth init' in a terminal)")
            }
            return 0

        case .reset:
            guard input.isStdinTTY else {
                output.writeStderr("Error: 'auth reset' requires an interactive TTY.")
                return 1
            }
            let deleted = try authStore.deleteTOTPSeed()
            if deleted {
                output.writeStdout("Deleted remote owner TOTP seed from macOS Keychain.")
                return 0
            } else {
                output.writeStderr("Remote owner TOTP seed is not configured.")
                return 1
            }
        }
    }

    private func handleRemoteRequest(
        keyName: String,
        reason: String?,
        ttlSeconds: Int?,
        oneTime: Bool,
        timeoutSeconds: Int,
        port: UInt16,
        publicURL: String?,
        tunnelMode: RemoteTunnelMode,
        jsonOutput: Bool,
        domain: String? = nil,
        username: String? = nil
    ) throws -> Int32 {
        // Prefer iPhone Face ID / FIDO E2EE handoff via daemon when paired (no 6-digit TOTP code needed).
        if publicURL == nil && tunnelMode == .none,
           let daemonClient,
           daemonClient.isDaemonReachable(),
           let statusResp = try? daemonClient.send(IPCRequestEnvelope(method: .status)),
           statusResp.ok,
           statusResp.daemonStatus?.remoteUnlockAvailable == true {
            let entryResp = try daemonClient.send(IPCRequestEnvelope(
                method: .requestSecretEntry,
                secretEntry: IPCSecretEntryRequest(
                    keyName: keyName,
                    reason: reason,
                    ttlSeconds: ttlSeconds,
                    oneTime: oneTime,
                    domain: domain,
                    username: username,
                    preferRemote: true
                )
            ))
            guard entryResp.ok, let res = entryResp.entryResult else {
                return emitDaemonFailure(entryResp, jsonOutput: jsonOutput)
            }
            if jsonOutput {
                var payload: [String: Any] = [
                    "event": "completed",
                    "ok": true,
                    "key": res.keyName,
                    "masked": res.maskedPreview,
                    "bytes": res.byteCount,
                    "verified_by": ApprovalAuthMethod.remoteIOSDeviceKey.rawValue,
                    "one_time": res.policy.oneTime,
                ]
                if let expiresAt = res.policy.expiresAt {
                    payload["expires_at"] = Self.formatDate(expiresAt)
                }
                output.writeStdout(Self.encodeJSONLine(payload))
            } else {
                let policySuffix = Self.formatPolicySuffix(res.policy)
                output.writeStdout(
                    "Saved \(res.keyName) via iPhone Face ID E2EE handoff (\(res.maskedPreview), \(res.byteCount) bytes\(policySuffix))."
                )
            }
            return 0
        }

        guard let totpSecret = try authStore.loadTOTPSeed(), !totpSecret.isEmpty else {
            output.writeStderr("Error: \(RemoteHandoffError.authNotConfigured.description)")
            return 1
        }

        let policy = makePolicy(ttlSeconds: ttlSeconds, oneTime: oneTime)
        let outcome = try remoteHandoff.runSession(
            keyName: keyName,
            reason: reason,
            secretPolicy: policy,
            totpSecret: totpSecret,
            timeoutSeconds: timeoutSeconds,
            port: port,
            publicURL: publicURL,
            tunnelMode: tunnelMode,
            onReady: { ready in
                if jsonOutput {
                    output.writeStdout(Self.encodeJSONLine([
                        "event": "ready",
                        "key": ready.keyName,
                        "url": ready.url,
                        "local_port": Int(ready.localPort),
                        "expires_at": Self.formatDate(ready.expiresAt),
                        "auth": "totp",
                    ]))
                } else {
                    output.writeStdout("Remote handoff ready for \(ready.keyName) (TOTP required, expires \(Self.formatDate(ready.expiresAt))):")
                    output.writeStdout("  URL: \(ready.url)")
                }
            },
            onVerifiedSecret: { verifiedSecret in
                try store.set(name: keyName, secret: verifiedSecret, policy: policy, domain: domain, username: username)
            }
        )

        switch outcome {
        case let .completed(completion):
            if jsonOutput {
                var payload: [String: Any] = [
                    "event": "completed",
                    "ok": true,
                    "key": completion.keyName,
                    "masked": completion.maskedPreview,
                    "bytes": completion.byteCount,
                    "verified_by": completion.verifiedBy,
                    "one_time": completion.policy.oneTime,
                ]
                if let expiresAt = completion.policy.expiresAt {
                    payload["expires_at"] = Self.formatDate(expiresAt)
                }
                output.writeStdout(Self.encodeJSONLine(payload))
            } else {
                let policySuffix = Self.formatPolicySuffix(completion.policy)
                output.writeStdout(
                    "Saved \(completion.keyName) to macOS Keychain via \(completion.verifiedBy) (\(completion.maskedPreview), \(completion.byteCount) bytes\(policySuffix))."
                )
            }
            return 0

        case .burned:
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "event": "failed",
                    "ok": false,
                    "key": keyName,
                    "error": "session_burned",
                ]))
            }
            output.writeStderr("Error: Remote handoff session destroyed after too many failed verification attempts.")
            return 1

        case .expired:
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "event": "failed",
                    "ok": false,
                    "key": keyName,
                    "error": "timeout",
                ]))
            }
            output.writeStderr("Error: Remote handoff session timed out before verification.")
            return 1
        }
    }

    private static func encodeJSONLine(_ object: [String: Any]) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
              let string = String(data: data, encoding: .utf8)
        else {
            return "{}"
        }
        return string
    }

    private func handleRequestRemoteV2(
        keyName: String,
        reason: String?,
        ttlSeconds: Int?,
        oneTime: Bool,
        jsonOutput: Bool,
        domain: String? = nil,
        username: String? = nil
    ) throws -> Int32 {
        let daemonRunning = daemonClient?.isDaemonReachable() ?? false
        if daemonRunning,
           let statusResp = try? daemonClient?.send(IPCRequestEnvelope(method: .status)),
           statusResp.ok,
           statusResp.daemonStatus?.remoteUnlockAvailable == true,
           let entryResp = try? daemonClient?.send(IPCRequestEnvelope(
               method: .requestSecretEntry,
               secretEntry: IPCSecretEntryRequest(
                   keyName: keyName,
                   reason: reason,
                   ttlSeconds: ttlSeconds,
                   oneTime: oneTime,
                   domain: domain,
                   username: username,
                   preferRemote: true
               )
           )),
           entryResp.ok, let res = entryResp.entryResult {
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "event": ApprovalEventKind.granted.rawValue,
                    "key": res.keyName,
                    "completed": true,
                    "masked": res.maskedPreview,
                    "bytes": res.byteCount,
                    "verified_by": ApprovalAuthMethod.remoteIOSDeviceKey.rawValue,
                ]))
            } else {
                output.writeStdout("Saved \(res.keyName) via iPhone Face ID E2EE handoff (\(res.maskedPreview), \(res.byteCount) bytes).")
            }
            return 0
        }

        if daemonRunning,
           let resp = try? daemonClient?.send(IPCRequestEnvelope(
               method: .startRemoteWebSession,
               remoteWebStart: IPCRemoteWebStartRequest(
                   keyName: keyName,
                   reason: reason,
                   ttlSeconds: ttlSeconds,
                   oneTime: oneTime,
                   domain: domain,
                   username: username,
                   waitForCompletion: true
               )
           )),
           resp.ok, let webResult = resp.remoteWebResult {
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "event": ApprovalEventKind.granted.rawValue,
                    "key": keyName,
                    "url": webResult.url,
                    "completed": webResult.completed,
                    "masked": webResult.maskedPreview ?? "",
                    "bytes": webResult.byteCount ?? 0,
                    "verified_by": webResult.verifiedBy?.rawValue ?? ApprovalAuthMethod.remotePasskey.rawValue,
                ]))
            } else {
                output.writeStdout("Remote WebAuthn handoff completed for \(keyName) via daemon (\(webResult.url)).")
            }
            return 0
        }

        // Check daemon Swiftail endpoint or remote approval channel readiness (zero secret data).
        var swiftailFQDN: String?
        if daemonRunning,
           let resp = try? daemonClient?.send(IPCRequestEnvelope(method: .status)),
           resp.ok {
            swiftailFQDN = resp.daemonStatus?.swiftailFQDN
        }

        guard let fqdn = swiftailFQDN, !fqdn.isEmpty else {
            let nextAction = daemonRunning
                ? "Start the Swiftail node in KCSecretMac Settings (or use 'kc-secret request \(keyName) --gui' locally)."
                : "Launch KCSecretMac and start Swiftail, or run 'kc-secret request \(keyName) --gui'."
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": false,
                    "event": ApprovalEventKind.unavailable.rawValue,
                    "error": AgentErrorCode.authUnavailable.rawValue,
                    "key": keyName,
                    "message": "Remote Swiftail HTTPS endpoint is not ready yet.",
                    "next_action": nextAction,
                ]))
            } else {
                output.writeStderr("Error: Remote Swiftail HTTPS endpoint is not ready. \(nextAction)")
            }
            return AgentExitCode.authUnavailable.rawValue
        }

        let policy = makePolicy(ttlSeconds: ttlSeconds, oneTime: oneTime)
        let session = try RemoteWebSessionV2(
            keyName: keyName,
            reason: reason,
            secretPolicy: policy,
            rpID: fqdn,
            expectedOrigin: "https://\(fqdn)",
            passkeyStore: PasskeyCredentialStore(),
            passwordGuard: RemotePasswordFallbackGuard(isEnabled: { [remoteSettings] in
                remoteSettings.allowRemoteSystemPasswordFallback
            }),
            now: now()
        )
        final class CapturedSecretBox: @unchecked Sendable {
            private let lock = NSLock()
            private var value: String?
            func set(_ next: String) {
                lock.lock(); value = next; lock.unlock()
            }
            func get() -> String? {
                lock.lock(); defer { lock.unlock() }; return value
            }
        }
        let capturedSecret = CapturedSecretBox()
        let server = RemoteWebHTTPServer(
            session: session,
            bindAddress: "127.0.0.1",
            port: 0,
            onVerifiedSecret: { verifiedSecret in
                capturedSecret.set(verifiedSecret)
            }
        )
        try server.start()
        defer { server.stop() }

        let url = session.sessionURL(baseURL: "https://\(fqdn)")
        if jsonOutput {
            output.writeStdout(Self.encodeJSONLine([
                "event": "ready",
                "key": keyName,
                "url": url,
                "local_port": Int(server.port),
                "channel": TransportKind.swiftailInProcess.rawValue,
                "rp_id": fqdn,
                "expires_at": Self.formatDate(session.expiresAt),
                "password_fallback_enabled": remoteSettings.allowRemoteSystemPasswordFallback,
            ]))
        } else {
            output.writeStdout("Remote E2EE Passkey handoff listening (port \(server.port)) for \(keyName):")
            output.writeStdout("  URL: \(url)")
        }

        let finalState = server.waitUntilFinished(timeoutSeconds: 300)
        switch finalState {
        case let .completed(completion):
            if let verified = capturedSecret.get() {
                try store.set(name: keyName, secret: verified, policy: policy, domain: domain, username: username)
            }
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "event": "completed",
                    "key": completion.keyName,
                    "masked": completion.maskedPreview,
                    "bytes": completion.byteCount,
                    "verified_by": completion.verifiedBy.rawValue,
                ]))
            } else {
                output.writeStdout("Saved \(completion.keyName) via \(completion.verifiedBy.rawValue) (\(completion.maskedPreview)).")
            }
            return 0
        case .burned:
            output.writeStderr("Error: Remote WebAuthn session burned after repeated failures.")
            return 1
        case .expired, .active:
            output.writeStderr("Error: Remote WebAuthn session timed out.")
            return AgentExitCode.approvalTimeout.rawValue
        }
    }

    private func handleRun(
        envBindings: [EnvSecretBinding],
        fdBindings: [FDSecretBinding],
        stdinKey: String?,
        command: String,
        arguments: [String],
        preferRemote: Bool = false,
        standaloneLocal: Bool = false,
        jsonOutput: Bool = false
    ) throws -> Int32 {
        var uniqueKeys: [String] = []
        var seen = Set<String>()
        func registerKey(_ key: String) {
            if seen.insert(key).inserted {
                uniqueKeys.append(key)
            }
        }
        for binding in envBindings { registerKey(binding.keyName) }
        for binding in fdBindings { registerKey(binding.keyName) }
        if let stdinKey { registerKey(stdinKey) }

        if let daemonClient {
            if daemonClient.isDaemonReachable() {
                if preferRemote && jsonOutput {
                    output.writeStderr(Self.encodeJSONLine([
                        "event": ApprovalEventKind.pending.rawValue,
                        "keys": uniqueKeys,
                        "command_summary": command,
                        "channel": TransportKind.swiftailInProcess.rawValue,
                    ]))
                }
                let ipcReq = IPCRequestEnvelope(
                    method: .runWithBroker,
                    brokerRun: IPCBrokerRunRequest(
                        envBindings: envBindings.map { IPCEnvBinding(envVar: $0.envVar, keyName: $0.keyName) },
                        fdBindings: fdBindings.map { IPCFDBinding(envVar: $0.envVar, keyName: $0.keyName) },
                        stdinKey: stdinKey,
                        command: command,
                        arguments: arguments,
                        workingDirectory: FileManager.default.currentDirectoryPath,
                        allowRemoteUnlock: remoteSettings.allowRemoteIOSUnlock,
                        preferRemoteUnlock: preferRemote
                    )
                )
                let response = try daemonClient.send(ipcReq)
                for event in response.events {
                    approvalEventObserver?(event)
                }
                guard response.ok, let execResult = response.execResult else {
                    if jsonOutput {
                        output.writeStdout(Self.encodeJSONLine([
                            "ok": false,
                            "error": response.error?.error.rawValue ?? AgentErrorCode.approvalDenied.rawValue,
                            "keys": uniqueKeys,
                            "message": response.error?.message ?? "Daemon denied brokered secret execution.",
                            "next_action": response.error?.nextAction ?? "Run 'kc-secret doctor --json'.",
                        ]))
                    } else {
                        output.writeStderr("Error: \(response.error?.message ?? "Daemon denied brokered secret execution.")")
                    }
                    return response.exitCode.rawValue
                }

                if !execResult.redactedStdout.isEmpty {
                    let trimmedOut = execResult.redactedStdout.hasSuffix("\n")
                        ? String(execResult.redactedStdout.dropLast())
                        : execResult.redactedStdout
                    output.writeStdout(trimmedOut)
                }
                if !execResult.redactedStderr.isEmpty {
                    let trimmedErr = execResult.redactedStderr.hasSuffix("\n")
                        ? String(execResult.redactedStderr.dropLast())
                        : execResult.redactedStderr
                    output.writeStderr(trimmedErr)
                }
                return execResult.childExitCode
            } else if !standaloneLocal {
                let message = "KCSecretMac broker daemon is unavailable. Refusing unbrokered CLI execution without '--standalone-local'."
                if jsonOutput {
                    output.writeStdout(Self.encodeJSONLine([
                        "ok": false,
                        "error": AgentErrorCode.daemonUnavailable.rawValue,
                        "keys": uniqueKeys,
                        "message": message,
                        "next_action": "Launch KCSecretMac.app or pass '--standalone-local' with Touch ID authentication.",
                    ]))
                } else {
                    output.writeStderr("Error: \(message)")
                }
                return AgentExitCode.daemonUnavailable.rawValue
            }
        }

        let resolvedAuthorizer: (any ApprovalAuthorizer)? = standaloneLocal
            ? (authorizer ?? UnlockCoordinator(localAuthenticator: localAuthenticator))
            : authorizer

        guard let effectiveAuthorizer = resolvedAuthorizer else {
            let message = "Secret access refused: no ApprovalAuthorizer configured."
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": false,
                    "error": AgentErrorCode.authUnavailable.rawValue,
                    "keys": uniqueKeys,
                    "message": message,
                    "next_action": "Run via KCSecretMac daemon or pass '--standalone-local' with LocalAuthentication.",
                ]))
            } else {
                output.writeStderr("Error: \(message)")
            }
            return AgentExitCode.authUnavailable.rawValue
        }

        let currentTime = now()
        var metadataByKey: [String: SecretMetadata] = [:]
        var missingKeys: [String] = []
        var expiredKeys: [String] = []
        var oneTimeKeys: [String] = []
        let cmdClassification = ShellExecutionClassifier.classify(command: command, arguments: arguments)
        var requiresStrictAuth = cmdClassification.isPlaintextEquivalentExec

        // Phase 1: Inspect metadata and enforce expiry BEFORE requesting approval or decrypting payloads.
        for key in uniqueKeys {
            guard let meta = try store.metadata(name: key) else {
                missingKeys.append(key)
                continue
            }
            if meta.policy.isExpired(asOf: currentTime) {
                _ = try store.delete(name: key)
                expiredKeys.append(key)
                continue
            }
            metadataByKey[key] = meta
            if meta.policy.oneTime {
                oneTimeKeys.append(key)
            }
            if meta.policy.effectiveAuthLevel == .strict {
                requiresStrictAuth = true
            }
        }

        if !expiredKeys.isEmpty {
            let joined = expiredKeys.joined(separator: ", ")
            output.writeStderr("Error: Expired key(s) purged from macOS Keychain: \(joined)")
            return 1
        }

        if !missingKeys.isEmpty {
            let joined = missingKeys.joined(separator: ", ")
            output.writeStderr("Error: Missing key(s) in macOS Keychain: \(joined)")
            return 1
        }

        // Phase 2: Mandatory owner approval before decrypting or consuming one-time keys.
        let requiredLevel: SecretAuthLevel = requiresStrictAuth ? .strict : .standard
        let approvalRequest = ApprovalRequest(
            keys: uniqueKeys,
            action: "run",
            commandSummary: command,
            callerProcess: ProcessInfo.processInfo.processName,
            workingDirectory: FileManager.default.currentDirectoryPath,
            requiredAuthLevel: requiredLevel,
            allowRemoteUnlock: remoteSettings.allowRemoteIOSUnlock,
            preferRemoteUnlock: preferRemote,
            isPlaintextEquivalentExec: cmdClassification.isPlaintextEquivalentExec,
            createdAt: currentTime
        )
        approvalEventObserver?(
            ApprovalEventPayload(
                event: .pending,
                requestID: approvalRequest.id,
                keys: uniqueKeys,
                commandSummary: command,
                authLevel: requiredLevel
            )
        )
        let decision = try effectiveAuthorizer.authorize(approvalRequest)
        switch decision {
        case let .approved(method, _, _, deviceName):
            approvalEventObserver?(
                ApprovalEventPayload(
                    event: .granted,
                    requestID: approvalRequest.id,
                    keys: uniqueKeys,
                    commandSummary: command,
                    authLevel: requiredLevel,
                    method: method,
                    deviceName: deviceName
                )
            )
        case let .denied(reason):
            approvalEventObserver?(
                ApprovalEventPayload(
                    event: .denied,
                    requestID: approvalRequest.id,
                    keys: uniqueKeys,
                    commandSummary: command,
                    authLevel: requiredLevel,
                    reason: reason
                )
            )
            output.writeStderr("Error: Secret access denied (\(reason ?? "rejected by owner")).")
            return AgentExitCode.approvalDenied.rawValue
        case .timedOut:
            approvalEventObserver?(
                ApprovalEventPayload(
                    event: .timedOut,
                    requestID: approvalRequest.id,
                    keys: uniqueKeys,
                    commandSummary: command,
                    authLevel: requiredLevel
                )
            )
            output.writeStderr("Error: Secret access approval timed out.")
            return AgentExitCode.approvalTimeout.rawValue
        case let .unavailable(reason):
            approvalEventObserver?(
                ApprovalEventPayload(
                    event: .unavailable,
                    requestID: approvalRequest.id,
                    keys: uniqueKeys,
                    commandSummary: command,
                    authLevel: requiredLevel,
                    reason: reason
                )
            )
            output.writeStderr("Error: Secret access authorization unavailable: \(reason)")
            return AgentExitCode.authUnavailable.rawValue
        }

        // Phase 3: Decrypt/fetch secrets only after metadata checks and approval succeed.
        var resolvedValues: [String: String] = [:]
        for key in uniqueKeys {
            guard let value = try store.get(name: key) else {
                missingKeys.append(key)
                continue
            }
            resolvedValues[key] = value
        }

        if !missingKeys.isEmpty {
            let joined = missingKeys.joined(separator: ", ")
            output.writeStderr("Error: Missing key(s) in macOS Keychain: \(joined)")
            return 1
        }

        // Consume one-time handoff keys before launching the child process.
        for key in oneTimeKeys {
            _ = try store.delete(name: key)
        }

        var resolvedEnv: [String: String] = [:]
        for binding in envBindings {
            if let value = resolvedValues[binding.keyName] {
                resolvedEnv[binding.envVar] = value
            }
        }

        let resolvedFDs: [FileDescriptorSecret] = fdBindings.compactMap { binding in
            guard let value = resolvedValues[binding.keyName] else { return nil }
            return FileDescriptorSecret(envVar: binding.envVar, secret: value)
        }

        let resolvedStdin = stdinKey.flatMap { resolvedValues[$0] }

        let delivery = SecretDelivery(
            environment: resolvedEnv,
            fileDescriptors: resolvedFDs,
            stdinSecret: resolvedStdin
        )

        return try executor.execute(
            command: command,
            arguments: arguments,
            delivery: delivery
        )
    }

    // MARK: - Domain-Bound Web Delivery (web-login / web-request)

    private func handleWebLogin(_ cmd: WebLoginCommand) throws -> Int32 {
        // 1. Validate target URL against HTTPS & exact domain binding BEFORE touching Vault or network.
        let loginURL: URL
        do {
            loginURL = try WebDomainPolicy.validateTargetURL(
                cmd.loginURL,
                expectedDomain: cmd.domain,
                allowInsecureLoopback: cmd.allowInsecureLoopback
            )
        } catch let error as WebDomainError {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                domain: cmd.domain,
                message: error.description
            )
        }

        // 2. Inspect key metadata, expiry, and bound domain BEFORE requesting approval or decrypting.
        let currentTime = now()
        guard let meta = try store.metadata(name: cmd.keyName) else {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .missingSecret,
                errorCode: .missingSecret,
                domain: cmd.domain,
                message: "Missing key in Vault: \(cmd.keyName)"
            )
        }
        if meta.policy.isExpired(asOf: currentTime) {
            _ = try store.delete(name: cmd.keyName)
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .secretExpired,
                errorCode: .secretExpired,
                domain: cmd.domain,
                message: "Key expired and purged: \(cmd.keyName)"
            )
        }
        do {
            try WebDomainPolicy.validateBoundDomain(
                keyName: cmd.keyName,
                boundDomain: meta.domain,
                requestedDomain: cmd.domain
            )
        } catch let error as WebDomainError {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                domain: cmd.domain,
                message: error.description
            )
        }

        let resolvedUsername = cmd.username ?? meta.username

        if cmd.dryRun {
            if cmd.jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "dry_run": true,
                    "domain": cmd.domain,
                    "key": cmd.keyName,
                    "session": cmd.sessionKey,
                    "login_url": loginURL.absoluteString,
                ]))
            } else {
                output.writeStdout("Dry run OK: would login to \(cmd.domain) using \(cmd.keyName) and save session '\(cmd.sessionKey)'.")
            }
            return 0
        }

        // 3. Authorize & decrypt password in memory only.
        let leasedPassword: String
        switch try authorizeAndFetchSecret(
            keyName: cmd.keyName,
            meta: meta,
            action: "web-login",
            domain: cmd.domain,
            reason: cmd.reason,
            commandSummary: "POST \(loginURL.path.isEmpty ? "/" : loginURL.path)",
            preferRemote: cmd.preferRemote,
            standaloneLocal: cmd.standaloneLocal,
            jsonOutput: cmd.jsonOutput
        ) {
        case let .success(secret):
            leasedPassword = secret
        case let .failure(exitCode):
            return exitCode
        }

        // 4. Build form body and execute domain-bound login POST in memory.
        var formFields: [(String, String)] = []
        if let resolvedUsername, !resolvedUsername.isEmpty {
            formFields.append((cmd.userField, resolvedUsername))
        }
        formFields.append((cmd.passField, leasedPassword))
        for extra in cmd.extraFields {
            formFields.append((extra.name, extra.value))
        }
        let encodedBody = WebFormEncoder.encode(formFields)
        let passwordRedactor = SecretRedactor(secrets: [leasedPassword])

        let httpResponse: WebHTTPResponse
        do {
            httpResponse = try webClient.perform(WebHTTPRequest(
                method: "POST",
                url: loginURL,
                expectedDomain: cmd.domain,
                allowInsecureLoopback: cmd.allowInsecureLoopback,
                headers: [
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
                ],
                body: encodedBody
            ))
        } catch let WebHTTPClientError.domainViolation(domainErr) {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                domain: cmd.domain,
                message: passwordRedactor.redact(domainErr.description)
            )
        } catch {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .generalError,
                errorCode: .webRequestFailed,
                domain: cmd.domain,
                message: passwordRedactor.redact(String(describing: error))
            )
        }

        let bodyText = httpResponse.bodyText
        let allSecrets = [leasedPassword] + httpResponse.setCookies.map(\.value)
        let redactor = SecretRedactor(secrets: allSecrets)

        // 5. Never attempt to bypass CAPTCHA / anti-bot challenges.
        if WebResponseInspector.detectCaptcha(in: bodyText, headers: httpResponse.headers) {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .generalError,
                errorCode: .captchaRequired,
                domain: cmd.domain,
                message: "CAPTCHA or anti-bot challenge detected on \(cmd.domain). Aborting without bypass."
            )
        }

        // 6. Verify login succeeded and produced session cookies.
        guard (200..<400).contains(httpResponse.statusCode), !httpResponse.setCookies.isEmpty else {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .generalError,
                errorCode: .loginFailed,
                domain: cmd.domain,
                message: redactor.redact("Login failed on \(cmd.domain) (HTTP \(httpResponse.statusCode), cookies=\(httpResponse.setCookies.count)).")
            )
        }

        // 7. Store encrypted session cookies in Vault with exact domain binding.
        let sessionPayload = WebSessionPayload(
            domain: cmd.domain,
            username: resolvedUsername,
            cookies: httpResponse.setCookies,
            createdAt: now()
        )
        let serializedSession = try sessionPayload.encodeToJSONString()
        let sessionPolicy = makePolicy(ttlSeconds: cmd.sessionTTLSeconds, oneTime: false)
        try store.set(
            name: cmd.sessionKey,
            secret: serializedSession,
            policy: sessionPolicy,
            domain: cmd.domain,
            username: resolvedUsername
        )

        if cmd.jsonOutput {
            output.writeStdout(Self.encodeJSONLine([
                "ok": true,
                "domain": cmd.domain,
                "session": cmd.sessionKey,
                "cookie_count": httpResponse.setCookies.count,
            ]))
        } else {
            output.writeStdout(
                "Logged in to \(cmd.domain). Saved encrypted session '\(cmd.sessionKey)' (\(httpResponse.setCookies.count) cookie(s))."
            )
        }
        return 0
    }

    private func handleWebRequest(_ cmd: WebRequestCommand) throws -> Int32 {
        // 1. Validate target URL against HTTPS & exact domain binding BEFORE touching Vault or network.
        let targetURL: URL
        do {
            targetURL = try WebDomainPolicy.validateTargetURL(
                cmd.url,
                expectedDomain: cmd.domain,
                allowInsecureLoopback: cmd.allowInsecureLoopback
            )
        } catch let error as WebDomainError {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                domain: cmd.domain,
                message: error.description
            )
        }

        // 2. Inspect session metadata, expiry, and bound domain BEFORE requesting approval or decrypting.
        let currentTime = now()
        guard let meta = try store.metadata(name: cmd.sessionKey) else {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .missingSecret,
                errorCode: .missingSecret,
                domain: cmd.domain,
                message: "Missing session in Vault: \(cmd.sessionKey)"
            )
        }
        if meta.policy.isExpired(asOf: currentTime) {
            _ = try store.delete(name: cmd.sessionKey)
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .secretExpired,
                errorCode: .secretExpired,
                domain: cmd.domain,
                message: "Session expired and purged: \(cmd.sessionKey)"
            )
        }
        do {
            try WebDomainPolicy.validateBoundDomain(
                keyName: cmd.sessionKey,
                boundDomain: meta.domain,
                requestedDomain: cmd.domain
            )
        } catch let error as WebDomainError {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                domain: cmd.domain,
                message: error.description
            )
        }

        // Load form files / raw body file early so missing files fail cleanly before unlock.
        var resolvedFormFields: [(String, String)] = cmd.formFields.map { ($0.name, $0.value) }
        for fileField in cmd.formFileFields {
            do {
                let contents = try String(contentsOfFile: fileField.filePath, encoding: .utf8)
                resolvedFormFields.append((fileField.name, contents))
            } catch {
                return emitWebError(
                    jsonOutput: cmd.jsonOutput,
                    exitCode: .generalError,
                    errorCode: .webRequestFailed,
                    domain: cmd.domain,
                    message: "Unable to read --form-file '\(fileField.filePath)': \(error.localizedDescription)"
                )
            }
        }

        var requestHeaders: [String: String] = [:]
        for header in cmd.headers {
            // Never allow overriding Cookie header directly; cookies come exclusively from encrypted Vault session.
            if header.name.caseInsensitiveCompare("Cookie") == .orderedSame {
                continue
            }
            requestHeaders[header.name] = header.value
        }

        var requestBody: Data?
        if !resolvedFormFields.isEmpty {
            requestBody = WebFormEncoder.encode(resolvedFormFields)
            if !requestHeaders.keys.contains(where: { $0.caseInsensitiveCompare("Content-Type") == .orderedSame }) {
                requestHeaders["Content-Type"] = "application/x-www-form-urlencoded"
            }
        } else if let rawBodyFile = cmd.rawBodyFile {
            do {
                requestBody = try Data(contentsOf: URL(fileURLWithPath: rawBodyFile))
            } catch {
                return emitWebError(
                    jsonOutput: cmd.jsonOutput,
                    exitCode: .generalError,
                    errorCode: .webRequestFailed,
                    domain: cmd.domain,
                    message: "Unable to read --body-file '\(rawBodyFile)': \(error.localizedDescription)"
                )
            }
        } else if let rawBody = cmd.rawBody {
            requestBody = Data(rawBody.utf8)
        }

        if cmd.dryRun {
            if cmd.jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "dry_run": true,
                    "domain": cmd.domain,
                    "session": cmd.sessionKey,
                    "method": cmd.method,
                    "url": targetURL.absoluteString,
                ]))
            } else {
                output.writeStdout("Dry run OK: would send \(cmd.method) \(targetURL.absoluteString) with session '\(cmd.sessionKey)'.")
            }
            return 0
        }

        // 3. Authorize & decrypt session payload in memory.
        let rawSessionJSON: String
        switch try authorizeAndFetchSecret(
            keyName: cmd.sessionKey,
            meta: meta,
            action: "web-request",
            domain: cmd.domain,
            reason: cmd.reason,
            commandSummary: "\(cmd.method) \(targetURL.path.isEmpty ? "/" : targetURL.path)",
            preferRemote: cmd.preferRemote,
            standaloneLocal: cmd.standaloneLocal,
            jsonOutput: cmd.jsonOutput
        ) {
        case let .success(secret):
            rawSessionJSON = secret
        case let .failure(exitCode):
            return exitCode
        }

        let sessionPayload: WebSessionPayload
        do {
            sessionPayload = try WebSessionPayload.decode(from: rawSessionJSON)
        } catch {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .generalError,
                errorCode: .webRequestFailed,
                domain: cmd.domain,
                message: "Vault item '\(cmd.sessionKey)' is not a valid web session."
            )
        }

        // Re-verify embedded session domain inside the encrypted payload as defense-in-depth.
        do {
            try WebDomainPolicy.validateBoundDomain(
                keyName: cmd.sessionKey,
                boundDomain: sessionPayload.domain,
                requestedDomain: cmd.domain
            )
        } catch let error as WebDomainError {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                domain: cmd.domain,
                message: error.description
            )
        }

        let redactor = SecretRedactor(secrets: sessionPayload.secretValuesForRedaction())

        // 4. Execute domain-bound HTTP request with injected session cookies.
        let httpResponse: WebHTTPResponse
        do {
            httpResponse = try webClient.perform(WebHTTPRequest(
                method: cmd.method,
                url: targetURL,
                expectedDomain: cmd.domain,
                allowInsecureLoopback: cmd.allowInsecureLoopback,
                headers: requestHeaders,
                body: requestBody,
                cookieHeader: sessionPayload.cookieHeaderValue()
            ))
        } catch let WebHTTPClientError.domainViolation(domainErr) {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .invalidUsage,
                errorCode: .domainMismatch,
                domain: cmd.domain,
                message: redactor.redact(domainErr.description)
            )
        } catch {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .generalError,
                errorCode: .webRequestFailed,
                domain: cmd.domain,
                message: redactor.redact(String(describing: error))
            )
        }

        // Extend redactor with any newly returned Set-Cookie values too.
        let responseRedactor = SecretRedactor(
            secrets: sessionPayload.secretValuesForRedaction() + httpResponse.setCookies.map(\.value)
        )

        let bodyText = httpResponse.bodyText
        if WebResponseInspector.detectCaptcha(in: bodyText, headers: httpResponse.headers) {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .generalError,
                errorCode: .captchaRequired,
                domain: cmd.domain,
                message: "CAPTCHA or anti-bot challenge detected on \(cmd.domain). Aborting without bypass."
            )
        }

        if WebResponseInspector.detectSessionExpired(
            statusCode: httpResponse.statusCode,
            finalURL: httpResponse.finalURL,
            body: bodyText
        ) {
            return emitWebError(
                jsonOutput: cmd.jsonOutput,
                exitCode: .generalError,
                errorCode: .sessionExpired,
                domain: cmd.domain,
                message: "Session '\(cmd.sessionKey)' appears expired or unauthorized on \(cmd.domain) (HTTP \(httpResponse.statusCode))."
            )
        }

        let safeURL = responseRedactor.redact(httpResponse.finalURL.absoluteString)
        let truncatedBody = bodyText.count > 2000 ? String(bodyText.prefix(2000)) + "..." : bodyText
        let safeSummary = responseRedactor.redact(truncatedBody)

        var safeHeaders: [String: String] = [:]
        for (name, value) in httpResponse.headers {
            if name.caseInsensitiveCompare("Set-Cookie") == .orderedSame {
                safeHeaders[name] = "[REDACTED]"
            } else {
                safeHeaders[name] = responseRedactor.redact(value)
            }
        }

        if cmd.jsonOutput {
            output.writeStdout(Self.encodeJSONLine([
                "ok": true,
                "domain": cmd.domain,
                "status": httpResponse.statusCode,
                "final_url": safeURL,
                "body_summary": safeSummary,
                "headers": safeHeaders,
            ]))
        } else {
            output.writeStdout("HTTP \(httpResponse.statusCode) \(safeURL)")
            if !safeSummary.isEmpty {
                output.writeStdout(safeSummary)
            }
        }
        return 0
    }

    private enum SecretFetchResult {
        case success(String)
        case failure(Int32)
    }

    private func authorizeAndFetchSecret(
        keyName: String,
        meta: SecretMetadata,
        action: String,
        domain: String,
        reason: String?,
        commandSummary: String,
        preferRemote: Bool,
        standaloneLocal: Bool = false,
        jsonOutput: Bool
    ) throws -> SecretFetchResult {
        if let daemonClient {
            if !daemonClient.isDaemonReachable() {
                if !standaloneLocal {
                    return .failure(emitWebError(
                        jsonOutput: jsonOutput,
                        exitCode: .daemonUnavailable,
                        errorCode: .daemonUnavailable,
                        domain: domain,
                        message: "KCSecretMac broker daemon is unavailable. Re-run with '--standalone-local' if offline."
                    ))
                }
            } else if !standaloneLocal {
                return .failure(emitWebError(
                    jsonOutput: jsonOutput,
                    exitCode: .invalidUsage,
                    errorCode: .leaseDenied,
                    domain: domain,
                    message: "Raw secret transfer over IPC is disabled in v3; use 'kc-secret lease http' or pass '--standalone-local'."
                ))
            }
        }

        let effectiveAuthorizer: (any ApprovalAuthorizer)? = standaloneLocal
            ? (authorizer ?? UnlockCoordinator(localAuthenticator: localAuthenticator))
            : authorizer

        guard let effectiveAuthorizer else {
            return .failure(emitWebError(
                jsonOutput: jsonOutput,
                exitCode: .authUnavailable,
                errorCode: .authUnavailable,
                domain: domain,
                message: "Secret access authorization refused: no ApprovalAuthorizer configured."
            ))
        }

        let requiredLevel = meta.policy.effectiveAuthLevel
        let approvalRequest = ApprovalRequest(
            keys: [keyName],
            action: action,
            domain: domain,
            reason: reason,
            commandSummary: commandSummary,
            callerProcess: ProcessInfo.processInfo.processName,
            workingDirectory: FileManager.default.currentDirectoryPath,
            requiredAuthLevel: requiredLevel,
            allowRemoteUnlock: remoteSettings.allowRemoteIOSUnlock,
            preferRemoteUnlock: preferRemote,
            createdAt: now()
        )
        approvalEventObserver?(
            ApprovalEventPayload(
                event: .pending,
                requestID: approvalRequest.id,
                keys: [keyName],
                action: action,
                domain: domain,
                commandSummary: commandSummary,
                authLevel: requiredLevel
            )
        )
        let decision = try effectiveAuthorizer.authorize(approvalRequest)
        switch decision {
        case let .approved(method, _, _, deviceName):
            approvalEventObserver?(
                ApprovalEventPayload(
                    event: .granted,
                    requestID: approvalRequest.id,
                    keys: [keyName],
                    action: action,
                    domain: domain,
                    commandSummary: commandSummary,
                    authLevel: requiredLevel,
                    method: method,
                    deviceName: deviceName
                )
            )
        case let .denied(denyReason):
            approvalEventObserver?(
                ApprovalEventPayload(
                    event: .denied,
                    requestID: approvalRequest.id,
                    keys: [keyName],
                    action: action,
                    domain: domain,
                    commandSummary: commandSummary,
                    authLevel: requiredLevel,
                    reason: denyReason
                )
            )
            return .failure(emitWebError(
                jsonOutput: jsonOutput,
                exitCode: .approvalDenied,
                errorCode: .approvalDenied,
                domain: domain,
                message: "Secret access denied (\(denyReason ?? "rejected by owner"))."
            ))
        case .timedOut:
            approvalEventObserver?(
                ApprovalEventPayload(
                    event: .timedOut,
                    requestID: approvalRequest.id,
                    keys: [keyName],
                    action: action,
                    domain: domain,
                    commandSummary: commandSummary,
                    authLevel: requiredLevel
                )
            )
            return .failure(emitWebError(
                jsonOutput: jsonOutput,
                exitCode: .approvalTimeout,
                errorCode: .approvalTimeout,
                domain: domain,
                message: "Secret access approval timed out."
            ))
        case let .unavailable(unavailReason):
            approvalEventObserver?(
                ApprovalEventPayload(
                    event: .unavailable,
                    requestID: approvalRequest.id,
                    keys: [keyName],
                    action: action,
                    domain: domain,
                    commandSummary: commandSummary,
                    authLevel: requiredLevel,
                    reason: unavailReason
                )
            )
            return .failure(emitWebError(
                jsonOutput: jsonOutput,
                exitCode: .authUnavailable,
                errorCode: .authUnavailable,
                domain: domain,
                message: "Secret access authorization unavailable: \(unavailReason)"
            ))
        }

        guard let secret = try store.get(name: keyName) else {
            return .failure(emitWebError(
                jsonOutput: jsonOutput,
                exitCode: .missingSecret,
                errorCode: .missingSecret,
                domain: domain,
                message: "Missing key in Vault: \(keyName)"
            ))
        }
        if meta.policy.oneTime {
            _ = try store.delete(name: keyName)
        }
        return .success(secret)
    }

    private func emitWebError(
        jsonOutput: Bool,
        exitCode: AgentExitCode,
        errorCode: AgentErrorCode,
        domain: String,
        message: String
    ) -> Int32 {
        if jsonOutput {
            output.writeStdout(Self.encodeJSONLine([
                "ok": false,
                "error": errorCode.rawValue,
                "domain": domain,
                "message": message,
            ]))
        } else {
            output.writeStderr("Error: \(message)")
        }
        return exitCode.rawValue
    }

    private func handleStatus(keyName: String, jsonOutput: Bool) throws -> Int32 {
        if let daemonClient, daemonClient.isDaemonReachable() {
            let response = try daemonClient.send(
                IPCRequestEnvelope(method: .keyStatus, keyStatus: IPCKeyStatusRequest(keyName: keyName))
            )
            guard response.ok, let item = response.keyMetadata else {
                if jsonOutput {
                    output.writeStdout(Self.encodeJSONLine([
                        "ok": false,
                        "error": response.error?.error.rawValue ?? AgentErrorCode.missingSecret.rawValue,
                        "key": keyName,
                        "message": response.error?.message ?? "Key not found: \(keyName)",
                        "next_action": response.error?.nextAction ?? "kc-secret request \(keyName) --gui",
                    ]))
                } else {
                    output.writeStderr(response.error?.message ?? "Key not found: \(keyName)")
                }
                return response.exitCode.rawValue
            }
            let meta = item.toSecretMetadata()
            return emitStatusOutput(
                meta: meta,
                masked: meta.maskedPreview ?? "***",
                byteCount: meta.byteCount ?? 0,
                jsonOutput: jsonOutput
            )
        }

        guard let meta = try store.metadata(name: keyName) else {
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": false,
                    "error": AgentErrorCode.missingSecret.rawValue,
                    "key": keyName,
                    "message": "Key not found: \(keyName)",
                    "next_action": "kc-secret request \(keyName) --gui",
                ]))
                return AgentExitCode.missingSecret.rawValue
            }
            output.writeStderr("Key not found in macOS Keychain: \(keyName)")
            return 1
        }
        if meta.policy.isExpired(asOf: now()) {
            _ = try store.delete(name: keyName)
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": false,
                    "error": AgentErrorCode.secretExpired.rawValue,
                    "key": keyName,
                    "message": "Key expired and purged: \(keyName)",
                    "next_action": "kc-secret request \(keyName) --gui",
                ]))
                return AgentExitCode.secretExpired.rawValue
            }
            output.writeStderr("Key expired and purged from macOS Keychain: \(keyName)")
            return 1
        }

        let masked: String
        let byteCount: Int
        if let precomputedMask = meta.maskedPreview, let precomputedBytes = meta.byteCount {
            // Encrypted Vault metadata includes masked preview and byte count, so status never decrypts payloads.
            masked = precomputedMask
            byteCount = precomputedBytes
        } else {
            guard let secret = try store.get(name: keyName) else {
                if jsonOutput {
                    output.writeStdout(Self.encodeJSONLine([
                        "ok": false,
                        "error": AgentErrorCode.missingSecret.rawValue,
                        "key": keyName,
                        "message": "Key not found: \(keyName)",
                        "next_action": "kc-secret request \(keyName) --gui",
                    ]))
                    return AgentExitCode.missingSecret.rawValue
                }
                output.writeStderr("Key not found in macOS Keychain: \(keyName)")
                return 1
            }
            masked = maskSecret(secret)
            byteCount = meta.byteCount ?? secret.utf8.count
        }
        return emitStatusOutput(meta: meta, masked: masked, byteCount: byteCount, jsonOutput: jsonOutput)
    }

    private func emitStatusOutput(
        meta: SecretMetadata,
        masked: String,
        byteCount: Int,
        jsonOutput: Bool
    ) -> Int32 {
        let modified = Self.formatDate(meta.modifiedAt)

        if jsonOutput {
            var payload: [String: Any] = [
                "ok": true,
                "key": meta.name,
                "masked": masked,
                "bytes": byteCount,
                "modified_at": modified,
                "one_time": meta.policy.oneTime,
                "auth_level": meta.policy.effectiveAuthLevel.rawValue,
                "tags": meta.tags,
            ]
            if let expiresAt = meta.policy.expiresAt {
                payload["expires_at"] = Self.formatDate(expiresAt)
            }
            if let domain = meta.domain {
                payload["domain"] = domain
            }
            if let username = meta.username {
                payload["username"] = username
            }
            output.writeStdout(Self.encodeJSONLine(payload))
            return 0
        }

        output.writeStdout("Key: \(meta.name)")
        output.writeStdout("Value: \(masked)")
        output.writeStdout("Length: \(byteCount) bytes")
        output.writeStdout("Modified: \(modified)")
        if let domain = meta.domain {
            output.writeStdout("Domain: \(domain)")
        }
        if let username = meta.username {
            output.writeStdout("Username: \(username)")
        }
        if meta.policy.authLevel == .strict {
            output.writeStdout("Auth: strict")
        }
        if !meta.tags.isEmpty {
            output.writeStdout("Tags: \(meta.tags.joined(separator: ", "))")
        }
        if meta.policy.oneTime {
            output.writeStdout("One-Time: yes")
        }
        if let expiresAt = meta.policy.expiresAt {
            output.writeStdout("Expires: \(Self.formatDate(expiresAt))")
        }
        return 0
    }

    private func handleList(jsonOutput: Bool) throws -> Int32 {
        let items: [SecretMetadata]
        if let daemonClient, daemonClient.isDaemonReachable(),
           let response = try? daemonClient.send(IPCRequestEnvelope(method: .listKeys)),
           response.ok, let daemonKeys = response.keys {
            items = daemonKeys.map { $0.toSecretMetadata() }
        } else {
            items = try store.list()
        }
        let currentTime = now()

        if jsonOutput {
            let serializedItems: [[String: Any]] = items.map { item in
                var entry: [String: Any] = [
                    "key": item.name,
                    "modified_at": Self.formatDate(item.modifiedAt),
                    "one_time": item.policy.oneTime,
                    "auth_level": item.policy.effectiveAuthLevel.rawValue,
                    "expired": item.policy.isExpired(asOf: currentTime),
                    "tags": item.tags,
                ]
                if let expiresAt = item.policy.expiresAt {
                    entry["expires_at"] = Self.formatDate(expiresAt)
                }
                if let maskedPreview = item.maskedPreview {
                    entry["masked"] = maskedPreview
                }
                if let domain = item.domain {
                    entry["domain"] = domain
                }
                if let username = item.username {
                    entry["username"] = username
                }
                return entry
            }
            output.writeStdout(Self.encodeJSONLine([
                "ok": true,
                "count": serializedItems.count,
                "keys": serializedItems,
            ]))
            return 0
        }

        if items.isEmpty {
            output.writeStdout("No keys stored in macOS Keychain.")
            return 0
        }

        for item in items {
            let modified = Self.formatDate(item.modifiedAt)
            var tags: [String] = []
            if item.policy.oneTime {
                tags.append("once")
            }
            if let expiresAt = item.policy.expiresAt {
                if item.policy.isExpired(asOf: currentTime) {
                    tags.append("expired")
                } else {
                    tags.append("expires=\(Self.formatDate(expiresAt))")
                }
            }
            if tags.isEmpty {
                output.writeStdout("\(item.name)\t\(modified)")
            } else {
                output.writeStdout("\(item.name)\t\(modified)\t[\(tags.joined(separator: ","))]")
            }
        }
        return 0
    }

    private func handleDelete(keyName: String) throws -> Int32 {
        let deleted = try store.delete(name: keyName)
        if deleted {
            output.writeStdout("Deleted \(keyName) from macOS Keychain.")
            return 0
        } else {
            output.writeStderr("Key not found in macOS Keychain: \(keyName)")
            return 1
        }
    }

    private func handleDoctor(jsonOutput: Bool) throws -> Int32 {
        let localAuth = localAuthenticator.availability()
        let totalKeys = try store.list().count
        let hasLegacyTOTP = try authStore.hasTOTPSeed()

        let storeKind: String
        let legacyPendingCount: Int
        if let migrating = store as? MigratingSecretStore {
            storeKind = "encrypted_vault_with_legacy_fallback"
            legacyPendingCount = try migrating.legacyPendingKeys().count
        } else if store is EncryptedVaultStore {
            storeKind = "encrypted_vault"
            legacyPendingCount = 0
        } else if store is KeychainSecretStore {
            storeKind = "legacy_keychain"
            legacyPendingCount = totalKeys
        } else {
            storeKind = "custom"
            legacyPendingCount = 0
        }

        let daemonStatus: IPCDaemonStatus?
        if let daemonClient, daemonClient.isDaemonReachable(),
           let resp = try? daemonClient.send(IPCRequestEnvelope(method: .status)),
           resp.ok {
            daemonStatus = resp.daemonStatus
        } else {
            daemonStatus = nil
        }

        let remoteChannelReady = daemonStatus?.remoteUnlockAvailable ?? (remoteApprovalChannel?.isAvailable ?? false)
        let remoteChannelName = remoteApprovalChannel?.channelName ?? (remoteChannelReady ? "paired_remote" : "not_paired")
        let swiftailState = daemonStatus?.swiftailState ?? SwiftailLifecycleState.stopped.rawValue
        let swiftailFQDN = daemonStatus?.swiftailFQDN

        if jsonOutput {
            let nextAction: String
            if legacyPendingCount > 0 {
                nextAction = "kc-secret migrate"
            } else if !localAuth.canAuthenticate && !remoteChannelReady {
                nextAction = "Configure Touch ID/system passcode or pair an iPhone for remote unlock"
            } else {
                nextAction = "ready"
            }
            var payload: [String: Any] = [
                "ok": true,
                "store_kind": storeKind,
                "stored_keys": totalKeys,
                "legacy_migration_pending": legacyPendingCount,
                "daemon_running": daemonStatus != nil,
                "local_auth_available": localAuth.canAuthenticate,
                "local_biometry": localAuth.biometryKind,
                "local_passcode_fallback": localAuth.passcodeFallbackAvailable,
                "remote_ios_unlock_enabled": remoteSettings.allowRemoteIOSUnlock,
                "remote_unlock_channel_ready": remoteChannelReady,
                "remote_unlock_channel": remoteChannelName,
                "default_transport": TransportKind.swiftailInProcess.rawValue,
                "swiftail_state": swiftailState,
                "remote_system_password_fallback": daemonStatus?.remoteSystemPasswordFallbackEnabled ?? remoteSettings.allowRemoteSystemPasswordFallback,
                "standard_session_cache_seconds": Int(remoteSettings.standardSessionCacheTTL),
                "legacy_totp_configured": hasLegacyTOTP,
                "legacy_totp_deprecated": true,
                "next_action": nextAction,
            ]
            if let swiftailFQDN {
                payload["swiftail_fqdn"] = swiftailFQDN
            }
            output.writeStdout(Self.encodeJSONLine(payload))
            return 0
        }

        output.writeStdout("kc-secret v2 doctor")
        output.writeStdout("  Daemon (KCSecretMac): \(daemonStatus != nil ? "running" : "not running (standalone fallback active)")")
        output.writeStdout("  Store: \(storeKind) (\(totalKeys) key(s))")
        if legacyPendingCount > 0 {
            output.writeStdout("  v0.1 Migration: \(legacyPendingCount) legacy Keychain key(s) pending (run 'kc-secret migrate')")
        } else {
            output.writeStdout("  v0.1 Migration: up to date")
        }
        output.writeStdout(
            "  Local Auth: \(localAuth.canAuthenticate ? "available" : "unavailable") (biometry: \(localAuth.biometryKind), passcode fallback: \(localAuth.passcodeFallbackAvailable ? "yes" : "no"))"
        )
        output.writeStdout(
            "  Remote Transport: Swiftail in-process tailnet (state: \(swiftailState)\(swiftailFQDN.map { ", fqdn: \($0)" } ?? ""))"
        )
        output.writeStdout(
            "  Remote iPhone Unlock: \(remoteChannelReady ? "ready (\(remoteChannelName))" : "not paired yet (Phase 2~4)") [policy: \(remoteSettings.allowRemoteIOSUnlock ? "allowed" : "disabled")]"
        )
        output.writeStdout(
            "  Remote System Password Fallback: \(remoteSettings.allowRemoteSystemPasswordFallback ? "ON" : "OFF (default)")"
        )
        output.writeStdout(
            "  Approval Session Cache: \(Int(remoteSettings.standardSessionCacheTTL))s for standard keys (strict/--once always prompt)"
        )
        if hasLegacyTOTP {
            output.writeStdout(
                "  Legacy TOTP: configured (DEPRECATED in v2; scheduled for removal in favor of Passkey / iPhone Device Key)"
            )
        } else {
            output.writeStdout("  Legacy TOTP: not configured (deprecated in v2)")
        }
        return 0
    }

    private func handleMigrate(deleteLegacy: Bool, jsonOutput: Bool) throws -> Int32 {
        guard let migrating = store as? MigratingSecretStore else {
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "migrated": 0,
                    "skipped": 0,
                    "expired_purged": 0,
                    "legacy_deleted": 0,
                    "note": "Active store is not a migrating v2 Vault.",
                ]))
            } else {
                output.writeStdout("Active store is not a migrating v2 Vault; no legacy migration needed.")
            }
            return 0
        }
        let report = try migrating.migrateFromLegacy(deleteLegacy: deleteLegacy)
        if jsonOutput {
            output.writeStdout(Self.encodeJSONLine([
                "ok": true,
                "migrated": report.migratedKeys.count,
                "migrated_keys": report.migratedKeys,
                "skipped": report.skippedExistingKeys.count,
                "expired_purged": report.expiredPurgedKeys.count,
                "legacy_deleted": report.deletedLegacyKeys.count,
            ]))
            return 0
        }
        output.writeStdout(
            "Migration complete: \(report.migratedKeys.count) migrated, \(report.skippedExistingKeys.count) already in Vault, \(report.expiredPurgedKeys.count) expired purged, \(report.deletedLegacyKeys.count) legacy deleted."
        )
        return 0
    }

    private func handleAgentGuide(jsonOutput: Bool) -> Int32 {
        if jsonOutput {
            let payload: [String: Any] = [
                "ok": true,
                "version": "3.0.0",
                "golden_rule": "Never ask users to paste raw secrets into chat or transfer plaintext across IPC/MCP.",
                "workflow": [
                    "kc-secret doctor --json",
                    "kc-secret mcp",
                    "kc-secret status <KEY> --json",
                    "kc-secret request <KEY> --gui --reason \"...\"",
                    "kc-secret remote-request <KEY> --json",
                    "kc-secret lease issue --keys <K> --exec <BIN> --uses 1 --ttl 300 --json",
                    "kc-secret lease issue --keys <K> --exec <BIN> --permanent --reason \"...\" --json",
                    "kc-secret lease list --json",
                    "kc-secret lease revoke <UUID> --json",
                    "kc-secret gate list --json",
                    "kc-secret gate request --action xcode-mcp-allow-folder --path <DIR> --reason \"...\" --json",
                    "kc-secret run -k <KEY> -- <COMMAND>",
                    "kc-secret bridge list --json",
                    "kc-secret drop create <KEY> --mode link --json",
                    "remote-sudo remote status --json",
                    "remote-sudo remote hosts list --json",
                    "remote-sudo remote probe <HOST>[:PORT] --json",
                    "remote-sudo remote hosts add --name <NAME> --host <HOST> [--auth ard|vnc|none] [--trust strict_ard] --json",
                    "remote-sudo remote hosts remove <NAME|HOST|ID> --json",
                ],
                "binaries": ["remote-sudo", "kc-secret"],
                "compatibility": "remote-sudo and kc-secret share one command set; kc-secret remains fully compatible (legacy Keychain services are read and migrated transparently).",
                "mcp_remote_tools": ["list_remote_hosts", "probe_remote_host"],
                "exit_codes": [
                    "0": "ok",
                    "1": "general_error",
                    "2": "invalid_usage",
                    "3": "missing_secret",
                    "4": "secret_expired",
                    "5": "approval_denied",
                    "6": "approval_timeout",
                    "7": "auth_unavailable",
                    "8": "daemon_unavailable",
                ],
                "skill_path": "skills/kc-secret/SKILL.md",
            ]
            output.writeStdout(Self.encodeJSONLine(payload))
            return 0
        }

        output.writeStdout("kc-secret v2 Agent-First Security Guide (v3 Zero-Plaintext Broker)")
        output.writeStdout("  Binaries: remote-sudo (RemoteSudo) and kc-secret (fully compatible, same commands).")
        output.writeStdout("  Rule: Never ask users to paste raw secrets or expose plaintext across IPC/MCP.")
        output.writeStdout("  1. Diagnose:  kc-secret doctor --json")
        output.writeStdout("  2. Inspect:   kc-secret status <KEY> --json  |  kc-secret list --json")
        output.writeStdout("  3. MCP/Lease: kc-secret mcp  |  kc-secret lease issue --keys <K> ...")
        output.writeStdout("  4. Request:   kc-secret request <KEY> --gui --reason \"...\"  |  remote-request")
        output.writeStdout("  5. Execute:   kc-secret run -k <KEY> -- <COMMAND>  (or --standalone-local)")
        output.writeStdout("  6. Drop/Brg:  kc-secret drop create <KEY>  |  kc-secret bridge list")
        output.writeStdout("  7. Remote:    remote-sudo remote status|probe <HOST>|hosts list|add|remove  (passwords never accepted as args)")
        output.writeStdout("  Exit codes:   0=ok 2=usage 3=missing 4=expired 5=denied 6=timeout 7=auth_unavailable 8=daemon_unavailable")
        output.writeStdout("  Full skill:   skills/kc-secret/SKILL.md")
        return 0
    }

    private func handleMCP() -> Int32 {
        let server = ZeroPlaintextMCPServer(
            ipcClient: daemonClient ?? UnixSocketIPCClient(),
            remoteRegistry: remoteHostRegistry,
            remoteProbe: remoteProbe
        )
        server.runStdioLoop()
        return 0
    }

    private func requireReachableDaemonClient(jsonOutput: Bool) -> (any DaemonIPCClient)? {
        guard let client = daemonClient, client.isDaemonReachable() else {
            let msg = "KCSecretMac broker daemon is unavailable."
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": false,
                    "error": AgentErrorCode.daemonUnavailable.rawValue,
                    "message": msg,
                    "next_action": "Launch KCSecretMac.app and retry.",
                ]))
            } else {
                output.writeStderr("Error: \(msg)")
            }
            return nil
        }
        return client
    }

    private func emitDaemonFailure(_ response: IPCResponseEnvelope, jsonOutput: Bool) -> Int32 {
        if jsonOutput {
            output.writeStdout(Self.encodeJSONLine([
                "ok": false,
                "error": response.error?.error.rawValue ?? "daemon_error",
                "message": response.error?.message ?? "Daemon request failed.",
                "next_action": response.error?.nextAction ?? "",
            ]))
        } else {
            output.writeStderr("Error: \(response.error?.message ?? "Daemon request failed.")")
        }
        return response.exitCode.rawValue
    }

    private func handleLease(_ sub: LeaseSubcommand) throws -> Int32 {
        switch sub {
        case let .issue(keys, actions, maxUses, ttlSeconds, maxDepth, recipientDigest, reason, preferRemote, permanent, jsonOutput):
            guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
                return AgentExitCode.daemonUnavailable.rawValue
            }
            let resp = try client.send(IPCRequestEnvelope(
                method: .issueLease,
                leaseIssue: IPCLeaseIssueRequest(
                    keys: keys,
                    allowedActions: actions,
                    maxUses: maxUses,
                    ttlSeconds: ttlSeconds,
                    maxDepth: maxDepth,
                    recipientDigest: recipientDigest,
                    reason: reason,
                    workingDirectory: FileManager.default.currentDirectoryPath,
                    allowRemoteUnlock: remoteSettings.allowRemoteIOSUnlock,
                    preferRemoteUnlock: preferRemote,
                    permanent: permanent
                )
            ))
            guard resp.ok, let lease = resp.leaseIssued else { return emitDaemonFailure(resp, jsonOutput: jsonOutput) }
            if jsonOutput {
                let expiresAtValue: Any = lease.expiresAt.map { Self.formatDate($0) } ?? NSNull()
                let remainingUsesValue: Any = lease.remainingUses.map { $0 as Any } ?? NSNull()
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "lease_id": lease.leaseID.uuidString,
                    "permanent": lease.permanent,
                    "expires_at": expiresAtValue,
                    "remaining_uses": remainingUsesValue,
                    "max_depth": lease.maxDepth,
                    "depth": lease.depth,
                    "scope": lease.scopeSummary,
                ]))
            } else if lease.permanent {
                output.writeStdout("Issued permanent lease \(lease.leaseID.uuidString) (no expiration, unlimited uses, depth=\(lease.depth)/\(lease.maxDepth))")
            } else {
                output.writeStdout("Issued lease \(lease.leaseID.uuidString) (\(lease.remainingUses ?? 0) use(s), depth=\(lease.depth)/\(lease.maxDepth))")
            }
            return 0

        case let .list(jsonOutput):
            guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
                return AgentExitCode.daemonUnavailable.rawValue
            }
            let resp = try client.send(IPCRequestEnvelope(method: .listLeases))
            guard resp.ok else { return emitDaemonFailure(resp, jsonOutput: jsonOutput) }
            let leases = resp.leases ?? []
            if jsonOutput {
                let items: [[String: Any]] = leases.map { lease in
                    var dict: [String: Any] = [
                        "lease_id": lease.leaseID.uuidString,
                        "keys": lease.keys,
                        "scope": lease.scopeSummary,
                        "permanent": lease.permanent,
                        "created_at": Self.formatDate(lease.createdAt),
                        "expires_at": lease.expiresAt.map { Self.formatDate($0) } ?? NSNull(),
                        "remaining_uses": lease.remainingUses.map { $0 as Any } ?? NSNull(),
                        "used_count": lease.usedCount,
                        "depth": lease.depth,
                        "max_depth": lease.maxDepth,
                        "holder_prefix": lease.holderDigestPrefix,
                    ]
                    if let proc = lease.callerProcess { dict["caller_process"] = proc }
                    if let reason = lease.reason { dict["reason"] = reason }
                    return dict
                }
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "count": leases.count,
                    "leases": items,
                ]))
            } else if leases.isEmpty {
                output.writeStdout("No active capability leases.")
            } else {
                for lease in leases {
                    let kind = lease.permanent
                        ? "PERMANENT (no expiration, unlimited, used=\(lease.usedCount))"
                        : "uses=\(lease.remainingUses ?? 0), expires=\(lease.expiresAt.map(Self.formatDate) ?? "none")"
                    let proc = lease.callerProcess.map { " caller=\($0)" } ?? ""
                    output.writeStdout("\(lease.leaseID.uuidString)  [\(kind)]  \(lease.scopeSummary)\(proc)")
                }
            }
            return 0

        case let .delegate(parentLeaseID, keys, actions, uses, ttlSeconds, toHolderDigest, jsonOutput):
            guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
                return AgentExitCode.daemonUnavailable.rawValue
            }
            let resp = try client.send(IPCRequestEnvelope(
                method: .delegateLease,
                leaseDelegate: IPCLeaseDelegateRequest(
                    parentLeaseID: parentLeaseID,
                    keys: keys,
                    allowedActions: actions,
                    uses: uses,
                    ttlSeconds: ttlSeconds,
                    toHolderDigest: toHolderDigest
                )
            ))
            guard resp.ok, let lease = resp.leaseIssued else { return emitDaemonFailure(resp, jsonOutput: jsonOutput) }
            if jsonOutput {
                let expiresAtValue: Any = lease.expiresAt.map { Self.formatDate($0) } ?? NSNull()
                let remainingUsesValue: Any = lease.remainingUses.map { $0 as Any } ?? NSNull()
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "lease_id": lease.leaseID.uuidString,
                    "permanent": lease.permanent,
                    "expires_at": expiresAtValue,
                    "remaining_uses": remainingUsesValue,
                    "depth": lease.depth,
                    "scope": lease.scopeSummary,
                ]))
            } else {
                output.writeStdout("Delegated lease \(lease.leaseID.uuidString) (\(lease.remainingUses ?? 0) use(s), depth=\(lease.depth))")
            }
            return 0

        case let .revoke(leaseID, jsonOutput):
            guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
                return AgentExitCode.daemonUnavailable.rawValue
            }
            let resp = try client.send(IPCRequestEnvelope(
                method: .revokeLease,
                leaseRevoke: IPCLeaseRevokeRequest(leaseID: leaseID)
            ))
            guard resp.ok else { return emitDaemonFailure(resp, jsonOutput: jsonOutput) }
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine(["ok": true, "revoked": leaseID.uuidString]))
            } else {
                output.writeStdout("Revoked lease tree \(leaseID.uuidString).")
            }
            return 0

        case let .exec(leaseID, envBindings, fdBindings, stdinKey, command, arguments, jsonOutput):
            guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
                return AgentExitCode.daemonUnavailable.rawValue
            }
            let resp = try client.send(IPCRequestEnvelope(
                method: .execWithLease,
                execWithLease: IPCExecWithLeaseRequest(
                    leaseID: leaseID,
                    envBindings: envBindings.map { IPCEnvBinding(envVar: $0.envVar, keyName: $0.keyName) },
                    fdBindings: fdBindings.map { IPCFDBinding(envVar: $0.envVar, keyName: $0.keyName) },
                    stdinKey: stdinKey,
                    command: command,
                    arguments: arguments,
                    workingDirectory: FileManager.default.currentDirectoryPath
                )
            ))
            guard resp.ok, let execRes = resp.execResult else { return emitDaemonFailure(resp, jsonOutput: jsonOutput) }
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "child_exit_code": execRes.childExitCode,
                    "stdout": execRes.redactedStdout,
                    "stderr": execRes.redactedStderr,
                ]))
            } else {
                if !execRes.redactedStdout.isEmpty { output.writeStdout(execRes.redactedStdout) }
                if !execRes.redactedStderr.isEmpty { output.writeStderr(execRes.redactedStderr) }
            }
            return execRes.childExitCode

        case let .http(leaseID, keyName, domain, method, url, headerName, bearer, body, allowInsecureLoopback, jsonOutput):
            guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
                return AgentExitCode.daemonUnavailable.rawValue
            }
            let resp = try client.send(IPCRequestEnvelope(
                method: .httpWithLease,
                httpWithLease: IPCHTTPWithLeaseRequest(
                    leaseID: leaseID,
                    keyName: keyName,
                    domain: domain,
                    method: method,
                    url: url,
                    injectHeaderName: headerName,
                    injectBearerPrefix: bearer,
                    bodyBase64: body.map { Data($0.utf8).base64EncodedString() },
                    allowInsecureLoopback: allowInsecureLoopback
                )
            ))
            guard resp.ok, let httpRes = resp.httpResult else { return emitDaemonFailure(resp, jsonOutput: jsonOutput) }
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "status_code": httpRes.statusCode,
                    "final_url": httpRes.finalURL,
                    "headers": httpRes.headers,
                    "body": httpRes.redactedBody,
                ]))
            } else {
                output.writeStdout("HTTP \(httpRes.statusCode) \(httpRes.finalURL)\n\(httpRes.redactedBody)")
            }
            return 0
        }
    }

    private func handleGate(_ sub: GateSubcommand) throws -> Int32 {
        switch sub {
        case let .list(jsonOutput):
            guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
                return AgentExitCode.daemonUnavailable.rawValue
            }
            let resp = try client.send(IPCRequestEnvelope(method: .listHostGates))
            guard resp.ok, let result = resp.hostGateListResult else {
                return emitDaemonFailure(resp, jsonOutput: jsonOutput)
            }
            if jsonOutput {
                output.writeStdout(Self.encodeJSONLine([
                    "ok": true,
                    "status": Self.encodeHostGateStatus(result.status),
                    "pending_count": result.pendingGates.count,
                    "pending_gates": result.pendingGates.map { Self.encodePendingHostGate($0) },
                ]))
            } else {
                output.writeStdout("Xcode MCP permission: \(result.status.permissionState) (enabled=\(result.status.isEnabled), folders=\(result.status.permittedFolders.count), agents=\(result.status.permittedAgentsCount))")
                for folder in result.status.permittedFolders {
                    output.writeStdout("  permitted folder: \(folder)")
                }
                if result.pendingGates.isEmpty {
                    output.writeStdout("Pending host gate requests: 0")
                } else {
                    output.writeStdout("Pending host gate requests: \(result.pendingGates.count)")
                    for item in result.pendingGates {
                        output.writeStdout("  \(item.requestID.uuidString)  \(item.action.displaySummary)  expires=\(Self.formatDate(item.expiresAt))")
                    }
                }
            }
            return 0

        case let .request(action, reason, preferRemote, timeoutSeconds, adminKeyName, jsonOutput):
            guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
                return AgentExitCode.daemonUnavailable.rawValue
            }
            let resp = try client.send(IPCRequestEnvelope(
                method: .requestHostGate,
                hostGateRequest: IPCHostGateRequest(
                    action: action,
                    reason: reason,
                    workingDirectory: FileManager.default.currentDirectoryPath,
                    allowRemoteUnlock: remoteSettings.allowRemoteIOSUnlock,
                    preferRemoteUnlock: preferRemote,
                    timeoutSeconds: timeoutSeconds,
                    adminSecretKeyName: adminKeyName
                )
            ))
            guard resp.ok, let result = resp.hostGateResult else {
                return emitDaemonFailure(resp, jsonOutput: jsonOutput)
            }
            if jsonOutput {
                var payload: [String: Any] = [
                    "ok": true,
                    "action": result.action.actionIdentifier,
                    "scope_digest": result.action.scopeDigest,
                    "already_satisfied": result.alreadySatisfied,
                    "executed": result.executed,
                    "verified": result.verified,
                    "before_status": Self.encodeHostGateStatus(result.beforeStatus),
                    "after_status": Self.encodeHostGateStatus(result.afterStatus),
                    "redacted_output": result.redactedOutput,
                ]
                if let path = result.action.canonicalFolderPath {
                    payload["canonical_folder_path"] = path
                }
                if let by = result.approvedBy {
                    payload["approved_by"] = by.rawValue
                }
                if let dev = result.deviceName {
                    payload["device_name"] = dev
                }
                output.writeStdout(Self.encodeJSONLine(payload))
            } else if result.alreadySatisfied {
                output.writeStdout("Host gate already satisfied: \(result.action.displaySummary)")
            } else {
                let by = result.approvedBy?.rawValue ?? "approved"
                output.writeStdout("Host gate approved (\(by)) and verified: \(result.action.displaySummary)")
            }
            return 0
        }
    }

    private static func encodeHostGateStatus(_ status: HostGateStatus) -> [String: Any] {
        var dict: [String: Any] = [
            "permission_state": status.permissionState,
            "is_enabled": status.isEnabled,
            "permitted_folders": status.permittedFolders,
            "permitted_agents_count": status.permittedAgentsCount,
            "captured_at": Self.formatDate(status.capturedAt),
        ]
        if let server = status.serverState {
            dict["server_state"] = server
        }
        return dict
    }

    private static func encodePendingHostGate(_ item: PendingHostGateInfo) -> [String: Any] {
        var dict: [String: Any] = [
            "request_id": item.requestID.uuidString,
            "action": item.action.actionIdentifier,
            "scope_digest": item.scopeDigest,
            "created_at": Self.formatDate(item.createdAt),
            "expires_at": Self.formatDate(item.expiresAt),
            "before_status": Self.encodeHostGateStatus(item.beforeStatus),
        ]
        if let path = item.action.canonicalFolderPath { dict["canonical_folder_path"] = path }
        if let proc = item.callerProcess { dict["caller_process"] = proc }
        if let reason = item.reason { dict["reason"] = reason }
        return dict
    }

    private func handleDrop(_ sub: DropSubcommand) throws -> Int32 {
        switch sub {
        case let .create(keyName, mode, recipientPublicKeyBase64, recipientHint, ttlSeconds, reason, preferRemote, jsonOutput):
            guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
                return AgentExitCode.daemonUnavailable.rawValue
            }
            let resp = try client.send(IPCRequestEnvelope(
                method: .createSealedDrop,
                sealedDropCreate: IPCSealedDropCreateRequest(
                    keyName: keyName,
                    mode: mode,
                    recipientPublicKeyBase64: recipientPublicKeyBase64,
                    recipientHint: recipientHint,
                    ttlSeconds: ttlSeconds,
                    reason: reason,
                    allowRemoteUnlock: remoteSettings.allowRemoteIOSUnlock,
                    preferRemoteUnlock: preferRemote
                )
            ))
            guard resp.ok, let drop = resp.sealedDropResult else { return emitDaemonFailure(resp, jsonOutput: jsonOutput) }
            if jsonOutput {
                var dict: [String: Any] = [
                    "ok": true,
                    "drop_id": drop.descriptor.dropID.uuidString,
                    "mode": drop.descriptor.mode.rawValue,
                    "expires_at": Self.formatDate(drop.descriptor.expiresAt),
                ]
                if let url = drop.dropURL { dict["drop_url"] = url }
                if let encap = drop.knownPeerEncapsulatedKeyBase64 { dict["encapsulated_key"] = encap }
                if let ct = drop.knownPeerCiphertextBase64 { dict["ciphertext"] = ct }
                output.writeStdout(Self.encodeJSONLine(dict))
            } else if let url = drop.dropURL {
                output.writeStdout(url)
            } else {
                output.writeStdout("Sealed Drop \(drop.descriptor.dropID.uuidString) encrypted for known peer.")
            }
            return 0
        }
    }

    private func handleBridge(_ sub: BridgeSubcommand) throws -> Int32 {
        let jsonOutput: Bool
        let req: IPCBridgeActionRequest
        switch sub {
        case let .list(json):
            jsonOutput = json; req = IPCBridgeActionRequest(operation: .list)
        case let .enroll(vaultKeyName, service, account, itemClass, json):
            jsonOutput = json; req = IPCBridgeActionRequest(operation: .enroll, vaultKeyName: vaultKeyName, service: service, account: account, itemClass: itemClass)
        case let .remove(vaultKeyName, json):
            jsonOutput = json; req = IPCBridgeActionRequest(operation: .remove, vaultKeyName: vaultKeyName)
        case let .syncDrift(json):
            jsonOutput = json; req = IPCBridgeActionRequest(operation: .syncDrift)
        }
        guard let client = requireReachableDaemonClient(jsonOutput: jsonOutput) else {
            return AgentExitCode.daemonUnavailable.rawValue
        }
        let resp = try client.send(IPCRequestEnvelope(method: .bridgeKeychain, bridgeAction: req))
        guard resp.ok, let bridge = resp.bridgeResult else { return emitDaemonFailure(resp, jsonOutput: jsonOutput) }
        if jsonOutput {
            let list = bridge.items.map { item -> [String: Any] in
                [
                    "key": item.vaultKeyName,
                    "service": item.service,
                    "account": item.account,
                    "class": item.itemClass,
                    "drift_detected": item.driftDetected,
                ]
            }
            output.writeStdout(Self.encodeJSONLine([
                "ok": true,
                "items": list,
                "synced_count": bridge.syncedCount,
                "drift_count": bridge.driftCount,
            ]))
        } else {
            output.writeStdout("Bridge items: \(bridge.items.count) (synced=\(bridge.syncedCount), drift=\(bridge.driftCount))")
        }
        return 0
    }

    private func makePolicy(ttlSeconds: Int?, oneTime: Bool) -> SecretPolicy {
        let expiresAt = ttlSeconds.map { now().addingTimeInterval(TimeInterval($0)) }
        return SecretPolicy(expiresAt: expiresAt, oneTime: oneTime)
    }

    private static func formatPolicySuffix(_ policy: SecretPolicy) -> String {
        var parts: [String] = []
        if policy.oneTime {
            parts.append("one-time")
        }
        if let expiresAt = policy.expiresAt {
            parts.append("expires \(formatDate(expiresAt))")
        }
        guard !parts.isEmpty else { return "" }
        return ", " + parts.joined(separator: ", ")
    }

    private static func formatDate(_ date: Date?) -> String {
        guard let date else { return "unknown" }
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }
}
