import Foundation
import KcSecretDomain
import KcSecretProtocol

public struct EnvSecretBinding: Equatable, Sendable {
    public let envVar: String
    public let keyName: String

    public init(envVar: String, keyName: String) {
        self.envVar = envVar
        self.keyName = keyName
    }
}

public struct FDSecretBinding: Equatable, Sendable {
    public let envVar: String
    public let keyName: String

    public init(envVar: String, keyName: String) {
        self.envVar = envVar
        self.keyName = keyName
    }
}

public enum AuthAction: Equatable, Sendable {
    case initTOTP(label: String?, force: Bool)
    case status
    case reset
}

public struct WebFormField: Equatable, Sendable {
    public let name: String
    public let value: String

    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }
}

public struct WebFormFileField: Equatable, Sendable {
    public let name: String
    public let filePath: String

    public init(name: String, filePath: String) {
        self.name = name
        self.filePath = filePath
    }
}

public struct WebLoginCommand: Equatable, Sendable {
    public let domain: String
    public let keyName: String
    public let loginURL: String
    public let userField: String
    public let passField: String
    public let username: String?
    public let extraFields: [WebFormField]
    public let sessionKey: String
    public let sessionTTLSeconds: Int?
    public let reason: String?
    public let preferRemote: Bool
    public let allowInsecureLoopback: Bool
    public let dryRun: Bool
    public let jsonOutput: Bool
    public let standaloneLocal: Bool

    public init(
        domain: String,
        keyName: String,
        loginURL: String,
        userField: String = "username",
        passField: String = "password",
        username: String? = nil,
        extraFields: [WebFormField] = [],
        sessionKey: String,
        sessionTTLSeconds: Int? = nil,
        reason: String? = nil,
        preferRemote: Bool = false,
        allowInsecureLoopback: Bool = false,
        dryRun: Bool = false,
        jsonOutput: Bool = false,
        standaloneLocal: Bool = false
    ) {
        self.domain = domain
        self.keyName = keyName
        self.loginURL = loginURL
        self.userField = userField
        self.passField = passField
        self.username = username
        self.extraFields = extraFields
        self.sessionKey = sessionKey
        self.sessionTTLSeconds = sessionTTLSeconds
        self.reason = reason
        self.preferRemote = preferRemote
        self.allowInsecureLoopback = allowInsecureLoopback
        self.dryRun = dryRun
        self.jsonOutput = jsonOutput
        self.standaloneLocal = standaloneLocal
    }
}

public struct WebRequestCommand: Equatable, Sendable {
    public let sessionKey: String
    public let domain: String
    public let method: String
    public let url: String
    public let formFields: [WebFormField]
    public let formFileFields: [WebFormFileField]
    public let headers: [WebFormField]
    public let rawBody: String?
    public let rawBodyFile: String?
    public let reason: String?
    public let preferRemote: Bool
    public let allowInsecureLoopback: Bool
    public let dryRun: Bool
    public let jsonOutput: Bool
    public let standaloneLocal: Bool

    public init(
        sessionKey: String,
        domain: String,
        method: String = "GET",
        url: String,
        formFields: [WebFormField] = [],
        formFileFields: [WebFormFileField] = [],
        headers: [WebFormField] = [],
        rawBody: String? = nil,
        rawBodyFile: String? = nil,
        reason: String? = nil,
        preferRemote: Bool = false,
        allowInsecureLoopback: Bool = false,
        dryRun: Bool = false,
        jsonOutput: Bool = false,
        standaloneLocal: Bool = false
    ) {
        self.sessionKey = sessionKey
        self.domain = domain
        self.method = method
        self.url = url
        self.formFields = formFields
        self.formFileFields = formFileFields
        self.headers = headers
        self.rawBody = rawBody
        self.rawBodyFile = rawBodyFile
        self.reason = reason
        self.preferRemote = preferRemote
        self.allowInsecureLoopback = allowInsecureLoopback
        self.dryRun = dryRun
        self.jsonOutput = jsonOutput
        self.standaloneLocal = standaloneLocal
    }
}

public enum LeaseSubcommand: Equatable, Sendable {
    case issue(
        keys: [String],
        actions: [CapabilityActionKind],
        maxUses: Int,
        ttlSeconds: Int,
        maxDepth: Int,
        recipientDigest: String?,
        reason: String?,
        preferRemote: Bool,
        permanent: Bool,
        jsonOutput: Bool
    )
    case list(jsonOutput: Bool)
    case delegate(
        parentLeaseID: UUID,
        keys: [String],
        actions: [CapabilityActionKind],
        uses: Int,
        ttlSeconds: Int?,
        toHolderDigest: String?,
        jsonOutput: Bool
    )
    case revoke(leaseID: UUID, jsonOutput: Bool)
    case exec(
        leaseID: UUID,
        envBindings: [EnvSecretBinding],
        fdBindings: [FDSecretBinding],
        stdinKey: String?,
        command: String,
        arguments: [String],
        jsonOutput: Bool
    )
    case http(
        leaseID: UUID,
        keyName: String,
        domain: String,
        method: String,
        url: String,
        headerName: String?,
        bearer: Bool,
        body: String?,
        allowInsecureLoopback: Bool,
        jsonOutput: Bool
    )
}

public enum DropSubcommand: Equatable, Sendable {
    case create(
        keyName: String,
        mode: SealedDropMode,
        recipientPublicKeyBase64: String?,
        recipientHint: String?,
        ttlSeconds: Int,
        reason: String?,
        preferRemote: Bool,
        jsonOutput: Bool
    )
}

public enum BridgeSubcommand: Equatable, Sendable {
    case list(jsonOutput: Bool)
    case enroll(vaultKeyName: String, service: String, account: String, itemClass: String, jsonOutput: Bool)
    case remove(vaultKeyName: String, jsonOutput: Bool)
    case syncDrift(jsonOutput: Bool)
}

public enum GateSubcommand: Equatable, Sendable {
    case list(jsonOutput: Bool)
    case request(
        action: HostGateAction,
        reason: String?,
        preferRemote: Bool,
        timeoutSeconds: Int,
        adminKeyName: String?,
        jsonOutput: Bool
    )
}

public enum RemoteSubcommand: Equatable, Sendable {
    /// `host` is bare (no port, no brackets). `port == nil` means "default 5900" at execution time.
    case probe(host: String, port: UInt16?, timeoutSeconds: Int?, jsonOutput: Bool)
    case hostsList(jsonOutput: Bool)
    case hostsAdd(
        name: String,
        host: String,
        port: UInt16?,
        authKind: RemoteAuthKind,
        username: String?,
        trust: RemoteTrustRequirement,
        allowNonTailscale: Bool,
        vaultKeyName: String?,
        jsonOutput: Bool
    )
    case hostsRemove(selector: String, jsonOutput: Bool)
    case status(jsonOutput: Bool)
}

public enum CLICommand: Equatable, Sendable {
    case importClipboard(
        keyName: String,
        prefix: String?,
        keepClipboard: Bool,
        ttlSeconds: Int?,
        oneTime: Bool,
        domain: String? = nil,
        username: String? = nil
    )
    case set(
        keyName: String,
        useGUI: Bool,
        ttlSeconds: Int?,
        oneTime: Bool,
        domain: String? = nil,
        username: String? = nil
    )
    case request(
        keyName: String,
        reason: String?,
        useGUI: Bool,
        ttlSeconds: Int?,
        oneTime: Bool,
        domain: String? = nil,
        username: String? = nil
    )
    case requestRemote(
        keyName: String,
        reason: String?,
        ttlSeconds: Int?,
        oneTime: Bool,
        jsonOutput: Bool,
        domain: String? = nil,
        username: String? = nil
    )
    case remoteRequest(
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
    )
    case auth(AuthAction)
    case run(
        envBindings: [EnvSecretBinding],
        fdBindings: [FDSecretBinding],
        stdinKey: String?,
        command: String,
        arguments: [String]
    )
    case runRemote(
        envBindings: [EnvSecretBinding],
        fdBindings: [FDSecretBinding],
        stdinKey: String?,
        command: String,
        arguments: [String],
        jsonOutput: Bool
    )
    case runStandaloneLocal(
        envBindings: [EnvSecretBinding],
        fdBindings: [FDSecretBinding],
        stdinKey: String?,
        command: String,
        arguments: [String],
        preferRemote: Bool,
        jsonOutput: Bool
    )
    case mcp
    case lease(LeaseSubcommand)
    case gate(GateSubcommand)
    case drop(DropSubcommand)
    case bridge(BridgeSubcommand)
    case remote(RemoteSubcommand)
    case webLogin(WebLoginCommand)
    case webRequest(WebRequestCommand)
    case status(keyName: String)
    case statusJSON(keyName: String)
    case list
    case listJSON
    case delete(keyName: String)
    case doctor(jsonOutput: Bool)
    case migrate(deleteLegacy: Bool, jsonOutput: Bool)
    case agentGuide(jsonOutput: Bool)
    case help
}

public enum CLIParseError: Error, Equatable, CustomStringConvertible {
    case missingSubcommand
    case unknownSubcommand(String)
    case missingKeyName(subcommand: String)
    case invalidKeyName(String)
    case unexpectedArgument(String)
    case secretPassedAsArgument
    case stdinInputBlocked
    case missingOptionValue(String)
    case unknownOption(String)
    case invalidTTL(String)
    case invalidTimeout(String)
    case invalidPort(String)
    case invalidTunnelMode(String)
    case missingSecretForEnv(String)
    case duplicateStdinSecret
    case missingKeysForRun
    case missingCommandSeparator
    case missingCommandAfterSeparator
    case missingRequiredOption(String, subcommand: String)
    case invalidDomain(String)
    case invalidHTTPMethod(String)
    case invalidKeyValuePair(option: String, value: String)
    case conflictingOptions(String, String)
    case invalidGateAction(String)
    case invalidRemoteAuth(String)
    case invalidRemoteTrust(String)
    case invalidRemoteEndpoint(String)
    case remoteTrustMismatch(auth: String, required: String)

    public var exitCode: Int32 { 2 }

    public var description: String {
        switch self {
        case .missingSubcommand:
            return "Missing subcommand. Run 'kc-secret --help' for usage."
        case let .unknownSubcommand(sub):
            return "Unknown subcommand '\(sub)'. Run 'kc-secret --help' for usage."
        case let .missingKeyName(subcommand):
            return "Missing <KEY_NAME> for '\(subcommand)'."
        case let .invalidKeyName(name):
            return "Invalid key or env name '\(name)'. Names must match ^[A-Za-z_][A-Za-z0-9_]*$."
        case let .unexpectedArgument(arg):
            return "Unexpected argument '\(arg)'."
        case .secretPassedAsArgument:
            return "Secrets cannot be passed as CLI arguments. Use an interactive TTY or '--gui'."
        case .stdinInputBlocked:
            return "Piped '--stdin' secret input is blocked to prevent agent bypass. Use an interactive TTY or '--gui'."
        case let .missingOptionValue(option):
            return "Option '\(option)' requires a value."
        case let .unknownOption(option):
            return "Unknown option '\(option)'."
        case let .invalidTTL(raw):
            return "Invalid --ttl value '\(raw)'. Expected a positive integer number of seconds."
        case let .invalidTimeout(raw):
            return "Invalid --timeout value '\(raw)'. Expected a positive integer number of seconds."
        case let .invalidPort(raw):
            return "Invalid --port value '\(raw)'. Expected an integer between 0 and 65535."
        case let .invalidTunnelMode(raw):
            return "Invalid --tunnel value '\(raw)'. Expected one of: none, cloudflared, tailscale."
        case let .missingSecretForEnv(envVar):
            return "Option '--env \(envVar)' requires a preceding '--secret <KEY>' or '--env <VAR>=<KEY>' syntax."
        case .duplicateStdinSecret:
            return "Only one '--stdin-secret' / '--stdin-key' may be specified per run."
        case .missingKeysForRun:
            return "At least one secret must be specified with -k/--key/--keys, --secret/--env, --fd, or --stdin-secret."
        case .missingCommandSeparator:
            return "Missing '--' separator before command."
        case .missingCommandAfterSeparator:
            return "Missing <COMMAND> after '--'."
        case let .missingRequiredOption(option, subcommand):
            return "Missing required option '\(option)' for '\(subcommand)'."
        case let .invalidDomain(raw):
            return "Invalid --domain value '\(raw)'. Expected a bare hostname such as 'news.hada.io'."
        case let .invalidHTTPMethod(raw):
            return "Invalid --method value '\(raw)'. Expected one of: GET, POST, PUT, PATCH, DELETE, HEAD."
        case let .invalidKeyValuePair(option, value):
            return "Invalid '\(option)' value '\(value)'. Expected 'KEY=VALUE' format."
        case let .conflictingOptions(lhs, rhs):
            return "Options '\(lhs)' and '\(rhs)' cannot be used together."
        case let .invalidGateAction(raw):
            return "Invalid --action value '\(raw)'. Expected one of: xcode-mcp-approve, xcode-mcp-allow-folder."
        case let .invalidRemoteAuth(raw):
            return "Invalid --auth value '\(raw)'. Expected one of: ard, vnc, none."
        case let .invalidRemoteTrust(raw):
            return "Invalid --trust value '\(raw)'. Expected one of: strict_ard, allow_legacy_vnc, allow_unauthenticated."
        case let .invalidRemoteEndpoint(raw):
            return "Invalid remote endpoint '\(raw)'. Expected <host>, <host>:<port>, or [<ipv6>]:<port>."
        case let .remoteTrustMismatch(auth, required):
            return "--auth \(auth) requires an explicit '--trust \(required)'; the default strict_ard trust refuses it (fail closed)."
        }
    }
}

public enum CLIParser {
    public static let usageText = """
    kc-secret / remote-sudo - macOS Keychain secret handoff CLI (local & remote out-of-band)
    (`remote-sudo` is the RemoteSudo binary; `kc-secret` stays fully compatible and exposes the same commands.)

    USAGE:
      kc-secret auth init [--label <LABEL>] [--force]
      kc-secret auth status
      kc-secret auth reset
      kc-secret request <KEY_NAME> [--reason <TEXT>] [--gui] [--domain <HOST>] [--username <USER>] [--ttl <SEC>] [--once]
      kc-secret remote-request <KEY_NAME> [--reason <TEXT>] [--domain <HOST>] [--username <USER>] [--ttl <SEC>] [--once] [--timeout <SEC>] [--port <PORT>] [--public-url <HTTPS_URL>] [--tunnel none|cloudflared|tailscale] [--json]
      kc-secret set <KEY_NAME> [--gui] [--domain <HOST>] [--username <USER>] [--ttl <SEC>] [--once]
      kc-secret import-clipboard <KEY_NAME> [--prefix <PREFIX>] [--keep-clipboard] [--domain <HOST>] [--username <USER>] [--ttl <SEC>] [--once]
      kc-secret run [DELIVERY OPTIONS]... [--standalone-local] -- <COMMAND> [ARGS...]
      kc-secret lease issue --keys <K1,K2> (--exec <PATH>... | --http-domain <HOST>...) [--allow-shell] ([--uses <N>] [--ttl <SEC>] | --permanent) [--max-depth <N>] [--reason <TEXT>] [--json]
      kc-secret lease list [--json]
      kc-secret lease delegate <PARENT_UUID> --keys <K1,...> (--exec <PATH>... | --http-domain <HOST>...) [--uses <N>] [--ttl <SEC>] [--to <DIGEST>] [--json]
      kc-secret lease revoke <UUID> [--json]
      kc-secret lease exec <UUID> [DELIVERY OPTIONS]... -- <COMMAND> [ARGS...]
      kc-secret lease http <UUID> --key <KEY> --domain <HOST> --url <URL> [--method <METHOD>] [--header-name <H>] [--raw-header] [--body <DATA>] [--json]
      kc-secret gate list [--json]
      kc-secret gate request --action <xcode-mcp-approve|xcode-mcp-allow-folder> [--path <DIR>] [--timeframe always|24h] [--reason <TEXT>] [--remote] [--timeout <SEC>] [--admin-key <KEY>] [--json]
      kc-secret drop create <KEY_NAME> [--mode link|peer] [--recipient-key <B64>] [--hint <TEXT>] [--ttl <SEC>] [--reason <TEXT>] [--json]
      kc-secret bridge (list | enroll --key <VAULT_KEY> --service <SVC> --account <ACCT> [--class genp|inet] | remove --key <VAULT_KEY> | sync-drift) [--json]
      kc-secret mcp
      kc-secret remote probe <HOST>[:PORT] [--port <PORT>] [--timeout <SEC>] [--json]
      kc-secret remote hosts list [--json]
      kc-secret remote hosts add --name <NAME> --host <HOST> [--port <PORT>] [--auth ard|vnc|none] [--username <USER>] [--trust strict_ard|allow_legacy_vnc|allow_unauthenticated] [--allow-non-tailscale] [--vault-key <KEY>] [--json]
      kc-secret remote hosts remove <NAME|HOST|ID> [--json]
      kc-secret remote status [--json]
      kc-secret web-login --domain <HOST> --key <KEY> --login-url <URL> --session <SESSION_KEY> [--user-field <F>] [--pass-field <F>] [--username <U>] [--extra <K=V>]... [--ttl <SEC>] [--remote] [--standalone-local] [--reason <TEXT>] [--dry-run] [--json]
      kc-secret web-request --session <SESSION_KEY> --domain <HOST> --url <URL> [--method <METHOD>] [--form <K=V>]... [--form-file <K=PATH>]... [--header <K:V>]... [--remote] [--standalone-local] [--reason <TEXT>] [--dry-run] [--json]
      kc-secret status <KEY_NAME> [--json]
      kc-secret list [--json]
      kc-secret delete <KEY_NAME>
      kc-secret doctor [--json]
      kc-secret migrate [--delete-legacy] [--json]
      kc-secret agent-guide [--json]
      kc-secret --help | -h

    SUBCOMMANDS:
      auth              [Deprecated in v2] Configure or inspect legacy TOTP verification (TTY-only init).
      request           Prompt the human owner locally (interactive no-echo TTY or --gui native dialog).
      remote-request    Start a loopback one-time verified web handoff for remote/mobile browsers.
      set               Store a secret from interactive no-echo TTY or --gui native dialog (non-TTY piped stdin is blocked).
      import-clipboard  Read secret from macOS clipboard, store in Keychain/Vault, and clear clipboard.
      run               Inject secrets via env/FD/stdin into a child process with real-time [REDACTED] output filtering.
      remote            RemoteSudo RFB hosts: credential-free probe, zero-plaintext host registry, status. Passwords are never accepted as arguments.
      web-login         Perform domain-bound HTTPS login in memory and store encrypted session cookies in the Vault.
      web-request       Send an authenticated HTTPS request to a bound domain using an encrypted Vault session.
      status            Show masked preview, byte length, policy, and modification timestamp for a key.
      list              List stored key names and metadata (never reads secret data).
      delete            Delete a stored key.
      doctor            Check Vault/Keychain health, Touch ID/system auth, v0.1 migration status, and remote unlock readiness.
      migrate           Migrate v0.1 legacy Keychain items into the v2 encrypted Vault.

    RUN DELIVERY OPTIONS:
      -k, --key <KEY>              Inject Keychain <KEY> as env var <KEY>.
      --keys <K1,K2>               Inject multiple comma-separated Keychain keys as env vars.
      --secret <KEY> [--env <VAR>] Inject Keychain <KEY> as env var <VAR> (defaults to <KEY>).
      --env <VAR>=<KEY>            Inject Keychain <KEY> as env var <VAR>.
      --fd <KEY>                   Inject <KEY> via an anonymous read-only pipe FD (env var KC_SECRET_FD_<KEY>).
      --fd <VAR>=<KEY>             Inject <KEY> via an anonymous read-only pipe FD (env var <VAR>).
      --stdin-secret <KEY>         Write <KEY> to the child process stdin pipe (alias: --stdin-key).

    KEY & ENV NAMES:
      Must match ^[A-Za-z_][A-Za-z0-9_]*$ (exit code 2 if invalid).
    """

    /// Parses command-line arguments (excluding `argv[0]`).
    public static func parse(_ args: [String]) throws -> CLICommand {
        guard let subcommand = args.first else {
            throw CLIParseError.missingSubcommand
        }

        let rest = Array(args.dropFirst())

        switch subcommand {
        case "--help", "-h", "help":
            return .help
        case "auth":
            return try parseAuth(rest)
        case "import-clipboard":
            return try parseImportClipboard(rest)
        case "set":
            return try parseSet(rest)
        case "request":
            return try parseRequest(rest)
        case "remote-request":
            return try parseRemoteRequest(rest)
        case "run":
            return try parseRun(rest)
        case "mcp":
            return .mcp
        case "lease":
            return try parseLease(rest)
        case "gate":
            return try parseGate(rest)
        case "drop":
            return try parseDrop(rest)
        case "bridge":
            return try parseBridge(rest)
        case "remote":
            return try parseRemote(rest)
        case "web-login":
            return try parseWebLogin(rest)
        case "web-request":
            return try parseWebRequest(rest)
        case "status":
            return try parseStatus(rest)
        case "list":
            return try parseList(rest)
        case "delete":
            return try parseSingleKeyCommand(rest, subcommand: "delete").map { .delete(keyName: $0) } ?? .help
        case "doctor":
            return try parseDoctor(rest)
        case "migrate":
            return try parseMigrate(rest)
        case "agent-guide":
            return try parseAgentGuide(rest)
        default:
            throw CLIParseError.unknownSubcommand(subcommand)
        }
    }

    private static func parseAuth(_ args: [String]) throws -> CLICommand {
        guard let action = args.first else {
            throw CLIParseError.missingSubcommand
        }
        let rest = Array(args.dropFirst())
        switch action {
        case "--help", "-h":
            return .help
        case "status":
            for arg in rest {
                if arg == "--help" || arg == "-h" { return .help }
                if arg.hasPrefix("-") { throw CLIParseError.unknownOption(arg) }
                throw CLIParseError.unexpectedArgument(arg)
            }
            return .auth(.status)
        case "reset":
            for arg in rest {
                if arg == "--help" || arg == "-h" { return .help }
                if arg.hasPrefix("-") { throw CLIParseError.unknownOption(arg) }
                throw CLIParseError.unexpectedArgument(arg)
            }
            return .auth(.reset)
        case "init":
            var label: String?
            var force = false
            var index = 0
            while index < rest.count {
                let arg = rest[index]
                switch arg {
                case "--help", "-h":
                    return .help
                case "--force":
                    force = true
                    index += 1
                case "--label":
                    guard index + 1 < rest.count else {
                        throw CLIParseError.missingOptionValue("--label")
                    }
                    label = rest[index + 1]
                    index += 2
                default:
                    if arg.hasPrefix("--label=") {
                        label = String(arg.dropFirst("--label=".count))
                        index += 1
                    } else if arg.hasPrefix("-") {
                        throw CLIParseError.unknownOption(arg)
                    } else {
                        throw CLIParseError.unexpectedArgument(arg)
                    }
                }
            }
            return .auth(.initTOTP(label: label, force: force))
        default:
            throw CLIParseError.unknownSubcommand("auth \(action)")
        }
    }

    private static func parseRemoteRequest(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var reason: String?
        var domain: String?
        var username: String?
        var ttlSeconds: Int?
        var oneTime = false
        var timeoutSeconds = 300
        var port: UInt16 = 0
        var publicURL: String?
        var tunnelMode: RemoteTunnelMode = .none
        var jsonOutput = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--once":
                oneTime = true
                index += 1
            case "--json":
                jsonOutput = true
                index += 1
            case "--reason":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--reason") }
                reason = args[index + 1]
                index += 2
            case "--domain":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--domain") }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--username":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--username") }
                username = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--ttl") }
                ttlSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            case "--timeout":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--timeout") }
                timeoutSeconds = try parsePositiveTimeout(args[index + 1])
                index += 2
            case "--port":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--port") }
                port = try parsePort(args[index + 1])
                index += 2
            case "--public-url":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--public-url") }
                publicURL = args[index + 1]
                index += 2
            case "--tunnel":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--tunnel") }
                tunnelMode = try parseTunnelMode(args[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--reason=") {
                    reason = String(arg.dropFirst("--reason=".count))
                    index += 1
                } else if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
                    index += 1
                } else if arg.hasPrefix("--ttl=") {
                    ttlSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("--timeout=") {
                    timeoutSeconds = try parsePositiveTimeout(String(arg.dropFirst("--timeout=".count)))
                    index += 1
                } else if arg.hasPrefix("--port=") {
                    port = try parsePort(String(arg.dropFirst("--port=".count)))
                    index += 1
                } else if arg.hasPrefix("--public-url=") {
                    publicURL = String(arg.dropFirst("--public-url=".count))
                    index += 1
                } else if arg.hasPrefix("--tunnel=") {
                    tunnelMode = try parseTunnelMode(String(arg.dropFirst("--tunnel=".count)))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                    index += 1
                } else {
                    throw CLIParseError.secretPassedAsArgument
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: "remote-request")
        }
        try validateKey(resolvedKey)
        return .remoteRequest(
            keyName: resolvedKey,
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
    }

    private static func parseImportClipboard(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var prefix: String?
        var domain: String?
        var username: String?
        var keepClipboard = false
        var ttlSeconds: Int?
        var oneTime = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--keep-clipboard":
                keepClipboard = true
                index += 1
            case "--once":
                oneTime = true
                index += 1
            case "--prefix":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--prefix")
                }
                prefix = args[index + 1]
                index += 2
            case "--domain":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--domain")
                }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--username":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--username")
                }
                username = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--ttl")
                }
                ttlSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--prefix=") {
                    prefix = String(arg.dropFirst("--prefix=".count))
                    index += 1
                } else if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
                    index += 1
                } else if arg.hasPrefix("--ttl=") {
                    ttlSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                    index += 1
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: "import-clipboard")
        }
        try validateKey(resolvedKey)
        return .importClipboard(
            keyName: resolvedKey,
            prefix: prefix,
            keepClipboard: keepClipboard,
            ttlSeconds: ttlSeconds,
            oneTime: oneTime,
            domain: domain,
            username: username
        )
    }

    private static func parseSet(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var useGUI = false
        var domain: String?
        var username: String?
        var ttlSeconds: Int?
        var oneTime = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--stdin":
                throw CLIParseError.stdinInputBlocked
            case "--gui":
                useGUI = true
                index += 1
            case "--once":
                oneTime = true
                index += 1
            case "--domain":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--domain")
                }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--username":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--username")
                }
                username = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--ttl")
                }
                ttlSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
                    index += 1
                } else if arg.hasPrefix("--ttl=") {
                    ttlSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                    index += 1
                } else {
                    throw CLIParseError.secretPassedAsArgument
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: "set")
        }
        try validateKey(resolvedKey)
        return .set(
            keyName: resolvedKey,
            useGUI: useGUI,
            ttlSeconds: ttlSeconds,
            oneTime: oneTime,
            domain: domain,
            username: username
        )
    }

    private static func parseRequest(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var reason: String?
        var domain: String?
        var username: String?
        var useGUI = false
        var useRemote = false
        var jsonOutput = false
        var ttlSeconds: Int?
        var oneTime = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--stdin":
                throw CLIParseError.stdinInputBlocked
            case "--gui":
                useGUI = true
                index += 1
            case "--remote":
                useRemote = true
                index += 1
            case "--json":
                jsonOutput = true
                index += 1
            case "--once":
                oneTime = true
                index += 1
            case "--reason":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--reason")
                }
                reason = args[index + 1]
                index += 2
            case "--domain":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--domain")
                }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--username":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--username")
                }
                username = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else {
                    throw CLIParseError.missingOptionValue("--ttl")
                }
                ttlSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--reason=") {
                    reason = String(arg.dropFirst("--reason=".count))
                    index += 1
                } else if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
                    index += 1
                } else if arg.hasPrefix("--ttl=") {
                    ttlSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                    index += 1
                } else {
                    throw CLIParseError.secretPassedAsArgument
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: "request")
        }
        try validateKey(resolvedKey)
        if useRemote {
            return .requestRemote(
                keyName: resolvedKey,
                reason: reason,
                ttlSeconds: ttlSeconds,
                oneTime: oneTime,
                jsonOutput: jsonOutput,
                domain: domain,
                username: username
            )
        }
        return .request(
            keyName: resolvedKey,
            reason: reason,
            useGUI: useGUI,
            ttlSeconds: ttlSeconds,
            oneTime: oneTime,
            domain: domain,
            username: username
        )
    }

    private static func parseRun(_ args: [String]) throws -> CLICommand {
        guard let separatorIndex = args.firstIndex(of: "--") else {
            if args.contains("--help") || args.contains("-h") {
                return .help
            }
            throw CLIParseError.missingCommandSeparator
        }

        let optionArgs = Array(args[..<separatorIndex])
        let commandArgs = Array(args[(separatorIndex + 1)...])

        var envBindings: [EnvSecretBinding] = []
        var seenEnvVars = Set<String>()
        var fdBindings: [FDSecretBinding] = []
        var seenFDEnvVars = Set<String>()
        var stdinKey: String?
        var pendingSecretKey: String?
        var useRemote = false
        var standaloneLocal = false
        var jsonOutput = false

        func appendEnvBinding(envVar: String, keyName: String) throws {
            try validateKey(envVar)
            try validateKey(keyName)
            if seenEnvVars.insert(envVar).inserted {
                envBindings.append(EnvSecretBinding(envVar: envVar, keyName: keyName))
            } else if let idx = envBindings.firstIndex(where: { $0.envVar == envVar }) {
                envBindings[idx] = EnvSecretBinding(envVar: envVar, keyName: keyName)
            }
        }

        func flushPendingSecret() throws {
            if let key = pendingSecretKey {
                try appendEnvBinding(envVar: key, keyName: key)
                pendingSecretKey = nil
            }
        }

        func appendFDBinding(_ spec: String) throws {
            let envVar: String
            let keyName: String
            if let eqIdx = spec.firstIndex(of: "=") {
                envVar = String(spec[..<eqIdx])
                keyName = String(spec[spec.index(after: eqIdx)...])
            } else {
                keyName = spec
                envVar = "KC_SECRET_FD_\(spec)"
            }
            try validateKey(envVar)
            try validateKey(keyName)
            if seenFDEnvVars.insert(envVar).inserted {
                fdBindings.append(FDSecretBinding(envVar: envVar, keyName: keyName))
            } else if let idx = fdBindings.firstIndex(where: { $0.envVar == envVar }) {
                fdBindings[idx] = FDSecretBinding(envVar: envVar, keyName: keyName)
            }
        }

        func parseEnvSpec(_ spec: String) throws {
            if let eqIdx = spec.firstIndex(of: "=") {
                try flushPendingSecret()
                let envVar = String(spec[..<eqIdx])
                let keyName = String(spec[spec.index(after: eqIdx)...])
                try appendEnvBinding(envVar: envVar, keyName: keyName)
            } else if let key = pendingSecretKey {
                try appendEnvBinding(envVar: spec, keyName: key)
                pendingSecretKey = nil
            } else {
                throw CLIParseError.missingSecretForEnv(spec)
            }
        }

        func setStdinSecret(_ rawKey: String) throws {
            try flushPendingSecret()
            guard stdinKey == nil else {
                throw CLIParseError.duplicateStdinSecret
            }
            try validateKey(rawKey)
            stdinKey = rawKey
        }

        var index = 0
        while index < optionArgs.count {
            let arg = optionArgs[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--remote":
                useRemote = true
                index += 1
            case "--standalone-local":
                standaloneLocal = true
                index += 1
            case "--json":
                jsonOutput = true
                index += 1
            case "-k", "--key":
                try flushPendingSecret()
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                let key = optionArgs[index + 1]
                try appendEnvBinding(envVar: key, keyName: key)
                index += 2
            case "--keys":
                try flushPendingSecret()
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                let splitKeys = optionArgs[index + 1].split(
                    separator: ",",
                    omittingEmptySubsequences: false
                ).map(String.init)
                for key in splitKeys {
                    try appendEnvBinding(envVar: key, keyName: key)
                }
                index += 2
            case "--secret":
                try flushPendingSecret()
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                let key = optionArgs[index + 1]
                try validateKey(key)
                pendingSecretKey = key
                index += 2
            case "--env":
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                try parseEnvSpec(optionArgs[index + 1])
                index += 2
            case "--fd":
                try flushPendingSecret()
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                try appendFDBinding(optionArgs[index + 1])
                index += 2
            case "--stdin-secret", "--stdin-key":
                guard index + 1 < optionArgs.count else {
                    throw CLIParseError.missingOptionValue(arg)
                }
                try setStdinSecret(optionArgs[index + 1])
                index += 2
            default:
                if arg.hasPrefix("--key=") {
                    try flushPendingSecret()
                    let key = String(arg.dropFirst("--key=".count))
                    try appendEnvBinding(envVar: key, keyName: key)
                    index += 1
                } else if arg.hasPrefix("--keys=") {
                    try flushPendingSecret()
                    let raw = String(arg.dropFirst("--keys=".count))
                    let splitKeys = raw.split(
                        separator: ",",
                        omittingEmptySubsequences: false
                    ).map(String.init)
                    for key in splitKeys {
                        try appendEnvBinding(envVar: key, keyName: key)
                    }
                    index += 1
                } else if arg.hasPrefix("--secret=") {
                    try flushPendingSecret()
                    let key = String(arg.dropFirst("--secret=".count))
                    try validateKey(key)
                    pendingSecretKey = key
                    index += 1
                } else if arg.hasPrefix("--env=") {
                    try parseEnvSpec(String(arg.dropFirst("--env=".count)))
                    index += 1
                } else if arg.hasPrefix("--fd=") {
                    try flushPendingSecret()
                    try appendFDBinding(String(arg.dropFirst("--fd=".count)))
                    index += 1
                } else if arg.hasPrefix("--stdin-secret=") {
                    try setStdinSecret(String(arg.dropFirst("--stdin-secret=".count)))
                    index += 1
                } else if arg.hasPrefix("--stdin-key=") {
                    try setStdinSecret(String(arg.dropFirst("--stdin-key=".count)))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        try flushPendingSecret()

        guard !envBindings.isEmpty || !fdBindings.isEmpty || stdinKey != nil else {
            throw CLIParseError.missingKeysForRun
        }
        guard let command = commandArgs.first, !command.isEmpty else {
            throw CLIParseError.missingCommandAfterSeparator
        }
        let forwardedArgs = Array(commandArgs.dropFirst())
        if standaloneLocal {
            return .runStandaloneLocal(
                envBindings: envBindings,
                fdBindings: fdBindings,
                stdinKey: stdinKey,
                command: command,
                arguments: forwardedArgs,
                preferRemote: useRemote,
                jsonOutput: jsonOutput
            )
        }
        if useRemote {
            return .runRemote(
                envBindings: envBindings,
                fdBindings: fdBindings,
                stdinKey: stdinKey,
                command: command,
                arguments: forwardedArgs,
                jsonOutput: jsonOutput
            )
        }
        return .run(
            envBindings: envBindings,
            fdBindings: fdBindings,
            stdinKey: stdinKey,
            command: command,
            arguments: forwardedArgs
        )
    }

    private static func parseSingleKeyCommand(_ args: [String], subcommand: String) throws -> String? {
        var keyName: String?
        for arg in args {
            switch arg {
            case "--help", "-h":
                return nil
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: subcommand)
        }
        try validateKey(resolvedKey)
        return resolvedKey
    }

    private static func parseStatus(_ args: [String]) throws -> CLICommand {
        var keyName: String?
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--json":
                jsonOutput = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }
        guard let resolvedKey = keyName else {
            throw CLIParseError.missingKeyName(subcommand: "status")
        }
        try validateKey(resolvedKey)
        return jsonOutput ? .statusJSON(keyName: resolvedKey) : .status(keyName: resolvedKey)
    }

    private static func parseList(_ args: [String]) throws -> CLICommand {
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--json":
                jsonOutput = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                }
                throw CLIParseError.unexpectedArgument(arg)
            }
        }
        return jsonOutput ? .listJSON : .list
    }

    private static func parseDoctor(_ args: [String]) throws -> CLICommand {
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--json":
                jsonOutput = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                }
                throw CLIParseError.unexpectedArgument(arg)
            }
        }
        return .doctor(jsonOutput: jsonOutput)
    }

    private static func parseMigrate(_ args: [String]) throws -> CLICommand {
        var deleteLegacy = false
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--delete-legacy":
                deleteLegacy = true
            case "--json":
                jsonOutput = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                }
                throw CLIParseError.unexpectedArgument(arg)
            }
        }
        return .migrate(deleteLegacy: deleteLegacy, jsonOutput: jsonOutput)
    }

    // MARK: remote (RemoteSudo)

    /// Splits `<host>`, `<host>:<port>`, `[<ipv6>]`, `[<ipv6>]:<port>` or a bare IPv6 literal.
    public static func parseRemoteEndpoint(_ raw: String) throws -> (host: String, port: UInt16?) {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { throw CLIParseError.invalidRemoteEndpoint(raw) }
        func port(_ value: Substring) throws -> UInt16 {
            guard let parsed = UInt16(value), parsed != 0 else { throw CLIParseError.invalidPort(String(value)) }
            return parsed
        }
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]") else { throw CLIParseError.invalidRemoteEndpoint(raw) }
            let host = String(text[text.index(after: text.startIndex)..<close])
            guard !host.isEmpty else { throw CLIParseError.invalidRemoteEndpoint(raw) }
            let tail = text[text.index(after: close)...]
            if tail.isEmpty { return (host, nil) }
            guard tail.hasPrefix(":") else { throw CLIParseError.invalidRemoteEndpoint(raw) }
            return (host, try port(tail.dropFirst()))
        }
        let colons = text.filter { $0 == ":" }.count
        if colons == 0 { return (text, nil) }
        if colons == 1, let idx = text.firstIndex(of: ":") {
            let host = String(text[..<idx])
            guard !host.isEmpty else { throw CLIParseError.invalidRemoteEndpoint(raw) }
            return (host, try port(text[text.index(after: idx)...]))
        }
        return (text, nil) // bare IPv6 literal
    }

    private static func isRemotePasswordFlag(_ arg: String) -> Bool {
        let name = arg.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? arg
        return ["--password", "--passwd", "--pass", "--secret"].contains(name)
    }

    private static func parseRemote(_ args: [String]) throws -> CLICommand {
        guard let sub = args.first else { throw CLIParseError.missingSubcommand }
        if sub == "--help" || sub == "-h" { return .help }
        let rest = Array(args.dropFirst())
        switch sub {
        case "probe": return try parseRemoteProbe(rest)
        case "hosts": return try parseRemoteHosts(rest)
        case "status":
            var json = false
            for arg in rest {
                switch arg {
                case "--help", "-h": return .help
                case "--json": json = true
                default: throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            return .remote(.status(jsonOutput: json))
        default:
            throw CLIParseError.unknownSubcommand("remote \(sub)")
        }
    }

    private static func parseRemoteProbe(_ args: [String]) throws -> CLICommand {
        var endpoint: String?
        var explicitPort: UInt16?
        var timeout: Int?
        var json = false
        var idx = 0
        while idx < args.count {
            let arg = args[idx]
            if isRemotePasswordFlag(arg) { throw CLIParseError.secretPassedAsArgument }
            switch arg {
            case "--help", "-h": return .help
            case "--json": json = true; idx += 1
            case "--port":
                guard idx + 1 < args.count else { throw CLIParseError.missingOptionValue(arg) }
                guard let p = UInt16(args[idx + 1]), p != 0 else { throw CLIParseError.invalidPort(args[idx + 1]) }
                explicitPort = p; idx += 2
            case "--timeout":
                guard idx + 1 < args.count else { throw CLIParseError.missingOptionValue(arg) }
                timeout = try parsePositiveTimeout(args[idx + 1]); idx += 2
            default:
                if arg.hasPrefix("--port=") {
                    let raw = String(arg.dropFirst("--port=".count))
                    guard let p = UInt16(raw), p != 0 else { throw CLIParseError.invalidPort(raw) }
                    explicitPort = p
                } else if arg.hasPrefix("--timeout=") {
                    timeout = try parsePositiveTimeout(String(arg.dropFirst("--timeout=".count)))
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if endpoint == nil {
                    endpoint = arg
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
                idx += 1
            }
        }
        guard let endpoint else { throw CLIParseError.missingRequiredOption("<HOST>", subcommand: "remote probe") }
        let parsed = try parseRemoteEndpoint(endpoint)
        if let embedded = parsed.port, let explicitPort, embedded != explicitPort {
            throw CLIParseError.conflictingOptions("<HOST>:\(embedded)", "--port \(explicitPort)")
        }
        return .remote(.probe(host: parsed.host, port: explicitPort ?? parsed.port, timeoutSeconds: timeout, jsonOutput: json))
    }

    private static func parseRemoteHosts(_ args: [String]) throws -> CLICommand {
        guard let sub = args.first else { throw CLIParseError.missingSubcommand }
        if sub == "--help" || sub == "-h" { return .help }
        let rest = Array(args.dropFirst())
        switch sub {
        case "list":
            var json = false
            for arg in rest {
                switch arg {
                case "--help", "-h": return .help
                case "--json": json = true
                default: throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            return .remote(.hostsList(jsonOutput: json))
        case "remove":
            var selector: String?
            var json = false
            for arg in rest {
                switch arg {
                case "--help", "-h": return .help
                case "--json": json = true
                default:
                    if arg.hasPrefix("-") { throw CLIParseError.unknownOption(arg) }
                    guard selector == nil else { throw CLIParseError.unexpectedArgument(arg) }
                    selector = arg
                }
            }
            guard let selector else { throw CLIParseError.missingRequiredOption("<SELECTOR>", subcommand: "remote hosts remove") }
            return .remote(.hostsRemove(selector: selector, jsonOutput: json))
        case "add":
            return try parseRemoteHostsAdd(rest)
        default:
            throw CLIParseError.unknownSubcommand("remote hosts \(sub)")
        }
    }

    private static func parseRemoteHostsAdd(_ args: [String]) throws -> CLICommand {
        var name: String?
        var host: String?
        var port: UInt16?
        var authKind: RemoteAuthKind = .appleAccountARD
        var username: String?
        var trust: RemoteTrustRequirement?
        var allowNonTailscale = false
        var vaultKey: String?
        var json = false

        func value(_ index: Int, _ option: String) throws -> String {
            guard index + 1 < args.count else { throw CLIParseError.missingOptionValue(option) }
            return args[index + 1]
        }

        var idx = 0
        while idx < args.count {
            let arg = args[idx]
            if isRemotePasswordFlag(arg) { throw CLIParseError.secretPassedAsArgument }
            switch arg {
            case "--help", "-h": return .help
            case "--json": json = true; idx += 1
            case "--allow-non-tailscale": allowNonTailscale = true; idx += 1
            case "--name": name = try value(idx, arg); idx += 2
            case "--host": host = try value(idx, arg); idx += 2
            case "--username": username = try value(idx, arg); idx += 2
            case "--vault-key": vaultKey = try value(idx, arg); idx += 2
            case "--port":
                let raw = try value(idx, arg)
                guard let p = UInt16(raw), p != 0 else { throw CLIParseError.invalidPort(raw) }
                port = p; idx += 2
            case "--auth":
                let raw = try value(idx, arg)
                guard let kind = RemoteAuthKind(rawValue: raw.lowercased()) else { throw CLIParseError.invalidRemoteAuth(raw) }
                authKind = kind; idx += 2
            case "--trust":
                let raw = try value(idx, arg)
                guard let parsed = RemoteTrustRequirement(rawValue: raw.lowercased()) else { throw CLIParseError.invalidRemoteTrust(raw) }
                trust = parsed; idx += 2
            default:
                throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
            }
        }

        guard let name, !name.trimmingCharacters(in: .whitespaces).isEmpty else {
            throw CLIParseError.missingRequiredOption("--name", subcommand: "remote hosts add")
        }
        guard let host else { throw CLIParseError.missingRequiredOption("--host", subcommand: "remote hosts add") }
        let endpoint = try parseRemoteEndpoint(host)
        if let embedded = endpoint.port, let port, embedded != port {
            throw CLIParseError.conflictingOptions("--host \(host)", "--port \(port)")
        }
        if let vaultKey { try validateKey(vaultKey) }

        // Fail closed: weaker auth kinds require an explicit, matching trust requirement.
        let required: RemoteTrustRequirement? = switch authKind {
        case .appleAccountARD: nil
        case .vncPassword: .allowLegacyVNC
        case .none: .allowUnauthenticated
        }
        if let required {
            // `allow_unauthenticated` is a superset of `allow_legacy_vnc`.
            let satisfied = trust == required || (authKind == .vncPassword && trust == .allowUnauthenticated)
            if !satisfied {
                throw CLIParseError.remoteTrustMismatch(auth: authKind.rawValue, required: required.rawValue)
            }
        }
        return .remote(.hostsAdd(
            name: name,
            host: endpoint.host,
            port: port ?? endpoint.port,
            authKind: authKind,
            username: username,
            trust: trust ?? .strictAppleARD,
            allowNonTailscale: allowNonTailscale,
            vaultKeyName: vaultKey,
            jsonOutput: json
        ))
    }

    private static func parseAgentGuide(_ args: [String]) throws -> CLICommand {
        var jsonOutput = false
        for arg in args {
            switch arg {
            case "--help", "-h":
                return .help
            case "--json":
                jsonOutput = true
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                }
                throw CLIParseError.unexpectedArgument(arg)
            }
        }
        return .agentGuide(jsonOutput: jsonOutput)
    }

    private static func parseWebLogin(_ args: [String]) throws -> CLICommand {
        var domain: String?
        var keyName: String?
        var loginURL: String?
        var userField = "username"
        var passField = "password"
        var username: String?
        var extraFields: [WebFormField] = []
        var sessionKey: String?
        var sessionTTLSeconds: Int?
        var reason: String?
        var preferRemote = false
        var allowInsecureLoopback = false
        var dryRun = false
        var jsonOutput = false
        var standaloneLocal = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--remote":
                preferRemote = true
                index += 1
            case "--standalone-local":
                standaloneLocal = true
                index += 1
            case "--allow-insecure-loopback":
                allowInsecureLoopback = true
                index += 1
            case "--dry-run":
                dryRun = true
                index += 1
            case "--json":
                jsonOutput = true
                index += 1
            case "--domain":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--domain") }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "-k", "--key":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue(arg) }
                keyName = args[index + 1]
                index += 2
            case "--login-url":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--login-url") }
                loginURL = args[index + 1]
                index += 2
            case "--user-field":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--user-field") }
                userField = args[index + 1]
                index += 2
            case "--pass-field":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--pass-field") }
                passField = args[index + 1]
                index += 2
            case "--username":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--username") }
                username = args[index + 1]
                index += 2
            case "--extra":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--extra") }
                extraFields.append(try parseKeyValue(args[index + 1], option: "--extra"))
                index += 2
            case "--session":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--session") }
                sessionKey = args[index + 1]
                index += 2
            case "--ttl":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--ttl") }
                sessionTTLSeconds = try parsePositiveInt(args[index + 1])
                index += 2
            case "--reason":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--reason") }
                reason = args[index + 1]
                index += 2
            default:
                if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--key=") {
                    keyName = String(arg.dropFirst("--key=".count))
                    index += 1
                } else if arg.hasPrefix("--login-url=") {
                    loginURL = String(arg.dropFirst("--login-url=".count))
                    index += 1
                } else if arg.hasPrefix("--user-field=") {
                    userField = String(arg.dropFirst("--user-field=".count))
                    index += 1
                } else if arg.hasPrefix("--pass-field=") {
                    passField = String(arg.dropFirst("--pass-field=".count))
                    index += 1
                } else if arg.hasPrefix("--username=") {
                    username = String(arg.dropFirst("--username=".count))
                    index += 1
                } else if arg.hasPrefix("--extra=") {
                    extraFields.append(try parseKeyValue(String(arg.dropFirst("--extra=".count)), option: "--extra"))
                    index += 1
                } else if arg.hasPrefix("--session=") {
                    sessionKey = String(arg.dropFirst("--session=".count))
                    index += 1
                } else if arg.hasPrefix("--ttl=") {
                    sessionTTLSeconds = try parsePositiveInt(String(arg.dropFirst("--ttl=".count)))
                    index += 1
                } else if arg.hasPrefix("--reason=") {
                    reason = String(arg.dropFirst("--reason=".count))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        guard let resolvedDomain = domain else {
            throw CLIParseError.missingRequiredOption("--domain", subcommand: "web-login")
        }
        guard let resolvedKey = keyName else {
            throw CLIParseError.missingRequiredOption("--key", subcommand: "web-login")
        }
        guard let resolvedURL = loginURL else {
            throw CLIParseError.missingRequiredOption("--login-url", subcommand: "web-login")
        }
        guard let resolvedSession = sessionKey else {
            throw CLIParseError.missingRequiredOption("--session", subcommand: "web-login")
        }
        try validateKey(resolvedKey)
        try validateKey(resolvedSession)

        return .webLogin(WebLoginCommand(
            domain: resolvedDomain,
            keyName: resolvedKey,
            loginURL: resolvedURL,
            userField: userField,
            passField: passField,
            username: username,
            extraFields: extraFields,
            sessionKey: resolvedSession,
            sessionTTLSeconds: sessionTTLSeconds,
            reason: reason,
            preferRemote: preferRemote,
            allowInsecureLoopback: allowInsecureLoopback,
            dryRun: dryRun,
            jsonOutput: jsonOutput,
            standaloneLocal: standaloneLocal
        ))
    }

    private static func parseWebRequest(_ args: [String]) throws -> CLICommand {
        var sessionKey: String?
        var domain: String?
        var method = "GET"
        var url: String?
        var formFields: [WebFormField] = []
        var formFileFields: [WebFormFileField] = []
        var headers: [WebFormField] = []
        var rawBody: String?
        var rawBodyFile: String?
        var reason: String?
        var preferRemote = false
        var allowInsecureLoopback = false
        var dryRun = false
        var jsonOutput = false
        var standaloneLocal = false

        var index = 0
        while index < args.count {
            let arg = args[index]
            switch arg {
            case "--help", "-h":
                return .help
            case "--remote":
                preferRemote = true
                index += 1
            case "--standalone-local":
                standaloneLocal = true
                index += 1
            case "--allow-insecure-loopback":
                allowInsecureLoopback = true
                index += 1
            case "--dry-run":
                dryRun = true
                index += 1
            case "--json":
                jsonOutput = true
                index += 1
            case "--session":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--session") }
                sessionKey = args[index + 1]
                index += 2
            case "--domain":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--domain") }
                domain = try parseDomain(args[index + 1])
                index += 2
            case "--method", "-X":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue(arg) }
                method = try parseHTTPMethod(args[index + 1])
                index += 2
            case "--url":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--url") }
                url = args[index + 1]
                index += 2
            case "--form":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--form") }
                formFields.append(try parseKeyValue(args[index + 1], option: "--form"))
                index += 2
            case "--form-file":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--form-file") }
                let pair = try parseKeyValue(args[index + 1], option: "--form-file")
                formFileFields.append(WebFormFileField(name: pair.name, filePath: pair.value))
                index += 2
            case "--header", "-H":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue(arg) }
                headers.append(try parseHeader(args[index + 1], option: arg))
                index += 2
            case "--body":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--body") }
                rawBody = args[index + 1]
                index += 2
            case "--body-file":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--body-file") }
                rawBodyFile = args[index + 1]
                index += 2
            case "--reason":
                guard index + 1 < args.count else { throw CLIParseError.missingOptionValue("--reason") }
                reason = args[index + 1]
                index += 2
            default:
                if arg.hasPrefix("--session=") {
                    sessionKey = String(arg.dropFirst("--session=".count))
                    index += 1
                } else if arg.hasPrefix("--domain=") {
                    domain = try parseDomain(String(arg.dropFirst("--domain=".count)))
                    index += 1
                } else if arg.hasPrefix("--method=") {
                    method = try parseHTTPMethod(String(arg.dropFirst("--method=".count)))
                    index += 1
                } else if arg.hasPrefix("--url=") {
                    url = String(arg.dropFirst("--url=".count))
                    index += 1
                } else if arg.hasPrefix("--form=") {
                    formFields.append(try parseKeyValue(String(arg.dropFirst("--form=".count)), option: "--form"))
                    index += 1
                } else if arg.hasPrefix("--form-file=") {
                    let pair = try parseKeyValue(String(arg.dropFirst("--form-file=".count)), option: "--form-file")
                    formFileFields.append(WebFormFileField(name: pair.name, filePath: pair.value))
                    index += 1
                } else if arg.hasPrefix("--header=") {
                    headers.append(try parseHeader(String(arg.dropFirst("--header=".count)), option: "--header"))
                    index += 1
                } else if arg.hasPrefix("--body=") {
                    rawBody = String(arg.dropFirst("--body=".count))
                    index += 1
                } else if arg.hasPrefix("--body-file=") {
                    rawBodyFile = String(arg.dropFirst("--body-file=".count))
                    index += 1
                } else if arg.hasPrefix("--reason=") {
                    reason = String(arg.dropFirst("--reason=".count))
                    index += 1
                } else if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }

        guard let resolvedSession = sessionKey else {
            throw CLIParseError.missingRequiredOption("--session", subcommand: "web-request")
        }
        guard let resolvedDomain = domain else {
            throw CLIParseError.missingRequiredOption("--domain", subcommand: "web-request")
        }
        guard let resolvedURL = url else {
            throw CLIParseError.missingRequiredOption("--url", subcommand: "web-request")
        }
        try validateKey(resolvedSession)

        return .webRequest(WebRequestCommand(
            sessionKey: resolvedSession,
            domain: resolvedDomain,
            method: method,
            url: resolvedURL,
            formFields: formFields,
            formFileFields: formFileFields,
            headers: headers,
            rawBody: rawBody,
            rawBodyFile: rawBodyFile,
            reason: reason,
            preferRemote: preferRemote,
            allowInsecureLoopback: allowInsecureLoopback,
            dryRun: dryRun,
            jsonOutput: jsonOutput,
            standaloneLocal: standaloneLocal
        ))
    }

    private static func parseLease(_ args: [String]) throws -> CLICommand {
        guard let sub = args.first else { throw CLIParseError.missingSubcommand }
        if sub == "--help" || sub == "-h" { return .help }
        let rest = Array(args.dropFirst())

        switch sub {
        case "issue":
            var keys: [String] = []
            var execBins: [String] = []
            var allowShell = false
            var httpDomains: [String] = []
            var httpMethods: [String] = []
            var httpPaths: [String] = []
            var maxUses = 1
            var ttlSeconds = 300
            var usesSpecified = false
            var ttlSpecified = false
            var permanent = false
            var maxDepth = 0
            var recipientDigest: String?
            var reason: String?
            var preferRemote = false
            var jsonOutput = false
            var idx = 0
            while idx < rest.count {
                let arg = rest[idx]
                switch arg {
                case "--help", "-h": return .help
                case "--allow-shell": allowShell = true; idx += 1
                case "--permanent": permanent = true; idx += 1
                case "--remote": preferRemote = true; idx += 1
                case "--json": jsonOutput = true; idx += 1
                case "--keys":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    for k in rest[idx + 1].split(separator: ",").map(String.init) {
                        try validateKey(k)
                        keys.append(k)
                    }
                    idx += 2
                case "--exec":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    execBins.append(rest[idx + 1]); idx += 2
                case "--http-domain":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    httpDomains.append(try parseDomain(rest[idx + 1])); idx += 2
                case "--http-method":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    httpMethods.append(try parseHTTPMethod(rest[idx + 1])); idx += 2
                case "--http-path":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    httpPaths.append(rest[idx + 1]); idx += 2
                case "--uses":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    maxUses = try parsePositiveInt(rest[idx + 1]); usesSpecified = true; idx += 2
                case "--ttl":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    ttlSeconds = try parsePositiveInt(rest[idx + 1]); ttlSpecified = true; idx += 2
                case "--max-depth":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    guard let val = Int(rest[idx + 1]), val >= 0 else { throw CLIParseError.unexpectedArgument(rest[idx + 1]) }
                    maxDepth = val; idx += 2
                case "--to":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    recipientDigest = rest[idx + 1]; idx += 2
                case "--reason":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    reason = rest[idx + 1]; idx += 2
                default:
                    throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            if permanent && usesSpecified {
                throw CLIParseError.conflictingOptions("--permanent", "--uses")
            }
            if permanent && ttlSpecified {
                throw CLIParseError.conflictingOptions("--permanent", "--ttl")
            }
            guard !keys.isEmpty else { throw CLIParseError.missingRequiredOption("--keys", subcommand: "lease issue") }
            var actions: [CapabilityActionKind] = []
            if !execBins.isEmpty || allowShell { actions.append(.exec(binaryPaths: execBins, allowShell: allowShell)) }
            if !httpDomains.isEmpty { actions.append(.httpProxy(domains: httpDomains, methods: httpMethods, pathPrefixes: httpPaths)) }
            guard !actions.isEmpty else { throw CLIParseError.missingRequiredOption("--exec or --http-domain", subcommand: "lease issue") }
            return .lease(.issue(
                keys: keys,
                actions: actions,
                maxUses: maxUses,
                ttlSeconds: ttlSeconds,
                maxDepth: maxDepth,
                recipientDigest: recipientDigest,
                reason: reason,
                preferRemote: preferRemote,
                permanent: permanent,
                jsonOutput: jsonOutput
            ))

        case "list":
            var jsonOutput = false
            for arg in rest {
                switch arg {
                case "--help", "-h": return .help
                case "--json": jsonOutput = true
                default:
                    throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            return .lease(.list(jsonOutput: jsonOutput))

        case "delegate":
            guard let idRaw = rest.first, let parentID = UUID(uuidString: idRaw) else {
                throw CLIParseError.missingRequiredOption("<PARENT_UUID>", subcommand: "lease delegate")
            }
            var keys: [String] = []
            var execBins: [String] = []
            var allowShell = false
            var httpDomains: [String] = []
            var uses = 1
            var ttlSeconds: Int?
            var toHolder: String?
            var jsonOutput = false
            var idx = 1
            while idx < rest.count {
                let arg = rest[idx]
                switch arg {
                case "--help", "-h": return .help
                case "--allow-shell": allowShell = true; idx += 1
                case "--json": jsonOutput = true; idx += 1
                case "--keys":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    for k in rest[idx + 1].split(separator: ",").map(String.init) {
                        try validateKey(k)
                        keys.append(k)
                    }
                    idx += 2
                case "--exec":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    execBins.append(rest[idx + 1]); idx += 2
                case "--http-domain":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    httpDomains.append(try parseDomain(rest[idx + 1])); idx += 2
                case "--uses":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    uses = try parsePositiveInt(rest[idx + 1]); idx += 2
                case "--ttl":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    ttlSeconds = try parsePositiveInt(rest[idx + 1]); idx += 2
                case "--to":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    toHolder = rest[idx + 1]; idx += 2
                default:
                    throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            guard !keys.isEmpty else { throw CLIParseError.missingRequiredOption("--keys", subcommand: "lease delegate") }
            var actions: [CapabilityActionKind] = []
            if !execBins.isEmpty || allowShell { actions.append(.exec(binaryPaths: execBins, allowShell: allowShell)) }
            if !httpDomains.isEmpty { actions.append(.httpProxy(domains: httpDomains, methods: [], pathPrefixes: [])) }
            guard !actions.isEmpty else { throw CLIParseError.missingRequiredOption("--exec or --http-domain", subcommand: "lease delegate") }
            return .lease(.delegate(
                parentLeaseID: parentID,
                keys: keys,
                actions: actions,
                uses: uses,
                ttlSeconds: ttlSeconds,
                toHolderDigest: toHolder,
                jsonOutput: jsonOutput
            ))

        case "revoke":
            guard let idRaw = rest.first, let leaseID = UUID(uuidString: idRaw) else {
                throw CLIParseError.missingRequiredOption("<LEASE_UUID>", subcommand: "lease revoke")
            }
            let jsonOutput = rest.dropFirst().contains("--json")
            return .lease(.revoke(leaseID: leaseID, jsonOutput: jsonOutput))

        case "exec":
            guard let idRaw = rest.first, let leaseID = UUID(uuidString: idRaw) else {
                throw CLIParseError.missingRequiredOption("<LEASE_UUID>", subcommand: "lease exec")
            }
            let afterID = Array(rest.dropFirst())
            guard let sepIdx = afterID.firstIndex(of: "--") else { throw CLIParseError.missingCommandSeparator }
            let optArgs = Array(afterID[..<sepIdx])
            let cmdArgs = Array(afterID[(sepIdx + 1)...])
            guard let command = cmdArgs.first, !command.isEmpty else { throw CLIParseError.missingCommandAfterSeparator }

            var envBindings: [EnvSecretBinding] = []
            var fdBindings: [FDSecretBinding] = []
            var stdinKey: String?
            var jsonOutput = false
            var idx = 0
            while idx < optArgs.count {
                let arg = optArgs[idx]
                switch arg {
                case "--json": jsonOutput = true; idx += 1
                case "-k", "--key":
                    guard idx + 1 < optArgs.count else { throw CLIParseError.missingOptionValue(arg) }
                    let k = optArgs[idx + 1]; try validateKey(k)
                    envBindings.append(EnvSecretBinding(envVar: k, keyName: k)); idx += 2
                case "--env":
                    guard idx + 1 < optArgs.count else { throw CLIParseError.missingOptionValue(arg) }
                    let spec = optArgs[idx + 1]
                    guard let eq = spec.firstIndex(of: "=") else { throw CLIParseError.invalidKeyValuePair(option: "--env", value: spec) }
                    let v = String(spec[..<eq]); let k = String(spec[spec.index(after: eq)...])
                    try validateKey(v); try validateKey(k)
                    envBindings.append(EnvSecretBinding(envVar: v, keyName: k)); idx += 2
                case "--fd":
                    guard idx + 1 < optArgs.count else { throw CLIParseError.missingOptionValue(arg) }
                    let spec = optArgs[idx + 1]
                    let (v, k): (String, String) = spec.firstIndex(of: "=").map {
                        (String(spec[..<$0]), String(spec[spec.index(after: $0)...]))
                    } ?? ("KC_SECRET_FD_\(spec)", spec)
                    try validateKey(v); try validateKey(k)
                    fdBindings.append(FDSecretBinding(envVar: v, keyName: k)); idx += 2
                case "--stdin-secret", "--stdin-key":
                    guard idx + 1 < optArgs.count else { throw CLIParseError.missingOptionValue(arg) }
                    let k = optArgs[idx + 1]; try validateKey(k); stdinKey = k; idx += 2
                default:
                    throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            guard !envBindings.isEmpty || !fdBindings.isEmpty || stdinKey != nil else { throw CLIParseError.missingKeysForRun }
            return .lease(.exec(
                leaseID: leaseID,
                envBindings: envBindings,
                fdBindings: fdBindings,
                stdinKey: stdinKey,
                command: command,
                arguments: Array(cmdArgs.dropFirst()),
                jsonOutput: jsonOutput
            ))

        case "http":
            guard let idRaw = rest.first, let leaseID = UUID(uuidString: idRaw) else {
                throw CLIParseError.missingRequiredOption("<LEASE_UUID>", subcommand: "lease http")
            }
            var keyName: String?
            var domain: String?
            var method = "GET"
            var url: String?
            var headerName: String? = "Authorization"
            var bearer = true
            var body: String?
            var allowInsecureLoopback = false
            var jsonOutput = false
            var idx = 1
            while idx < rest.count {
                let arg = rest[idx]
                switch arg {
                case "--help", "-h": return .help
                case "--raw-header": bearer = false; idx += 1
                case "--allow-insecure-loopback": allowInsecureLoopback = true; idx += 1
                case "--json": jsonOutput = true; idx += 1
                case "--key", "-k":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    keyName = rest[idx + 1]; idx += 2
                case "--domain":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    domain = try parseDomain(rest[idx + 1]); idx += 2
                case "--method", "-X":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    method = try parseHTTPMethod(rest[idx + 1]); idx += 2
                case "--url":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    url = rest[idx + 1]; idx += 2
                case "--header-name":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    headerName = rest[idx + 1]; idx += 2
                case "--body":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    body = rest[idx + 1]; idx += 2
                default:
                    throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            guard let k = keyName else { throw CLIParseError.missingRequiredOption("--key", subcommand: "lease http") }
            try validateKey(k)
            guard let d = domain else { throw CLIParseError.missingRequiredOption("--domain", subcommand: "lease http") }
            guard let u = url else { throw CLIParseError.missingRequiredOption("--url", subcommand: "lease http") }
            return .lease(.http(
                leaseID: leaseID,
                keyName: k,
                domain: d,
                method: method,
                url: u,
                headerName: headerName,
                bearer: bearer,
                body: body,
                allowInsecureLoopback: allowInsecureLoopback,
                jsonOutput: jsonOutput
            ))

        default:
            throw CLIParseError.unknownSubcommand("lease \(sub)")
        }
    }

    private static func parseGate(_ args: [String]) throws -> CLICommand {
        guard let sub = args.first else { throw CLIParseError.missingSubcommand }
        if sub == "--help" || sub == "-h" { return .help }
        let rest = Array(args.dropFirst())

        switch sub {
        case "list":
            var jsonOutput = false
            for arg in rest {
                switch arg {
                case "--help", "-h": return .help
                case "--json": jsonOutput = true
                default:
                    throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            return .gate(.list(jsonOutput: jsonOutput))

        case "request":
            var actionRaw: String?
            var folderPath: String?
            var timeframe: HostGateTimeframe = .always
            var reason: String?
            var preferRemote = false
            var timeoutSeconds = 95
            var adminKeyName: String?
            var jsonOutput = false
            var idx = 0
            while idx < rest.count {
                let arg = rest[idx]
                switch arg {
                case "--help", "-h": return .help
                case "--remote": preferRemote = true; idx += 1
                case "--json": jsonOutput = true; idx += 1
                case "--action":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    actionRaw = rest[idx + 1]; idx += 2
                case "--path":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    folderPath = rest[idx + 1]; idx += 2
                case "--timeframe":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    switch rest[idx + 1].lowercased() {
                    case "always": timeframe = .always
                    case "24h", "for-24-hours", "24-hours": timeframe = .for24Hours
                    default: throw CLIParseError.unexpectedArgument(rest[idx + 1])
                    }
                    idx += 2
                case "--reason":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    reason = rest[idx + 1]; idx += 2
                case "--timeout":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    guard let val = Int(rest[idx + 1]), val > 0 else {
                        throw CLIParseError.invalidTimeout(rest[idx + 1])
                    }
                    timeoutSeconds = val; idx += 2
                case "--admin-key":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    try validateKey(rest[idx + 1])
                    adminKeyName = rest[idx + 1]; idx += 2
                default:
                    throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            guard let raw = actionRaw else {
                throw CLIParseError.missingRequiredOption("--action", subcommand: "gate request")
            }
            let action: HostGateAction
            switch raw {
            case "xcode-mcp-approve", "xcode_mcp_approve":
                if folderPath != nil {
                    throw CLIParseError.conflictingOptions("--action xcode-mcp-approve", "--path")
                }
                action = .xcodeMcpApprove
            case "xcode-mcp-allow-folder", "xcode_mcp_allow_folder":
                guard let path = folderPath, !path.isEmpty else {
                    throw CLIParseError.missingRequiredOption("--path", subcommand: "gate request")
                }
                action = .xcodeMcpAllowFolder(canonicalFolderPath: path, timeframe: timeframe)
            default:
                throw CLIParseError.invalidGateAction(raw)
            }
            return .gate(.request(
                action: action,
                reason: reason,
                preferRemote: preferRemote,
                timeoutSeconds: timeoutSeconds,
                adminKeyName: adminKeyName,
                jsonOutput: jsonOutput
            ))

        default:
            throw CLIParseError.unknownSubcommand("gate \(sub)")
        }
    }

    private static func parseDrop(_ args: [String]) throws -> CLICommand {
        guard let sub = args.first else { throw CLIParseError.missingSubcommand }
        if sub == "--help" || sub == "-h" { return .help }
        guard sub == "create" else { throw CLIParseError.unknownSubcommand("drop \(sub)") }
        let rest = Array(args.dropFirst())
        var keyName: String?
        var mode: SealedDropMode = .externalHumanLink
        var recipientPubB64: String?
        var hint: String?
        var ttl = 300
        var reason: String?
        var preferRemote = false
        var jsonOutput = false
        var idx = 0
        while idx < rest.count {
            let arg = rest[idx]
            switch arg {
            case "--help", "-h": return .help
            case "--remote": preferRemote = true; idx += 1
            case "--json": jsonOutput = true; idx += 1
            case "--mode":
                guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                let m = rest[idx + 1].lowercased()
                mode = (m == "peer" || m == SealedDropMode.knownPeerHPKE.rawValue) ? .knownPeerHPKE : .externalHumanLink
                idx += 2
            case "--recipient-key":
                guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                recipientPubB64 = rest[idx + 1]; idx += 2
            case "--hint":
                guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                hint = rest[idx + 1]; idx += 2
            case "--ttl":
                guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                ttl = try parsePositiveInt(rest[idx + 1]); idx += 2
            case "--reason":
                guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                reason = rest[idx + 1]; idx += 2
            default:
                if arg.hasPrefix("-") {
                    throw CLIParseError.unknownOption(arg)
                } else if keyName == nil {
                    keyName = arg; idx += 1
                } else {
                    throw CLIParseError.unexpectedArgument(arg)
                }
            }
        }
        guard let resolvedKey = keyName else { throw CLIParseError.missingKeyName(subcommand: "drop create") }
        try validateKey(resolvedKey)
        return .drop(.create(
            keyName: resolvedKey,
            mode: mode,
            recipientPublicKeyBase64: recipientPubB64,
            recipientHint: hint,
            ttlSeconds: ttl,
            reason: reason,
            preferRemote: preferRemote,
            jsonOutput: jsonOutput
        ))
    }

    private static func parseBridge(_ args: [String]) throws -> CLICommand {
        guard let sub = args.first else { throw CLIParseError.missingSubcommand }
        if sub == "--help" || sub == "-h" { return .help }
        let rest = Array(args.dropFirst())
        switch sub {
        case "list":
            return .bridge(.list(jsonOutput: rest.contains("--json")))
        case "sync-drift":
            return .bridge(.syncDrift(jsonOutput: rest.contains("--json")))
        case "remove":
            var keyName: String?
            var jsonOutput = false
            var idx = 0
            while idx < rest.count {
                let arg = rest[idx]
                switch arg {
                case "--json": jsonOutput = true; idx += 1
                case "--key", "-k":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    keyName = rest[idx + 1]; idx += 2
                default:
                    if arg.hasPrefix("-") { throw CLIParseError.unknownOption(arg) }
                    if keyName == nil { keyName = arg; idx += 1 } else { throw CLIParseError.unexpectedArgument(arg) }
                }
            }
            guard let k = keyName else { throw CLIParseError.missingRequiredOption("--key", subcommand: "bridge remove") }
            try validateKey(k)
            return .bridge(.remove(vaultKeyName: k, jsonOutput: jsonOutput))
        case "enroll":
            var keyName: String?
            var service: String?
            var account: String?
            var itemClass = "genp"
            var jsonOutput = false
            var idx = 0
            while idx < rest.count {
                let arg = rest[idx]
                switch arg {
                case "--json": jsonOutput = true; idx += 1
                case "--key", "-k":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    keyName = rest[idx + 1]; idx += 2
                case "--service":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    service = rest[idx + 1]; idx += 2
                case "--account":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    account = rest[idx + 1]; idx += 2
                case "--class":
                    guard idx + 1 < rest.count else { throw CLIParseError.missingOptionValue(arg) }
                    itemClass = rest[idx + 1]; idx += 2
                default:
                    throw arg.hasPrefix("-") ? CLIParseError.unknownOption(arg) : CLIParseError.unexpectedArgument(arg)
                }
            }
            guard let k = keyName else { throw CLIParseError.missingRequiredOption("--key", subcommand: "bridge enroll") }
            try validateKey(k)
            guard let svc = service else { throw CLIParseError.missingRequiredOption("--service", subcommand: "bridge enroll") }
            guard let acct = account else { throw CLIParseError.missingRequiredOption("--account", subcommand: "bridge enroll") }
            return .bridge(.enroll(vaultKeyName: k, service: svc, account: acct, itemClass: itemClass, jsonOutput: jsonOutput))
        default:
            throw CLIParseError.unknownSubcommand("bridge \(sub)")
        }
    }

    private static func parseDomain(_ raw: String) throws -> String {
        guard let normalized = WebDomainPolicy.normalizeDomain(raw) else {
            throw CLIParseError.invalidDomain(raw)
        }
        return normalized
    }

    private static func parseHTTPMethod(_ raw: String) throws -> String {
        let upper = raw.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()
        let allowed: Set<String> = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"]
        guard allowed.contains(upper) else {
            throw CLIParseError.invalidHTTPMethod(raw)
        }
        return upper
    }

    private static func parseKeyValue(_ raw: String, option: String) throws -> WebFormField {
        guard let eqIdx = raw.firstIndex(of: "=") else {
            throw CLIParseError.invalidKeyValuePair(option: option, value: raw)
        }
        let name = String(raw[..<eqIdx])
        let value = String(raw[raw.index(after: eqIdx)...])
        guard !name.isEmpty else {
            throw CLIParseError.invalidKeyValuePair(option: option, value: raw)
        }
        return WebFormField(name: name, value: value)
    }

    private static func parseHeader(_ raw: String, option: String) throws -> WebFormField {
        guard let colonIdx = raw.firstIndex(of: ":") else {
            throw CLIParseError.invalidKeyValuePair(option: option, value: raw)
        }
        let name = String(raw[..<colonIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
        let value = String(raw[raw.index(after: colonIdx)...]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !name.isEmpty else {
            throw CLIParseError.invalidKeyValuePair(option: option, value: raw)
        }
        return WebFormField(name: name, value: value)
    }

    private static func parsePositiveInt(_ raw: String) throws -> Int {
        guard let value = Int(raw), value > 0 else {
            throw CLIParseError.invalidTTL(raw)
        }
        return value
    }

    private static func parsePositiveTimeout(_ raw: String) throws -> Int {
        guard let value = Int(raw), value > 0 else {
            throw CLIParseError.invalidTimeout(raw)
        }
        return value
    }

    private static func parsePort(_ raw: String) throws -> UInt16 {
        guard let value = UInt16(raw) else {
            throw CLIParseError.invalidPort(raw)
        }
        return value
    }

    private static func parseTunnelMode(_ raw: String) throws -> RemoteTunnelMode {
        guard let mode = RemoteTunnelMode(rawValue: raw.lowercased()) else {
            throw CLIParseError.invalidTunnelMode(raw)
        }
        return mode
    }

    private static func validateKey(_ name: String) throws {
        guard KeyNameValidator.isValid(name) else {
            throw CLIParseError.invalidKeyName(name)
        }
    }
}
