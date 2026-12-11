import Foundation
import KcSecretDomain
import KcSecretProtocol
import KcSecretStorage
import RFBKit

/// Credential-free RFB probe seam shared by the CLI (`remote probe`) and MCP (`probe_remote_host`).
/// Tests inject a deterministic closure; production uses `RFBServerProbe.probe`.
public typealias RemoteHostProbe = @Sendable (_ host: String, _ port: UInt16, _ timeoutSeconds: TimeInterval) async throws -> RFBProbeResult

/// Zero-plaintext JSON shaping and helpers for remote-host probe output. Contains no secret fields.
public enum RemoteProbeSupport {
    public static let defaultTimeoutSeconds: TimeInterval = 5
    public static let maxTimeoutSeconds: TimeInterval = 60

    public static let liveProbe: RemoteHostProbe = { host, port, timeout in
        try await RFBServerProbe.probe(host: host, port: port, timeoutSeconds: timeout)
    }

    /// Strict ARD gate: ARD offered, and neither weak VNC nor unauthenticated access offered.
    public static func satisfiesStrictARD(_ result: RFBProbeResult) -> Bool {
        result.supportsAppleARD && !result.allowsWeakVNC && !result.allowsUnauthenticated
    }

    public static func dictionary(_ result: RFBProbeResult) -> [String: Any] {
        [
            "host": result.host,
            "port": Int(result.port),
            "protocol_banner": result.protocolBanner,
            "offered_security_types": result.offeredSecurityTypes.map { Int($0) },
            "supports_apple_ard": result.supportsAppleARD,
            "allows_weak_vnc": result.allowsWeakVNC,
            "allows_unauthenticated": result.allowsUnauthenticated,
            "is_tailscale_host": result.isTailscaleHost,
            "latency_ms": result.latencyMilliseconds,
            "satisfies_strict_ard": satisfiesStrictARD(result),
        ]
    }

    /// Best-effort: stores the probe banner and security types on a matching saved profile.
    /// Returns the profile id when one matched and was updated.
    @discardableResult
    public static func recordIfSaved(
        _ result: RFBProbeResult,
        registry: RemoteHostRegistry,
        selector: String
    ) -> UUID? {
        guard let profile = (try? registry.profile(matchingHostOrName: selector)) ?? nil else { return nil }
        guard (try? registry.recordProbe(
            id: profile.id,
            banner: result.protocolBanner,
            securityTypes: result.offeredSecurityTypes
        )) != nil else { return nil }
        return profile.id
    }

    private final class ResultBox<Value: Sendable>: @unchecked Sendable {
        var result: Result<Value, any Error>?
    }

    /// Runs an async operation to completion from a synchronous (non-main-actor) call site.
    public static func runBlocking<Value: Sendable>(
        _ operation: @escaping @Sendable () async throws -> Value
    ) throws -> Value {
        let box = ResultBox<Value>()
        let semaphore = DispatchSemaphore(value: 0)
        Task.detached {
            do {
                box.result = .success(try await operation())
            } catch {
                box.result = .failure(error)
            }
            semaphore.signal()
        }
        semaphore.wait()
        guard let result = box.result else { throw CancellationError() }
        return try result.get()
    }
}

/// Zero-plaintext JSON-RPC 2.0 Model Context Protocol (MCP) server exposing `kc-secret` broker capabilities.
/// Plaintext secret values are never returned in any tool result; callers receive metadata, opaque `lease_id`s,
/// redacted execution/HTTP outputs, or explicit owner-approved 1-time Sealed Drop descriptors.
public final class ZeroPlaintextMCPServer: @unchecked Sendable {
    public static let protocolVersion = "2024-11-05"

    private let ipcClient: DaemonIPCClient
    private let remoteRegistry: RemoteHostRegistry
    private let remoteProbe: RemoteHostProbe

    public init(
        ipcClient: DaemonIPCClient = UnixSocketIPCClient(),
        remoteRegistry: RemoteHostRegistry = RemoteHostRegistry(),
        remoteProbe: @escaping RemoteHostProbe = RemoteProbeSupport.liveProbe
    ) {
        self.ipcClient = ipcClient
        self.remoteRegistry = remoteRegistry
        self.remoteProbe = remoteProbe
    }

    public func runStdioLoop(
        input: FileHandle = .standardInput,
        output: FileHandle = .standardOutput
    ) {
        var buffer = Data()
        while true {
            let chunk = input.availableData
            if chunk.isEmpty { break }
            buffer.append(chunk)

            while let (messageData, contentLengthFramed) = extractNextMessage(from: &buffer) {
                guard let jsonObj = try? JSONSerialization.jsonObject(with: messageData) as? [String: Any] else {
                    continue
                }
                if let response = handleJSONRPCObject(jsonObj),
                   let respData = try? JSONSerialization.data(withJSONObject: response, options: [.sortedKeys, .withoutEscapingSlashes]) {
                    if contentLengthFramed {
                        let header = "Content-Length: \(respData.count)\r\n\r\n"
                        output.write(Data(header.utf8))
                        output.write(respData)
                    } else {
                        output.write(respData)
                        output.write(Data("\n".utf8))
                    }
                }
            }
        }
    }

    private func extractNextMessage(from buffer: inout Data) -> (Data, Bool)? {
        // Trim leading newlines / whitespace
        while let first = buffer.first, first == 0x0A || first == 0x0D || first == 0x20 || first == 0x09 {
            buffer.removeFirst()
        }
        guard !buffer.isEmpty else { return nil }

        // Check Content-Length framing first
        if let headerPrefix = String(data: buffer.prefix(32), encoding: .utf8),
           headerPrefix.lowercased().hasPrefix("content-length:") {
            let sep4 = Data("\r\n\r\n".utf8)
            let sep2 = Data("\n\n".utf8)
            let headerEndRange = buffer.range(of: sep4) ?? buffer.range(of: sep2)
            guard let range = headerEndRange else { return nil }
            let headerStr = String(decoding: buffer[..<range.lowerBound], as: UTF8.self)
            var length: Int?
            for line in headerStr.components(separatedBy: .newlines) {
                let parts = line.split(separator: ":", maxSplits: 1)
                if parts.count == 2, parts[0].trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "content-length" {
                    length = Int(parts[1].trimmingCharacters(in: .whitespacesAndNewlines))
                }
            }
            guard let expectedLen = length, expectedLen >= 0 else {
                buffer.removeSubrange(..<range.upperBound)
                return nil
            }
            let bodyStart = range.upperBound
            guard buffer.count - bodyStart >= expectedLen else { return nil }
            let body = Data(buffer[bodyStart..<(bodyStart + expectedLen)])
            buffer.removeSubrange(..<(bodyStart + expectedLen))
            return (body, true)
        }

        // Line-delimited JSON-RPC
        if let newlineIndex = buffer.firstIndex(of: 0x0A) {
            let lineData = Data(buffer[..<newlineIndex])
            buffer.removeSubrange(...newlineIndex)
            return (lineData, false)
        }
        return nil
    }

    public func handleJSONRPCObject(_ request: [String: Any]) -> [String: Any]? {
        let method = request["method"] as? String ?? ""
        let id = request["id"]
        let params = request["params"] as? [String: Any] ?? [:]

        // Notifications omit `id` and expect no reply.
        if id == nil {
            return nil
        }

        switch method {
        case "initialize":
            return rpcSuccess(
                id: id!,
                result: [
                    "protocolVersion": Self.protocolVersion,
                    "capabilities": [
                        "tools": [:],
                    ],
                    "serverInfo": [
                        "name": "kc-secret-mcp",
                        "version": "3.0.0",
                    ],
                ]
            )

        case "ping":
            return rpcSuccess(id: id!, result: [:])

        case "tools/list":
            return rpcSuccess(id: id!, result: ["tools": Self.toolDefinitions])

        case "tools/call":
            guard let toolName = params["name"] as? String else {
                return rpcError(id: id!, code: -32602, message: "Missing params.name for tools/call.")
            }
            let args = params["arguments"] as? [String: Any] ?? [:]
            return handleToolCall(id: id!, name: toolName, arguments: args)

        default:
            return rpcError(id: id!, code: -32601, message: "Method not found: \(method)")
        }
    }

    private func handleToolCall(id: Any, name: String, arguments: [String: Any]) -> [String: Any] {
        do {
            let payload = try dispatchTool(name: name, arguments: arguments)
            let data = try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys, .withoutEscapingSlashes])
            let text = String(decoding: data, as: UTF8.self)
            return rpcSuccess(
                id: id,
                result: [
                    "content": [
                        [
                            "type": "text",
                            "text": text,
                        ],
                    ],
                    "isError": false,
                ]
            )
        } catch let error as MCPToolFailure {
            let errJSON: [String: Any] = [
                "error": error.code,
                "message": error.message,
                "nextAction": error.nextAction ?? "",
            ]
            let text = (try? String(decoding: JSONSerialization.data(withJSONObject: errJSON, options: [.sortedKeys]), as: UTF8.self))
                ?? error.message
            return rpcSuccess(
                id: id,
                result: [
                    "content": [
                        [
                            "type": "text",
                            "text": text,
                        ],
                    ],
                    "isError": true,
                ]
            )
        } catch {
            return rpcError(id: id, code: -32000, message: error.localizedDescription)
        }
    }

    private struct MCPToolFailure: Error {
        let code: String
        let message: String
        let nextAction: String?
    }

    private func sendOrThrow(_ envelope: IPCRequestEnvelope) throws -> IPCResponseEnvelope {
        guard ipcClient.isDaemonReachable() else {
            throw MCPToolFailure(
                code: AgentErrorCode.daemonUnavailable.rawValue,
                message: "KCSecretMac broker daemon is not reachable.",
                nextAction: "Launch KCSecretMac.app and retry."
            )
        }
        let response = try ipcClient.send(envelope)
        guard response.ok else {
            throw MCPToolFailure(
                code: response.error?.error.rawValue ?? "daemon_error",
                message: response.error?.message ?? "Daemon rejected request.",
                nextAction: response.error?.nextAction
            )
        }
        return response
    }

    private func dispatchTool(name: String, arguments: [String: Any]) throws -> [String: Any] {
        switch name {
        case "list_remote_hosts":
            // Local registry only: no daemon round-trip, no passwords (summaries carry `hasStoredCredential` only).
            let summaries: [RemoteHostSummary]
            do {
                summaries = try remoteRegistry.summaries()
            } catch {
                throw MCPToolFailure(code: "remote_registry_error", message: "\(error)", nextAction: nil)
            }
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            let data = try encoder.encode(summaries)
            let hosts = try JSONSerialization.jsonObject(with: data) as? [[String: Any]] ?? []
            return ["hosts": hosts, "count": hosts.count]

        case "probe_remote_host":
            let host = try requiredString(arguments, key: "host").trimmingCharacters(in: .whitespacesAndNewlines)
            guard !host.isEmpty else {
                throw MCPToolFailure(code: "invalid_usage", message: "host must not be empty.", nextAction: nil)
            }
            var port: UInt16 = RemoteHostProfile.defaultPort
            if let raw = arguments["port"], !(raw is NSNull) {
                guard let number = (raw as? NSNumber)?.intValue, (1...65535).contains(number) else {
                    throw MCPToolFailure(code: "invalid_usage", message: "port must be an integer in 1...65535.", nextAction: nil)
                }
                port = UInt16(number)
            }
            var timeout = RemoteProbeSupport.defaultTimeoutSeconds
            if let raw = arguments["timeout_seconds"], !(raw is NSNull) {
                guard let value = (raw as? NSNumber)?.doubleValue, value > 0, value <= RemoteProbeSupport.maxTimeoutSeconds else {
                    throw MCPToolFailure(
                        code: "invalid_usage",
                        message: "timeout_seconds must be in (0, \(Int(RemoteProbeSupport.maxTimeoutSeconds))].",
                        nextAction: nil
                    )
                }
                timeout = value
            }
            let probe = remoteProbe
            let probePort = port
            let probeTimeout = timeout
            let result: RFBProbeResult
            do {
                result = try RemoteProbeSupport.runBlocking { try await probe(host, probePort, probeTimeout) }
            } catch {
                throw MCPToolFailure(
                    code: "probe_failed",
                    message: "RFB probe of \(host):\(port) failed: \(error)",
                    nextAction: "Check that Screen Sharing is enabled and the host is reachable (e.g. over Tailscale)."
                )
            }
            var payload = RemoteProbeSupport.dictionary(result)
            if let id = RemoteProbeSupport.recordIfSaved(result, registry: remoteRegistry, selector: host) {
                payload["recorded_profile_id"] = id.uuidString
            }
            return payload

        case "list_secrets":
            let response = try sendOrThrow(IPCRequestEnvelope(method: .listKeys))
            let items: [[String: Any]] = (response.keys ?? []).map { item in
                var dict: [String: Any] = [
                    "name": item.name,
                    "authLevel": item.policy.authLevel.rawValue,
                    "oneTime": item.policy.oneTime,
                    "tags": item.tags,
                ]
                if let domain = item.domain { dict["domain"] = domain }
                if let username = item.username { dict["username"] = username }
                if let preview = item.maskedPreview { dict["maskedPreview"] = preview }
                if let byteCount = item.byteCount { dict["byteCount"] = byteCount }
                return dict
            }
            return ["secrets": items]

        case "secret_status":
            let keyName = try requiredString(arguments, key: "keyName")
            let response = try sendOrThrow(
                IPCRequestEnvelope(method: .keyStatus, keyStatus: IPCKeyStatusRequest(keyName: keyName))
            )
            var result: [String: Any] = ["keyName": keyName]
            if let meta = response.keyMetadata {
                result["authLevel"] = meta.policy.authLevel.rawValue
                result["oneTime"] = meta.policy.oneTime
                result["maskedPreview"] = meta.maskedPreview ?? ""
                result["byteCount"] = meta.byteCount ?? 0
                result["tags"] = meta.tags
                if let domain = meta.domain { result["domain"] = domain }
                if let username = meta.username { result["username"] = username }
            }
            if let status = response.daemonStatus {
                result["daemonUnlocked"] = status.isUnlocked
                result["remoteUnlockAvailable"] = status.remoteUnlockAvailable
                result["activeLeaseCount"] = status.activeLeaseCount
            }
            return result

        case "request_secret_from_owner":
            let keyName = try requiredString(arguments, key: "keyName")
            let req = IPCSecretEntryRequest(
                keyName: keyName,
                reason: arguments["reason"] as? String,
                ttlSeconds: arguments["ttlSeconds"] as? Int,
                oneTime: arguments["oneTime"] as? Bool ?? false,
                domain: arguments["domain"] as? String,
                username: arguments["username"] as? String
            )
            let response = try sendOrThrow(IPCRequestEnvelope(method: .requestSecretEntry, secretEntry: req))
            guard let entry = response.entryResult else {
                throw MCPToolFailure(code: "invalid_response", message: "Missing entryResult from daemon.", nextAction: nil)
            }
            return [
                "keyName": entry.keyName,
                "maskedPreview": entry.maskedPreview,
                "byteCount": entry.byteCount,
                "authLevel": entry.policy.authLevel.rawValue,
                "oneTime": entry.policy.oneTime,
            ]

        case "request_lease":
            let keys = try requiredStringArray(arguments, key: "keys")
            let rawActions = arguments["allowedActions"] as? [[String: Any]] ?? []
            let actions = try parseActions(rawActions)
            let permanent = arguments["permanent"] as? Bool ?? false
            let req = IPCLeaseIssueRequest(
                keys: keys,
                allowedActions: actions,
                maxUses: arguments["maxUses"] as? Int ?? 1,
                ttlSeconds: arguments["ttlSeconds"] as? Int ?? 300,
                maxDepth: arguments["maxDepth"] as? Int ?? 0,
                recipientDigest: arguments["recipientDigest"] as? String,
                reason: arguments["reason"] as? String,
                workingDirectory: arguments["workingDirectory"] as? String,
                allowRemoteUnlock: arguments["allowRemoteUnlock"] as? Bool ?? true,
                preferRemoteUnlock: arguments["preferRemoteUnlock"] as? Bool ?? false,
                permanent: permanent
            )
            let response = try sendOrThrow(IPCRequestEnvelope(method: .issueLease, leaseIssue: req))
            guard let lease = response.leaseIssued else {
                throw MCPToolFailure(code: "invalid_response", message: "Missing leaseIssued from daemon.", nextAction: nil)
            }
            return encodeLeaseResult(lease)

        case "delegate_lease":
            let leaseID = try requiredUUID(arguments, key: "parentLeaseID")
            let keys = try requiredStringArray(arguments, key: "keys")
            let rawActions = arguments["allowedActions"] as? [[String: Any]] ?? []
            let actions = try parseActions(rawActions)
            let req = IPCLeaseDelegateRequest(
                parentLeaseID: leaseID,
                keys: keys,
                allowedActions: actions,
                uses: arguments["uses"] as? Int ?? 1,
                ttlSeconds: arguments["ttlSeconds"] as? Int,
                toHolderDigest: arguments["toHolderDigest"] as? String
            )
            let response = try sendOrThrow(IPCRequestEnvelope(method: .delegateLease, leaseDelegate: req))
            guard let lease = response.leaseIssued else {
                throw MCPToolFailure(code: "invalid_response", message: "Missing leaseIssued from daemon.", nextAction: nil)
            }
            return encodeLeaseResult(lease)

        case "revoke_lease":
            let leaseID = try requiredUUID(arguments, key: "leaseID")
            _ = try sendOrThrow(IPCRequestEnvelope(method: .revokeLease, leaseRevoke: IPCLeaseRevokeRequest(leaseID: leaseID)))
            return ["revoked": true, "leaseID": leaseID.uuidString]

        case "http_request_with_lease":
            let leaseID = try requiredUUID(arguments, key: "leaseID")
            let keyName = try requiredString(arguments, key: "keyName")
            let domain = try requiredString(arguments, key: "domain")
            let url = try requiredString(arguments, key: "url")
            let req = IPCHTTPWithLeaseRequest(
                leaseID: leaseID,
                keyName: keyName,
                domain: domain,
                method: arguments["method"] as? String ?? "GET",
                url: url,
                injectHeaderName: arguments["injectHeaderName"] as? String ?? "Authorization",
                injectBearerPrefix: arguments["injectBearerPrefix"] as? Bool ?? true,
                extraHeaders: arguments["extraHeaders"] as? [String: String] ?? [:],
                bodyBase64: arguments["bodyBase64"] as? String,
                allowInsecureLoopback: arguments["allowInsecureLoopback"] as? Bool ?? false
            )
            let response = try sendOrThrow(IPCRequestEnvelope(method: .httpWithLease, httpWithLease: req))
            guard let http = response.httpResult else {
                throw MCPToolFailure(code: "invalid_response", message: "Missing httpResult from daemon.", nextAction: nil)
            }
            return [
                "statusCode": http.statusCode,
                "finalURL": http.finalURL,
                "headers": http.headers,
                "redactedBody": http.redactedBody,
            ]

        case "exec_with_lease":
            let leaseID = try requiredUUID(arguments, key: "leaseID")
            let command = try requiredString(arguments, key: "command")
            let cmdArgs = arguments["arguments"] as? [String] ?? []
            let rawEnv = arguments["envBindings"] as? [[String: String]] ?? []
            let envBindings = rawEnv.compactMap { dict -> IPCEnvBinding? in
                guard let envVar = dict["envVar"], let keyName = dict["keyName"] else { return nil }
                return IPCEnvBinding(envVar: envVar, keyName: keyName)
            }
            let rawFD = arguments["fdBindings"] as? [[String: String]] ?? []
            let fdBindings = rawFD.compactMap { dict -> IPCFDBinding? in
                guard let envVar = dict["envVar"], let keyName = dict["keyName"] else { return nil }
                return IPCFDBinding(envVar: envVar, keyName: keyName)
            }
            let req = IPCExecWithLeaseRequest(
                leaseID: leaseID,
                envBindings: envBindings,
                fdBindings: fdBindings,
                stdinKey: arguments["stdinKey"] as? String,
                command: command,
                arguments: cmdArgs,
                workingDirectory: arguments["workingDirectory"] as? String
            )
            let response = try sendOrThrow(IPCRequestEnvelope(method: .execWithLease, execWithLease: req))
            guard let execRes = response.execResult else {
                throw MCPToolFailure(code: "invalid_response", message: "Missing execResult from daemon.", nextAction: nil)
            }
            return [
                "childExitCode": execRes.childExitCode,
                "redactedStdout": execRes.redactedStdout,
                "redactedStderr": execRes.redactedStderr,
            ]

        case "create_sealed_drop":
            let keyName = try requiredString(arguments, key: "keyName")
            let modeStr = arguments["mode"] as? String ?? SealedDropMode.externalHumanLink.rawValue
            guard let mode = SealedDropMode(rawValue: modeStr) else {
                throw MCPToolFailure(code: "invalid_usage", message: "Invalid SealedDrop mode: \(modeStr)", nextAction: nil)
            }
            let req = IPCSealedDropCreateRequest(
                keyName: keyName,
                mode: mode,
                recipientPublicKeyBase64: arguments["recipientPublicKeyBase64"] as? String,
                recipientHint: arguments["recipientHint"] as? String,
                ttlSeconds: arguments["ttlSeconds"] as? Int ?? 300,
                reason: arguments["reason"] as? String,
                allowRemoteUnlock: arguments["allowRemoteUnlock"] as? Bool ?? true,
                preferRemoteUnlock: arguments["preferRemoteUnlock"] as? Bool ?? false
            )
            let response = try sendOrThrow(IPCRequestEnvelope(method: .createSealedDrop, sealedDropCreate: req))
            guard let drop = response.sealedDropResult else {
                throw MCPToolFailure(code: "invalid_response", message: "Missing sealedDropResult from daemon.", nextAction: nil)
            }
            var out: [String: Any] = [
                "dropID": drop.descriptor.dropID.uuidString,
                "mode": drop.descriptor.mode.rawValue,
                "keyName": drop.descriptor.keyName,
                "expiresAt": ISO8601DateFormatter().string(from: drop.descriptor.expiresAt),
                "status": drop.descriptor.status.rawValue,
                "approvedBy": drop.approvedBy.rawValue,
            ]
            if let url = drop.dropURL { out["dropURL"] = url }
            if let encap = drop.knownPeerEncapsulatedKeyBase64 { out["encapsulatedKeyBase64"] = encap }
            if let ct = drop.knownPeerCiphertextBase64 { out["ciphertextBase64"] = ct }
            if let dev = drop.deviceName { out["deviceName"] = dev }
            return out

        case "list_pending_host_gates":
            let response = try sendOrThrow(IPCRequestEnvelope(method: .listHostGates))
            guard let list = response.hostGateListResult else {
                throw MCPToolFailure(code: "invalid_response", message: "Missing hostGateListResult from daemon.", nextAction: nil)
            }
            return [
                "status": encodeHostGateStatus(list.status),
                "pendingCount": list.pendingGates.count,
                "pendingGates": list.pendingGates.map { encodePendingHostGate($0) },
            ]

        case "request_host_gate_approval":
            let actionRaw = try requiredString(arguments, key: "action")
            let action: HostGateAction
            switch actionRaw {
            case "xcode-mcp-approve", "xcode_mcp_approve":
                if let p = arguments["path"] as? String, !p.isEmpty {
                    throw MCPToolFailure(code: "invalid_usage", message: "Action 'xcode-mcp-approve' does not accept 'path'.", nextAction: nil)
                }
                action = .xcodeMcpApprove
            case "xcode-mcp-allow-folder", "xcode_mcp_allow_folder":
                let path = try requiredString(arguments, key: "path")
                let timeframe: HostGateTimeframe
                if let tfRaw = arguments["timeframe"] as? String {
                    switch tfRaw.lowercased() {
                    case "always": timeframe = .always
                    case "24h", "for-24-hours", "24-hours": timeframe = .for24Hours
                    default:
                        throw MCPToolFailure(code: "invalid_usage", message: "Invalid timeframe '\(tfRaw)'. Expected 'always' or '24h'.", nextAction: nil)
                    }
                } else {
                    timeframe = .always
                }
                action = .xcodeMcpAllowFolder(canonicalFolderPath: path, timeframe: timeframe)
            default:
                throw MCPToolFailure(
                    code: "invalid_usage",
                    message: "Unsupported host gate action '\(actionRaw)'. Expected 'xcode-mcp-approve' or 'xcode-mcp-allow-folder'.",
                    nextAction: nil
                )
            }
            let req = IPCHostGateRequest(
                action: action,
                reason: arguments["reason"] as? String,
                workingDirectory: arguments["workingDirectory"] as? String,
                allowRemoteUnlock: arguments["allowRemoteUnlock"] as? Bool ?? true,
                preferRemoteUnlock: arguments["preferRemoteUnlock"] as? Bool ?? false,
                timeoutSeconds: arguments["timeoutSeconds"] as? Int ?? 95,
                adminSecretKeyName: arguments["adminSecretKeyName"] as? String
            )
            let response = try sendOrThrow(IPCRequestEnvelope(method: .requestHostGate, hostGateRequest: req))
            guard let gateRes = response.hostGateResult else {
                throw MCPToolFailure(code: "invalid_response", message: "Missing hostGateResult from daemon.", nextAction: nil)
            }
            var out: [String: Any] = [
                "action": gateRes.action.actionIdentifier,
                "scopeDigest": gateRes.action.scopeDigest,
                "alreadySatisfied": gateRes.alreadySatisfied,
                "executed": gateRes.executed,
                "verified": gateRes.verified,
                "beforeStatus": encodeHostGateStatus(gateRes.beforeStatus),
                "afterStatus": encodeHostGateStatus(gateRes.afterStatus),
                "redactedOutput": gateRes.redactedOutput,
            ]
            if let path = gateRes.action.canonicalFolderPath { out["canonicalFolderPath"] = path }
            if let by = gateRes.approvedBy { out["approvedBy"] = by.rawValue }
            if let dev = gateRes.deviceName { out["deviceName"] = dev }
            return out

        default:
            throw MCPToolFailure(code: "unknown_tool", message: "Unknown MCP tool: \(name)", nextAction: nil)
        }
    }

    private func encodeHostGateStatus(_ status: HostGateStatus) -> [String: Any] {
        var dict: [String: Any] = [
            "permissionState": status.permissionState,
            "isEnabled": status.isEnabled,
            "permittedFolders": status.permittedFolders,
            "permittedAgentsCount": status.permittedAgentsCount,
            "capturedAt": ISO8601DateFormatter().string(from: status.capturedAt),
        ]
        if let server = status.serverState { dict["serverState"] = server }
        return dict
    }

    private func encodePendingHostGate(_ item: PendingHostGateInfo) -> [String: Any] {
        var dict: [String: Any] = [
            "requestID": item.requestID.uuidString,
            "action": item.action.actionIdentifier,
            "scopeDigest": item.scopeDigest,
            "createdAt": ISO8601DateFormatter().string(from: item.createdAt),
            "expiresAt": ISO8601DateFormatter().string(from: item.expiresAt),
            "beforeStatus": encodeHostGateStatus(item.beforeStatus),
        ]
        if let path = item.action.canonicalFolderPath { dict["canonicalFolderPath"] = path }
        if let proc = item.callerProcess { dict["callerProcess"] = proc }
        if let reason = item.reason { dict["reason"] = reason }
        return dict
    }

    private func encodeLeaseResult(_ lease: IPCLeaseIssuedResult) -> [String: Any] {
        var dict: [String: Any] = [
            "leaseID": lease.leaseID.uuidString,
            "permanent": lease.permanent,
            "expiresAt": lease.expiresAt.map { ISO8601DateFormatter().string(from: $0) } ?? NSNull(),
            "remainingUses": lease.remainingUses.map { $0 as Any } ?? NSNull(),
            "maxDepth": lease.maxDepth,
            "depth": lease.depth,
            "scopeSummary": lease.scopeSummary,
            "approvedBy": lease.approvedBy.rawValue,
        ]
        if let dev = lease.deviceName { dict["deviceName"] = dev }
        return dict
    }

    private func requiredString(_ dict: [String: Any], key: String) throws -> String {
        guard let v = dict[key] as? String, !v.isEmpty else {
            throw MCPToolFailure(code: "invalid_usage", message: "Missing string argument '\(key)'.", nextAction: nil)
        }
        return v
    }

    private func requiredUUID(_ dict: [String: Any], key: String) throws -> UUID {
        let s = try requiredString(dict, key: key)
        guard let id = UUID(uuidString: s) else {
            throw MCPToolFailure(code: "invalid_usage", message: "Invalid UUID argument '\(key)'.", nextAction: nil)
        }
        return id
    }

    private func requiredStringArray(_ dict: [String: Any], key: String) throws -> [String] {
        guard let arr = dict[key] as? [String], !arr.isEmpty else {
            throw MCPToolFailure(code: "invalid_usage", message: "Missing non-empty array argument '\(key)'.", nextAction: nil)
        }
        return arr
    }

    private func parseActions(_ raw: [[String: Any]]) throws -> [CapabilityActionKind] {
        guard !raw.isEmpty else {
            throw MCPToolFailure(code: "invalid_usage", message: "At least one allowedAction entry is required.", nextAction: nil)
        }
        return try raw.map { entry in
            let type = entry["type"] as? String ?? ""
            switch type {
            case "exec":
                return .exec(
                    binaryPaths: entry["binaryPaths"] as? [String] ?? [],
                    allowShell: entry["allowShell"] as? Bool ?? false
                )
            case "http_proxy", "httpProxy":
                let domains = entry["domains"] as? [String] ?? []
                guard !domains.isEmpty else {
                    throw MCPToolFailure(code: "invalid_usage", message: "http_proxy action requires domains.", nextAction: nil)
                }
                return .httpProxy(
                    domains: domains,
                    methods: entry["methods"] as? [String] ?? [],
                    pathPrefixes: entry["pathPrefixes"] as? [String] ?? []
                )
            case "web_login", "webLogin":
                return .webLogin(domains: entry["domains"] as? [String] ?? [])
            case "web_request", "webRequest":
                return .webRequest(domains: entry["domains"] as? [String] ?? [])
            default:
                throw MCPToolFailure(code: "invalid_usage", message: "Unsupported allowedAction type '\(type)'.", nextAction: nil)
            }
        }
    }

    private func rpcSuccess(id: Any, result: [String: Any]) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "result": result]
    }

    private func rpcError(id: Any, code: Int, message: String) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "error": ["code": code, "message": message]]
    }

    public static var toolDefinitions: [[String: Any]] {
        [
        [
            "name": "list_remote_hosts",
            "description": "List saved RemoteSudo host profiles (name, host, port, auth kind, trust requirement, Tailscale flag, stored-credential flag, last probe). Zero-plaintext: never returns passwords.",
            "inputSchema": ["type": "object", "properties": [:]],
        ],
        [
            "name": "probe_remote_host",
            "description": "Credential-free RFB handshake probe of a remote host: protocol banner, offered security types, Apple ARD / weak VNC / unauthenticated flags, Tailscale flag, latency, and satisfies_strict_ard. Sends no credentials.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "host": ["type": "string"],
                    "port": ["type": "integer", "description": "TCP port (default 5900)."],
                    "timeout_seconds": ["type": "number", "description": "Probe timeout in seconds (default 5, max 60)."],
                ],
                "required": ["host"],
            ],
        ],
        [
            "name": "list_secrets",
            "description": "List stored secret metadata (names, domains, usernames, masked previews). Never returns plaintext.",
            "inputSchema": ["type": "object", "properties": [:]],
        ],
        [
            "name": "secret_status",
            "description": "Check metadata and availability for a single key without decrypting its secret.",
            "inputSchema": [
                "type": "object",
                "properties": ["keyName": ["type": "string"]],
                "required": ["keyName"],
            ],
        ],
        [
            "name": "request_secret_from_owner",
            "description": "Prompt the owner out-of-band to enter or update a secret into the encrypted vault.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "keyName": ["type": "string"],
                    "reason": ["type": "string"],
                    "domain": ["type": "string"],
                    "username": ["type": "string"],
                ],
                "required": ["keyName"],
            ],
        ],
        [
            "name": "request_lease",
            "description": "Request an owner-approved opaque Capability Lease for brokered execution or HTTP proxy use. Set permanent=true for a standing lease with no expiration and unlimited uses (always requires strict explicit owner approval).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "keys": ["type": "array", "items": ["type": "string"]],
                    "allowedActions": ["type": "array", "items": ["type": "object"]],
                    "maxUses": ["type": "integer"],
                    "ttlSeconds": ["type": "integer"],
                    "permanent": ["type": "boolean"],
                    "maxDepth": ["type": "integer"],
                    "reason": ["type": "string"],
                ],
                "required": ["keys", "allowedActions"],
            ],
        ],
        [
            "name": "delegate_lease",
            "description": "Attenuate an existing Capability Lease to a strict subset of keys/actions/uses/depth.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "parentLeaseID": ["type": "string"],
                    "keys": ["type": "array", "items": ["type": "string"]],
                    "allowedActions": ["type": "array", "items": ["type": "object"]],
                    "uses": ["type": "integer"],
                    "ttlSeconds": ["type": "integer"],
                    "toHolderDigest": ["type": "string"],
                ],
                "required": ["parentLeaseID", "keys", "allowedActions"],
            ],
        ],
        [
            "name": "revoke_lease",
            "description": "Immediately revoke a Capability Lease and cascade revocation to all delegated child leases.",
            "inputSchema": [
                "type": "object",
                "properties": ["leaseID": ["type": "string"]],
                "required": ["leaseID"],
            ],
        ],
        [
            "name": "http_request_with_lease",
            "description": "Execute an HTTP request through the broker daemon; the broker injects credentials and returns redacted output.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "leaseID": ["type": "string"],
                    "keyName": ["type": "string"],
                    "domain": ["type": "string"],
                    "method": ["type": "string"],
                    "url": ["type": "string"],
                    "injectHeaderName": ["type": "string"],
                    "injectBearerPrefix": ["type": "boolean"],
                ],
                "required": ["leaseID", "keyName", "domain", "url"],
            ],
        ],
        [
            "name": "exec_with_lease",
            "description": "Execute a subprocess inside the broker daemon using a Capability Lease and receive redacted output.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "leaseID": ["type": "string"],
                    "command": ["type": "string"],
                    "arguments": ["type": "array", "items": ["type": "string"]],
                    "envBindings": ["type": "array", "items": ["type": "object"]],
                    "fdBindings": ["type": "array", "items": ["type": "object"]],
                    "stdinKey": ["type": "string"],
                ],
                "required": ["leaseID", "command"],
            ],
        ],
        [
            "name": "create_sealed_drop",
            "description": "Create an explicit owner-approved 1-time E2EE Sealed Drop for an external human or known peer.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "keyName": ["type": "string"],
                    "mode": ["type": "string"],
                    "recipientPublicKeyBase64": ["type": "string"],
                    "recipientHint": ["type": "string"],
                    "ttlSeconds": ["type": "integer"],
                    "reason": ["type": "string"],
                ],
                "required": ["keyName"],
            ],
        ],
        [
            "name": "list_pending_host_gates",
            "description": "Inspect current unprivileged Xcode MCP host gate status and list any pending out-of-band host gate approval requests. Never returns plaintext secrets.",
            "inputSchema": ["type": "object", "properties": [:]],
        ],
        [
            "name": "request_host_gate_approval",
            "description": "Request strict out-of-band owner approval to execute a closed typed host permission gate (xcode-mcp-approve or xcode-mcp-allow-folder) inside KCSecretMac with zeroized sudo -S -k -p \"\".",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "action": ["type": "string", "enum": ["xcode-mcp-approve", "xcode-mcp-allow-folder"]],
                    "path": ["type": "string", "description": "Required absolute existing directory path for xcode-mcp-allow-folder."],
                    "timeframe": ["type": "string", "enum": ["always", "24h"], "description": "Permission duration for xcode-mcp-allow-folder (default: always)."],
                    "reason": ["type": "string"],
                    "workingDirectory": ["type": "string"],
                    "allowRemoteUnlock": ["type": "boolean"],
                    "preferRemoteUnlock": ["type": "boolean"],
                    "timeoutSeconds": ["type": "integer"],
                    "adminSecretKeyName": ["type": "string"],
                ],
                "required": ["action"],
            ],
        ],
    ]
    }
}
