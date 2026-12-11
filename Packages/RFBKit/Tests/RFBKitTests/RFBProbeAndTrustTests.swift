import Foundation
import Testing
@testable import RFBKit

@Suite("RFB Server Probe & Trust Policy Tests")
struct RFBProbeAndTrustTests {
    // MARK: - Probe

    @Test("Probe reports macOS Screen Sharing capabilities without sending credentials")
    func probeMacScreenSharing() async throws {
        let transport = MockRFBTransport()
        var server = Data("RFB 003.889\n".utf8)
        server.append(contentsOf: [4, 30, 33, 36, 35])
        transport.enqueueServerBytes(server)

        let result = try await RFBServerProbe.probe(transport: transport, host: "100.112.88.120", port: 5900)

        #expect(result.protocolVersionMajor == 3)
        #expect(result.protocolVersionMinor == 889)
        #expect(result.protocolBanner == "RFB 003.889")
        #expect(result.offeredSecurityTypes == [30, 33, 36, 35])
        #expect(result.supportsAppleARD == true)
        #expect(result.allowsWeakVNC == false)
        #expect(result.allowsUnauthenticated == false)
        #expect(result.isTailscaleHost == true)
        #expect(result.latencyMilliseconds >= 0)

        // Only the 12-byte version reply may be written: no security-type selection, no credentials.
        #expect(transport.capturedClientWrites() == RFBProtocolVersion.v3_8.wireData)
    }

    @Test("Probe flags weak VNC and unauthenticated servers")
    func probeWeakServer() async throws {
        let transport = MockRFBTransport()
        var server = Data("RFB 003.008\n".utf8)
        server.append(contentsOf: [2, 1, 2])
        transport.enqueueServerBytes(server)

        let result = try await RFBServerProbe.probe(transport: transport, host: "192.168.1.10")
        #expect(result.supportsAppleARD == false)
        #expect(result.allowsWeakVNC == true)
        #expect(result.allowsUnauthenticated == true)
        #expect(result.isTailscaleHost == false)
    }

    @Test("Probe throws serverRejected when security type count is zero")
    func probeServerRejection() async throws {
        let transport = MockRFBTransport()
        var server = Data("RFB 003.008\n".utf8)
        server.append(0)
        let reason = Data("Too many connections".utf8)
        server.appendBigEndian(UInt32(reason.count))
        server.append(reason)
        transport.enqueueServerBytes(server)

        await #expect(throws: RFBError.serverRejected("Too many connections")) {
            _ = try await RFBServerProbe.probe(transport: transport, host: "example.test")
        }
    }

    @Test("Probe rejects RFB versions below 3.8")
    func probeRejectsOldVersion() async throws {
        let transport = MockRFBTransport()
        transport.enqueueServerBytes(Data("RFB 003.007\n".utf8))

        await #expect(throws: RFBError.unsupportedProtocolVersion(major: 3, minor: 7)) {
            _ = try await RFBServerProbe.probe(transport: transport, host: "example.test")
        }
    }

    // MARK: - Trust policy

    @Test("Policy permission matrix")
    func policyMatrix() {
        #expect(RFBTrustPolicy.recommended == .requireAppleARD)
        #expect(RFBTrustPolicy.requireAppleARD.permits(.appleDH))
        #expect(!RFBTrustPolicy.requireAppleARD.permits(.vncAuthentication))
        #expect(!RFBTrustPolicy.requireAppleARD.permits(.none))
        #expect(RFBTrustPolicy.allowVNCAuth.permits(.appleDH))
        #expect(RFBTrustPolicy.allowVNCAuth.permits(.vncAuthentication))
        #expect(!RFBTrustPolicy.allowVNCAuth.permits(.none))
        #expect(RFBTrustPolicy.allowUnauthenticated.permits(.appleDH))
        #expect(RFBTrustPolicy.allowUnauthenticated.permits(.vncAuthentication))
        #expect(RFBTrustPolicy.allowUnauthenticated.permits(.none))
        for policy in RFBTrustPolicy.allCases {
            #expect(!policy.permits(.invalid))
        }
    }

    @Test("Policy raw values round-trip through Codable")
    func policyCodable() throws {
        let data = try JSONEncoder().encode(RFBTrustPolicy.allowVNCAuth)
        #expect(String(data: data, encoding: .utf8) == "\"allow_vnc_auth\"")
        #expect(try JSONDecoder().decode(RFBTrustPolicy.self, from: data) == .allowVNCAuth)
    }

    @Test("requireAppleARD makes the client refuse VNC password before consulting the server offer")
    func clientRejectsVNCPassword() async throws {
        let transport = MockRFBTransport()
        var server = Data("RFB 003.889\n".utf8)
        server.append(contentsOf: [2, 2, 30]) // server even offers Type 2
        transport.enqueueServerBytes(server)

        let client = RFBClient(
            transport: transport,
            configuration: RFBClientConfiguration(authMethod: .vncPassword("secret"), trustPolicy: .requireAppleARD)
        )
        await #expect(throws: RFBError.trustPolicyRejected(securityType: .vncAuthentication, policy: .requireAppleARD)) {
            try await client.connect()
        }
        // Only the version reply was sent; the Type 2 selection byte never hit the wire.
        #expect(transport.capturedClientWrites() == RFBProtocolVersion.v3_8.wireData)
    }

    @Test("requireAppleARD makes the client refuse security type None")
    func clientRejectsNone() async throws {
        let transport = MockRFBTransport()
        var server = Data("RFB 003.008\n".utf8)
        server.append(contentsOf: [1, 1])
        transport.enqueueServerBytes(server)

        let client = RFBClient(
            transport: transport,
            configuration: RFBClientConfiguration(authMethod: .none, trustPolicy: .requireAppleARD)
        )
        await #expect(throws: RFBError.trustPolicyRejected(securityType: .none, policy: .requireAppleARD)) {
            try await client.connect()
        }
    }

    @Test("Without a policy the client behavior is unchanged (VNC password still accepted)")
    func clientNilPolicyUnchanged() async throws {
        let transport = MockRFBTransport()
        var server = Data("RFB 003.008\n".utf8)
        server.append(contentsOf: [1, 2])
        server.append(Data(repeating: 0, count: 16)) // challenge
        server.appendBigEndian(UInt32(0)) // SecurityResult OK
        server.append(serverInit(name: "Legacy"))
        transport.enqueueServerBytes(server)

        let client = RFBClient(
            transport: transport,
            configuration: RFBClientConfiguration(authMethod: .vncPassword("password"))
        )
        let info = try await client.connect()
        #expect(info.negotiatedSecurityType == .vncAuthentication)
        await client.disconnect()
    }

    @Test("requireAppleARD allows Apple DH (Type 30) end to end")
    func clientAllowsAppleDH() async throws {
        let transport = MockRFBTransport()
        let prime = Data([
            0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        ])
        let p = BigUInt(bigEndianData: prime)
        let generator: UInt16 = 3
        let serverPub = BigUInt(UInt64(generator))
            .modExp(exponent: BigUInt(0x1357_9BDF_2468_ACE1), modulus: p)
            .bigEndianData(paddedLength: 16)

        var server = Data("RFB 003.889\n".utf8)
        server.append(contentsOf: [1, 30])
        server.appendBigEndian(generator)
        server.appendBigEndian(UInt16(16))
        server.append(prime)
        server.append(serverPub)
        server.appendBigEndian(UInt32(0))
        server.append(serverInit(name: "Mac mini"))
        transport.enqueueServerBytes(server)

        let client = RFBClient(
            transport: transport,
            configuration: RFBClientConfiguration(
                authMethod: .appleDH(username: "alice", password: "pw"),
                trustPolicy: .requireAppleARD
            )
        )
        let info = try await client.connect()
        #expect(info.negotiatedSecurityType == .appleDH)
        #expect(info.name == "Mac mini")
        await client.disconnect()
    }

    @Test("trustPolicyRejected has a descriptive message")
    func trustPolicyErrorDescription() {
        let error = RFBError.trustPolicyRejected(securityType: .none, policy: .requireAppleARD)
        let text = error.errorDescription ?? ""
        #expect(text.contains("require_apple_ard"))
        #expect(text.contains("None (1)"))
    }

    // MARK: - Tailscale address detection

    @Test("isTailscaleAddress boundaries", arguments: [
        ("100.64.0.1", true),
        ("100.112.88.120", true),
        ("100.127.255.254", true),
        ("100.63.255.255", false),
        ("100.128.0.1", false),
        ("192.168.1.10", false),
        ("100.64.0.256", false),
        ("100.64.0", false),
        ("100.64.0.1.5", false),
        ("macmini.tail1234.ts.net", true),
        ("MacMini.Tail1234.TS.NET.", true),
        ("ts.net", false),
        ("evil-ts.net", false),
        ("example.com", false),
        ("fd7a:115c:a1e0::42", true),
        ("FD7A:115C:A1E0:ab12::1", true),
        ("fd7a:115c:a1e1::42", false),
        ("", false),
    ])
    func tailscaleBoundaries(host: String, expected: Bool) {
        #expect(RFBTrustPolicy.isTailscaleAddress(host) == expected)
    }

    // MARK: - Live target

    @Test("Live Mac mini Screen Sharing probe (opt-in via REMOTESUDO_LIVE_RFB_PROBE=1)")
    func liveMacMiniScreenSharingProbe() async throws {
        guard ProcessInfo.processInfo.environment["REMOTESUDO_LIVE_RFB_PROBE"] == "1" else { return }

        let result = try await RFBServerProbe.probe(host: "100.112.88.120", port: 5900, timeoutSeconds: 8)
        print("LIVE PROBE: \(result)")
        #expect(result.protocolVersionMajor == 3)
        #expect(result.supportsAppleARD == true)
        #expect(result.allowsWeakVNC == false)
        #expect(result.isTailscaleHost == true)
        #expect(result.offeredSecurityTypes.contains(30))
    }

    // MARK: - Helpers

    private func serverInit(name: String) -> Data {
        var data = Data()
        data.appendBigEndian(UInt16(800))
        data.appendBigEndian(UInt16(600))
        data.append(RFBPixelFormat.bgra32.encode())
        let nameBytes = Data(name.utf8)
        data.appendBigEndian(UInt32(nameBytes.count))
        data.append(nameBytes)
        return data
    }
}
