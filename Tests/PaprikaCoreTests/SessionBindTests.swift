import XCTest
import CryptoKit
import Darwin
import Security
@testable import PaprikaCore

/// A server's host key, able to sign a session as the server does in key
/// exchange.
struct TestHost {
    let blob: Data
    let sign: (Data) throws -> Data

    static func ed25519() -> TestHost {
        let key = Curve25519.Signing.PrivateKey()
        var blob = SSHWriter()
        blob.write("ssh-ed25519")
        blob.write(key.publicKey.rawRepresentation)
        return TestHost(blob: blob.data) { message in
            var signature = SSHWriter()
            signature.write("ssh-ed25519")
            signature.write(try key.signature(for: message))
            return signature.data
        }
    }

    /// `raw` is r ‖ s.
    private static func ecdsa(_ curve: String, point: Data, raw: @escaping (Data) throws -> Data) -> TestHost {
        var blob = SSHWriter()
        blob.write("ecdsa-sha2-" + curve)
        blob.write(curve)
        blob.write(point)
        return TestHost(blob: blob.data) { message in
            let rs = try raw(message)
            var inner = SSHWriter()
            AgentServer.writeMpint(rs.prefix(rs.count / 2), to: &inner)
            AgentServer.writeMpint(rs.suffix(rs.count / 2), to: &inner)
            var signature = SSHWriter()
            signature.write("ecdsa-sha2-" + curve)
            signature.write(inner.data)
            return signature.data
        }
    }

    static func p256() -> TestHost {
        let key = P256.Signing.PrivateKey()
        return ecdsa("nistp256", point: key.publicKey.x963Representation) { try key.signature(for: $0).rawRepresentation }
    }

    static func p384() -> TestHost {
        let key = P384.Signing.PrivateKey()
        return ecdsa("nistp384", point: key.publicKey.x963Representation) { try key.signature(for: $0).rawRepresentation }
    }

    static func p521() -> TestHost {
        let key = P521.Signing.PrivateKey()
        return ecdsa("nistp521", point: key.publicKey.x963Representation) { try key.signature(for: $0).rawRepresentation }
    }

    /// A software RSA key that signs as `label` says.
    static func rsa(label: String = "rsa-sha2-512") throws -> TestHost {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeySizeInBits as String: 2048,
        ]
        let key = try XCTUnwrap(SecKeyCreateRandomKey(attributes as CFDictionary, nil))
        let publicKey = try XCTUnwrap(SecKeyCopyPublicKey(key))
        let der = try XCTUnwrap(SecKeyCopyExternalRepresentation(publicKey, nil)) as Data
        let (n, e) = try rsaPublicKeyIntegers(der)

        var blob = SSHWriter()
        blob.write("ssh-rsa")
        AgentServer.writeMpint(e, to: &blob)
        AgentServer.writeMpint(n, to: &blob)
        let algorithm: SecKeyAlgorithm = label == "rsa-sha2-256"
            ? .rsaSignatureMessagePKCS1v15SHA256
            : label == "ssh-rsa" ? .rsaSignatureMessagePKCS1v15SHA1 : .rsaSignatureMessagePKCS1v15SHA512
        return TestHost(blob: blob.data) { message in
            let raw = try XCTUnwrap(SecKeyCreateSignature(key, algorithm, message as CFData, nil)) as Data
            var signature = SSHWriter()
            signature.write(label)
            signature.write(raw)
            return signature.data
        }
    }

    /// n and e out of a PKCS #1 RSAPublicKey.
    private static func rsaPublicKeyIntegers(_ der: Data) throws -> (n: Data, e: Data) {
        var bytes = Array(der)[...]
        func header(_ tag: UInt8) throws -> Int {
            guard bytes.popFirst() == tag, let first = bytes.popFirst() else { throw SSHError.notEnoughData }
            guard first & 0x80 != 0 else { return Int(first) }
            var length = 0
            for _ in 0..<(first & 0x7F) { length = length << 8 | Int(try XCTUnwrap(bytes.popFirst())) }
            return length
        }
        func integer() throws -> Data {
            let length = try header(0x02)
            defer { bytes = bytes.dropFirst(length) }
            return Data(bytes.prefix(length))
        }
        _ = try header(0x30)
        return (try integer(), try integer())
    }

    /// The agent message binding `sessionID` to this host.
    func bind(_ sessionID: Data, forwarding: Bool = false, signature: Data? = nil) throws -> Data {
        var message = SSHWriter()
        message.write(UInt8(27))
        message.write(SessionBinding.extensionName)
        message.write(blob)
        message.write(sessionID)
        message.write(try signature ?? sign(sessionID))
        message.write(UInt8(forwarding ? 1 : 0))
        return message.data
    }

    var fingerprint: String { SSHKeyFormat.fingerprint(blob: blob) }
}

/// What ssh asks an agent to sign for a login over the connection
/// `sessionID`, hostbound if `hostKey` is given.
func loginPayload(user: String, sessionID: Data, hostKey: Data? = nil,
                  userKey: Data = Data("the user's key".utf8)) -> Data {
    var blob = SSHWriter()
    blob.write(sessionID)
    blob.write(UInt8(50))
    blob.write(user)
    blob.write("ssh-connection")
    blob.write(hostKey == nil ? "publickey" : "publickey-hostbound-v00@openssh.com")
    if let hostKey {
        blob.write(UInt8(1))
        blob.write("ecdsa-sha2-nistp256")
        blob.write(userKey)
        blob.write(hostKey)
    }
    return blob.data
}

final class HostKeySignatureTests: XCTestCase {
    private let session = Data((0..<32).map { UInt8($0) })

    private func assertChecks(_ host: TestHost, file: StaticString = #filePath, line: UInt = #line) throws {
        let signature = try host.sign(session)
        XCTAssertTrue(HostKeySignature.isValid(signature, of: session, hostKey: host.blob), file: file, line: line)
        XCTAssertFalse(HostKeySignature.isValid(signature, of: session + [0], hostKey: host.blob),
                       "a signature over another session", file: file, line: line)
        XCTAssertFalse(HostKeySignature.isValid(signature, of: session, hostKey: TestHost.ed25519().blob),
                       "another host's key", file: file, line: line)
    }

    func testEd25519() throws { try assertChecks(.ed25519()) }
    func testECDSA() throws {
        // More than once: r and s lose their leading zero bytes now and then.
        for _ in 0..<8 {
            try assertChecks(.p256())
            try assertChecks(.p384())
            try assertChecks(.p521())
        }
    }
    func testRSA() throws {
        try assertChecks(.rsa(label: "rsa-sha2-512"))
        try assertChecks(.rsa(label: "rsa-sha2-256"))
    }

    func testRSAWithSHA1IsNotAccepted() throws {
        let host = try TestHost.rsa(label: "ssh-rsa")
        XCTAssertFalse(HostKeySignature.isValid(try host.sign(session), of: session, hostKey: host.blob))
    }

    func testSignatureOfAnotherTypeIsNotAccepted() throws {
        let host = TestHost.p256()
        let other = try TestHost.ed25519().sign(session)
        XCTAssertFalse(HostKeySignature.isValid(other, of: session, hostKey: host.blob))
    }

    func testGarbageIsNotAccepted() {
        XCTAssertFalse(HostKeySignature.isValid(Data(), of: session, hostKey: Data()))
        XCTAssertFalse(HostKeySignature.isValid(Data(repeating: 0xFF, count: 64), of: session,
                                                hostKey: Data(repeating: 0xFF, count: 64)))
        var unknown = SSHWriter()
        unknown.write("ssh-ed25519-cert-v01@openssh.com")
        XCTAssertFalse(HostKeySignature.isValid(Data(), of: session, hostKey: unknown.data))
    }
}

final class SessionBindingsTests: XCTestCase {
    private func binding(_ key: String, _ session: String, forwarding: Bool = false) -> SessionBinding {
        SessionBinding(hostKey: Data(key.utf8), sessionID: Data(session.utf8), forwarding: forwarding)
    }

    func testMessageWithGoodSignatureParses() throws {
        let host = TestHost.ed25519()
        let session = Data("session".utf8)
        var reader = SSHReader(data: try host.bind(session, forwarding: true))
        _ = try reader.readByte()
        _ = try reader.readString()
        XCTAssertEqual(try SessionBinding(reader: &reader),
                       SessionBinding(hostKey: host.blob, sessionID: session, forwarding: true))
    }

    func testMessageWithAnotherHostsSignatureIsRefused() throws {
        let session = Data("session".utf8)
        let forged = try TestHost.ed25519().sign(session)
        var reader = SSHReader(data: try TestHost.ed25519().bind(session, signature: forged))
        _ = try reader.readByte()
        _ = try reader.readString()
        XCTAssertThrowsError(try SessionBinding(reader: &reader))
    }

    func testOversizedSessionIsRefused() throws {
        let session = Data(repeating: 1, count: SessionBinding.maxSessionIDLength + 1)
        var reader = SSHReader(data: try TestHost.ed25519().bind(session))
        _ = try reader.readByte()
        _ = try reader.readString()
        XCTAssertThrowsError(try SessionBinding(reader: &reader))
    }

    func testNothingFollowsALoginBinding() throws {
        var bindings = SessionBindings()
        try bindings.add(binding("hop", "one", forwarding: true))
        try bindings.add(binding("server", "two"))
        XCTAssertThrowsError(try bindings.add(binding("other", "three")))
        XCTAssertEqual(bindings.all.count, 2)
    }

    func testRepeatIsKeptOnceAndASessionHasOneKey() throws {
        var bindings = SessionBindings()
        try bindings.add(binding("hop", "one", forwarding: true))
        try bindings.add(binding("hop", "one", forwarding: true))
        XCTAssertEqual(bindings.all.count, 1)
        XCTAssertThrowsError(try bindings.add(binding("impostor", "one", forwarding: true)))
    }

    func testLimit() throws {
        var bindings = SessionBindings()
        for i in 0..<SessionBindings.limit {
            try bindings.add(binding("hop", "session \(i)", forwarding: true))
        }
        XCTAssertThrowsError(try bindings.add(binding("hop", "one more", forwarding: true)))
    }

    func testRoute() throws {
        var bindings = SessionBindings()
        try bindings.add(binding("near", "one", forwarding: true))
        try bindings.add(binding("far", "two", forwarding: true))
        try bindings.add(binding("server", "three"))

        let login = UserAuthRequest(dataToSign: loginPayload(user: "git", sessionID: Data("three".utf8)))
        let route = try bindings.route(for: login)
        XCTAssertEqual(route.host, Data("server".utf8))
        XCTAssertEqual(route.forwardedThrough, [Data("near".utf8), Data("far".utf8)])

        // A login over a connection nobody vouched for.
        let unbound = UserAuthRequest(dataToSign: loginPayload(user: "git", sessionID: Data("four".utf8)))
        XCTAssertNil(try bindings.route(for: unbound).host)

        // Not a login at all.
        XCTAssertNil(try bindings.route(for: nil).host)
        XCTAssertEqual(try bindings.route(for: nil).forwardedThrough.count, 2)
    }

    func testLoginOverAForwardedConnectionIsRefused() throws {
        var bindings = SessionBindings()
        try bindings.add(binding("hop", "one", forwarding: true))
        let login = UserAuthRequest(dataToSign: loginPayload(user: "git", sessionID: Data("one".utf8)))
        XCTAssertThrowsError(try bindings.route(for: login))
    }

    func testHostboundLoginMustNameItsBoundHost() throws {
        var bindings = SessionBindings()
        try bindings.add(binding("server", "one"))
        let session = Data("one".utf8)
        let honest = UserAuthRequest(dataToSign: loginPayload(user: "git", sessionID: session, hostKey: Data("server".utf8)))
        XCTAssertEqual(honest?.hostKey, Data("server".utf8))
        XCTAssertEqual(try bindings.route(for: honest).host, Data("server".utf8))
        let other = UserAuthRequest(dataToSign: loginPayload(user: "git", sessionID: session, hostKey: Data("elsewhere".utf8)))
        XCTAssertThrowsError(try bindings.route(for: other))
    }
}

final class KnownHostsTests: XCTestCase {
    private let key = Data("a host key".utf8)
    private var encoded: String { key.base64EncodedString() }

    func testNames() {
        let text = """
        # comment \(encoded)
        other.example ssh-ed25519 AAAAnotthiskey
        github.com,140.82.112.3 ssh-ed25519 \(encoded) a comment
        [git.example]:2222\tssh-ed25519\t\(encoded)
        """
        let found = KnownHosts.names(for: key, in: text)
        XCTAssertTrue(found.known)
        XCTAssertEqual(found.names, ["github.com", "140.82.112.3", "[git.example]:2222"])
    }

    func testHashedNameIsKnownButUnnamed() {
        let found = KnownHosts.names(for: key, in: "|1|c2FsdA==|aGFzaA== ssh-ed25519 \(encoded)\n")
        XCTAssertTrue(found.known)
        XCTAssertEqual(found.names, [])
    }

    func testMarkedLinesAndNegationsNameNothing() {
        let text = """
        @cert-authority *.example ssh-ed25519 \(encoded)
        @revoked old.example ssh-ed25519 \(encoded)
        """
        XCTAssertFalse(KnownHosts.names(for: key, in: text).known)
        XCTAssertEqual(KnownHosts.names(for: key, in: "!bad.example,*.example ssh-ed25519 \(encoded)").names, ["*.example"])
    }

    func testNamesAreMadePromptSafe() {
        let found = KnownHosts.names(for: key, in: "git\u{202E}hub.com ssh-ed25519 \(encoded)")
        XCTAssertEqual(found.names, ["git?hub.com"])
    }

    func testRevocationOverridesOrdinaryEntriesAcrossFilesAndAliases() throws {
        let dir = try scratchDirectory()
        let first = dir.appendingPathComponent("user")
        let second = dir.appendingPathComponent("system")
        let allow = "example ssh-ed25519 \(encoded)\n"
        let revoke = "@revoked * ssh-ed25519 \(encoded) retired\n"
        for text in [allow + revoke, revoke + allow] {
            let found = KnownHosts.names(for: key, in: text)
            XCTAssertTrue(found.known)
            XCTAssertTrue(found.revoked)
            XCTAssertEqual(found.names, ["example"])
        }
        try allow.write(to: first, atomically: true, encoding: .utf8)
        try revoke.write(to: second, atomically: true, encoding: .utf8)
        for files in [[first, second], [second, first]] {
            let host = KnownHosts(files: files).host(for: key)
            XCTAssertTrue(host.known)
            XCTAssertTrue(host.revoked)
            XCTAssertFalse(host.allowsSession)
            XCTAssertTrue(SignPurpose(dataToSign: loginPayload(user: "git")).action(to: host).contains("revoked"))
        }
        // Even the unscanned tail of a file could contain a revocation.
        try Data(repeating: 32, count: KnownHosts.maxFileLength + 1).write(to: second)
        let host = KnownHosts(files: [first, second]).host(for: key)
        XCTAssertTrue(host.known)
        XCTAssertTrue(host.lookupIncomplete)
        XCTAssertFalse(host.allowsSession)
    }

    func testIncompleteLookupNeverClaimsAnUnlistedHost() throws {
        let dir = try scratchDirectory()
        let file = dir.appendingPathComponent("known_hosts")
        try "|1|c2FsdA==|aGFzaA== ssh-ed25519 \(encoded)\n".write(to: file, atomically: true, encoding: .utf8)
        // A directory in place of a file makes reading fail even as root.
        let hosts = KnownHosts(files: [file, dir])
        let purpose = SignPurpose(dataToSign: loginPayload(user: "git"))
        let listed = hosts.host(for: key)
        XCTAssertTrue(listed.known)
        XCTAssertTrue(listed.lookupIncomplete)
        XCTAssertFalse(listed.allowsSession)
        XCTAssertTrue(purpose.action(to: listed).contains("hashed name"))
        let other = hosts.host(for: Data("another".utf8))
        XCTAssertFalse(other.known)
        XCTAssertTrue(other.lookupIncomplete)
        XCTAssertFalse(other.allowsSession)
        XCTAssertTrue(purpose.action(to: other).contains("incomplete"))
    }

    func testFilesAreMergedAndMissingOnesSkipped() throws {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("ppk-kh-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        let first = dir.appendingPathComponent("one")
        let second = dir.appendingPathComponent("two")
        try "a.example ssh-ed25519 \(encoded)\n".write(to: first, atomically: true, encoding: .utf8)
        try "a.example,b.example ssh-ed25519 \(encoded)\n".write(to: second, atomically: true, encoding: .utf8)

        let hosts = KnownHosts(files: [first, dir.appendingPathComponent("missing"), second])
        let host = hosts.host(for: key)
        XCTAssertEqual(host.names, ["a.example", "b.example"])
        XCTAssertTrue(host.known)
        XCTAssertEqual(host.fingerprint, SSHKeyFormat.fingerprint(blob: key))

        let stranger = hosts.host(for: Data("another key".utf8))
        XCTAssertFalse(stranger.known)
        XCTAssertEqual(stranger.displayName, stranger.fingerprint)
    }
}

/// The whole path: ssh's messages in, the approval request out.
final class SignDestinationTests: XCTestCase {
    private func startServer(_ keyManager: KeyManager, approver: SignApprover, knownHosts: String = "",
                             auditLog: AuditLog = scratchAuditLog()) throws -> String {
        let file = FileManager.default.temporaryDirectory.appendingPathComponent("ppk-kh-\(UUID().uuidString)")
        try knownHosts.write(to: file, atomically: true, encoding: .utf8)
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let server = AgentServer(socketPath: socketPath, keyManager: keyManager, auditLog: auditLog,
                                 approver: approver, knownHosts: KnownHosts(files: [file]))
        try server.start()
        addTeardownBlock {
            server.stop()
            unlink(socketPath)
            try? FileManager.default.removeItem(at: file)
        }
        return socketPath
    }

    private func line(_ name: String, _ host: TestHost) -> String {
        "\(name) ssh-ed25519 \(host.blob.base64EncodedString())\n"
    }

    func testSessionMatchesVerifiedHostKeyAcrossConnections() throws {
        let manager = RecordingKeyManager()
        manager.policy = SessionPolicy(ssh: .init(SessionAllowance(minutes: 15, signatures: 15)))
        let key = try XCTUnwrap(manager.publicKeyBlob(name: "test-key"))
        let approver = ScriptedApprover()
        approver.choice = SessionAllowance(minutes: 10, signatures: 10)
        let first = TestHost.ed25519()
        let second = TestHost.ed25519()
        let path = try startServer(manager, approver: approver,
                                   knownHosts: line("server", first) + line("server", second))
        offMain {
            // The same host as another account is a different scope.
            for (host, user) in [(first, "git"), (first, "git"), (second, "git"), (TestHost.ed25519(), "git"),
                                 (first, "root")] {
                let client = try RawAgentClient(path: path)
                let id = Data(UUID().uuidString.utf8)
                client.send(agentFrame(try host.bind(id)))
                XCTAssertEqual(client.readFrame(), Data([6]))
                let login = loginPayload(user: user, sessionID: id, hostKey: host.blob, userKey: key)
                client.send(agentFrame(try signRequest(for: manager, data: login)))
                XCTAssertEqual(client.readFrame()?.first, 14)
            }
        }
        XCTAssertEqual(approver.requests.map { $0.session != nil }, [true, true, false, true])
        guard case .ssh(let user, let host, _)? = approver.requests.last?.session?.kind else {
            return XCTFail("expected an SSH session offer")
        }
        XCTAssertEqual([user, host], ["root", "server"])
    }

    func testSSHSessionUsesWireUsernameAndExcludesForwardedAndRevokedHosts() throws {
        let manager = RecordingKeyManager()
        let limit = SessionAllowance(minutes: 5, signatures: 5)
        manager.policy = SessionPolicy(ssh: .init(limit))
        let key = try XCTUnwrap(manager.publicKeyBlob(name: "test-key"))
        let approver = ScriptedApprover()
        approver.choice = limit
        let host = TestHost.ed25519(), revoked = TestHost.ed25519(), hop = TestHost.ed25519()
        let known = line("example", host) + line("old", revoked) + line("@revoked *", revoked)
        let log = scratchAuditLog()
        let path = try startServer(manager, approver: approver, knownHosts: known, auditLog: log)
        offMain {
            func login(_ server: TestHost, _ user: String, forwarded: Bool = false) throws {
                let client = try RawAgentClient(path: path)
                if forwarded {
                    client.send(agentFrame(try hop.bind(Data("hop".utf8), forwarding: true)))
                    XCTAssertEqual(client.readFrame(), Data([6]))
                }
                let id = Data(UUID().uuidString.utf8)
                client.send(agentFrame(try server.bind(id)))
                XCTAssertEqual(client.readFrame(), Data([6]))
                let login = loginPayload(user: user, sessionID: id, hostKey: server.blob, userKey: key)
                client.send(agentFrame(try signRequest(for: manager, data: login)))
                XCTAssertEqual(client.readFrame()?.first, 14)
            }
            try login(host, "caf\u{e9}")
            try login(host, "caf\u{e9}", forwarded: true)
            try login(revoked, "caf\u{e9}")
            try login(host, "caf\u{e9}")
            try login(host, "cafe\u{301}")
            try login(host, "cafe\u{301}")
        }
        XCTAssertEqual(approver.requests.map { $0.session != nil }, [true, false, false, true])
        XCTAssertEqual(log.readAll().map(\.approval), ["touch", "touch", "touch", "session", "touch", "session"])
    }

    func testConnectionWithARefusedBindingNeverUsesASession() throws {
        let manager = RecordingKeyManager()
        manager.policy = gitPolicy(15, 15)
        let approver = ScriptedApprover()
        approver.choice = SessionAllowance(minutes: 10, signatures: 10)
        let path = try startServer(manager, approver: approver)
        var commit = SSHWriter()
        commit.writeRaw(Data("SSHSIG".utf8))
        commit.write("git")
        commit.write("")
        commit.write("sha256")
        commit.write(Data(repeating: 1, count: 32))
        let request = try signRequest(for: manager, data: commit.data)
        let id = Data(UUID().uuidString.utf8)
        // A forwarding binding Paprika can't verify: ssh carries on without it.
        let refused = try TestHost.ed25519().bind(id, forwarding: true, signature: TestHost.ed25519().sign(id))
        offMain {
            let local = try RawAgentClient(path: path)
            local.send(agentFrame(request))
            XCTAssertEqual(local.readFrame()?.first, 14)   // opens a session
            let maybeForwarded = try RawAgentClient(path: path)
            maybeForwarded.send(agentFrame(refused))
            XCTAssertEqual(maybeForwarded.readFrame(), Data([5]))
            maybeForwarded.send(agentFrame(request))
            XCTAssertEqual(maybeForwarded.readFrame()?.first, 14)
            let forwarded = try RawAgentClient(path: path)
            forwarded.send(agentFrame(try TestHost.ed25519().bind(id, forwarding: true)))
            XCTAssertEqual(forwarded.readFrame(), Data([6]))
            forwarded.send(agentFrame(request))
            XCTAssertEqual(forwarded.readFrame()?.first, 14)
            local.send(agentFrame(request))
            XCTAssertEqual(local.readFrame()?.first, 14)   // still covered
        }
        XCTAssertEqual(approver.requests.map { $0.session != nil }, [true, false, false],
                       "both refused and forwarded connections ask without a session on offer")
    }

    func testLoginNamesItsHost() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let github = TestHost.ed25519()
        let auditLog = scratchAuditLog()
        let socketPath = try startServer(keyManager, approver: approver, knownHosts: line("github.com", github),
                                         auditLog: auditLog)

        let session = Data("a session".utf8)
        let bind = try github.bind(session)
        let sign = try signRequest(for: keyManager, data: loginPayload(user: "git", sessionID: session, hostKey: github.blob))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(bind))
            XCTAssertEqual(client.readFrame(), Data([6]))
            client.send(agentFrame(sign))
            XCTAssertEqual(client.readFrame()?.first, 14)
        }

        let request = try XCTUnwrap(approver.requests.first)
        XCTAssertEqual(request.destination, SignDestination(host: .init(
            names: ["github.com"], known: true, fingerprint: github.fingerprint, keyType: "Ed25519")))
        XCTAssertEqual(request.action, "SSH login to github.com as git")
        XCTAssertTrue(request.reason.hasPrefix("Paprika: SSH auth as git (ssh-connection) to github.com, from "),
                      request.reason)
        XCTAssertEqual(auditLog.readAll().map(\.context), [request.reason])
    }

    func testHostMissingFromKnownHostsIsShownByItsKey() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let stranger = TestHost.p256()
        let socketPath = try startServer(keyManager, approver: approver)

        let session = Data("a session".utf8)
        let bind = try stranger.bind(session)
        let sign = try signRequest(for: keyManager, data: loginPayload(user: "root", sessionID: session))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(bind))
            XCTAssertEqual(client.readFrame(), Data([6]))
            client.send(agentFrame(sign))
            XCTAssertEqual(client.readFrame()?.first, 14)
        }

        let request = try XCTUnwrap(approver.requests.first)
        XCTAssertEqual(request.destination?.host, .init(
            names: [], known: false, fingerprint: stranger.fingerprint, keyType: "ECDSA P-256"))
        XCTAssertEqual(request.action, "SSH login to a host not in known_hosts, as root")
        XCTAssertTrue(request.reason.contains(" to host \(stranger.fingerprint), from "), request.reason)
    }

    func testForgedBindingNamesNothing() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let github = TestHost.ed25519()
        let socketPath = try startServer(keyManager, approver: approver, knownHosts: line("github.com", github))

        // The client's own signature, passed off as github's.
        let session = Data("a session".utf8)
        let bind = try github.bind(session, signature: TestHost.ed25519().sign(session))
        let sign = try signRequest(for: keyManager, data: loginPayload(user: "git", sessionID: session))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(bind))
            XCTAssertEqual(client.readFrame(), Data([5]))
            client.send(agentFrame(sign))
            XCTAssertEqual(client.readFrame()?.first, 14)
        }

        let request = try XCTUnwrap(approver.requests.first)
        XCTAssertEqual(request.destination, SignDestination(host: nil))
        XCTAssertEqual(request.action, "SSH login as git")
    }

    func testBindingForAnotherSessionNamesNothing() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let github = TestHost.ed25519()
        let socketPath = try startServer(keyManager, approver: approver, knownHosts: line("github.com", github))

        // A real github session, shown in front of a login somewhere else.
        let bind = try github.bind(Data("the session with github".utf8))
        let sign = try signRequest(for: keyManager, data: loginPayload(user: "git", sessionID: Data("another session".utf8)))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(bind))
            XCTAssertEqual(client.readFrame(), Data([6]))
            client.send(agentFrame(sign))
            XCTAssertEqual(client.readFrame()?.first, 14)
        }
        XCTAssertEqual(approver.requests.first?.destination, SignDestination(host: nil))
    }

    func testLoginThatContradictsItsBindingIsRefused() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let github = TestHost.ed25519()
        let socketPath = try startServer(keyManager, approver: approver, knownHosts: line("github.com", github))

        let session = Data("a session".utf8)
        let bind = try github.bind(session)
        let sign = try signRequest(for: keyManager, data: loginPayload(
            user: "git", sessionID: session, hostKey: TestHost.ed25519().blob))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(bind))
            XCTAssertEqual(client.readFrame(), Data([6]))
            client.send(agentFrame(sign))
            XCTAssertEqual(client.readFrame(), Data([5]))
        }
        XCTAssertEqual(approver.requests.count, 0)
        XCTAssertEqual(keyManager.reasons, [])
    }

    func testForwardedLoginShowsTheHops() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let devbox = TestHost.ed25519()
        let github = TestHost.ed25519()
        let socketPath = try startServer(keyManager, approver: approver,
                                         knownHosts: line("devbox", devbox) + line("github.com", github))

        let hop = try devbox.bind(Data("to devbox".utf8), forwarding: true)
        let bind = try github.bind(Data("to github".utf8))
        let sign = try signRequest(for: keyManager, data: loginPayload(user: "git", sessionID: Data("to github".utf8)))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            for message in [hop, bind] {
                client.send(agentFrame(message))
                XCTAssertEqual(client.readFrame(), Data([6]))
            }
            client.send(agentFrame(sign))
            XCTAssertEqual(client.readFrame()?.first, 14)
        }

        let request = try XCTUnwrap(approver.requests.first)
        XCTAssertEqual(request.destination?.host?.names, ["github.com"])
        XCTAssertEqual(request.destination?.forwardedThrough.map(\.names), [["devbox"]])
        XCTAssertTrue(request.reason.contains(" to github.com via devbox, from "), request.reason)
    }

    func testRemoteMachineCannotPassALoginOffAsLocal() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let devbox = TestHost.ed25519()
        let socketPath = try startServer(keyManager, approver: approver, knownHosts: line("devbox", devbox))

        // The hop's own session, reused as a login's.
        let session = Data("to devbox".utf8)
        let hop = try devbox.bind(session, forwarding: true)
        let sign = try signRequest(for: keyManager, data: loginPayload(user: "root", sessionID: session))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(hop))
            XCTAssertEqual(client.readFrame(), Data([6]))
            client.send(agentFrame(sign))
            XCTAssertEqual(client.readFrame(), Data([5]))
        }
        XCTAssertEqual(approver.requests.count, 0)
        XCTAssertEqual(keyManager.reasons, [])
    }

    func testCommitSignedOverAForwardedAgentSaysSo() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let devbox = TestHost.ed25519()
        let socketPath = try startServer(keyManager, approver: approver, knownHosts: line("devbox", devbox))

        let hop = try devbox.bind(Data("to devbox".utf8), forwarding: true)
        var payload = SSHWriter()
        payload.writeRaw(Data("SSHSIG".utf8))
        payload.write("git")
        let sign = try signRequest(for: keyManager, data: payload.data)
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(hop))
            XCTAssertEqual(client.readFrame(), Data([6]))
            client.send(agentFrame(sign))
            XCTAssertEqual(client.readFrame()?.first, 14)
        }

        let request = try XCTUnwrap(approver.requests.first)
        XCTAssertEqual(request.destination?.isLogin, false)
        XCTAssertNil(request.destination?.host)
        XCTAssertEqual(request.destination?.forwardedThrough.map(\.names), [["devbox"]])
        XCTAssertTrue(request.reason.hasPrefix("Paprika: sign git commit or tag, forwarded via devbox, from "),
                      request.reason)
    }

    func testLocalCommitSigningHasNoDestination() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let socketPath = try startServer(keyManager, approver: approver)

        var payload = SSHWriter()
        payload.writeRaw(Data("SSHSIG".utf8))
        payload.write("git")
        let sign = try signRequest(for: keyManager, data: payload.data)
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(sign))
            XCTAssertEqual(client.readFrame()?.first, 14)
        }
        XCTAssertNil(try XCTUnwrap(approver.requests.first).destination)
    }

    func testOtherExtensionsFail() throws {
        let socketPath = try startServer(MockKeyManager(), approver: ScriptedApprover())
        var message = SSHWriter()
        message.write(UInt8(27))
        message.write("query")
        let query = message.data
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(query))
            XCTAssertEqual(client.readFrame(), Data([5]))
        }
    }

    /// The real ssh, talking to a real server, binds its session here.
    /// Reaches the network, so it only runs when asked:
    ///     PAPRIKA_LIVE_SSH=github.com swift test --filter testRealSSHBinds
    func testRealSSHBinds() throws {
        guard let server = ProcessInfo.processInfo.environment["PAPRIKA_LIVE_SSH"], !server.isEmpty else {
            throw XCTSkip("set PAPRIKA_LIVE_SSH to a server name to run")
        }
        let socketPath = try startServer(MockKeyManager(), approver: ScriptedApprover())
        let knownHosts = FileManager.default.temporaryDirectory.appendingPathComponent("ppk-live-\(UUID().uuidString)")
        addTeardownBlock { try? FileManager.default.removeItem(at: knownHosts) }

        let ssh = Process()
        ssh.executableURL = URL(fileURLWithPath: "/usr/bin/ssh")
        ssh.arguments = ["-vv", "-F", "/dev/null", "-T",
                         "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
                         "-o", "IdentityAgent=\(socketPath)", "-o", "IdentitiesOnly=no",
                         "-o", "PreferredAuthentications=publickey",
                         "-o", "UserKnownHostsFile=\(knownHosts.path)", "-o", "StrictHostKeyChecking=accept-new",
                         "git@\(server)"]
        let stderr = Pipe()
        ssh.standardError = stderr
        ssh.standardOutput = FileHandle.nullDevice
        ssh.standardInput = FileHandle.nullDevice
        try ssh.run()
        let log = String(decoding: stderr.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
        ssh.waitUntilExit()

        let hostKey = log.split(separator: "\n").first { $0.contains("Server host key:") }
        XCTAssertTrue(log.contains("bound agent to hostkey"),
                      "ssh's session-bind was refused (\(hostKey ?? "no host key seen"))")
    }
}
