import XCTest
import CryptoKit
@testable import PaprikaCore

// MARK: - Helpers

/// Result of running a command-line tool.
struct ToolResult {
    let status: Int32
    let output: String
    let errors: String
}

extension XCTestCase {
    /// The data `ssh-keygen -Y` signs for `message` (OpenSSH PROTOCOL.sshsig).
    fileprivate func sshsigSignedData(message: Data, namespace: String) -> Data {
        var writer = SSHWriter()
        writer.writeRaw(Data("SSHSIG".utf8))
        writer.write(namespace)
        writer.write("")
        writer.write("sha512")
        writer.write(Data(SHA512.hash(data: message)))
        return writer.data
    }

    /// Run a tool under a timeout, so one that never exits fails the test
    /// instead of hanging it.
    func runTool(_ path: String, _ arguments: [String], environment: [String: String] = [:],
                 input: Data? = nil, timeout: TimeInterval = 20) throws -> ToolResult {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: path)
        process.arguments = arguments
        var env = ["PATH": "/usr/bin:/bin"]
        env.merge(environment) { $1 }
        process.environment = env
        let out = Pipe(), err = Pipe(), stdin = Pipe()
        process.standardOutput = out
        process.standardError = err
        process.standardInput = stdin

        let finished = expectation(description: "\(path) exited")
        process.terminationHandler = { _ in finished.fulfill() }
        try process.run()
        if let input { stdin.fileHandleForWriting.write(input) }
        stdin.fileHandleForWriting.closeFile()
        wait(for: [finished], timeout: timeout)

        return ToolResult(
            status: process.terminationStatus,
            output: String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self),
            errors: String(decoding: err.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self))
    }

    func scratchDirectory() throws -> URL {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("paprika-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: url) }
        return url
    }

    /// Start an agent for `keyManager` on a short socket path.
    func startAgent(_ keyManager: KeyManager, approver: SignApprover? = nil) throws -> String {
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let server = AgentServer(socketPath: socketPath, keyManager: keyManager, auditLog: scratchAuditLog(),
                                 approver: approver)
        try server.start()
        addTeardownBlock {
            server.stop()
            unlink(socketPath)
        }
        return socketPath
    }

    /// Have the system `ssh-keygen` sign a file through the agent with the
    /// key named `name`, then check the signature it wrote.
    func assertOpenSSHSignsAndVerifies(keyManager: KeyManager, name: String,
                                       file: StaticString = #filePath, line: UInt = #line) throws {
        let socket = try startAgent(keyManager)
        let dir = try scratchDirectory()
        let publicKey = dir.appendingPathComponent("key.pub")
        let message = dir.appendingPathComponent("message")
        let line1 = try XCTUnwrap(keyManager.publicKeyLine(name: name))
        try (line1 + "\n").write(to: publicKey, atomically: true, encoding: .utf8)
        try Data("signed through the paprika agent\n".utf8).write(to: message)

        let sign = try runTool("/usr/bin/ssh-keygen",
                               ["-Y", "sign", "-f", publicKey.path, "-n", "file", message.path],
                               environment: ["SSH_AUTH_SOCK": socket])
        XCTAssertEqual(sign.status, 0, "ssh-keygen -Y sign failed: \(sign.errors)", file: file, line: line)

        let verify = try runTool("/usr/bin/ssh-keygen",
                                 ["-Y", "check-novalidate", "-n", "file", "-s", message.path + ".sig"],
                                 input: try Data(contentsOf: message))
        XCTAssertEqual(verify.status, 0, "ssh-keygen rejected the signature: \(verify.errors)", file: file, line: line)
        XCTAssertTrue(verify.output.contains("Good \"file\" signature"), verify.output, file: file, line: line)
    }
}

/// A key manager with no Secure Enclave keys, so tests of post-quantum
/// keys never query the user's keychain.
final class PostQuantumOnlyKeyManager: KeyManager {
    override func sessionPolicy(_ fingerprint: String) -> SessionPolicy? {
        XCTFail("Software keys should never consult session settings")
        return nil
    }
    override func listKeys() throws -> [String] { [] }
    override func getKey(name: String) throws -> SecKey? { nil }
}

/// The name the installed OpenSSH uses for the hybrid key type, or nil if
/// it has none. OpenSSH 10.4 and 10.5 shipped it as an experiment under
/// "ssh-mldsa44-ed25519@openssh.com"; 10.6 made it "ssh-mldsa44-ed25519".
/// The signatures are the same, so either one can check Paprika's.
func installedHybridKeyType(_ test: XCTestCase) throws -> String {
    let types = try test.runTool("/usr/bin/ssh", ["-Q", "key"]).output.split(separator: "\n").map(String.init)
    for candidate in [MLDSA44Ed25519.sshKeyType, MLDSA44Ed25519.sshKeyType + "@openssh.com"] where types.contains(candidate) {
        return candidate
    }
    throw XCTSkip("the installed OpenSSH has no ssh-mldsa44-ed25519 support")
}

// MARK: - ECDSA curves

final class ECDSAKeyTypeTests: XCTestCase {
    func testPublicKeyBlobNamesTheCurve() throws {
        for (curve, type, name) in [(ECCurve.p256, "ecdsa-sha2-nistp256", "nistp256"),
                                    (ECCurve.p384, "ecdsa-sha2-nistp384", "nistp384")] {
            let manager = MockKeyManager(curve: curve)
            var reader = SSHReader(data: try XCTUnwrap(manager.publicKeyBlob(name: "test-key")))
            XCTAssertEqual(try reader.readString(), type)
            XCTAssertEqual(try reader.readString(), name)
            XCTAssertEqual(try reader.readData().count, curve.publicPointLength)
            XCTAssertEqual(try manager.publicKeyLine(name: "test-key")?.hasPrefix(type + " "), true)
        }
    }

    func testP384SignatureVerifiesWithSHA384() throws {
        let manager = MockKeyManager(curve: .p384)
        let message = Data("p-384 message".utf8)
        var blob = SSHReader(data: try manager.sshSignature(data: message, keyName: "test-key", reason: ""))
        XCTAssertEqual(try blob.readString(), "ecdsa-sha2-nistp384")

        // Rebuild the fixed-width r || s from the two mpints.
        var inner = SSHReader(data: try blob.readData())
        var raw = Data()
        for _ in 0..<2 {
            let mpint = try inner.readData().drop(while: { $0 == 0 })
            raw.append(Data(repeating: 0, count: 48 - mpint.count) + mpint)
        }
        let key = try XCTUnwrap(manager.getKey(name: "test-key"))
        let point = try XCTUnwrap(manager.getPublicKeyData(key: key))
        let publicKey = try P384.Signing.PublicKey(x963Representation: point)
        XCTAssertTrue(publicKey.isValidSignature(try P384.Signing.ECDSASignature(rawRepresentation: raw), for: message))
    }

    func testUnknownPointLengthIsRejected() {
        XCTAssertNil(SSHKeyFormat.ecdsaPublicKeyBlob(point: Data(repeating: 4, count: 57)))   // P-224
        XCTAssertNil(SSHKeyFormat.ecdsaPublicKeyBlob(point: Data(repeating: 4, count: 133)))  // P-521
    }

    func testOpenSSHAcceptsP256ThroughTheAgent() throws {
        try assertOpenSSHSignsAndVerifies(keyManager: MockKeyManager(curve: .p256), name: "test-key")
    }

    func testOpenSSHAcceptsP384ThroughTheAgent() throws {
        try assertOpenSSHSignsAndVerifies(keyManager: MockKeyManager(curve: .p384), name: "test-key")
    }
}

// MARK: - Hybrid post-quantum signatures

final class MLDSA44Ed25519Tests: XCTestCase {
    private func randomSeeds() -> Data {
        Data((0..<MLDSA44Ed25519.seedLength).map { _ in UInt8.random(in: 0...255) })
    }

    func testSignThenVerify() throws {
        let seeds = randomSeeds()
        let publicKey = try MLDSA44Ed25519.publicKey(seeds: seeds)
        XCTAssertEqual(publicKey.count, 1312 + 32)
        XCTAssertEqual(publicKey, try MLDSA44Ed25519.publicKey(seeds: seeds), "same seeds, same key")

        let message = Data("hybrid".utf8)
        let signature = try MLDSA44Ed25519.sign(message, seeds: seeds)
        XCTAssertEqual(signature.count, 2420 + 64)
        XCTAssertTrue(MLDSA44Ed25519.isValid(signature: signature, for: message, publicKey: publicKey))
    }

    func testEitherHalfBeingWrongFailsVerification() throws {
        let seeds = randomSeeds()
        let publicKey = try MLDSA44Ed25519.publicKey(seeds: seeds)
        let message = Data("hybrid".utf8)
        let signature = try MLDSA44Ed25519.sign(message, seeds: seeds)

        var badMLDSA = signature
        badMLDSA[10] ^= 1
        XCTAssertFalse(MLDSA44Ed25519.isValid(signature: badMLDSA, for: message, publicKey: publicKey))

        var badEd25519 = signature
        badEd25519[signature.count - 1] ^= 1
        XCTAssertFalse(MLDSA44Ed25519.isValid(signature: badEd25519, for: message, publicKey: publicKey))

        XCTAssertFalse(MLDSA44Ed25519.isValid(signature: signature, for: Data("other".utf8), publicKey: publicKey))
        let otherKey = try MLDSA44Ed25519.publicKey(seeds: randomSeeds())
        XCTAssertFalse(MLDSA44Ed25519.isValid(signature: signature, for: message, publicKey: otherKey))
    }

    func testWrongSeedLengthThrows() {
        XCTAssertThrowsError(try MLDSA44Ed25519.publicKey(seeds: Data(count: 32)))
        XCTAssertThrowsError(try MLDSA44Ed25519.sign(Data(), seeds: Data(count: 65)))
    }

    /// Paprika signs with a key OpenSSH generated, and OpenSSH checks it.
    /// Also covers the other directions: our public key derivation must
    /// match OpenSSH's, and we must accept OpenSSH's own signature.
    func testAgreesWithOpenSSH() throws {
        let keyType = try installedHybridKeyType(self)
        let dir = try scratchDirectory()
        let keyFile = dir.appendingPathComponent("id")
        let generate = try runTool("/usr/bin/ssh-keygen",
                                   ["-q", "-t", "mldsa44-ed25519", "-N", "", "-C", "", "-f", keyFile.path])
        XCTAssertEqual(generate.status, 0, generate.errors)

        // Pull the public key and the seeds out of the unencrypted
        // private key file (OpenSSH PROTOCOL.key).
        let armored = try String(contentsOf: keyFile, encoding: .utf8)
            .split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        let file = try XCTUnwrap(Data(base64Encoded: armored))
        let magic = Data("openssh-key-v1\0".utf8)
        XCTAssertEqual(file.prefix(magic.count), magic)
        var outer = SSHReader(data: Data(file.dropFirst(magic.count)))
        XCTAssertEqual(try outer.readString(), "none")   // cipher
        _ = try outer.readString()                       // kdf
        _ = try outer.readData()                         // kdf options
        XCTAssertEqual(try outer.readUInt32(), 1)        // number of keys
        _ = try outer.readData()                         // public key blob
        var inner = SSHReader(data: try outer.readData())
        _ = try inner.readUInt32()                       // check
        _ = try inner.readUInt32()                       // check
        XCTAssertEqual(try inner.readString(), keyType)
        let theirPublicKey = try inner.readData()
        let seeds = try inner.readData()

        XCTAssertEqual(try MLDSA44Ed25519.publicKey(seeds: seeds), theirPublicKey)

        // Our signature, in an SSHSIG file, checked by ssh-keygen.
        let message = Data("checked by OpenSSH\n".utf8)
        let signature = try MLDSA44Ed25519.sign(sshsigSignedData(message: message, namespace: "file"), seeds: seeds)
        var keyBlob = SSHWriter()
        keyBlob.write(keyType)
        keyBlob.write(theirPublicKey)
        var signatureBlob = SSHWriter()
        signatureBlob.write(keyType)
        signatureBlob.write(signature)
        var sshsig = SSHWriter()
        sshsig.writeRaw(Data("SSHSIG".utf8))
        sshsig.write(UInt32(1))
        sshsig.write(keyBlob.data)
        sshsig.write("file")
        sshsig.write("")
        sshsig.write("sha512")
        sshsig.write(signatureBlob.data)
        let ours = dir.appendingPathComponent("ours.sig")
        try """
            -----BEGIN SSH SIGNATURE-----
            \(sshsig.data.base64EncodedString(options: [.lineLength76Characters, .endLineWithLineFeed]))
            -----END SSH SIGNATURE-----

            """.write(to: ours, atomically: true, encoding: .utf8)
        let verify = try runTool("/usr/bin/ssh-keygen", ["-Y", "check-novalidate", "-n", "file", "-s", ours.path],
                                 input: message)
        XCTAssertEqual(verify.status, 0, "ssh-keygen rejected Paprika's signature: \(verify.errors)")

        // OpenSSH's signature, checked by us.
        let messageFile = dir.appendingPathComponent("message")
        try message.write(to: messageFile)
        let sign = try runTool("/usr/bin/ssh-keygen", ["-Y", "sign", "-f", keyFile.path, "-n", "file", messageFile.path])
        XCTAssertEqual(sign.status, 0, sign.errors)
        let theirArmored = try String(contentsOf: dir.appendingPathComponent("message.sig"), encoding: .utf8)
            .split(separator: "\n").filter { !$0.hasPrefix("-----") }.joined()
        var theirs = SSHReader(data: Data(try XCTUnwrap(Data(base64Encoded: theirArmored)).dropFirst(6)))
        _ = try theirs.readUInt32()   // version
        _ = try theirs.readData()     // public key
        _ = try theirs.readString()   // namespace
        _ = try theirs.readString()   // reserved
        XCTAssertEqual(try theirs.readString(), "sha512")
        var theirSignature = SSHReader(data: try theirs.readData())
        XCTAssertEqual(try theirSignature.readString(), keyType)
        XCTAssertTrue(MLDSA44Ed25519.isValid(
            signature: try theirSignature.readData(),
            for: sshsigSignedData(message: message, namespace: "file"),
            publicKey: theirPublicKey))
    }
}

// MARK: - Wrapped post-quantum keys

final class PostQuantumKeyStoreTests: XCTestCase {
    /// A store in a scratch directory whose wrapping key needs no Touch ID.
    /// Skips where there is no Secure Enclave to wrap with (CI runners).
    private func makeStore() throws -> (PostQuantumKeyStore, URL) {
        guard #available(macOS 26.0, *), SecureEnclave.isAvailable else {
            throw XCTSkip("needs macOS 26 and a Secure Enclave")
        }
        let dir = try scratchDirectory()
        return (PostQuantumKeyStore(storage: DirectoryRecordStorage(directory: dir), requireBiometry: false), dir)
    }

    func testGenerateSignAndDelete() throws {
        let (store, _) = try makeStore()
        let publicKey = try store.generate(name: "pq")
        XCTAssertEqual(try store.names(), ["pq"])
        XCTAssertEqual(try store.publicKey(name: "pq"), publicKey)

        let message = Data("wrapped key".utf8)
        let signature = try store.sign(data: message, name: "pq", reason: "test")
        XCTAssertTrue(MLDSA44Ed25519.isValid(signature: signature, for: message, publicKey: publicKey))

        try store.delete(name: "pq")
        XCTAssertEqual(try store.names(), [])
        XCTAssertThrowsError(try store.sign(data: message, name: "pq", reason: "test"))
    }

    func testStoredRecordHoldsNoPlaintextSeeds() throws {
        let (store, dir) = try makeStore()
        try store.generate(name: "pq")
        let file = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil).first)
        let record = try JSONDecoder().decode(PostQuantumKeyStore.Record.self, from: Data(contentsOf: file))
        // 64 bytes of seeds plus AES-GCM's 12-byte nonce and 16-byte tag.
        XCTAssertEqual(record.sealedSeeds.count, MLDSA44Ed25519.seedLength + 28)
        // The sealed bytes are not usable as seeds for this public key.
        let body = record.sealedSeeds.dropFirst(12).prefix(MLDSA44Ed25519.seedLength)
        XCTAssertNotEqual(try MLDSA44Ed25519.publicKey(seeds: Data(body)), record.publicKey)
    }

    func testTamperedRecordIsRejected() throws {
        let (store, dir) = try makeStore()
        try store.generate(name: "pq")
        let file = try XCTUnwrap(FileManager.default.contentsOfDirectory(at: dir, includingPropertiesForKeys: nil).first)
        var record = try JSONDecoder().decode(PostQuantumKeyStore.Record.self, from: Data(contentsOf: file))

        // Swapping in another public key must not yield signatures for it.
        record.publicKey = try MLDSA44Ed25519.publicKey(seeds: Data(repeating: 7, count: MLDSA44Ed25519.seedLength))
        try JSONEncoder().encode(record).write(to: file)
        XCTAssertThrowsError(try store.sign(data: Data("x".utf8), name: "pq", reason: "test")) { error in
            guard case PostQuantumKeyStore.Failure.corrupt = error else { return XCTFail("unexpected error: \(error)") }
        }
    }

    func testNamesAreSharedWithEnclaveKeys() throws {
        // "test-key" is MockKeyManager's enclave-style key.
        XCTAssertThrowsError(try MockKeyManager().generatePostQuantumKey(name: "test-key")) { error in
            guard case KeyManagerError.alreadyExists("test-key") = error else { return XCTFail("unexpected error: \(error)") }
        }

        let (store, _) = try makeStore()
        let manager = PostQuantumOnlyKeyManager(postQuantum: store)
        try manager.generatePostQuantumKey(name: "pq")
        XCTAssertThrowsError(try manager.generatePostQuantumKey(name: "pq"))
        XCTAssertThrowsError(try manager.generateKey(name: "pq")) { error in
            guard case KeyManagerError.alreadyExists("pq") = error else { return XCTFail("unexpected error: \(error)") }
        }
        XCTAssertTrue(try manager.isPostQuantum(name: "pq"))
        XCTAssertEqual(try manager.allKeyNames(), ["pq"])
    }

    func testPostQuantumGitSigningAlwaysAsks() throws {
        let (store, _) = try makeStore()
        let manager = PostQuantumOnlyKeyManager(postQuantum: store)
        try manager.generatePostQuantumKey(name: "pq")
        let approver = ScriptedApprover()
        let socket = try startAgent(manager, approver: approver)
        var request = SSHWriter()
        request.write(UInt8(13))
        request.write(try XCTUnwrap(manager.publicKeyBlob(name: "pq")))
        request.write(sshsigSignedData(message: Data("commit".utf8), namespace: "git"))
        request.write(UInt32(0))
        offMain {
            let client = try RawAgentClient(path: socket)
            for _ in 0..<2 {
                client.send(agentFrame(request.data))
                XCTAssertEqual(client.readFrame()?.first, 14)
            }
        }
        XCTAssertEqual(approver.requests.map { $0.session != nil }, [false, false])
    }

    func testAgentServesThePostQuantumKey() throws {
        let (store, _) = try makeStore()
        let manager = PostQuantumOnlyKeyManager(postQuantum: store)
        try manager.generatePostQuantumKey(name: "pq")
        let socket = try startAgent(manager)
        let expectedBlob = try XCTUnwrap(manager.publicKeyBlob(name: "pq"))
        let publicKey = try XCTUnwrap(store.publicKey(name: "pq"))

        offMain {
            let client = try RawAgentClient(path: socket)
            defer { client.close() }

            // Identities: one key, of the hybrid type.
            client.send(agentFrame(Data([11])))
            var identities = SSHReader(data: try XCTUnwrap(client.readFrame()))
            XCTAssertEqual(try identities.readByte(), 12)
            XCTAssertEqual(try identities.readUInt32(), 1)
            let blob = try identities.readData()
            XCTAssertEqual(blob, expectedBlob)
            XCTAssertEqual(try identities.readString(), "pq")

            // Sign: the reply carries a hybrid signature that verifies.
            let message = Data("through the agent".utf8)
            var request = SSHWriter()
            request.write(UInt8(13))
            request.write(blob)
            request.write(message)
            request.write(UInt32(0))
            client.send(agentFrame(request.data))
            var reply = SSHReader(data: try XCTUnwrap(client.readFrame()))
            XCTAssertEqual(try reply.readByte(), 14)
            var signature = SSHReader(data: try reply.readData())
            XCTAssertEqual(try signature.readString(), "ssh-mldsa44-ed25519")
            XCTAssertTrue(MLDSA44Ed25519.isValid(signature: try signature.readData(), for: message, publicKey: publicKey))
        }
    }

    /// The whole path with the real client. Runs only where OpenSSH knows
    /// the final key type name (10.6 and later).
    func testOpenSSHAcceptsThePostQuantumKeyThroughTheAgent() throws {
        guard try installedHybridKeyType(self) == MLDSA44Ed25519.sshKeyType else {
            throw XCTSkip("the installed OpenSSH predates the final ssh-mldsa44-ed25519 name (needs 10.6)")
        }
        let (store, _) = try makeStore()
        let manager = PostQuantumOnlyKeyManager(postQuantum: store)
        try manager.generatePostQuantumKey(name: "pq")
        try assertOpenSSHSignsAndVerifies(keyManager: manager, name: "pq")
    }
}
