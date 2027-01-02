import XCTest
import CryptoKit
@testable import PaprikaCore
import Network
import Security
import LocalAuthentication

class MockKeyManager: KeyManager {
    var policy: SessionPolicy?
    override func sessionPolicy(_ fingerprint: String) -> SessionPolicy? { policy }

    // Keep a persistent key for the test session
    private var testKey: SecKey?
    let curve: ECCurve

    override convenience init() {
        self.init(curve: .p256)
    }

    /// A software key on `curve`, standing in for a Secure Enclave key.
    init(curve: ECCurve) {
         self.curve = curve
         // Never the real keychain: an empty scratch store for post-quantum keys.
         super.init(postQuantum: scratchPostQuantumStore())
         let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: curve.bits
        ]
        var error: Unmanaged<CFError>?
        testKey = SecKeyCreateRandomKey(attributes as CFDictionary, &error)
    }

    override func listKeys() throws -> [String] {
        return ["test-key"]
    }
    
    override func getKey(name: String) throws -> SecKey? {
        if name == "test-key" {
            return testKey
        }
        return nil
    }
    
    override func getPublicKeyData(key: SecKey) -> Data? {
        guard let publicKey = SecKeyCopyPublicKey(key) else { return nil }
        var error: Unmanaged<CFError>?
        return SecKeyCopyExternalRepresentation(publicKey, &error) as Data?
    }
    
    // Keep production key matching and signature creation under test.
    override func signingKey(name: String, context: LAContext) throws -> SecKey {
        guard let key = try getKey(name: name) else { throw KeyManagerError.itemNotFound }
        return key
    }
}

/// A post-quantum key store in a temp directory, with no Touch ID
/// requirement on its wrapping key. KeyManager defaults to the user's
/// keychain, which tests must never read or write.
func scratchPostQuantumStore() -> PostQuantumKeyStore {
    PostQuantumKeyStore(
        storage: DirectoryRecordStorage(directory: FileManager.default.temporaryDirectory
            .appendingPathComponent("paprika-test-pq-\(UUID().uuidString)")),
        requireBiometry: false)
}

/// Audit log in a temp file. AgentServer defaults to the user's real
/// ~/Library/Logs/paprika/signatures.log, which tests must never append to.
func scratchAuditLog() -> AuditLog {
    AuditLog(path: FileManager.default.temporaryDirectory
        .appendingPathComponent("paprika-test-audit-\(UUID().uuidString).log"))
}

final class AgentProtocolTests: XCTestCase {
    func testRequestIdentities() throws {
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let keyManager = MockKeyManager()
        let server = AgentServer(socketPath: socketPath, keyManager: keyManager, auditLog: scratchAuditLog())
        
        try server.start()
        
        let expectation = self.expectation(description: "Identities Received")
        
        let connection = NWConnection(to: .unix(path: socketPath), using: .tcp)
        
        connection.stateUpdateHandler = { state in
            if case .ready = state {
                // Send SSH2_AGENTC_REQUEST_IDENTITIES (11)
                // Payload: [Byte 11]
                let payload = Data([11])
                
                // Packet: [UInt32 Length] [Payload]
                var packet = Data()
                var length = UInt32(payload.count).bigEndian
                withUnsafeBytes(of: &length) { packet.append(contentsOf: $0) }
                packet.append(payload)
                
                connection.send(content: packet, completion: .contentProcessed { _ in })
                
                // Read Response
                // First read length
                connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { content, _, _, _ in
                    guard let content = content else { return }
                    let len = content.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
                    
                    // Read Body
                    connection.receive(minimumIncompleteLength: Int(len), maximumLength: Int(len)) { body, _, _, _ in
                        guard let body = body else { return }
                        var reader = SSHReader(data: body)
                        
                        do {
                            let type = try reader.readByte()
                            XCTAssertEqual(type, 12) // SSH2_AGENT_IDENTITIES_ANSWER
                            
                            let count = try reader.readUInt32()
                            XCTAssertEqual(count, 1)
                            
                            let blob = try reader.readData()
                            XCTAssertFalse(blob.isEmpty)
                            
                            let comment = try reader.readString()
                            XCTAssertEqual(comment, "test-key")
                            
                            expectation.fulfill()
                        } catch {
                            XCTFail("Decoding failed: \(error)")
                        }
                    }
                }
            }
        }
        
        connection.start(queue: .global())
        
        waitForExpectations(timeout: 5, handler: nil)
        server.stop()
    }
    
    func testSignRequest() throws {
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let keyManager = MockKeyManager()
        let server = AgentServer(socketPath: socketPath, keyManager: keyManager, auditLog: scratchAuditLog())
        try server.start()
        
        let expectation = self.expectation(description: "Signature Received")
        
        let connection = NWConnection(to: .unix(path: socketPath), using: .tcp)
        connection.stateUpdateHandler = { state in
            if case .ready = state {
                self.getIdentity(connection: connection) { blob in
                    var writer = SSHWriter()
                    writer.write(UInt8(13)) // SSH2_AGENTC_SIGN_REQUEST
                    writer.write(blob)
                    writer.write("Hello World".data(using: .utf8)!)
                    writer.write(UInt32(0)) // Flags
                    
                    var packet = Data()
                    var length = UInt32(writer.data.count).bigEndian
                    withUnsafeBytes(of: &length) { packet.append(contentsOf: $0) }
                    packet.append(writer.data)
                    
                    connection.send(content: packet, completion: .contentProcessed { _ in })
                    
                    connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { content, _, _, _ in
                        guard let content = content else { return }
                        let len = content.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
                        connection.receive(minimumIncompleteLength: Int(len), maximumLength: Int(len)) { body, _, _, _ in
                            guard let body = body else { return }
                            var reader = SSHReader(data: body)
                            let type = try? reader.readByte()
                            XCTAssertEqual(type, 14, "Expected SSH2_AGENT_SIGN_RESPONSE")
                            
                            let sigBlob = try? reader.readData()
                            XCTAssertNotNil(sigBlob)
                            // Verify sigBlob structure? [string format] ...
                            if let sigBlob = sigBlob {
                                var sigReader = SSHReader(data: sigBlob)
                                let format = try? sigReader.readString()
                                XCTAssertEqual(format, "ecdsa-sha2-nistp256")
                            }
                            
                            expectation.fulfill()
                        }
                    }
                }
            }
        }
        connection.start(queue: .global())
        waitForExpectations(timeout: 5, handler: nil)
        server.stop()
    }
    
    func getIdentity(connection: NWConnection, completion: @escaping (Data) -> Void) {
        var writer = SSHWriter()
        writer.write(UInt8(11))
        var packet = Data()
        var length = UInt32(writer.data.count).bigEndian
        withUnsafeBytes(of: &length) { packet.append(contentsOf: $0) }
        packet.append(writer.data)
        
        connection.send(content: packet, completion: .contentProcessed { _ in })
        
        connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { content, _, _, _ in
            guard let content = content else { return }
            let len = content.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
            connection.receive(minimumIncompleteLength: Int(len), maximumLength: Int(len)) { body, _, _, _ in
                var reader = SSHReader(data: body!)
                _ = try? reader.readByte()
                _ = try? reader.readUInt32()
                if let blob = try? reader.readData() {
                    completion(blob)
                }
            }
        }
    }
}

final class AuditLogTests: XCTestCase {
    func testSessionOriginKeepsTheFullPathOnOneLine() {
        let parent = "/Users/" + String(repeating: "a", count: 90)
        let origin = PeerProcess.Origin(id: .init(pid: 123, started: 1),
                                        process: .init(name: "git", path: parent + "/x\u{1B}\n/git"))
        XCTAssertEqual(origin.auditDescription, "git (\(parent)/x??/git, pid 123)")
    }

    func testTerminalAuditProtectsAllFieldsWithoutChangingJSON() throws {
        let path = try scratchDirectory().appendingPathComponent("signatures.log")
        let log = AuditLog(path: path)
        let id = UUID()
        let tail = String(repeating: "a", count: 128) + " session signature 2 of 2"
        let entry = AuditLog.Entry(ts: "time\r", key: "key\u{1B}", data_sha256: "hash",
                                   context: "context\u{9B}\u{2028}\u{202E}" + tail, approval: "session\n",
                                   session: id, action: nil, prev_sha256: "prev")
        let bytes = try JSONEncoder().encode(entry)
        try bytes.write(to: path)
        let stored = try XCTUnwrap(log.readAll().first)
        XCTAssertEqual(stored.terminalLine, "  time?  key?  [session? \(id)] context???\(tail)")
        XCTAssertEqual(stored.context, entry.context)
        XCTAssertEqual(try Data(contentsOf: path), bytes)
    }

    func testTerminalAuditHandlesEntriesBeforeSessions() throws {
        let json = #"{"ts":"then","key":"key\tname","data_sha256":"hash","context":"old\nentry","prev_sha256":"prev"}"#
        let entry = try JSONDecoder().decode(AuditLog.Entry.self, from: Data(json.utf8))
        XCTAssertEqual(entry.terminalLine, "  then  key?name  old?entry")
    }

    func testAppendAndChain() throws {
        let path = URL(fileURLWithPath: "/tmp/paprika-audit-\(UUID().uuidString.prefix(8)).log")
        defer { try? FileManager.default.removeItem(at: path) }

        let log = AuditLog(path: path)
        log.record(keyName: "test", data: Data("first".utf8), context: "ctx one")
        let session = UUID()
        log.record(keyName: "test", data: Data("second".utf8), context: "ctx two", approval: "touch", session: session)
        log.record(keyName: "test", data: Data("third".utf8), context: "ctx three", approval: "session", session: session)

        let entries = log.readAll()
        let rawLines = log.readRawLines()
        XCTAssertEqual(entries.count, 3)
        XCTAssertEqual(rawLines.count, 3)

        XCTAssertEqual(entries.map(\.approval), [nil, "touch", "session"])
        XCTAssertEqual(entries.map(\.session), [nil, session, session])
        XCTAssertEqual(entries[0].key, "test")
        XCTAssertEqual(entries[0].context, "ctx one")
        XCTAssertEqual(entries[1].context, "ctx two")
        XCTAssertEqual(entries[2].context, "ctx three")

        // Verify the hash chain: each entry's prev_sha256 should equal
        // SHA256(previous line's raw bytes without the trailing \n).
        func sha256Hex(_ s: String) -> String {
            SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
        }

        XCTAssertEqual(entries[0].prev_sha256, sha256Hex(""),
                       "first entry should anchor to SHA256(empty)")
        XCTAssertEqual(entries[1].prev_sha256, sha256Hex(rawLines[0]),
                       "second entry should back-link to sha256 of line 1")
        XCTAssertEqual(entries[2].prev_sha256, sha256Hex(rawLines[1]),
                       "third entry should back-link to sha256 of line 2")
    }

    func testSpecialCharactersInContextRoundTrip() throws {
        let path = URL(fileURLWithPath: "/tmp/paprika-audit-\(UUID().uuidString.prefix(8)).log")
        defer { try? FileManager.default.removeItem(at: path) }

        let log = AuditLog(path: path)
        // JSON encoding handles tabs, newlines, quotes, backslashes,
        // and unicode natively — no sanitization needed on our side.
        // Round-trip must preserve the exact original context.
        let gnarly = "evil\tctx\nwith\"quotes\\and\r\nnewlines\u{1F600}"
        log.record(keyName: "k", data: Data("x".utf8), context: gnarly)

        let entries = log.readAll()
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries[0].context, gnarly,
                       "JSON escaping should round-trip special characters losslessly")
    }

    func testRawLinesAreValidJSON() throws {
        let path = URL(fileURLWithPath: "/tmp/paprika-audit-\(UUID().uuidString.prefix(8)).log")
        defer { try? FileManager.default.removeItem(at: path) }

        let log = AuditLog(path: path)
        log.record(keyName: "k", data: Data("x".utf8), context: "c")

        let rawLines = log.readRawLines()
        XCTAssertEqual(rawLines.count, 1)
        // Should parse as JSON
        let parsed = try JSONSerialization.jsonObject(with: Data(rawLines[0].utf8))
        XCTAssertTrue(parsed is [String: Any])
    }

    func testConcurrentWritesAreSerializedAndChained() throws {
        let path = URL(fileURLWithPath: "/tmp/paprika-audit-\(UUID().uuidString.prefix(8)).log")
        defer { try? FileManager.default.removeItem(at: path) }

        let log = AuditLog(path: path)

        // Dispatch 20 record calls across 4 concurrent writer threads.
        // AuditLog's internal serial queue should keep them ordered and
        // each entry's prev_sha256 should chain to the previous line.
        let group = DispatchGroup()
        for i in 0..<20 {
            DispatchQueue.global().async(group: group) {
                log.record(
                    keyName: "test",
                    data: Data("payload-\(i)".utf8),
                    context: "ctx \(i)"
                )
            }
        }
        group.wait()

        let entries = log.readAll()
        let rawLines = log.readRawLines()
        XCTAssertEqual(entries.count, 20, "all 20 concurrent writes should have landed")
        XCTAssertEqual(rawLines.count, 20)

        // Verify the chain is intact top-to-bottom. Each line's
        // prev_sha256 must equal sha256(previous raw line bytes), or
        // sha256("") for the first entry.
        func sha256Hex(_ s: String) -> String {
            SHA256.hash(data: Data(s.utf8)).map { String(format: "%02x", $0) }.joined()
        }
        let emptyHash = sha256Hex("")
        XCTAssertEqual(entries[0].prev_sha256, emptyHash)
        for i in 1..<entries.count {
            XCTAssertEqual(
                entries[i].prev_sha256, sha256Hex(rawLines[i - 1]),
                "chain break at entry \(i)")
        }
    }
}

final class SignContextParserTests: XCTestCase {
    func testSSHSIGGitNamespace() {
        // SSHSIG signed data: magic + namespace + reserved + hash algo + H(msg).
        // (No version field; that's only in the armored signature.)
        var blob = SSHWriter()
        blob.writeRaw(Data("SSHSIG".utf8))
        blob.write("git")                  // namespace
        blob.write("")                     // reserved
        blob.write("sha512")               // hash algo
        blob.write(Data([0x01, 0x02]))     // H(message)

        let reason = AgentServer.signContextDescription(for: blob.data)
        XCTAssertEqual(reason, "Paprika: sign git commit or tag")
    }

    func testSSHSIGFileNamespace() {
        var blob = SSHWriter()
        blob.writeRaw(Data("SSHSIG".utf8))
        blob.write("file")
        blob.write("")
        blob.write("sha512")
        blob.write(Data([0x00]))

        XCTAssertEqual(
            AgentServer.signContextDescription(for: blob.data),
            "Paprika: sign file"
        )
    }

    func testSSHAuthRequest() {
        // Construct what ssh normally passes as data-to-sign for publickey auth:
        //   session_id, 50, username, service, "publickey", TRUE, algo, pubkey
        var blob = SSHWriter()
        blob.write(Data(repeating: 0xAB, count: 32))   // session id
        blob.write(UInt8(50))                          // SSH_MSG_USERAUTH_REQUEST
        blob.write("klobucar")                         // username
        blob.write("ssh-connection")                   // service
        blob.write("publickey")                        // method
        blob.write(UInt8(1))                           // has signature (TRUE)
        blob.write("ecdsa-sha2-nistp256")              // algo
        blob.write(Data([0x04, 0x05, 0x06]))           // public key blob

        let reason = AgentServer.signContextDescription(for: blob.data)
        XCTAssertEqual(reason, "Paprika: SSH auth as klobucar (ssh-connection)")
    }

    func testUnknownPayloadFallback() {
        let reason = AgentServer.signContextDescription(for: Data([0xFF, 0xFE, 0xFD]))
        XCTAssertEqual(reason, "Paprika: authorize SSH signing")
    }

    func testSSHAuthTruncatedInput() {
        // Starts looking like an SSH publickey auth request (length-prefixed
        // session id + byte 50) but is cut off before username/service are
        // readable. Should fall back cleanly, not crash.
        var blob = SSHWriter()
        blob.write(Data(repeating: 0xAB, count: 32))  // session id
        blob.write(UInt8(50))                         // SSH_MSG_USERAUTH_REQUEST
        // ...and nothing else. Parser should give up and return the generic.

        let reason = AgentServer.signContextDescription(for: blob.data)
        XCTAssertEqual(reason, "Paprika: authorize SSH signing")
    }

    func testSSHAuthWrongMethod() {
        // All fields present but method is "password" instead of "publickey".
        // We only understand publickey signing; anything else should fall back.
        var blob = SSHWriter()
        blob.write(Data(repeating: 0x01, count: 32))
        blob.write(UInt8(50))
        blob.write("klobucar")
        blob.write("ssh-connection")
        blob.write("password")                        // wrong method
        blob.write(UInt8(1))
        blob.write("ecdsa-sha2-nistp256")
        blob.write(Data([0x04]))

        let reason = AgentServer.signContextDescription(for: blob.data)
        XCTAssertEqual(reason, "Paprika: authorize SSH signing")
    }
}

final class SSHWireProtocolTests: XCTestCase {
    func testReadByteRoundTrip() throws {
        var w = SSHWriter()
        w.write(UInt8(0x42))
        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readByte(), 0x42)
    }

    func testReadUInt32RoundTrip() throws {
        var w = SSHWriter()
        w.write(UInt32(0x12345678))
        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readUInt32(), 0x12345678)
    }

    func testReadStringRoundTrip() throws {
        var w = SSHWriter()
        w.write("hello world")
        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readString(), "hello world")
    }

    func testReadDataRoundTrip() throws {
        let original = Data([0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01])
        var w = SSHWriter()
        w.write(original)
        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readData(), original)
    }

    func testReadEmptyString() throws {
        var w = SSHWriter()
        w.write("")                     // length=0 then no bytes
        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readString(), "")
    }

    func testReadEmptyData() throws {
        var w = SSHWriter()
        w.write(Data())                 // length=0 then no bytes
        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readData(), Data())
    }

    func testReadBeyondEndThrows() {
        // length prefix claims 100 bytes, but only 4 bytes of body follow.
        var buf = Data()
        buf.append(contentsOf: [0x00, 0x00, 0x00, 0x64])   // uint32 100 BE
        buf.append(contentsOf: [0xAA, 0xBB, 0xCC, 0xDD])   // only 4 bytes
        var r = SSHReader(data: buf)
        XCTAssertThrowsError(try r.readData()) { error in
            guard let ssh = error as? SSHError else {
                XCTFail("wrong error type: \(error)")
                return
            }
            XCTAssertEqual(ssh, .notEnoughData)
        }
    }

    func testReadByteAtEndThrows() {
        var r = SSHReader(data: Data())
        XCTAssertThrowsError(try r.readByte())
    }

    func testReadInvalidUTF8Throws() {
        // Length prefix = 3, bytes = 0xFF 0xFE 0xFD (invalid UTF-8)
        var buf = Data()
        buf.append(contentsOf: [0x00, 0x00, 0x00, 0x03])
        buf.append(contentsOf: [0xFF, 0xFE, 0xFD])
        var r = SSHReader(data: buf)
        XCTAssertThrowsError(try r.readString()) { error in
            guard let ssh = error as? SSHError else {
                XCTFail("wrong error type: \(error)")
                return
            }
            XCTAssertEqual(ssh, .invalidString)
        }
    }

    func testComplexRoundTrip() throws {
        // Mix of types in sequence, like a real SSH message body
        var w = SSHWriter()
        w.write(UInt8(13))               // message type
        w.write("key-name")              // string
        w.write(UInt32(42))              // flags
        w.write(Data([0x01, 0x02]))      // data blob
        w.write("")                      // empty string

        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readByte(), 13)
        XCTAssertEqual(try r.readString(), "key-name")
        XCTAssertEqual(try r.readUInt32(), 42)
        XCTAssertEqual(try r.readData(), Data([0x01, 0x02]))
        XCTAssertEqual(try r.readString(), "")
    }
}

final class MpintTests: XCTestCase {
    func testNormalValue() {
        var w = SSHWriter()
        // Value 0x010203 — no leading zeros, top bit clear
        AgentServer.writeMpint(Data([0x01, 0x02, 0x03]), to: &w)
        var r = SSHReader(data: w.data)
        let bytes = try? r.readData()
        XCTAssertEqual(bytes, Data([0x01, 0x02, 0x03]))
    }

    func testLeadingZerosStripped() {
        var w = SSHWriter()
        // 00 00 01 02 should collapse to 01 02
        AgentServer.writeMpint(Data([0x00, 0x00, 0x01, 0x02]), to: &w)
        var r = SSHReader(data: w.data)
        let bytes = try? r.readData()
        XCTAssertEqual(bytes, Data([0x01, 0x02]))
    }

    func testHighBitSetGetsSignByte() {
        var w = SSHWriter()
        // 80 01 has the high bit set; mpint would misread as negative
        // without a leading zero byte, so writer should prepend one.
        AgentServer.writeMpint(Data([0x80, 0x01]), to: &w)
        var r = SSHReader(data: w.data)
        let bytes = try? r.readData()
        XCTAssertEqual(bytes, Data([0x00, 0x80, 0x01]))
    }

    func testZeroValue() {
        var w = SSHWriter()
        // RFC 4251 §5: zero is stored as a string with zero bytes of data.
        AgentServer.writeMpint(Data([0x00]), to: &w)
        var r = SSHReader(data: w.data)
        let bytes = try? r.readData()
        XCTAssertEqual(bytes, Data())
    }

    func testLeadingZeroThenHighBit() {
        // An r or s of 00 8x ... (about 1 in 256 signatures) used to trap:
        // stripping the zero left a slice, and inserting the sign byte at
        // index 0 of that slice is out of bounds.
        var w = SSHWriter()
        AgentServer.writeMpint(Data([0x00, 0x80, 0x01]), to: &w)
        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readData(), Data([0x00, 0x80, 0x01]))
    }

    func testManyLeadingZerosThenHighBit() {
        var w = SSHWriter()
        AgentServer.writeMpint(Data([0x00, 0x00, 0x00, 0xFF]), to: &w)
        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readData(), Data([0x00, 0xFF]))
    }

    func testSliceInput() {
        // A Data slice whose startIndex isn't 0.
        let slice = Data([0xAA, 0x00, 0x90]).dropFirst()
        var w = SSHWriter()
        AgentServer.writeMpint(slice, to: &w)
        var r = SSHReader(data: w.data)
        XCTAssertEqual(try r.readData(), Data([0x00, 0x90]))
    }
}

final class ProtocolDefenseTests: XCTestCase {
    func testOversizedLengthCloses() throws {
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let server = AgentServer(socketPath: socketPath, keyManager: MockKeyManager(), auditLog: scratchAuditLog())
        try server.start()
        defer { server.stop() }

        let expectation = self.expectation(description: "Connection closed")
        // The receive callback and the state handler can both observe the
        // close; either one is the outcome we want.
        expectation.assertForOverFulfill = false

        let connection = NWConnection(to: .unix(path: socketPath), using: .tcp)
        connection.stateUpdateHandler = { state in
            if case .ready = state {
                // Send a 4-byte header claiming maxMessageLength + 1 bytes.
                // Server should reject the frame and cancel the connection.
                var header = Data()
                var badLen = (AgentServer.maxMessageLength + 1).bigEndian
                withUnsafeBytes(of: &badLen) { header.append(contentsOf: $0) }
                connection.send(content: header, completion: .contentProcessed { _ in })

                // Try to receive anything; we expect either 0 bytes and
                // a completed flag, or an error — both indicate the server
                // closed the connection rather than buffering the fake frame.
                connection.receive(minimumIncompleteLength: 1, maximumLength: 4) { _, _, isComplete, error in
                    if isComplete || error != nil {
                        expectation.fulfill()
                    }
                }
            } else if case .failed = state {
                expectation.fulfill()
            } else if case .cancelled = state {
                expectation.fulfill()
            }
        }
        connection.start(queue: .global())

        waitForExpectations(timeout: 5)
    }

    func testUnknownMessageTypeReturnsFailure() throws {
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let server = AgentServer(socketPath: socketPath, keyManager: MockKeyManager(), auditLog: scratchAuditLog())
        try server.start()
        defer { server.stop() }

        let expectation = self.expectation(description: "Got failure byte")

        let connection = NWConnection(to: .unix(path: socketPath), using: .tcp)
        connection.stateUpdateHandler = { state in
            if case .ready = state {
                // Packet: [uint32 length=1] [byte 99]
                var packet = Data()
                var length = UInt32(1).bigEndian
                withUnsafeBytes(of: &length) { packet.append(contentsOf: $0) }
                packet.append(0x63) // 99 — not a valid message type
                connection.send(content: packet, completion: .contentProcessed { _ in })

                // Read the length-prefixed failure response
                connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { lenBytes, _, _, _ in
                    guard let lenBytes = lenBytes else { return }
                    let len = lenBytes.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
                    connection.receive(minimumIncompleteLength: Int(len), maximumLength: Int(len)) { body, _, _, _ in
                        guard let body = body, body.count == 1 else { return }
                        XCTAssertEqual(body[body.startIndex], 5, "expected SSH_AGENT_FAILURE byte")
                        expectation.fulfill()
                    }
                }
            }
        }
        connection.start(queue: .global())

        waitForExpectations(timeout: 5)
    }

    func testSignRequestWithUnknownKeyBlobReturnsFailure() throws {
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let server = AgentServer(socketPath: socketPath, keyManager: MockKeyManager(), auditLog: scratchAuditLog())
        try server.start()
        defer { server.stop() }

        let expectation = self.expectation(description: "Got failure byte")

        let connection = NWConnection(to: .unix(path: socketPath), using: .tcp)
        connection.stateUpdateHandler = { state in
            if case .ready = state {
                // SSH2_AGENTC_SIGN_REQUEST (13) with a blob that won't match
                // anything MockKeyManager can produce.
                var writer = SSHWriter()
                writer.write(UInt8(13))
                writer.write(Data(repeating: 0xAA, count: 64))     // bogus blob
                writer.write("data-to-sign".data(using: .utf8)!)
                writer.write(UInt32(0))                            // flags

                var packet = Data()
                var length = UInt32(writer.data.count).bigEndian
                withUnsafeBytes(of: &length) { packet.append(contentsOf: $0) }
                packet.append(writer.data)
                connection.send(content: packet, completion: .contentProcessed { _ in })

                connection.receive(minimumIncompleteLength: 4, maximumLength: 4) { lenBytes, _, _, _ in
                    guard let lenBytes = lenBytes else { return }
                    let len = lenBytes.withUnsafeBytes { $0.load(as: UInt32.self).bigEndian }
                    connection.receive(minimumIncompleteLength: Int(len), maximumLength: Int(len)) { body, _, _, _ in
                        guard let body = body, body.count == 1 else { return }
                        XCTAssertEqual(body[body.startIndex], 5, "expected SSH_AGENT_FAILURE for unknown key")
                        expectation.fulfill()
                    }
                }
            }
        }
        connection.start(queue: .global())

        waitForExpectations(timeout: 5)
    }
}
