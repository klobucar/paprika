import XCTest
import Darwin
import LocalAuthentication
@testable import PaprikaCore

/// Stands in for the approval window: records what it was shown and
/// answers as told.
final class ScriptedApprover: SignApprover {
    private let lock = NSLock()
    private var seen: [(request: SignApprovalRequest, context: LAContext)] = []
    private let answer: (@Sendable () -> Bool) throws -> Void

    /// `answer` gets the request's `isAbandoned`; returning approves.
    init(_ answer: @escaping (@Sendable () -> Bool) throws -> Void = { _ in }) {
        self.answer = answer
    }

    var requests: [SignApprovalRequest] { lock.withLock { seen.map(\.request) } }
    var contexts: [LAContext] { lock.withLock { seen.map(\.context) } }

    var minutes = 0

    func approve(_ request: SignApprovalRequest, context: LAContext,
                 isAbandoned: @escaping @Sendable () -> Bool) throws -> Int {
        XCTAssertFalse(Thread.isMainThread, "the main thread belongs to the window")
        lock.withLock { seen.append((request, context)) }
        try answer(isAbandoned)
        return minutes
    }
}

/// MockKeyManager that keeps the reason and context of each signature.
final class RecordingKeyManager: MockKeyManager {
    private let lock = NSLock()
    private var signed: [(reason: String, context: LAContext?)] = []
    var reasons: [String] { lock.withLock { signed.map(\.reason) } }
    var contexts: [LAContext?] { lock.withLock { signed.map(\.context) } }

    override func sign(data: Data, keyName: String, reason: String = "", context: LAContext? = nil,
                       expectedEnclaveKey: Data? = nil) throws -> Data {
        lock.withLock { signed.append((reason, context)) }
        return try super.sign(data: data, keyName: keyName, reason: reason, context: context)
    }
}

/// The data ssh asks an agent to sign for a publickey login.
func loginPayload(user: String, service: String = "ssh-connection") -> Data {
    var blob = SSHWriter()
    blob.write(Data(repeating: 0xAB, count: 32))
    blob.write(UInt8(50))
    blob.write(user)
    blob.write(service)
    blob.write("publickey")
    return blob.data
}

final class SignApprovalTests: XCTestCase {
    private func startServer(_ keyManager: KeyManager, approver: SignApprover,
                             auditLog: AuditLog = scratchAuditLog()) throws -> String {
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let server = AgentServer(socketPath: socketPath, keyManager: keyManager,
                                 auditLog: auditLog, approver: approver)
        try server.start()
        addTeardownBlock { server.stop(); unlink(socketPath) }
        return socketPath
    }

    func testApproverSeesTheRequestAndItsContextSigns() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let socketPath = try startServer(keyManager, approver: approver)

        let request = try signRequest(for: keyManager, data: loginPayload(user: "git"))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(request))
            XCTAssertEqual(client.readFrame()?.first, 14)
        }

        let blob = try XCTUnwrap(keyManager.publicKeyBlob(name: "test-key"))
        let requester = try XCTUnwrap(thisProcessAsRequester())
        let reason = "Paprika: SSH auth as git (ssh-connection), from \(requester)"
        XCTAssertEqual(approver.requests, [SignApprovalRequest(
            action: "SSH login as git",
            reason: reason,
            keyName: "test-key",
            keyType: "ECDSA P-256",
            keyInEnclave: true,
            fingerprint: SSHKeyFormat.fingerprint(blob: blob),
            requester: requester,
            // A login, over a connection the client didn't name.
            destination: SignDestination(host: nil))])
        XCTAssertEqual(keyManager.reasons, [reason])
        // The signature uses the very context the user approved in.
        XCTAssertEqual(keyManager.contexts.count, 1)
        XCTAssertTrue(keyManager.contexts.first.flatMap { $0 } === approver.contexts.first)
    }

    func testEveryRequestGetsItsOwnContext() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover()
        let socketPath = try startServer(keyManager, approver: approver)

        let request = try signRequest(for: keyManager, data: Data("twice".utf8))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            for _ in 0..<2 {
                client.send(agentFrame(request))
                XCTAssertEqual(client.readFrame()?.first, 14)
            }
        }
        XCTAssertEqual(approver.contexts.count, 2)
        XCTAssertFalse(approver.contexts[0] === approver.contexts[1])
    }

    func testDeniedRequestIsNotSignedOrLogged() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover { _ in throw SignApprovalError.denied("test said no") }
        let auditLog = scratchAuditLog()
        let socketPath = try startServer(keyManager, approver: approver, auditLog: auditLog)

        let request = try signRequest(for: keyManager, data: Data("no".utf8))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(request))
            XCTAssertEqual(client.readFrame(), Data([5]))
        }
        XCTAssertEqual(approver.requests.count, 1)
        XCTAssertEqual(keyManager.reasons, [])
        XCTAssertEqual(auditLog.readAll().count, 0)
    }

    func testUnavailableWindowLeavesTheSystemDialogToAsk() throws {
        let keyManager = RecordingKeyManager()
        let approver = ScriptedApprover { _ in throw SignApprovalError.unavailable("no Touch ID sensor") }
        let socketPath = try startServer(keyManager, approver: approver)

        let request = try signRequest(for: keyManager, data: Data("fallback".utf8))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(request))
            XCTAssertEqual(client.readFrame()?.first, 14)
        }
        // Signed all the same, with the context nobody has approved in.
        XCTAssertEqual(keyManager.contexts.count, 1)
        XCTAssertTrue(keyManager.contexts.first.flatMap { $0 } === approver.contexts.first)
    }

    func testClientLeavingWhileAskedIsNoticedAndNotSigned() throws {
        let keyManager = RecordingKeyManager()
        let asking = DispatchSemaphore(value: 0)
        let answered = DispatchSemaphore(value: 0)
        let approver = ScriptedApprover { isAbandoned in
            defer { answered.signal() }
            asking.signal()
            for _ in 0..<500 where !isAbandoned() { usleep(10_000) }
            if isAbandoned() { throw SignApprovalError.abandoned }
        }
        let socketPath = try startServer(keyManager, approver: approver)

        let request = try signRequest(for: keyManager, data: Data("gone".utf8))
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(request))
            XCTAssertEqual(asking.wait(timeout: .now() + 5), .success)
            client.close()
            XCTAssertEqual(answered.wait(timeout: .now() + 10), .success)
        }
        XCTAssertEqual(keyManager.reasons, [], "abandoned request must not be signed")
    }
}

final class SignPurposeTests: XCTestCase {
    private func sshsig(namespace: String) -> Data {
        var w = SSHWriter()
        w.writeRaw(Data("SSHSIG".utf8))
        w.write(namespace)
        return w.data
    }

    func testActionsForTheApprovalWindow() {
        XCTAssertEqual(SignPurpose(dataToSign: sshsig(namespace: "git")).action, "Sign a Git commit or tag")
        XCTAssertEqual(SignPurpose(dataToSign: sshsig(namespace: "file")).action, "Sign a file")
        XCTAssertEqual(SignPurpose(dataToSign: sshsig(namespace: "email")).action, "Sign data (namespace email)")
        XCTAssertEqual(SignPurpose(dataToSign: Data("SSHSIG".utf8)).action, "Sign data")
        XCTAssertEqual(SignPurpose(dataToSign: loginPayload(user: "git")).action, "SSH login as git")
        XCTAssertEqual(SignPurpose(dataToSign: loginPayload(user: "root", service: "odd")).action,
                       "SSH login as root (odd)")
        XCTAssertEqual(SignPurpose(dataToSign: Data([1, 2, 3])).action, "Sign unrecognized data")
    }

    func testClientTextIsPromptSafeInBothWordings() {
        let purpose = SignPurpose(dataToSign: loginPayload(user: "git\u{202E}\nroot"))
        XCTAssertEqual(purpose.action, "SSH login as git??root")
        XCTAssertEqual(purpose.reason, "Paprika: SSH auth as git??root (ssh-connection)")
    }

    func testKeyTypeNames() throws {
        let p384 = MockKeyManager(curve: .p384)
        XCTAssertEqual(SSHKeyFormat.keyTypeName(blob: try XCTUnwrap(p384.publicKeyBlob(name: "test-key"))),
                       "ECDSA P-384")
        var pq = SSHWriter()
        pq.write(MLDSA44Ed25519.sshKeyType)
        XCTAssertEqual(SSHKeyFormat.keyTypeName(blob: pq.data), "ML-DSA-44 + Ed25519")
        var other = SSHWriter()
        other.write("ssh-ed25519")
        XCTAssertEqual(SSHKeyFormat.keyTypeName(blob: other.data), "ssh-ed25519")
    }
}

extension SignApprovalTests {
    private func sshsig(_ namespace: String, byte: UInt8 = 1) -> Data {
        var writer = SSHWriter()
        writer.writeRaw(Data("SSHSIG".utf8))
        writer.write(namespace)
        writer.write("")
        writer.write("sha256")
        writer.write(Data(repeating: byte, count: 32))
        return writer.data
    }

    func testTimedApprovalAndAudit() throws {
        let manager = RecordingKeyManager()
        manager.policy = SessionPolicy(minutes: 30, revision: UUID())
        let approver = ScriptedApprover()
        approver.minutes = 15
        let log = scratchAuditLog()
        let path = try startServer(manager, approver: approver, auditLog: log)
        let messages = [sshsig("git"), sshsig("git", byte: 2), sshsig("git") + [0],
                        sshsig("git\n"), sshsig("file"), loginPayload(user: "git")]
        offMain {
            let client = try RawAgentClient(path: path)
            for message in messages {
                client.send(agentFrame(try signRequest(for: manager, data: message)))
                XCTAssertEqual(client.readFrame()?.first, 14)
            }
        }
        XCTAssertEqual(approver.requests.map(\.sessionLimit), [30, 0, 0, 30, 0])
        let entries = log.readAll()
        XCTAssertEqual(entries.map(\.approval), ["touch", "session", "touch", "touch", "touch", "touch"])
        guard entries.count == 6 else { return }
        XCTAssertNotNil(entries[0].session)
        XCTAssertEqual(entries[0].session, entries[1].session)
        XCTAssertNil(entries[2].session)
        XCTAssertNotEqual(entries[0].session, entries[4].session)
        XCTAssertTrue(manager.contexts[0] === manager.contexts[1])
    }

    func testSessionLimitsRevocationAndExpiry() throws {
        let session = SigningSession()
        let policy = SessionPolicy(minutes: 10, revision: UUID())
        let scope = SigningSession.Scope(fingerprint: "key", target: .namespace("git"), policy: policy)
        let epoch = session.epoch
        func open(_ minutes: Int, epoch: UUID) -> UUID? {
            session.open(scope: scope, name: "test", minutes: minutes, context: LAContext(), epoch: epoch)
        }
        XCTAssertNil(open(11, epoch: epoch))
        XCTAssertNil(open(0, epoch: epoch))
        session.end()
        XCTAssertNil(open(5, epoch: epoch))
        XCTAssertNotNil(open(5, epoch: session.epoch))
        XCTAssertNil(session.match(.init(fingerprint: "other", target: scope.target, policy: policy)))
        let grant = try XCTUnwrap(session.match(scope))
        XCTAssertTrue(grant.context.interactionNotAllowed)
        session.used(grant.id)
        XCTAssertEqual(session.status?.uses, 1)
        XCTAssertNil(session.match(scope, now: grant.deadline))
        XCTAssertNil(session.status)
        XCTAssertNotNil(open(10, epoch: session.epoch))
        session.end()
        XCTAssertNil(session.match(scope))
        XCTAssertNotNil(open(5, epoch: session.epoch))
        let changed = SessionPolicy(minutes: 10, revision: UUID())
        XCTAssertNil(session.match(.init(fingerprint: "key", target: scope.target, policy: changed)))
        XCTAssertNil(session.match(scope))
    }
}

extension SignApprovalTests {
    func testValidSignatureStillPromptsWithoutBothOptIns() throws {
        for (limit, choice) in [(0, 5), (10, 0), (5, 10)] {
            let manager = RecordingKeyManager()
            if limit > 0 { manager.policy = SessionPolicy(minutes: limit, revision: UUID()) }
            let approver = ScriptedApprover()
            approver.minutes = choice
            let path = try startServer(manager, approver: approver)
            let request = try signRequest(for: manager, data: sshsig("git"))
            offMain {
                let client = try RawAgentClient(path: path)
                for _ in 0..<2 {
                    client.send(agentFrame(request))
                    XCTAssertEqual(client.readFrame()?.first, 14)
                }
            }
            XCTAssertEqual(approver.requests.map(\.sessionLimit), [limit, limit])
        }
    }

    func testForwardedSignatureCannotUseLocalSession() {
        let hop = SignDestination.Host(names: ["server"], known: true, fingerprint: "id", keyType: "Ed25519")
        let forwarded = SignDestination(isLogin: false, host: nil, forwardedThrough: [hop])
        XCTAssertNil(SigningTarget(data: sshsig("git"), key: Data(), destination: forwarded))
    }
}
