import XCTest
import Darwin
import LocalAuthentication
import os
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

    var choice: SessionAllowance?

    func approve(_ request: SignApprovalRequest, context: LAContext,
                 isAbandoned: @escaping @Sendable () -> Bool) throws -> SessionAllowance? {
        XCTAssertFalse(Thread.isMainThread, "the main thread belongs to the window")
        lock.withLock { seen.append((request, context)) }
        try answer(isAbandoned)
        return choice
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
        return try super.sign(data: data, keyName: keyName, reason: reason, context: context,
                              expectedEnclaveKey: expectedEnclaveKey)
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

func gitPolicy(_ minutes: Int, _ signatures: Int) -> SessionPolicy {
    SessionPolicy(git: .init(SessionAllowance(minutes: minutes, signatures: signatures)))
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

    /// Sends each message on one connection and expects a signature each time.
    private func signAll(_ messages: [Data], manager: RecordingKeyManager, path: String) {
        offMain {
            let client = try RawAgentClient(path: path)
            for message in messages {
                client.send(agentFrame(try signRequest(for: manager, data: message)))
                XCTAssertEqual(client.readFrame()?.first, 14)
            }
        }
    }

    private func scope(_ policy: SessionPolicy, fingerprint: String = "key",
                       origin: PeerProcess.Origin.ID = .init(pid: 42, started: 1)) -> SigningSession.Scope {
        SigningSession.Scope(fingerprint: fingerprint, target: .git, limit: policy.git!, origin: origin)
    }

    func testTimedApprovalAndAudit() throws {
        let manager = RecordingKeyManager()
        manager.policy = gitPolicy(30, 50)
        let approver = ScriptedApprover()
        approver.choice = SessionAllowance(minutes: 15, signatures: 15)
        let log = scratchAuditLog()
        let path = try startServer(manager, approver: approver, auditLog: log)
        // Only well-formed git-namespace signatures can join a session.
        signAll([sshsig("git"), sshsig("git", byte: 2), sshsig("git") + [0],
                 sshsig("git\n"), sshsig("file"), loginPayload(user: "git")], manager: manager, path: path)
        let offers = approver.requests.map(\.session)
        XCTAssertEqual(offers.count, 5)
        XCTAssertEqual(offers.first??.kind, .git)
        XCTAssertEqual(offers.first??.choices, [.init(minutes: 5, signatures: 5), .init(minutes: 15, signatures: 15),
                                                .init(minutes: 30, signatures: 50)])
        XCTAssertEqual(offers.dropFirst().map { $0 == nil }, [true, true, true, true])
        let entries = log.readAll()
        XCTAssertEqual(entries.map(\.approval), ["touch", "session", "touch", "touch", "touch", "touch"])
        guard entries.count == 6 else { return }
        XCTAssertNotNil(entries[0].session)
        XCTAssertEqual(entries[0].session, entries[1].session)
        XCTAssertNil(entries[2].session)
        XCTAssertTrue(entries[0].context.contains(
            "opened session: up to 15 signatures within 15 min for Git signatures in every repository"),
                      entries[0].context)
        XCTAssertTrue(entries[1].context.hasSuffix("session signature 2 of 15"), entries[1].context)
        XCTAssertTrue(manager.contexts[0] === manager.contexts[1])
    }

    func testSignatureBudgetEndsSession() throws {
        let manager = RecordingKeyManager()
        manager.policy = gitPolicy(5, 3)
        let approver = ScriptedApprover()
        approver.choice = SessionAllowance(minutes: 5, signatures: 3)
        let log = scratchAuditLog()
        let path = try startServer(manager, approver: approver, auditLog: log)
        signAll((1...5).map { sshsig("git", byte: $0) }, manager: manager, path: path)
        // Three signatures, the first among them, then Touch ID again.
        XCTAssertEqual(log.readAll().map(\.approval), ["touch", "session", "session", "touch", "session"])
        XCTAssertEqual(approver.requests.count, 2)
        XCTAssertEqual(approver.requests.first?.session?.choices, [.init(minutes: 5, signatures: 3)])
    }

    func testChangingTheKeyDuringApprovalRefusesTheSignature() throws {
        final class ReplacedKeyManager: MockKeyManager {
            var replacement: SecKey?
            override func signingKey(name: String, context: LAContext) throws -> SecKey {
                try XCTUnwrap(replacement)
            }
        }
        let manager = ReplacedKeyManager()
        manager.policy = gitPolicy(5, 2)
        let approver = ScriptedApprover { _ in
            manager.replacement = try MockKeyManager().getKey(name: "test-key")
        }
        approver.choice = manager.policy?.git?.allowance
        let log = scratchAuditLog()
        let path = try startServer(manager, approver: approver, auditLog: log)
        let request = try signRequest(for: manager, data: sshsig("git"))
        offMain {
            let client = try RawAgentClient(path: path)
            client.send(agentFrame(request))
            XCTAssertEqual(client.readFrame(), Data([5]))
        }
        XCTAssertNotNil(approver.requests.first?.session)
        XCTAssertTrue(log.readAll().isEmpty)
    }

    func testFailedReuseEndsSessionWithoutReportingSuccess() throws {
        final class RejectReuse: MockKeyManager {
            override func signingKey(name: String, context: LAContext) throws -> SecKey {
                if context.interactionNotAllowed { throw KeyManagerError.signingFailed("expired") }
                return try super.signingKey(name: name, context: context)
            }
        }
        let manager = RejectReuse()
        manager.policy = gitPolicy(5, 3)
        let approver = ScriptedApprover()
        approver.choice = manager.policy?.git?.allowance
        let log = scratchAuditLog()
        let path = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let server = AgentServer(socketPath: path, keyManager: manager, auditLog: log, approver: approver)
        try server.start()
        defer { server.stop(); unlink(path) }
        let reopened = expectation(description: "retry opens a new session")
        reopened.expectedFulfillmentCount = 2
        server.session.observe { event in
            switch event {
            case .signed: XCTFail("Failed reuse announced a signature")
            case .opened: reopened.fulfill()
            case .ended: break
            }
        }
        let request = try signRequest(for: manager, data: sshsig("git"))
        offMain {
            let client = try RawAgentClient(path: path)
            for response in [UInt8(14), 5, 14] {
                client.send(agentFrame(request))
                XCTAssertEqual(client.readFrame()?.first, response)
                if response == 5 { XCTAssertNil(server.session.status) }
            }
        }
        wait(for: [reopened], timeout: 3)
        XCTAssertEqual(approver.requests.count, 2)
        let entries = log.readAll()
        XCTAssertEqual(entries.map(\.approval), ["touch", "touch"])
        XCTAssertNotEqual(entries.first?.session, entries.last?.session)
    }

    func testFinalNotificationIncludesOnlySuccessfulUses() throws {
        let policy = gitPolicy(5, 2)
        let session = SigningSession(currentPolicy: { _ in policy })
        let signed = expectation(description: "final snapshot")
        session.observe { event in
            guard case .signed(let status) = event else { return }
            XCTAssertTrue(Thread.isMainThread)
            XCTAssertEqual(status.used, 2)
            XCTAssertEqual(status.recent.map(\.requester), ["first", "second"])
            signed.fulfill()
        }
        _ = session.open(scope: scope(policy), name: "key", allowance: .init(minutes: 5, signatures: 2),
                         context: LAContext(), epoch: session.epoch, requester: "first")
        let claim = try XCTUnwrap(session.claim(scope(policy), requester: "second"))
        XCTAssertEqual(claim.used, 2)
        XCTAssertEqual(session.status?.used, 1)
        XCTAssertEqual(session.status?.recent.map(\.requester), ["first"])
        session.settle(claim.id)
        XCTAssertNil(session.status)
        wait(for: [signed], timeout: 3)
    }

    func testRetiringPreviousGrantDoesNotCancelPendingApproval() throws {
        let policy = gitPolicy(5, 5)
        let first = scope(policy, fingerprint: "first")
        let second = scope(policy, fingerprint: "second")
        for expire in [true, false] {
            let session = SigningSession(currentPolicy: { $0 == "first" ? nil : policy })
            let allowance = SessionAllowance(minutes: 5, signatures: 5)
            _ = session.open(scope: first, name: "first", allowance: allowance,
                             context: LAContext(), epoch: session.epoch, requester: "git")
            let pending = session.epoch
            if expire {
                XCTAssertNil(session.claim(first, requester: "git", now: .now + .seconds(301)))
            } else {
                session.revalidate()
            }
            XCTAssertNil(session.status)
            XCTAssertNotNil(session.open(scope: second, name: "second", allowance: allowance,
                                         context: LAContext(), epoch: pending, requester: "git"))
        }
    }

    func testPolicyRevokedDuringPromptPreventsReuse() throws {
        let manager = RecordingKeyManager()
        manager.policy = gitPolicy(5, 2)
        let approver = ScriptedApprover { _ in manager.policy = nil }
        approver.choice = manager.policy?.git?.allowance
        let log = scratchAuditLog()
        let path = try startServer(manager, approver: approver, auditLog: log)
        signAll([sshsig("git"), sshsig("git")], manager: manager, path: path)
        XCTAssertEqual(approver.requests.map { $0.session != nil }, [true, false])
        XCTAssertTrue(log.readAll().allSatisfy { $0.session == nil })
    }

    func testSystemDialogFallbackNeverOpensSession() throws {
        let manager = RecordingKeyManager()
        manager.policy = gitPolicy(5, 2)
        let approver = ScriptedApprover { _ in throw SignApprovalError.unavailable("no window") }
        let path = try startServer(manager, approver: approver)
        signAll([sshsig("git"), sshsig("git")], manager: manager, path: path)
        XCTAssertEqual(approver.requests.count, 2)
        XCTAssertFalse(try XCTUnwrap(manager.contexts.first ?? nil) === XCTUnwrap(manager.contexts.last ?? nil))
    }

    func testChoicesStayUnderTheKeysLimit() {
        func choices(_ minutes: Int, _ signatures: Int) -> [SessionAllowance] {
            SessionAllowance.choices(under: .init(minutes: minutes, signatures: signatures))
        }
        XCTAssertEqual(choices(5, 5), [.init(minutes: 5, signatures: 5)])
        XCTAssertEqual(choices(10, 10), [.init(minutes: 5, signatures: 5), .init(minutes: 10, signatures: 10)])
        XCTAssertEqual(choices(30, 3), [.init(minutes: 5, signatures: 3), .init(minutes: 15, signatures: 3),
                                        .init(minutes: 30, signatures: 3)])
        XCTAssertEqual(choices(2, 100), [.init(minutes: 2, signatures: 5), .init(minutes: 2, signatures: 15),
                                         .init(minutes: 2, signatures: 100)])
    }

    func testSessionLimitsRevocationAndExpiry() throws {
        let policy = gitPolicy(10, 5)
        let session = SigningSession(currentPolicy: { _ in policy })
        let scope = scope(policy)
        func open(_ minutes: Int, _ signatures: Int, epoch: UUID) -> UUID? {
            session.open(scope: scope, name: "test", allowance: .init(minutes: minutes, signatures: signatures),
                         context: LAContext(), epoch: epoch, requester: "git")
        }
        XCTAssertNil(open(11, 5, epoch: session.epoch), "longer than the key allows")
        XCTAssertNil(open(10, 6, epoch: session.epoch), "more signatures than the key allows")
        XCTAssertNil(open(5, 1, epoch: session.epoch), "a session of one signature is no session")
        let stale = session.epoch
        session.end()
        XCTAssertNil(open(5, 5, epoch: stale), "locked or slept while the prompt was up")
        XCTAssertNotNil(open(5, 5, epoch: session.epoch))

        XCTAssertNil(session.claim(self.scope(policy, fingerprint: "other"), requester: "git"))
        XCTAssertNil(session.claim(self.scope(policy, origin: .init(pid: 42, started: 2)), requester: "git"),
                     "the same PID in a different process")
        XCTAssertNil(session.claim(self.scope(policy, origin: .init(pid: 43, started: 1)), requester: "git"))
        let grant = try XCTUnwrap(session.claim(scope, requester: "git"))
        XCTAssertTrue(grant.context.interactionNotAllowed)
        XCTAssertEqual(session.status?.used, 1)
        session.settle(grant.id)
        XCTAssertEqual(session.status?.used, 2)
        XCTAssertNil(session.claim(scope, requester: "git", now: grant.deadline))
        XCTAssertNil(session.status)

        XCTAssertNotNil(open(10, 5, epoch: session.epoch))
        session.end()
        XCTAssertNil(session.claim(scope, requester: "git"))

        XCTAssertNotNil(open(5, 5, epoch: session.epoch))
        let changed = gitPolicy(10, 5)
        XCTAssertNil(session.claim(self.scope(changed), requester: "git"))
        XCTAssertNil(session.claim(scope, requester: "git"), "a changed policy ends the grant")
    }

    func testBudgetIsSpentOnClaimAndSettled() throws {
        let policy = gitPolicy(10, 3)
        let session = SigningSession(currentPolicy: { _ in policy })
        let scope = scope(policy)
        _ = session.open(scope: scope, name: "test", allowance: .init(minutes: 5, signatures: 3),
                         context: LAContext(), epoch: session.epoch, requester: "git")
        let second = try XCTUnwrap(session.claim(scope, requester: "Codex → git"))
        session.settle(second.id)
        XCTAssertNotNil(session.status)
        let third = try XCTUnwrap(session.claim(scope, requester: "Terminal → git"))
        session.settle(third.id)
        XCTAssertNil(session.status, "the last signature ends the session")
        XCTAssertNil(session.claim(scope, requester: "git"))
    }

    func testStatusSaysWhatTheGrantCovers() throws {
        let policy = gitPolicy(10, 5)
        let session = SigningSession(currentPolicy: { _ in policy })
        _ = session.open(scope: scope(policy), name: "work", allowance: .init(minutes: 5, signatures: 5),
                         context: LAContext(), epoch: session.epoch, requester: "Codex → git")
        let active = try XCTUnwrap(session.claim(scope(policy), requester: "Terminal → git"))
        session.settle(active.id)
        let status = try XCTUnwrap(session.status)
        XCTAssertEqual(status.kind, .git)
        XCTAssertEqual(status.keyName, "work")
        XCTAssertEqual(status.used, 2)
        XCTAssertEqual(status.signatures, 5)
        XCTAssertEqual(status.recent.map(\.requester), ["Codex → git", "Terminal → git"])
        XCTAssertLessThanOrEqual(status.seconds, 300)
    }
}

extension SignApprovalTests {
    func testValidSignatureStillPromptsWithoutBothOptIns() throws {
        let allowance = SessionAllowance(minutes: 5, signatures: 5)
        let sshOnly = SessionPolicy(ssh: .init(allowance))
        for (policy, choice) in [(nil, allowance), (gitPolicy(10, 10), nil), (sshOnly, allowance)]
            as [(SessionPolicy?, SessionAllowance?)] {
            let manager = RecordingKeyManager()
            manager.policy = policy
            let approver = ScriptedApprover()
            approver.choice = choice
            let path = try startServer(manager, approver: approver)
            signAll([sshsig("git"), sshsig("git")], manager: manager, path: path)
            XCTAssertEqual(approver.requests.count, 2)
            XCTAssertEqual(approver.requests.map { $0.session != nil }, [policy?.git != nil, policy?.git != nil])
        }
    }

    func testForwardedSignatureCannotUseLocalSession() {
        let hop = SignDestination.Host(names: ["server"], known: true, fingerprint: "id", keyType: "Ed25519")
        let forwarded = SignDestination(isLogin: false, host: nil, forwardedThrough: [hop])
        XCTAssertNil(SigningTarget(data: sshsig("git"), key: Data(), destination: forwarded))
        XCTAssertEqual(SigningTarget(data: sshsig("git"), key: Data(), destination: nil), .git)
        XCTAssertNil(SigningTarget(data: sshsig("file"), key: Data(), destination: nil))
    }

    func testRevalidateEndsGrantWhenItsPolicyChanges() {
        let allowance = SessionAllowance(minutes: 10, signatures: 10)
        let policy = SessionPolicy(git: .init(allowance))
        let current = OSAllocatedUnfairLock<SessionPolicy?>(initialState: policy)
        let session = SigningSession(currentPolicy: { _ in current.withLock { $0 } })
        func open() {
            XCTAssertNotNil(session.open(scope: scope(policy), name: "test", allowance: .init(minutes: 5, signatures: 5),
                                         context: LAContext(), epoch: session.epoch, requester: "git"))
        }
        open()
        current.withLock { $0?.ssh = .init(allowance) }
        session.revalidate()
        XCTAssertNotNil(session.status, "changing SSH logins leaves a Git session alone")
        current.withLock { $0 = nil }   // paprika session NAME --git off, or delete
        session.revalidate()
        XCTAssertNil(session.status)
        current.withLock { $0 = policy }
        open()
        current.withLock { $0 = SessionPolicy(git: .init(allowance)) }   // off, then on again
        session.revalidate()
        XCTAssertNil(session.status)
    }

    func testOriginIsTheRunningInstanceLaunchdStarted() throws {
        let me = try XCTUnwrap(PeerProcess.instance(getpid()))
        let origin = try XCTUnwrap(PeerProcess.origin(of: getpid(), started: me.started))
        XCTAssertEqual(origin.process, PeerProcess.ancestry(of: getpid(), limit: 64).last)
        XCTAssertEqual(PeerProcess.instance(origin.id.pid)?.parent, 1)
        XCTAssertNil(PeerProcess.origin(of: getpid(), started: me.started + 1), "not the process that connected")
        XCTAssertNil(PeerProcess.origin(of: 0, started: 0))
    }

    func testOriginRejectsAReusedParentPID() {
        // 30 claims 20 as its parent, but whatever has PID 20 now started
        // after 30 did: the real parent is gone and its PID reused.
        var table: [pid_t: PeerProcess.Instance] = [
            30: .init(pid: 30, parent: 20, started: 300),
            20: .init(pid: 20, parent: 10, started: 400),
            10: .init(pid: 10, parent: 1, started: 100),
        ]
        let path: (pid_t) -> String = { "/bin/p\($0)" }
        XCTAssertNil(PeerProcess.origin(of: 30, started: 300, read: { table[$0] }, path: path))
        table[20] = .init(pid: 20, parent: 10, started: 200)
        let origin = PeerProcess.origin(of: 30, started: 300, read: { table[$0] }, path: path)
        XCTAssertEqual(origin?.id, .init(pid: 10, started: 100))
        XCTAssertEqual(origin?.process.path, "/bin/p10")
        // A process that changes between reads isn't trusted either.
        var reads = 0
        XCTAssertNil(PeerProcess.origin(of: 30, started: 300, read: { pid in
            reads += 1
            return pid == 30 && reads > 1 ? .init(pid: 30, parent: 20, started: 999) : table[pid]
        }, path: path))
    }

    func testOriginNameUsesOnlyAVerifiedApp() {
        let app = PeerProcess.Process(name: "iTerm2", path: "/Applications/iTerm.app/Contents/MacOS/iTerm2")
        XCTAssertEqual(PeerProcess.originName(app) { _ in AppIdentity(name: "iTerm", hasIcon: true) }, "iTerm")
        XCTAssertEqual(PeerProcess.originName(app) { _ in nil }, "iTerm2")
    }
}
