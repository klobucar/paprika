import os
import Foundation
import LocalAuthentication
import Security

/// How much a timed approval may cover: whichever runs out first ends it.
/// The opening, Touch ID signature counts toward `signatures`.
public struct SessionAllowance: Hashable, Sendable {
    public let minutes: Int
    public let signatures: Int

    public static let minuteRange = 1...30
    public static let signatureRange = 2...100
    /// What the window suggests first, cut down to the key's limit.
    static let presets = [SessionAllowance(minutes: 5, signatures: 5),
                          SessionAllowance(minutes: 15, signatures: 15)]

    public init(minutes: Int, signatures: Int) {
        self.minutes = minutes
        self.signatures = signatures
    }

    var isValid: Bool {
        Self.minuteRange.contains(minutes) && Self.signatureRange.contains(signatures)
    }

    func fits(within limit: SessionAllowance) -> Bool {
        minutes <= limit.minutes && signatures <= limit.signatures
    }

    /// The choices the window offers under `limit`, smallest first.
    static func choices(under limit: SessionAllowance) -> [SessionAllowance] {
        var seen = Set<SessionAllowance>()
        return (presets + [limit])
            .map { SessionAllowance(minutes: min($0.minutes, limit.minutes),
                                    signatures: min($0.signatures, limit.signatures)) }
            .filter { $0.isValid && seen.insert($0).inserted }
    }
}

/// A key's ceilings for timed approvals, one per kind of signature.
/// Nothing is allowed unless the key opts in, with Touch ID.
struct SessionPolicy: Codable, Equatable {
    /// A new revision on every write keeps an old approval from surviving
    /// off-then-on, even when both happen between two requests.
    struct Limit: Codable, Equatable {
        let minutes: Int
        let signatures: Int
        let revision: UUID

        var allowance: SessionAllowance { SessionAllowance(minutes: minutes, signatures: signatures) }

        init(_ allowance: SessionAllowance) {
            minutes = allowance.minutes
            signatures = allowance.signatures
            revision = UUID()
        }
    }

    /// Git signatures (the SSHSIG `git` namespace).
    var git: Limit?
    /// SSH logins.
    var ssh: Limit?

    func limit(for target: SigningTarget) -> Limit? {
        switch target {
        case .git: return git
        case .host: return ssh
        }
    }
}

/// A change to one kind of timed approval for a key.
public enum SessionChange: Equatable, Sendable {
    case keep
    case off
    case allow(SessionAllowance)
}

extension KeyManager {
    /// The key's ceilings, for showing. Nil for a kind that's off.
    public func sessionLimits(name: String) throws -> (git: SessionAllowance?, ssh: SessionAllowance?) {
        let policy = try SessionPolicyStore.keychain.load(try sessionFingerprint(name: name))
        return (policy?.git?.allowance, policy?.ssh?.allowance)
    }

    /// Allowing more takes Touch ID; turning things off doesn't, so
    /// nothing has to be proven to make Paprika ask more often.
    public func changeSessions(name: String, git: SessionChange, ssh: SessionChange) throws {
        try changeSessions(name: name, expectedFingerprint: nil, git: git, ssh: ssh)
    }

    /// A menu can stay open while a key is deleted and replaced under
    /// the same name. Only edit the fingerprint shown in that menu.
    package func changeSessions(name: String, expectedFingerprint: String?,
                                git: SessionChange, ssh: SessionChange) throws {
        let fingerprint = try sessionFingerprint(name: name)
        if let expectedFingerprint, expectedFingerprint != fingerprint {
            throw KeyManagerError.itemNotFound
        }
        let allowing = [git, ssh].compactMap { change -> String? in
            guard case .allow(let a) = change else { return nil }
            return "\(a.signatures) signatures in \(a.minutes) min"
        }
        for case .allow(let allowance) in [git, ssh] where !allowance.isValid {
            throw KeyManagerError.unexpectedData
        }
        if !allowing.isEmpty {
            guard CodeSignatureCheck.permitsSigningSessions else {
                throw CodeSignatureCheck.Problem.unsafeSessionBuild
            }
            let kinds = [git, ssh].enumerated().compactMap { index, change -> String? in
                guard case .allow = change else { return nil }
                return index == 0 ? "Git signing" : "SSH logins"
            }
            let reason = "Paprika: allow timed approvals for \(kinds.joined(separator: " and ")) "
                + "with \(AgentServer.promptSafe(name)), up to \(allowing.joined(separator: " / "))"
            try Self.requireTouchID(reason)
        }
        try SessionPolicyStore.keychain.update(fingerprint, git: git, ssh: ssh)
    }

    private func sessionFingerprint(name: String) throws -> String {
        guard let key = try getKey(name: name), let point = getPublicKeyData(key: key),
              let blob = SSHKeyFormat.ecdsaPublicKeyBlob(point: point) else {
            throw KeyManagerError.unsupportedKey("timed approvals need an existing Secure Enclave key")
        }
        return SSHKeyFormat.fingerprint(blob: blob)
    }

    private static func requireTouchID(_ reason: String) throws {
        let context = LAContext()
        defer { context.invalidate() }
        let done = DispatchSemaphore(value: 0)
        let approved = OSAllocatedUnfairLock(initialState: false)
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, _ in
            approved.withLock { $0 = ok }
            done.signal()
        }
        done.wait()
        guard approved.withLock({ $0 }) else { throw SignApprovalError.denied(reason) }
    }
}

/// What a timed approval covers besides the key.
enum SigningTarget: Equatable {
    /// SSH logins to one verified host key, as one account. `user` is as
    /// the client sent it; `name` is for showing only.
    case host(fingerprint: String, user: Data, name: String)
    /// Git signatures. SSHSIG carries only a namespace and a digest, so
    /// this is every repository: Paprika can't tell which one.
    case git

    var label: String {
        switch kind {
        case .ssh(let user, let name, let fingerprint):
            return "SSH logins as \(user) to \(name) (\(fingerprint))"
        case .git:
            return "Git signatures in every repository"
        }
    }

    var isGit: Bool { self == .git }

    var kind: SessionKind {
        switch self {
        case .host(let fingerprint, let user, let name):
            let displayUser = AgentServer.promptSafe(String(decoding: user, as: UTF8.self), limit: 32)
            return .ssh(user: displayUser, host: name, fingerprint: fingerprint)
        case .git:
            return .git
        }
    }

    // Never authorize from the lossy, best-effort display parser.
    init?(data: Data, key: Data, destination: SignDestination?) {
        if let destination {
            guard destination.forwardedThrough.isEmpty, destination.isLogin,
                  let host = destination.host, host.allowsSession,
                  let login = UserAuthRequest(dataToSign: data),
                  login.service == "ssh-connection", login.signingKey == key else { return nil }
            // SessionBindings.route already checked any embedded host key.
            let name = host.names.first.map { AgentServer.promptSafe($0) } ?? "a known host"
            self = .host(fingerprint: host.fingerprint, user: login.userBytes, name: name)
        } else {
            guard data.starts(with: "SSHSIG".utf8) else { return nil }
            var reader = SSHReader(data: Data(data.dropFirst(6)))
            // Only the git namespace: anything else stays single-use.
            guard let namespace = try? reader.readData(), namespace == Data("git".utf8),
                  (try? reader.readData()) == Data(),
                  let hash = try? reader.readString(),
                  let digest = try? reader.readData(),
                  (hash == "sha256" && digest.count == 32) || (hash == "sha512" && digest.count == 64),
                  reader.readRest().isEmpty else { return nil }
            self = .git
        }
    }
}

/// What the window says a timed approval would cover.
public enum SessionKind: Equatable, Sendable {
    case git
    case ssh(user: String, host: String, fingerprint: String)
}

/// The open session, for the menu bar.
public struct SessionStatus: Sendable {
    public struct Use: Sendable {
        public let at: Date
        /// "Codex → git", or "" if the requester couldn't be read.
        public let requester: String
    }
    public let keyName: String
    public let kind: SessionKind
    public let seconds: Int
    public let used: Int
    public let signatures: Int
    /// Newest last, at most `SigningSession.recentLimit`.
    public let recent: [Use]
}

/// One active approval. Signing is serialized, but lock, sleep and manual
/// revocation can arrive while a prompt or signature is in progress.
public final class SigningSession: @unchecked Sendable {
    struct Scope: Equatable {
        let fingerprint: String
        let target: SigningTarget
        let limit: SessionPolicy.Limit
        /// The process instance the requester descends from (see
        /// `PeerProcess.origin`). This narrows reuse; it isn't a boundary,
        /// and nothing tells the user it is.
        let origin: PeerProcess.Origin.ID
    }

    struct Grant {
        let id = UUID()
        let scope: Scope
        let name: String
        let allowance: SessionAllowance
        let context: LAContext
        let deadline: ContinuousClock.Instant
        var used = 1
        var recent: [SessionStatus.Use]
        var pending: String?

        func snapshot(remaining: Duration) -> SessionStatus {
            SessionStatus(keyName: name, kind: scope.target.kind,
                          seconds: max(0, Int(remaining.components.seconds) + 1),
                          used: used - (pending == nil ? 0 : 1), signatures: allowance.signatures,
                          recent: recent)
        }

        var exhausted: Bool { used >= allowance.signatures }
    }

    static let recentLimit = 8

    public enum Event: Sendable {
        case opened
        case signed(SessionStatus)
        case ended
    }

    private let lock = NSLock()
    private var grant: Grant?
    private var generation = UUID()
    private var onChange: (@Sendable (Event) -> Void)?
    /// Reads a key's policy now, by fingerprint.
    private let currentPolicy: (String) -> SessionPolicy?

    public convenience init() { self.init(currentPolicy: { SessionPolicyStore.keychain.read($0) }) }

    init(currentPolicy: @escaping (String) -> SessionPolicy?) {
        self.currentPolicy = currentPolicy
    }
    deinit { end() }

    /// Events arrive on the main queue. A successful reuse carries its own snapshot, even on the last use.
    public func observe(_ action: @escaping @Sendable (Event) -> Void) {
        lock.withLock { onChange = action }
    }

    var epoch: UUID { lock.withLock { generation } }

    public func end() {
        lock.withLock {
            // Only explicit revocation (including lock and sleep) cancels
            // an unrelated prompt. Its own policy is checked before open.
            generation = UUID()
            clear()
            notify(.ended)
        }
    }

    private func clear() {
        grant?.context.invalidate()
        grant = nil
    }

    private func notify(_ event: Event) {
        if let onChange { DispatchQueue.main.async { onChange(event) } }
    }

    /// Ends the grant if its key's policy for that kind has been turned
    /// off or changed since it opened, as `paprika session` and
    /// `paprika delete` do. Reads the keychain, outside the lock: don't
    /// call it on the main thread.
    public func revalidate() {
        guard let active = lock.withLock({ grant.map { (id: $0.id, scope: $0.scope) } }) else { return }
        let limit = currentPolicy(active.scope.fingerprint)?.limit(for: active.scope.target)
        lock.withLock {
            if let grant, grant.id == active.id, grant.scope.limit != limit { clear() }
        }
    }

    func open(scope: Scope, name: String, allowance: SessionAllowance, context: LAContext,
              epoch: UUID, requester: String) -> UUID? {
        lock.withLock {
            guard generation == epoch, allowance.isValid, allowance.fits(within: scope.limit.allowance) else {
                return nil
            }
            clear()
            context.interactionNotAllowed = true
            let active = Grant(scope: scope, name: name, allowance: allowance, context: context,
                               deadline: .now + .seconds(allowance.minutes * 60),
                               recent: [.init(at: Date(), requester: requester)])
            grant = active
            notify(.opened)
            return active.id
        }
    }

    /// The grant covering `scope`, with one of its signatures spent, or
    /// nil to ask. Call `settle` once the signature is made.
    func claim(_ scope: Scope, requester: String, now: ContinuousClock.Instant = .now) -> Grant? {
        lock.withLock {
            guard let current = grant, current.pending == nil else { return nil }
            if now >= current.deadline || current.exhausted ||
                (current.scope.fingerprint == scope.fingerprint && current.scope.target.isGit == scope.target.isGit
                    && current.scope.limit != scope.limit) {
                clear()
                return nil
            }
            guard current.scope == scope else { return nil }
            grant?.used += 1
            grant?.pending = requester
            return grant
        }
    }

    /// Only a successful signature becomes visible to the menu or VoiceOver.
    func settle(_ id: UUID) {
        lock.withLock {
            guard var active = grant, active.id == id, let requester = active.pending else { return }
            active.pending = nil
            active.recent.append(.init(at: Date(), requester: requester))
            if active.recent.count > Self.recentLimit { active.recent.removeFirst() }
            let remaining = ContinuousClock.now.duration(to: active.deadline)
            notify(.signed(active.snapshot(remaining: remaining)))
            if active.exhausted || remaining <= .zero { clear() }
            else { grant = active }
        }
    }

    public var status: SessionStatus? {
        lock.withLock {
            guard let grant else { return nil }
            let remaining = ContinuousClock.now.duration(to: grant.deadline)
            guard remaining > .zero else { clear(); return nil }
            return grant.snapshot(remaining: remaining)
        }
    }
}
