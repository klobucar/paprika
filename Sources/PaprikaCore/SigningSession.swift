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

    private static func query(_ fingerprint: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecUseDataProtectionKeychain as String: true,
         kSecAttrService as String: "com.paprika.signing-sessions",
         kSecAttrAccount as String: fingerprint]
    }

    /// For the agent: nil when the key allows no timed approvals, or its
    /// item can't be read or doesn't hold a valid policy. Unreadable
    /// means off.
    static func read(_ fingerprint: String) -> Self? {
        (try? load(fingerprint)) ?? nil
    }

    /// For changing and showing settings: nil only when there is no item,
    /// so a failed read is reported, not taken for "off".
    static func load(_ fingerprint: String) throws -> Self? {
        var query = query(fingerprint)
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
        let policy = try JSONDecoder().decode(Self.self, from: data)
        guard [policy.git, policy.ssh].allSatisfy({ $0?.allowance.isValid ?? true }) else {
            throw KeyManagerError.unexpectedData
        }
        return policy.git == nil && policy.ssh == nil ? nil : policy
    }

    /// Stores `policy`, or removes the item when it allows nothing.
    static func write(_ policy: Self?, for fingerprint: String) throws {
        var query = query(fingerprint)
        let status: OSStatus
        if let policy, policy.git != nil || policy.ssh != nil {
            let data = try JSONEncoder().encode(policy)
            let update = [kSecValueData as String: data]
            let result = SecItemUpdate(query as CFDictionary, update as CFDictionary)
            if result == errSecItemNotFound {
                query[kSecValueData as String] = data
                query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                status = SecItemAdd(query as CFDictionary, nil)
            } else {
                status = result
            }
        } else {
            status = SecItemDelete(query as CFDictionary)
            if status == errSecItemNotFound { return }
        }
        guard status == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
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
        let policy = try SessionPolicy.load(try sessionFingerprint(name: name))
        return (policy?.git?.allowance, policy?.ssh?.allowance)
    }

    /// Allowing more takes Touch ID; turning things off doesn't, so
    /// nothing has to be proven to make Paprika ask more often.
    public func changeSessions(name: String, git: SessionChange, ssh: SessionChange) throws {
        let fingerprint = try sessionFingerprint(name: name)
        let allowing = [git, ssh].compactMap { change -> String? in
            guard case .allow(let a) = change else { return nil }
            return "\(a.signatures) signatures in \(a.minutes) min"
        }
        for case .allow(let allowance) in [git, ssh] where !allowance.isValid {
            throw KeyManagerError.unexpectedData
        }
        if !allowing.isEmpty {
            let kinds = [git, ssh].enumerated().compactMap { index, change -> String? in
                guard case .allow = change else { return nil }
                return index == 0 ? "Git signing" : "SSH logins"
            }
            let reason = "Paprika: allow timed approvals for \(kinds.joined(separator: " and ")) "
                + "with \(AgentServer.promptSafe(name)), up to \(allowing.joined(separator: " / "))"
            try Self.requireTouchID(reason)
        }
        var policy = try SessionPolicy.load(fingerprint) ?? SessionPolicy()
        func apply(_ change: SessionChange, to limit: inout SessionPolicy.Limit?) {
            switch change {
            case .keep: break
            case .off: limit = nil
            case .allow(let allowance): limit = .init(allowance)
            }
        }
        apply(git, to: &policy.git)
        apply(ssh, to: &policy.ssh)
        try SessionPolicy.write(policy, for: fingerprint)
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
    case host(fingerprint: String, user: String, name: String)
    /// Git signatures. SSHSIG carries only a namespace and a digest, so
    /// this is every repository: Paprika can't tell which one.
    case git

    var label: String {
        switch self {
        case .host(let fingerprint, let user, let name):
            return "SSH logins as \(AgentServer.promptSafe(user, limit: 32)) to \(name) (\(fingerprint))"
        case .git:
            return "Git signatures in every repository"
        }
    }

    var isGit: Bool { self == .git }

    var kind: SessionKind {
        switch self {
        case .host(let fingerprint, let user, let name):
            return .ssh(user: AgentServer.promptSafe(user, limit: 32), host: name, fingerprint: fingerprint)
        case .git:
            return .git
        }
    }

    // Never authorize from the lossy, best-effort display parser.
    init?(data: Data, key: Data, destination: SignDestination?) {
        if let destination {
            guard destination.forwardedThrough.isEmpty, destination.isLogin,
                  let host = destination.host, host.known,
                  let login = UserAuthRequest(dataToSign: data),
                  login.service == "ssh-connection", login.signingKey == key else { return nil }
            // SessionBindings.route already checked any embedded host key.
            let name = host.names.first.map { AgentServer.promptSafe($0) } ?? "a known host"
            self = .host(fingerprint: host.fingerprint, user: login.user, name: name)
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

        var exhausted: Bool { used >= allowance.signatures }
    }

    static let recentLimit = 8

    private let lock = NSLock()
    private var grant: Grant?
    private var generation = UUID()
    private var onChange: (@Sendable (_ signed: Bool) -> Void)?
    /// Reads a key's policy now, by fingerprint.
    private let currentPolicy: (String) -> SessionPolicy?

    public convenience init() { self.init(currentPolicy: { SessionPolicy.read($0) }) }

    init(currentPolicy: @escaping (String) -> SessionPolicy?) {
        self.currentPolicy = currentPolicy
    }
    deinit { end() }

    /// Called on the main queue when a session opens (`false`) or signs
    /// without a prompt (`true`).
    public func observe(_ action: @escaping @Sendable (_ signed: Bool) -> Void) {
        lock.withLock { onChange = action }
    }

    var epoch: UUID { lock.withLock { generation } }

    public func end() {
        lock.withLock { clear() }
    }

    private func clear() {
        generation = UUID()
        grant?.context.invalidate()
        grant = nil
    }

    private func notify(signed: Bool) {
        if let onChange { DispatchQueue.main.async { onChange(signed) } }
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
            notify(signed: false)
            return active.id
        }
    }

    /// The grant covering `scope`, with one of its signatures spent, or
    /// nil to ask. Call `settle` once the signature is made.
    func claim(_ scope: Scope, requester: String, now: ContinuousClock.Instant = .now) -> Grant? {
        lock.withLock {
            guard let current = grant else { return nil }
            if now >= current.deadline || current.exhausted ||
                (current.scope.fingerprint == scope.fingerprint && current.scope.target.isGit == scope.target.isGit
                    && current.scope.limit != scope.limit) {
                clear()
                return nil
            }
            guard current.scope == scope else { return nil }
            grant?.used += 1
            grant?.recent.append(.init(at: Date(), requester: requester))
            if let count = grant?.recent.count, count > Self.recentLimit {
                grant?.recent.removeFirst(count - Self.recentLimit)
            }
            notify(signed: true)
            return grant
        }
    }

    /// Ends grant `id` if it has no signatures left.
    func settle(_ id: UUID) {
        lock.withLock {
            if let grant, grant.id == id, grant.exhausted { clear() }
        }
    }

    public var status: SessionStatus? {
        lock.withLock {
            guard let grant else { return nil }
            let remaining = ContinuousClock.now.duration(to: grant.deadline)
            guard remaining > .zero else { clear(); return nil }
            return SessionStatus(keyName: grant.name, kind: grant.scope.target.kind,
                                 seconds: Int(remaining.components.seconds) + 1,
                                 used: grant.used, signatures: grant.allowance.signatures,
                                 recent: grant.recent)
        }
    }
}
