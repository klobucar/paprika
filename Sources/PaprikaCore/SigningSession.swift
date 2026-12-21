import os
import Foundation
import LocalAuthentication
import Security

/// A new revision on every write prevents an old approval surviving
/// disable/re-enable, even if both changes happened between requests.
struct SessionPolicy: Codable, Equatable {
    let minutes: Int
    let revision: UUID

    private static func query(_ fingerprint: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecUseDataProtectionKeychain as String: true,
         kSecAttrService as String: "com.paprika.signing-sessions",
         kSecAttrAccount as String: fingerprint]
    }

    static func read(_ fingerprint: String) -> Self? {
        var query = query(fingerprint)
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item) == errSecSuccess,
              let data = item as? Data,
              let policy = try? JSONDecoder().decode(Self.self, from: data),
              (1...30).contains(policy.minutes) else { return nil }
        return policy
    }

    static func set(_ minutes: Int, for fingerprint: String) throws {
        var query = query(fingerprint)
        let status: OSStatus
        if minutes == 0 {
            status = SecItemDelete(query as CFDictionary)
            if status == errSecItemNotFound { return }
        } else {
            let data = try JSONEncoder().encode(Self(minutes: minutes, revision: UUID()))
            let update = [kSecValueData as String: data]
            let result = SecItemUpdate(query as CFDictionary, update as CFDictionary)
            if result == errSecItemNotFound {
                query[kSecValueData as String] = data
                query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
                status = SecItemAdd(query as CFDictionary, nil)
            } else {
                status = result
            }
        }
        guard status == errSecSuccess else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
    }
}

extension KeyManager {
    public func setSessionLimit(name: String, minutes: Int) throws {
        guard (0...30).contains(minutes) else { throw KeyManagerError.unexpectedData }
        guard let key = try getKey(name: name), let point = getPublicKeyData(key: key),
              let blob = SSHKeyFormat.ecdsaPublicKeyBlob(point: point) else {
            throw KeyManagerError.unsupportedKey("Choose an existing Secure Enclave key")
        }
        let context = LAContext()
        defer { context.invalidate() }
        let action = minutes == 0 ? "disable sessions" : "allow signing sessions up to \(minutes) minutes"
        let reason = "Paprika: \(action) for \(AgentServer.promptSafe(name))"
        let done = DispatchSemaphore(value: 0)
        let approved = OSAllocatedUnfairLock(initialState: false)
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, _ in
            approved.withLock { $0 = ok }
            done.signal()
        }
        done.wait()
        guard approved.withLock({ $0 }) else { throw SignApprovalError.denied(reason) }
        try SessionPolicy.set(minutes, for: SSHKeyFormat.fingerprint(blob: blob))
    }
}

enum SigningTarget: Equatable {
    case host(String)
    case namespace(String)

    var label: String {
        switch self {
        case .host(let fingerprint): return "SSH host \(fingerprint)"
        case .namespace(let name): return "SSHSIG namespace \(name)"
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
            self = .host(host.fingerprint)
        } else {
            guard data.starts(with: "SSHSIG".utf8) else { return nil }
            var reader = SSHReader(data: Data(data.dropFirst(6)))
            guard let bytes = try? reader.readData(), (1...64).contains(bytes.count),
                  bytes.allSatisfy({ (33...126).contains($0) }),
                  (try? reader.readData()) == Data(),
                  let hash = try? reader.readString(),
                  let digest = try? reader.readData(),
                  (hash == "sha256" && digest.count == 32) || (hash == "sha512" && digest.count == 64),
                  reader.readRest().isEmpty else { return nil }
            self = .namespace(String(decoding: bytes, as: UTF8.self))
        }
    }
}

/// One active approval. Signing is serialized, but lock, sleep and manual
/// revocation can arrive while a prompt or signature is in progress.
public final class SigningSession: @unchecked Sendable {
    struct Scope: Equatable {
        let fingerprint: String
        let target: SigningTarget
        let policy: SessionPolicy
    }

    struct Grant {
        let id = UUID()
        let scope: Scope
        let name: String
        let context: LAContext
        let deadline: ContinuousClock.Instant
        var uses = 0
    }

    private let lock = NSLock()
    private var grant: Grant?
    private var generation = UUID()
    private var onOpen: (@Sendable () -> Void)?

    public func observeOpening(_ action: @escaping @Sendable () -> Void) {
        lock.withLock { onOpen = action }
    }

    public init() {}
    deinit { end() }

    var epoch: UUID { lock.withLock { generation } }

    public func end() {
        lock.withLock { clear() }
    }

    private func clear() {
        generation = UUID()
        grant?.context.invalidate()
        grant = nil
    }

    func open(scope: Scope, name: String, minutes: Int, context: LAContext, epoch: UUID) -> UUID? {
        lock.withLock {
            guard generation == epoch, minutes > 0, minutes <= scope.policy.minutes else { return nil }
            clear()
            context.interactionNotAllowed = true
            let active = Grant(scope: scope, name: name, context: context,
                               deadline: .now + .seconds(minutes * 60))
            grant = active
            if let onOpen { DispatchQueue.main.async(execute: onOpen) }
            return active.id
        }
    }

    func match(_ scope: Scope, now: ContinuousClock.Instant = .now) -> Grant? {
        lock.withLock {
            guard let grant else { return nil }
            if now >= grant.deadline ||
                (grant.scope.fingerprint == scope.fingerprint && grant.scope.policy != scope.policy) {
                clear()
                return nil
            }
            return grant.scope == scope ? grant : nil
        }
    }

    func used(_ id: UUID) {
        lock.withLock {
            if grant?.id == id { grant?.uses += 1 }
        }
    }

    public var status: (label: String, seconds: Int, uses: Int)? {
        lock.withLock {
            guard let grant else { return nil }
            let remaining = ContinuousClock.now.duration(to: grant.deadline)
            guard remaining > .zero else { clear(); return nil }
            return ("\(grant.name) · \(grant.scope.target.label)", Int(remaining.components.seconds) + 1, grant.uses)
        }
    }
}
