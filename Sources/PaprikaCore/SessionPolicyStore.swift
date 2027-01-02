import Darwin
import Foundation
import Security

/// One keychain item per fingerprint. Only writers need the file lock.
/// No key or policy data goes to the lock file.
struct SessionPolicyStore {
    static let keychain = SessionPolicyStore(
        directory: FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".paprika"),
        readData: readKeychain, writeData: writeKeychain)

    let directory: URL
    let readData: (String) throws -> Data?
    let writeData: (String, Data?) throws -> Void

    /// Unreadable settings disable sessions. The CLI uses load to report errors.
    func read(_ fingerprint: String) -> SessionPolicy? {
        try? load(fingerprint)
    }

    func load(_ fingerprint: String) throws -> SessionPolicy? {
        guard let data = try readData(fingerprint) else { return nil }
        let policy = try JSONDecoder().decode(SessionPolicy.self, from: data)
        guard [policy.git, policy.ssh].allSatisfy({ $0?.allowance.isValid ?? true }) else {
            throw KeyManagerError.unexpectedData
        }
        return policy.git == nil && policy.ssh == nil ? nil : policy
    }

    /// Take the lock after authentication and before loading either limit.
    /// Each CLI process opens its own descriptor. Closing it releases the
    /// lock, including on process exit. Never unlink it under other writers.
    func update(_ fingerprint: String, git: SessionChange, ssh: SessionChange) throws {
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true,
                                                attributes: [.posixPermissions: 0o700])
        let file = directory.appendingPathComponent("session-policy.lock")
        let fd = open(file.path, O_RDWR | O_CREAT | O_EXLOCK | O_CLOEXEC | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
        defer { close(fd) }

        // Deletion must work even if the previous record cannot be decoded.
        if git == .off && ssh == .off {
            try writeData(fingerprint, nil)
            return
        }
        var policy = try load(fingerprint) ?? SessionPolicy()
        func apply(_ change: SessionChange, to limit: inout SessionPolicy.Limit?) throws {
            switch change {
            case .keep: break
            case .off: limit = nil
            case .allow(let allowance):
                guard allowance.isValid else { throw KeyManagerError.unexpectedData }
                limit = .init(allowance)
            }
        }
        try apply(git, to: &policy.git)
        try apply(ssh, to: &policy.ssh)
        let data = policy.git == nil && policy.ssh == nil ? nil : try JSONEncoder().encode(policy)
        try writeData(fingerprint, data)
    }

    private static func query(_ fingerprint: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecUseDataProtectionKeychain as String: true,
         kSecAttrService as String: "com.paprika.signing-sessions",
         kSecAttrAccount as String: fingerprint]
    }

    private static func readKeychain(_ fingerprint: String) throws -> Data? {
        var query = query(fingerprint)
        query[kSecReturnData as String] = true
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = item as? Data else {
            throw NSError(domain: NSOSStatusErrorDomain, code: Int(status))
        }
        return data
    }

    private static func writeKeychain(_ fingerprint: String, _ data: Data?) throws {
        var query = query(fingerprint)
        let status: OSStatus
        if let data {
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
