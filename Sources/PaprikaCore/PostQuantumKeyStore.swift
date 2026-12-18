import Foundation
import CryptoKit
import LocalAuthentication
import Security

/// Where wrapped post-quantum key records are kept, one per key name.
public protocol PostQuantumRecordStorage {
    func names() throws -> [String]
    func read(_ name: String) throws -> Data?
    func write(_ data: Data, name: String) throws
    func remove(_ name: String) throws
}

/// Keeps `ssh-mldsa44-ed25519` keys for Paprika.
///
/// These keys are weaker than Paprika's Secure Enclave keys in one way
/// that matters. The enclave can't run ML-DSA-44 or Ed25519, so the
/// private key (two 32-byte seeds) is a software key:
///
///   * At rest, the seeds are encrypted to an ML-KEM-1024 key that lives
///     in the Secure Enclave and requires Touch ID. A stolen disk or
///     backup holds nothing usable.
///   * To sign, Touch ID unlocks the enclave key, the seeds are decrypted
///     into this process, the signature is made, and the seeds are wiped.
///     For that moment the private key is in ordinary memory. Code that
///     can read this process's memory then can copy the key, which is
///     never possible with an enclave key.
///
/// Wiping is best effort: Swift and CryptoKit may leave copies this code
/// can't reach.
public final class PostQuantumKeyStore {
    public enum Failure: Error, CustomStringConvertible {
        case unsupportedSystem
        case notFound(String)
        case corrupt(String)
        case storage(OSStatus)

        public var description: String {
            switch self {
            case .unsupportedSystem:
                return "post-quantum keys need macOS 26 or later and a Secure Enclave"
            case .notFound(let name):
                return "post-quantum key '\(name)' not found"
            case .corrupt(let name):
                return "stored post-quantum key '\(name)' is damaged or was changed"
            case .storage(let status):
                return "keychain error storing post-quantum key (OSStatus \(status))"
            }
        }
    }

    /// One stored key. Everything here is public or encrypted.
    struct Record: Codable {
        var version = 1
        /// ML-DSA-44 public key followed by Ed25519 public key.
        var publicKey: Data
        /// The enclave's ML-KEM-1024 private key, as an opaque blob only
        /// this Mac's Secure Enclave can use.
        var wrappingKey: Data
        /// ML-KEM ciphertext; decapsulating it yields the sealing key.
        var encapsulated: Data
        /// The two seeds under AES-256-GCM, bound to `publicKey`.
        var sealedSeeds: Data
    }

    private static let sealInfo = Data("paprika post-quantum seed wrap v1".utf8)

    private let storage: PostQuantumRecordStorage
    private let requireBiometry: Bool

    /// - Parameter requireBiometry: false only in tests, which can't
    ///   answer a Touch ID prompt.
    public init(storage: PostQuantumRecordStorage = KeychainRecordStorage(), requireBiometry: Bool = true) {
        self.storage = storage
        self.requireBiometry = requireBiometry
    }

    public func names() throws -> [String] {
        try storage.names().sorted()
    }

    public func contains(_ name: String) throws -> Bool {
        try storage.read(name) != nil
    }

    /// The stored public key (ML-DSA-44 then Ed25519), or nil if there is
    /// no such key.
    public func publicKey(name: String) throws -> Data? {
        guard let data = try storage.read(name) else { return nil }
        return try decode(data, name: name).publicKey
    }

    public func delete(name: String) throws {
        try storage.remove(name)
    }

    /// Create a key and store it wrapped. Returns its public key.
    @discardableResult
    public func generate(name: String) throws -> Data {
        guard #available(macOS 26.0, *), SecureEnclave.isAvailable else { throw Failure.unsupportedSystem }

        // Same policy as Paprika's enclave keys: usable only while
        // unlocked, only on this Mac, and only with the fingerprints
        // enrolled right now.
        var flags: SecAccessControlCreateFlags = [.privateKeyUsage]
        if requireBiometry { flags.insert(.biometryCurrentSet) }
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, nil)
        else { throw KeyManagerError.generationFailed("Could not create access control") }

        let wrappingKey = try SecureEnclave.MLKEM1024.PrivateKey(accessControl: accessControl)
        let encapsulation = try wrappingKey.publicKey.encapsulate()
        let sealingKey = Self.sealingKey(from: encapsulation.sharedSecret)

        var seeds = Data(count: MLDSA44Ed25519.seedLength)
        defer { Self.wipe(&seeds) }
        let status = seeds.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, $0.count, $0.baseAddress!)
        }
        guard status == errSecSuccess else {
            throw KeyManagerError.generationFailed("random number generator failed (OSStatus \(status))")
        }

        let publicKey = try MLDSA44Ed25519.publicKey(seeds: seeds)
        let sealed = try AES.GCM.seal(seeds, using: sealingKey, authenticating: publicKey)
        guard let sealedSeeds = sealed.combined else {
            throw KeyManagerError.generationFailed("could not seal key")
        }

        let record = Record(
            publicKey: publicKey,
            wrappingKey: wrappingKey.dataRepresentation,
            encapsulated: encapsulation.encapsulated,
            sealedSeeds: sealedSeeds)
        try storage.write(try JSONEncoder().encode(record), name: name)
        return publicKey
    }

    /// Sign `data`, returning the raw hybrid signature. Asks for Touch ID
    /// with `reason`, unless the user has already approved in `context`,
    /// and holds the private key in memory only for the duration of the
    /// call. A context must never be passed for a second signature.
    public func sign(data: Data, name: String, reason: String, context: LAContext? = nil) throws -> Data {
        guard #available(macOS 26.0, *) else { throw Failure.unsupportedSystem }
        guard let stored = try storage.read(name) else { throw Failure.notFound(name) }
        let record = try decode(stored, name: name)

        // No context from the caller means a fresh one, so one approval
        // never covers two signs.
        let context = context ?? LAContext()
        context.localizedReason = reason

        let wrappingKey = try SecureEnclave.MLKEM1024.PrivateKey(
            dataRepresentation: record.wrappingKey, authenticationContext: context)
        let sealingKey = Self.sealingKey(from: try wrappingKey.decapsulate(record.encapsulated))

        var seeds: Data
        do {
            seeds = try AES.GCM.open(
                AES.GCM.SealedBox(combined: record.sealedSeeds),
                using: sealingKey, authenticating: record.publicKey)
        } catch {
            throw Failure.corrupt(name)
        }
        defer { Self.wipe(&seeds) }

        return try MLDSA44Ed25519.sign(data, seeds: seeds)
    }

    private func decode(_ data: Data, name: String) throws -> Record {
        guard let record = try? JSONDecoder().decode(Record.self, from: data),
              record.version == 1,
              record.publicKey.count == MLDSA44Ed25519.publicKeyLength
        else { throw Failure.corrupt(name) }
        return record
    }

    private static func sealingKey(from sharedSecret: SymmetricKey) -> SymmetricKey {
        HKDF<SHA384>.deriveKey(inputKeyMaterial: sharedSecret, info: sealInfo, outputByteCount: 32)
    }

    /// Overwrite `data` in place with zeros.
    static func wipe(_ data: inout Data) {
        data.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            _ = memset_s(base, raw.count, 0, raw.count)
        }
    }
}

/// Records in the data-protection keychain, so only binaries signed for
/// Paprika's keychain access group can read them. Without that, any
/// program running as the user could take a record and show its own
/// Touch ID prompt to unwrap it.
public struct KeychainRecordStorage: PostQuantumRecordStorage {
    public static let service = "com.paprika.pqkeys"

    public init() {}

    private func query(_ name: String? = nil) -> [String: Any] {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.service,
            kSecUseDataProtectionKeychain as String: true,
        ]
        if let name { query[kSecAttrAccount as String] = name }
        return query
    }

    public func names() throws -> [String] {
        var query = query()
        query[kSecReturnAttributes as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        // An unsigned build has no keychain access group. Treat that as
        // "no post-quantum keys" so listing enclave keys still works.
        if status == errSecItemNotFound || status == errSecMissingEntitlement { return [] }
        guard status == errSecSuccess, let items = result as? [[String: Any]] else {
            throw PostQuantumKeyStore.Failure.storage(status)
        }
        return items.compactMap { $0[kSecAttrAccount as String] as? String }
    }

    public func read(_ name: String) throws -> Data? {
        var query = query(name)
        query[kSecReturnData as String] = true
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound || status == errSecMissingEntitlement { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw PostQuantumKeyStore.Failure.storage(status)
        }
        return data
    }

    public func write(_ data: Data, name: String) throws {
        var attributes = query(name)
        attributes[kSecValueData as String] = data
        attributes[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let status = SecItemAdd(attributes as CFDictionary, nil)
        guard status == errSecSuccess else { throw PostQuantumKeyStore.Failure.storage(status) }
    }

    public func remove(_ name: String) throws {
        let status = SecItemDelete(query(name) as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound || status == errSecMissingEntitlement else {
            throw PostQuantumKeyStore.Failure.storage(status)
        }
    }
}

/// Records as files in one directory. For tests; `KeychainRecordStorage`
/// is what the agent uses.
public struct DirectoryRecordStorage: PostQuantumRecordStorage {
    let directory: URL

    public init(directory: URL) {
        self.directory = directory
    }

    private func url(_ name: String) -> URL {
        // Percent-encode so a name can't step outside the directory.
        let safe = name.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? "_"
        return directory.appendingPathComponent(safe + ".json")
    }

    public func names() throws -> [String] {
        guard let files = try? FileManager.default.contentsOfDirectory(atPath: directory.path) else { return [] }
        return files.filter { $0.hasSuffix(".json") }
            .compactMap { String($0.dropLast(5)).removingPercentEncoding }
    }

    public func read(_ name: String) throws -> Data? {
        try? Data(contentsOf: url(name))
    }

    public func write(_ data: Data, name: String) throws {
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        try data.write(to: url(name), options: .withoutOverwriting)
    }

    public func remove(_ name: String) throws {
        try? FileManager.default.removeItem(at: url(name))
    }
}
