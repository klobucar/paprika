import Foundation
import Security
import LocalAuthentication
import CryptoKit

public enum KeyManagerError: Error, CustomStringConvertible {
    case generationFailed(String)
    case deletionFailed(OSStatus)
    case itemNotFound
    case unexpectedData
    case signingFailed(String)
    case alreadyExists(String)
    case unsupportedKey(String)
    /// The Secure Enclave on this Mac can't create keys on this curve.
    case curveUnavailable(ECCurve)

    public var description: String {
        switch self {
        case .generationFailed(let why): return "key generation failed: \(why)"
        case .deletionFailed(let status): return "key deletion failed (OSStatus \(status))"
        case .itemNotFound: return "key not found"
        case .unexpectedData: return "unexpected keychain data"
        case .signingFailed(let why): return "signing failed: \(why)"
        case .alreadyExists(let name):
            return "a key named '\(name)' already exists; delete it first with: paprika delete \(name)"
        case .unsupportedKey(let why): return "unsupported key: \(why)"
        case .curveUnavailable(let curve):
            return "this Mac's Secure Enclave can't create \(curve.displayName) keys"
        }
    }
}

open class KeyManager {
    func sessionPolicy(_ fingerprint: String) -> SessionPolicy? {
        guard CodeSignatureCheck.permitsSigningSessions else { return nil }
        return SessionPolicyStore.keychain.read(fingerprint)
    }

    public static let tagPrefix = "com.paprika.keys."

    /// Software `ssh-mldsa44-ed25519` keys, wrapped by the enclave. Kept
    /// apart from the enclave keys because they are a weaker kind of key;
    /// see `PostQuantumKeyStore`.
    public let postQuantum: PostQuantumKeyStore

    public init() {
        self.postQuantum = PostQuantumKeyStore()
    }

    public init(postQuantum: PostQuantumKeyStore) {
        self.postQuantum = postQuantum
    }

    /// Throws if `name` is taken by a key of either kind. Names are shared
    /// so that a name always means one key.
    private func requireUnusedName(_ name: String) throws {
        // The keychain doesn't treat the application tag as unique, so a
        // second key with the same name would be stored next to the first:
        // lookups by name return either one, and delete removes both.
        if try getKey(name: name) != nil || postQuantum.contains(name) {
            throw KeyManagerError.alreadyExists(name)
        }
    }

    /// Create a Secure Enclave key. P-384 unless the caller asks for P-256.
    open func generateKey(name: String, curve: ECCurve = .p384) throws -> SecKey {
        try requireUnusedName(name)
        let tag = (Self.tagPrefix + name).data(using: .utf8)!
        
        // biometryCurrentSet (vs. biometryAny) invalidates the key if the
        // enrolled Touch ID fingerprint set changes after key creation.
        // This blocks the "attacker with brief physical access enrolls a
        // new fingerprint" attack, at the cost of requiring users to
        // re-generate keys after any Touch ID re-enrollment.
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            nil
        ) else {
            throw KeyManagerError.generationFailed("Could not create access control")
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: curve.bits,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tag,
                kSecAttrAccessControl as String: accessControl
            ]
        ]

        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
            let why = error?.takeRetainedValue().localizedDescription ?? "Unknown error"
            // Blame the curve only when it is the curve: the enclave works
            // for P-256 but not for this one.
            if curve != .p256, Self.enclaveLacks(curve) {
                throw KeyManagerError.curveUnavailable(curve)
            }
            throw KeyManagerError.generationFailed(why)
        }
        return key
    }

    /// True if the Secure Enclave can create a key on `curve`. Makes a
    /// throwaway key that is never stored and needs no Touch ID.
    public static func enclaveSupports(_ curve: ECCurve) -> Bool {
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: curve.bits,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [kSecAttrIsPermanent as String: false],
        ]
        var error: Unmanaged<CFError>?
        let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error)
        error?.release()
        return key != nil
    }

    /// True if the enclave works (it can make a P-256 key) but can't make
    /// a key on `curve`. False when the enclave is unusable altogether,
    /// since then the curve isn't the problem.
    public static func enclaveLacks(_ curve: ECCurve) -> Bool {
        enclaveSupports(.p256) && !enclaveSupports(curve)
    }

    /// Create an `ssh-mldsa44-ed25519` key. Unlike `generateKey`, the
    /// result is a software key wrapped by the enclave, not an enclave key.
    open func generatePostQuantumKey(name: String) throws {
        try requireUnusedName(name)
        try postQuantum.generate(name: name)
    }

    open func deleteKey(name: String) throws {
        // The session policy goes first: it is keyed by fingerprint, so
        // once the key is gone nothing could find it again. Turning
        // sessions off takes no Touch ID; only allowing them does. An open
        // grant for the key ends on the agent's next check.
        if let key = try getKey(name: name), let point = getPublicKeyData(key: key),
           let blob = SSHKeyFormat.ecdsaPublicKeyBlob(point: point) {
            try SessionPolicyStore.keychain.update(SSHKeyFormat.fingerprint(blob: blob), git: .off, ssh: .off)
        }
        let tag = (Self.tagPrefix + name).data(using: .utf8)!
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
        ]

        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeyManagerError.deletionFailed(status)
        }
        try postQuantum.delete(name: name)
    }
    
    open func getKey(name: String) throws -> SecKey? {
        let tag = (Self.tagPrefix + name).data(using: .utf8)!
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true
        ]
        
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess else {
            throw KeyManagerError.itemNotFound
        }
        
        return (item as! SecKey)
    }

    open func listKeys() throws -> [String] {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitAll
        ]
        
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = result as? [[String: Any]] else {
             return []
        }
        
        return items.compactMap { item in
            guard let tagData = item[kSecAttrApplicationTag as String] as? Data,
                  let tag = String(data: tagData, encoding: .utf8),
                  tag.hasPrefix(Self.tagPrefix) else {
                return nil
            }
            return String(tag.dropFirst(Self.tagPrefix.count))
        }
    }

    /// Every key the agent can offer: enclave keys, then post-quantum keys.
    open func allKeyNames() throws -> [String] {
        try listKeys() + postQuantum.names()
    }

    /// The SSH public key blob for `name`, or nil if there is no such key.
    open func publicKeyBlob(name: String) throws -> Data? {
        if let key = try getKey(name: name) {
            return getPublicKeyData(key: key).flatMap(SSHKeyFormat.ecdsaPublicKeyBlob(point:))
        }
        return try postQuantum.publicKey(name: name).map(MLDSA44Ed25519.publicKeyBlob(publicKey:))
    }

    /// "keytype base64" for `name`, as used in authorized_keys.
    public func publicKeyLine(name: String) throws -> String? {
        try publicKeyBlob(name: name).flatMap(SSHKeyFormat.publicKeyLine(blob:))
    }

    /// True if `name` is a software post-quantum key rather than an
    /// enclave key.
    public func isPostQuantum(name: String) throws -> Bool {
        try getKey(name: name) == nil && postQuantum.contains(name)
    }

    /// Sign `data` and return the SSH signature blob for the key's type.
    /// See `sign` for `context`.
    open func sshSignature(data: Data, keyName: String, reason: String,
                           context: LAContext? = nil, expectedEnclaveKey: Data? = nil) throws -> Data {
        if let key = try getKey(name: keyName) {
            guard let point = getPublicKeyData(key: key), let curve = ECCurve(publicPoint: point) else {
                throw KeyManagerError.unsupportedKey("'\(keyName)' is not on a curve Paprika supports")
            }
            let der = try sign(data: data, keyName: keyName, reason: reason, context: context,
                               expectedEnclaveKey: expectedEnclaveKey)
            return try SSHKeyFormat.ecdsaSignatureBlob(curve: curve, der: der)
        }
        guard expectedEnclaveKey == nil else { throw KeyManagerError.itemNotFound }
        let signature = try postQuantum.sign(
            data: data, name: keyName, reason: reason + " (software post-quantum key)", context: context)
        return MLDSA44Ed25519.signatureBlob(signature: signature)
    }

    /// Sign `data` with an enclave key.
    ///
    /// `context` is the caller's authentication for this signature. If
    /// the user has already put their fingerprint into it, the enclave
    /// accepts that and nothing more is asked. If they haven't, or there
    /// is no context, the system Touch ID dialog comes up and shows
    /// `reason`, which should say what is being signed ("SSH auth as foo
    /// (ssh-connection)", "sign git commit or tag", etc.).
    ///
    /// Only a matching, explicitly authorized session may reuse a context.
    open func sign(data: Data, keyName: String, reason: String = "Paprika: authorize SSH signing",
                   context: LAContext? = nil, expectedEnclaveKey: Data? = nil) throws -> Data {
        // No context from the caller means a fresh one: no cached
        // authentication carries over, so the Secure Enclave demands
        // Touch ID every time.
        let context = context ?? LAContext()
        context.localizedReason = reason

        let key = try signingKey(name: keyName, context: context)

        // A name can be deleted and reused while an approval is open.
        if let expectedEnclaveKey {
            guard let point = getPublicKeyData(key: key),
                  SSHKeyFormat.ecdsaPublicKeyBlob(point: point) == expectedEnclaveKey else {
                throw KeyManagerError.signingFailed("Session key changed")
            }
        }
        let attributes = SecKeyCopyAttributes(key) as? [String: Any]
        guard let bits = attributes?[kSecAttrKeySizeInBits as String] as? Int, let curve = ECCurve(bits: bits) else {
            throw KeyManagerError.unsupportedKey("'\(keyName)' is not on a curve Paprika supports")
        }

        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(key, curve.signatureAlgorithm, data as CFData, &error) else {
            let failure = error?.takeRetainedValue()
            let why = failure?.localizedDescription ?? "Unknown error"
            // A cancelled or failed Touch ID prompt says nothing about the
            // curve. Anything else on a non-P-256 key might be the enclave
            // no longer supporting that curve, which no retry will fix.
            let declined = failure.map { CFErrorGetDomain($0) as String == LAError.errorDomain } ?? false
            if !declined, curve != .p256, Self.enclaveLacks(curve) {
                throw KeyManagerError.signingFailed("""
                    this Mac's Secure Enclave no longer supports \(curve.displayName), so key \
                    '\(keyName)' can't sign. It can't be recovered or converted. Create a new \
                    key with 'paprika generate <name> --curve p256' and register its public key \
                    wherever '\(keyName)' was used. (\(why))
                    """)
            }
            throw KeyManagerError.signingFailed(why)
        }
        return signature as Data
    }
    
    /// Resolve the actual signing key with the supplied authentication.
    func signingKey(name keyName: String, context: LAContext) throws -> SecKey {
        let tag = (Self.tagPrefix + keyName).data(using: .utf8)!
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: context
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess else {
            throw KeyManagerError.signingFailed("Could not retrieve key '\(keyName)' for signing (OSStatus \(status))")
        }
        return item as! SecKey
    }

    open func getPublicKeyData(key: SecKey) -> Data? {
        guard let publicKey = SecKeyCopyPublicKey(key) else { return nil }
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(publicKey, &error) else { return nil }
        return data as Data
    }

    open func getSSHPublicKey(key: SecKey) -> String? {
        guard let pubKeyData = getPublicKeyData(key: key),
              let blob = SSHKeyFormat.ecdsaPublicKeyBlob(point: pubKeyData) else { return nil }
        return SSHKeyFormat.publicKeyLine(blob: blob)
    }
}
