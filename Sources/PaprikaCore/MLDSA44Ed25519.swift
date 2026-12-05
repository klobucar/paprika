import Foundation
import CryptoKit
import CMLDSA44

/// The `ssh-mldsa44-ed25519` hybrid signature scheme of OpenSSH 10.6
/// (draft-miller-sshm-mldsa44-ed25519-composite-sigs-00).
///
/// A key is an ML-DSA-44 key and an Ed25519 key side by side, and a
/// signature is one signature from each. A verifier accepts only if both
/// check out, so a forger has to break both algorithms.
///
/// Neither algorithm runs in the Secure Enclave, so this code signs in
/// process memory. See `PostQuantumKeyStore` for how the seeds are kept.
public enum MLDSA44Ed25519 {
    public static let sshKeyType = "ssh-mldsa44-ed25519"

    static let mldsaSeedLength = Int(PAPRIKA_MLDSA44_SEED_BYTES)
    static let mldsaPublicKeyLength = Int(PAPRIKA_MLDSA44_PUBLIC_KEY_BYTES)
    static let mldsaSignatureLength = Int(PAPRIKA_MLDSA44_SIGNATURE_BYTES)
    static let ed25519Length = 32
    static let ed25519SignatureLength = 64

    /// ML-DSA seed followed by Ed25519 seed.
    public static let seedLength = mldsaSeedLength + ed25519Length
    /// ML-DSA public key followed by Ed25519 public key.
    public static let publicKeyLength = mldsaPublicKeyLength + ed25519Length
    /// ML-DSA signature followed by Ed25519 signature.
    public static let signatureLength = mldsaSignatureLength + ed25519SignatureLength

    private static let prefix = Data("CompositeAlgorithmSignatures2025".utf8)
    private static let label = Data("COMPSIG-MLDSA44-Ed25519-SHA512".utf8)

    public enum Failure: Error, CustomStringConvertible {
        case badLength(String)
        case mldsa(Int32)

        public var description: String {
            switch self {
            case .badLength(let what): return "\(what) has the wrong length"
            case .mldsa(let code): return "ML-DSA-44 operation failed (code \(code))"
            }
        }
    }

    /// What both algorithms actually sign: the composite prefix and label,
    /// an empty application context, and the SHA-512 of the message.
    static func representative(of message: Data) -> Data {
        var out = prefix
        out.append(label)
        out.append(0)   // length of the (empty) application context
        out.append(contentsOf: SHA512.hash(data: message))
        return out
    }

    /// The public key for a pair of seeds.
    public static func publicKey(seeds: Data) throws -> Data {
        guard seeds.count == seedLength else { throw Failure.badLength("seed") }
        var mldsaPublic = [UInt8](repeating: 0, count: mldsaPublicKeyLength)
        let rc = seeds.withUnsafeBytes { raw in
            paprika_mldsa44_public_key(&mldsaPublic, raw.bindMemory(to: UInt8.self).baseAddress)
        }
        guard rc == 0 else { throw Failure.mldsa(rc) }
        let ed25519 = try seeds.withUnsafeBytes { raw in
            try Curve25519.Signing.PrivateKey(
                rawRepresentation: UnsafeRawBufferPointer(rebasing: raw[mldsaSeedLength...]))
        }
        return Data(mldsaPublic) + ed25519.publicKey.rawRepresentation
    }

    /// Sign `message`. The seeds are read in place and not copied into
    /// any Swift value; wiping them afterwards is the caller's job.
    public static func sign(_ message: Data, seeds: Data) throws -> Data {
        guard seeds.count == seedLength else { throw Failure.badLength("seed") }
        let toSign = representative(of: message)

        var mldsaSignature = [UInt8](repeating: 0, count: mldsaSignatureLength)
        let rc = seeds.withUnsafeBytes { seed in
            toSign.withUnsafeBytes { msg in
                label.withUnsafeBytes { ctx in
                    paprika_mldsa44_sign(
                        &mldsaSignature,
                        msg.bindMemory(to: UInt8.self).baseAddress, msg.count,
                        ctx.bindMemory(to: UInt8.self).baseAddress, ctx.count,
                        seed.bindMemory(to: UInt8.self).baseAddress)
                }
            }
        }
        guard rc == 0 else { throw Failure.mldsa(rc) }

        let ed25519 = try seeds.withUnsafeBytes { raw in
            try Curve25519.Signing.PrivateKey(
                rawRepresentation: UnsafeRawBufferPointer(rebasing: raw[mldsaSeedLength...]))
        }
        return Data(mldsaSignature) + (try ed25519.signature(for: toSign))
    }

    /// True if `signature` is a valid hybrid signature over `message`.
    public static func isValid(signature: Data, for message: Data, publicKey: Data) -> Bool {
        guard signature.count == signatureLength, publicKey.count == publicKeyLength else { return false }
        let toVerify = representative(of: message)
        let signature = Data(signature), publicKey = Data(publicKey)   // rebase slices to index 0

        let rc = signature.withUnsafeBytes { sig in
            toVerify.withUnsafeBytes { msg in
                label.withUnsafeBytes { ctx in
                    publicKey.withUnsafeBytes { pk in
                        paprika_mldsa44_verify(
                            sig.bindMemory(to: UInt8.self).baseAddress,
                            msg.bindMemory(to: UInt8.self).baseAddress, msg.count,
                            ctx.bindMemory(to: UInt8.self).baseAddress, ctx.count,
                            pk.bindMemory(to: UInt8.self).baseAddress)
                    }
                }
            }
        }
        guard rc == 0,
              let ed25519 = try? Curve25519.Signing.PublicKey(rawRepresentation: publicKey.suffix(ed25519Length))
        else { return false }
        return ed25519.isValidSignature(signature.suffix(ed25519SignatureLength), for: toVerify)
    }

    // MARK: - SSH encodings

    /// SSH public key blob: the key type, then both public keys as one string.
    public static func publicKeyBlob(publicKey: Data) -> Data {
        var writer = SSHWriter()
        writer.write(sshKeyType)
        writer.write(publicKey)
        return writer.data
    }

    /// SSH signature blob: the key type, then both signatures as one string.
    public static func signatureBlob(signature: Data) -> Data {
        var writer = SSHWriter()
        writer.write(sshKeyType)
        writer.write(signature)
        return writer.data
    }
}
