import Foundation
import CryptoKit
import Security

/// The NIST curves Paprika can keep in the Secure Enclave.
///
/// P-384 is the default. P-256 stays available for servers and older Macs
/// that need it. The enclave has no P-224 or P-521, and SSH has no P-224
/// key type.
public enum ECCurve: String, CaseIterable, Sendable {
    case p256
    case p384

    public var bits: Int {
        switch self {
        case .p256: return 256
        case .p384: return 384
        }
    }

    /// Bytes in one coordinate, and in each half of a signature.
    var scalarLength: Int { bits / 8 }

    /// Bytes in an uncompressed public point: 0x04 || X || Y.
    var publicPointLength: Int { 1 + 2 * scalarLength }

    public var sshKeyType: String { "ecdsa-sha2-" + sshCurveName }

    var sshCurveName: String {
        switch self {
        case .p256: return "nistp256"
        case .p384: return "nistp384"
        }
    }

    /// RFC 5656 §6.2.1 pairs each curve with a hash: SHA-256 for P-256,
    /// SHA-384 for P-384.
    var signatureAlgorithm: SecKeyAlgorithm {
        switch self {
        case .p256: return .ecdsaSignatureMessageX962SHA256
        case .p384: return .ecdsaSignatureMessageX962SHA384
        }
    }

    public var displayName: String {
        switch self {
        case .p256: return "P-256"
        case .p384: return "P-384"
        }
    }

    init?(bits: Int) {
        guard let curve = Self.allCases.first(where: { $0.bits == bits }) else { return nil }
        self = curve
    }

    init?(publicPoint: Data) {
        guard let curve = Self.allCases.first(where: { $0.publicPointLength == publicPoint.count }) else { return nil }
        self = curve
    }
}

/// SSH wire encodings for the key types Paprika serves.
public enum SSHKeyFormat {
    /// RFC 5656 §3.1 public key blob for an uncompressed ANSI X9.63 point,
    /// or nil if the point isn't on a curve Paprika supports.
    public static func ecdsaPublicKeyBlob(point: Data) -> Data? {
        guard let curve = ECCurve(publicPoint: point) else { return nil }
        var writer = SSHWriter()
        writer.write(curve.sshKeyType)
        writer.write(curve.sshCurveName)
        writer.write(point)
        return writer.data
    }

    /// RFC 5656 §3.1.2 signature blob from the DER signature the Security
    /// framework returns.
    public static func ecdsaSignatureBlob(curve: ECCurve, der: Data) throws -> Data {
        let raw: Data
        switch curve {
        case .p256: raw = try P256.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        case .p384: raw = try P384.Signing.ECDSASignature(derRepresentation: der).rawRepresentation
        }
        let half = curve.scalarLength
        guard raw.count == 2 * half else { throw KeyManagerError.signingFailed("unexpected ECDSA signature length") }

        var inner = SSHWriter()
        AgentServer.writeMpint(raw.prefix(half), to: &inner)
        AgentServer.writeMpint(raw.suffix(half), to: &inner)

        var writer = SSHWriter()
        writer.write(curve.sshKeyType)
        writer.write(inner.data)
        return writer.data
    }

    /// "keytype base64" as it appears in authorized_keys, or nil if the
    /// blob doesn't start with a key type.
    public static func publicKeyLine(blob: Data) -> String? {
        var reader = SSHReader(data: blob)
        guard let keyType = try? reader.readString() else { return nil }
        return "\(keyType) \(blob.base64EncodedString())"
    }

    /// "ECDSA P-384" for a public key blob: the key type in words, or the
    /// SSH key type itself if it isn't one of Paprika's.
    public static func keyTypeName(blob: Data) -> String {
        var reader = SSHReader(data: blob)
        guard let keyType = try? reader.readString() else { return "Unknown key type" }
        if let curve = ECCurve.allCases.first(where: { $0.sshKeyType == keyType }) {
            return "ECDSA \(curve.displayName)"
        }
        if keyType == MLDSA44Ed25519.sshKeyType { return "ML-DSA-44 + Ed25519" }
        return AgentServer.promptSafe(keyType)
    }

    /// The same for a server's host key, which may be of a type Paprika
    /// has no keys of.
    public static func hostKeyTypeName(blob: Data) -> String {
        var reader = SSHReader(data: blob)
        switch try? reader.readString() {
        case "ssh-ed25519": return "Ed25519"
        case "ssh-rsa": return "RSA"
        case "ecdsa-sha2-nistp521": return "ECDSA P-521"
        default: return keyTypeName(blob: blob)
        }
    }

    /// OpenSSH-style "SHA256:..." fingerprint of a public key blob.
    public static func fingerprint(blob: Data) -> String {
        let digest = Data(SHA256.hash(data: blob)).base64EncodedString()
        return "SHA256:" + digest.replacingOccurrences(of: "=", with: "")
    }
}
