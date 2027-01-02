import CryptoKit
import Foundation
import Security

/// The data ssh asks an agent to sign for a publickey login (RFC 4252 §7).
///
/// OpenSSH 8.9+ uses the method `publickey-hostbound-v00@openssh.com`
/// whenever the server supports it. That one ends with the server's host
/// key, so the signature is of no use against any other server.
struct UserAuthRequest: Equatable {
    /// The exchange hash of the connection the login is for.
    let sessionID: Data
    /// As the client sent them; not yet safe to show.
    let user: String
    let userBytes: Data
    let service: String
    /// The server's host key, from a hostbound request.
    let hostKey: Data?
    /// Present only for complete requests. Display still accepts partial fields.
    let signingKey: Data?

    init?(dataToSign data: Data) {
        var reader = SSHReader(data: data)
        guard let sessionID = try? reader.readData(),
              let msgType = try? reader.readByte(), msgType == 50,      // USERAUTH_REQUEST
              let userBytes = try? reader.readData(), let user = String(data: userBytes, encoding: .utf8),
              let service = try? reader.readString(),
              let method = try? reader.readString(),
              method == "publickey" || method == "publickey-hostbound-v00@openssh.com" else { return nil }
        self.sessionID = sessionID
        self.user = user
        self.userBytes = userBytes
        self.service = service
        let signed = try? reader.readByte()
        let algorithm = try? reader.readData()
        let key = try? reader.readData()
        hostKey = method == "publickey" ? nil : try? reader.readData()
        if signed == 1, let algorithm, let key, reader.readRest().isEmpty,
           method == "publickey" || hostKey != nil {
            var publicKey = SSHReader(data: key)
            signingKey = (try? publicKey.readData()) == algorithm ? key : nil
        } else {
            signingKey = nil
        }
    }
}

/// One `session-bind@openssh.com` message (OpenSSH PROTOCOL.agent §4.1):
/// the client's statement that it is connected to the server holding
/// `hostKey`, in the connection whose exchange hash is `sessionID`.
///
/// The message carries the server's signature over that hash, made during
/// key exchange. Once it is checked, the statement is the server's: a
/// client can't name a host that didn't take part in the connection.
struct SessionBinding: Equatable {
    let hostKey: Data
    let sessionID: Data
    /// True when ssh sent this for a connection it forwards the agent
    /// over, false when it is about to log in over that connection.
    let forwarding: Bool

    static let extensionName = "session-bind@openssh.com"
    /// An exchange hash is a digest; ssh-agent allows no more than this.
    static let maxSessionIDLength = 128
    /// Room for an RSA-16384 key. Bindings are kept for as long as the
    /// client stays connected.
    static let maxHostKeyLength = 8 * 1024

    enum Refusal: Error, CustomStringConvertible {
        case malformed
        case badSignature

        var description: String {
            switch self {
            case .malformed: return "malformed session-bind message"
            case .badSignature: return "the host key's signature over the session doesn't check out, or is of a kind Paprika can't check"
            }
        }
    }

    /// Reads the message's fields, after its extension name, and checks
    /// the host key's signature.
    init(reader: inout SSHReader) throws {
        guard let hostKey = try? reader.readData(),
              let sessionID = try? reader.readData(),
              let signature = try? reader.readData(),
              let forwarding = try? reader.readByte(),
              !sessionID.isEmpty, sessionID.count <= Self.maxSessionIDLength,
              hostKey.count <= Self.maxHostKeyLength else { throw Refusal.malformed }
        guard HostKeySignature.isValid(signature, of: sessionID, hostKey: hostKey) else {
            throw Refusal.badSignature
        }
        self.init(hostKey: hostKey, sessionID: sessionID, forwarding: forwarding != 0)
    }

    init(hostKey: Data, sessionID: Data, forwarding: Bool) {
        self.hostKey = hostKey
        self.sessionID = sessionID
        self.forwarding = forwarding
    }
}

/// The bindings one agent connection has made, in order.
///
/// A plain `ssh host` makes one, for its login. Over a forwarded agent
/// there is one for each hop the agent was forwarded through, nearest
/// first, and then the login's.
struct SessionBindings {
    /// As many as ssh-agent keeps.
    static let limit = 16

    private(set) var all: [SessionBinding] = []

    enum Refusal: Error, CustomStringConvertible {
        case alreadyBoundForLogin
        case sessionBoundToAnotherKey
        case tooMany
        /// A hostbound login names a host key other than the one its
        /// session was bound to.
        case loginNamesAnotherHost
        /// A login over a connection that was bound for forwarding the
        /// agent. That connection is already logged in; only something
        /// on the far side of it would ask.
        case loginOverForwardedConnection

        var description: String {
            switch self {
            case .alreadyBoundForLogin: return "this connection is already bound to a login"
            case .sessionBoundToAnotherKey: return "this session is already bound to a different host key"
            case .tooMany: return "more than \(SessionBindings.limit) bindings on one connection"
            case .loginNamesAnotherHost: return "the login names a different host key than its session is bound to"
            case .loginOverForwardedConnection: return "the login is for a connection the agent is forwarded over"
            }
        }
    }

    /// Keeps a checked binding, under ssh-agent's own rules.
    mutating func add(_ binding: SessionBinding) throws {
        for existing in all {
            // Past its login's binding, a connection has no more hops to add.
            guard existing.forwarding else { throw Refusal.alreadyBoundForLogin }
            if existing.sessionID == binding.sessionID {
                guard existing.hostKey == binding.hostKey else { throw Refusal.sessionBoundToAnotherKey }
                return
            }
        }
        guard all.count < Self.limit else { throw Refusal.tooMany }
        all.append(binding)
    }

    /// The host keys a sign request leads to: the server a login is for,
    /// if a binding covers its session, and the servers the agent was
    /// forwarded through to get here, nearest first.
    func route(for login: UserAuthRequest?) throws -> (host: Data?, forwardedThrough: [Data]) {
        // Every hop, always: a request that came over a forwarded agent
        // is never shown as a local one.
        let hops = all.filter(\.forwarding).map(\.hostKey)
        // A session has one binding (see add).
        guard let login, let bound = all.first(where: { $0.sessionID == login.sessionID }) else {
            return (nil, hops)
        }
        guard !bound.forwarding else { throw Refusal.loginOverForwardedConnection }
        if let named = login.hostKey, named != bound.hostKey {
            throw Refusal.loginNamesAnotherHost
        }
        return (bound.hostKey, hops)
    }
}

/// Checks a server's signature with its host key, for the key types
/// servers commonly have: Ed25519, ECDSA and RSA (SHA-2 only).
///
/// Host certificates and post-quantum host keys aren't checked, so a
/// binding to one is refused and the login's host goes unnamed.
enum HostKeySignature {
    static func isValid(_ signature: Data, of message: Data, hostKey: Data) -> Bool {
        var key = SSHReader(data: hostKey)
        var outer = SSHReader(data: signature)
        guard let keyType = try? key.readString(),
              let signatureType = try? outer.readString(),
              let blob = try? outer.readData() else { return false }

        switch keyType {
        case "ssh-ed25519":
            guard signatureType == keyType,
                  let raw = try? key.readData(),
                  let publicKey = try? Curve25519.Signing.PublicKey(rawRepresentation: raw) else { return false }
            return publicKey.isValidSignature(blob, for: message)

        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521":
            var inner = SSHReader(data: blob)
            guard signatureType == keyType,
                  let curve = try? key.readString(), keyType == "ecdsa-sha2-" + curve,
                  let point = try? key.readData(),
                  let r = try? inner.readData(), let s = try? inner.readData() else { return false }
            // Each curve signs over its own hash (RFC 5656 §6.2.1), which
            // is also the one CryptoKit applies to a message.
            switch curve {
            case "nistp256":
                guard let raw = fixedWidth(r, s, 32),
                      let publicKey = try? P256.Signing.PublicKey(x963Representation: point),
                      let ecdsa = try? P256.Signing.ECDSASignature(rawRepresentation: raw) else { return false }
                return publicKey.isValidSignature(ecdsa, for: message)
            case "nistp384":
                guard let raw = fixedWidth(r, s, 48),
                      let publicKey = try? P384.Signing.PublicKey(x963Representation: point),
                      let ecdsa = try? P384.Signing.ECDSASignature(rawRepresentation: raw) else { return false }
                return publicKey.isValidSignature(ecdsa, for: message)
            default:
                guard let raw = fixedWidth(r, s, 66),
                      let publicKey = try? P521.Signing.PublicKey(x963Representation: point),
                      let ecdsa = try? P521.Signing.ECDSASignature(rawRepresentation: raw) else { return false }
                return publicKey.isValidSignature(ecdsa, for: message)
            }

        case "ssh-rsa":
            let algorithm: SecKeyAlgorithm
            switch signatureType {
            case "rsa-sha2-256": algorithm = .rsaSignatureMessagePKCS1v15SHA256
            case "rsa-sha2-512": algorithm = .rsaSignatureMessagePKCS1v15SHA512
            default: return false   // "ssh-rsa" itself is SHA-1
            }
            guard let e = try? key.readData(), let n = try? key.readData() else { return false }
            let modulus = magnitude(n)
            // ssh's own floor (RequiredRSASize).
            guard modulus.count >= 128, blob.count <= modulus.count else { return false }
            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            ]
            let der = derSequence(derInteger(modulus) + derInteger(magnitude(e)))
            guard let publicKey = SecKeyCreateWithData(der as CFData, attributes as CFDictionary, nil) else { return false }
            // Some servers drop a signature's leading zero bytes.
            let padded = Data(repeating: 0, count: modulus.count - blob.count) + blob
            return SecKeyVerifySignature(publicKey, algorithm, message as CFData, padded as CFData, nil)

        default:
            return false
        }
    }

    /// An mpint without its sign byte and leading zeros.
    private static func magnitude(_ mpint: Data) -> Data {
        Data(mpint.drop(while: { $0 == 0 }))
    }

    /// r ‖ s, each left-padded to `width` bytes, or nil if one is longer.
    private static func fixedWidth(_ r: Data, _ s: Data, _ width: Int) -> Data? {
        var out = Data()
        for part in [magnitude(r), magnitude(s)] {
            guard part.count <= width else { return nil }
            out += Data(repeating: 0, count: width - part.count) + part
        }
        return out
    }

    // Just enough DER for PKCS #1's RSAPublicKey, the form the Security
    // framework takes an RSA public key in.

    private static func derInteger(_ magnitude: Data) -> Data {
        var body = magnitude.isEmpty ? Data([0]) : magnitude
        if body[body.startIndex] & 0x80 != 0 { body.insert(0, at: body.startIndex) }
        return Data([0x02]) + derLength(body.count) + body
    }

    private static func derSequence(_ body: Data) -> Data {
        Data([0x30]) + derLength(body.count) + body
    }

    private static func derLength(_ length: Int) -> Data {
        guard length >= 0x80 else { return Data([UInt8(length)]) }
        var bytes: [UInt8] = []
        var rest = length
        while rest > 0 {
            bytes.insert(UInt8(rest & 0xFF), at: 0)
            rest >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)]) + bytes
    }
}
