import Foundation
import LocalAuthentication

/// Where a signature is headed: the server a login is for, and the
/// servers the agent was forwarded through on the way.
///
/// Each host is one whose key signed the connection (see
/// `SessionBinding`), so the client can't put another host's name here.
/// It can leave the host out, by not saying which connection it is
/// logging in over. `host` is nil then.
public struct SignDestination: Equatable, Sendable {
    public struct Host: Equatable, Sendable {
        /// What known_hosts calls the server, already prompt-safe. Empty
        /// if its key isn't there, or is there under hashed names only.
        public let names: [String]
        /// A matching ordinary entry, including one with a hashed name.
        public let known: Bool
        public let revoked: Bool
        public let lookupIncomplete: Bool
        var allowsSession: Bool { known && !revoked && !lookupIncomplete }
        /// The host key's "SHA256:…" fingerprint.
        public let fingerprint: String
        /// "Ed25519".
        public let keyType: String

        public init(names: [String], known: Bool, fingerprint: String, keyType: String,
                    revoked: Bool = false, lookupIncomplete: Bool = false) {
            self.names = names
            self.known = known
            self.revoked = revoked
            self.lookupIncomplete = lookupIncomplete
            self.fingerprint = fingerprint
            self.keyType = keyType
        }

        /// The first name, or else the fingerprint. A revoked key is never
        /// shown by name alone, wherever the name ends up.
        public var displayName: String {
            revoked ? "revoked key \(fingerprint)" : names.first ?? fingerprint
        }
    }

    /// True for a login, which has a server to name. False for any other
    /// signature asked for over a forwarded agent.
    public let isLogin: Bool
    /// The server being logged in to. Nil for a signature that isn't a
    /// login, and for a login the client didn't tie to a connection.
    public let host: Host?
    /// Servers the agent was forwarded through, nearest first. Not empty
    /// means the request came from another machine.
    public let forwardedThrough: [Host]

    public init(isLogin: Bool = true, host: Host?, forwardedThrough: [Host] = []) {
        self.isLogin = isLogin
        self.host = host
        self.forwardedThrough = forwardedThrough
    }

    /// " to github.com via devbox", to follow what the signature is for
    /// in the one-line reason.
    var reasonSuffix: String {
        var suffix = ""
        if let host {
            suffix += host.names.isEmpty && !host.revoked ? " to host \(host.fingerprint)" : " to \(host.displayName)"
        }
        if !forwardedThrough.isEmpty {
            suffix += (host == nil ? ", forwarded via " : " via ")
                + forwardedThrough.map(\.displayName).joined(separator: " → ")
        }
        return suffix
    }
}

/// One sign request, as shown to the user before they approve it.
///
/// Every string that came from the client or the requesting process has
/// already been through `AgentServer.promptSafe`.
public struct SignApprovalRequest: Equatable, Sendable {
    /// What the signature is for: "SSH login as git".
    public var action: String
    /// The same in one line, as the system Touch ID dialog and the audit
    /// log have it: "Paprika: SSH auth as git (ssh-connection), from ssh in iTerm".
    public var reason: String
    public var keyName: String
    /// "ECDSA P-384".
    public var keyType: String
    /// False for a software post-quantum key, which the enclave only wraps.
    public var keyInEnclave: Bool
    /// "SHA256:…"
    public var fingerprint: String
    /// What asked, or nil if the connecting process couldn't be read.
    public var requester: Requester?
    /// Where the signature is headed. Nil when there is nothing to say:
    /// not a login, and not from a forwarded agent.
    public var destination: SignDestination?
    /// The timed approvals on offer, or nil if this request can only be
    /// approved once.
    public var session: SessionOffer?

    public init(action: String, reason: String, keyName: String, keyType: String,
                keyInEnclave: Bool, fingerprint: String, requester: Requester?,
                destination: SignDestination? = nil) {
        self.destination = destination
        self.action = action
        self.reason = reason
        self.keyName = keyName
        self.keyType = keyType
        self.keyInEnclave = keyInEnclave
        self.fingerprint = fingerprint
        self.requester = requester
    }
}

public enum SignApprovalError: Error, CustomStringConvertible {
    /// The user said no, or Touch ID didn't match.
    case denied(String)
    /// The client hung up while the request was on screen.
    case abandoned
    /// The request can't be shown here. Nothing was asked, and the
    /// context is untouched, so the system Touch ID dialog can take over.
    case unavailable(String)

    public var description: String {
        switch self {
        case .denied(let why): return "not approved: \(why)"
        case .abandoned: return "the client disconnected before the request was answered"
        case .unavailable(let why): return "can't show the request: \(why)"
        }
    }
}

/// Shows a sign request in place of the system Touch ID dialog.
///
/// The approval is still Touch ID, and still the enclave's to check: the
/// approver only gets the user's fingerprint into `context`, which the
/// agent retains only for an explicitly selected timed approval.
public protocol SignApprover: AnyObject {
    /// Shows `request` and returns once the user has approved it with
    /// Touch ID, leaving `context` authenticated. Throws a
    /// `SignApprovalError` otherwise.
    ///
    /// Called off the main thread, one request at a time, and blocks
    /// until there is an answer. `isAbandoned` turns true if the client
    /// goes away in the meantime.
    /// Returns the timed approval chosen from `request.session`, or nil
    /// for this one signature only.
    func approve(_ request: SignApprovalRequest, context: LAContext,
                 isAbandoned: @escaping @Sendable () -> Bool) throws -> SessionAllowance?
}

/// What the window can offer instead of a single approval.
public struct SessionOffer: Equatable, Sendable {
    /// What a session would cover. Whoever asks, anything running as the
    /// user could use it, and the window says so.
    public let kind: SessionKind
    /// Smallest first; never empty.
    public let choices: [SessionAllowance]

    public init(kind: SessionKind, choices: [SessionAllowance]) {
        self.kind = kind
        self.choices = choices
    }
}
