import Foundation

/// Names a server by its host key, from the user's known_hosts files:
/// the same record ssh checks a server against before it logs in.
///
/// The files belong to the user, so anything running as them can add a
/// line. A name from here is as good as ssh's own trust in the host, and
/// no better; the key's fingerprint is the part that was checked.
public struct KnownHosts: Sendable {
    public let files: [URL]

    /// Larger files may supply display names but preclude timed approvals.
    static let maxFileLength = 4 * 1024 * 1024
    /// Most names kept for one key.
    static let maxNames = 8

    public init(files: [URL]) {
        self.files = files
    }

    /// The files ssh reads by default. A `UserKnownHostsFile` set in
    /// ssh_config isn't followed.
    public static func user() -> KnownHosts {
        let ssh = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".ssh")
        return KnownHosts(files: [
            ssh.appendingPathComponent("known_hosts"),
            ssh.appendingPathComponent("known_hosts2"),
            URL(fileURLWithPath: "/etc/ssh/ssh_known_hosts"),
            URL(fileURLWithPath: "/etc/ssh/ssh_known_hosts2"),
        ])
    }

    /// The server holding `hostKey`, with the names the files have for it.
    public func host(for hostKey: Data) -> SignDestination.Host {
        var known = false
        var names: [String] = []
        var eligible = true
        for file in files {
            let data: Data
            do {
                let handle = try FileHandle(forReadingFrom: file)
                defer { try? handle.close() }
                data = try handle.read(upToCount: Self.maxFileLength + 1) ?? Data()
            } catch CocoaError.fileNoSuchFile, CocoaError.fileReadNoSuchFile {
                continue
            } catch {
                eligible = false
                continue
            }
            // A partial file may have a revocation beyond the read limit.
            if data.count > Self.maxFileLength { eligible = false }
            let found = Self.names(for: hostKey, in: String(decoding: data.prefix(Self.maxFileLength), as: UTF8.self))
            if found.revoked { eligible = false }
            known = known || found.known
            for name in found.names where !names.contains(name) && names.count < Self.maxNames {
                names.append(name)
            }
        }
        return SignDestination.Host(
            names: names, known: known && eligible,
            fingerprint: SSHKeyFormat.fingerprint(blob: hostKey),
            keyType: SSHKeyFormat.hostKeyTypeName(blob: hostKey))
    }

    /// The names one file's text has for a key. `known` is true even when
    /// a matching line's names are all hashed.
    static func names(for hostKey: Data, in text: String) -> (known: Bool, names: [String], revoked: Bool) {
        let wanted = hostKey.base64EncodedString()
        var known = false
        var names: [String] = []
        for line in text.split(whereSeparator: \.isNewline) {
            let fields = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            // A binding identifies a key, not a hostname. Conservatively
            // honor any revocation of this key across all aliases and files.
            if fields.count >= 4, fields[0] == "@revoked", fields[3] == wanted {
                return (false, [], true)
            }
            guard fields.count >= 3, let first = fields[0].first, first != "#", first != "@",
                  fields[2] == wanted else { continue }
            known = true
            for pattern in fields[0].split(separator: ",") {
                // A hashed name can't be read back, and a negated one
                // says which hosts the key is not for.
                guard let lead = pattern.first, lead != "|", lead != "!" else { continue }
                let name = AgentServer.promptSafe(String(pattern))
                if !names.contains(name) { names.append(name) }
            }
        }
        return (known, names, false)
    }
}
