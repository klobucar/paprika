import Darwin
import Foundation

/// Host-side hints for the approval window only. Never part of a signing
/// session's scope or the reason string written to the public log.
public struct AppleContainer: Equatable, Sendable {
    public let id: String
    public let image: String
    public let workspace: String?

    static func identify(pid: pid_t, executable: String) -> Self? {
        let runtime = "container-runtime-linux"
        guard executable.hasSuffix("/" + runtime) else { return nil }
        let suffix = "/libexec/container/plugins/\(runtime)/bin/\(runtime)"
        let prefixes = ["/opt/homebrew/opt/container", "/usr/local/opt/container", "/usr/local"]
        guard prefixes.contains(where: {
            URL(fileURLWithPath: $0 + suffix).resolvingSymlinksInPath().path == executable
        }), let args = arguments(pid) else { return nil }
        return resolve(args, home: FileManager.default.homeDirectoryForCurrentUser.path)
    }

    // KERN_PROCARGS2 returns argc, the executable path, padding, then
    // NUL-terminated argv and environment. Only decode the six launch arguments.
    private static func arguments(_ pid: pid_t) -> [String]? {
        var mib = [CTL_KERN, KERN_PROCARGS2, pid]
        var bytes = [UInt8](repeating: 0, count: Int(ARG_MAX))
        var count = bytes.count
        guard sysctl(&mib, 3, &bytes, &count, nil, 0) == 0,
              count > MemoryLayout<Int32>.size,
              bytes.withUnsafeBytes({ $0.loadUnaligned(as: Int32.self) }) == 6 else { return nil }
        var rest = bytes.prefix(count).dropFirst(MemoryLayout<Int32>.size)
            .drop(while: { $0 != 0 }).drop(while: { $0 == 0 })
        var args = [String]()
        for _ in 0..<6 {
            guard let end = rest.firstIndex(of: 0),
                  let arg = String(bytes: rest[..<end], encoding: .utf8) else { return nil }
            args.append(arg)
            rest = rest[(end + 1)...]
        }
        return args
    }

    private struct Configuration: Decodable {
        struct Image: Decodable { let reference: String }
        struct Mount: Decodable {
            struct Kind: Decodable { let virtiofs: VirtioFS? }
            struct VirtioFS: Decodable {}
            let type: Kind
            let source: String?
            let destination: String
        }
        let id: String
        let image: Image
        let mounts: [Mount]
        let ssh: Bool
    }

    static func resolve(_ args: [String], home: String) -> Self? {
        guard args.count == 6, args[1] == "start", args[2] == "--root", args[4] == "--uuid" else { return nil }
        let id = args[5]
        let root = home + "/Library/Application Support/com.apple.container/containers/" + id
        guard !id.isEmpty, id != ".", id != "..", !id.contains("/"), !id.contains("\0"),
              args[3] == root else { return nil }

        // Never follow a link or block the signing queue opening a FIFO.
        let fd = open(root + "/config.json", O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW_ANY)
        guard fd >= 0 else { return nil }
        let file = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
        defer { try? file.close() }
        var info = stat()
        let limit = 1 << 20
        guard fstat(fd, &info) == 0, info.st_mode & S_IFMT == S_IFREG,
              info.st_uid == getuid(), info.st_size > 0, info.st_size <= limit,
              let data = try? file.read(upToCount: limit + 1), data.count == info.st_size,
              let config = try? JSONDecoder().decode(Configuration.self, from: data),
              config.ssh, config.id == id, !config.image.reference.isEmpty else { return nil }

        let mounts = config.mounts.filter { $0.destination == "/workspace" }
        var workspace: String?
        if mounts.count == 1, mounts[0].type.virtiofs != nil,
           let path = mounts[0].source, path.hasPrefix("/") {
            let local = path.hasPrefix(home + "/") ? "~" + path.dropFirst(home.count) : path
            workspace = AgentServer.promptSafe(local, limit: 256)
        }
        let reference = config.image.reference
        let library = "docker.io/library/"
        let image = reference.hasPrefix(library) ? String(reference.dropFirst(library.count)) : reference
        return Self(id: AgentServer.promptSafe(id), image: AgentServer.promptSafe(image, limit: 256),
                    workspace: workspace)
    }
}
