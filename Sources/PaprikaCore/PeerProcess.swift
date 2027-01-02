import Darwin
import Foundation

/// Where the requesting app's icon may be read from. Either way it is
/// what the app's signer shipped, and can't have been swapped since.
public enum AppIcon: Equatable, Sendable {
    /// An icon file's bytes, already matched against the app's signature.
    case file(Data)
    /// An app on the sealed system volume, to ask the system about.
    case systemApp(path: String)
}

/// What asked the agent to sign: "git → ssh in iTerm". Informational
/// only. Anything running as the user can call itself ssh, or run the
/// real /usr/bin/ssh or a genuine app, so nothing is
/// allowed or refused on the strength of it.
public struct Requester: Equatable, Sendable, CustomStringConvertible {
    /// The connecting program and, unless that was a shell, the program
    /// that ran it, outermost first: ["git", "ssh"]. A tool that came in
    /// an app bundle but isn't shown as the app leads the list.
    public let programs: [String]
    /// The app those run under, if any: "iTerm". Only ever an app whose
    /// signature checks out; see `AppVerifier`.
    public let appName: String?
    /// That app's icon, when there is a safe place to read it from.
    public let appIcon: AppIcon?
    /// User-editable hints. Never substitute these for the requester identity.
    public internal(set) var unverifiedContainer: AppleContainer?

    public init(programs: [String], appName: String? = nil, appIcon: AppIcon? = nil) {
        self.programs = programs
        self.appName = appName
        self.appIcon = appIcon
    }

    /// The one name to call the requester by: the app, or else the
    /// outermost program, which is the one the user ran.
    public var displayName: String? { appName ?? programs.first }

    public var description: String {
        let who = programs.joined(separator: " → ")
        switch (who.isEmpty, appName) {
        case (false, let app?): return "\(who) in \(app)"
        case (false, nil): return who
        case (true, let app?): return app
        case (true, nil): return ""
        }
    }
}

/// Finds the process on the other end of an agent connection.
enum PeerProcess {
    static func requester(pid: pid_t) -> Requester? {
        let chain = ancestry(of: pid)
        guard var result = requester(chain), let peer = chain.first else { return nil }
        result.unverifiedContainer = AppleContainer.identify(pid: pid, executable: peer.path)
        return result
    }

    struct Process: Equatable {
        let name: String
        let path: String
    }

    /// PID of the process that connected this Unix socket, or nil.
    static func pid(ofSocket fd: Int32) -> pid_t? {
        var pid: pid_t = 0
        var len = socklen_t(MemoryLayout<pid_t>.size)
        guard getsockopt(fd, SOL_LOCAL, LOCAL_PEERPID, &pid, &len) == 0, pid > 0 else { return nil }
        return pid
    }

    /// `pid` and its ancestors, nearest first, stopping before launchd.
    /// For showing only: a PID read here may already belong to another
    /// process. `origin(of:started:)` is the checked walk.
    static func ancestry(of pid: pid_t, limit: Int = 16) -> [Process] {
        var chain: [Process] = []
        var pid = pid
        while pid > 1, chain.count < limit {
            // The short form, not PROC_PIDTBSDINFO: the full one is refused
            // for other users' processes, such as the root-owned login(1)
            // between a terminal and its shell.
            var info = proc_bsdshortinfo()
            let size = Int32(MemoryLayout<proc_bsdshortinfo>.size)
            guard proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, &info, size) == size else { break }
            let path = executablePath(pid)
            let comm = withUnsafeBytes(of: info.pbsi_comm) {
                String(decoding: $0.prefix(while: { $0 != 0 }), as: UTF8.self)
            }
            let name = path.split(separator: "/").last.map(String.init) ?? comm
            chain.append(Process(name: name, path: path))
            pid = pid_t(info.pbsi_ppid)
        }
        return chain
    }

    /// One process instance: its PID and when it started, in
    /// microseconds. A PID is reused; the pair isn't, within a boot.
    struct Instance: Equatable {
        let pid: pid_t
        let parent: pid_t
        let started: UInt64
    }

    /// From sysctl, which, unlike proc_pidinfo's full forms, answers for
    /// other users' processes too.
    static func instance(_ pid: pid_t) -> Instance? {
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
        guard sysctl(&mib, 4, &info, &size, nil, 0) == 0, size == MemoryLayout<kinfo_proc>.stride,
              info.kp_proc.p_pid == pid else { return nil }
        let start = info.kp_proc.p_un.__p_starttime
        return Instance(pid: pid, parent: info.kp_eproc.e_ppid,
                        started: UInt64(start.tv_sec) * 1_000_000 + UInt64(start.tv_usec))
    }

    /// The process launchd started that a requester runs under: an app,
    /// a launch agent, a tmux server, a container runtime.
    struct Origin: Equatable {
        struct ID: Hashable {
            let pid: pid_t
            let started: UInt64
        }
        let id: ID
        let process: Process

        /// Keep the entire path for the audit trail, including long app paths.
        var auditDescription: String {
            "\(PeerProcess.originName(process)) (\(process.path.terminalSafe), pid \(id.pid))"
        }
    }

    /// The origin of the process `pid` that started at `started`, or nil
    /// if any link can't be confirmed.
    ///
    /// A PID can be reused, but a parent always started before its child,
    /// so a PID that now belongs to a newer process is caught here: at
    /// each step the parent must have started no later than the child,
    /// and each process is read again after its path to make sure it
    /// didn't change meanwhile. The result names one running instance:
    /// a second copy of the same app is a different origin.
    ///
    /// None of this proves who sent a request. Anything running as the
    /// user can get an app to start it, so this only ever narrows what a
    /// timed approval covers.
    static func origin(of pid: pid_t, started: UInt64,
                       read: (pid_t) -> Instance? = instance,
                       path: (pid_t) -> String = executablePath) -> Origin? {
        guard var current = read(pid), current.started == started else { return nil }
        for _ in 0..<64 {
            let executable = path(current.pid)
            guard let again = read(current.pid), again.started == current.started else { return nil }
            if again.parent == 1 {
                guard !executable.isEmpty else { return nil }
                let name = executable.split(separator: "/").last.map(String.init) ?? executable
                return Origin(id: .init(pid: again.pid, started: again.started),
                              process: Process(name: name, path: executable))
            }
            guard again.parent > 1, let parent = read(again.parent), parent.started <= again.started else {
                return nil
            }
            current = parent
        }
        return nil
    }

    /// The name to call an origin by: its app, if the app's signature
    /// checks out, or else its executable's name.
    static func originName(_ origin: Process,
                           verify: (String) -> AppIdentity? = AppVerifier.shared.identity(ofBundle:)) -> String {
        if let bundle = appBundle(origin.path), let identity = verify(bundle.path) {
            return identity.name
        }
        return AgentServer.promptSafe(origin.name, limit: 32)
    }

    /// Shells and session wrappers say nothing about what asked to sign.
    static let shells: Set<String> = [
        "sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "nu", "xonsh", "elvish",
        "login", "sudo", "su", "tmux", "screen",
    ]

    /// The peer and, unless it's a shell, the program that ran it, then
    /// the app the chain runs under, if any. Names are made prompt-safe:
    /// a program can call itself anything. Nil for an empty chain.
    ///
    /// Only a bundle that `verify` vouches for, and that has an icon to
    /// show, counts as the app. The nearest bundle that doesn't (a
    /// command-line tool shipped in a bundle, or a folder merely named
    /// like an app) is listed as one more program, outermost, and the
    /// search for the app goes on past it:
    /// "Claude Code → git → ssh-keygen in Terminal".
    static func requester(_ chain: [Process],
                          verify: (String) -> AppIdentity? = AppVerifier.shared.identity(ofBundle:)) -> Requester? {
        var programs: [String] = []   // nearest first
        var collecting = true
        var wrapper: String?
        var app: AppIdentity?
        for process in chain {
            if let bundle = appBundle(process.path) {
                let identity = verify(bundle.path)
                if let identity, identity.hasIcon {
                    app = identity
                    break
                }
                if wrapper == nil {
                    wrapper = identity?.name ?? AgentServer.promptSafe(bundle.name, limit: 32)
                }
                // Anything further out ran the wrapper, not the peer.
                collecting = false
                continue
            }
            guard collecting else { continue }
            if !programs.isEmpty && shells.contains(process.name) {
                collecting = false
                continue
            }
            programs.append(AgentServer.promptSafe(process.name, limit: 32))
            collecting = programs.count < 2
        }
        let names = (wrapper.map { [$0] } ?? []) + programs.reversed()
        guard !names.isEmpty || app != nil else { return nil }
        return Requester(programs: names, appName: app?.name, appIcon: app?.icon)
    }

    /// "git → ssh in iTerm", or nil for an empty chain.
    static func describe(_ chain: [Process],
                         verify: (String) -> AppIdentity? = AppVerifier.shared.identity(ofBundle:)) -> String? {
        requester(chain, verify: verify)?.description
    }

    /// "iTerm" and /Applications/iTerm.app for
    /// /Applications/iTerm.app/Contents/MacOS/iTerm2. Only an app's own
    /// executable counts: Xcode's git, under Contents/Developer, is a
    /// tool, not Xcode. Nested helper apps name their outer app.
    static func appBundle(_ path: String) -> (name: String, path: String)? {
        guard path.contains(".app/Contents/MacOS/") else { return nil }
        var bundle = ""
        for component in path.split(separator: "/") {
            bundle += "/" + component
            if component.hasSuffix(".app") {
                return (String(component.dropLast(4)), bundle)
            }
        }
        return nil
    }

    static func executablePath(_ pid: pid_t) -> String {
        // PROC_PIDPATHINFO_MAXSIZE (4 * MAXPATHLEN) isn't visible to Swift.
        var buffer = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN))
        guard proc_pidpath(pid, &buffer, UInt32(buffer.count)) > 0 else { return "" }
        return String(cString: buffer)
    }
}
