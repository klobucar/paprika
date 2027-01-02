import PaprikaCore
import PaprikaUI
import ArgumentParser
import AppKit
import Foundation
import CryptoKit
import Security
import Darwin

@main
struct Paprika: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "An SSH agent that keeps your keys in the Secure Enclave and asks for Touch ID to sign",
        discussion: """
            To get started:

              paprika generate github        create a key
              paprika show github            print its public key, to add to a
                                             server or Git host
              paprika install                start the agent at login

            Then point SSH at the agent in your shell startup file:

              export SSH_AUTH_SOCK="$HOME/.paprika/agent.sock"
            """,
        version: BuildVersion.current,
        subcommands: [Generate.self, Session.self, Delete.self, Serve.self, Install.self, Uninstall.self, Status.self, Show.self, GitSetup.self]
    )
}

struct RuntimeError: Error, CustomStringConvertible {
    let description: String
    init(_ description: String) { self.description = description }
}

// Returns the absolute path of the currently running binary, resolving
// symlinks so launchd records a stable location.
// Bundle.main.executableURL is always nil for SPM CLI binaries, so we
// use _NSGetExecutablePath — the canonical Darwin syscall for this.
private func currentExecutablePath() -> String {
    let raw = launchPath()
    return (try? FileManager.default.destinationOfSymbolicLink(atPath: raw)) ?? raw
}

/// The path this process was started from, exactly as it was given.
private func launchPath() -> String {
    var size: UInt32 = 0
    _ = _NSGetExecutablePath(nil, &size)
    var buffer = [CChar](repeating: 0, count: Int(size))
    guard _NSGetExecutablePath(&buffer, &size) == 0 else {
        return CommandLine.arguments[0]
    }
    return String(cString: buffer)
}

/// Start this process again from its real path if it was reached through
/// a symlink anywhere along the way.
///
/// An app started through a symlink can't be registered with
/// LaunchServices: AppKit prints "sandbox_extension_issue_file_to_process
/// failed … Operation not permitted" and carries on without. SwiftPM's
/// .build/release is a symlink, so a development build is nearly always
/// started that way. exec keeps the process ID, so launchd and the shell
/// notice nothing.
private func restartFromRealPathIfSymlinked() {
    let marker = "PAPRIKA_RESTARTED_FROM_REAL_PATH"
    guard getenv(marker) == nil else { return }   // once only, whatever happens
    let started = launchPath()
    guard let resolved = realpath(started, nil) else { return }
    defer { free(resolved) }
    guard String(cString: resolved) != started else { return }

    setenv(marker, "1", 1)
    var argv: [UnsafeMutablePointer<CChar>?] = [strdup(resolved)]
    argv += CommandLine.arguments.dropFirst().map { strdup($0) }
    argv.append(nil)
    execv(resolved, argv)
    // exec failed. The agent still works from here; it only goes unregistered.
    unsetenv(marker)
}

struct Session: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Show or set a key's timed approvals",
        discussion: """
            A timed approval lets one Touch ID cover a batch of signatures, until
            its time or its signatures run out. Git signing and SSH logins are
            set apart, and both start off. The approval window offers up to the
            limits set here; Allow once stays the default.

            While a session is open, any process running as you could use it.
            A Git session covers every repository. An SSH session covers one
            account on one verified host, and connections opened during it stay
            open after it ends.

            Allowing takes Touch ID. Turning off doesn't, and ends an open session.

              paprika session github                       # show
              paprika session github --git 5m --limit 5
              paprika session github --ssh off
            """
    )

    @Argument(help: "Name of the key")
    var name: String

    @Option(help: "Git signing: the longest session, 1m to 30m, or off")
    var git: String?

    @Option(help: "SSH logins: the longest session, 1m to 30m, or off")
    var ssh: String?

    @Option(help: "Most signatures in one session, \(SessionAllowance.signatureRange.lowerBound) to \(SessionAllowance.signatureRange.upperBound), counting the first (default 5)")
    var limit: Int?

    private func change(_ value: String?) throws -> SessionChange {
        guard let value else { return .keep }
        if value == "off" { return .off }
        guard value.hasSuffix("m"), let minutes = Int(value.dropLast()),
              SessionAllowance.minuteRange.contains(minutes) else {
            throw ValidationError("Choose 1m through 30m, or off")
        }
        return .allow(SessionAllowance(minutes: minutes, signatures: limit ?? 5))
    }

    func validate() throws {
        let git = try change(git), ssh = try change(ssh)
        if let limit {
            guard SessionAllowance.signatureRange.contains(limit) else {
                throw ValidationError("--limit must be \(SessionAllowance.signatureRange.lowerBound) through \(SessionAllowance.signatureRange.upperBound)")
            }
            let allowing = [git, ssh].contains { if case .allow = $0 { true } else { false } }
            guard allowing else { throw ValidationError("--limit goes with --git or --ssh and a duration") }
        }
    }

    func run() throws {
        try CodeSignatureCheck.requireTeamIdentifier()
        let keyManager = KeyManager()
        if git != nil || ssh != nil {
            try keyManager.changeSessions(name: name, git: try change(git), ssh: try change(ssh))
        }
        let limits = try keyManager.sessionLimits(name: name)
        func show(_ allowance: SessionAllowance?) -> String {
            allowance.map { "up to \($0.signatures) signatures within \($0.minutes) min" } ?? "off"
        }
        if let note = CodeSignatureCheck.sessionSettingsNote { print(note) }
        print("Timed approvals for '\(name.terminalSafe)':")
        print("  Git signing  \(show(limits.git))")
        print("  SSH logins   \(show(limits.ssh))")
    }
}

struct Generate: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Create a key",
        discussion: """
            By default the key is ECDSA P-384, created inside the Secure Enclave.
            It never leaves the enclave and can't be backed up.

            If this Mac's Secure Enclave can't create P-384 keys, generate offers
            a P-256 enclave key instead. It asks first when run in a terminal and
            fails when run from a script. It never creates a software key unless
            you pass --pq.
            """
    )

    @Argument(help: "Name for the new key, for example 'github'")
    var name: String

    @Option(name: .long, help: "Secure Enclave curve: p384 (default), or p256 for servers or Macs that can't use P-384")
    var curve: String?

    @Flag(name: .customLong("pq"), help: "Create a post-quantum ssh-mldsa44-ed25519 key. This is a software key wrapped by the enclave, not an enclave key; read the warning it prints")
    var postQuantum: Bool = false

    /// The curve named by --curve, or P-384 if the option wasn't given.
    private func selectedCurve() throws -> ECCurve {
        guard let curve else { return .p384 }
        let normalized = curve.lowercased().replacingOccurrences(of: "-", with: "")
        if let known = ECCurve(rawValue: normalized) { return known }
        if normalized == "p224" {
            throw ValidationError("""
                P-224 isn't available: the Secure Enclave can't create P-224 keys \
                and SSH has no P-224 key type. Use p256 or p384.
                """)
        }
        throw ValidationError("unknown curve '\(curve)'; use p384 or p256")
    }

    func validate() throws {
        _ = try selectedCurve()
        if postQuantum && curve != nil {
            throw ValidationError("--pq and --curve can't be combined: a post-quantum key has no curve option")
        }
    }

    func run() throws {
        try CodeSignatureCheck.requireTeamIdentifier()
        let keyManager = KeyManager()

        if postQuantum {
            try keyManager.generatePostQuantumKey(name: name)
            print("Key '\(name)' generated successfully (\(MLDSA44Ed25519.sshKeyType)).")
            warn("""

                warning: '\(name)' is a software key, not a Secure Enclave key.
                  The Secure Enclave can't run ML-DSA-44 or Ed25519. This key is stored
                  encrypted to an enclave key and still needs Touch ID for every
                  signature, but each time it signs, its private half is decrypted
                  into the agent's memory. Malware that can read the agent's memory at
                  that moment could copy the key. Paprika's P-384 and P-256 keys can't
                  be copied this way.
                  Servers and verifiers need OpenSSH 10.6 or later.
                """)
            return
        }

        var curve = try selectedCurve()
        do {
            _ = try keyManager.generateKey(name: name, curve: curve)
        } catch KeyManagerError.curveUnavailable(.p384) {
            // Only ever fall back to another enclave curve, and only with
            // the user's say-so.
            guard isatty(STDIN_FILENO) != 0, isatty(STDERR_FILENO) != 0 else {
                throw RuntimeError("""
                    this Mac's Secure Enclave can't create P-384 keys. No key was created.
                    To create a P-256 Secure Enclave key instead, run:
                      paprika generate \(name) --curve p256
                    """)
            }
            warn("""
                This Mac's Secure Enclave can't create P-384 keys.
                Paprika can create a P-256 key instead. It is still a Secure Enclave key,
                but the NSA's December 2026 advisory lists P-256 for replacement.
                """)
            FileHandle.standardError.write(Data("Create a P-256 key instead? [y/N] ".utf8))
            let answer = readLine()?.trimmingCharacters(in: .whitespaces).lowercased() ?? ""
            guard answer == "y" || answer == "yes" else {
                throw RuntimeError("no key was created")
            }
            curve = .p256
            _ = try keyManager.generateKey(name: name, curve: curve)
        }
        print("Key '\(name)' generated successfully (\(curve.sshKeyType)).")
        if curve == .p256 {
            warn("""

                note: the NSA's December 2026 advisory lists elliptic curves other than
                  P-384 and P-521 for replacement. Use P-256 only where P-384 isn't accepted.
                """)
        }
    }
}

/// Print to standard error, so warnings don't end up in piped output.
private func warn(_ message: String) {
    FileHandle.standardError.write(Data((message + "\n").utf8))
}

struct Delete: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Permanently delete a key",
        discussion: """
            The key is deleted at once, without asking, and can't be recovered.
            Before you delete it, make sure you have another way into every
            account and server that uses it.
            """
    )

    @Argument(help: "Name of the key to delete")
    var name: String

    func run() throws {
        try CodeSignatureCheck.requireTeamIdentifier()
        let keyManager = KeyManager()
        try keyManager.deleteKey(name: name)
        print("Key '\(name)' deleted.")
    }
}

struct Serve: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Run the agent in the foreground",
        discussion: """
            After 'paprika install', launchd runs this for you at login. Run it
            yourself only to try Paprika out or to debug the agent.
            """
    )

    @Flag(help: "Only show the menu bar icon during a signing session")
    var hideWhenIdle = false

    func run() throws {
        restartFromRealPathIfSymlinked()
        try CodeSignatureCheck.requireTeamIdentifier()

        let socketDir = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".paprika")

        // Ensure directory exists
        if !FileManager.default.fileExists(atPath: socketDir.path) {
            try FileManager.default.createDirectory(at: socketDir, withIntermediateDirectories: true, attributes: [FileAttributeKey.posixPermissions: 0o700])
        }

        // Always re-enforce owner-only perms. A stale ~/.paprika from an
        // earlier install (or a hostile drop) could be world-readable,
        // which would expose the socket to every local user.
        try FileManager.default.setAttributes(
            [.posixPermissions: 0o700],
            ofItemAtPath: socketDir.path)

        // Refuse to run if ~/.paprika is not owned by the current user.
        let attrs = try FileManager.default.attributesOfItem(atPath: socketDir.path)
        let ownerID = attrs[.ownerAccountID] as? UInt ?? 0
        guard ownerID == UInt(getuid()) else {
            throw RuntimeError("\(socketDir.path) is not owned by uid \(getuid()); refusing to start")
        }

        let socketPath = socketDir.appendingPathComponent("agent.sock").path

        // Sign requests are shown in a window of Paprika's own, which needs
        // an app on the main thread. An accessory app has no Dock icon.
        // Outside a login session (over ssh, say) there is no
        // screen to put a window on, and the agent runs as it did before
        // it had one.
        let app: NSApplication? = CGSessionCopyCurrentDictionary() == nil ? nil : .shared
        app?.setActivationPolicy(.accessory)

        let keyManager = KeyManager()
        let audit = AuditLog.default()
        let server = AgentServer(socketPath: socketPath, keyManager: keyManager, auditLog: audit,
                                 approver: app == nil ? nil : ApprovalWindow())

        let monitor = app.map { _ in SessionMonitor(server.session) }
        try server.start()

        // Graceful shutdown: unlink the socket on SIGTERM (launchd stop)
        // and SIGINT (Ctrl-C in a terminal). DispatchSource handlers run
        // on a normal dispatch queue, so unlink + exit are safe here —
        // unlike raw signal() handlers which are restricted to
        // async-signal-safe calls.
        signal(SIGTERM, SIG_IGN)
        signal(SIGINT,  SIG_IGN)

        let shutdown: @Sendable () -> Void = {
            server.session.end()
            unlink(socketPath)
            Darwin.exit(0)
        }
        let termSource = DispatchSource.makeSignalSource(signal: SIGTERM, queue: .main)
        termSource.setEventHandler(handler: shutdown)
        termSource.resume()
        let intSource = DispatchSource.makeSignalSource(signal: SIGINT, queue: .main)
        intSource.setEventHandler(handler: shutdown)
        intSource.resume()

        monitor?.start(manager: keyManager, audit: audit, hideWhenIdle: hideWhenIdle, quit: shutdown)
        // Held for the life of the process. withExtendedLifetime can't do
        // this around a body that never returns: with nothing after it, the
        // optimizer released the menu bar monitor as soon as it started.
        Resident.objects = [termSource, intSource, monitor as Any]
        // Both serve the main queue, where the signal handlers run.
        if let app { app.run() }
        dispatchMain()
    }
}

/// What the agent needs until it exits.
enum Resident {
    nonisolated(unsafe) static var objects: [Any] = []
}

struct Install: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Set the agent up to start at login",
        discussion: """
            Writes a launchd entry that runs 'paprika serve' from the binary's
            current location, then prints the launchctl command that loads it.
            If you move the app later, run install again.
            """
    )

    @Flag(help: "Have the agent show its menu bar icon only during a signing session")
    var hideWhenIdle = false

    func run() throws {
        let label = LaunchAgent.label
        let home = FileManager.default.homeDirectoryForCurrentUser
        let plistCacheURL = home
            .appendingPathComponent("Library/LaunchAgents/\(label).plist")

        let executablePath = currentExecutablePath()

        // The launchd plist is only useful if the binary it points at is
        // runnable under AMFI. Bare CLI Mach-O binaries signed without an
        // embedded provisioning profile get SIGKILLed at exec, so pointing
        // launchd at one would produce a crash/respawn loop forever.
        // Require the installing binary to live inside a .app bundle.
        guard executablePath.contains(".app/Contents/MacOS/") else {
            throw RuntimeError("""
                paprika install must be run from a signed .app bundle.

                Current executable:
                  \(executablePath)

                Expected layout:
                  <some-path>/Paprika.app/Contents/MacOS/paprika

                Build and sign the bundle first, then run install from inside it:
                  swift build -c release
                  ./scripts/codesign.sh
                  .build/release/Paprika.app/Contents/MacOS/paprika install
                """)
        }

        try LaunchAgent.plist(executablePath: executablePath, hideWhenIdle: hideWhenIdle).write(to: plistCacheURL, options: .atomic)
        print("Installed launchd agent to \(plistCacheURL.path)")
        print("Executable path: \(executablePath)")
        print("")
        print("Load the agent (this session and every login):")
        print("  launchctl bootstrap gui/$UID \(plistCacheURL.path)")
        print("")
        print("Tail the daemon log:")
        print("  log stream --predicate 'subsystem == \"com.paprika.agent\"'")
        print("")
        print("Stop and remove:")
        print("  paprika uninstall")
    }
}

struct Status: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Show the state of the agent, socket, keys, and audit log",
        discussion: """
            With no options, the output is safe to paste into a bug report: it
            has counts and system state only. --keys and --audit add details
            that identify you.
            """
    )

    @Flag(name: .shortAndLong, help: "Show key names, fingerprints, and public keys")
    var keys: Bool = false

    @Flag(name: .shortAndLong, help: "Show recent audit log entries. These reveal usernames, hostnames, and signing times")
    var audit: Bool = false

    @Option(name: .long, help: "With --audit, number of recent entries to show")
    var tail: Int = 5

    func validate() throws {
        guard tail >= 0 else { throw ValidationError("--tail must be zero or more") }
    }

    func run() throws {
        let home = FileManager.default.homeDirectoryForCurrentUser
        let socketPath = home.appendingPathComponent(".paprika/agent.sock")
        let plistPath = home.appendingPathComponent("Library/LaunchAgents/com.paprika.agent.plist")
        let auditPath = home.appendingPathComponent("Library/Logs/paprika/signatures.log")

        // --- binary identity ---
        print("=== binary ===")
        print("  version:        \(BuildVersion.current.terminalSafe)")
        if let team = try? CodeSignatureCheck.requireTeamIdentifier() {
            print("  code signature: valid, team \(team.terminalSafe)")
        } else {
            print("  code signature: ad-hoc or invalid (SE access will fail)")
        }

        // --- launchd ---
        print("")
        print("=== launchd ===")
        if FileManager.default.fileExists(atPath: plistPath.path) {
            print("  plist:        installed")
            let uid = getuid()
            let loaded = launchctlPrint(target: "gui/\(uid)/com.paprika.agent")
            if loaded.pid != nil {
                print("  state:        loaded")
            } else {
                print("  state:        plist present but not loaded")
                print("  load with:    launchctl bootstrap gui/$UID \(plistPath.path.terminalSafe)")
            }
        } else {
            print("  plist:        not installed")
            print("  install with: paprika install")
        }

        // --- socket ---
        print("")
        print("=== socket ===")
        if let attrs = try? FileManager.default.attributesOfItem(atPath: socketPath.path) {
            let perms = (attrs[.posixPermissions] as? NSNumber)?.intValue ?? 0
            print("  state:   listening, mode \(String(format: "0%o", perms))")
            if !keys {
                print("  (run 'paprika status --keys' to see key fingerprints)")
            }
        } else {
            print("  state:   missing — paprika serve is not running")
        }

        // --- keys ---
        print("")
        print("=== keys ===")
        let keyManager = KeyManager()
        let keyList = (try? keyManager.allKeyNames()) ?? []
        if keyList.isEmpty {
            print("  (none) — generate one with: paprika generate <name>")
        } else if !keys {
            print("  \(keyList.count) key\(keyList.count == 1 ? "" : "s") present")
            print("  (run 'paprika status --keys' to show names and fingerprints)")
        } else {
            let p384Missing = KeyManager.enclaveLacks(.p384)
            for name in keyList {
                if let blob = try? keyManager.publicKeyBlob(name: name),
                   let pub = SSHKeyFormat.publicKeyLine(blob: blob) {
                    let software = (try? keyManager.isPostQuantum(name: name)) == true
                    print("  \(name.terminalSafe)\(software ? "  (software post-quantum key, enclave-wrapped)" : "")")
                    print("    \(SSHKeyFormat.fingerprint(blob: blob))")
                    print("    \(pub.prefix(70))...")
                    if pub.hasPrefix(ECCurve.p384.sshKeyType + " "), p384Missing {
                        print("    warning: this Mac's Secure Enclave no longer supports P-384, so this")
                        print("    key can't sign. Create a new key and register its public key.")
                    }
                } else {
                    print("  \(name.terminalSafe)  (inaccessible)")
                }
            }
        }

        // --- local git signing config ---
        print("")
        print("=== git signing (this repo) ===")
        let gpgFormat = gitConfigValue("gpg.format") ?? "(unset)"
        let commitSign = gitConfigValue("commit.gpgSign") ?? "(unset)"
        let signingKeyRaw = gitConfigValue("user.signingkey")
        let allowedSigners = gitConfigValue("gpg.ssh.allowedSignersFile") ?? "(unset)"
        print("  gpg.format:                  \(gpgFormat)")
        print("  commit.gpgSign:              \(commitSign)")
        if keys, let raw = signingKeyRaw {
            print("  user.signingkey:             \(raw.prefix(70))\(raw.count > 70 ? "..." : "")")
        } else {
            print("  user.signingkey:             \(signingKeyRaw == nil ? "(unset)" : "(set, --keys to show)")")
        }
        print("  gpg.ssh.allowedSignersFile:  \(allowedSigners)")

        // --- audit log ---
        print("")
        print("=== audit log ===")
        let log = AuditLog(path: auditPath)
        let entries = log.readAll()
        if entries.isEmpty {
            print("  (no entries yet)")
        } else if !audit {
            print("  \(entries.count) entries recorded")
            print("  (run 'paprika status --audit' to show recent entries; may reveal")
            print("   usernames, hostnames, and signing times)")
        } else {
            let recent = Array(entries.suffix(tail))
            for entry in recent {
                print(entry.terminalLine)
            }
            print("")
            print("  showing last \(recent.count) of \(entries.count) entries")
            print("  log file: \(auditPath.path.terminalSafe)")
        }
    }

    private func launchctlPrint(target: String) -> (pid: Int?, state: String?) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = ["print", target]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        try? process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return (nil, nil) }

        let output = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        var pid: Int?
        for line in output.split(separator: "\n") {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("pid =") {
                pid = Int(trimmed.replacingOccurrences(of: "pid =", with: "").trimmingCharacters(in: .whitespaces))
            }
        }
        return (pid, "loaded")
    }

    private func gitConfigValue(_ key: String) -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = ["config", "--local", "--get", key]
        let pipe = Pipe()
        process.standardOutput = pipe
        process.standardError = Pipe()
        try? process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else { return nil }
        let value = String(data: pipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return (value?.isEmpty ?? true) ? nil : value?.terminalSafe
    }
}

struct Uninstall: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Stop the agent and remove its launchd entry",
        discussion: "Your keys are kept. To delete a key, use 'paprika delete'."
    )

    func run() throws {
        let label = "com.paprika.agent"
        let plistURL = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent("Library/LaunchAgents/\(label).plist")

        // Bootout the service if it's currently loaded. We ignore any
        // error here because a common case is "plist exists on disk but
        // isn't loaded in launchd" — bootout returns non-zero for that,
        // but we still want to clean up the plist file.
        let uid = getuid()
        let target = "gui/\(uid)/\(label)"
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        process.arguments = ["bootout", target]
        process.standardError = Pipe()  // swallow "Service not found" noise
        process.standardOutput = Pipe()
        try? process.run()
        process.waitUntilExit()
        if process.terminationStatus == 0 {
            print("Stopped \(target)")
        }

        if FileManager.default.fileExists(atPath: plistURL.path) {
            try FileManager.default.removeItem(at: plistURL)
            print("Removed \(plistURL.path)")
        } else {
            print("No plist at \(plistURL.path) (already uninstalled?)")
        }

        print("")
        print("Your keys are kept. To delete one, use: paprika delete <name>")
    }
}

struct Show: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "Print a public key or its fingerprint",
        discussion: """
            The output is one line you can paste into a Git host's SSH key
            settings or a server's ~/.ssh/authorized_keys. With no name, show
            prints your key if you have only one, or lists the key names if
            you have several.
            """
    )

    @Argument(help: "Name of the key")
    var name: String?
    
    @Flag(name: .shortAndLong, help: "Print the key's SHA-256 fingerprint instead of the key")
    var fingerprint: Bool = false
    
    func run() throws {
        let keyManager = KeyManager()
        
        if let name = name {
            try printKey(name: name, keyManager: keyManager)
            return
        }
        let keys = try keyManager.allKeyNames()
        switch keys.count {
        case 0:
            throw RuntimeError("no keys found. Create one with: paprika generate <name>")
        case 1:
            try printKey(name: keys[0], keyManager: keyManager)
        default:
            keys.forEach { print($0) }
        }
    }

    func printKey(name: String, keyManager: KeyManager) throws {
        guard let blob = try keyManager.publicKeyBlob(name: name) else {
            throw RuntimeError("key '\(name)' not found. List your keys with: paprika show")
        }
        if fingerprint {
            print("\(SSHKeyFormat.fingerprint(blob: blob)) \(name)")
            return
        }
        guard let line = SSHKeyFormat.publicKeyLine(blob: blob) else {
            throw RuntimeError("the public key for '\(name)' could not be read")
        }
        print("\(line) \(name)")
    }
}

struct GitSetup: ParsableCommand {
    static let configuration = CommandConfiguration(
        commandName: "git-setup",
        abstract: "Configure Git to sign commits with a Paprika key",
        discussion: """
            Sets gpg.format to ssh and user.signingkey to the key, in this
            repository unless you pass --global. It doesn't turn signing on for
            every commit; use 'git commit -S', or set commit.gpgsign yourself.
            """
    )

    @Argument(help: "Name of the key to use. Optional if you have only one key")
    var name: String?

    @Flag(name: .shortAndLong, help: "Change your global Git settings instead of this repository's")
    var global: Bool = false

    @Flag(name: .long, help: "Also add the key to Git's allowed signers file, so 'git log --show-signature' can verify your commits")
    var addToAllowed: Bool = false

    func run() throws {
        let keyManager = KeyManager()
        let keys = try keyManager.allKeyNames()

        let selectedName: String
        if let name = name {
            selectedName = name
        } else if keys.count == 1 {
            selectedName = keys[0]
        } else if keys.isEmpty {
            throw RuntimeError("no keys found. Create one with: paprika generate <name>")
        } else {
            throw RuntimeError("""
                you have several keys. Name the one to use: paprika git-setup <name>
                \(keys.map { "  " + $0 }.joined(separator: "\n"))
                """)
        }

        guard let pubKeyString = try keyManager.publicKeyLine(name: selectedName) else {
            throw RuntimeError("key '\(selectedName)' not found. List your keys with: paprika show")
        }

        let gitConfig = ["config"] + (global ? ["--global"] : [])

        print("Configuring Git...")
        try runGit(args: gitConfig + ["gpg.format", "ssh"])
        // Modern git treats user.signingkey as a filesystem path unless
        // it's prefixed with key::, in which case the remainder is read
        // as a literal SSH public key line. Paprika keys have no on-disk
        // .pub file, so the literal form is the only one that works.
        try runGit(args: gitConfig + ["user.signingkey", "key::\(pubKeyString)"])

        if addToAllowed {
            try setupAllowedSigners(pubKeyString: pubKeyString)
        }

        print("\nGit will sign with key '\(selectedName)' \(global ? "in all repositories" : "in this repository").")
        
        let socketPath = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".paprika/agent.sock").path
        print("\nSigning needs this line in your shell startup file:")
        print("export SSH_AUTH_SOCK=\"\(socketPath)\"")
    }

    private func runGit(args: [String]) throws {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = args
        try process.run()
        process.waitUntilExit()
        guard process.terminationStatus == 0 else {
            throw RuntimeError("git \(args.joined(separator: " ")) failed (exit \(process.terminationStatus))")
        }
    }

    private func setupAllowedSigners(pubKeyString: String) throws {
        let gitEmail = getGitEmail() ?? "your-email@example.com"

        let entry = try AllowedSigners.line(email: gitEmail, publicKey: pubKeyString)
        let allowedSignersPath = try allowedSignersLocation()

        // Parent dir is guaranteed by allowedSignersLocation(); create the
        // file if it doesn't exist yet.
        if !FileManager.default.fileExists(atPath: allowedSignersPath.path) {
            try "".write(to: allowedSignersPath, atomically: true, encoding: .utf8)
        }

        let fileHandle = try FileHandle(forWritingTo: allowedSignersPath)
        fileHandle.seekToEndOfFile()
        fileHandle.write(entry.data(using: .utf8)!)
        fileHandle.closeFile()

        print("Added key to \(allowedSignersPath.path)")

        // Also configure git to use this file
        let gitConfig = ["config"] + (global ? ["--global"] : [])
        try runGit(args: gitConfig + ["gpg.ssh.allowedSignersFile", allowedSignersPath.path])
    }

    /// Location of the git trust store. `allowed_signers` is consumed
    /// by `git` via `gpg.ssh.allowedSignersFile`, not by `ssh` itself,
    /// so it lives under the XDG-compliant `~/.config/git/`.
    private func allowedSignersLocation() throws -> URL {
        let xdgGitDir = FileManager.default.homeDirectoryForCurrentUser
            .appendingPathComponent(".config/git")
        if !FileManager.default.fileExists(atPath: xdgGitDir.path) {
            try FileManager.default.createDirectory(
                at: xdgGitDir, withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700])
        }
        return xdgGitDir.appendingPathComponent("allowed_signers")
    }

    private func getGitEmail() -> String? {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/git")
        process.arguments = ["config", "user.email"]
        let pipe = Pipe()
        process.standardOutput = pipe
        try? process.run()
        process.waitUntilExit()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        let email = String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines)
        return (email?.isEmpty ?? true) ? nil : email
    }
}
