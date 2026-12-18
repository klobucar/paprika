import XCTest
import CryptoKit
import Darwin
@testable import PaprikaCore

/// What the agent takes this test process, as a client, to be.
func thisProcessAsRequester() -> Requester? {
    PeerProcess.requester(PeerProcess.ancestry(of: getpid()))
}

/// Vouches for every bundle as an app with an icon, named after its
/// folder. The icon records which bundle was picked.
func everyApp(_ bundle: String) -> AppIdentity? {
    AppIdentity(name: URL(fileURLWithPath: bundle).deletingPathExtension().lastPathComponent,
                hasIcon: true, icon: .systemApp(path: bundle))
}

final class PeerProcessTests: XCTestCase {
    typealias P = PeerProcess.Process
    let iTerm = P(name: "iTerm2", path: "/Applications/iTerm.app/Contents/MacOS/iTerm2")
    let login = P(name: "login", path: "/usr/bin/login")
    let zsh = P(name: "zsh", path: "/bin/zsh")

    func testGitRunningSSHInATerminal() {
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"), P(name: "git", path: "/usr/bin/git"), zsh, login, iTerm]
        XCTAssertEqual(PeerProcess.describe(chain, verify: everyApp), "git → ssh in iTerm")
        XCTAssertEqual(PeerProcess.requester(chain, verify: everyApp), Requester(
            programs: ["git", "ssh"], appName: "iTerm", appIcon: .systemApp(path: "/Applications/iTerm.app")))
    }

    func testShellParentIsSkipped() {
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"), zsh, login, iTerm]
        XCTAssertEqual(PeerProcess.describe(chain, verify: everyApp), "ssh in iTerm")
    }

    func testToolsInsideAppBundlesAreNotApps() {
        // Xcode's git lives in Xcode.app but isn't Xcode; a nested helper
        // app names its outer app.
        let chain = [
            P(name: "ssh-keygen", path: "/usr/bin/ssh-keygen"),
            P(name: "git", path: "/Applications/Xcode.app/Contents/Developer/usr/bin/git"),
            P(name: "Code Helper (Plugin)", path: "/Applications/Visual Studio Code.app/Contents/Frameworks/"
              + "Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)"),
            P(name: "Electron", path: "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
        ]
        XCTAssertEqual(PeerProcess.describe(chain, verify: everyApp), "git → ssh-keygen in Visual Studio Code")
        XCTAssertEqual(PeerProcess.requester(chain, verify: everyApp)?.appIcon,
                       .systemApp(path: "/Applications/Visual Studio Code.app"))
    }

    func testAtMostTwoProgramsAndNoApp() {
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"), P(name: "rsync", path: "/usr/bin/rsync"),
                     P(name: "backup.sh", path: ""), P(name: "tmux", path: "/opt/homebrew/bin/tmux")]
        XCTAssertEqual(PeerProcess.requester(chain, verify: everyApp), Requester(programs: ["rsync", "ssh"]))
    }

    func testPeerThatIsAnApp() {
        let tower = PeerProcess.requester(
            [P(name: "Tower", path: "/Applications/Tower.app/Contents/MacOS/Tower")], verify: everyApp)
        XCTAssertEqual(tower?.description, "Tower")
        XCTAssertEqual(tower?.displayName, "Tower")
        XCTAssertNil(PeerProcess.requester([], verify: everyApp))
    }

    func testDisplayNamePrefersTheApp() {
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"), zsh, login, iTerm]
        XCTAssertEqual(PeerProcess.requester(chain, verify: everyApp)?.displayName, "iTerm")
        XCTAssertEqual(PeerProcess.requester([P(name: "ssh", path: "/usr/bin/ssh")])?.displayName, "ssh")
        // With no app, the program the user ran, not the helper it used.
        let commit = [P(name: "ssh-keygen", path: "/usr/bin/ssh-keygen"), P(name: "git", path: "/usr/bin/git")]
        XCTAssertEqual(PeerProcess.requester(commit)?.displayName, "git")
    }

    // MARK: Which bundles count as the app

    func testUnvouchedBundleIsOnlyAProgram() {
        // A folder named like an app proves nothing: it gets no app name
        // of its own choosing, and nothing is read out of it.
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"), zsh,
                     P(name: "t", path: "/Users/x/Terminal.app/Contents/MacOS/t")]
        let requester = PeerProcess.requester(chain, verify: { _ in nil })
        XCTAssertEqual(requester, Requester(programs: ["Terminal", "ssh"]))
        XCTAssertEqual(requester?.description, "Terminal → ssh")
    }

    func testToolShippedInABundleLeadsTheChainAndTheAppIsFoundPastIt() {
        // A signed command-line tool in a bundle with no icon, run from a
        // shell in a terminal app.
        let tool = P(name: "claude", path: "/opt/tools/claude.app/Contents/MacOS/claude")
        let chain = [P(name: "ssh-keygen", path: "/usr/bin/ssh-keygen"), P(name: "git", path: "/usr/bin/git"),
                     zsh, tool, zsh, login, iTerm]
        let requester = PeerProcess.requester(chain) { bundle in
            bundle.hasSuffix("claude.app") ? AppIdentity(name: "Claude Code", hasIcon: false) : everyApp(bundle)
        }
        XCTAssertEqual(requester, Requester(programs: ["Claude Code", "git", "ssh-keygen"], appName: "iTerm",
                                            appIcon: .systemApp(path: "/Applications/iTerm.app")))
        XCTAssertEqual(requester?.description, "Claude Code → git → ssh-keygen in iTerm")
        XCTAssertEqual(requester?.displayName, "iTerm")
    }

    func testOnlyTheNearestWrapperIsListed() {
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"),
                     P(name: "a", path: "/x/Inner.app/Contents/MacOS/a"),
                     P(name: "make", path: "/usr/bin/make"),
                     P(name: "b", path: "/x/Outer.app/Contents/MacOS/b")]
        XCTAssertEqual(PeerProcess.describe(chain, verify: { _ in nil }), "Inner → ssh")
    }

    func testNamesArePromptSafe() {
        let chain = [P(name: "ssh\u{202E}\nok", path: "/tmp/x"),
                     P(name: "t", path: "/Users/x/Evil\u{200B}.app/Contents/MacOS/t")]
        XCTAssertEqual(PeerProcess.describe(chain, verify: { _ in nil }), "Evil? → ssh??ok")
    }

    // MARK: Live

    func testLiveAncestryStartsWithThisProcess() throws {
        let chain = PeerProcess.ancestry(of: getpid())
        let first = try XCTUnwrap(chain.first)
        XCTAssertEqual(first.name, URL(fileURLWithPath: first.path).lastPathComponent)
        XCTAssertEqual(first.name, ProcessInfo.processInfo.processName)
        XCTAssertNotNil(PeerProcess.describe(chain))
    }

    func testSocketPeerIsThisProcess() throws {
        var fds: [Int32] = [0, 0]
        XCTAssertEqual(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds), 0)
        defer { fds.forEach { close($0) } }
        XCTAssertEqual(PeerProcess.pid(ofSocket: fds[0]), getpid())
    }
}

/// A scratch app bundle, signed ad hoc so that a requirement naming its
/// identifier is one it meets. It stands in for a developer's app, which
/// a test has no certificate to make.
struct ScratchApp {
    static let identifier = "com.example.paprika-scratch-app"
    static let requirement = "identifier \"\(identifier)\""
    static let iconBytes = Data("icns".utf8) + Data(repeating: 7, count: 4096)

    let bundle: URL
    var contents: URL { bundle.appendingPathComponent("Contents") }
    var icon: URL { contents.appendingPathComponent("Resources/AppIcon.icns") }
    var infoPlist: URL { contents.appendingPathComponent("Info.plist") }
    var sealedResources: URL { contents.appendingPathComponent("_CodeSignature/CodeResources") }

    init(named name: String = "Scratch", in directory: URL, iconFile: String? = "AppIcon",
         icon bytes: Data = ScratchApp.iconBytes) throws {
        bundle = directory.appendingPathComponent(name + ".app")
        let files = FileManager.default
        try files.createDirectory(at: contents.appendingPathComponent("MacOS"), withIntermediateDirectories: true)
        try files.createDirectory(at: contents.appendingPathComponent("Resources"), withIntermediateDirectories: true)
        var info: [String: Any] = ["CFBundleExecutable": "scratch", "CFBundleIdentifier": Self.identifier,
                                   "CFBundleName": name, "CFBundlePackageType": "APPL"]
        info["CFBundleIconFile"] = iconFile
        try Self.write(info, to: infoPlist)
        try files.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: contents.appendingPathComponent("MacOS/scratch"))
        try bytes.write(to: icon)

        let codesign = Foundation.Process()
        codesign.executableURL = URL(fileURLWithPath: "/usr/bin/codesign")
        codesign.arguments = ["--force", "--sign", "-", bundle.path]
        codesign.standardOutput = FileHandle.nullDevice
        codesign.standardError = FileHandle.nullDevice
        try codesign.run()
        codesign.waitUntilExit()
        guard codesign.terminationStatus == 0 else { throw XCTSkip("codesign could not sign a scratch bundle") }
    }

    static func read(_ plist: URL) throws -> [String: Any] {
        try XCTUnwrap(PropertyListSerialization.propertyList(from: Data(contentsOf: plist), format: nil) as? [String: Any])
    }

    static func write(_ plist: [String: Any], to url: URL) throws {
        try PropertyListSerialization.data(fromPropertyList: plist, format: .xml, options: 0).write(to: url)
    }
}

final class AppVerifierTests: XCTestCase {
    let terminal = "/System/Applications/Utilities/Terminal.app"

    /// Accepts the scratch app's signature in place of a developer's.
    func scratchVerifier() -> AppVerifier { AppVerifier(requirement: ScratchApp.requirement) }

    // MARK: Apple's apps

    func testSystemAppIsReadWhereItIs() {
        XCTAssertEqual(AppVerifier().identity(ofBundle: terminal),
                       AppIdentity(name: "Terminal", hasIcon: true, icon: .systemApp(path: terminal)))
    }

    func testSystemAppReachedThroughALinkGetsNoIcon() throws {
        // The link could be pointed somewhere else before the icon is read.
        let link = try scratchDirectory().appendingPathComponent("Terminal.app")
        try FileManager.default.createSymbolicLink(at: link, withDestinationURL: URL(fileURLWithPath: terminal))
        XCTAssertNil(AppVerifier().identity(ofBundle: link.path)?.icon)
    }

    // MARK: Everyone else's

    func testSignedIconIsHandedOverAsBytes() throws {
        let app = try ScratchApp(in: scratchDirectory())
        XCTAssertEqual(scratchVerifier().identity(ofBundle: app.bundle.path),
                       AppIdentity(name: "Scratch", hasIcon: true, icon: .file(ScratchApp.iconBytes)))
    }

    func testAdHocSignatureIsNotADevelopers() throws {
        let app = try ScratchApp(in: scratchDirectory())
        XCTAssertNil(AppVerifier().identity(ofBundle: app.bundle.path))
        XCTAssertNil(AppVerifier(requirement: "not a requirement").identity(ofBundle: app.bundle.path))
    }

    func testToolInABundleDeclaresNoIcon() throws {
        let app = try ScratchApp(named: "tool", in: scratchDirectory(), iconFile: nil)
        XCTAssertEqual(scratchVerifier().identity(ofBundle: app.bundle.path), AppIdentity(name: "tool", hasIcon: false))
    }

    func testSwappedIconIsNotRead() throws {
        let app = try ScratchApp(in: scratchDirectory())
        let verifier = scratchVerifier()
        XCTAssertNotNil(verifier.identity(ofBundle: app.bundle.path)?.icon)

        // Same length, so only its contents and timestamps give it away.
        try Data(repeating: 9, count: ScratchApp.iconBytes.count).write(to: app.icon)
        // Still that app, by its signature and Info.plist, and the verdict
        // from before the swap isn't reused.
        XCTAssertEqual(verifier.identity(ofBundle: app.bundle.path), AppIdentity(name: "Scratch", hasIcon: true))
    }

    func testEditingTheSealToMatchDoesNotHelp() throws {
        // Swap the icon, then write its hash into the table of sealed
        // resources. The table is itself under the signature.
        let app = try ScratchApp(in: scratchDirectory())
        let forged = Data("forged icon".utf8)
        try forged.write(to: app.icon)
        var table = try ScratchApp.read(app.sealedResources)
        var files = try XCTUnwrap(table["files2"] as? [String: Any])
        XCTAssertNotNil(files["Resources/AppIcon.icns"], "the table is laid out as the verifier expects")
        files["Resources/AppIcon.icns"] = ["hash2": Data(SHA256.hash(data: forged))]
        table["files2"] = files
        try ScratchApp.write(table, to: app.sealedResources)

        XCTAssertNil(scratchVerifier().identity(ofBundle: app.bundle.path)?.icon)
    }

    func testEditedInfoPlistIsRefused() throws {
        let app = try ScratchApp(in: scratchDirectory())
        var info = try ScratchApp.read(app.infoPlist)
        info["CFBundleName"] = "Terminal"
        try ScratchApp.write(info, to: app.infoPlist)
        XCTAssertNil(scratchVerifier().identity(ofBundle: app.bundle.path))
    }

    func testFIFOWhereTheIconWasDoesNotHang() throws {
        let app = try ScratchApp(in: scratchDirectory())
        try FileManager.default.removeItem(at: app.icon)
        XCTAssertEqual(mkfifo(app.icon.path, 0o600), 0)
        XCTAssertEqual(scratchVerifier().identity(ofBundle: app.bundle.path), AppIdentity(name: "Scratch", hasIcon: true))
    }

    func testOversizedIconIsLeftAlone() throws {
        let huge = Data(repeating: 1, count: AppVerifier.iconLimit + 1)
        let app = try ScratchApp(in: scratchDirectory(), icon: huge)
        XCTAssertEqual(scratchVerifier().identity(ofBundle: app.bundle.path), AppIdentity(name: "Scratch", hasIcon: true))
    }

    // MARK: Nobody's

    func testFolderDressedAsAnAppIsNot() throws {
        // Everything an app bundle has except a signature.
        let bundle = try scratchDirectory().appendingPathComponent("Terminal.app")
        let contents = bundle.appendingPathComponent("Contents")
        try FileManager.default.createDirectory(at: contents.appendingPathComponent("MacOS"),
                                                withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: contents.appendingPathComponent("Resources"),
                                                withIntermediateDirectories: true)
        try ScratchApp.write([
            "CFBundleExecutable": "Terminal", "CFBundleIdentifier": "com.apple.Terminal",
            "CFBundleName": "Terminal", "CFBundlePackageType": "APPL", "CFBundleIconFile": "Terminal",
        ], to: contents.appendingPathComponent("Info.plist"))
        try Data("#!/bin/sh\n".utf8).write(to: contents.appendingPathComponent("MacOS/Terminal"))
        try Data("not an icon".utf8).write(to: contents.appendingPathComponent("Resources/Terminal.icns"))

        XCTAssertNil(AppVerifier().identity(ofBundle: bundle.path))
        XCTAssertNil(AppVerifier().identity(ofBundle: "/nonexistent/Nothing.app"))

        // So the agent names it as a program and reads nothing out of it.
        let chain = [PeerProcess.Process(name: "ssh", path: "/usr/bin/ssh"),
                     PeerProcess.Process(name: "Terminal", path: contents.appendingPathComponent("MacOS/Terminal").path)]
        XCTAssertEqual(PeerProcess.requester(chain), Requester(programs: ["Terminal", "ssh"]))
    }
}

final class ListenerTests: XCTestCase {
    func testSocketIsOwnerOnly() throws {
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let server = AgentServer(socketPath: socketPath, keyManager: MockKeyManager(), auditLog: scratchAuditLog())
        try server.start()
        defer { server.stop(); unlink(socketPath) }
        var st = stat()
        XCTAssertEqual(stat(socketPath, &st), 0)
        XCTAssertEqual(st.st_mode & S_IFMT, S_IFSOCK)
        XCTAssertEqual(st.st_mode & 0o777, 0o600)
    }

    func testTooLongSocketPathThrows() {
        let socketPath = "/tmp/" + String(repeating: "p", count: 120) + ".sock"
        let server = AgentServer(socketPath: socketPath, keyManager: MockKeyManager(), auditLog: scratchAuditLog())
        XCTAssertThrowsError(try server.start())
    }

    func testStopClosesClients() throws {
        let socketPath = "/tmp/ppk-\(UUID().uuidString.prefix(8)).sock"
        let server = AgentServer(socketPath: socketPath, keyManager: MockKeyManager(), auditLog: scratchAuditLog())
        try server.start()
        defer { unlink(socketPath) }
        offMain {
            let client = try RawAgentClient(path: socketPath)
            client.send(agentFrame(Data([11])))
            XCTAssertEqual(client.readFrame()?.first, 12)
            server.stop()
            XCTAssertNil(client.readFrame(), "stopped server hangs up")
            XCTAssertThrowsError(try RawAgentClient(path: socketPath, attempts: 1), "and accepts nobody")
        }
    }
}
