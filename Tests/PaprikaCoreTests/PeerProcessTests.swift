import XCTest
import Darwin
@testable import PaprikaCore

/// What the agent takes this test process, as a client, to be.
func thisProcessAsRequester() -> Requester? {
    PeerProcess.requester(PeerProcess.ancestry(of: getpid()))
}

final class PeerProcessTests: XCTestCase {
    typealias P = PeerProcess.Process
    let iTerm = P(name: "iTerm2", path: "/Applications/iTerm.app/Contents/MacOS/iTerm2")
    let login = P(name: "login", path: "/usr/bin/login")
    let zsh = P(name: "zsh", path: "/bin/zsh")

    func testGitRunningSSHInATerminal() {
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"), P(name: "git", path: "/usr/bin/git"), zsh, login, iTerm]
        XCTAssertEqual(PeerProcess.describe(chain), "git → ssh in iTerm")
        XCTAssertEqual(PeerProcess.requester(chain), Requester(
            programs: ["git", "ssh"], appName: "iTerm", appBundlePath: "/Applications/iTerm.app"))
    }

    func testShellParentIsSkipped() {
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"), zsh, login, iTerm]
        XCTAssertEqual(PeerProcess.describe(chain), "ssh in iTerm")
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
        XCTAssertEqual(PeerProcess.describe(chain), "git → ssh-keygen in Visual Studio Code")
        XCTAssertEqual(PeerProcess.requester(chain)?.appBundlePath, "/Applications/Visual Studio Code.app")
    }

    func testAtMostTwoProgramsAndNoApp() {
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"), P(name: "rsync", path: "/usr/bin/rsync"),
                     P(name: "backup.sh", path: ""), P(name: "tmux", path: "/opt/homebrew/bin/tmux")]
        XCTAssertEqual(PeerProcess.describe(chain), "rsync → ssh")
        XCTAssertNil(PeerProcess.requester(chain)?.appBundlePath)
    }

    func testPeerThatIsAnApp() {
        let tower = PeerProcess.requester([P(name: "Tower", path: "/Applications/Tower.app/Contents/MacOS/Tower")])
        XCTAssertEqual(tower?.description, "Tower")
        XCTAssertEqual(tower?.displayName, "Tower")
        XCTAssertNil(PeerProcess.requester([]))
    }

    func testDisplayNamePrefersTheApp() {
        let chain = [P(name: "ssh", path: "/usr/bin/ssh"), zsh, login, iTerm]
        XCTAssertEqual(PeerProcess.requester(chain)?.displayName, "iTerm")
        XCTAssertEqual(PeerProcess.requester([P(name: "ssh", path: "/usr/bin/ssh")])?.displayName, "ssh")
        // With no app, the program the user ran, not the helper it used.
        let commit = [P(name: "ssh-keygen", path: "/usr/bin/ssh-keygen"), P(name: "git", path: "/usr/bin/git")]
        XCTAssertEqual(PeerProcess.requester(commit)?.displayName, "git")
    }

    func testNamesArePromptSafe() {
        let chain = [P(name: "ssh\u{202E}\nok", path: "/tmp/x"),
                     P(name: "t", path: "/Users/x/Evil\u{200B}.app/Contents/MacOS/t")]
        XCTAssertEqual(PeerProcess.describe(chain), "ssh??ok in Evil?")
        // The path is for loading an icon, not for showing: it stays as it is.
        XCTAssertEqual(PeerProcess.requester(chain)?.appBundlePath, "/Users/x/Evil\u{200B}.app")
    }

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
