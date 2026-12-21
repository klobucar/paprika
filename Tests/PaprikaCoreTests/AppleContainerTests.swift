import XCTest
@testable import PaprikaCore

final class AppleContainerTests: XCTestCase {
    private let home = URL(fileURLWithPath: "/private/tmp")
        .appendingPathComponent(UUID().uuidString).path
    private var root: String { home + "/Library/Application Support/com.apple.container/containers/mima-dev" }
    private var args: [String] { ["container-runtime-linux", "start", "--root", root, "--uuid", "mima-dev"] }
    private var config: URL { URL(fileURLWithPath: root + "/config.json") }

    override func setUpWithError() throws {
        try FileManager.default.createDirectory(atPath: root, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try FileManager.default.removeItem(atPath: home)
    }

    private func write(id: String = "mima-dev", ssh: Bool = true, mounts: [String] = []) throws {
        let data = try JSONSerialization.data(withJSONObject: [
            "id": id, "ssh": ssh, "image": ["reference": "docker.io/library/debian:bookworm-slim"],
            "mounts": mounts.map { ["type": ["virtiofs": [:]], "source": $0, "destination": "/workspace"] as [String: Any] }
        ])
        try data.write(to: config)
    }

    func testApprovalRetainsRuntimeAndKeepsPathsOutOfReason() throws {
        try write(mounts: [home + "/src/mima"])
        var requester = Requester(programs: ["container-runtime-linux"])
        requester.unverifiedContainer = try XCTUnwrap(AppleContainer.resolve(args, home: home))
        XCTAssertEqual(requester.displayName, "container-runtime-linux")
        XCTAssertEqual(requester.description, "container-runtime-linux")
        XCTAssertEqual(requester.unverifiedContainer, AppleContainer(id: "mima-dev", image: "debian:bookworm-slim",
                                                          workspace: "~/src/mima"))
    }

    func testUnverifiedDetailsCannotReplaceAppOrProgramChain() throws {
        try write()
        let programs = ["launcher", "container-runtime-linux"]
        let icon = AppIcon.systemApp(path: "/System/Applications/Utilities/Terminal.app")
        var requester = Requester(programs: programs, appName: "Terminal", appIcon: icon)
        requester.unverifiedContainer = try XCTUnwrap(AppleContainer.resolve(args, home: home))
        XCTAssertEqual(requester.displayName, "Terminal")
        XCTAssertEqual(requester.appIcon, icon)
        XCTAssertEqual(requester.programs, programs)
        XCTAssertEqual(requester.description, "launcher → container-runtime-linux in Terminal")
    }

    func testOnlyShowUnambiguousPromptSafeWorkspace() throws {
        try write(mounts: ["/tmp/a\n\u{202e}b"])
        XCTAssertEqual(AppleContainer.resolve(args, home: home)?.workspace, "/tmp/a??b")
        try write(mounts: ["/tmp/a", "/tmp/b"])
        XCTAssertNil(try XCTUnwrap(AppleContainer.resolve(args, home: home)).workspace)
    }

    func testMissingMismatchedOrUnforwardedConfigFallsBack() throws {
        XCTAssertNil(AppleContainer.resolve(args, home: home))
        try write(id: "other")
        XCTAssertNil(AppleContainer.resolve(args, home: home))
        try write(ssh: false)
        XCTAssertNil(AppleContainer.resolve(args, home: home))
        try write()
        var wrongRoot = args
        wrongRoot[3] += "/."
        XCTAssertNil(AppleContainer.resolve(wrongRoot, home: home))
        let target = config.appendingPathExtension("real")
        try FileManager.default.moveItem(at: config, to: target)
        try FileManager.default.createSymbolicLink(at: config, withDestinationURL: target)
        XCTAssertNil(AppleContainer.resolve(args, home: home))
    }
}
