import Darwin
import Security
import XCTest
@testable import PaprikaCore

final class SessionPolicyTests: XCTestCase {
    private let limit = SessionAllowance(minutes: 5, signatures: 4)

    /// Exercise the real serializer, validation and writer lock without
    /// touching the user's keychain.
    private func store(in dir: URL) -> SessionPolicyStore {
        SessionPolicyStore(directory: dir, readData: { key in
            let file = dir.appendingPathComponent(key)
            guard FileManager.default.fileExists(atPath: file.path) else { return nil }
            return try Data(contentsOf: file)
        }, writeData: { key, data in
            let file = dir.appendingPathComponent(key)
            if let data { try data.write(to: file, options: .atomic) }
            else if FileManager.default.fileExists(atPath: file.path) {
                try FileManager.default.removeItem(at: file)
            }
        })
    }

    func testPolicyRoundTripPreservesIndependentRevisions() throws {
        let dir = try scratchDirectory()
        let writer = store(in: dir), reader = store(in: dir)
        XCTAssertNil(try reader.load("key"))
        try writer.update("key", git: .allow(limit), ssh: .allow(limit))
        let original = try XCTUnwrap(reader.load("key"))
        XCTAssertEqual(original.git?.allowance, limit)
        XCTAssertNil(try reader.load("different"))
        try writer.update("key", git: .off, ssh: .keep)
        XCTAssertNil(try reader.load("key")?.git)
        try writer.update("key", git: .allow(limit), ssh: .keep)
        let next = try XCTUnwrap(reader.load("key"))
        XCTAssertNotEqual(next.git?.revision, original.git?.revision)
        XCTAssertEqual(next.ssh, original.ssh)
        try writer.update("key", git: .off, ssh: .off)
        XCTAssertNil(try reader.load("key"))
    }

    func testConcurrentWritersCannotRestoreRevokedSettings() throws {
        let dir = try scratchDirectory()
        let a = store(in: dir), b = store(in: dir)
        try a.update("key", git: .allow(limit), ssh: .allow(limit))
        // Verify the lock covers both ends of the read/modify/write.
        func assertLocked() {
            let fd = open(dir.appendingPathComponent("session-policy.lock").path,
                          O_RDWR | O_EXLOCK | O_NONBLOCK)
            let error = errno
            if fd >= 0 { close(fd) }
            XCTAssertEqual(fd, -1)
            XCTAssertEqual(error, EWOULDBLOCK)
        }
        let checked = SessionPolicyStore(directory: dir, readData: { key in
            assertLocked()
            return try a.readData(key)
        }, writeData: { key, data in
            assertLocked()
            try a.writeData(key, data)
        })
        DispatchQueue.concurrentPerform(iterations: 2) { i in
            do {
                if i == 0 { try checked.update("key", git: .off, ssh: .keep) }
                else { try b.update("key", git: .keep, ssh: .off) }
            } catch { XCTFail("Concurrent update failed: \(error)") }
        }
        XCTAssertNil(try a.load("key"))
    }

    func testInvalidRecordsFailClosedAndCanBeRemoved() throws {
        let dir = try scratchDirectory()
        let store = store(in: dir)
        for data in [Data("broken".utf8), try JSONEncoder().encode(gitPolicy(31, 5)),
                     try JSONEncoder().encode(gitPolicy(5, 101))] {
            try data.write(to: dir.appendingPathComponent("key"))
            XCTAssertNil(store.read("key"))
            XCTAssertThrowsError(try store.load("key"))
            XCTAssertThrowsError(try store.update("key", git: .keep, ssh: .allow(limit)))
            try store.update("key", git: .off, ssh: .off)
            XCTAssertNil(try store.load("key"))
        }
    }

    func testOnlyNonDebuggableSignedBuildsCanHoldApprovals() {
        func permitted(_ entitlements: [String: Any]) -> Bool {
            CodeSignatureCheck.permitsSessions(in: [
                kSecCodeInfoTeamIdentifier as String: "TEAM",
                kSecCodeInfoEntitlementsDict as String: entitlements
            ])
        }
        let flag = "com.apple.security.get-task-allow"
        XCTAssertTrue(permitted([:]))
        XCTAssertTrue(permitted([flag: false]))
        XCTAssertFalse(permitted([flag: true]))
        XCTAssertNil(CodeSignatureCheck.settingsNote(permitted: permitted([:])))
        XCTAssertEqual(CodeSignatureCheck.settingsNote(permitted: permitted([flag: true])),
                       "This build cannot use timed approvals. The limits below are saved settings only.")
        XCTAssertFalse(permitted([flag: "unexpected"]))
        XCTAssertFalse(CodeSignatureCheck.permitsSessions(in: nil))
        XCTAssertFalse(CodeSignatureCheck.permitsSessions(in: [kSecCodeInfoTeamIdentifier as String: "TEAM"]))
        XCTAssertFalse(CodeSignatureCheck.permitsSessions(in: [kSecCodeInfoEntitlementsDict as String: [:]]))
    }
}
