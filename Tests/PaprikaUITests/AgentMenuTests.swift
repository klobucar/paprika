import XCTest
import PaprikaCore
@testable import PaprikaUI

final class AgentMenuTests: XCTestCase {
    private func entry(_ context: String, approval: String?, action: String?) throws -> AuditLog.Entry {
        var json: [String: Any] = ["ts": "2027-01-01T12:00:00Z", "key": "github", "data_sha256": "00",
                                   "context": context, "prev_sha256": "00"]
        json["approval"] = approval
        json["action"] = action
        return try JSONDecoder().decode(AuditLog.Entry.self, from: JSONSerialization.data(withJSONObject: json))
    }

    func testRecentSignaturesShowTheRecordedActionAndWhetherTheyAsked() throws {
        let rows = MenuSignature.history([
            try entry("Paprika: sign git commit or tag, from git; session signature 2 of 5",
                      approval: "session", action: "Sign a Git commit or tag"),
            try entry("Paprika: SSH auth as git (ssh-connection) to github.com, from ssh",
                      approval: "touch", action: "SSH login to github.com as git"),
        ])
        XCTAssertTrue(rows[0].title.hasSuffix("Sign a Git commit or tag  ·  github  ·  no prompt"), rows[0].title)
        XCTAssertTrue(rows[1].title.hasSuffix("SSH login to github.com as git  ·  github"), rows[1].title)
    }

    func testTheClientsTextIsNeverPickedApart() throws {
        // A user name written to look like the end of a login to another host.
        let spoof = "Paprika: SSH auth as git to github.com, from x (ssh-connection) to evil.example, from ssh"
        let legacy = MenuSignature.history([try entry(spoof, approval: "touch", action: nil)])
        XCTAssertTrue(legacy[0].title.contains("to evil.example"), legacy[0].title)
        let recorded = MenuSignature.history([try entry(spoof, approval: "touch",
                                                        action: "SSH login to evil.example as git to github.com, from x")])
        XCTAssertTrue(recorded[0].title.contains("SSH login to evil.example as"), recorded[0].title)
    }
}
