import XCTest
import PaprikaCore
@testable import PaprikaUI

final class AgentMenuTests: XCTestCase {
    private func entry(_ context: String, approval: String?) throws -> AuditLog.Entry {
        var json: [String: Any] = ["ts": "2027-01-01T12:00:00Z", "key": "github", "data_sha256": "00",
                                   "context": context, "prev_sha256": "00"]
        json["approval"] = approval
        return try JSONDecoder().decode(AuditLog.Entry.self, from: JSONSerialization.data(withJSONObject: json))
    }

    func testRecentSignaturesSayWhatAndWhetherTheyAsked() throws {
        let rows = MenuSignature.history([
            try entry("Paprika: sign git commit or tag, from git in iTerm; session signature 2 of 5", approval: "session"),
            try entry("Paprika: SSH auth as git (ssh-connection) to github.com, from ssh", approval: "touch"),
        ])
        XCTAssertTrue(rows[0].title.hasSuffix("Git signing  ·  github  ·  no prompt"), rows[0].title)
        XCTAssertTrue(rows[1].title.hasSuffix("SSH login as git to github.com  ·  github"), rows[1].title)
    }
}
