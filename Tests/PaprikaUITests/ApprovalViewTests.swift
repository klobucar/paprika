import XCTest
import PaprikaCore
@testable import PaprikaUI

final class ApprovalViewTests: XCTestCase {
    func testSessionCountsOnlyTheSignaturesThatWontAsk() {
        XCTAssertEqual(ApprovalView.describe(.init(minutes: 2, signatures: 2)),
                       "Don't ask again for the next signature (2 min)")
        XCTAssertEqual(ApprovalView.describe(.init(minutes: 5, signatures: 5)),
                       "Don't ask again for the next 4 signatures (5 min)")
        XCTAssertEqual(ApprovalView.describe(.init(minutes: 2, signatures: 2), short: true), "1 signature · 2 min")
        XCTAssertEqual(ApprovalView.describe(.init(minutes: 15, signatures: 15), short: true), "14 signatures · 15 min")
    }

    func testHeadlineReadsAsASentence() {
        XCTAssertEqual(ApprovalView.wants("Sign a Git commit or tag"), "wants to sign a Git commit or tag")
        XCTAssertEqual(ApprovalView.wants("SSH login to github.com as git"), "wants an SSH login to github.com as git")
        XCTAssertEqual(ApprovalView.wants("Something else"), "wants to: Something else")
    }
}
