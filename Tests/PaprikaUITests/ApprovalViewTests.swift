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

    func testRevokedOrUnreadHostsAreCalledOut() {
        let good = SignDestination.Host(names: ["example"], known: true, fingerprint: "SHA256:a", keyType: "Ed25519")
        let revoked = SignDestination.Host(names: ["old"], known: true, fingerprint: "SHA256:b", keyType: "Ed25519",
                                           revoked: true)
        let partial = SignDestination.Host(names: [], known: false, fingerprint: "SHA256:c", keyType: "Ed25519",
                                           lookupIncomplete: true)
        XCTAssertNil(ApprovalView.warning(for: [good]))
        XCTAssertEqual(ApprovalView.warning(for: [good, revoked, partial]), "known_hosts revokes a host key on this route")
        XCTAssertEqual(ApprovalView.warning(for: [partial]), "Paprika couldn't read all of known_hosts")
    }
}
