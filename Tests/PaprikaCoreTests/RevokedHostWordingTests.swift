import XCTest
@testable import PaprikaCore

final class RevokedHostWordingTests: XCTestCase {
    private let revoked = SignDestination.Host(names: ["github.com"], known: true, fingerprint: "SHA256:old",
                                               keyType: "Ed25519", revoked: true)

    func testARevokedKeyIsNeverShownByNameAlone() {
        XCTAssertEqual(revoked.displayName, "revoked key SHA256:old")
        let hop = SignDestination(isLogin: false, host: nil, forwardedThrough: [revoked])
        XCTAssertEqual(hop.reasonSuffix, ", forwarded via revoked key SHA256:old")
        XCTAssertEqual(SignDestination(host: revoked).reasonSuffix, " to revoked key SHA256:old")
    }

    func testTheWarningComesBeforeTheUserName() {
        let user = String(repeating: "x", count: 64)
        let action = SignPurpose(dataToSign: loginPayload(user: user)).action(to: revoked)
        XCTAssertTrue(action.hasPrefix("SSH login to a host with a revoked key, as "), action)
    }
}
