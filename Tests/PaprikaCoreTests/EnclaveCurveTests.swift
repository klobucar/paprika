import XCTest
@testable import PaprikaCore

final class EnclaveCurveTests: XCTestCase {
    /// On a machine with a Secure Enclave, P-256 always works, so a
    /// missing curve is reported only when P-256 is fine and it isn't.
    func testMissingCurveIsReportedOnlyWhenTheEnclaveWorks() throws {
        try XCTSkipUnless(KeyManager.enclaveSupports(.p256), "no Secure Enclave here")
        XCTAssertFalse(KeyManager.enclaveLacks(.p256))
        XCTAssertEqual(KeyManager.enclaveLacks(.p384), !KeyManager.enclaveSupports(.p384))
    }

    func testCurveUnavailableMessageNamesTheCurve() {
        XCTAssertEqual(
            KeyManagerError.curveUnavailable(.p384).description,
            "this Mac's Secure Enclave can't create P-384 keys")
    }
}
