import XCTest
@testable import PaprikaCore

final class BuildVersionTests: XCTestCase {
    func testNamesTheCommitTheBuildCameFrom() {
        // "dev-0af2ed3", "dev-0af2ed3-dirty", or "dev" outside a checkout.
        let expected = #/dev(-[0-9a-f]{4,40}(-dirty)?)?/#
        XCTAssertNotNil(BuildVersion.current.wholeMatch(of: expected), BuildVersion.current)
    }
}
