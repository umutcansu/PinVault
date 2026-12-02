import Foundation
import XCTest
@testable import PinVault

/// `EnrollmentLink.parse` against the cases the Android library shares:
/// `Fixtures/parity/enrollment-link.json`.
final class EnrollmentLinkParityTests: XCTestCase {

    func testEveryCaseOfTheSharedFixture() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "enrollment-link", withExtension: "json", subdirectory: "Fixtures/parity"))
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cases = try XCTUnwrap(root["cases"] as? [[String: Any]])
        XCTAssertFalse(cases.isEmpty)
        for testCase in cases {
            let name = testCase["name"] as? String ?? "?"
            let text = try XCTUnwrap(testCase["text"] as? String, name)
            let expected = testCase["value"] as? String
            XCTAssertEqual(EnrollmentLink.parse(text)?.value, expected, name)
        }
    }

    func testTheValueNeverShowsInTheDescription() throws {
        let link = try XCTUnwrap(EnrollmentLink.parse("a1b2c3d4e5f6a7b8"))
        XCTAssertFalse("\(link)".contains("a1b2c3d4e5f6a7b8"))
    }
}
