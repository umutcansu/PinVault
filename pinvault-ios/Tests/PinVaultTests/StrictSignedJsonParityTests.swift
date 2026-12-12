import Foundation
import XCTest
@testable import PinVault

/// The structural rule for signed JSON (``SignedJson``), from ONE file:
/// `Fixtures/parity/strict-signed-json.json`, which the Android library and the
/// server read too. Review 2026-12-12, F1: one signed text, read differently by
/// two parsers, was two different sets.
final class StrictSignedJsonParityTests: XCTestCase {

    func testSignedJsonIsAcceptedAndRefusedAsTheSharedCasesSay() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "strict-signed-json", withExtension: "json", subdirectory: "Fixtures/parity"))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cases = try XCTUnwrap(json["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 50)
        var mismatches: [String] = []
        for c in cases {
            let bytes: [UInt8]
            if let b64 = c["base64"] as? String {
                bytes = Array(try XCTUnwrap(Data(base64Encoded: b64)))
            } else if let total = (c["padTo"] as? NSNumber)?.intValue, let pad = c["padChar"] as? String {
                let frame = Array(#"{"a":""}"#.utf8).count
                let built = #"{"a":""# + String(repeating: pad, count: (total - frame) / Array(pad.utf8).count) + #""}"#
                bytes = Array(built.utf8)
                XCTAssertEqual(bytes.count, total)
            } else {
                bytes = Array(try XCTUnwrap(c["text"] as? String).utf8)
            }
            let ok = try XCTUnwrap(c["ok"] as? Bool)
            let problem = SignedJson.problem(bytes: bytes)
            if (problem == nil) != ok {
                mismatches.append("\(c["name"] ?? ""): expected \(ok ? "accepted" : "refused"), got \(problem ?? "accepted")")
            }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from strict-signed-json.json:\n" + mismatches.joined(separator: "\n"))
    }
}
