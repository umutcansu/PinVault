import Foundation
import XCTest
@testable import PinVault

/// The class the library gives a public key, from ONE file:
/// `Fixtures/parity/spki-classes.json`. The Android library
/// (`crypto/SpkiClassesParityTest`) and the server (`SpkiClassesParityTest`)
/// read the same file. A key one platform verifies with and another skips or
/// refuses is a signing-key set that works on one fleet only.
final class SpkiClassesParityTests: XCTestCase {

    private func fixture() throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "spki-classes", withExtension: "json", subdirectory: "Fixtures/parity"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func cases() throws -> [[String: Any]] {
        try XCTUnwrap(try fixture()["cases"] as? [[String: Any]])
    }

    func testKeysAreClassedAsTheSharedCasesSay() throws {
        let all = try cases()
        XCTAssertGreaterThanOrEqual(all.count, 75)
        var mismatches: [String] = []
        for c in all {
            let expected = try XCTUnwrap(c["class"] as? String)
            let actual = SpkiKeys.read(try XCTUnwrap(c["text"] as? String)).keyClass.rawValue
            if actual != expected { mismatches.append("\(c["name"] ?? ""): expected \(expected), got \(actual)") }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from spki-classes.json:\n" + mismatches.joined(separator: "\n"))
    }

    func testEverySpellingOfAKeyHasOneTextFormAndAMalformedKeyHasNone() throws {
        for c in try cases() {
            let read = SpkiKeys.read(try XCTUnwrap(c["text"] as? String))
            XCTAssertEqual(read.canonical, c["canonical"] as? String, "\(c["name"] ?? "")")
            XCTAssertEqual(read.point != nil, read.keyClass.isSigningKey, "\(c["name"] ?? "")")
        }
    }

    func testTheOneTextFormReadsBackAsItself() throws {
        for canonical in Set(try cases().compactMap { $0["canonical"] as? String }) {
            XCTAssertEqual(SpkiKeys.read(canonical).canonical, canonical)
        }
    }

    /// The Kotlin readers check these primes against the JDK's curve parameters; this ties the Swift constants to the same file.
    func testTheFieldPrimesAreTheSharedOnes() throws {
        let shared = try XCTUnwrap(try fixture()["fieldPrimes"] as? [String: String])
        XCTAssertEqual(shared.count, 3)
        XCTAssertEqual(SpkiKeys.fieldPrimes.mapValues { $0.map { String(format: "%02X", $0) }.joined() }, shared)
    }
}
