import Foundation
import XCTest
@testable import PinVault

/// The library's signature check against ONE file:
/// `Fixtures/parity/signature-vectors.json`. The Android library
/// (`crypto/SignatureVectorsParityTest`, `SignatureVectorsDeviceTest`) and the
/// server (`SignatureVectorsParityTest`) read the same file. A signature one
/// platform verifies and another refuses is a config one fleet takes and the
/// other does not.
final class SignatureVectorsParityTests: XCTestCase {

    private func vectors() throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "signature-vectors", withExtension: "json", subdirectory: "Fixtures/parity"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    private func keys() throws -> [[String: Any]] {
        try XCTUnwrap(try vectors()["keys"] as? [[String: Any]])
    }

    func testAKeyIsASigningKeyExactlyWhenTheSharedVectorsSaySo() throws {
        let all = try keys()
        XCTAssertGreaterThanOrEqual(all.count, 10)
        var mismatches: [String] = []
        for k in all {
            let expected = try XCTUnwrap(k["signingKey"] as? Bool)
            let actual = ConfigSignatureVerifier.canonicalKey(try XCTUnwrap(k["spki"] as? String)) != nil
            if actual != expected { mismatches.append("\(k["id"] ?? ""): expected signingKey=\(expected), got \(actual)") }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from signature-vectors.json:\n" + mismatches.joined(separator: "\n"))
    }

    func testNothingVerifiesUnderAKeyThatIsNotASigningKey() throws {
        let message = try XCTUnwrap(try vectors()["message"] as? String)
        let verified = try keys().filter { $0["signingKey"] as? Bool == false }.filter { k in
            guard let signature = k["signature"] as? String, let spki = k["spki"] as? String else { return false }
            return ConfigSignatureVerifier.verifyQuietly(payload: message, signature: signature, publicKeyBase64: spki)
        }.compactMap { $0["id"] as? String }
        XCTAssertTrue(verified.isEmpty, "keys that are not signing keys and still verify: \(verified)")
    }

    func testSignaturesVerifyAndFailAsTheSharedVectorsSay() throws {
        let all = try vectors()
        let message = try XCTUnwrap(all["message"] as? String)
        let byId = Dictionary(uniqueKeysWithValues: try keys().compactMap { key -> (String, String)? in
            guard let id = key["id"] as? String, let spki = key["spki"] as? String else { return nil }
            return (id, spki)
        })
        let cases = try XCTUnwrap(all["signatures"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 25)
        var mismatches: [String] = []
        for v in cases {
            let expected = try XCTUnwrap(v["verifies"] as? Bool)
            let key = try XCTUnwrap(byId[try XCTUnwrap(v["key"] as? String)])
            let actual = ConfigSignatureVerifier.verifyQuietly(
                payload: message, signature: try XCTUnwrap(v["signature"] as? String), publicKeyBase64: key)
            if actual != expected { mismatches.append("\(v["name"] ?? ""): expected verifies=\(expected), got \(actual)") }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from signature-vectors.json:\n" + mismatches.joined(separator: "\n"))
    }
}
