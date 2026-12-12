import Foundation
import XCTest
@testable import PinVault

/// The freshness and version decisions of config intake, from ONE file:
/// `Fixtures/parity/config-intake.json`. The Android library
/// (`ssl/ConfigIntakeParityTest`) reads the same file. A bound one platform
/// moved and the other did not is a signed config one fleet accepts and the
/// other refuses.
final class ConfigIntakeParityTests: XCTestCase {

    private func vectors(_ section: String) throws -> [[String: Any]] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "config-intake", withExtension: "json", subdirectory: "Fixtures/parity"))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        return try XCTUnwrap(json[section] as? [[String: Any]])
    }

    private func int64(_ v: [String: Any], _ key: String) throws -> Int64 {
        try XCTUnwrap((v[key] as? NSNumber)?.int64Value, key)
    }

    func testAConfigsTimesAreAcceptedAndRefusedAsTheSharedVectorsSay() throws {
        let cases = try vectors("window")
        XCTAssertGreaterThanOrEqual(cases.count, 19)
        var mismatches: [String] = []
        for v in cases {
            let expiryNow = try int64(v, "expiryNow")
            let actual = ConfigIntakeRules.windowProblem(
                issuedAt: try int64(v, "issuedAt"), expiresAt: try int64(v, "expiresAt"),
                signed: try XCTUnwrap(v["signed"] as? Bool), now: try int64(v, "now")
            ) { expiryNow }?.rawValue
            let expected = v["problem"] as? String
            if actual != expected { mismatches.append("\(v["name"] ?? ""): expected \(expected ?? "nil"), got \(actual ?? "nil")") }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from config-intake.json:\n" + mismatches.joined(separator: "\n"))
    }

    func testAHostsVersionIsAcceptedAndRefusedAsTheSharedVectorsSay() throws {
        let cases = try vectors("versions")
        XCTAssertGreaterThanOrEqual(cases.count, 12)
        var mismatches: [String] = []
        for v in cases {
            let watermark = (v["watermark"] as? NSNumber)?.intValue
            let version = try XCTUnwrap((v["version"] as? NSNumber)?.intValue)
            let actual = ConfigIntakeRules.versionProblem(watermark: watermark, version: version)?.rawValue
            let expected = v["problem"] as? String
            if actual != expected { mismatches.append("\(v["name"] ?? ""): expected \(expected ?? "nil"), got \(actual ?? "nil")") }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from config-intake.json:\n" + mismatches.joined(separator: "\n"))
    }

    func testTheClockThatJudgesExpiryIsNotAskedWhenTheTimesAreAlreadyRefused() {
        var asked = false
        let problem = ConfigIntakeRules.windowProblem(issuedAt: 0, expiresAt: 0, signed: true, now: 1) { asked = true; return 1 }
        XCTAssertEqual(problem, .missingTimes)
        XCTAssertFalse(asked, "it reads the store")
    }

    /// The order before the rules were split out of the updater: once the
    /// first two pass, the expiry clock is asked even for a config without
    /// expiresAt (an unsigned one), so a store that cannot be read stops the intake.
    func testTheClockThatJudgesExpiryIsAskedForEveryConfigThatPassesTheFirstTwo() {
        struct Unreadable: Error {}
        XCTAssertThrowsError(try ConfigIntakeRules.windowProblem(issuedAt: 0, expiresAt: 0, signed: false, now: 1) { throw Unreadable() }) {
            XCTAssertTrue($0 is Unreadable, "\($0)")
        }
        XCTAssertThrowsError(try ConfigIntakeRules.windowProblem(issuedAt: 1, expiresAt: 0, signed: false, now: 1) { throw Unreadable() })
        var asked = false
        let ahead = ConfigIntakeRules.windowProblem(issuedAt: 10 * ConfigIntakeRules.maxClockSkewMs, expiresAt: 0, signed: false, now: 1) {
            asked = true
            return 1
        }
        XCTAssertEqual(ahead, .issuedAhead)
        XCTAssertFalse(asked)
    }

    func testServerNumbersAtTheEdgeOfInt64DoNotTrap() {
        XCTAssertEqual(ConfigIntakeRules.windowProblem(issuedAt: 1, expiresAt: .max, signed: true, now: .max - 1) { 0 }, .windowTooLong)
        XCTAssertEqual(ConfigIntakeRules.windowProblem(issuedAt: .min, expiresAt: .max, signed: false, now: 0) { 0 }, .expiresTooFar)
        XCTAssertEqual(ConfigIntakeRules.versionProblem(watermark: .min, version: .max), .jump)
    }

    func testASigningKeySetsVersionIsAcceptedAndRefusedAsTheSharedVectorsSay() throws {
        let cases = try vectors("keySets")
        XCTAssertGreaterThanOrEqual(cases.count, 10)
        var mismatches: [String] = []
        for v in cases {
            let current = try XCTUnwrap((v["current"] as? NSNumber)?.intValue)
            let version = try XCTUnwrap((v["version"] as? NSNumber)?.intValue)
            let actual = ConfigIntakeRules.keySetVersionProblem(current: current, version: version)?.rawValue
            let expected = v["problem"] as? String
            if actual != expected { mismatches.append("\(v["name"] ?? ""): expected \(expected ?? "nil"), got \(actual ?? "nil")") }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from config-intake.json keySets:\n" + mismatches.joined(separator: "\n"))
    }
}
