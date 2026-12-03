import Foundation
import XCTest
@testable import PinVault

/// The hook the React Native / Flutter bridges call before their own readers
/// (``BridgeSecurityFile``): the library's strict parser for JS / Dart text and
/// its security file reader in partial mode for the native file.
final class BridgeSecurityFileTests: XCTestCase {

    // MARK: jsonProblem

    func testJsonProblemRefusesWhatThePlatformParserTolerates() {
        for (text, why) in [
            (#"{"a": 1, "a": 2}"#, "a key twice"),
            (#"{"a": 1,}"#, "a trailing comma"),
            (#"{"a": [1, 2,]}"#, "a trailing comma in a list"),
            (#"{"a": 1} // note"#, "a comment after the value"),
            (#"{/* c */ "a": 1}"#, "a comment"),
            (#"{"a": 1} {"b": 2}"#, "content after the value"),
            (#"{"a": "\x"}"#, "a bad escape"),
            (#"{"a": "\ud800"}"#, "an unpaired surrogate"),
            (#"{'a': 1}"#, "single quotes"),
            (#"{"a": 0x10}"#, "a hex number"),
            (#"[1]"#, "not an object"),
            (String(repeating: "{\"a\":", count: 10) + "1" + String(repeating: "}", count: 10), "nested too deeply"),
            ("{\"" + String(repeating: "k", count: 129) + "\": 1}", "a key longer than 128"),
            ("{\"K\u{212A}\": 1}", "a key beyond ASCII"),
        ] {
            XCTAssertNotNil(BridgeSecurityFile.jsonProblem(text, asciiOnly: false), why)
            XCTAssertNotNil(BridgeSecurityFile.jsonProblem(text, asciiOnly: true), why)
        }
    }

    func testJsonProblemTakesFreeTextValuesOnlyWithoutAsciiOnly() {
        for text in ["{\"deviceAlias\": \"Ayşe'nin telefonu\"}", #"{"deviceAlias": "çay 😀"}"#, #"{"body": "a\u0000b"}"#] {
            XCTAssertNil(BridgeSecurityFile.jsonProblem(text, asciiOnly: false), text)
            XCTAssertNotNil(BridgeSecurityFile.jsonProblem(text, asciiOnly: true), text)
        }
        XCTAssertTrue(BridgeSecurityFile.jsonProblem("{\"a\": \"\u{212A}\"}", asciiOnly: true)?.contains("ASCII") == true)
        XCTAssertNil(BridgeSecurityFile.jsonProblem(#"{"a": {"b": [1, 2.5, true, null, "x"]}}"#, asciiOnly: true))
    }

    func testJsonProblemHoldsTheSizeBound() {
        let text = "{\"a\": \"" + String(repeating: "x", count: 100) + "\"}"
        XCTAssertNil(BridgeSecurityFile.jsonProblem(text, asciiOnly: true, maxBytes: 200))
        XCTAssertTrue(BridgeSecurityFile.jsonProblem(text, asciiOnly: true, maxBytes: 50)?.contains("larger than") == true)
    }

    // MARK: fileProblem (partial mode)

    private let pin1 = "ziA0hyMDbayVXZ0g8AkkJz+wmKPZYjMAwb+GdNg5HYM="
    private let pin2 = "wJGpE3i95h7E0ylT93TyLwC1BqXuK4IfoqhmtSrq5gQ="

    private func problem(_ text: String) -> String? { BridgeSecurityFile.fileProblem(Array(text.utf8)) }

    func testPartialModeLeavesWhatTheFileMustContainToTheBridge() {
        // No url, no bootstrap pins, no signing keys, a vault entry without
        // endpoint on a block the file does not declare: all the bridge's rules.
        XCTAssertNil(problem(#"{"configApis": [{"id": "default-tls"}], "vaultFiles": [{"key": "doc", "configApi": "elsewhere"}]}"#))
        // Neither configApis nor staticPins: the bridge's rule too.
        XCTAssertNil(problem(#"{"require": {"requireUnlockedDevice": true}}"#))
        XCTAssertNil(problem("{}"))
    }

    func testPartialModeHoldsEveryValueRule() {
        for (text, part) in [
            (#"{"configApis": [{"id": "a", "url": "https://good\\@evil/"}]}"#, "configApis[0].url"),
            (#"{"configApis": [{"id": "a", "url": "http://host"}]}"#, "configApis[0].url"),
            (#"{"configApis": [{"id": "a", "maxClientCertLifetimeDays": 3650}]}"#, "maxClientCertLifetimeDays"),
            (#"{"configApis": [{"id": "a", "clientCertHosts": []}]}"#, "clientCertHosts"),
            (#"{"configApis": [{"id": "a", "wantPinsFor": ["bad host"]}]}"#, "wantPinsFor"),
            (#"{"configApis": [{"id": "a", "bootstrapPins": [{"hostname": "h.example", "sha256": ["x", "y"]}]}]}"#, "bootstrapPins"),
            (#"{"configApis": [{"id": "a"}, {"id": "a"}]}"#, "declared twice"),
            // 2.14.0: a known key now, so its value rules (not "unknown key") refuse it.
            (#"{"configApis": [{"id": "a", "configEndpoint": "/x"}]}"#, "configApis[0].configEndpoint"),
            (#"{"configApis": [{"id": "a", "vaultReportEndpoint": "x?y=1"}]}"#, "configApis[0].vaultReportEndpoint"),
            (#"{"configApis": [{"id": "a", "clientCertLabel": "host_x"}]}"#, "configApis[0].clientCertLabel"),
            (#"{"configApis": [{"id": "a"}], "staticPins": {"pins": []}}"#, "staticPins"),
            (#"{"require": {"requireCaTrust": []}}"#, "requireCaTrust"),
            (#"{"require": {"userAuthStrength": "SOMETIMES"}}"#, "userAuthStrength"),
            (#"{"ios": {"resolve": {"api.example.com": "10.0.0.1/x"}}}"#, "ios.resolve"),
            (#"{"vaultFiles": [{"key": "a/b"}]}"#, "vaultFiles[0]"),
            (#"{"vaultFiles": [{"key": "doc", "endpoint": "../x"}]}"#, "vaultFiles[0].endpoint"),
            (#"{"vaultFiles": [{"key": "doc"}, {"key": "doc"}]}"#, "declared twice"),
            (#"{"vaultFiles": [{"key": "doc", "encryption": "USER_AUTH"}]}"#, "vaultFiles[0]"),
            ("{\"configApis\": [{\"id\": \"K\u{212A}\"}]}", "ASCII"),
            (#"{"configApis": [{"id": "K"}]}"#, "ASCII"),
            ("{\"a\": 1,}", "JSON"),
            (#"{"formatVersion": 1}"#, "formatVersion"),
        ] {
            let p = problem(text)
            XCTAssertTrue(p?.contains(part) == true, "\(text): \(p ?? "accepted")")
        }
        let pinned = #"{"configApis": [{"id": "a", "url": "https://cfg.example.com:8091/api", "bootstrapPins": [{"hostname": "cfg.example.com:8091", "sha256": ["\#(pin1)", "\#(pin2)"]}]}]}"#
        XCTAssertNil(problem(pinned))
    }

    func testInvalidUtf8AndASecondByteOrderMarkAreRefused() {
        XCTAssertTrue(BridgeSecurityFile.fileProblem(Array("{\"configApis\": [{\"id\": \"".utf8) + [0xC3, 0x28] + Array("\"}]}".utf8))?
            .contains("ASCII") == true)
        let bom: [UInt8] = [0xEF, 0xBB, 0xBF]
        XCTAssertNil(BridgeSecurityFile.fileProblem(bom + Array("{}".utf8)))
        XCTAssertNotNil(BridgeSecurityFile.fileProblem(bom + bom + Array("{}".utf8)))
    }

    /// Every parity case without options or release: partial mode refuses
    /// every case the fixture refuses, except those refused for what the file
    /// must CONTAIN (the bridge's rules), and accepts every case it accepts.
    func testPartialModeAgainstTheParityFixture() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "security-file", withExtension: "json", subdirectory: "Fixtures/parity"))
        let data = try Data(contentsOf: url)
        struct Fixture: Decodable { struct Case: Decodable { let name: String; let fileText: String? }; let cases: [Case] }
        let raw = Dictionary(try JSONDecoder().decode(Fixture.self, from: data).cases.compactMap { c in c.fileText.map { (c.name, $0) } },
                             uniquingKeysWith: { a, _ in a })
        let cases = try XCTUnwrap((try JSONSerialization.jsonObject(with: data) as? [String: Any])?["cases"] as? [[String: Any]])
        let requiredness: Set<String> = [
            "url is required: with no code around the file, nothing else names where the block talks to",
            "bootstrap pins are required unless the block allows an unpinned Config API",
            "signing keys are required unless the block allows unsigned configs",
            "neither Config APIs nor static pins",
            "a vault file on a Config API the file does not declare",
            "a vault file without configApi goes to the library's default id ('default'), which this file does not declare",
            "a vault file on an optional block the app did not start",
            "an optional block that breaks a builder rule is refused even when not started",
        ]
        var mismatches: [String] = []
        var ran = 0
        for c in cases where c["options"] == nil && c["release"] == nil {
            let name = c["name"] as? String ?? "?"
            let accepted = (c["expect"] as? [String: Any])?["accepted"] as? Bool == true
            let text = try raw[name] ?? String(decoding: JSONSerialization.data(withJSONObject: XCTUnwrap(c["file"])), as: UTF8.self)
            let p = BridgeSecurityFile.fileProblem(Array(text.utf8))
            ran += 1
            if accepted && p != nil { mismatches.append("\(name): refused (\(p!))") }
            if !accepted && p == nil && !requiredness.contains(name) { mismatches.append("\(name): accepted") }
            if !accepted && p != nil && requiredness.contains(name) { mismatches.append("\(name): listed as the bridge's rule, but refused (\(p!))") }
        }
        XCTAssertGreaterThan(ran, 80)
        XCTAssertTrue(mismatches.isEmpty, mismatches.joined(separator: "\n"))
    }

    // MARK: fileDigest / read / release

    func testFileDigestIsTheSha256OfTheBytes() {
        XCTAssertEqual(BridgeSecurityFile.fileDigest(Array("pinvault".utf8)), Hashing.sha256Hex(Data("pinvault".utf8)))
        XCTAssertEqual(BridgeSecurityFile.fileDigest([]), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    }

    private func directory() throws -> URL {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("pv-bridge-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        return directory
    }

    func testReadIsNilWithoutAFileAndGivesTheBytesAsTheyAre() throws {
        let empty = try directory()
        XCTAssertNil(try BridgeSecurityFile.read(bundle: XCTUnwrap(Bundle(path: empty.path))))

        let dir = try directory()
        let bytes: [UInt8] = [0xEF, 0xBB, 0xBF] + Array("{}".utf8)
        try Data(bytes).write(to: dir.appendingPathComponent("pinvault_security.json"))
        let file = try XCTUnwrap(try BridgeSecurityFile.read(bundle: XCTUnwrap(Bundle(path: dir.path))))
        XCTAssertEqual(file.bytes, bytes, "the byte order mark is the parser's business")
        XCTAssertEqual(file.source, "pinvault_security.json (app bundle)")
    }

    func testReadRefusesALargeFileAndALocalizedCopy() throws {
        let dir = try directory()
        try Data(repeating: 0x20, count: 256 * 1024 + 1).write(to: dir.appendingPathComponent("pinvault_security.json"))
        XCTAssertThrowsError(try BridgeSecurityFile.read(bundle: XCTUnwrap(Bundle(path: dir.path)))) { error in
            XCTAssertTrue((error as? SecurityFileError)?.message.contains("larger than") == true, "\(error)")
        }

        let localized = try directory()
        let lproj = localized.appendingPathComponent("Base.lproj", isDirectory: true)
        try FileManager.default.createDirectory(at: lproj, withIntermediateDirectories: true)
        try Data("{}".utf8).write(to: lproj.appendingPathComponent("pinvault_security.json"))
        let bundle = try XCTUnwrap(Bundle(path: localized.path))
        if bundle.url(forResource: "pinvault_security", withExtension: "json") != nil {
            XCTAssertThrowsError(try BridgeSecurityFile.read(bundle: bundle)) { error in
                XCTAssertTrue((error as? SecurityFileError)?.message.contains("lproj") == true, "\(error)")
            }
        }
    }

    func testCoreReleaseBuildIsTheLibrarysDecision() {
        XCTAssertEqual(BridgeSecurityFile.coreReleaseBuild, PinVault.shared.releaseBuild.get())
        #if DEBUG
        XCTAssertFalse(BridgeSecurityFile.coreReleaseBuild)
        #endif
    }
}
