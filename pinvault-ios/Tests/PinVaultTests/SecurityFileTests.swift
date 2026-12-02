import Foundation
import XCTest
@testable import PinVault

/// `PinVaultConfig.fromSecurityFile` / `PinVault.start()`: the bundle, the
/// options and the failed start. The file's rules are `SecurityFileParityTests`.
final class SecurityFileTests: XCTestCase {

    private let file = """
        {
          "configApis": [{
            "id": "default-tls",
            "url": "https://config.example.com:8091/",
            "bootstrapPins": [{ "hostname": "config.example.com", "sha256": ["6js491FVyjNMXgvTpgowb2wKqkcpeypJ9ZG3yenXSto=", "DYlpWroRQVTPdfRJ/IED+iWC/BjHVRH3xU2QaYdaW+Q="] }],
            "signaturePublicKeys": ["MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE04VXLFV69g8w89xqPOaHxxsyaVspZIAfSL8WRNMYy0wAvVkQmrZJvLHdx3O89Y8jdHNnn92lGy5QtW1//HXZVA=="],
            "serverScope": "default-tls"
          }],
          "vaultFiles": [{ "key": "statement", "configApi": "default-tls", "endpoint": "api/v1/vault/statement", "accessPolicy": "TOKEN" }]
        }
        """

    /// A directory with `pinvault_security.json` in it, opened as a bundle.
    private func bundle(with text: String?) throws -> Bundle {
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent("pv-security-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: directory) }
        if let text { try Data(text.utf8).write(to: directory.appendingPathComponent("pinvault_security.json")) }
        return try XCTUnwrap(Bundle(path: directory.path))
    }

    func testAMissingResourceIsAnError() throws {
        XCTAssertThrowsError(try PinVaultConfig.fromSecurityFile(bundle: try bundle(with: nil))) { error in
            let e = error as? SecurityFileError
            XCTAssertEqual(e?.source, "pinvault_security.json (app bundle)")
            XCTAssertTrue(e?.message.contains("not in the app bundle") == true, "\(error)")
        }
    }

    func testTheFileIsReadFromTheBundle() throws {
        let config = try PinVaultConfig.fromSecurityFile(bundle: try bundle(with: file))
        XCTAssertEqual(config.configApiIds, ["default-tls"])
        XCTAssertEqual(config.vaultFileKeys, ["statement"])
    }

    func testAFileLargerThan256KBIsRefusedUnread() throws {
        let padded = file + String(repeating: " ", count: 256 * 1024)
        XCTAssertThrowsError(try PinVaultConfig.fromSecurityFile(bundle: try bundle(with: padded))) { error in
            XCTAssertTrue((error as? SecurityFileError)?.message.contains("larger than") == true, "\(error)")
        }
    }

    func testStartWithoutTheFileFailsAndSetsNothingUp() async throws {
        let vault = try isolatedPinVault(self)
        let result = await vault.start()
        guard case .failed(let reason, let exception) = result else { return XCTFail("\(result)") }
        XCTAssertTrue(exception is SecurityFileError, "\(String(describing: exception))")
        XCTAssertTrue(reason.contains("pinvault_security.json"), reason)
        XCTAssertFalse(vault.isInitialized)
    }

    func testStartWithARefusedFileFailsWithItsPath() async throws {
        let vault = try isolatedPinVault(self)
        let broken = file.replacingOccurrences(of: "https://config.example.com:8091/", with: "http://config.example.com:8091/")
        let result = await vault.start(options: SecurityFileOptions(), bundle: try bundle(with: broken))
        guard case .failed(let reason, let exception) = result else { return XCTFail("\(result)") }
        XCTAssertEqual((exception as? SecurityFileError)?.message.hasPrefix("configApis[0].url:"), true, reason)
        XCTAssertFalse(vault.isInitialized)
    }

    func testOptionsLandInTheConfig() throws {
        let events = Locked(0)
        let options = SecurityFileOptions(
            deviceAlias: "front desk",
            connectionListener: { _ in events.withLock { $0 += 1 } },
            environmentGuard: ClosureEnvironmentGuard { _ in true },
            maxRetryCount: 5,
            updateIntervalHours: 6,
            updateIntervalMinutes: 30,
            vaultFileStorage: ["statement": .encryptedFile],
            vaultFileAccessToken: { key in key == "statement" ? "file-token" : nil }
        )
        let config = try PinVaultConfig.fromSecurityFileText(file, source: "test", options: options)
        XCTAssertEqual(config.deviceAlias, "front desk")
        XCTAssertNotNil(config.connectionListener)
        XCTAssertNotNil(config.environmentGuard)
        XCTAssertEqual(config.maxRetryCount, 5)
        XCTAssertEqual(config.updateIntervalHours, 6)
        XCTAssertEqual(config.updateIntervalMinutes, 30)
        let vault = try XCTUnwrap(config.vaultFiles["statement"])
        XCTAssertEqual(vault.storageStrategy, .encryptedFile)
        XCTAssertEqual(vault.accessTokenProvider?(), "file-token")
    }

    func testWithoutATokenSourceATokenFileIsAskedForWithoutOne() throws {
        let config = try PinVaultConfig.fromSecurityFileText(file, source: "test")
        XCTAssertEqual(config.vaultFiles["statement"]?.accessTokenProvider?(), "")
    }

    func testOptionsCannotNameAVaultFileTheFileDoesNotDeclare() {
        let options = SecurityFileOptions(vaultFileStorage: ["elsewhere": .encryptedFile])
        XCTAssertThrowsError(try PinVaultConfig.fromSecurityFileText(file, source: "test", options: options)) { error in
            XCTAssertTrue("\(error)".contains("'elsewhere'"), "\(error)")
        }
    }

    func testAVaultFileOnAnOptionalBlockThatDoesNotStartIsRefused() {
        let optional = file.replacingOccurrences(of: "\"serverScope\": \"default-tls\"", with: "\"serverScope\": \"default-tls\", \"optional\": true")
            .replacingOccurrences(of: "\"configApis\"", with: """
                "staticPins": { "pins": [{ "hostname": "api.example.com", "sha256": ["6js491FVyjNMXgvTpgowb2wKqkcpeypJ9ZG3yenXSto=", "DYlpWroRQVTPdfRJ/IED+iWC/BjHVRH3xU2QaYdaW+Q="] }] },
                "configApis"
                """)
        XCTAssertThrowsError(try PinVaultConfig.fromSecurityFileText(optional, source: "test")) { error in
            XCTAssertTrue("\(error)".contains("vaultFiles[0].configApi"), "\(error)")
            XCTAssertTrue("\(error)".contains("includeOptional"), "\(error)")
        }
        XCTAssertNoThrow(try PinVaultConfig.fromSecurityFileText(optional, source: "test", options: .init(includeOptional: ["default-tls"])))
    }

    func testABlockRuleTheBuilderHoldsIsReportedWithTheBlocksPath() {
        let tooMany = file.replacingOccurrences(of: "\"serverScope\"", with: "\"requiredSignatures\": 2, \"serverScope\"")
        XCTAssertThrowsError(try PinVaultConfig.fromSecurityFileText(tooMany, source: "test")) { error in
            XCTAssertEqual((error as? SecurityFileError)?.message.hasPrefix("configApis[0]: "), true, "\(error)")
        }
    }

    private let relaxed = """
        { "configApis": [{ "id": "default-tls", "url": "https://config.example.com:8091/", "allowUnsigned": true, "allowUnpinnedConfigApi": true }] }
        """

    func testAFileRelaxationIsRefusedInAReleaseBuildWithoutTheCodesAcknowledgement() async throws {
        let config = try PinVaultConfig.fromSecurityFileText(relaxed, source: "test")
        let vault = try isolatedPinVault(self)
        vault.releaseBuild.set(true)
        let refusal = try XCTUnwrap(vault.releaseRefusal(config))
        XCTAssertTrue(refusal.message.contains("'default-tls': allowUnsigned() and allowUnpinnedConfigApi()"), refusal.message)
        XCTAssertTrue(refusal.message.contains("acceptFileRelaxationsInRelease"), refusal.message)
        let result = await vault.start(config: config)
        guard case .failed(let reason, _) = result else { return XCTFail("\(result)") }
        XCTAssertTrue(reason.hasPrefix("Release build refused: Config API 'default-tls'"), reason)
        XCTAssertFalse(vault.isInitialized)
    }

    func testAcceptFileRelaxationsInReleaseKeepsThemDeliberately() throws {
        let config = try PinVaultConfig.fromSecurityFileText(relaxed, source: "test", options: .init(acceptFileRelaxationsInRelease: true))
        let vault = try isolatedPinVault(self)
        vault.releaseBuild.set(true)
        XCTAssertNil(vault.releaseRefusal(config))
    }

    func testADebugBuildTakesAFileRelaxationWithoutTheAcknowledgement() throws {
        let config = try PinVaultConfig.fromSecurityFileText(relaxed, source: "test")
        XCTAssertNil(try isolatedPinVault(self).releaseRefusal(config))
    }

    func testOptionsOutOfRangeAreRefusedWithTheirName() {
        let cases: [(SecurityFileOptions, String)] = [
            (.init(maxRetryCount: 0), "options.maxRetryCount"),
            (.init(maxRetryCount: 11), "options.maxRetryCount"),
            (.init(updateIntervalHours: 0), "options.updateIntervalHours"),
            (.init(updateIntervalHours: 721), "options.updateIntervalHours"),
            (.init(updateIntervalMinutes: 14), "options.updateIntervalMinutes"),
            (.init(updateIntervalMinutes: 43_201), "options.updateIntervalMinutes"),
        ]
        for (options, path) in cases {
            XCTAssertThrowsError(try PinVaultConfig.fromSecurityFileText(file, source: "test", options: options)) { error in
                XCTAssertEqual((error as? SecurityFileError)?.message.hasPrefix("\(path): must be between"), true, "\(error)")
            }
        }
        let edges = SecurityFileOptions(maxRetryCount: 10, updateIntervalHours: 720, updateIntervalMinutes: 43_200)
        XCTAssertNoThrow(try PinVaultConfig.fromSecurityFileText(file, source: "test", options: edges))
        let low = SecurityFileOptions(maxRetryCount: 1, updateIntervalHours: 1, updateIntervalMinutes: 15)
        XCTAssertNoThrow(try PinVaultConfig.fromSecurityFileText(file, source: "test", options: low))
    }

    func testRequireIdsAreHeldToTheirFormats() {
        func refused(_ require: String, _ path: String, line: UInt = #line) {
            let text = file.replacingOccurrences(of: "\"vaultFiles\"", with: "\"require\": { \(require) }, \"vaultFiles\"")
            XCTAssertThrowsError(try PinVaultConfig.fromSecurityFileText(text, source: "test"), line: line) { error in
                XCTAssertTrue((error as? SecurityFileError)?.message.hasPrefix(path) == true, "\(error)", line: line)
            }
        }
        refused(#""expectedTeamIds": ["ABCDE1234"]"#, "require.expectedTeamIds[0]")
        refused(#""expectedTeamIds": [" ABCDE12345"]"#, "require.expectedTeamIds[0]")
        refused(#""expectedTeamIds": ["ABCDE1234É"]"#, "require.expectedTeamIds[0]")
        refused(#""expectedTeamIds": ["not a team id!"]"#, "require.expectedTeamIds[0]")
        refused(#""expectedBundleIds": ["com.example app"]"#, "require.expectedBundleIds[0]")
        refused(#""expectedBundleIds": ["com.example_app"]"#, "require.expectedBundleIds[0]")
        refused("\"expectedSignerSha256\": [\"\(String(repeating: "a", count: 63))\"]", "require.expectedSignerSha256[0]")
        let fine = file.replacingOccurrences(of: "\"vaultFiles\"", with: """
            "require": { "expectedTeamIds": ["abcde12345"], "expectedBundleIds": ["com.example.app-2"],
                         "expectedSignerSha256": ["AA:\(String(repeating: "b", count: 62))"] }, "vaultFiles"
            """)
        XCTAssertEqual(try PinVaultConfig.fromSecurityFileText(fine, source: "test").expectedTeamIds, ["ABCDE12345"])
    }

    // MARK: Strict JSON (the Android StrictJson grammar)

    private func parse(_ text: String) -> Result<SecurityFileFields, any Error> {
        Result { try SecurityFileJSON.parseObject(text, maxChars: 1 << 20) }
    }

    private func assertRefused(_ text: String, _ part: String? = nil, line: UInt = #line) {
        switch parse(text) {
        case .success: XCTFail("accepted: \(text)", line: line)
        case .failure(let error):
            XCTAssertTrue(error is SecurityFileError, "\(error)", line: line)
            if let part { XCTAssertTrue("\(error)".contains(part), "\(error)", line: line) }
        }
    }

    func testTheParserRefusesWhatJSONSerializationLetsThrough() {
        assertRefused(#"{"a": 1, "a": 2}"#, "a: given twice")
        assertRefused(#"{"o": {"k": null, "k": null}}"#, "o.k: given twice")
        assertRefused(#"{"a": [1, 2,]}"#)
        assertRefused(#"{"a": 1,}"#)
        assertRefused(#"{"a": 1} {}"#, "unexpected content after the value")
        assertRefused(#"{"a": 1} x"#)
        assertRefused(#"{"a": "\u+04c"}"#)
        assertRefused(#"{"a": "\u04c"}"#)
        assertRefused(#"{"a": "\u 04c"}"#)
        assertRefused(#"{"a": "\uD800"}"#, "unpaired surrogate")
        assertRefused(#"{"a": "\uD800"# + #"\u"# + "0041" + #""}"#, "unpaired surrogate")
        assertRefused(#"{"a": "\uDC00"}"#, "unpaired surrogate")
        assertRefused(#"{"a": "\x"}"#)
        assertRefused("{\"a\": \"tab\there\"}")
        assertRefused("{\"a\": \"line\nbreak\"}")
        assertRefused(#"{"a": 01}"#)
        assertRefused(#"{"a": 1.}"#)
        assertRefused(#"{"a": +1}"#)
        assertRefused(#"{"a": .5}"#)
        assertRefused(#"{"a": 1e}"#)
        assertRefused(#"{"a": 1e999}"#, "not a finite number")
        assertRefused(#"{"a": tru}"#)
        assertRefused(#"{"a": 'x'}"#)
        assertRefused(#"{a: 1}"#)
        assertRefused(#"{"a" 1}"#)
        assertRefused("")
        assertRefused("[]", "must be a JSON object")
        assertRefused(#""text""#, "must be a JSON object")
    }

    func testTheParserReadsWhatRFC8259Allows() throws {
        let bom = "\u{FEFF}" + #"{"a": "x"}"#
        XCTAssertEqual(try parse(bom).get().string("a"), "x")
        // Escapes spelled out (`\u` + hex), the surrogate pair joined into one scalar.
        let text = #" { "s": "\u"# + "00e9" + #"\u"# + "D83D" + #"\u"# + "DE00" + #"\/\"\\", "c": "\b\f\n\r\t", "#
            + #""i": -0, "d": 2.0, "e": 1E2, "b": false, "n": null, "big": 1e3 } "#
        let fields = try parse(text).get()
        XCTAssertEqual(try fields.string("s"), "\u{e9}\u{1F600}/\"\\")
        XCTAssertThrowsError(try fields.string("c", multiline: true)) { XCTAssertTrue("\($0)".contains("c: control characters")) }
        XCTAssertEqual(try fields.int64("i", min: -1, max: 1), 0)
        XCTAssertEqual(try fields.int64("d", min: 0, max: 10), 2)
        XCTAssertEqual(try fields.int64("e", min: 0, max: 1000), 100)
        XCTAssertEqual(try fields.bool("b"), false)
        XCTAssertNil(try fields.string("n"))
        XCTAssertThrowsError(try fields.int64("big", min: 0, max: 999))
        XCTAssertNoThrow(try fields.finish())
    }

    func testTheParserNeverCoerces() throws {
        let fields = try parse(#"{"one": "1", "flag": 1, "half": 1.5, "t": true}"#).get()
        XCTAssertThrowsError(try fields.int64("one", min: 0, max: 9)) { XCTAssertTrue("\($0)".contains("one: must be a number")) }
        XCTAssertThrowsError(try fields.bool("flag")) { XCTAssertTrue("\($0)".contains("flag: must be a boolean")) }
        XCTAssertThrowsError(try fields.int64("half", min: 0, max: 9)) { XCTAssertTrue("\($0)".contains("half: must be a whole number")) }
        XCTAssertThrowsError(try fields.int64("t", min: 0, max: 9)) { XCTAssertTrue("\($0)".contains("t: must be a number")) }
    }

    func testTheParserLimitsDepth() {
        // The root object is depth 1; nine levels are read, ten are refused (Android MAX_DEPTH + 1).
        let nine = String(repeating: #"{"a":"#, count: 8) + "{}" + String(repeating: "}", count: 8)
        XCTAssertNoThrow(try parse(nine).get())
        let ten = String(repeating: #"{"a":"#, count: 9) + "{}" + String(repeating: "}", count: 9)
        assertRefused(ten, "nested too deeply")
        let deepArrays = "{\"a\":" + String(repeating: "[", count: 100_000) + String(repeating: "]", count: 100_000) + "}"
        assertRefused(deepArrays, "nested too deeply")
    }

    func testTheParserLimitsSize() {
        XCTAssertThrowsError(try SecurityFileJSON.parseObject(#"{"a": "0123456789"}"#, maxChars: 10)) { error in
            XCTAssertTrue("\(error)".contains("larger than 10 bytes"), "\(error)")
        }
    }

    func testAnOptionalBlockThatIsNotStartedIsStillHeldToTheBlockRules() {
        let broken = file.replacingOccurrences(
            of: "\"serverScope\": \"default-tls\"",
            with: "\"serverScope\": \"default-tls\", \"optional\": true, \"proofOfPossession\": true"
        ).replacingOccurrences(of: "\"vaultFiles\": [{ \"key\": \"statement\", \"configApi\": \"default-tls\", \"endpoint\": \"api/v1/vault/statement\", \"accessPolicy\": \"TOKEN\" }]", with: """
            "staticPins": { "pins": [{ "hostname": "api.example.com", "sha256": ["6js491FVyjNMXgvTpgowb2wKqkcpeypJ9ZG3yenXSto=", "DYlpWroRQVTPdfRJ/IED+iWC/BjHVRH3xU2QaYdaW+Q="] }] }
            """)
        XCTAssertThrowsError(try PinVaultConfig.fromSecurityFileText(broken, source: "test")) { error in
            XCTAssertEqual((error as? SecurityFileError)?.message.hasPrefix("configApis[0]: "), true, "\(error)")
        }
    }

    func testBootstrapPinsAreHeldToThePinRules() {
        func refused(_ entry: String, line: UInt = #line) {
            let text = file.replacingOccurrences(
                of: #"[{ "hostname": "config.example.com", "sha256": ["6js491FVyjNMXgvTpgowb2wKqkcpeypJ9ZG3yenXSto=", "DYlpWroRQVTPdfRJ/IED+iWC/BjHVRH3xU2QaYdaW+Q="] }]"#,
                with: "[\(entry)]"
            )
            XCTAssertNotEqual(text, file, line: line)
            XCTAssertThrowsError(try PinVaultConfig.fromSecurityFileText(text, source: "test"), line: line) { error in
                XCTAssertEqual((error as? SecurityFileError)?.message.hasPrefix("configApis[0].bootstrapPins"), true, "\(error)", line: line)
            }
        }
        let a = "6js491FVyjNMXgvTpgowb2wKqkcpeypJ9ZG3yenXSto=", b = "DYlpWroRQVTPdfRJ/IED+iWC/BjHVRH3xU2QaYdaW+Q="
        refused(#"{ "hostname": "*.com", "sha256": ["\#(a)", "\#(b)"] }"#)
        refused(#"{ "hostname": "https://config.example.com", "sha256": ["\#(a)", "\#(b)"] }"#)
        refused(#"{ "hostname": "config.example.com:0", "sha256": ["\#(a)", "\#(b)"] }"#)
        refused(#"{ "hostname": "config.example.com", "sha256": ["\#(a)", "\#(a)"] }"#)
        refused(#"{ "hostname": "config.example.com", "sha256": ["\#(a)", "c2hvcnQ="] }"#)
        refused(#"{ "hostname": "config.example.com", "sha256": ["\#(a)", "\#(b)"] }, { "hostname": "CONFIG.example.com", "sha256": ["\#(a)", "\#(b)"] }"#)
    }

    func testCodeModeWarnsOnceInADebugBuildWhenTheBundleHasTheFile() throws {
        let vault = try isolatedPinVault(self)
        XCTAssertFalse(vault.warnIfSecurityFileIgnored(bundle: try bundle(with: nil)))
        let withFile = try bundle(with: file)
        vault.releaseBuild.set(true)
        XCTAssertFalse(vault.warnIfSecurityFileIgnored(bundle: withFile), "release builds stay silent")
        vault.releaseBuild.set(false)
        XCTAssertTrue(vault.warnIfSecurityFileIgnored(bundle: withFile))
        XCTAssertFalse(vault.warnIfSecurityFileIgnored(bundle: withFile), "once per process")
    }
}
