import XCTest
import PinVault
@testable import PinVaultFlutterCore

/// 2.14.0: a relaxation the native security file states (`allowUnsigned`,
/// `allowUnpinnedConfigApi`, `allowServerGeneratedKey`) counts in a release build
/// only with the app's Info.plist acknowledgement (`PinVaultAcceptFileRelaxations`).
/// The shared cases live in `parity/bridge-relaxations.json`, run by all four bridges.
final class FileRelaxationsTests: XCTestCase {
    let key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEktplZyI6Mtuhuih3wbgVRAWKarJhn8pm3YaUa4QxaBHfwEbuSrXOpoMG6PjwYcwjpfmArLr1fk1Rsn9H6lh6EQ=="
    let pinA = "x4qg2Ca8dUOIfMYEGlR50p4ygjFpJb7emumz/ppRMSI="
    let pinB = "609TJ66QBh0UWFLa4K85gbE/n8A3FGbboV5YlwWP3G8="
    let tokens = VaultTokenStore()

    func parse(_ json: String, native: NativeSecurity?, release: Bool, noFileAllowed: Bool = false,
               acknowledged: Any?) throws -> ParsedConfig {
        try ConfigParser.parse(json, tokens: tokens, guardFactory: { _ in ClosureEnvironmentGuard { _ in true } },
                               listener: nil, native: native, release: release,
                               acceptedRelaxations: acknowledged,
                               noFileAllowed: noFileAllowed)
    }

    func message(_ body: () throws -> Any) -> String? {
        do { _ = try body(); return nil } catch {
            return (error as? BridgeInputError)?.message ?? (error as? PinVaultError)?.message ?? "\(error)"
        }
    }

    // MARK: the Info.plist values are read unlocalized

    /// `object(forInfoDictionaryKey:)` prefers a value from `InfoPlist.strings`, so the
    /// acknowledgement (and the no-file opt-out) could depend on the device's language. Both are
    /// read from the bundle's unlocalized Info.plist.
    func testTheInfoPlistValuesAreReadUnlocalized() throws {
        let root = FileManager.default.temporaryDirectory.appendingPathComponent("pv-plist-\(UUID().uuidString).bundle")
        defer { try? FileManager.default.removeItem(at: root) }
        let contents = root.appendingPathComponent("Contents")
        let lproj = contents.appendingPathComponent("Resources/en.lproj")
        try FileManager.default.createDirectory(at: lproj, withIntermediateDirectories: true)
        let info: [String: Any] = [
            "CFBundleIdentifier": "test.pinvault.plist",
            "CFBundleDevelopmentRegion": "en",
            "CFBundlePackageType": "BNDL",
            FileRelaxations.infoKey: "a:allowUnsigned",
            NativeSecurity.noFileInfoKey: true,
        ]
        try PropertyListSerialization.data(fromPropertyList: info, format: .xml, options: 0)
            .write(to: contents.appendingPathComponent("Info.plist"))
        try "\"\(FileRelaxations.infoKey)\" = \"b:allowUnpinnedConfigApi\";\n\"\(NativeSecurity.noFileInfoKey)\" = \"NO\";\n"
            .write(to: lproj.appendingPathComponent("InfoPlist.strings"), atomically: true, encoding: .utf8)
        let bundle = try XCTUnwrap(Bundle(url: root))

        XCTAssertEqual(FileRelaxations.raw(bundle) as? String, "a:allowUnsigned")
        XCTAssertEqual(FileRelaxations.entries(FileRelaxations.raw(bundle)), ["a:allowUnsigned"])
        XCTAssertTrue(NativeSecurity.noFileAllowed(bundle))
    }

    // MARK: the shared cases

    func testTheSharedCases() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pinvault-ios/Tests/PinVaultTests/Fixtures/parity/bridge-relaxations.json")
        let data = try Data(contentsOf: url)
        let cases = try XCTUnwrap((try JSONSerialization.jsonObject(with: data) as? [String: Any])?["cases"] as? [[String: Any]])
        XCTAssertGreaterThan(cases.count, 20)
        for c in cases {
            let name = c["name"] as? String ?? "?"
            let expect = try XCTUnwrap(c["expect"] as? [String: Any], name)
            let release = try XCTUnwrap(c["release"] as? Bool, name)
            let noFileAllowed = c["noFileAllowed"] as? Bool == true
            var native: NativeSecurity?
            if let file = c["file"], !(file is NSNull) {
                let text = String(decoding: try JSONSerialization.data(withJSONObject: file), as: UTF8.self)
                native = try NativeSecurity.parse(text, source: "pinvault_security.json")
            }
            // JSON null = not declared; a JSON number or boolean stands for a non-string plist value.
            let acknowledged: Any? = c["acknowledged"] is NSNull ? nil : c["acknowledged"]
            let verdict = FileRelaxations.judge(native: native, raw: acknowledged, release: release)
            let problems = verdict.problems
            XCTAssertEqual(problems, FileRelaxations.problems(native: native, raw: acknowledged), name)
            // Through the real parse with an empty config: the verdict comes before anything the config says.
            let outcome = message { try self.parse("{}", native: native, release: release, noFileAllowed: noFileAllowed, acknowledged: acknowledged) }
            let refusedHere = outcome.map { BridgeText.hasPrefix($0, FileRelaxations.refusalPrefix) } ?? false
            if release {
                let refused = try XCTUnwrap(expect["refused"] as? Bool, name)
                XCTAssertEqual(refusedHere, refused, "\(name): \(outcome ?? "accepted")")
                XCTAssertEqual(!problems.isEmpty, refused, "\(name): \(problems)")
                XCTAssertEqual(verdict.refusal, refused ? outcome : nil, name)
                XCTAssertNil(verdict.debugWarning, name)
                for part in expect["errorContains"] as? [String] ?? [] {
                    let wanted = part.replacingOccurrences(of: "ACCEPT_FILE_RELAXATIONS", with: FileRelaxations.infoKey)
                    XCTAssertTrue(BridgeText.contains(outcome ?? "", wanted), "\(name): '\(outcome ?? "")' lacks '\(wanted)'")
                }
            } else {
                XCTAssertFalse(refusedHere, "\(name): a debug build refuses nothing (\(outcome ?? ""))")
                let wanted = expect["debugWarningContains"] as? [String] ?? []
                XCTAssertNil(verdict.refusal, name)
                let warning = verdict.debugWarning
                XCTAssertEqual(warning == nil, wanted.isEmpty, "\(name): \(warning ?? "no warning")")
                for part in wanted { XCTAssertTrue(BridgeText.contains(warning ?? "", part), "\(name): '\(warning ?? "")' lacks '\(part)'") }
            }
        }
    }

    // MARK: through ConfigParser.parse with a JS config

    lazy var relaxedFile = try! NativeSecurity.parse("""
        {"configApis":[{"id":"default","url":"https://h.example:8081/","allowUnsigned":true,"allowServerGeneratedKey":true,
          "bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}]}]}
        """, source: "pinvault_security.json")
    let config = #"{"configApis":[{"id":"default","url":"https://h.example:8081/"}]}"#

    func testAReleaseStartWithAnUnacknowledgedRelaxationIsRefusedWithTheLineToAdd() {
        let refusal = message { try self.parse(self.config, native: self.relaxedFile, release: true, acknowledged: ["default:allowUnsigned"]) }
        XCTAssertNotNil(refusal)
        let text = refusal ?? ""
        XCTAssertTrue(text.hasPrefix("config: the native security file's relaxations and the app's native acknowledgement "
            + "(Info.plist PinVaultAcceptFileRelaxations) do not agree: "), text)
        XCTAssertTrue(text.contains("allowServerGeneratedKey on Config API 'default'"), text)
        // The line names every entry the file needs, not only the missing one.
        XCTAssertTrue(text.contains("<key>PinVaultAcceptFileRelaxations</key><array><string>default:allowUnsigned</string>"
            + "<string>default:allowServerGeneratedKey</string></array>"), text)
    }

    func testAnAcknowledgedReleaseStartBuildsTheBlockWithTheRelaxations() throws {
        let p = try parse(config, native: relaxedFile, release: true,
                          acknowledged: "default:allowServerGeneratedKey,default:allowUnsigned")
        let block = try XCTUnwrap(p.config.configApis["default"])
        XCTAssertTrue(block.allowUnsigned)
        XCTAssertTrue(block.allowServerGeneratedKey)
        XCTAssertTrue(block.relaxationsInRelease)
        XCTAssertNil(p.relaxationWarning)
    }

    func testADebugStartGoesOnAndCarriesTheWarning() throws {
        let p = try parse(config, native: relaxedFile, release: false, acknowledged: nil)
        XCTAssertEqual(p.config.configApis["default"]?.allowUnsigned, true)
        let warning = try XCTUnwrap(p.relaxationWarning)
        XCTAssertTrue(warning.hasPrefix("PinVault: a release build of this app would refuse to start: "), warning)
        XCTAssertTrue(warning.contains("default:allowUnsigned"), warning)
        XCTAssertTrue(warning.contains("default:allowServerGeneratedKey"), warning)
    }

    // MARK: the Info.plist value

    func testAValueThatIsNotTextIsAProblem() {
        for value: Any in [NSNumber(value: 1), true, NSNumber(value: 1.5), ["default:allowUnsigned": true],
                           ["default:allowUnsigned", NSNumber(value: 2)] as [Any], Data("default:allowUnsigned".utf8)] {
            XCTAssertNil(FileRelaxations.entries(value), "\(value)")
            let problems = FileRelaxations.problems(native: relaxedFile, raw: value)
            XCTAssertTrue(problems.contains { $0.contains("PinVaultAcceptFileRelaxations must be text of the form id:relaxation") },
                          "\(value): \(problems)")
            // A wrong type is never "no file shipped" either: the type problem is reported on its own.
            XCTAssertEqual(FileRelaxations.problems(native: nil, raw: value).count, 1, "\(value)")
        }
        XCTAssertTrue(FileRelaxations.problems(native: nil, raw: nil).isEmpty)
        XCTAssertTrue(FileRelaxations.problems(native: nil, raw: "").isEmpty)
        XCTAssertTrue(FileRelaxations.problems(native: nil, raw: [String]()).isEmpty)
    }

    func testEntriesAreSplitAndComparedByBytes() {
        // Only ',' and ASCII whitespace separate: a no-break space keeps the text one (unknown) entry.
        XCTAssertEqual(FileRelaxations.entries("a:allowUnsigned,\tb:allowUnsigned\r\n c:x"),
                       ["a:allowUnsigned", "b:allowUnsigned", "c:x"])
        XCTAssertEqual(FileRelaxations.entries("default:allowUnsigned\u{00A0}x")?.count, 1)
        // A Kelvin sign is not the file's 'K', and a decomposed 'é' is not the file's precomposed one.
        let file = try! NativeSecurity.parse("""
            {"configApis":[{"id":"K","url":"https://h.example:8081/","allowUnsigned":true,
              "bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}]}]}
            """, source: "f")
        XCTAssertTrue(FileRelaxations.problems(native: file, raw: "K:allowUnsigned").isEmpty)
        let kelvin = FileRelaxations.problems(native: file, raw: "\u{212A}:allowUnsigned")
        XCTAssertTrue(kelvin.contains { $0.contains("does not declare") }, "\(kelvin)")
        // Relaxation names are exact: no case folding.
        let folded = FileRelaxations.problems(native: file, raw: "K:allowunsigned")
        XCTAssertTrue(folded.contains { $0.contains("unknown relaxation 'allowunsigned'") }, "\(folded)")
        // A trailing colon: an empty relaxation name, never a trap.
        let empty = FileRelaxations.problems(native: file, raw: "K: :")
        XCTAssertTrue(empty.contains { $0.contains("unknown relaxation ''") }, "\(empty)")
        XCTAssertTrue(empty.contains { $0.contains("names no Config API") }, "\(empty)")
    }

    // MARK: the start log

    func testTheStartLogListsTheAcknowledgedEntries() throws {
        let text = #"{"configApis":[{"id":"a","url":"https://a.example/","allowUnsigned":true,"bootstrapPins":[{"hostname":"a.example","sha256":["\#(pinA)","\#(pinB)"]}]}]}"#
        let file = try NativeSecurity.parse(text, source: "pinvault_security.json")
        let digest = BridgeSecurityFile.fileDigest(Array(text.utf8))
        XCTAssertEqual(file.startLogLine(acknowledged: ["a:allowUnsigned", "b:allowUnsigned"]),
                       "native security file pinvault_security.json, SHA-256 \(digest), acknowledged relaxations: a:allowUnsigned, b:allowUnsigned")
        XCTAssertEqual(file.startLogLine(acknowledged: nil),
                       "native security file pinvault_security.json, SHA-256 \(digest), acknowledged relaxations: none")
        XCTAssertEqual(file.startLogLine(acknowledged: ""),
                       "native security file pinvault_security.json, SHA-256 \(digest), acknowledged relaxations: none")
        XCTAssertEqual(file.startLogLine(acknowledged: NSNumber(value: 1)),
                       "native security file pinvault_security.json, SHA-256 \(digest), acknowledged relaxations: (not text)")
    }
}
