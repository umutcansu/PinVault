import XCTest
import PinVault
@testable import RNPinVaultCore

/// 2.14.0: the five block values a release build takes from the native security file
/// (`configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`, `vaultReportEndpoint`,
/// `clientCertLabel`), a vault entry's `endpoint` and the `label` argument of the enrollment
/// methods. The shared cases live in `parity/bridge-file-values.json`, run by all four bridges.
final class BridgeFileValuesTests: XCTestCase {
    let tokens = VaultTokenStore()

    static var repoRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    func fixture() throws -> [String: Any] {
        let url = Self.repoRoot.appendingPathComponent("pinvault-ios/Tests/PinVaultTests/Fixtures/parity/bridge-file-values.json")
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    func text(_ object: Any) throws -> String {
        String(decoding: try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]), as: UTF8.self)
    }

    func message(_ body: () throws -> Any) -> String? {
        do { _ = try body(); return nil } catch {
            return (error as? BridgeInputError)?.message ?? (error as? PinVaultError)?.message ?? "\(error)"
        }
    }

    /// The case's native file: `baseFile` with `fileBlock` merged into its block and `fileVault` as its only vault entry.
    func nativeFile(_ base: [String: Any], _ c: [String: Any]) throws -> NativeSecurity {
        var file = base
        var blocks = try XCTUnwrap(file["configApis"] as? [[String: Any]])
        for (k, v) in c["fileBlock"] as? [String: Any] ?? [:] { blocks[0][k] = v }
        file["configApis"] = blocks
        if let vault = c["fileVault"] { file["vaultFiles"] = [vault] }
        return try NativeSecurity.parse(try text(file), source: "pinvault_security.json")
    }

    /// The minimal JS config for that file: the block's id and url, `jsBlock` merged in, `jsVault` as the only vault file.
    func jsConfig(_ base: [String: Any], _ c: [String: Any]) throws -> String {
        let fileBlock = try XCTUnwrap((base["configApis"] as? [[String: Any]])?.first)
        var block: [String: Any] = ["id": fileBlock["id"] ?? "", "url": fileBlock["url"] ?? ""]
        for (k, v) in c["jsBlock"] as? [String: Any] ?? [:] { block[k] = v }
        var config: [String: Any] = ["configApis": [block]]
        if let vault = c["jsVault"] { config["vaultFiles"] = [vault] }
        return try text(config)
    }

    func testTheSharedCases() throws {
        let f = try fixture()
        let base = try XCTUnwrap(f["baseFile"] as? [String: Any])
        let cases = try XCTUnwrap(f["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 50)
        var mismatches: [String] = []
        for c in cases {
            let name = c["name"] as? String ?? "?"
            let release = try XCTUnwrap(c["release"] as? Bool, name)
            let expect = try XCTUnwrap(c["expect"] as? [String: Any], name)
            let refused = try XCTUnwrap(expect["refused"] as? Bool, name)
            let parts = expect["errorContains"] as? [String] ?? []
            let native = try nativeFile(base, c)
            let outcome: String?
            var parsed: ParsedConfig?
            if let argument = c["labelArgument"] as? [String: Any] {
                outcome = LabelPolicy.problem(argument["label"] as? String, native: native, release: release)
            } else {
                let json = try jsConfig(base, c)
                outcome = message {
                    parsed = try ConfigParser.parse(json, tokens: self.tokens, guardFactory: { _ in ClosureEnvironmentGuard { _ in true } },
                                                    listener: nil, native: native, release: release)
                    return parsed as Any
                }
            }
            if refused != (outcome != nil) {
                mismatches.append("\(name): \(outcome.map { "refused (\($0))" } ?? "accepted"), expected \(refused ? "refused" : "accepted")")
                continue
            }
            for part in parts where !(outcome ?? "").contains(part) {
                mismatches.append("\(name): \"\(outcome ?? "")\" does not contain \"\(part)\"")
            }
            if let want = expect["block"] as? [String: String] {
                guard let block = parsed?.config.orderedConfigApis.first else {
                    mismatches.append("\(name): no block built")
                    continue
                }
                let got = [
                    "configEndpoint": block.configEndpoint, "enrollmentEndpoint": block.enrollmentEndpoint,
                    "clientCertEndpoint": block.clientCertEndpoint, "vaultReportEndpoint": block.vaultReportEndpoint,
                    "clientCertLabel": block.clientCertLabel, "healthEndpoint": block.healthEndpoint,
                ]
                for (k, v) in want where got[k] != v {
                    mismatches.append("\(name): block.\(k) = \(got[k] ?? "?"), expected \(v)")
                }
            }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from bridge-file-values.json:\n" + mismatches.joined(separator: "\n"))
    }

    // MARK: beyond the fixture

    let pinA = "x4qg2Ca8dUOIfMYEGlR50p4ygjFpJb7emumz/ppRMSI="
    let pinB = "609TJ66QBh0UWFLa4K85gbE/n8A3FGbboV5YlwWP3G8="
    let key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEktplZyI6Mtuhuih3wbgVRAWKarJhn8pm3YaUa4QxaBHfwEbuSrXOpoMG6PjwYcwjpfmArLr1fk1Rsn9H6lh6EQ=="

    func file(_ extra: String = "", top: String = "") throws -> NativeSecurity {
        try NativeSecurity.parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKeys":["\#(key)"]\#(extra)}]\#(top)}"#,
                                 source: "pinvault_security.json")
    }

    func parse(_ js: String, _ native: NativeSecurity, release: Bool) throws -> ParsedConfig {
        try ConfigParser.parse(js, tokens: tokens, guardFactory: { _ in ClosureEnvironmentGuard { _ in true } }, listener: nil,
                               native: native, release: release)
    }

    /// The healthEndpoint rule has the same shape now: the default, given explicitly, is accepted (it was refused).
    func testAnExplicitDefaultHealthEndpointIsAcceptedInARelease() throws {
        let p = try parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/","healthEndpoint":"health"}]}"#, try file(), release: true)
        XCTAssertEqual(p.config.configApis["default"]?.healthEndpoint, "health")
    }

    /// A custom label must be COPIED into the file: deleting it from JS would move the block to `default`.
    func testACustomLabelRefusalSaysToCopyItIntoTheFile() throws {
        let m = message { try self.parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/","clientCertLabel":"acme"}]}"#,
                                         try self.file(), release: true) } ?? ""
        for part in ["clientCertLabel", "'default'", "copy this exact value", #""clientCertLabel": "acme""#, "unenrolled"] {
            XCTAssertTrue(m.contains(part), "'\(m)' lacks '\(part)'")
        }
    }

    /// The library receives the FILE's string in a release build, never JS's copy (equal bytes, but the file's).
    func testAReleaseBuildHandsTheLibraryNothingForADefaultJSRepeats() throws {
        let p = try parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/","configEndpoint":"api/v1/certificate-config","clientCertLabel":"default"}]}"#,
                          try file(), release: true)
        XCTAssertEqual(p.config.configApis["default"]?.configEndpoint, PinVaultConfig.defaultConfigEndpoint)
        XCTAssertEqual(p.config.configApis["default"]?.clientCertLabel, PinVaultConfig.defaultCertLabel)
    }

    /// Debug build: what a release build would refuse is listed in the one warning line.
    func testTheDebugWarningListsTheJSValuesAReleaseBuildWouldRefuse() throws {
        let native = try file(top: #","vaultFiles":[{"key":"doc"}]"#)
        let js = #"{"configApis":[{"id":"default","url":"https://h.example:8081/","enrollmentEndpoint":"x/enroll","clientCertLabel":"scratch","healthEndpoint":"health"}],"vaultFiles":[{"key":"doc","endpoint":"api/v1/vault/doc"}]}"#
        let p = try parse(js, native, release: false)
        let warning = try XCTUnwrap(p.relaxationWarning)
        XCTAssertTrue(warning.hasPrefix("PinVault: a release build of this app would refuse to start: "), warning)
        for part in ["configApis[0].enrollmentEndpoint 'x/enroll'", "configApis[0].clientCertLabel 'scratch'", "copy this exact value",
                     "vaultFiles[0].endpoint", "gives no endpoint for vault file 'doc'"] {
            XCTAssertTrue(warning.contains(part), "'\(warning)' lacks '\(part)'")
        }
        // A value equal to the default (healthEndpoint here) is not listed; nothing to say = no warning.
        XCTAssertFalse(warning.contains("healthEndpoint"), warning)
        XCTAssertNil(try parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/"}]}"#, try file(), release: false).relaxationWarning)
        // A release build never carries the warning (it refuses instead).
        XCTAssertNotNil(message { try self.parse(js, native, release: true) })
    }

    func testTheLabelRuleScansBytesAndNeverTraps() {
        // A combining mark after "host_" is still a host_ prefix on the bytes; U+212A KELVIN is not ASCII.
        XCTAssertNotNil(LabelPolicy.problem("host_\u{301}x", native: nil, release: false))
        XCTAssertNotNil(LabelPolicy.problem("\u{212A}", native: nil, release: false))
        XCTAssertNotNil(LabelPolicy.problem("", native: nil, release: false))
        XCTAssertNotNil(LabelPolicy.problem("a\tb", native: nil, release: false))
        XCTAssertNil(LabelPolicy.problem(String(repeating: "a", count: 128), native: nil, release: false))
        XCTAssertNotNil(LabelPolicy.problem(String(repeating: "é", count: 65), native: nil, release: false), "130 bytes")
        // A release build without a native file (Info.plist opt-out): the every-build rule only.
        XCTAssertNil(LabelPolicy.problem("scratch", native: nil, release: true))
    }

    func testTwoBlocksSharingALabelAndTheDefaultBesideACustomOne() throws {
        let second = #",{"id":"second","url":"https://h2.example/","bootstrapPins":[{"hostname":"h2.example","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKeys":["\#(key)"],"clientCertLabel":"acme"}"#
        let native = try NativeSecurity.parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKeys":["\#(key)"]}\#(second)]}"#,
                                              source: "pinvault_security.json")
        XCTAssertNil(LabelPolicy.problem("default", native: native, release: true))
        XCTAssertNil(LabelPolicy.problem("acme", native: native, release: true))
        let refusal = LabelPolicy.problem("other", native: native, release: true) ?? ""
        XCTAssertTrue(refusal.contains("'default', 'acme'"), refusal)
    }

    /// Every method of the entry point that takes a `label` checks it before calling the library
    /// (PinVaultBridge.swift is not part of this package, so its source is read).
    func testEveryLabelTakingMethodOfTheEntryPointChecksTheLabel() throws {
        let url = Self.repoRoot.appendingPathComponent("pinvault-react-native/ios/PinVaultBridge.swift")
        let source = try String(contentsOf: url, encoding: .utf8)
        let methods = source.components(separatedBy: "@objc public func ").dropFirst()
        var labelMethods: [String] = []
        for m in methods {
            let signature = m.prefix { $0 != "{" }
            guard signature.contains("label: String?") || signature.contains("_ label: String?") else { continue }
            let name = String(m.prefix { $0 != "(" })
            labelMethods.append(name)
            let body = m.components(separatedBy: "\n    }\n").first ?? ""
            XCTAssertTrue(body.contains("try Self.checkLabel(label)"), "\(name) does not check its label")
        }
        XCTAssertEqual(labelMethods.sorted(), ["enrollForResult", "enrolledClientCN", "enrolledClientNotAfter", "enrollmentVerificationCode",
                                               "identityKeySecurityLevel", "isEnrolled", "isEnrollmentPending", "unenroll"])
    }
}
