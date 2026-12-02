import XCTest
import PinVault
@testable import PinVaultFlutterCore

/// Review 2026-12-02 (bridges B1–B11): the library's strict parser and file
/// rules judge the native file and Dart's JSON before the bridge reads them,
/// Dart strings are ASCII unless free text, blocks go in the file's order and a
/// fixed value is the file's own string.
final class LibraryJudgesFirstTests: XCTestCase {
    let key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEktplZyI6Mtuhuih3wbgVRAWKarJhn8pm3YaUa4QxaBHfwEbuSrXOpoMG6PjwYcwjpfmArLr1fk1Rsn9H6lh6EQ=="
    let pinA = "x4qg2Ca8dUOIfMYEGlR50p4ygjFpJb7emumz/ppRMSI="
    let pinB = "609TJ66QBh0UWFLa4K85gbE/n8A3FGbboV5YlwWP3G8="
    let tokens = VaultTokenStore()

    func block(_ id: String, host: String) -> String {
        #"{"id":"\#(id)","url":"https://\#(host):8081/","bootstrapPins":[{"hostname":"\#(host)","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKeys":["\#(key)"]}"#
    }

    func native(_ text: String) throws -> NativeSecurity { try NativeSecurity.parse(text, source: "pinvault_security.json") }

    @discardableResult
    func parse(_ js: String, _ native: NativeSecurity?, release: Bool = false) throws -> ParsedConfig {
        try ConfigParser.parse(js, tokens: tokens, guardFactory: { _ in ClosureEnvironmentGuard { _ in true } }, listener: nil,
                               native: native, release: release, noFileAllowed: native == nil)
    }

    func message(_ body: () throws -> Any) -> String? {
        do { _ = try body(); return nil } catch {
            return (error as? BridgeInputError)?.message ?? (error as? PinVaultError)?.message ?? "\(error)"
        }
    }

    // MARK: B-1 the file is judged by the library first

    func testTheFileIsJudgedByTheLibraryBeforeTheBridgeReadsIt() {
        for (text, part) in [
            // Foundation reads `evil` as the host; the library refuses the shape.
            (#"{"configApis":[{"id":"a","url":"https://good\\@evil/"}]}"#, "configApis[0].url"),
            // JSONSerialization keeps the first of two keys (Android's reader the last).
            (#"{"configApis":[{"id":"a","url":"https://a.example/","url":"https://b.example/"}]}"#, "given twice"),
            (#"{"configApis":[{"id":"a","url":"https://a.example/"},]}"#, "not valid JSON"),
            ("{\"configApis\":[{\"id\":\"K\u{212A}\"}]}", "ASCII"),
            (#"{"configApis":[{"id":"\u0000"}]}"#, "ASCII"),
            (#"{"configApis":[{"id":"a","clientCertHosts":[]}]}"#, "clientCertHosts"),
            (#"{"configApis":[{"id":"a","maxClientCertLifetimeDays":3650}]}"#, "825"),
            (#"{"configApis":[{"id":"a","wantPinsFor":["not a host"]}]}"#, "wantPinsFor"),
            (#"{"configApis":[\#(block("a", host: "a.example"))],"staticPins":{"pins":[]}}"#, "staticPins"),
            (#"{"require":{"requireCaTrust":["host."]}}"#, "requireCaTrust"),
            (#"{"ios":{"resolve":{"api.example.com":"10.0.0.1/x"}}}"#, "ios.resolve"),
        ] {
            let m = message { try self.native(text) }
            XCTAssertTrue(m?.contains(part) == true && m?.hasPrefix("native security file pinvault_security.json: ") == true,
                          "\(text): \(m ?? "accepted")")
        }
    }

    func testTheFileIsReadAsBytesInvalidUtf8AndTwoByteOrderMarksAreRefused() throws {
        let broken = Array(#"{"configApis":[{"id":""#.utf8) + [0xC3, 0x28] + Array(#""}]}"#.utf8)
        XCTAssertTrue(message { try NativeSecurity.parse(bytes: broken, source: "f") }?.contains("ASCII") == true)
        let bom: [UInt8] = [0xEF, 0xBB, 0xBF]
        let body = Array(#"{"configApis":[\#(block("a", host: "a.example"))]}"#.utf8)
        let one = try NativeSecurity.parse(bytes: bom + body, source: "f")
        XCTAssertEqual(one.blockIds, ["a"])
        XCTAssertEqual(one.sha256Hex, BridgeSecurityFile.fileDigest(bom + body), "the digest of the bytes as shipped")
        XCTAssertNotNil(message { try NativeSecurity.parse(bytes: bom + bom + body, source: "f") })
    }

    // MARK: B-2 Dart input is strict JSON

    func testDartInputIsStrictJson() {
        let api = block("a", host: "a.example")
        for (js, part) in [
            (#"{"configApis":[\#(api)],"maxRetryCount":1,"maxRetryCount":2}"#, "given twice"),
            (#"{"configApis":[\#(api)] /* note */}"#, "not valid JSON"),
            (#"{"configApis":[\#(api),]}"#, "not valid JSON"),
            (#"{"configApis":[\#(api)]} x"#, "not valid JSON"),
            ("{\"configApis\":[\(api)],\"maxRetryCount\\u212A\":1}", "ASCII"),
        ] {
            let m = message { try self.parse(js, nil) }
            XCTAssertTrue(m?.hasPrefix("config: ") == true && m?.contains(part) == true, "\(js): \(m ?? "accepted")")
        }
        XCTAssertTrue(message { try ConfigParser.unlockPrompt(#"{"title":"a","title":"b"}"#) }?.contains("given twice") == true)
        XCTAssertTrue(message { try PinnedFetch.parse(#"{"url":"https://a.example/","url":"https://b.example/"}"#) }?.contains("given twice") == true)
    }

    // MARK: B-3 strings from Dart are ASCII unless free text

    func testDartStringsAreAsciiExceptFreeText() throws {
        let api = block("a", host: "a.example")
        for js in [
            "{\"configApis\":[{\"id\":\"a\u{212A}\",\"url\":\"https://a.example/\"}]}",
            #"{"configApis":[{"id":"a","url":"https://a.example/","serverScope":"ç"}]}"#,
            #"{"configApis":[{"id":"a","url":"https://a.example/","tokenHosts":["Key.example"]}]}"#,
            #"{"configApis":[{"id":"a","url":"https://a.example/","configEndpoint":"api/\u0085x"}]}"#,
            #"{"configApis":[{"id":"a","url":"https://a.example/","clientCertLabel":"İd"}]}"#,
            #"{"configApis":[\#(api)],"ios":{"resolve":{"a.example":"10.0.0.١"}}}"#,
        ] {
            XCTAssertTrue(message { try self.parse(js, nil) }?.contains("ASCII") == true, js)
        }
        // Free text: a name a person gave the device, the unlock prompt's texts.
        let parsed = try parse(#"{"configApis":[\#(api)],"deviceAlias":"Ayşe'nin telefonu"}"#, nil)
        XCTAssertEqual(parsed.config.deviceAlias, "Ayşe'nin telefonu")
        let (prompt, _) = try ConfigParser.unlockPrompt(#"{"title":"Kilidi aç","subtitle":"Ü","description":"ç","negativeButtonText":"İptal"}"#)
        XCTAssertEqual(prompt.title, "Kilidi aç")
        XCTAssertEqual(prompt.negativeButtonText, "İptal")
        XCTAssertTrue(message { try ConfigParser.unlockPrompt(#"{"title":"a\u0007"}"#) }?.contains("control characters") == true)
        // A fetch: the URL and the headers are ASCII; the body is content.
        XCTAssertTrue(message { try PinnedFetch.parse(#"{"url":"https://a.example/ç"}"#) }?.contains("ASCII") == true)
        XCTAssertTrue(message { try PinnedFetch.parse(#"{"url":"https://a.example/","headers":{"X-A":"ç"}}"#) }?.contains("ASCII") == true)
        XCTAssertNoThrow(try PinnedFetch.parse(#"{"url":"https://a.example/","method":"POST","body":"çay"}"#))
    }

    func testTheFreeTextListIsShortAndOperational() {
        XCTAssertEqual(ConfigFieldPolicy.freeText, ["config.deviceAlias"])
        for key in ConfigFieldPolicy.freeText { XCTAssertEqual(ConfigFieldPolicy.policy[key], .free, key) }
    }

    func testTheEndpointScanRunsOnTheBytes() {
        // "/" + U+0301 is one Character: a Character split saw no ".." segment.
        XCTAssertTrue(ConfigParser.hasParentSegment("../\u{301}../\u{301}admin"))
        XCTAssertTrue(ConfigParser.hasParentSegment("a/%2E%2e/b"))
        XCTAssertTrue(ConfigParser.hasParentSegment("a/.%2e"))
        XCTAssertFalse(ConfigParser.hasParentSegment("a/...b/c"))
        XCTAssertFalse(ConfigParser.hasParentSegment("a/b?x=/../"))
        XCTAssertTrue(ConfigParser.hasSchemePrefix("javascript:x"))
        XCTAssertFalse(ConfigParser.hasSchemePrefix("api/v1:x"))
        XCTAssertEqual(BridgeText.trim(" \t a b \r\n"), "a b")
        XCTAssertEqual(BridgeText.lower("ApI.\u{212A}"), "api.\u{212A}", "only A-Z is folded")
        XCTAssertFalse(BridgeText.same("K", "\u{212A}"))
        XCTAssertFalse(BridgeText.same("e\u{301}", "\u{e9}"), "bytes, not canonical equivalence")
    }

    // MARK: B-4 block order is the file's

    func testBlocksAreRegisteredInTheFilesOrder() throws {
        let file = try native(#"{"configApis":[\#(block("a", host: "a.example")),\#(block("b", host: "b.example"))]}"#)
        let sent = #"{"configApis":[{"id":"b","url":"https://b.example:8081/"},{"id":"a","url":"https://a.example:8081/"}]}"#
        for release in [false, true] {
            let config = try parse(sent, file, release: release).config
            XCTAssertEqual(config.configApiIds, ["a", "b"], "release \(release)")
            XCTAssertEqual(config.defaultConfigApi?.id, "a", "Dart cannot choose the default block")
        }
        // Without a file, Dart's order (nothing else to go by).
        let free = try parse(#"{"configApis":[\#(block("b", host: "b.example")),\#(block("a", host: "a.example"))]}"#, nil)
        XCTAssertEqual(free.config.configApiIds, ["b", "a"])
        // A block the file does not declare (refused today; the order rule does not rely on
        // that) would follow the declared ones, in Dart's order.
        let pending = ["z", "b", "y", "a"].map { id in ConfigParser.PendingConfigApi(id: id, register: { _ in }) }
        XCTAssertEqual(ConfigParser.orderedByFile(pending, native: file).map(\.id), ["a", "b", "z", "y"])
        XCTAssertEqual(ConfigParser.orderedByFile(pending, native: nil).map(\.id), ["z", "b", "y", "a"])
    }

    // MARK: B-5 a fixed value is the file's own value

    func testAKelvinSpelledKeyOrIdIsRefusedAndAnEqualOneYieldsTheFilesString() throws {
        let file = try native(#"{"configApis":[\#(block("K1", host: "a.example"))],"vaultFiles":[{"key":"doc","configApi":"K1","endpoint":"v/doc"}]}"#)
        let kelvinKey = key.replacingOccurrences(of: "K", with: "\u{212A}")
        XCTAssertFalse(BridgeText.same(kelvinKey, key)) // Swift's == calls them equal: the finding
        for release in [false, true] {
            XCTAssertNotNil(message { try self.parse(#"{"configApis":[{"id":"K1","url":"https://a.example:8081/","signaturePublicKey":"\#(kelvinKey)"}]}"#, file, release: release) })
            XCTAssertNotNil(message { try self.parse("{\"configApis\":[{\"id\":\"\u{212A}1\",\"url\":\"https://a.example:8081/\"}]}", file, release: release) })
        }
        // A Dart key the file's equals (after the trim) goes to the library as the FILE's string.
        let out = try SecurityPolicy.apply(
            path: "config.configApis[0]", id: "K1",
            js: SecurityFields(bootstrapPins: nil, oneKey: key + "\n", keys: nil, requiredSignatures: nil, recoveryKeys: nil,
                               requiredRecovery: nil, serverScope: nil, clientCaPins: nil, allowUnsigned: false, allowUnpinned: false,
                               allowServerKey: false),
            native: file, release: true)
        XCTAssertNil(out.oneKey)
        XCTAssertEqual(out.keys, [key])
        let config = try parse(#"{"configApis":[{"id":"K1","url":"https://a.example:8081/","signaturePublicKey":"\#(key)"}],"vaultFiles":[{"key":"doc"}]}"#, file, release: true).config
        XCTAssertEqual(config.configApis["K1"]?.signaturePublicKeys, [key])
        XCTAssertEqual(config.vaultFileKeys, ["doc"])
        XCTAssertEqual(config.vaultFiles["doc"]?.configApiId, "K1")
        XCTAssertNil(file.declared("\u{212A}1"), "looked up by bytes")
        XCTAssertNil(file.vaultEntry("Doc"))
    }

    // MARK: B-6 / B-7

    func testReleaseIsTheStricterOfTheTwoBuildKinds() {
        XCTAssertFalse(NativeSecurity.releaseBuild(bridgeRelease: false, coreRelease: false))
        XCTAssertTrue(NativeSecurity.releaseBuild(bridgeRelease: true, coreRelease: false))
        XCTAssertTrue(NativeSecurity.releaseBuild(bridgeRelease: false, coreRelease: true))
        XCTAssertEqual(NativeSecurity.releaseBuild(bridgeRelease: false), BridgeSecurityFile.coreReleaseBuild)
    }

    func testTheStartLogNamesTheSourceAndTheSha256() throws {
        let text = #"{"configApis":[\#(block("a", host: "a.example"))]}"#
        let file = try native(text)
        XCTAssertEqual(file.startLogLine, "native security file pinvault_security.json, SHA-256 \(BridgeSecurityFile.fileDigest(Array(text.utf8)))")
        XCTAssertEqual(file.sha256Hex.count, 64)
    }

    // MARK: B-9

    func testInt64NeverTrapsWhateverTheMax() throws {
        for text in [#"{"n":9223372036854775807}"#, #"{"n":9223372036854775808}"#, #"{"n":1e19}"#, #"{"n":-1e19}"#] {
            let f = try StrictJSON.parseObject(text, path: "x")
            XCTAssertNotNil(message { try f.int64("n", min: .min, max: .max) as Any }, text)
        }
        let ok = try StrictJSON.parseObject(#"{"n":4611686018427387904}"#, path: "x")
        XCTAssertEqual(try ok.int64("n", min: .min, max: .max), 4_611_686_018_427_387_904)
        let below = try StrictJSON.parseObject(#"{"n":-5}"#, path: "x")
        XCTAssertNotNil(message { try below.int64("n", min: 0, max: .max) as Any })
    }

    // MARK: the parity fixture through the bridge's file reader

    /// Cases the library refuses for what a file must CONTAIN or how its vault
    /// entries point at blocks: those rules are the bridge's (it applies them
    /// against the Dart config at start), so its file reader accepts them.
    static let bridgesOwnRules: [String: String] = [
        "url is required: with no code around the file, nothing else names where the block talks to":
            "requiredness: the bridge requires url in a release build, where Dart sends the block",
        "bootstrap pins are required unless the block allows an unpinned Config API":
            "requiredness: the bridge requires them in a release build (SecurityPolicy.apply)",
        "signing keys are required unless the block allows unsigned configs":
            "requiredness: the bridge requires them in a release build (SecurityPolicy.apply)",
        "a vault file on a Config API the file does not declare":
            "vault cross-reference: checked when Dart registers the file",
        "a vault file without configApi goes to the library's default id ('default'), which this file does not declare":
            "vault cross-reference: checked when Dart registers the file",
        "a vault file on an optional block the app did not start":
            "vault cross-reference: which blocks start is decided by the Dart config",
        "an optional block that breaks a builder rule is refused even when not started":
            "probe build: the bridge builds only the blocks Dart sends",
    ]

    func testTheParityFixtureThroughTheBridgesFileReader() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("pinvault-ios/Tests/PinVaultTests/Fixtures/parity/security-file.json")
        let data = try Data(contentsOf: url)
        // `fileText` exactly as written (NSString bridging would drop a leading U+FEFF).
        struct Fixture: Decodable { struct Case: Decodable { let name: String; let fileText: String? }; let cases: [Case] }
        let raw = Dictionary(try JSONDecoder().decode(Fixture.self, from: data).cases.compactMap { c in c.fileText.map { (c.name, $0) } },
                             uniquingKeysWith: { a, _ in a })
        let cases = try XCTUnwrap((try JSONSerialization.jsonObject(with: data) as? [String: Any])?["cases"] as? [[String: Any]])
        var mismatches: [String] = []
        var ran = 0
        for c in cases where c["options"] == nil && c["release"] == nil {
            let name = c["name"] as? String ?? "?"
            let accepted = (c["expect"] as? [String: Any])?["accepted"] as? Bool == true
            let text = try raw[name] ?? String(decoding: JSONSerialization.data(withJSONObject: XCTUnwrap(c["file"])), as: UTF8.self)
            ran += 1
            let refusal = message { try NativeSecurity.parse(bytes: Array(text.utf8), source: "fixture") }
            let exception = Self.bridgesOwnRules[name] != nil
            switch (accepted, refusal, exception) {
            case (true, let r?, _): mismatches.append("\(name): refused (\(r)), the fixture accepts it")
            case (false, nil, false): mismatches.append("\(name): accepted, the fixture refuses it")
            case (false, let r?, true): mismatches.append("\(name): listed as the bridge's own rule, but refused (\(r))")
            default: break
            }
        }
        for name in Self.bridgesOwnRules.keys where !cases.contains(where: { $0["name"] as? String == name }) {
            mismatches.append("\(name): listed, but not in the fixture")
        }
        XCTAssertGreaterThan(ran, 80)
        XCTAssertTrue(mismatches.isEmpty, mismatches.joined(separator: "\n"))
    }
}
