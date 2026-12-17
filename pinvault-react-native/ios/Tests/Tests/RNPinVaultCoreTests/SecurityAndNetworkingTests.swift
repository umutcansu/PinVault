import XCTest
import PinVault
@testable import RNPinVaultCore

/// The native security file, deep-nesting refusal, the guard's asynchronous
/// wait and React Native's https through the pinned session.
final class SecurityAndNetworkingTests: XCTestCase {
    let key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEktplZyI6Mtuhuih3wbgVRAWKarJhn8pm3YaUa4QxaBHfwEbuSrXOpoMG6PjwYcwjpfmArLr1fk1Rsn9H6lh6EQ=="
    let key2 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE2B2nCnNnOqLbd9HnN0Bzh1n0yA0V1Z2tKm8bq6H1Z0lFv8yP0n0n8y0Ue7c3Hn2c9mQ3M6nYk0fJm5X3Qh9g=="
    let key3 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEp9Vq4Xn1m3Lk2h8Gf5Jd6Sa0Qw7Er1Ty2Ui3Op4As5Df6Gh7Jk8Lz9Xc0Vb1Nm2Qa3Ws4Ed5Rf6Tg7Yh8Uj9Ik0Ol=="
    let pinA = "x4qg2Ca8dUOIfMYEGlR50p4ygjFpJb7emumz/ppRMSI="
    let pinB = "609TJ66QBh0UWFLa4K85gbE/n8A3FGbboV5YlwWP3G8="
    let evil = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    let tokens = VaultTokenStore()

    lazy var file: NativeSecurity = try! NativeSecurity.parse("""
        {"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],
          "signaturePublicKeys":["\(key)","\(key2)"],"requiredSignatures":2,"recoveryPublicKeys":["\(key3)"],
          "serverScope":"default-tls","clientCaPins":["\(pinA)"]}]}
        """, source: "pinvault_security.json")

    func parse(_ json: String, native: NativeSecurity?, release: Bool = true, noFileAllowed: Bool = false,
               acknowledged: Any? = nil) throws -> ParsedConfig {
        try ConfigParser.parse(json, tokens: tokens, guardFactory: { _ in ClosureEnvironmentGuard { _ in true } },
                               listener: nil, native: native, release: release,
                               acceptedRelaxations: acknowledged,
                               noFileAllowed: noFileAllowed)
    }

    func assertRefused(_ json: String, native: NativeSecurity?, release: Bool = true, noFileAllowed: Bool = false, _ fragments: String...,
                       file: StaticString = #filePath, line: UInt = #line) {
        do {
            _ = try parse(json, native: native, release: release, noFileAllowed: noFileAllowed)
            XCTFail("accepted: \(json.prefix(200))", file: file, line: line)
        } catch {
            let message = (error as? BridgeInputError)?.message ?? (error as? PinVaultError)?.message ?? "\(error)"
            for f in fragments { XCTAssertTrue(message.contains(f), "'\(message)' lacks '\(f)'", file: file, line: line) }
        }
    }

    let base = #""id":"default","url":"https://h.example:8081/""#

    // MARK: native security file

    func testNativeFileCanPinRequirePinnedSoJsCannotTurnItOff() throws {   // RN-3
        let pinned = try NativeSecurity.parse("""
            {"require":{"requirePinnedReactNativeNetworking":true},
             "configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],
              "signaturePublicKeys":["\(key)","\(key2)"],"requiredSignatures":2,"recoveryPublicKeys":["\(key3)"],
              "serverScope":"default-tls","clientCaPins":["\(pinA)"]}]}
            """, source: "pinvault_security.json")
        // JS tries to turn it off, even in a debug build — the native pin wins.
        let p = try parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/"}],"requirePinnedReactNativeNetworking":false}"#,
                          native: pinned, release: false)
        XCTAssertTrue(p.requirePinnedReactNativeNetworking, "native pin forces requirePinned on")
    }

    func testTheNativeValuesApplyAndMayBeRepeated() throws {
        let p = try parse(#"{"configApis":[{\#(base)}]}"#, native: file)
        XCTAssertTrue(p.nativeSecurityApplied)
        let block = try XCTUnwrap(p.config.configApis["default"])
        XCTAssertEqual(block.bootstrapPins.first?.sha256, [pinA, pinB])
        XCTAssertEqual(block.serverScope, "default-tls")
        XCTAssertEqual(block.requiredSignatures, 2)
        _ = try parse("""
            {"configApis":[{\(base),"bootstrapPins":[{"hostname":"H.example","sha256":["\(pinB)","\(pinA)"]}],
              "signaturePublicKeys":["\(key2)","\(key)"],"serverScope":"default-tls"}]}
            """, native: file)
    }

    // The thresholds and the recovery keys are part of the library's trust-anchor
    // fingerprint; a changed fingerprint resets the replay watermarks. A value the bundle
    // could add and drop again would reset them at will (review 2026-11-09).
    func testAReleaseBuildTakesTheSignatureThresholdsAndRecoveryKeysOnlyFromTheFile() throws {
        let anchors = #""id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\#(pinA)","\#(pinB)"]}]"#
        let twoKeys = try NativeSecurity.parse(#"{"configApis":[{\#(anchors),"signaturePublicKeys":["\#(key)","\#(key2)"]}]}"#, source: "pinvault_security.json")
        assertRefused(#"{"configApis":[{\#(base),"requiredSignatures":2}]}"#, native: twoKeys,
                      "requiredSignatures", "only from the app's native security file")
        assertRefused(#"{"configApis":[{\#(base),"recoveryPublicKeys":["\#(key3)"]}]}"#, native: twoKeys,
                      "recoveryPublicKeys", "only from the app's native security file")
        let recovery = try NativeSecurity.parse(
            #"{"configApis":[{\#(anchors),"signaturePublicKeys":["\#(key)"],"recoveryPublicKeys":["\#(key2)","\#(key3)"]}]}"#, source: "pinvault_security.json")
        assertRefused(#"{"configApis":[{\#(base),"requiredRecoverySignatures":2}]}"#, native: recovery,
                      "requiredRecoverySignatures", "only from the app's native security file")

        // The defaults change nothing and pass; a debug build still takes the values it is given.
        XCTAssertNoThrow(try parse(#"{"configApis":[{\#(base),"requiredSignatures":1,"recoveryPublicKeys":[]}]}"#, native: twoKeys))
        XCTAssertNoThrow(try parse(#"{"configApis":[{\#(base),"requiredSignatures":2}]}"#, native: twoKeys, release: false))
    }

    // serverScope names the config store's namespace (a new one has no replay
    // watermarks); clientCaPins say which CA may issue the device's identity.
    func testAReleaseBuildTakesServerScopeAndClientCaPinsOnlyFromTheFile() throws {
        let anchors = #""id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\#(pinA)","\#(pinB)"]}]"#
        let unscoped = try NativeSecurity.parse(#"{"configApis":[{\#(anchors),"signaturePublicKeys":["\#(key)"]}]}"#, source: "pinvault_security.json")
        assertRefused(#"{"configApis":[{\#(base),"serverScope":"fresh-namespace"}]}"#, native: unscoped,
                      "serverScope", "only from the app's native security file", "declare serverScope")
        assertRefused(#"{"configApis":[{\#(base),"clientCaPins":["\#(evil)"]}]}"#, native: unscoped,
                      "clientCaPins", "only from the app's native security file")

        // Nothing set (or no pins) changes nothing; the file's values still apply; a debug build takes what it is given.
        let plain = try XCTUnwrap(try parse(#"{"configApis":[{\#(base),"clientCaPins":[]}]}"#, native: unscoped).config.configApis["default"])
        XCTAssertNil(plain.serverScope)
        XCTAssertTrue(plain.clientCaPins.isEmpty)
        XCTAssertEqual(try parse(#"{"configApis":[{\#(base),"serverScope":"default-tls"}]}"#, native: file).config.configApis["default"]?.serverScope, "default-tls")
        let debug = try XCTUnwrap(try parse(#"{"configApis":[{\#(base),"serverScope":"fresh-namespace","clientCaPins":["\#(pinA)"]}]}"#,
                                            native: unscoped, release: false).config.configApis["default"])
        XCTAssertEqual(debug.serverScope, "fresh-namespace")
        XCTAssertEqual(debug.clientCaPins, [pinA])
    }

    func testADifferingTrustAnchorIsRefused() {
        assertRefused(#"{"configApis":[{\#(base),"bootstrapPins":[{"hostname":"h.example","sha256":["\#(pinA)","\#(evil)"]}]}]}"#,
                      native: file, "config.configApis[0].bootstrapPins", "fixed")
        assertRefused(#"{"configApis":[{\#(base),"signaturePublicKey":"\#(key)"}]}"#, native: file, "signaturePublicKey")
        assertRefused(#"{"configApis":[{\#(base),"requiredSignatures":1}]}"#, native: file, "requiredSignatures")
        assertRefused(#"{"configApis":[{\#(base),"serverScope":"x"}]}"#, native: file, "serverScope")
        assertRefused(#"{"configApis":[{\#(base),"clientCaPins":["\#(evil)"]}]}"#, native: file, "clientCaPins")
        assertRefused(#"{"configApis":[{\#(base),"recoveryPublicKeys":["\#(key)"]}]}"#, native: file, "recoveryPublicKeys")
    }

    func testUndeclaredBlocksStaticPinsAndRelaxationsAreRefused() {
        assertRefused(#"{"configApis":[{"id":"evil","url":"https://e/","signaturePublicKey":"\#(key)","bootstrapPins":[{"hostname":"e","sha256":["\#(pinA)","\#(pinB)"]}]}]}"#,
                      native: file, "'evil' is not declared")
        assertRefused(#"{"staticPins":{"pins":[{"hostname":"x","sha256":["\#(pinA)","\#(pinB)"]}]}}"#, native: file, "config.staticPins")
        assertRefused(#"{"configApis":[{\#(base),"allowUnsigned":true}]}"#, native: file, release: false, "does not allow")
        assertRefused(#"{"configApis":[{\#(base),"allowUnpinnedConfigApi":true}]}"#, native: file, "allowUnpinnedConfigApi")
        assertRefused(#"{"configApis":[{\#(base),"allowServerGeneratedKey":true}]}"#, native: file, "allowServerGeneratedKey")
    }

    func testWithoutAFileReleaseRefusesJsAnchorsUnlessThePlistAcceptsThem() throws {
        let api = #""id":"a","url":"https://h/","bootstrapPins":[{"hostname":"h","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKey":"\#(key)""#
        assertRefused(#"{"configApis":[{\#(api)}]}"#, native: nil, "none is shipped", NativeSecurity.noFileInfoKey)
        assertRefused(#"{"staticPins":{"pins":[{"hostname":"x","sha256":["\#(pinA)","\#(pinB)"]}]}}"#, native: nil, "none is shipped")
        let accepted = try parse(#"{"configApis":[{\#(api)}]}"#, native: nil, noFileAllowed: true)
        XCTAssertFalse(accepted.nativeSecurityApplied)
    }

    func testWithoutAFileReleaseRefusesTheRelaxationsDebugTakesThem() throws {
        let api = #""id":"a","url":"https://h/","bootstrapPins":[{"hostname":"h","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKey":"\#(key)""#
        assertRefused(#"{"configApis":[{\#(api),"allowServerGeneratedKey":true}]}"#, native: nil, noFileAllowed: true, "refused from JS", "native security file")
        assertRefused(#"{"configApis":[{"id":"a","url":"https://h/","allowUnsigned":true}]}"#, native: nil, noFileAllowed: true, "allowUnsigned")
        let debug = try parse(#"{"configApis":[{\#(api),"allowServerGeneratedKey":true}]}"#, native: nil, release: false)
        XCTAssertEqual(debug.config.configApis["a"]?.allowServerGeneratedKey, true)
    }

    func testAFileAllowingARelaxationAppliesIt() throws {
        let allowing = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","allowServerGeneratedKey":true,"signaturePublicKeys":["\(key)"],
              "bootstrapPins":[{"hostname":"h","sha256":["\(pinA)","\(pinB)"]}]}]}
            """, source: "f")
        let p = try parse(#"{"configApis":[{\#(base),"bootstrapPins":[{"hostname":"h","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKey":"\#(key)"}]}"#,
                          native: allowing, acknowledged: ["default:allowServerGeneratedKey"])
        XCTAssertEqual(p.config.configApis["default"]?.allowServerGeneratedKey, true)
    }

    func testAReleaseBuildNeedsTheAnchorsInTheFileAndTheIdentityHostsAreItsCall() throws {
        // A block that only names itself would leave pins and keys to the bundle.
        let bare = try NativeSecurity.parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/"}]}"#, source: "f")
        let anchored = #"\#(base),"bootstrapPins":[{"hostname":"h.example","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKey":"\#(key)""#
        assertRefused(#"{"configApis":[{\#(anchored)}]}"#, native: bare, "bootstrapPins", "declare bootstrapPins")
        let keyless = try NativeSecurity.parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\#(pinA)","\#(pinB)"]}]}]}"#, source: "f")
        assertRefused(#"{"configApis":[{\#(anchored)}]}"#, native: keyless, "signaturePublicKeys", "declare signaturePublicKeys")
        // The relaxations stand in for the anchor they relax; a debug build takes the bare block.
        let relaxed = try NativeSecurity.parse(#"{"configApis":[{"id":"default","url":"https://h.example:8081/","allowUnpinnedConfigApi":true,"allowUnsigned":true}]}"#, source: "f")
        // The file allowed them and the Info.plist acknowledged them: the library keeps them in a
        // release build too (allowRelaxationsInRelease).
        XCTAssertEqual(try parse(#"{"configApis":[{\#(base)}]}"#, native: relaxed,
                                 acknowledged: "default:allowUnpinnedConfigApi default:allowUnsigned").config.configApis["default"]?.relaxationsInRelease, true)
        XCTAssertEqual(try parse(#"{"configApis":[{\#(anchored)}]}"#, native: bare, release: false).config.configApis["default"]?.relaxationsInRelease, false)
        // Who gets the identity: from JS only where the file names the hosts, or in a debug build.
        assertRefused(#"{"configApis":[{\#(base),"clientCertHosts":["cdn.example:443"]}]}"#, native: file, "clientCertHosts", "declare clientCertHosts")
        XCTAssertNotNil(try parse(#"{"configApis":[{\#(base),"clientCertHosts":["cdn.example:443"]}]}"#, native: file, release: false))
        let naming = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","clientCertHosts":["api.example:443"],
              "bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"]}]}
            """, source: "f")
        XCTAssertNotNil(try parse(#"{"configApis":[{\#(base),"clientCertHosts":["API.example:443"]}]}"#, native: naming))
        // Who gets the token: the same rule — the library's default is the Config API only, so JS would add hosts.
        assertRefused(#"{"configApis":[{\#(base),"tokenHosts":["cdn.example"]}]}"#, native: file, "tokenHosts", "declare tokenHosts")
        XCTAssertNotNil(try parse(#"{"configApis":[{\#(base),"tokenHosts":["cdn.example"]}]}"#, native: file, release: false))
        let namingToken = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","tokenHosts":["api.example"],
              "bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"]}]}
            """, source: "f")
        XCTAssertEqual(try parse(#"{"configApis":[{\#(base),"tokenHosts":["API.example"]}]}"#, native: namingToken).config.configApis["default"]?.tokenHosts, ["api.example"])
        assertRefused(#"{"configApis":[{\#(base),"tokenHosts":["cdn.example"]}]}"#, native: namingToken, "tokenHosts", "fixed")
        assertRefused(#"{"configApis":[{\#(base),"clientCertHosts":["cdn.example:443"]}]}"#, native: naming, "clientCertHosts", "fixed")
    }

    func testRequireOnlyTightensAndFixesTheIds() throws {
        let strict = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","attestation":true,"tokenHosts":["api.example"],
              "bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"]}],
             "require":{"requireUnlockedDevice":true,"requireHardwareBackedKeys":true,"requireCaTrust":["h.example"],
                        "expectedBundleIds":["com.example.app"],"expiredConfigGraceSeconds":3600}}
            """, source: "f")
        let p = try parse(#"{"configApis":[{\#(base)}],"requireUnlockedDevice":false,"requireCaTrust":["other.example"]}"#, native: strict)
        XCTAssertTrue(p.config.requireUnlockedDevice, "JS false does not switch it off")
        XCTAssertTrue(p.config.requireHardwareBackedKeys)
        XCTAssertEqual(Set(p.config.caTrustHosts), ["other.example", "h.example"])
        XCTAssertEqual(p.config.expectedBundleIds, ["com.example.app"])
        XCTAssertEqual(p.config.configApis["default"]?.attestationEnabled, true)
        assertRefused(#"{"configApis":[{\#(base),"attestation":false}]}"#, native: strict, "attestation", "cannot turn it off")
        assertRefused(#"{"configApis":[{\#(base),"tokenHosts":["evil.example"]}]}"#, native: strict, "tokenHosts", "fixed")
        assertRefused(#"{"configApis":[{"id":"default","url":"https://evil.example/"}]}"#, native: strict, "url", "fixed")
        assertRefused(#"{"configApis":[{\#(base)}],"ios":{"expectedBundleIds":["com.evil"]}}"#, native: strict, "expectedBundleIds", "fixed")
        assertRefused(#"{"configApis":[{\#(base)}],"expiredConfigGrace":{"amount":2,"unit":"HOURS"}}"#, native: strict, "expiredConfigGrace")
        _ = try parse(#"{"configApis":[{\#(base)}],"expiredConfigGrace":{"amount":30,"unit":"MINUTES"}}"#, native: strict)
    }

    func testProofOfPossessionFromTheFileCannotBeTurnedOffAndJSMayTurnItOn() throws {
        let proving = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","attestation":true,"proofOfPossession":true,
              "bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"]}]}
            """, source: "f")
        XCTAssertEqual(try parse(#"{"configApis":[{\#(base)}]}"#, native: proving).config.configApis["default"]?.tokenProof, true)
        assertRefused(#"{"configApis":[{\#(base),"proofOfPossession":false}]}"#, native: proving, "proofOfPossession", "cannot turn it off")
        let plain = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"]}]}
            """, source: "f")
        XCTAssertEqual(try parse(#"{"configApis":[{\#(base),"attestation":true,"proofOfPossession":true}]}"#, native: plain).config.configApis["default"]?.tokenProof, true)
        XCTAssertEqual(try parse(#"{"configApis":[{\#(base),"attestation":true}]}"#, native: plain).config.configApis["default"]?.tokenProof, false)
    }

    func testOfflineAgesUrlsAndTheLockStrengthCannotBeLoosened() throws {
        let strict = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"],
              "enrollmentUrl":"https://enroll.example/"}],
             "require":{"vaultFileMaxOfflineAgeSeconds":3600,"userAuthStrength":"BIOMETRIC_CURRENT_SET"},
             "vaultFiles":[{"key":"statement","endpoint":"e","maxOfflineAgeSeconds":600}]}
            """, source: "f")
        let p = try parse(#"{"configApis":[{\#(base)}],"vaultFiles":[{"key":"statement","endpoint":"e"}]}"#, native: strict)
        XCTAssertEqual(p.config.vaultFileMaxOfflineAgeMs, 3_600_000, "the file's value when JS sets none")
        XCTAssertEqual(p.config.vaultFiles["statement"]?.maxOfflineAgeMs, 600_000)
        XCTAssertEqual(p.config.userAuthStrength, .biometricCurrentSet)
        assertRefused(#"{"configApis":[{\#(base)}],"vaultFileMaxOfflineAge":{"amount":2,"unit":"HOURS"}}"#, native: strict, "vaultFileMaxOfflineAge")
        assertRefused(#"{"configApis":[{\#(base)}],"vaultFileMaxOfflineAge":{"amount":0,"unit":"SECONDS"}}"#, native: strict, "vaultFileMaxOfflineAge")
        assertRefused(#"{"configApis":[{\#(base)}],"vaultFiles":[{"key":"statement","endpoint":"e","maxOfflineAge":{"amount":1,"unit":"DAYS"}}]}"#, native: strict, "maxOfflineAge")
        assertRefused(#"{"configApis":[{\#(base)}],"ios":{"userAuthStrength":"DEVICE_OWNER"}}"#, native: strict, "userAuthStrength", "fixed")
        assertRefused(#"{"configApis":[{\#(base),"enrollmentUrl":"https://evil.example/"}]}"#, native: strict, "enrollmentUrl", "fixed")
        _ = try parse(#"{"configApis":[{\#(base)}],"vaultFileMaxOfflineAge":{"amount":30,"unit":"MINUTES"}}"#, native: strict)
        // The config-wide cap holds for a file the file does not name a cap for, too.
        let globalOnly = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"]}],
             "require":{"vaultFileMaxOfflineAgeSeconds":3600},
             "vaultFiles":[{"key":"any","endpoint":"e"}]}
            """, source: "f")
        assertRefused(#"{"configApis":[{\#(base)}],"vaultFiles":[{"key":"any","endpoint":"e","maxOfflineAge":{"amount":0,"unit":"SECONDS"}}]}"#, native: globalOnly, "maxOfflineAge")
        assertRefused(#"{"configApis":[{\#(base)}],"vaultFiles":[{"key":"any","endpoint":"e","maxOfflineAge":{"amount":2,"unit":"HOURS"}}]}"#, native: globalOnly, "maxOfflineAge")
        _ = try parse(#"{"configApis":[{\#(base)}],"vaultFiles":[{"key":"any","endpoint":"e","maxOfflineAge":{"amount":10,"unit":"MINUTES"}}]}"#, native: globalOnly)
    }

    func testAnEmptyConfigApiListNeedsNoFileAndTheNetworkingOptOutIsHonoured() throws {
        XCTAssertThrowsError(try parse(#"{"configApis":[]}"#, native: nil)) { error in
            XCTAssertFalse(((error as? BridgeInputError)?.message ?? "\(error)").contains("none is shipped"), "nothing to anchor")
        }
        let api = #"{"id":"a","url":"https://h/","bootstrapPins":[{"hostname":"h","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKey":"\#(key)"}"#
        let optedOut = try ConfigParser.parse(#"{"configApis":[\#(api)]}"#, tokens: tokens, guardFactory: { _ in ClosureEnvironmentGuard { _ in true } },
                                              listener: nil, native: nil, release: true, noFileAllowed: true, reactNetworkingEnabled: false)
        XCTAssertFalse(optedOut.requirePinnedReactNativeNetworking, "Info.plist PinVaultPinReactNativeNetworking = NO")
    }

    func testAReleaseBuildCapsTheExpiredConfigGrace() {
        assertRefused(#"{"deviceAlias":"x","expiredConfigGrace":{"amount":8,"unit":"DAYS"}}"#, native: nil, "at most 7 days")
    }

    func testDeclaredVaultFilesKeepTheirProtection() throws {
        let files = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"]}],
             "vaultFiles":[{"key":"statement","endpoint":"api/v1/vault/statement","signaturePublicKey":"\(key)","encryption":"USER_AUTH","userAuth":"REQUIRED"}]}
            """, source: "f")
        let ok = try parse(#"{"configApis":[{\#(base)}],"vaultFiles":[{"key":"statement","endpoint":"api/v1/vault/statement"}]}"#, native: files)
        let file = try XCTUnwrap(ok.config.vaultFiles["statement"])
        XCTAssertEqual(file.encryption, .userAuth)
        XCTAssertEqual(file.userAuth, .required)
        assertRefused(#"{"configApis":[{\#(base)}],"vaultFiles":[{"key":"statement","endpoint":"e","encryption":"PLAIN"}]}"#, native: files, "encryption", "fixed")
        assertRefused(#"{"configApis":[{\#(base)}],"vaultFiles":[{"key":"other","endpoint":"e"}]}"#, native: files, "'other' is not declared")
    }

    func testTheFileIsParsedStrictly() {
        for (text, fragment) in [
            (#"{"configApis":[{"id":"a","serverScop":"x"}]}"#, "'serverScop'"),
            (#"{"configApis":[{"id":"a"},{"id":"a"}]}"#, "declared twice"),
            ("{}", "declares neither"),
            (#"{"configApis":"#, "not valid JSON"),
            (#"{"configApis":[{"id":"a","bootstrapPins":[{"hostname":"h","sha256":["\#(pinA)"]}]}]}"#, "2 pins"),
        ] {
            XCTAssertThrowsError(try NativeSecurity.parse(text, source: "pinvault_security.json")) { error in
                let message = (error as? BridgeInputError)?.message ?? "\(error)"
                XCTAssertTrue(message.hasPrefix("native security file"), message)
                XCTAssertTrue(message.contains(fragment), "'\(message)' lacks '\(fragment)'")
            }
        }
    }

    func testNetworkingOptions() throws {
        let api = #"{"id":"a","url":"https://h/","bootstrapPins":[{"hostname":"h","sha256":["\#(pinA)","\#(pinB)"]}],"signaturePublicKey":"\#(key)"}"#
        let p = try parse(#"{"configApis":[\#(api)],"requirePinnedReactNativeNetworking":true,"ios":{"reactNativeMaxResponseBytes":1024}}"#, native: nil, noFileAllowed: true)
        XCTAssertTrue(p.requirePinnedReactNativeNetworking)
        XCTAssertEqual(p.reactNativeMaxResponseBytes, 1024)
        XCTAssertEqual(try parse(#"{"configApis":[\#(api)]}"#, native: nil, noFileAllowed: true).reactNativeMaxResponseBytes, ReactNetworking.defaultMaxResponseBytes)
        assertRefused(#"{"configApis":[\#(api)],"ios":{"reactNativeMaxResponseBytes":0}}"#, native: nil, noFileAllowed: true, "reactNativeMaxResponseBytes")
        // On by default in release, off by default in debug; JS may still say false.
        XCTAssertTrue(try parse(#"{"configApis":[\#(api)]}"#, native: nil, noFileAllowed: true).requirePinnedReactNativeNetworking)
        XCTAssertFalse(try parse(#"{"configApis":[\#(api)]}"#, native: nil, release: false).requirePinnedReactNativeNetworking)
    }

    // MARK: deep nesting

    func testDeepNestingIsRefusedBeforeTheParser() {
        let deep = String(repeating: "[", count: 100_000) + String(repeating: "]", count: 100_000)
        XCTAssertThrowsError(try StrictJSON.parseObject(#"{"a":\#(deep)}"#, path: "config", maxChars: 1 << 20)) { error in
            XCTAssertEqual((error as? BridgeInputError)?.message, "config: nested too deeply")
        }
        XCTAssertEqual(StrictJSON.nestingDepth(#"{"a":"[[[[[[[[[[{{{{"}"#), 1)
        XCTAssertEqual(StrictJSON.nestingDepth(#"{"a":[{"b":"\"]"}]}"#), 3)
    }

    // MARK: guard

    func testAVerdictAskedBeforehandIsAnsweredWithoutWaiting() async throws {
        var g: JSEnvironmentGuard!
        g = JSEnvironmentGuard(timeoutMs: 5000) { id, op in
            DispatchQueue.global().asyncAfter(deadline: .now() + .milliseconds(20)) { g.answer(id, allowed: op == "INIT") }
        }
        let both = try await g.withVerdicts([.start, .enroll]) { [try g.allows(.start), try g.allows(.enroll)] }
        XCTAssertEqual(both, [true, false])
        let timed = try await g.withVerdicts([.start]) { () async throws -> TimeInterval in
            let t = Date()
            _ = try g.allows(.start)
            return Date().timeIntervalSince(t)
        }
        XCTAssertLessThan(timed, 0.01, "the library's check reads the verdict, nothing waits")
        let refused = try await g.withVerdicts([.enroll]) { try g.allows(.enroll) }
        XCTAssertFalse(refused)
        XCTAssertEqual(g.pendingCount, 0)
    }

    func testTheAsyncWaitTimesOutAsARefusal() async {
        let g = JSEnvironmentGuard(timeoutMs: 100) { _, _ in }
        let allowed = await g.verdict(.fetchFile)
        XCTAssertFalse(allowed)
        XCTAssertEqual(g.pendingCount, 0)
    }

    // MARK: React Native networking

    final class Recorder: @unchecked Sendable {
        let lock = NSLock()
        var events: [String] = []
        var data = Data()
        var error: NSError?
        let done = XCTestExpectation(description: "complete")

        func add(_ e: String) { lock.lock(); events.append(e); lock.unlock() }

        var callbacks: ReactNetworking.Callbacks {
            ReactNetworking.Callbacks(
                didSendData: { self.add("sent \($0)") },
                didReceiveResponse: { self.add("response \(($0 as? HTTPURLResponse)?.statusCode ?? 0)") },
                didReceiveData: { d in self.lock.lock(); self.data.append(d); self.lock.unlock(); self.add("data") },
                didComplete: { e in self.error = e as NSError?; self.add("complete"); self.done.fulfill() }
            )
        }
    }

    let describe: @Sendable (any Error) -> (String, String) = { e in ("X", "\(e)") }

    func testBeforeStartEveryHttpsRequestFails() async {
        let r = Recorder()
        let request = URLRequest(url: URL(string: "https://h.example/")!)
        XCTAssertTrue(ReactNetworking.handles(request))
        XCTAssertFalse(ReactNetworking.handles(URLRequest(url: URL(string: "http://localhost:8081/status")!)))
        _ = ReactNetworking.start(request, send: nil, maxResponseBytes: 10, describe: describe, callbacks: r.callbacks)
        await fulfillment(of: [r.done], timeout: 2)
        XCTAssertEqual(r.events, ["complete"])
        XCTAssertTrue(r.error?.localizedDescription.contains("PinVault has not started") == true)
    }

    // Android's rule (PinVaultNetworking.kt `httpsOnly = releaseBuild`): a
    // release build refuses plain http / ws through RN's networking, every
    // host, before and after start; debug leaves them to RN.

    func testAReleaseBuildClaimsPlainHttpAndFailsItBeforeAndAfterStart() async {
        let http = URLRequest(url: URL(string: "http://pinned.example/x")!)
        XCTAssertTrue(ReactNetworking.claims(http, enabled: true, httpsOnly: true))
        XCTAssertTrue(ReactNetworking.claims(URLRequest(url: URL(string: "HTTP://other.example/")!), enabled: true, httpsOnly: true))
        XCTAssertTrue(ReactNetworking.claims(URLRequest(url: URL(string: "https://h.example/")!), enabled: true, httpsOnly: true))
        // RN's other handlers keep their schemes.
        for other in ["file:///tmp/a", "data:text/plain,a", "blob:abc"] {
            XCTAssertFalse(ReactNetworking.claims(URLRequest(url: URL(string: other)!), enabled: true, httpsOnly: true), other)
        }
        let started: ReactNetworking.Send = { _, _ in
            XCTFail("a cleartext request must not be sent")
            return (Data(), URLResponse())
        }
        for send in [started, nil] {
            let r = Recorder()
            _ = ReactNetworking.start(http, send: send, maxResponseBytes: 10, describe: describe, callbacks: r.callbacks)
            await fulfillment(of: [r.done], timeout: 2)
            XCTAssertEqual(r.events, ["complete"])
            XCTAssertEqual(r.error?.domain, "PinVault")
            XCTAssertEqual(r.error?.userInfo["exceptionName"] as? String, "UnknownServiceException")
            XCTAssertTrue(r.error?.localizedDescription.hasPrefix("UnknownServiceException: CLEARTEXT communication not enabled for client") == true)
        }
    }

    func testADebugBuildLeavesPlainHttpToReactNative() {
        let http = URLRequest(url: URL(string: "http://localhost:8081/status")!)
        XCTAssertFalse(ReactNetworking.claims(http, enabled: true, httpsOnly: false))
        XCTAssertFalse(ReactNetworking.handles(http))
        XCTAssertTrue(ReactNetworking.claims(URLRequest(url: URL(string: "https://h.example/")!), enabled: true, httpsOnly: false))
        XCTAssertNil(ReactNetworking.webSocketRefusal(URL(string: "ws://localhost:8081/hot"), enabled: true, httpsOnly: false))
    }

    func testAReleaseBuildRefusesACleartextWebSocket() {
        for url in ["ws://pinned.example/s", "WS://pinned.example:80/s", "http://pinned.example/s", "ftp://h.example/"] {
            let e = ReactNetworking.webSocketRefusal(URL(string: url), enabled: true, httpsOnly: true)
            XCTAssertEqual(e?.userInfo["exceptionName"] as? String, "UnknownServiceException", url)
            XCTAssertTrue(e?.localizedDescription.contains("CLEARTEXT communication not enabled for client") == true, url)
        }
        XCTAssertNotNil(ReactNetworking.webSocketRefusal(nil, enabled: true, httpsOnly: true))
        XCTAssertNil(ReactNetworking.webSocketRefusal(URL(string: "wss://h.example/s"), enabled: true, httpsOnly: true))
        XCTAssertNil(ReactNetworking.webSocketRefusal(URL(string: "https://h.example/s"), enabled: true, httpsOnly: true))
    }

    func testThePlistOptOutLeavesEverythingToReactNative() {
        // PinVaultPinReactNativeNetworking = NO: Android's "remove the provider".
        XCTAssertFalse(ReactNetworking.claims(URLRequest(url: URL(string: "http://h.example/")!), enabled: false, httpsOnly: true))
        XCTAssertFalse(ReactNetworking.claims(URLRequest(url: URL(string: "https://h.example/")!), enabled: false, httpsOnly: true))
        XCTAssertNil(ReactNetworking.webSocketRefusal(URL(string: "ws://h.example/"), enabled: false, httpsOnly: true))
    }

    func testTheAnswerGoesToRNInChunksAfterTheResponse() async {
        let r = Recorder()
        let body = Data(repeating: 7, count: ReactNetworking.chunkSize * 2 + 10)
        var request = URLRequest(url: URL(string: "https://h.example/x")!)
        request.httpMethod = "POST"
        request.httpBody = Data("abc".utf8)
        let seenLimit = LockedBox<Int64>(0)
        _ = ReactNetworking.start(request, send: { req, limit in
            seenLimit.value = limit
            XCTAssertEqual(req.httpBody, Data("abc".utf8))
            return (body, HTTPURLResponse(url: req.url!, statusCode: 201, httpVersion: nil, headerFields: nil)!)
        }, maxResponseBytes: 4096 * 1024, describe: describe, callbacks: r.callbacks)
        await fulfillment(of: [r.done], timeout: 2)
        XCTAssertEqual(r.events, ["sent 3", "response 201", "data", "data", "data", "complete"])
        XCTAssertEqual(r.data, body)
        XCTAssertNil(r.error)
        XCTAssertEqual(seenLimit.value, 4096 * 1024)
    }

    func testAFailureIsNamedForJS() async {
        let r = Recorder()
        _ = ReactNetworking.start(URLRequest(url: URL(string: "https://h.example/")!), send: { _, _ in
            throw PinVaultError.sslPeerUnverified(message: "pin mismatch")
        }, maxResponseBytes: 10, describe: { e in ((e as? PinVaultError)?.exceptionName ?? "?", "pin mismatch") }, callbacks: r.callbacks)
        await fulfillment(of: [r.done], timeout: 2)
        XCTAssertEqual(r.events, ["complete"])
        XCTAssertEqual(r.error?.domain, "PinVault")
        XCTAssertEqual(r.error?.localizedDescription, "SSLPeerUnverifiedException: pin mismatch")
    }

    func testACancelledRequestTellsRNNothingMore() async throws {
        let r = Recorder()
        r.done.isInverted = true
        let task = ReactNetworking.start(URLRequest(url: URL(string: "https://h.example/")!), send: { req, _ in
            try await Task.sleep(nanoseconds: 300_000_000)
            return (Data("late".utf8), HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!)
        }, maxResponseBytes: 10, describe: describe, callbacks: r.callbacks)
        task.cancel()
        await fulfillment(of: [r.done], timeout: 0.6)
        XCTAssertEqual(r.events, [])
        XCTAssertTrue(task.isCancelled)
    }

    func testAReleaseBuildTakesTheBlocksAddressesOnlyFromTheFile() throws {
        // url: the token and the identity go there, so a declared block names it.
        let urlless = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"]}]}
            """, source: "f")
        assertRefused(#"{"configApis":[{\#(base)}]}"#, native: urlless, "url", "declare url")
        XCTAssertNotNil(try parse(#"{"configApis":[{\#(base)}]}"#, native: urlless, release: false))
        // enrollmentUrl / renewalUrl: the identity goes there as well.
        assertRefused(#"{"configApis":[{\#(base),"enrollmentUrl":"https://h.example:8443/"}]}"#, native: file, "enrollmentUrl", "declare enrollmentUrl")
        assertRefused(#"{"configApis":[{\#(base),"renewalUrl":"https://h.example:8093/"}]}"#, native: file, "renewalUrl", "declare renewalUrl")
        XCTAssertNotNil(try parse(#"{"configApis":[{\#(base),"enrollmentUrl":"https://h.example:8443/","renewalUrl":"https://h.example:8093/"}]}"#,
                                  native: file, release: false))
        let naming = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","enrollmentUrl":"https://h.example:8443/",
              "renewalUrl":"https://h.example:8093/",
              "bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],"signaturePublicKeys":["\(key)"]}]}
            """, source: "f")
        XCTAssertNotNil(try parse(#"{"configApis":[{\#(base),"renewalUrl":"https://h.example:8093/"}]}"#, native: naming))
    }

    func testTheConnectionAddressesAreTheFilesCallInARelease() throws {
        let given = #"{"configApis":[{\#(base)}],"ios":{"resolve":{"mock-tls.sample":"10.0.0.1"}}}"#
        // No ios.resolve in the file: a release build refuses the bundle's map, a debug build takes it.
        assertRefused(given, native: file, "config.ios.resolve", "declare ios.resolve")
        XCTAssertEqual(try parse(given, native: file, release: false).config.resolvedHosts["mock-tls.sample"], "10.0.0.1")
        // The file's map is the value: the bundle may leave it out or repeat it, never change it.
        let pinnedMap = try NativeSecurity.parse("""
            {"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["\(pinA)","\(pinB)"]}],
              "signaturePublicKeys":["\(key)"]}],"ios":{"resolve":{"mock-tls.sample":"10.0.0.1"}}}
            """, source: "f")
        XCTAssertEqual(try parse(#"{"configApis":[{\#(base)}]}"#, native: pinnedMap).config.resolvedHosts["mock-tls.sample"], "10.0.0.1")
        XCTAssertEqual(try parse(#"{"configApis":[{\#(base)}],"ios":{"resolve":{"MOCK-TLS.sample":"10.0.0.1"}}}"#, native: pinnedMap)
                        .config.resolvedHosts["mock-tls.sample"], "10.0.0.1")
        let moved = #"{"configApis":[{\#(base)}],"ios":{"resolve":{"mock-tls.sample":"10.6.6.6"}}}"#
        assertRefused(moved, native: pinnedMap, "config.ios.resolve", "fixed")
        assertRefused(moved, native: pinnedMap, release: false, "config.ios.resolve", "fixed")
        XCTAssertThrowsError(try NativeSecurity.parse(#"{"configApis":[{"id":"a"}],"ios":{"resolv":{}}}"#, source: "f"))
    }

    /// Review 2026-12-12, F6: `PinVault.fetch` refused these, the global fetch / XHR sent them.
    func testACallersHostOrLibraryHeadersAreRefusedOnTheGlobalNetworkingPath() {
        for name in ["Host", "host", "PinVault-Token", "pinvault-proof"] {
            var request = URLRequest(url: URL(string: "https://api.example.com/x")!)
            request.setValue("v", forHTTPHeaderField: name)
            XCTAssertNotNil(ReactNetworking.refusedCallerHeader(request), name)
        }
        var plain = URLRequest(url: URL(string: "https://api.example.com/x")!)
        plain.setValue("Bearer app", forHTTPHeaderField: "Authorization")
        XCTAssertNil(ReactNetworking.refusedCallerHeader(plain))
        XCTAssertNil(ReactNetworking.callerHeaderProblem(plain))
    }

    /// Scan 2026-12-17: the fetch / XHR path. CFNetwork writes such a name as it
    /// is on an HTTP/1.1 connection (tried against a plain listener on macOS).
    func testAHeaderNameThatIsNotOneIsRefusedOnTheGlobalNetworkingPath() {
        for name in ["Host ", "Host\t", "X-A: b\r\nHost", "X-A: b\r\nTransfer-Encoding", "X-A\nHost", "Hôst"] {
            var request = URLRequest(url: URL(string: "https://api.example.com/x")!)
            request.setValue("other.example.org", forHTTPHeaderField: name)
            guard request.allHTTPHeaderFields?.isEmpty == false else { continue }
            let problem = ReactNetworking.callerHeaderProblem(request)
            XCTAssertTrue(problem?.contains("not a header name") == true, String(reflecting: name))
            XCTAssertFalse(problem?.contains("\n") ?? true)
        }
        // What React Native itself and an app set stays allowed.
        var usual = URLRequest(url: URL(string: "https://api.example.com/x")!)
        for (name, value) in ["Content-Type": "application/json; charset=utf-8", "Accept": "*/*", "X-Requested-With": "XMLHttpRequest",
                              "Cookie": "a=b; c=d", "User-Agent": "app/1.0 (iPhone)", "If-None-Match": "\"abc\""] {
            usual.setValue(value, forHTTPHeaderField: name)
        }
        XCTAssertNil(ReactNetworking.callerHeaderProblem(usual))
    }

    /// Scan 2026-12-17 (second reader): the method opens the request line, and
    /// `URLRequest.httpMethod` takes any string — tried against a plain listener,
    /// CFNetwork sent `GET /evil HTTP/1.1`, `Host: evil…` and the real request
    /// line as the value of a header.
    func testAMethodThatIsNotOneIsRefusedOnTheGlobalNetworkingPath() {
        for method in ["GET /EVIL HTTP/1.1\r\nHOST: OTHER.EXAMPLE.ORG\r\nX-REST:", "GE T", "GET\n", "GET\t", ""] {
            var request = URLRequest(url: URL(string: "https://api.example.com/x")!)
            request.httpMethod = method
            guard request.httpMethod == method else { continue }   // Foundation did not take it
            let problem = ReactNetworking.callerHeaderProblem(request)
            XCTAssertTrue(problem?.contains("not an HTTP method") == true, String(reflecting: method))
            XCTAssertFalse(problem?.contains("\n") ?? true)
        }
        for method in ["GET", "POST", "PATCH", "DELETE", "PROPFIND", "M-SEARCH"] {
            var request = URLRequest(url: URL(string: "https://api.example.com/x")!)
            request.httpMethod = method
            XCTAssertNil(ReactNetworking.callerHeaderProblem(request), method)
        }
        // A control character in a value, other than a tab.
        var request = URLRequest(url: URL(string: "https://api.example.com/x")!)
        request.setValue("a\u{1}b", forHTTPHeaderField: "X-App")
        if request.allHTTPHeaderFields?.isEmpty == false {
            XCTAssertNotNil(ReactNetworking.callerHeaderProblem(request))
        }
        var tab = URLRequest(url: URL(string: "https://api.example.com/x")!)
        tab.setValue("a\tb", forHTTPHeaderField: "X-App")
        XCTAssertNil(ReactNetworking.callerHeaderProblem(tab))
    }

    /// Review 2026-12-17, F1: the WebSocket path had no such check, and
    /// SocketRocket puts the request's `Host` on the wire in place of the URL's.
    func testAWebSocketThatSetsHostOrALibraryHeaderIsRefusedBeforeItConnects() {
        for name in ["Host", "host", "HOST", "PinVault-Token", "pinvault-proof"] {
            var request = URLRequest(url: URL(string: "wss://pinned.example.com/ws")!)
            request.setValue("other.example.org", forHTTPHeaderField: name)
            let refusal = ReactNetworking.webSocketHeaderRefusal(request)
            XCTAssertEqual(refusal?.domain, "PinVault", name)
            XCTAssertEqual(refusal?.userInfo["exceptionName"] as? String, "IOException", name)
            XCTAssertTrue(refusal?.localizedDescription.contains("may not set the") == true, name)
        }
        var plain = URLRequest(url: URL(string: "wss://pinned.example.com/ws")!)
        plain.setValue("Bearer app", forHTTPHeaderField: "Authorization")
        plain.setValue("https://app.example.com", forHTTPHeaderField: "Origin")
        plain.setValue("a=b", forHTTPHeaderField: "Cookie")
        XCTAssertNil(ReactNetworking.webSocketHeaderRefusal(plain))
    }

    /// Scan 2026-12-17: `URLRequest` takes any string as a header name, and both
    /// CFNetwork and SocketRocket write it to the wire as it is. "Host " goes out
    /// as `Host : other`, and a name with a line break in it writes a second
    /// `Host:` line (or any other line) into the request — past the check on the
    /// three names above.
    func testAHeaderNameThatIsNotOneIsRefusedOnAWebSocket() {
        for name in ["Host ", "Host\t", " Host", "X-A: b\r\nHost", "X-A\nHost", "X-A: b", "PinVault-Token ", "Ho\u{0}st", "Hôst"] {
            var request = URLRequest(url: URL(string: "wss://pinned.example.com/ws")!)
            request.setValue("other.example.org", forHTTPHeaderField: name)
            guard request.allHTTPHeaderFields?.isEmpty == false else { continue }   // Foundation dropped it itself
            let refusal = ReactNetworking.webSocketHeaderRefusal(request)
            XCTAssertEqual(refusal?.userInfo["exceptionName"] as? String, "IOException", String(reflecting: name))
            XCTAssertFalse(refusal?.localizedDescription.contains("\n") ?? true, "the message carries no line break of the name")
        }
    }
}

final class LockedBox<V>: @unchecked Sendable {
    private let lock = NSLock()
    private var v: V
    init(_ v: V) { self.v = v }
    var value: V {
        get { lock.lock(); defer { lock.unlock() }; return v }
        set { lock.lock(); v = newValue; lock.unlock() }
    }
}
