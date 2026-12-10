import XCTest
@testable import PinVault

/// Port of ConfigApiBlockRulesTest (the parts without ConfigApiClient) and AttestationOptionsTest.
final class ConfigApiBlockTests: XCTestCase {

    private let pins = [HostPin(hostname: "config.example.com", sha256: [pin("A"), pin("B")])]
    // A real key: a block is held to having as many signing keys the library can verify with as it requires.
    private let key = TestSigner().pub

    private func builder(_ url: String = "https://config.example.com") -> ConfigApiBlock.Builder {
        ConfigApiBlock.Builder("api", url: url).bootstrapPins(pins).signaturePublicKey(key)
    }

    private func block(_ configure: (ConfigApiBlock.Builder) -> Void = { _ in }) throws -> ConfigApiBlock {
        let builder = ConfigApiBlock.Builder("api", url: "https://config.example.com:8091").allowUnpinnedConfigApi().allowUnsigned()
        configure(builder)
        return try builder.build()
    }

    // MARK: https and bootstrap pins

    func testABlockBuiltWithTheInitializerIsHeldToTheSameRules() {
        let noPins = ConfigApiBlock(id: "api", configUrl: "https://config.example.com/", bootstrapPins: [])
        XCTAssertTrue(noPins.configurationError()?.contains("bootstrapPins") == true)
        let http = ConfigApiBlock(id: "api", configUrl: "http://config.example.com/", bootstrapPins: pins)
        XCTAssertTrue(http.configurationError()?.contains("configUrl must be an https:// URL") == true)
        XCTAssertNil(ConfigApiBlock(id: "api", configUrl: "https://config.example.com/", bootstrapPins: pins, signaturePublicKey: key).configurationError())
        XCTAssertNil(ConfigApiBlock(id: "api", configUrl: "HTTPS://config.example.com/", bootstrapPins: pins, signaturePublicKey: key).configurationError())
        let onePin = ConfigApiBlock(id: "api", configUrl: "https://c/", bootstrapPins: [HostPin(hostname: "c", sha256: [pin("A")])])
        XCTAssertEqual(onePin.configurationError(), "At least 2 pins required (primary + backup) for hostname: c")
    }

    // A key the library cannot verify with is left out of the count: a block
    // that asks for more signatures than it has usable keys would start and
    // then refuse every config.
    func testABlockMustHaveAsManySigningKeysTheLibraryCanVerifyWithAsItRequires() throws {
        let fixture = try XCTUnwrap(Bundle.module.url(forResource: "spki-classes", withExtension: "json", subdirectory: "Fixtures/parity"))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: fixture)) as? [String: Any])
        let cases = try XCTUnwrap(json["cases"] as? [[String: Any]])
        let rsa = try XCTUnwrap(cases.first { $0["name"] as? String == "RSA 2048" }?["text"] as? String)
        let url = "https://config.example.com/"
        func error(_ keys: [String], _ required: Int) -> String? {
            ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, signaturePublicKeys: keys, requiredSignatures: required).configurationError()
        }
        // One good key and one of another kind, one signature required: fine, the other key signs nothing.
        XCTAssertNil(error([key, rsa], 1))
        // Two required: the raw count allows it, the usable count does not.
        let two = try XCTUnwrap(error([key, rsa], 2))
        XCTAssertTrue(two.contains("requiredSignatures(2)") && two.contains("1 of the 2 configured"), two)
        // The same key written twice is one key.
        XCTAssertNotNil(error([key, "-----BEGIN PUBLIC KEY-----\n\(key)\n-----END PUBLIC KEY-----"], 2))
        // No usable key at all.
        let none = try XCTUnwrap(error(["not-a-key"], 1))
        XCTAssertTrue(none.contains("0 of the 1 configured"), none)
    }

    // A config, a vault file and a key set are checked against their first 16
    // signatures: a block that needs more would start and verify nothing.
    func testABlockCannotAskForMoreSignaturesThanAreEverRead() throws {
        let url = "https://config.example.com/"
        let seventeen = (0..<17).map { _ in TestSigner().pub }
        func error(keys: [String], required: Int = 1, recovery: [String] = [], requiredRecovery: Int = 1) -> String? {
            ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, signaturePublicKeys: keys, requiredSignatures: required,
                           recoveryPublicKeys: recovery, requiredRecoverySignatures: requiredRecovery).configurationError()
        }
        let signing = try XCTUnwrap(error(keys: seventeen, required: 17))
        XCTAssertTrue(signing.contains("at most 16 signatures are read") && signing.contains("requiredSignatures(17)"), signing)
        XCTAssertNil(error(keys: seventeen, required: 16))

        let recovery = try XCTUnwrap(error(keys: [key], recovery: seventeen, requiredRecovery: 17))
        XCTAssertTrue(recovery.contains("at most 16 signatures are read") && recovery.contains("requiredRecoverySignatures(17)"), recovery)
        XCTAssertNil(error(keys: [key], recovery: Array(seventeen.prefix(16)), requiredRecovery: 16))

        // The builder refuses both too.
        assertInvalidConfiguration("at most 16 signatures are read") {
            _ = try ConfigApiBlock.Builder("api", url: url).bootstrapPins(self.pins).signaturePublicKeys(seventeen).requiredSignatures(17).build()
        }
        assertInvalidConfiguration("at most 16 signatures are read") {
            _ = try self.builder().recoveryPublicKeys(seventeen).requiredRecoverySignatures(17).build()
        }
    }

    // The initializer has no checks and its keys default to none: such a block
    // used to start — in a release build too — and run unsigned without ever
    // having said so (security review 2026-11-14, R-01).
    func testABlockBuiltWithTheInitializerWithoutASigningKeyIsRefused() {
        let missing = "Config API 'api': signaturePublicKey is missing — without it no config is verified, so whoever " +
            "answers for the Config API decides the pins. Call allowUnsigned() to accept that (tests, demos)."
        let url = "https://config.example.com/"
        XCTAssertEqual(ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins).configurationError(), missing)
        // A blank key is no key, in either field.
        XCTAssertEqual(ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, signaturePublicKey: "  ").configurationError(), missing)
        XCTAssertEqual(ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, signaturePublicKeys: ["", " "]).configurationError(), missing)
        // Recovery keys rotate signing keys; they are none themselves.
        XCTAssertEqual(ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, recoveryPublicKeys: [key]).configurationError(), missing)

        XCTAssertNil(ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, signaturePublicKey: key).configurationError())
        XCTAssertNil(ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, signaturePublicKeys: [key]).configurationError())
        // The explicit way out is a flag, which the release guard sees.
        XCTAssertNil(ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, allowUnsigned: true).configurationError())
    }

    // A host identity lives in the same store as `host_<hostname>`: a block
    // labelled that way presented, overwrote or deleted the host's
    // certificate. The rule used to live only in the file reader.
    func testTheBuilderAndTheInitializerRefuseALabelThatIsNotABlockLabel() {
        let url = "https://config.example.com/"
        for (bad, expected) in [
            ("host_api.bank.com", "must not start with 'host_'"),
            ("host_x", "must not start with 'host_'"),
            ("", "must not be empty"),
            (String(repeating: "a", count: 129), "at most 128"),
            ("kimlik-ç", "printable ASCII"),
            ("tab\there", "printable ASCII"),
        ] {
            XCTAssertThrowsError(try builder().clientCertLabel(bad).build(), bad) { error in
                let message = ErrorMessage.of(error) ?? "\(error)"
                XCTAssertTrue(message.contains("clientCertLabel") && message.contains(expected), message)
            }
            let made = ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, signaturePublicKey: key, clientCertLabel: bad)
            XCTAssertTrue(made.configurationError()?.contains(expected) == true, "\(bad): \(made.configurationError() ?? "accepted")")
        }
        for good in ["default", "acme", String(repeating: "a", count: 128), "Host_x", "x host_", "my label"] {
            XCTAssertEqual(try builder().clientCertLabel(good).build().clientCertLabel, good)
            let made = ConfigApiBlock(id: "api", configUrl: url, bootstrapPins: pins, signaturePublicKey: key, clientCertLabel: good)
            XCTAssertNil(made.configurationError(), good)
        }
        // The file reader's rule is this one.
        for label in ["host_x", "", String(repeating: "a", count: 129), "é", "acme"] {
            XCTAssertEqual(SecurityFile.clientCertLabelProblem(label), ConfigApiBlock.clientCertLabelProblem(label))
        }
    }

    func testAllowUnpinnedConfigApiDoesNotExcuseTheMissingSigningKey() {
        // The pin rules used to return early for such a block, before anything after them was looked at.
        let unpinned = ConfigApiBlock(id: "api", configUrl: "http://10.0.2.2:8090/", bootstrapPins: [], allowUnpinnedConfigApi: true)
        XCTAssertTrue(unpinned.configurationError()?.contains("signaturePublicKey is missing") == true)
        let signed = ConfigApiBlock(id: "api", configUrl: "http://10.0.2.2:8090/", bootstrapPins: [], signaturePublicKey: key,
                                    allowUnpinnedConfigApi: true)
        XCTAssertNil(signed.configurationError())
        let both = ConfigApiBlock(id: "api", configUrl: "http://10.0.2.2:8090/", bootstrapPins: [], allowUnsigned: true,
                                  allowUnpinnedConfigApi: true)
        XCTAssertNil(both.configurationError())
        // And the pin rules still come first for a block that did not opt out of them.
        let neither = ConfigApiBlock(id: "api", configUrl: "http://10.0.2.2:8090/", bootstrapPins: pins)
        XCTAssertTrue(neither.configurationError()?.contains("configUrl must be an https:// URL") == true)
    }

    // Requests are base + path: without the slash "https://api.example.com" +
    // "api/v1/…" names the host "api.example.comapi".
    func testTheInitializerAddsTheTrailingSlashTheBuilderAdds() throws {
        let bare = ConfigApiBlock(id: "api", configUrl: "https://config.example.com", bootstrapPins: pins, signaturePublicKey: key,
                                  renewalUrl: "https://config.example.com:8093", enrollmentUrl: "https://config.example.com:8091")
        XCTAssertEqual(bare.configUrl, "https://config.example.com/")
        XCTAssertEqual(bare.renewalUrl, "https://config.example.com:8093/")
        XCTAssertEqual(bare.enrollmentUrl, "https://config.example.com:8091/")
        let built = try builder().renewalUrl("https://config.example.com:8093").enrollmentUrl("https://config.example.com:8091/").build()
        XCTAssertEqual(built.configUrl, bare.configUrl)
        XCTAssertEqual(built.renewalUrl, bare.renewalUrl)
        XCTAssertEqual(built.enrollmentUrl, bare.enrollmentUrl)
        let slashed = ConfigApiBlock(id: "api", configUrl: "https://config.example.com/", bootstrapPins: pins)
        XCTAssertEqual(slashed.configUrl, "https://config.example.com/", "nothing is added twice")
        XCTAssertNil(slashed.renewalUrl)
    }

    func testAnAbsurdCertificateLifetimeCapDoesNotOverflow() {
        XCTAssertEqual(ClientCertRenewer.maxLifetimeMs(825), 825 * 86_400_000)
        XCTAssertEqual(ClientCertRenewer.maxLifetimeMs(Int.max), Int64.max / 2)
        XCTAssertEqual(ClientCertRenewer.maxLifetimeMs(Int.min), Int64.min / 2)
        XCTAssertGreaterThan(ClientCertRenewer.maxLifetimeMs(Int.max) + ClientCertRenewer.lifetimeSlackMs, 0)
    }

    func testEnrollmentAndRenewalURLsMustBeHttpsToo() throws {
        XCTAssertTrue(try builder().enrollmentUrl("http://config.example.com:8091").build().configurationError()?.contains("enrollmentUrl") == true)
        XCTAssertTrue(try builder().renewalUrl("http://config.example.com:8093").build().configurationError()?.contains("renewalUrl") == true)
        let both = try builder().enrollmentUrl("https://config.example.com:8091").renewalUrl("https://config.example.com:8093").build()
        XCTAssertNil(both.configurationError())
        XCTAssertEqual(both.enrollmentUrl, "https://config.example.com:8091/")
        XCTAssertEqual(both.renewalUrl, "https://config.example.com:8093/")
        assertInvalidConfiguration("renewalUrl must not be blank") { _ = try self.builder().renewalUrl(" ").build() }
        assertInvalidConfiguration("enrollmentUrl must not be blank") { _ = try self.builder().enrollmentUrl("").build() }
    }

    func testAllowUnpinnedConfigApiIsTheExplicitWayOut() throws {
        let block = try ConfigApiBlock.Builder("api", url: "http://10.0.2.2:8090").allowUnsigned().allowUnpinnedConfigApi().build()
        XCTAssertTrue(block.allowUnpinnedConfigApi)
        XCTAssertNil(block.configurationError())
        XCTAssertNoThrow(try PinVaultConfig.Builder().configApi("api", url: "http://10.0.2.2:8090") { $0.allowUnsigned().allowUnpinnedConfigApi() }.build())
        assertInvalidConfiguration("bootstrapPins") {
            _ = try PinVaultConfig.Builder().configApi("api", url: "https://config.example.com") { $0.allowUnsigned() }.build()
        }
    }

    // MARK: serverScope

    func testServerScopeIsCarriedOnTheBlockAndOffByDefault() throws {
        XCTAssertNil(try builder().build().serverScope)
        let scoped = try builder().serverScope(" default-tls ").build()
        XCTAssertEqual(scoped.serverScope, "default-tls")
        XCTAssertNotEqual(scoped, try builder().build())
        assertInvalidConfiguration("serverScope must not be blank") { _ = try self.builder().serverScope("  ").build() }
    }

    // MARK: clientCertHosts, clientCaPins, lifetimes, renewal threshold

    func testClientCertHostsTakeHostPortOrHttpsURLsAndNothingWithoutAPort() throws {
        let block = try builder().clientCertHosts("api.example.com:8092", "https://mtls.example.com:9443/").build()
        XCTAssertEqual(block.clientCertHosts, ["https://api.example.com:8092/", "https://mtls.example.com:9443/"])
        for bad in ["api.example.com", "http://api.example.com:80/", "https://api.example.com/"] {
            assertInvalidConfiguration("clientCertHosts: '\(bad)'") { _ = try self.builder().clientCertHosts(bad).build() }
        }
    }

    /// The ":1" in `https://user:1@host/` is user info, not a port: it used to pass as "has a port".
    func testClientCertHostsRefuseUserInfoAndNeedARealPort() throws {
        for bad in ["https://user:1@api.example.com/", "https://user:1@api.example.com:443/", "https://api.example.com:0/",
                    "https://api.example.com:65536/", "https://api.example.com:/", "api.example.com:x1", "https://:443/"] {
            assertInvalidConfiguration("clientCertHosts: '\(bad)'") { _ = try self.builder().clientCertHosts(bad).build() }
        }
        let block = try builder().clientCertHosts("https://api.example.com:65535/path", "api.example.com:1").build()
        XCTAssertEqual(block.clientCertHosts, ["https://api.example.com:65535/path", "https://api.example.com:1/"])
    }

    func testClientCaPinsAreNormalisedBase64SHA256() throws {
        let raw = Data(repeating: 0xAB, count: 32)
        let standard = Base64.encode(raw)
        let block = try builder().clientCaPins("sha256/" + standard, " \(standard) ", Base64.encodeURL(raw)).build()
        XCTAssertEqual(block.clientCaPins, [standard])
        assertInvalidConfiguration("clientCaPins: 'short' is not a Base64 SHA-256 hash (44 characters)") {
            _ = try self.builder().clientCaPins("short").build()
        }
    }

    func testLifetimeAndThresholdLimits() throws {
        XCTAssertEqual(try builder().build().maxClientCertLifetimeDays, 825)
        XCTAssertEqual(try builder().maxClientCertLifetimeDays(120).build().maxClientCertLifetimeDays, 120)
        assertInvalidConfiguration("maxClientCertLifetimeDays must be at least 1") { _ = try self.builder().maxClientCertLifetimeDays(0).build() }
        XCTAssertEqual(try builder().build().clientCertRenewalThreshold, 1.0 / 3)
        XCTAssertEqual(try builder().clientCertRenewalThreshold(0.5).build().clientCertRenewalThreshold, 0.5)
        for bad in [0.0, 1.0, -0.1, 1.5] {
            assertInvalidConfiguration("clientCertRenewalThreshold must be between 0 and 1 (exclusive)") {
                _ = try self.builder().clientCertRenewalThreshold(bad).build()
            }
        }
        XCTAssertFalse(try builder().disableClientCertRenewal().build().clientCertRenewalEnabled)
        XCTAssertFalse(try builder().build().allowServerGeneratedKey)
        XCTAssertTrue(try builder().allowServerGeneratedKey().build().allowServerGeneratedKey)
    }

    func testEndpointsAreTrimmedExceptTheEnrollmentEndpoint() throws {
        let block = try builder()
            .clientCertEndpoint("/api/v1/client-certs")
            .vaultReportEndpoint("/api/v1/vault/report")
            .enrollmentEndpoint("/api/v1/client-certs/enroll")
            .build()
        XCTAssertEqual(block.clientCertEndpoint, "api/v1/client-certs")
        XCTAssertEqual(block.vaultReportEndpoint, "api/v1/vault/report")
        XCTAssertEqual(block.enrollmentEndpoint, "/api/v1/client-certs/enroll", "Kotlin does not trim it either")
    }

    // MARK: Attestation options (AttestationOptionsTest)

    func testAttestationIsOffByDefaultWithAFiveMinuteIntervalAndNoTokenHosts() throws {
        let plain = try block()
        XCTAssertFalse(plain.attestationEnabled)
        XCTAssertEqual(plain.attestationIntervalMs, 5 * 60_000)
        XCTAssertTrue(plain.tokenHosts.isEmpty)

        let attesting = try block { $0.attestation().attestationInterval(2, .minutes).tokenHosts("API.Example.com", "*.cdn.example.com:443") }
        XCTAssertTrue(attesting.attestationEnabled)
        XCTAssertEqual(attesting.attestationIntervalMs, 120_000)
        XCTAssertEqual(attesting.tokenHosts, ["api.example.com", "*.cdn.example.com:443"])
        XCTAssertEqual(try block { $0.tokenHosts(["api.example.com", "api.example.com"]) }.tokenHosts, ["api.example.com"])
    }

    func testTheIntervalIsAtLeastAMinute() throws {
        assertInvalidConfiguration("1 minute") { _ = try self.block { $0.attestationInterval(59, .seconds) } }
        XCTAssertEqual(try block { $0.attestationInterval(60, .seconds) }.attestationIntervalMs, 60_000)
    }

    func testTokenHostsAreHostPatterns() {
        for bad in ["https://api.example.com/", "*.com", "api example.com", ""] {
            do {
                _ = try block { $0.tokenHosts(bad) }
                XCTFail("'\(bad)' should be refused")
            } catch let PinVaultError.invalidConfiguration(message) {
                XCTAssertTrue(message.hasPrefix("tokenHosts:"), message)
            } catch {
                XCTFail("\(error)")
            }
        }
    }

    func testTheAttestationFieldsTakePartInEquality() throws {
        let a = try block { $0.attestation() }
        let b = try block { $0.attestation() }
        XCTAssertEqual(a, b)
        XCTAssertEqual(a.hashValue, b.hashValue)
        XCTAssertNotEqual(a, try block())
        XCTAssertNotEqual(a, try block { $0.attestation().tokenHosts("api.example.com") })
        XCTAssertNotEqual(a, try block { $0.attestation().attestationInterval(1, .minutes) })
    }
}
