import Foundation
import XCTest
@testable import PinVault

/// Port of SignatureTrustTest: several trusted keys, m-of-n, and signing-key
/// sets signed by offline recovery keys (rotation and revocation without an
/// app update).
final class SignatureTrustTests: XCTestCase {

    private let a = TestSigner()
    private let b = TestSigner()
    private let c = TestSigner()
    private let recovery = TestSigner()
    private let recovery2 = TestSigner()

    private let payload = #"{"version":3,"pins":[],"issuedAt":1,"expiresAt":2}"#

    private func keySet(
        version: Int,
        keys: [String],
        signers: [TestSigner]? = nil,
        required: Int? = nil,
        type: String = SignatureTrust.keySetType
    ) -> SignedKeySet {
        let body = keySetPayload(type: type, version: version, keys: keys, requiredSignatures: required)
        return SignedKeySet(payload: body, signatures: (signers ?? [recovery]).map { $0.entry(body) })
    }

    private func newStore() -> SigningKeyStore {
        SigningKeyStore(prefs: InMemoryPreferences())
    }

    private func trust(
        keys: [String]? = nil,
        required: Int = 1,
        recoveryKeys: [String]? = nil,
        recoveryRequired: Int = 1,
        store: SigningKeyStore? = nil
    ) -> SignatureTrust {
        SignatureTrust(
            configApiId: "default", builtInKeys: keys ?? [a.pub], builtInThreshold: required,
            recoveryKeys: recoveryKeys ?? [recovery.pub], recoveryThreshold: recoveryRequired, store: store
        )
    }

    // ── Several keys, m-of-n ────────────────────────────────────────────

    func testASingleTrustedKeyAcceptsItsOwnSignatureAndNothingElse() throws {
        let t = trust(recoveryKeys: [])
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok)
        XCTAssertFalse(try t.verifyConfig(payload: payload, entries: [b.entry(payload)]).ok)
        XCTAssertFalse(try t.verifyConfig(payload: payload + " ", entries: [a.entry(payload)]).ok)
    }

    func testAnyOfSeveralTrustedKeysMaySignWhenOneSignatureIsRequired() throws {
        let t = trust(keys: [a.pub, b.pub], recoveryKeys: [])
        let result = try t.verifyConfig(payload: payload, entries: [b.entry(payload)])
        XCTAssertTrue(result.ok)
        XCTAssertEqual(result.signedBy, [b.id])
        XCTAssertEqual(try t.status().lastConfigSignedBy, [b.id])
    }

    func testAWrongOrMissingKeyIdHintDoesNotTurnAGoodSignatureBad() throws {
        let t = trust(keys: [a.pub, b.pub], recoveryKeys: [])
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [b.entry(payload, keyId: a.id)]).ok)
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [b.entry(payload, keyId: nil)]).ok)
    }

    func testMOfNCountsDistinctKeysNotSignatures() throws {
        let t = trust(keys: [a.pub, b.pub, c.pub], required: 2, recoveryKeys: [])
        let byA = a.entry(payload)

        let one = try t.verifyConfig(payload: payload, entries: [byA, byA])
        XCTAssertFalse(one.ok, "the same key twice is still one signer")
        XCTAssertTrue(one.detail.contains("1 of 2 required signatures valid"), one.detail)

        let two = try t.verifyConfig(payload: payload, entries: [byA, c.entry(payload)])
        XCTAssertTrue(two.ok)
        XCTAssertEqual(Set(two.signedBy), [a.id, c.id])
    }

    // ── Signing-key sets ────────────────────────────────────────────────

    func testARecoverySignedKeySetReplacesTheCompiledInKeysAndRevokesTheOldOne() throws {
        let t = trust(store: newStore())

        try t.applyKeySetUpdate(keySet(version: 1, keys: [b.pub]))

        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [b.entry(payload)]).ok, "the new key is trusted")
        let old = try t.verifyConfig(payload: payload, entries: [a.entry(payload)])
        XCTAssertFalse(old.ok, "the key left out of the set is revoked")
        XCTAssertTrue(old.detail.contains("revoked by signing-key set v1"), old.detail)
        XCTAssertEqual(old.detail, " Signed by a key revoked by signing-key set v1 (\(a.id)).")

        let status = try t.status()
        XCTAssertEqual(status.keySetVersion, 1)
        XCTAssertEqual(status.trustedKeyIds, [b.id])
        XCTAssertEqual(status.recoveryKeyIds, [recovery.id])
    }

    func testAnAppliedKeySetSurvivesANewProcessAndIsReVerifiedOnLoad() throws {
        let store = newStore()
        try trust(store: store).applyKeySetUpdate(keySet(version: 2, keys: [b.pub]))

        let reloaded = trust(store: store)
        XCTAssertEqual(try reloaded.keySetVersion(), 2)
        XCTAssertEqual(try reloaded.trustedKeys(), [b.pub])

        // A build shipping different recovery keys no longer vouches for the
        // stored set → back to its own compiled-in keys.
        let otherBuild = trust(recoveryKeys: [recovery2.pub], store: store)
        XCTAssertEqual(try otherBuild.keySetVersion(), 0)
        XCTAssertEqual(try otherBuild.trustedKeys(), [a.pub])
    }

    func testAnOlderOrEqualKeySetIsIgnored() throws {
        let t = trust(store: newStore())
        XCTAssertTrue(try t.applyKeySetUpdate(keySet(version: 3, keys: [b.pub])))
        XCTAssertFalse(try t.applyKeySetUpdate(keySet(version: 2, keys: [c.pub])))
        XCTAssertFalse(try t.applyKeySetUpdate(keySet(version: 3, keys: [c.pub])))
        XCTAssertEqual(try t.keySetVersion(), 3)
        XCTAssertEqual(try t.trustedKeys(), [b.pub])
    }

    func testAKeySetSignedByASigningKeyInsteadOfARecoveryKeyIsRejected() throws {
        let store = newStore()
        let t = trust(store: store)
        // Whoever stole signing key A tries to trust their own key C.
        let message = assertSecurityRefusal("0 of 1 required recovery signature") {
            try t.applyKeySetUpdate(keySet(version: 9, keys: [c.pub], signers: [a]))
        }
        XCTAssertEqual(message, "Signing-key set rejected — 0 of 1 required recovery signature(s) valid. Keeping the current signing keys.")
        XCTAssertEqual(try t.keySetVersion(), 0)
        XCTAssertNil(try store.load("default"), "nothing may be persisted")
    }

    func testMalformedKeySetsAreRejected() throws {
        let cases: [(String, SignedKeySet, String)] = [
            ("wrong type", keySet(version: 1, keys: [b.pub], type: "something-else"),
             "Signing-key set rejected — type 'something-else' is not 'pinvault-signing-keys'."),
            ("no keys", keySet(version: 1, keys: []), "Signing-key set rejected — it lists no signing key this library verifies with."),
            ("recovery key as signing key", keySet(version: 1, keys: [b.pub, recovery.pub]),
             "Signing-key set rejected — a recovery key may not be a signing key."),
            ("more signatures than keys", keySet(version: 1, keys: [b.pub], required: 2),
             "Signing-key set rejected — it requires 2 signatures but lists only 1 key(s) this library verifies with."),
            ("zero version", keySet(version: 0, keys: [b.pub]), "Signing-key set rejected — version must be positive."),
            ("not a key", keySet(version: 1, keys: ["MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEnotakey"]),
             "Signing-key set rejected — not a public key: MFkwEwYHKoZIzj0C…"),
            ("too many keys", keySet(version: 1, keys: (0..<33).map { _ in TestSigner().pub }),
             "Signing-key set rejected — more than 32 keys."),
            ("not JSON", signedSet("not json"), "Signing-key set rejected — the top level must be a JSON object"),
            ("no payload", SignedKeySet(payload: "", signatures: []), "Signing-key set rejected — it has no payload."),
        ]
        for (name, set, expected) in cases {
            let t = trust(store: newStore())
            let message = assertSecurityRefusal { try t.applyKeySetUpdate(set) }
            XCTAssertEqual(message, expected, name)
            XCTAssertEqual(try t.keySetVersion(), 0, "\(name): nothing applied")
        }
    }

    private func signedSet(_ body: String) -> SignedKeySet {
        SignedKeySet(payload: body, signatures: [recovery.entry(body)])
    }

    func testAKeySetCanRaiseTheSignatureCountButNeverLowerItBelowTheApps() throws {
        let raised = trust(keys: [a.pub], store: newStore())
        try raised.applyKeySetUpdate(keySet(version: 1, keys: [b.pub, c.pub], required: 2))
        XCTAssertEqual(try raised.requiredSignatures(), 2)

        let floor = trust(keys: [a.pub, b.pub], required: 2, store: newStore())
        try floor.applyKeySetUpdate(keySet(version: 1, keys: [b.pub, c.pub], required: 1))
        XCTAssertEqual(try floor.requiredSignatures(), 2)
    }

    func testAKeySetIsIgnoredWhenTheAppConfiguredNoRecoveryKeys() throws {
        let t = trust(recoveryKeys: [], store: newStore())
        XCTAssertFalse(try t.applyKeySetUpdate(keySet(version: 1, keys: [b.pub])))
        XCTAssertEqual(try t.trustedKeys(), [a.pub])
        XCTAssertEqual(try t.keySetVersion(), 0)
    }

    func testTwoRequiredRecoverySignaturesNeedTwoDistinctRecoveryKeys() throws {
        let t = trust(recoveryKeys: [recovery.pub, recovery2.pub], recoveryRequired: 2, store: newStore())
        assertSecurityRefusal("1 of 2 required recovery signature") {
            try t.applyKeySetUpdate(keySet(version: 1, keys: [b.pub]))
        }
        try t.applyKeySetUpdate(keySet(version: 1, keys: [b.pub], signers: [recovery, recovery2]))
        XCTAssertEqual(try t.keySetVersion(), 1)
    }

    func testVaultCanonicalSignaturesFollowTheSameTrust() throws {
        let t = trust(keys: [a.pub, b.pub], required: 2, recoveryKeys: [])
        let content = Data("bytes".utf8)
        let canonical = ConfigSignatureVerifier.vaultCanonical(key: "f", version: 4, plaintext: content)
        XCTAssertFalse(try t.verifyVaultFile(key: "f", version: 4, plaintext: content, entries: [a.entry(canonical)]).ok)
        XCTAssertTrue(try t.verifyVaultFile(key: "f", version: 4, plaintext: content, entries: [a.entry(canonical), b.entry(canonical)]).ok)

        // v2 names the Config API: a v1 signature does not count for it.
        let v2 = ConfigSignatureVerifier.vaultCanonicalV2(configApiId: "api", key: "f", version: 4, plaintext: content)
        XCTAssertFalse(try t.verifyVaultFile(key: "f", version: 4, plaintext: content,
                                             entries: [a.entry(canonical), b.entry(canonical)], serverScope: "api").ok)
        XCTAssertTrue(try t.verifyVaultFile(key: "f", version: 4, plaintext: content,
                                            entries: [a.entry(v2), b.entry(v2)], serverScope: "api").ok)
    }

    // ── Canonical keys ──────────────────────────────────────────────────

    func testTwoSpellingsOfOneKeyAreOneSignerSoTheyCannotSatisfy2OfNAlone() throws {
        // Same key as single-line Base64, with a trailing newline, and as PEM.
        let t = trust(keys: [a.pub, a.pub + "\n", a.pem, b.pub], required: 2, recoveryKeys: [])
        XCTAssertEqual(try t.trustedKeys().count, 2)

        // Two different signatures from the one private key.
        let result = try t.verifyConfig(payload: payload, entries: [a.entry(payload, keyId: nil), a.entry(payload, keyId: nil)])
        XCTAssertFalse(result.ok, "one private key must not count twice")
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [a.entry(payload), b.entry(payload)]).ok)
    }

    func testARecoveryKeySpelledDifferentlyIsStillRefusedAsASigningKey() throws {
        let t = trust(store: newStore())
        assertSecurityRefusal("recovery key may not be a signing key") {
            try t.applyKeySetUpdate(keySet(version: 1, keys: [b.pub, recovery.pem]))
        }
    }

    func testMalformedConfiguredKeysFailClosedInsteadOfLookingUnsigned() throws {
        let t = SignatureTrust(configApiId: "default", builtInKeys: ["not-a-key"], builtInThreshold: 1,
                               recoveryKeys: [], recoveryThreshold: 1, store: nil)
        XCTAssertTrue(t.isEnabled, "a configured block stays enabled")
        XCTAssertFalse(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok)
    }

    func testTheStoredSetRoundTripsAsTheModelClassAndSurvivesAConfigWipe() throws {
        let directory = try temporaryStoreDirectory(self)
        let environment = SecureStoreEnvironment(directory: directory)
        let store = try SigningKeyStore.open(environment: environment)
        let set = keySet(version: 4, keys: [b.pub])
        try store.save("default", set)
        XCTAssertEqual(try store.load("default"), set)

        // Wiping the CONFIG store touches a different file. The key set, and
        // the revocation in it, stays.
        try CertificateConfigStore.open(prefsName: "ssl_cert_config_default", environment: environment).wipeAll()
        XCTAssertEqual(try trust(store: try SigningKeyStore.open(environment: environment)).keySetVersion(), 4)
        XCTAssertTrue(FileManager.default.fileExists(atPath: directory.appendingPathComponent("pinvault_secure_signing_keys.plist").path))
    }

    // ── A key set may name the Config API it is for (C5) ────────────────

    private func scopedKeySet(_ version: Int, _ keys: [String], configApiId: String?) -> SignedKeySet {
        let body = keySetPayload(version: version, keys: keys, configApiId: configApiId)
        return SignedKeySet(payload: body, signatures: [recovery.entry(body)])
    }

    // A server relays ONE set to all of its Config APIs: a set that is bound at
    // all has to name each of them (configApiIds).
    func testAKeySetMayListEveryConfigApiItIsFor() throws {
        func listed(_ version: Int, _ key: String, _ ids: [String], single: String? = nil) -> SignedKeySet {
            let body = keySetPayload(version: version, keys: [key], configApiId: single, configApiIds: ids)
            return SignedKeySet(payload: body, signatures: [recovery.entry(body)])
        }
        let tls = SignatureTrust(configApiId: "default", builtInKeys: [a.pub], builtInThreshold: 1,
                                 recoveryKeys: [recovery.pub], recoveryThreshold: 1, store: newStore(), serverScope: "prod-tls")
        let mtls = SignatureTrust(configApiId: "mtls", builtInKeys: [a.pub], builtInThreshold: 1,
                                  recoveryKeys: [recovery.pub], recoveryThreshold: 1, store: newStore(), serverScope: "prod-mtls")
        let set = listed(1, b.pub, ["prod-tls", "prod-mtls"])
        XCTAssertTrue(try tls.applyKeySetUpdate(set))
        XCTAssertTrue(try mtls.applyKeySetUpdate(set), "the same set serves the server's other Config API")

        let message = assertSecurityRefusal("made for Config API 'staging-tls', 'staging-mtls'") {
            try tls.applyKeySetUpdate(listed(2, c.pub, ["staging-tls", "staging-mtls"]))
        }
        XCTAssertEqual(message, "Signing-key set rejected — it was made for Config API 'staging-tls', 'staging-mtls', this block is 'prod-tls' (serverScope).")
        XCTAssertEqual(try tls.keySetVersion(), 1)
        XCTAssertTrue(try tls.applyKeySetUpdate(listed(2, c.pub, ["other"], single: "prod-tls")), "the single field still counts beside the list")
    }

    // The same exact comparison as the config's scope: a set made for a Config
    // API whose id merely renders like this block's is another deployment's set.
    func testAKeySetForAnIdThatOnlyLooksLikeTheBlocksIsRefused() throws {
        let precomposed = "caf\u{E9}"
        let decomposed = "cafe\u{301}"
        let t = SignatureTrust(configApiId: "default", builtInKeys: [a.pub], builtInThreshold: 1,
                               recoveryKeys: [recovery.pub], recoveryThreshold: 1, store: newStore(), serverScope: precomposed)
        assertSecurityRefusal("made for Config API") {
            try t.applyKeySetUpdate(self.scopedKeySet(1, [self.b.pub], configApiId: decomposed))
        }
        XCTAssertEqual(try t.keySetVersion(), 0)
        // Both spellings listed: the one that is this block's still counts.
        let body = keySetPayload(version: 1, keys: [b.pub], configApiIds: [decomposed, precomposed])
        XCTAssertTrue(try t.applyKeySetUpdate(SignedKeySet(payload: body, signatures: [recovery.entry(body)])))
    }

    func testAKeySetMadeForAnotherConfigApiIsRefusedByAScopedBlock() throws {
        let t = SignatureTrust(configApiId: "default", builtInKeys: [a.pub], builtInThreshold: 1,
                               recoveryKeys: [recovery.pub], recoveryThreshold: 1, store: newStore(), serverScope: "prod-tls")
        let message = assertSecurityRefusal("made for Config API 'staging-tls'") {
            try t.applyKeySetUpdate(scopedKeySet(1, [b.pub], configApiId: "staging-tls"))
        }
        XCTAssertEqual(message, "Signing-key set rejected — it was made for Config API 'staging-tls', this block is 'prod-tls' (serverScope).")
        XCTAssertEqual(try t.keySetVersion(), 0)

        XCTAssertTrue(try t.applyKeySetUpdate(scopedKeySet(1, [b.pub], configApiId: "prod-tls")))
        XCTAssertTrue(try t.applyKeySetUpdate(scopedKeySet(2, [c.pub], configApiId: nil)),
                      "a set that names no Config API is accepted as before")
        XCTAssertEqual(try t.keySetVersion(), 2)
    }

    func testABlockWithoutServerScopeIgnoresTheField() throws {
        let t = SignatureTrust(configApiId: "default", builtInKeys: [a.pub], builtInThreshold: 1,
                               recoveryKeys: [recovery.pub], recoveryThreshold: 1, store: newStore())
        XCTAssertTrue(try t.applyKeySetUpdate(scopedKeySet(1, [b.pub], configApiId: "anything")))
    }

    func testTheTrustAnchorsFingerprintChangesOnlyWithTheCompiledInKeys() throws {
        let base = trust().anchorsFingerprint()
        XCTAssertEqual(base, SignatureTrust(configApiId: "x", builtInKeys: [a.pub], builtInThreshold: 1,
                                            recoveryKeys: [recovery.pub], recoveryThreshold: 1, store: nil).anchorsFingerprint(),
                       "the same anchors, whatever the block")
        XCTAssertEqual(trust(keys: [a.pub, b.pub]).anchorsFingerprint(), trust(keys: [b.pub, a.pub]).anchorsFingerprint(),
                       "order does not matter")
        XCTAssertNotEqual(base, trust(keys: [b.pub]).anchorsFingerprint())
        XCTAssertNotEqual(base, trust(keys: [a.pub, b.pub], required: 2).anchorsFingerprint())
        XCTAssertNotEqual(base, trust(recoveryKeys: [recovery2.pub]).anchorsFingerprint())
        // A key set applied over the air does not change it.
        let t = trust(store: newStore())
        try t.applyKeySetUpdate(keySet(version: 1, keys: [b.pub]))
        XCTAssertEqual(t.anchorsFingerprint(), base)
    }

    // ── iOS: the block factory ──────────────────────────────────────────

    func testForBlockFollowsTheBlocksConfiguration() throws {
        let block = try ConfigApiBlock.Builder("api", url: "https://api.test/")
            .bootstrapPins([HostPin(hostname: "api.test", sha256: [pin("A"), pin("B")])])
            .signaturePublicKeys(a.pub, b.pub)
            .requiredSignatures(2)
            .recoveryPublicKeys(recovery.pub)
            .serverScope("prod")
            .build()
        let t = try XCTUnwrap(SignatureTrust.forBlock(block, store: newStore()))
        let status = try t.status()
        XCTAssertEqual(status.configApiId, "api")
        XCTAssertEqual(status.trustedKeyIds, [a.id, b.id])
        XCTAssertEqual(status.requiredSignatures, 2)
        XCTAssertEqual(status.recoveryKeyIds, [recovery.id])
        assertSecurityRefusal("made for Config API 'staging'") {
            try t.applyKeySetUpdate(self.scopedKeySet(1, [self.c.pub], configApiId: "staging"))
        }

        let unsigned = try ConfigApiBlock.Builder("open", url: "https://api.test/")
            .bootstrapPins([HostPin(hostname: "api.test", sha256: [pin("A"), pin("B")])])
            .allowUnsigned()
            .build()
        XCTAssertNil(SignatureTrust.forBlock(unsigned, store: nil))
        XCTAssertTrue(try SignatureTrust.single(configApiId: "default", key: a.pub).verifyConfig(payload: payload, entries: [a.entry(payload)]).ok)
    }

    // ── Keys of a kind this library does not know, and keys that are no keys (SpkiKeys) ──

    /// A key from the shared cases (`Fixtures/parity/spki-classes.json`) by its name.
    private func sharedKey(_ name: String) throws -> String {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "spki-classes", withExtension: "json", subdirectory: "Fixtures/parity"))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let cases = try XCTUnwrap(json["cases"] as? [[String: Any]])
        return try XCTUnwrap(cases.first { $0["name"] as? String == name }?["text"] as? String, name)
    }

    private func rsa() throws -> String { try sharedKey("RSA 2048") }
    private func compressed() throws -> String { try sharedKey("P-256, compressed point") }

    func testAKeyOfAnUnknownKindInAKeySetIsSkippedNotAReasonToRefuseTheSet() throws {
        let t = trust(store: newStore())
        XCTAssertTrue(try t.applyKeySetUpdate(keySet(version: 1, keys: [b.pub, try rsa()])))
        XCTAssertEqual(try t.trustedKeys(), [b.pub])
        XCTAssertEqual(try t.requiredSignatures(), 1)
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [b.entry(payload)]).ok)
        XCTAssertFalse(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok, "the set replaced the compiled-in key")
    }

    func testAKeySetNeedsAsManyKeysTheLibraryVerifiesWithAsItRequires() throws {
        let cases: [(String, SignedKeySet)] = [
            ("two required, one usable", keySet(version: 1, keys: [b.pub, try rsa()], required: 2)),
            ("only a key of an unknown kind", keySet(version: 1, keys: [try rsa()])),
        ]
        for (name, set) in cases {
            let t = trust(store: newStore())
            XCTAssertNotNil(assertSecurityRefusal { try t.applyKeySetUpdate(set) }, name)
            XCTAssertEqual(try t.keySetVersion(), 0, "\(name): nothing applied")
            XCTAssertEqual(try t.trustedKeys(), [a.pub], "\(name): the compiled-in key stays")
        }
    }

    func testAKeyThatIsNoKeyRefusesTheWholeSet() throws {
        let cases: [(String, String)] = [
            ("a compressed point", try compressed()),
            ("empty text", ""),
            ("text that is not Base64", "!!not-a-key!!"),
            ("a key with a byte after it", try sharedKey("one byte after the key")),
        ]
        for (name, key) in cases {
            let t = trust(store: newStore())
            XCTAssertNotNil(assertSecurityRefusal { try t.applyKeySetUpdate(keySet(version: 1, keys: [b.pub, key])) }, name)
            XCTAssertEqual(try t.keySetVersion(), 0, "\(name): nothing applied")
        }
    }

    func testARecoveryKeyOfAnUnknownKindStillMayNotBeListedAsASigningKey() throws {
        let t = trust(recoveryKeys: [recovery.pub, try rsa()], store: newStore())
        let message = assertSecurityRefusal { try t.applyKeySetUpdate(keySet(version: 1, keys: [b.pub, try rsa()])) }
        XCTAssertEqual(message, "Signing-key set rejected — a recovery key may not be a signing key.")
    }

    func testAStoredSetWhoseKeyListThisLibraryRefusesDoesNotBringTheCompiledInKeysBack() throws {
        let store = newStore()
        // As an earlier library stored it: signed by the recovery key, listing a key that is no key today.
        try store.save("default", keySet(version: 4, keys: [try compressed()]))

        let t = trust(store: store)
        XCTAssertEqual(try t.keySetVersion(), 4)
        XCTAssertEqual(try t.trustedKeys(), [])
        XCTAssertFalse(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok, "the compiled-in key does not come back")

        // The same set offered again is refused; a set with a higher version ends it.
        XCTAssertNotNil(assertSecurityRefusal { try t.applyKeySetUpdate(keySet(version: 4, keys: [try compressed()])) })
        XCTAssertTrue(try t.applyKeySetUpdate(keySet(version: 5, keys: [c.pub])))
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [c.entry(payload)]).ok)
        XCTAssertEqual(try trust(store: store).trustedKeys(), [c.pub])
    }

    func testAStoredSetTheRecoveryKeysDidNotSignStillFallsBackToTheCompiledInKeys() throws {
        let store = newStore()
        try store.save("default", keySet(version: 4, keys: [try compressed()], signers: [recovery2]))
        let t = trust(store: store)
        XCTAssertEqual(try t.keySetVersion(), 0)
        XCTAssertEqual(try t.trustedKeys(), [a.pub])
    }

    func testCompiledInKeysOfAnUnknownKindSignNothingAndStayInTheFingerprints() throws {
        let rsa = try rsa()
        let t = trust(keys: [a.pub, rsa], recoveryKeys: [])
        XCTAssertEqual(try t.trustedKeys(), [a.pub])
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok)
        let lines = [a.pub, rsa].sorted().map { $0 + "\n" }.joined()
        XCTAssertEqual(t.anchorsFingerprint(), Hashing.sha256Hex(Data(("pinvault-trust-anchors:v1\nsigning:1\n" + lines + "recovery:1\n").utf8)))
        // A key that is no key is not in it.
        XCTAssertEqual(
            trust(keys: [a.pub, "not-a-key", try compressed()], recoveryKeys: []).anchorsFingerprint(),
            trust(keys: [a.pub], recoveryKeys: []).anchorsFingerprint())
        // The recovery fingerprint (the floor's epoch) lists a recovery key of an unknown kind too.
        let withUnknown = trust(recoveryKeys: [recovery.pub, rsa])
        let recoveryLines = [recovery.pub, rsa].sorted().map { $0 + "\n" }.joined()
        XCTAssertEqual(withUnknown.recoveryFingerprint(), Hashing.sha256Hex(Data(("pinvault-recovery-anchors:v1\nrecovery:1\n" + recoveryLines).utf8)))
    }

    func testTheFingerprintOfStandardKeysIsTheOneEarlierReleasesComputed() throws {
        XCTAssertEqual(
            trust().anchorsFingerprint(),
            Hashing.sha256Hex(Data("pinvault-trust-anchors:v1\nsigning:1\n\(a.pub)\nrecovery:1\n\(recovery.pub)\n".utf8)))
        XCTAssertEqual(
            trust().recoveryFingerprint(),
            Hashing.sha256Hex(Data("pinvault-recovery-anchors:v1\nrecovery:1\n\(recovery.pub)\n".utf8)))
        // A PEM spelling of the same key is the same anchor.
        var lines: [String] = []
        var rest = Substring(a.pub)
        while !rest.isEmpty {
            lines.append(String(rest.prefix(64)))
            rest = rest.dropFirst(64)
        }
        let pem = "-----BEGIN PUBLIC KEY-----\n" + lines.joined(separator: "\n") + "\n-----END PUBLIC KEY-----\n"
        XCTAssertEqual(trust(keys: [pem]).anchorsFingerprint(), trust().anchorsFingerprint())
    }

    // ── The fingerprints as releases up to 2.17.1 computed them ──

    func testTheLegacyFingerprintsLeaveKeysOfAnUnknownKindOut() throws {
        let rsa = try rsa()
        let ed25519 = try sharedKey("Ed25519")
        let t = trust(keys: [a.pub, rsa], recoveryKeys: [recovery.pub, ed25519])
        XCTAssertEqual(
            t.legacyAnchorsFingerprint(),
            Hashing.sha256Hex(Data("pinvault-trust-anchors:v1\nsigning:1\n\(a.pub)\nrecovery:1\n\(recovery.pub)\n".utf8)))
        XCTAssertEqual(
            t.legacyRecoveryFingerprint(),
            Hashing.sha256Hex(Data("pinvault-recovery-anchors:v1\nrecovery:1\n\(recovery.pub)\n".utf8)))
        XCTAssertNotEqual(t.anchorsFingerprint(), t.legacyAnchorsFingerprint())
        XCTAssertNotEqual(t.recoveryFingerprint(), t.legacyRecoveryFingerprint())
        // Standard keys only: both formulas give the same values.
        XCTAssertEqual(trust().anchorsFingerprint(), trust().legacyAnchorsFingerprint())
        XCTAssertEqual(trust().recoveryFingerprint(), trust().legacyRecoveryFingerprint())
    }

    func testAFloorRecordedUnderTheLegacyRecoveryFingerprintStillHolds() throws {
        let t = trust(recoveryKeys: [recovery.pub, try rsa()], store: newStore())
        t.setFloorProvider { KeySetFloor(version: 2, anchors: t.legacyRecoveryFingerprint()) }
        XCTAssertTrue(try t.keySetBelowFloor(), "the same recovery keys, read by an older library")
        XCTAssertFalse(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok)
        // Other recovery keys still start a new epoch.
        t.setFloorProvider { KeySetFloor(version: 2, anchors: "other-anchors") }
        XCTAssertFalse(try t.keySetBelowFloor())
    }

    // ── Limits on what a key set may ask for (review 2026-12-10) ──

    func testAKeySetThatRequiresMoreSignaturesThanAreEverReadIsRefused() throws {
        let keys = (0..<17).map { _ in TestSigner().pub }
        let t = trust(store: newStore())
        let message = assertSecurityRefusal { try t.applyKeySetUpdate(keySet(version: 1, keys: keys, required: 17)) }
        XCTAssertTrue(message?.contains("at most 16 are read") == true, message ?? "accepted")
        XCTAssertEqual(try t.keySetVersion(), 0)
        XCTAssertEqual(try t.trustedKeys(), [a.pub])
        // Sixteen is still taken.
        XCTAssertTrue(try t.applyKeySetUpdate(keySet(version: 2, keys: keys, required: 16)))
        XCTAssertEqual(try t.requiredSignatures(), 16)
    }

    func testAStoredSetWithMoreThan32KeysDoesNotBringTheCompiledInKeysBack() throws {
        let store = newStore()
        // Signed by the recovery key, as an earlier library may have stored it.
        try store.save("default", keySet(version: 4, keys: (0..<33).map { _ in TestSigner().pub }))

        let t = trust(store: store)
        XCTAssertEqual(try t.keySetVersion(), 4)
        XCTAssertEqual(try t.trustedKeys(), [])
        XCTAssertFalse(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok, "the compiled-in key does not come back")
        // A set with a higher version ends it.
        XCTAssertTrue(try t.applyKeySetUpdate(keySet(version: 5, keys: [c.pub])))
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [c.entry(payload)]).ok)
    }

    func testAStoredSetThatRequiresMoreThan16SignaturesBlocksVerificationUntilANewerSet() throws {
        let store = newStore()
        try store.save("default", keySet(version: 4, keys: (0..<17).map { _ in TestSigner().pub }, required: 17))

        let t = trust(store: store)
        XCTAssertEqual(try t.keySetVersion(), 4)
        XCTAssertEqual(try t.trustedKeys(), [])
        XCTAssertFalse(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok)
        XCTAssertTrue(try t.applyKeySetUpdate(keySet(version: 5, keys: [c.pub])))
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [c.entry(payload)]).ok)
    }

    // ── Signatures kept from a vault "not modified" answer ──

    func testOnlyTheVaultSignaturesThatVerifyOnTheirOwnAreNamedAtMostSixteenLookedAt() throws {
        let t = trust(keys: [a.pub, b.pub], recoveryKeys: [])
        let content = Data("x".utf8)
        let canonical = ConfigSignatureVerifier.vaultCanonical(key: "flags", version: 3, plaintext: content)
        let byA = a.entry(canonical), byB = b.entry(canonical), stranger = c.entry(canonical)
        let otherVersion = a.entry(ConfigSignatureVerifier.vaultCanonical(key: "flags", version: 4, plaintext: content))
        let junk = SignatureEntry(keyId: nil, signature: "AAAA")

        XCTAssertEqual(try t.vaultEntriesThatVerify(key: "flags", version: 3, plaintext: content,
                                                    entries: [junk, byA, stranger, otherVersion, byB]), [byA, byB])
        // An entry past the thirty-second is not looked at (a refresh passes 16 offered + 16 recorded).
        XCTAssertEqual(try t.vaultEntriesThatVerify(key: "flags", version: 3, plaintext: content,
                                                    entries: Array(repeating: junk, count: 32) + [byA]), [])
        XCTAssertEqual(try t.vaultEntriesThatVerify(key: "flags", version: 3, plaintext: content,
                                                    entries: Array(repeating: junk, count: 31) + [byA]), [byA])
        // v2 names the Config API.
        let v2 = a.entry(ConfigSignatureVerifier.vaultCanonicalV2(configApiId: "prod", key: "flags", version: 3, plaintext: content))
        XCTAssertEqual(try t.vaultEntriesThatVerify(key: "flags", version: 3, plaintext: content, entries: [byA, v2], serverScope: "prod"), [v2])
    }

    func testOneVaultSignaturePerKeyIsNamedHoweverOftenAKeySigned() throws {
        let t = trust(keys: [a.pub, b.pub], recoveryKeys: [])
        let content = Data("x".utf8)
        let canonical = ConfigSignatureVerifier.vaultCanonical(key: "flags", version: 3, plaintext: content)
        let byA = a.entry(canonical)
        XCTAssertEqual(try t.vaultEntriesThatVerify(key: "flags", version: 3, plaintext: content,
                                                    entries: Array(repeating: byA, count: 16)), [byA], "the same signature sixteen times")
        // ECDSA signatures differ every time: sixteen fresh ones by one key are still one key.
        let fresh = (0..<16).map { _ in a.entry(canonical) }
        XCTAssertEqual(try t.vaultEntriesThatVerify(key: "flags", version: 3, plaintext: content, entries: fresh), [fresh[0]])
        // A second key behind them still counts.
        let byB = b.entry(canonical)
        XCTAssertEqual(try t.vaultEntriesThatVerify(key: "flags", version: 3, plaintext: content,
                                                    entries: [byA, byA, a.entry(canonical), byB]), [byA, byB])
    }

    func testNoVaultSignatureIsNamedBelowTheKeySetFloor() throws {
        let t = trust(store: newStore())
        let content = Data("x".utf8)
        let byA = a.entry(ConfigSignatureVerifier.vaultCanonical(key: "flags", version: 3, plaintext: content))
        XCTAssertEqual(try t.vaultEntriesThatVerify(key: "flags", version: 3, plaintext: content, entries: [byA]), [byA])
        t.setFloorProvider { KeySetFloor(version: 2, anchors: t.recoveryFingerprint()) }
        XCTAssertEqual(try t.vaultEntriesThatVerify(key: "flags", version: 3, plaintext: content, entries: [byA]), [])
    }

    // ── Review 2026-12-12: one signed text, one reading; no stray versions ─

    func testAKeySetNamingAFieldTwiceIsRefusedWhicheverValueAParserWouldKeep() throws {
        let t = trust(store: newStore())
        // This library kept the first keys (a rogue key), Android the last (the server's signers).
        let body = #"{"type":"\#(SignatureTrust.keySetType)","version":2,"keys":["\#(c.pub)"],"requiredSignatures":1,"keys":["\#(b.pub)"]}"#
        XCTAssertThrowsError(try t.applyKeySetUpdate(signedSet(body))) { error in
            XCTAssertTrue("\(error)".contains("given twice"), "\(error)")
        }
        XCTAssertEqual(try t.keySetVersion(), 0)
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok, "the compiled-in key stays")
        let quoted = #"{"type":"\#(SignatureTrust.keySetType)","version":"2","keys":["\#(b.pub)"]}"#
        XCTAssertThrowsError(try t.applyKeySetUpdate(signedSet(quoted)))
    }

    func testAStoredKeySetNamingAFieldTwiceBlocksVerificationUntilANewerSet() throws {
        let store = newStore()
        let body = #"{"type":"\#(SignatureTrust.keySetType)","version":4,"keys":["\#(c.pub)"],"keys":["\#(b.pub)"]}"#
        try store.save("default", signedSet(body))
        let t = trust(store: store)
        XCTAssertEqual(try t.keySetVersion(), 4)
        XCTAssertFalse(try t.verifyConfig(payload: payload, entries: [a.entry(payload)]).ok, "the compiled-in key does not come back")
        XCTAssertTrue(try t.applyKeySetUpdate(keySet(version: 5, keys: [b.pub])))
        XCTAssertTrue(try t.verifyConfig(payload: payload, entries: [b.entry(payload)]).ok)
    }

    func testAKeySetMoreThanAMillionVersionsAboveTheOneInForceIsRefusedTheFirstOneIsNot() throws {
        let t = trust(store: newStore())
        XCTAssertTrue(try t.applyKeySetUpdate(keySet(version: 20261201, keys: [b.pub])), "a date-style first set")
        XCTAssertThrowsError(try t.applyKeySetUpdate(keySet(version: 20261201 + 1_000_001, keys: [c.pub]))) { error in
            XCTAssertTrue("\(error)".contains("1000000"), "\(error)")
        }
        XCTAssertEqual(try t.keySetVersion(), 20261201)
        XCTAssertTrue(try t.applyKeySetUpdate(keySet(version: 20261202, keys: [c.pub])))
    }
}
