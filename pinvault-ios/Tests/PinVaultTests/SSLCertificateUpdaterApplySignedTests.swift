import Foundation
import XCTest
@testable import PinVault

/// Port of SSLCertificateUpdaterApplySignedTest: the config inside an
/// attestation answer takes the fetched config's road — verification, replay,
/// storage — without a fetch, and an unsigned block ignores it.
final class SSLCertificateUpdaterApplySignedTests: XCTestCase {

    private let now: Int64 = 1_800_000_000_000
    private let hour: Int64 = 3_600_000
    private let pin1 = pin("A"), pin2 = pin("B"), pin3 = pin("C")
    private let keyA = TestSigner(), keyB = TestSigner(), recovery = TestSigner()

    private var store: CertificateConfigStore!
    private var keyStore: SigningKeyStore!
    private var provider: HttpClientProvider!
    /// Never asked: the config comes from the attestation answer.
    private var api: FakeConfigApi!

    override func setUp() {
        store = CertificateConfigStore(prefs: InMemoryPreferences())
        let now = self.now
        store.clock = { now }
        keyStore = SigningKeyStore(prefs: InMemoryPreferences())
        provider = HttpClientProvider(sslManager: DynamicSSLManager())
        api = FakeConfigApi()
    }

    private func trust(keys: [TestSigner]? = nil, withRecovery: Bool = false) -> SignatureTrust {
        SignatureTrust(configApiId: "default", builtInKeys: (keys ?? [keyA]).map(\.pub), builtInThreshold: 1,
                       recoveryKeys: withRecovery ? [recovery.pub] : [], recoveryThreshold: 1, store: withRecovery ? keyStore : nil)
    }

    private func updater(trust: SignatureTrust?? = .none, scope: String? = nil, configApi: (any CertificateConfigApi)? = nil) -> SSLCertificateUpdater {
        let now = self.now
        let resolved: SignatureTrust? = trust ?? self.trust()
        return SSLCertificateUpdater(
            configApi: configApi ?? api, configStore: store, httpClientProvider: provider, maxRetryCount: 1, clock: { now },
            verifier: resolved.map { SignedConfigVerifier(trust: $0, serverScope: scope, clock: { now }) }, sleep: { _ in }
        )
    }

    private func payload(_ version: Int, issuedAt: Int64, expiresAt: Int64? = nil, pins: [String]? = nil, scope: String? = nil) -> String {
        signedPayload(version: version, issuedAt: issuedAt, expiresAt: expiresAt ?? issuedAt + hour,
                      pins: pins ?? [pin1, pin2], hosts: [("api.test", version)], scope: scope)
    }

    private func signed(_ payload: String, signer: TestSigner? = nil, keySet: SignedKeySet? = nil) -> SignedConfigResponse {
        let signer = signer ?? keyA
        return SignedConfigResponse(payload: payload, signature: signer.sign(payload), keyId: signer.id, signingKeys: keySet)
    }

    private func keySet(_ version: Int, _ keys: [TestSigner]) -> SignedKeySet {
        let payload = keySetPayload(version: version, keys: keys.map(\.pub))
        return SignedKeySet(payload: payload, signatures: [SignatureEntry(keyId: recovery.id, signature: recovery.sign(payload))])
    }

    func testAValidEnvelopeIsAppliedStoredWithItsEnvelopeAndPinsTheSessionWithoutAFetch() async throws {
        let response = signed(payload(4, issuedAt: now))
        let result = await updater().applySigned(response)
        XCTAssertEqual(result, .updated(newVersion: 4))
        XCTAssertEqual(try store.loadEnvelope()?.payload, response.payload)
        XCTAssertEqual(provider.currentConfig?.pins.first?.sha256, [pin1, pin2])
        XCTAssertEqual(try store.getCurrentIssuedAt(), now)
        XCTAssertEqual(api.fetches, 0)
        XCTAssertEqual(api.scopedFetches, 0)
    }

    func testTheSameEnvelopeAgainIsCurrentAnOlderOneWithOtherPinsIsAReplay() async throws {
        let u = updater()
        let current = signed(payload(4, issuedAt: now))
        let first = await u.applySigned(current)
        XCTAssertEqual(first, .updated(newVersion: 4))
        let again = await u.applySigned(current)
        XCTAssertEqual(again, .alreadyCurrent)

        let replay = await u.applySigned(signed(payload(3, issuedAt: now - hour, expiresAt: now + hour, pins: [pin1, pin3])))
        guard case .failed(let reason, _) = replay else { return XCTFail("\(replay)") }
        XCTAssertTrue(reason.lowercased().contains("replay"), reason)
        XCTAssertEqual(provider.currentConfig?.pins.first?.sha256, [pin1, pin2], "the live config is untouched")

        let newer = await u.applySigned(signed(payload(5, issuedAt: now + 1, pins: [pin1, pin3])))
        XCTAssertEqual(newer, .updated(newVersion: 5))
        XCTAssertEqual(provider.currentConfig?.pins.first?.sha256, [pin1, pin3])
    }

    func testAnUnsignedBlockIgnoresTheConfig() async throws {
        let result = await updater(trust: .some(nil)).applySigned(signed(payload(4, issuedAt: now)))
        XCTAssertEqual(result, .failed(reason: "unsigned block: config inside an attestation response is ignored"))
        XCTAssertNil(try store.load())
        XCTAssertNil(provider.currentConfig)
    }

    func testAForgedTamperedExpiredOrOutOfScopeEnvelopeIsRefused() async throws {
        let forged = await updater().applySigned(signed(payload(4, issuedAt: now), signer: keyB))
        guard case .failed(let reason1, _) = forged else { return XCTFail("\(forged)") }
        XCTAssertTrue(reason1.contains("signature verification"), reason1)
        XCTAssertTrue(reason1.contains("attestation answer"), reason1)

        var tampered = signed(payload(4, issuedAt: now))
        tampered.payload = tampered.payload.replacingOccurrences(of: pin2, with: pin3)
        let tamperedResult = await updater().applySigned(tampered)
        guard case .failed = tamperedResult else { return XCTFail("\(tamperedResult)") }

        let expired = await updater().applySigned(signed(payload(4, issuedAt: now - 2 * hour, expiresAt: now - hour)))
        guard case .failed(let reason3, _) = expired else { return XCTFail("\(expired)") }
        XCTAssertTrue(reason3.contains("expired"), reason3)

        let otherScope = await updater(scope: "default-tls").applySigned(signed(payload(4, issuedAt: now, scope: "default-mtls")))
        guard case .failed(let reason4, _) = otherScope else { return XCTFail("\(otherScope)") }
        XCTAssertTrue(reason4.contains("default-mtls"), reason4)

        XCTAssertNil(try store.load())
        XCTAssertNil(provider.currentConfig)
    }

    func testASigningKeySetRidingAlongIsAppliedFirst() async throws {
        let trust = trust(keys: [keyA], withRecovery: true)
        let u = updater(trust: trust)
        let result = await u.applySigned(signed(payload(4, issuedAt: now), signer: keyB, keySet: keySet(1, [keyB])))
        XCTAssertEqual(result, .updated(newVersion: 4))
        XCTAssertEqual(try trust.keySetVersion(), 1)
        XCTAssertNotNil(try store.loadEnvelope())
        // Key A is revoked from now on.
        let revoked = await u.applySigned(signed(payload(5, issuedAt: now + 1), signer: keyA))
        guard case .failed = revoked else { return XCTFail("\(revoked)") }
    }

    func testAKeySetFileFromBeforeARotationDoesNotBringRevokedKeysBack() async throws {
        let mirror = WatermarkMirrorTests.MemoryMirror()
        store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        let now = self.now
        store.clock = { now }
        let first = trust(keys: [keyA], withRecovery: true)
        let firstStore = store!
        first.setFloorProvider { try firstStore.keySetFloor() }
        let rotated = await updater(trust: first)
            .applySigned(signed(payload(4, issuedAt: now), signer: keyB, keySet: keySet(1, [keyB])))
        XCTAssertEqual(rotated, .updated(newVersion: 4))
        XCTAssertEqual(mirror.values.floorVersion, 1, "the floor outside the container")

        // The container is put back from before the rotation: no key set on disk,
        // the store's own records gone. Key A is in force again — on disk only.
        keyStore = SigningKeyStore(prefs: InMemoryPreferences())
        store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        store.clock = { now }
        let second = trust(keys: [keyA], withRecovery: true)
        let restoredStore = store!
        second.setFloorProvider { try restoredStore.keySetFloor() }
        // Below the floor nothing verifies — vault files included.
        XCTAssertTrue(try second.keySetBelowFloor())
        XCTAssertFalse(try second.verifyVaultFile(key: "f", version: 1, plaintext: Data("x".utf8), entries: []).ok)
        let restored = updater(trust: second)
        let forged = await restored.applySigned(signed(payload(5, issuedAt: now + 1), signer: keyA))
        guard case .failed(let reason, _) = forged else { return XCTFail("a revoked key's config was applied: \(forged)") }
        XCTAssertTrue(reason.contains("older than"), reason)
        // A set at least as new, riding along, lifts it again.
        let healed = await restored.applySigned(signed(payload(6, issuedAt: now + 2), signer: keyB, keySet: keySet(1, [keyB])))
        XCTAssertEqual(healed, .updated(newVersion: 6))
    }

    func testAKeySetFloorAnOlderLibraryRecordedForTheSameRecoveryKeysStillHolds() async throws {
        // Recovery keys that include a key of a kind the library does not verify with:
        // libraries up to 2.17.1 left it out of the recovery fingerprint (the floor's epoch).
        let fixture = try XCTUnwrap(Bundle.module.url(forResource: "spki-classes", withExtension: "json", subdirectory: "Fixtures/parity"))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: fixture)) as? [String: Any])
        let cases = try XCTUnwrap(json["cases"] as? [[String: Any]])
        let ed25519 = try XCTUnwrap(cases.first { $0["name"] as? String == "Ed25519" }?["text"] as? String)
        let mirror = WatermarkMirrorTests.MemoryMirror()
        store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        let now = self.now
        store.clock = { now }
        let t = SignatureTrust(configApiId: "default", builtInKeys: [keyA.pub], builtInThreshold: 1,
                               recoveryKeys: [recovery.pub, ed25519], recoveryThreshold: 1, store: keyStore)
        XCTAssertNotEqual(t.recoveryFingerprint(), t.legacyRecoveryFingerprint())
        let floorStore = store!
        t.setFloorProvider { try floorStore.keySetFloor() }

        // A 2.17.1 library applied set v2 (it revoked key A) and recorded the floor; the set's
        // own record is gone since (the container put back from before the rotation).
        var values = mirror.values
        values.floorVersion = 2
        values.floorAnchors = t.legacyRecoveryFingerprint()
        mirror.write(values)

        let u = updater(trust: t)
        let forged = await u.applySigned(signed(payload(5, issuedAt: now), signer: keyA))
        guard case .failed(let reason, _) = forged else { return XCTFail("a revoked key's config was applied: \(forged)") }
        XCTAssertTrue(reason.contains("older than"), reason)
        XCTAssertEqual(try store.keySetFloor()?.version, 2, "the floor is not lowered")

        // The set coming back lifts it; the floor is recorded under today's fingerprint.
        let healed = await u.applySigned(signed(payload(6, issuedAt: now + 1), signer: keyB, keySet: keySet(2, [keyB])))
        XCTAssertEqual(healed, .updated(newVersion: 6))
        XCTAssertEqual(try store.keySetFloor(), KeySetFloor(version: 2, anchors: t.recoveryFingerprint()))
    }

    // Kotlin `missingKeySet`: below the floor the stored config is taken out of
    // the sessions and kept; the set coming back with the same envelope loads it.
    func testBelowTheKeySetFloorTheStoredConfigIsUnloadedAndComesBackWithTheSet() async throws {
        store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: WatermarkMirrorTests.MemoryMirror())
        let now = self.now
        store.clock = { now }
        let response = signed(payload(4, issuedAt: now), signer: keyB, keySet: keySet(1, [keyB]))
        let serving = SignedFakeApi()
        serving.next = response
        let first = trust(keys: [keyA], withRecovery: true)
        let firstStore = store!
        first.setFloorProvider { try firstStore.keySetFloor() }
        let started = try await updater(trust: first, configApi: serving).initializeAndUpdate()
        XCTAssertEqual(started, .ready(version: 4))

        // The signing-key set's own record is removed; the config store (and its floor) stays.
        keyStore = SigningKeyStore(prefs: InMemoryPreferences())
        let second = trust(keys: [keyA], withRecovery: true)
        second.setFloorProvider { try firstStore.keySetFloor() }
        XCTAssertTrue(try second.keySetBelowFloor())
        let restarted = updater(trust: second, configApi: serving)

        // Offline: no config, and the reason says why — not "nothing stored".
        serving.failure = PinVaultError.io(message: "offline")
        let offline = try await restarted.initializeAndUpdate()
        guard case .failed(let reason, let exception) = offline, case .noConfigAvailable? = exception as? PinVaultError else {
            return XCTFail("\(offline)")
        }
        XCTAssertTrue(reason.contains("signing-key set"), reason)
        XCTAssertNil(provider.currentConfig, "a config loaded before is taken out too")
        XCTAssertNotNil(try store.load(), "kept on disk")

        // The backend serves the same envelope, its key set riding along.
        serving.failure = nil
        let back = try await restarted.initializeAndUpdate()
        XCTAssertEqual(back, .ready(version: 4))
        XCTAssertEqual(provider.currentConfig?.pins.first?.sha256, [pin1, pin2])
    }

    // Kotlin syncTrustAnchors records the set in force at an anchor change, not
    // the version remembered from the old recovery keys: otherwise the new
    // epoch's first sets (v1, v2, …) are "not newer" and never reset the
    // watermarks a key they revoke pushed up.
    func testAfterTheRecoveryKeysChangeTheNewEpochsFirstSetResetsTheWatermarks() async throws {
        let recovery2 = TestSigner()
        func trust(_ recoveryKey: TestSigner) -> SignatureTrust {
            SignatureTrust(configApiId: "default", builtInKeys: [keyA.pub], builtInThreshold: 1,
                           recoveryKeys: [recoveryKey.pub], recoveryThreshold: 1, store: keyStore)
        }
        // Old build: set v3 under the old recovery key.
        let before = await updater(trust: trust(recovery)).applySigned(signed(payload(4, issuedAt: now), signer: keyA, keySet: keySet(3, [keyA])))
        XCTAssertEqual(before, .updated(newVersion: 4))

        // App update: other recovery keys. Key A (compiled in) is then stolen and
        // pushes the issuedAt watermark to the edge of the allowed skew.
        let updated = updater(trust: trust(recovery2))
        let forged = await updated.applySigned(signed(payload(5, issuedAt: now + 50 * 60_000), signer: keyA))
        XCTAssertEqual(forged, .updated(newVersion: 5))

        // The new epoch's first set revokes key A; its config, signed by key B, is
        // older than the forged watermark — and must be taken (the watermarks reset).
        let setPayload = keySetPayload(version: 1, keys: [keyB.pub])
        let set = SignedKeySet(payload: setPayload, signatures: [SignatureEntry(keyId: recovery2.id, signature: recovery2.sign(setPayload))])
        let healed = await updated.applySigned(signed(payload(6, issuedAt: now + 1), signer: keyB, keySet: set))
        XCTAssertEqual(healed, .updated(newVersion: 6), "the new epoch's set v1 resets the watermarks the revoked key raised")
    }

    func testTheFloorHoldsOnlyUnderTheAnchorsItWasRecordedUnder() throws {
        let t = trust(keys: [keyA], withRecovery: true)
        t.setFloorProvider { KeySetFloor(version: 2, anchors: t.recoveryFingerprint()) }
        XCTAssertTrue(try t.keySetBelowFloor())
        // Other compiled-in signing keys, the same recovery keys: stored sets still verify, the floor holds.
        let otherSigners = trust(keys: [keyB], withRecovery: true)
        otherSigners.setFloorProvider { KeySetFloor(version: 2, anchors: t.recoveryFingerprint()) }
        XCTAssertEqual(otherSigners.recoveryFingerprint(), t.recoveryFingerprint())
        XCTAssertNotEqual(otherSigners.anchorsFingerprint(), t.anchorsFingerprint())
        XCTAssertTrue(try otherSigners.keySetBelowFloor())
        // An update that changed the recovery keys: the old floor says nothing about these anchors.
        t.setFloorProvider { KeySetFloor(version: 2, anchors: "other-anchors") }
        XCTAssertFalse(try t.keySetBelowFloor())
        t.setFloorProvider { nil }
        XCTAssertFalse(try t.keySetBelowFloor())
        // A copy that cannot be read is not "no floor".
        t.setFloorProvider { throw PinVaultError.illegalState("keychain") }
        XCTAssertThrowsError(try t.keySetBelowFloor())
        XCTAssertThrowsError(try t.verifyVaultFile(key: "f", version: 1, plaintext: Data(), entries: []))
        // A block without recovery keys never applies a set: it has no floor to read, readable or not.
        let plain = trust(keys: [keyA], withRecovery: false)
        plain.setFloorProvider { throw PinVaultError.illegalState("keychain") }
        XCTAssertFalse(try plain.keySetBelowFloor())
    }

    func testApplySignedAndUpdateNowSerialiseOnTheSameLock() async throws {
        // A fetch that answers the same config: whichever runs second finds it current.
        let response = signed(payload(4, issuedAt: now))
        let fetching = SignedFakeApi()
        fetching.next = response
        let u = updater(configApi: fetching)
        let first = await u.applySigned(response)
        XCTAssertEqual(first, .updated(newVersion: 4))
        let fetched = await u.updateNow()
        XCTAssertEqual(fetched, .alreadyCurrent)
        let again = await u.applySigned(response)
        XCTAssertEqual(again, .alreadyCurrent)
    }
}
