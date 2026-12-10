import Foundation
import XCTest
@testable import PinVault

/// The watermarks and the clock reference are mirrored outside the container
/// (``WatermarkMirror``): putting an older copy of the store's file back does
/// not move them back; the library's own resets still do.
final class WatermarkMirrorTests: XCTestCase {

    /// A mirror in memory, standing in for the Keychain item.
    final class MemoryMirror: WatermarkMirror, @unchecked Sendable {
        private let stored = Locked(MirroredWatermarks())
        var values: MirroredWatermarks { stored.get() }
        func read() -> MirroredWatermarks? { stored.get() }
        var failWrites = false
        @discardableResult func write(_ values: MirroredWatermarks) -> Bool {
            if failWrites { return false }
            stored.set(values)
            return true
        }
    }

    private func config(_ version: Int, issuedAt: Int64, hosts: [String] = ["a.com"]) -> CertificateConfig {
        CertificateConfig(
            version: version,
            pins: hosts.map { HostPin(hostname: $0, sha256: ["h1", "h2"], version: version) },
            issuedAt: issuedAt,
            expiresAt: issuedAt + 10_000
        )
    }

    func testAnOlderContainerPutBackDoesNotLowerTheWatermarks() throws {
        let mirror = MemoryMirror()
        let live = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try live.save(config(1, issuedAt: 1_000))
        try live.save(config(7, issuedAt: 5_000, hosts: ["a.com", "b.com"]))

        // The container as it was after the first config only.
        let earlier = InMemoryPreferences()
        try CertificateConfigStore(prefs: earlier).save(config(1, issuedAt: 1_000))
        let restored = CertificateConfigStore(prefs: earlier, mirror: mirror)
        XCTAssertEqual(try restored.getCurrentIssuedAt(), 5_000)
        XCTAssertEqual(try restored.getVersionWatermarks(), ["a.com": 7, "b.com": 7])
    }

    func testTheMirrorIsNeverLoweredBySavingAnOlderConfig() throws {
        let mirror = MemoryMirror()
        let store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try store.save(config(5, issuedAt: 5_000))
        try store.markRolledBack(config(5, issuedAt: 5_000))
        try store.save(config(2, issuedAt: 2_000))
        XCTAssertEqual(mirror.values.issuedAt, 5_000)
        XCTAssertEqual(mirror.values.versions["a.com"], 5)
    }

    func testAKeySetResetLowersTheMirrorToo() throws {
        let mirror = MemoryMirror()
        let store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        // The first sync records the key set in force before anything is saved.
        try store.setKeySetVersionSeen(1)
        try store.save(config(9, issuedAt: 9_000))
        try store.clearActive()
        try store.resetWatermarks(keySetVersion: 3, anchors: nil)
        XCTAssertEqual(try store.getCurrentIssuedAt(), 0, "a revoked key set's watermarks do not hold")
        XCTAssertEqual(try store.getVersionWatermarks(), [:])
        XCTAssertEqual(mirror.values.keySetVersion, 3)
    }

    func testAContainerFromBeforeAnAnchorsResetDoesNotLowerTheCopyAgain() throws {
        let mirror = MemoryMirror()
        let live = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try live.setTrustAnchorsSeen("anchors-1")
        try live.setKeySetVersionSeen(1)
        try live.save(config(3, issuedAt: 3_000))
        // The app is updated with other compiled-in keys: a legitimate reset.
        try live.resetWatermarks(keySetVersion: 1, anchors: "anchors-2")
        try live.setTrustAnchorsSeen("anchors-2")
        XCTAssertEqual(mirror.values.issuedAt, 0)
        try live.save(config(9, issuedAt: 9_000))
        XCTAssertEqual(mirror.values.issuedAt, 9_000)

        // A container from before the update is put back: the updater sees old anchors
        // and resets again, but the copy was already set under anchors-2 and stays.
        let restored = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try restored.resetWatermarks(keySetVersion: 1, anchors: "anchors-2")
        XCTAssertEqual(try restored.getCurrentIssuedAt(), 9_000)
        // An older key set cannot lower it either.
        try restored.resetWatermarks(keySetVersion: 1, anchors: nil)
        XCTAssertEqual(try restored.getCurrentIssuedAt(), 9_000)
    }

    func testAFreshInstallWithOtherAnchorsLowersALeftoverCopy() throws {
        let mirror = MemoryMirror()
        let before = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try before.setTrustAnchorsSeen("anchors-1")
        try before.save(config(5, issuedAt: 5_000))
        // The app is deleted (the Keychain item stays) and installed again with other keys.
        let reinstalled = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try reinstalled.setTrustAnchorsSeen("anchors-2")
        XCTAssertEqual(try reinstalled.getCurrentIssuedAt(), 0)
        // The same keys keep it.
        let same = MemoryMirror()
        let first = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: same)
        try first.setTrustAnchorsSeen("anchors-1")
        try first.save(config(5, issuedAt: 5_000))
        try CertificateConfigStore(prefs: InMemoryPreferences(), mirror: same).setTrustAnchorsSeen("anchors-1")
        XCTAssertEqual(same.values.issuedAt, 5_000)
    }

    func testTheKeySetFloorRisesWithAppliedSetsAndRestartsWithOtherAnchors() throws {
        let mirror = MemoryMirror()
        let store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try store.setTrustAnchorsSeen("anchors-1")
        store.reconcileMirror(keySetVersion: 3, anchors: "anchors-1")
        XCTAssertEqual(mirror.values.keySetVersion, 3)
        // A container put back with an older set on disk: the floor stays.
        store.reconcileMirror(keySetVersion: 1, anchors: "anchors-1")
        XCTAssertEqual(mirror.values.keySetVersion, 3)
        // An update with other compiled-in keys: a new epoch, the floor follows the set in force.
        store.reconcileMirror(keySetVersion: 0, anchors: "anchors-2")
        XCTAssertNil(mirror.values.keySetVersion)
        store.reconcileMirror(keySetVersion: 0, anchors: "anchors-2")
        XCTAssertEqual(mirror.values.keySetVersion, 0)
    }

    func testALoweringTheCopyDidNotTakeFails() throws {
        let mirror = MemoryMirror()
        let store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try store.setHighestSeenTime(2_000_000)
        mirror.failWrites = true
        XCTAssertThrowsError(try store.lowerHighestSeenTime(1_000_000), "retried by the clock")
        XCTAssertEqual(mirror.values.clock, 2_000_000)
    }

    func testTheKeySetFloorBelongsToTheBlockNotTheOrigin() throws {
        var mirrors: [String: MemoryMirror] = [:]
        let mirrorFor: (String) -> any WatermarkMirror = { namespace in
            if let existing = mirrors[namespace] { return existing }
            let made = MemoryMirror()
            mirrors[namespace] = made
            return made
        }
        var files: [String: InMemoryPreferences] = [:]
        let open: (String) throws -> any PreferenceStore = { namespace in
            if let existing = files[namespace] { return existing }
            let made = InMemoryPreferences()
            files[namespace] = made
            return made
        }
        let first = try CertificateConfigStore.forOrigin(namespace: "block", origin: "https://one/", mirror: mirrorFor, open: open)
        first.recordKeySetFloor(keySetVersion: 3, recoveryAnchors: "r1")
        // The block pointed at another server: its key sets are the block's, so is the floor.
        let second = try CertificateConfigStore.forOrigin(namespace: "block", origin: "https://two/", mirror: mirrorFor, open: open)
        XCTAssertEqual(try second.keySetFloor(), KeySetFloor(version: 3, anchors: "r1"))
        second.recordKeySetFloor(keySetVersion: 1, recoveryAnchors: "r1")
        XCTAssertEqual(try first.keySetFloor()?.version, 3, "never lowered")
        // Other recovery keys: a new epoch from the set in force.
        second.recordKeySetFloor(keySetVersion: 0, recoveryAnchors: "r2")
        XCTAssertEqual(try first.keySetFloor(), KeySetFloor(version: 0, anchors: "r2"))
    }

    func testAFloorRecordedUnderTheLegacyRecoveryFingerprintIsTheSameEpoch() throws {
        let mirror = MemoryMirror()
        let store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        // As a library up to 2.17.1 recorded it for the same recovery keys.
        store.recordKeySetFloor(keySetVersion: 3, recoveryAnchors: "r-legacy")
        store.recordKeySetFloor(keySetVersion: 1, recoveryAnchors: "r", sameEpochAs: "r-legacy")
        XCTAssertEqual(try store.keySetFloor(), KeySetFloor(version: 3, anchors: "r"), "kept, and recorded under today's fingerprint")
        // Anything else is still another epoch.
        store.recordKeySetFloor(keySetVersion: 0, recoveryAnchors: "r2", sameEpochAs: "r-legacy")
        XCTAssertEqual(try store.keySetFloor(), KeySetFloor(version: 0, anchors: "r2"))
    }

    func testRenamingTheTrustAnchorsLowersNothing() throws {
        let mirror = MemoryMirror()
        let store = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try store.setTrustAnchorsSeen("legacy")
        try store.save(config(4, issuedAt: 4_000))
        let before = mirror.values
        XCTAssertEqual(before.anchors, "legacy")
        XCTAssertEqual(before.versions["a.com"], 4)

        try store.renameTrustAnchors(from: "legacy", to: "today")
        XCTAssertEqual(try store.trustAnchorsSeen(), "today")
        XCTAssertEqual(mirror.values.anchors, "today")
        XCTAssertEqual(mirror.values.versions, before.versions)
        XCTAssertEqual(mirror.values.issuedAt, before.issuedAt)
        // The sync that follows sees the same anchors in the copy: nothing is lowered then either.
        store.reconcileMirror(keySetVersion: 0, anchors: "today")
        XCTAssertEqual(mirror.values.versions, before.versions)

        // A copy recorded under other anchors is not renamed (the store's own record is).
        try store.setTrustAnchorsSeen("other")
        let other = mirror.values
        try store.renameTrustAnchors(from: "legacy", to: "today")
        XCTAssertEqual(try store.trustAnchorsSeen(), "today")
        XCTAssertEqual(mirror.values, other)
    }

    func testAnUnreadableCopyIsNeitherTrustedNorOverwritten() throws {
        final class Broken: WatermarkMirror, @unchecked Sendable {
            var writes = 0
            func read() -> MirroredWatermarks? { nil }
            @discardableResult func write(_ values: MirroredWatermarks) -> Bool { writes += 1; return false }
        }
        let broken = Broken()
        let prefs = InMemoryPreferences()
        let healthy = CertificateConfigStore(prefs: prefs, mirror: MemoryMirror())
        try healthy.save(config(2, issuedAt: 2_000))
        let store = CertificateConfigStore(prefs: prefs, mirror: broken)
        try store.setHighestSeenTime(5_000_000)
        try store.resetWatermarks(keySetVersion: 4, anchors: nil)
        XCTAssertEqual(broken.writes, 0)
        XCTAssertThrowsError(try store.highestSeenTime(), "an unreadable copy is not \"nothing seen\": the clock tries again")
        XCTAssertThrowsError(try store.lowerHighestSeenTime(1_000), "a lowering that cannot reach the copy fails, so it is retried")
        // The replay watermarks too: the plist alone is what an older backup holds, so no
        // config is judged or saved against it while the copy cannot be read.
        XCTAssertThrowsError(try store.getCurrentIssuedAt(), "the plist's issuedAt is no replay floor on its own")
        XCTAssertThrowsError(try store.getVersionWatermarks(), "nor are its per-host versions")
        XCTAssertThrowsError(try store.save(config(3, issuedAt: 3_000)), "a save needs the floor it must raise")
        XCTAssertEqual(try healthy.getCurrentIssuedAt(), 2_000, "the healthy view is unchanged")
    }

    func testTheClockReferenceSurvivesAContainerPutBackAndFollowsTheLibrarysOwnReset() throws {
        let mirror = MemoryMirror()
        let live = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        try live.setHighestSeenTime(1_000_000)
        try live.setHighestSeenTime(1_030_000)   // less than a step ahead: the copy waits
        XCTAssertEqual(mirror.values.clock, 1_000_000)
        try live.setHighestSeenTime(1_100_000)
        XCTAssertEqual(mirror.values.clock, 1_100_000)

        let restored = CertificateConfigStore(prefs: InMemoryPreferences(), mirror: mirror)
        XCTAssertEqual(try restored.highestSeenTime(), 1_100_000, "an empty or older container does not set the clock back")

        // A lower value through the ordinary path (a container put back) leaves the copy.
        try live.setHighestSeenTime(950_000)
        XCTAssertEqual(mirror.values.clock, 1_100_000)
        // TrustedClock.resetTo persists a lower reference through its own path: the copy follows.
        try live.lowerHighestSeenTime(900_000)
        XCTAssertEqual(mirror.values.clock, 900_000)
        XCTAssertEqual(try restored.highestSeenTime(), 900_000)
    }

    func testAnotherOriginKeepsItsOwnWatermarksAndSharesTheBlocksClock() throws {
        var mirrors: [String: MemoryMirror] = [:]
        let mirrorFor: (String) -> any WatermarkMirror = { namespace in
            if let existing = mirrors[namespace] { return existing }
            let made = MemoryMirror()
            mirrors[namespace] = made
            return made
        }
        var files: [String: InMemoryPreferences] = [:]
        let open: (String) throws -> any PreferenceStore = { namespace in
            if let existing = files[namespace] { return existing }
            let made = InMemoryPreferences()
            files[namespace] = made
            return made
        }
        let first = try CertificateConfigStore.forOrigin(namespace: "block", origin: "https://one/", mirror: mirrorFor, open: open)
        try first.save(config(4, issuedAt: 4_000))
        try first.setHighestSeenTime(2_000_000)
        let second = try CertificateConfigStore.forOrigin(namespace: "block", origin: "https://two/", mirror: mirrorFor, open: open)
        XCTAssertEqual(try second.getCurrentIssuedAt(), 0, "another server's version space")
        XCTAssertEqual(try second.highestSeenTime(), 2_000_000, "the block's clock")
    }

    func testTheKeychainFormRoundTrips() {
        var values = MirroredWatermarks()
        values.issuedAt = 1_759_660_801_234
        values.versions = ["a.com": 3, "*.b.com": 12]
        values.clock = 1_759_660_900_000
        values.keySetVersion = 2
        values.anchors = "f1"
        XCTAssertEqual(KeychainWatermarkMirror.decode(KeychainWatermarkMirror.encode(values)), values)
        XCTAssertEqual(KeychainWatermarkMirror.decode(Data("not json".utf8)), MirroredWatermarks())
    }
}
