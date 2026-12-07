// The budget of the Alamofire / Kingfisher recovery, with a fetch and a clock
// of the test's own: no server, no simulator (`swift test` in this folder).

import Foundation
import PinVaultRecoveryGate
import XCTest

/// A clock the test moves and a config fetch it scripts.
private final class World: @unchecked Sendable {
    private let lock = NSLock()
    private var time: UInt64 = 1
    private var fetches = 0
    private var updated = true
    private var gateOpen = true
    private var waiters: [CheckedContinuation<Void, Never>] = []

    var fetchCount: Int { lock.withLock { fetches } }
    func bringsNewConfig(_ value: Bool) { lock.withLock { updated = value } }
    func advance(_ nanos: UInt64 = 1) { lock.withLock { time += nanos } }
    func now() -> UInt64 { lock.withLock { time } }

    /// Holds every fetch until `release()`.
    func hold() { lock.withLock { gateOpen = false } }
    func release() {
        let waiting = lock.withLock { () -> [CheckedContinuation<Void, Never>] in
            gateOpen = true
            defer { waiters = [] }
            return waiters
        }
        waiting.forEach { $0.resume() }
    }

    func fetch() async -> Bool {
        lock.withLock { fetches += 1 }
        await withCheckedContinuation { continuation in
            let open = lock.withLock { () -> Bool in
                if !gateOpen { waiters.append(continuation) }
                return gateOpen
            }
            if open { continuation.resume() }
        }
        return lock.withLock {
            time += 1
            return updated
        }
    }

    func gate() -> PinVaultRecoveryGate {
        PinVaultRecoveryGate(refetch: { await self.fetch() }, now: { self.now() })
    }
}

final class PinVaultRecoveryGateTests: XCTestCase {
    private let window = PinVaultRecoveryGate.windowNanos

    func testAHostWithoutANotedRefusalCostsNoFetch() async {
        let world = World()
        let gate = world.gate()
        let retry = await gate.recover(host: "api.example.com")
        XCTAssertFalse(retry)
        XCTAssertEqual(world.fetchCount, 0)
    }

    func testARefusalFetchesOnceAndRetriesWhenTheConfigChanged() async {
        let world = World()
        let gate = world.gate()
        gate.noteRefusal(host: "API.example.com")
        let retry = await gate.recover(host: "api.example.com")
        XCTAssertTrue(retry)
        XCTAssertEqual(world.fetchCount, 1)
    }

    func testNoRetryWhenTheFetchBroughtNothingNew() async {
        let world = World()
        world.bringsNewConfig(false)
        let gate = world.gate()
        gate.noteRefusal(host: "api.example.com")
        let retry = await gate.recover(host: "api.example.com")
        XCTAssertFalse(retry)
        XCTAssertEqual(world.fetchCount, 1)
    }

    func testRequestsRefusedTogetherShareOneFetch() async {
        let world = World()
        let gate = world.gate()
        world.hold()
        gate.noteRefusal(host: "a.example.com")
        gate.noteRefusal(host: "b.example.com")
        async let first = gate.recover(host: "a.example.com")
        async let second = gate.recover(host: "b.example.com")
        async let third = gate.recover(host: "a.example.com")
        while world.fetchCount == 0 { await Task.yield() }
        for _ in 0..<50 { await Task.yield() }   // let the others reach the gate
        world.release()
        let answers = await [first, second, third]
        XCTAssertEqual(answers, [true, true, true])
        XCTAssertEqual(world.fetchCount, 1)
    }

    func testARequestRefusedBeforeAFetchFinishedTakesItsOutcome() async {
        let world = World()
        let gate = world.gate()
        gate.noteRefusal(host: "a.example.com")
        world.advance()
        gate.noteRefusal(host: "b.example.com")
        let b = await gate.recover(host: "b.example.com")      // fetches: the config changed
        let a = await gate.recover(host: "a.example.com")      // refused before that fetch finished
        XCTAssertEqual([b, a], [true, true])
        XCTAssertEqual(world.fetchCount, 1)

        world.advance()
        gate.noteRefusal(host: "a.example.com")                // refused again, by the new config
        _ = await gate.recover(host: "a.example.com")
        XCTAssertEqual(world.fetchCount, 2, "a refusal after the last fetch is worth a new one")
    }

    func testAHostThatNeverRecoversStopsFetchingUntilTheWindowHasPassed() async {
        let world = World()
        world.bringsNewConfig(false)
        let gate = world.gate()
        for _ in 0..<(PinVaultRecoveryGate.maxFailuresPerHost + 4) {
            world.advance()
            gate.noteRefusal(host: "api.example.com")
            let retry = await gate.recover(host: "api.example.com")
            XCTAssertFalse(retry)
        }
        XCTAssertEqual(world.fetchCount, PinVaultRecoveryGate.maxFailuresPerHost)

        world.advance(window)
        gate.noteRefusal(host: "api.example.com")
        _ = await gate.recover(host: "api.example.com")
        XCTAssertEqual(world.fetchCount, PinVaultRecoveryGate.maxFailuresPerHost + 1)
    }

    func testFetchesAcrossHostsAreBoundedPerWindow() async {
        let world = World()
        world.bringsNewConfig(false)
        let gate = world.gate()
        for index in 0..<(PinVaultRecoveryGate.maxRefetches + 5) {
            world.advance()
            gate.noteRefusal(host: "host\(index).example.com")
            _ = await gate.recover(host: "host\(index).example.com")
        }
        XCTAssertEqual(world.fetchCount, PinVaultRecoveryGate.maxRefetches)

        world.advance(window)
        gate.noteRefusal(host: "late.example.com")
        _ = await gate.recover(host: "late.example.com")
        XCTAssertEqual(world.fetchCount, PinVaultRecoveryGate.maxRefetches + 1)
    }

    func testARefusalOlderThanTheWindowIsForgotten() async {
        let world = World()
        let gate = world.gate()
        gate.noteRefusal(host: "api.example.com")
        world.advance(window)
        let retry = await gate.recover(host: "api.example.com")
        XCTAssertFalse(retry)
        XCTAssertEqual(world.fetchCount, 0)
    }
}
