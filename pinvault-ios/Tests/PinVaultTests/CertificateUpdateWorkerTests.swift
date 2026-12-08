import Foundation
import XCTest
@testable import PinVault

/// Port of CertificateUpdateWorkerTest, plus the scheduler that runs it
/// (WorkManager's part on Android): states, retries, replacement, the run-now hook.
final class CertificateUpdateWorkerTests: XCTestCase {

    /// The periodic job's view of PinVault (the Kotlin test's `mockkObject(PinVault)`).
    final class FakeTarget: PeriodicWorkTarget, @unchecked Sendable {
        let update = Locked(UpdateResult.alreadyCurrent)
        let calls = Locked<[String]>([])
        let notified = Locked<[UpdateResult]>([])
        let started = Locked(true)
        var isStartedForWork: Bool { started.get() }

        func updateNow() async -> UpdateResult {
            calls.withLock { $0.append("updateNow") }
            return update.get()
        }
        func notifyUpdateResult(_ result: UpdateResult) async { notified.withLock { $0.append(result) } }
        func updateOtherConfigApis() async { calls.withLock { $0.append("updateOtherConfigApis") } }
        func syncAllFiles() async -> [String: VaultFileResult] {
            calls.withLock { $0.append("syncAllFiles") }
            return [:]
        }
        func wipeStaleVaultFiles() async { calls.withLock { $0.append("wipeStaleVaultFiles") } }
        func pickUpPendingEnrollments() async { calls.withLock { $0.append("pickUpPendingEnrollments") } }
        func renewClientCertsIfNeeded() async { calls.withLock { $0.append("renewClientCertsIfNeeded") } }
        func attestAll() async { calls.withLock { $0.append("attestAll") } }
    }

    private let target = FakeTarget()

    private func doWork(_ runAttemptCount: Int = 0) async -> CertificateUpdateWorker.Result {
        await CertificateUpdateWorker.doWork(target, runAttemptCount: runAttemptCount)
    }

    // MARK: The worker

    func testNotStartedTheJobDoesNothingAndAsksForNoRetry() async {
        target.started.set(false)
        let result = await doWork()
        XCTAssertEqual(result, .success, "no retry: there is nothing to update")
        XCTAssertEqual(target.calls.get(), [])
        XCTAssertEqual(target.notified.get(), [], "the listener does not hear \"not initialized\" every period")
    }

    func testSuccessOnUpdated() async {
        target.update.set(.updated(newVersion: 5))
        let result = await doWork()
        XCTAssertEqual(result, .success)
    }

    func testSuccessOnAlreadyCurrent() async {
        target.update.set(.alreadyCurrent)
        let result = await doWork()
        XCTAssertEqual(result, .success)
    }

    func testRetryOnFailedWhenTheAttemptIsBelowTheMaximum() async {
        target.update.set(.failed(reason: "network error"))
        let result = await doWork(0)
        XCTAssertEqual(result, .retry)
    }

    func testFailureOnFailedWhenTheAttemptIsAtTheMaximum() async {
        target.update.set(.failed(reason: "network error"))
        let result = await doWork(3)
        XCTAssertEqual(result, .failure)
    }

    func testRetryOnFailedAtAttempt2() async {
        target.update.set(.failed(reason: "timeout"))
        let result = await doWork(2)
        XCTAssertEqual(result, .retry)
    }

    func testTheUpdateResultIsNotifiedAndEveryStepRunsInTheKotlinOrder() async {
        target.update.set(.updated(newVersion: 10))
        _ = await doWork()
        XCTAssertEqual(target.notified.get(), [.updated(newVersion: 10)])
        XCTAssertEqual(target.calls.get(), [
            "updateNow", "updateOtherConfigApis", "syncAllFiles", "wipeStaleVaultFiles",
            "pickUpPendingEnrollments", "renewClientCertsIfNeeded", "attestAll",
        ])
    }

    // MARK: The scheduler

    private func scheduler(
        submitter: PeriodicUpdateScheduler.BackgroundSubmitter? = nil,
        sleep: @escaping @Sendable (Int64) async -> Void = { _ in try? await Task.sleep(nanoseconds: 3_600_000_000_000) },
        changes: Locked<Int> = Locked(0),
        clock: (@Sendable () -> Int64)? = nil,
        activationCenter: NotificationCenter? = nil
    ) -> PeriodicUpdateScheduler {
        let target = self.target
        return PeriodicUpdateScheduler(
            work: { attempts in await CertificateUpdateWorker.doWork(target, runAttemptCount: attempts) },
            onChange: { changes.withLock { $0 += 1 } },
            backgroundSubmitter: { submitter },
            sleep: sleep,
            clock: clock ?? { Int64(Date().timeIntervalSince1970 * 1000) },
            activationCenter: activationCenter
        )
    }

    /// A wall clock the test moves, and a `sleep` that moves it: the loop's waits are recorded, not waited.
    private final class FakeTime: @unchecked Sendable {
        let now = Locked<Int64>(1_800_000_000_000)
        let waits = Locked<[Int64]>([])
        var clock: @Sendable () -> Int64 { { [now] in now.get() } }
        /// Records the wait and lets it pass at once (5 ms of real time, so the test can look in between).
        var sleep: @Sendable (Int64) async -> Void {
            { [now, waits] ms in
                waits.withLock { $0.append(ms) }
                try? await Task.sleep(nanoseconds: 5_000_000)
                now.withLock { $0 += ms }
            }
        }
        /// Records the wait and never ends on its own (the app is "in front, timer pending").
        var sleepForEver: @Sendable (Int64) async -> Void {
            { [waits] ms in
                waits.withLock { $0.append(ms) }
                try? await Task.sleep(nanoseconds: 3_600_000_000_000)
            }
        }
    }

    func testANewScheduleRunsTheJobOnceRightAwayAndIsThenEnqueued() async throws {
        let changes = Locked(0)
        let scheduler = scheduler(changes: changes)
        XCTAssertTrue(scheduler.schedule(intervalMinutes: 15))

        let ran = await eventually { self.target.notified.get().count == 1 }
        XCTAssertTrue(ran, "a new WorkManager periodic job runs as soon as it is enqueued")
        let enqueued = await eventually { scheduler.tasks().first?.state == .enqueued && changes.get() >= 3 }
        XCTAssertTrue(enqueued)
        let tasks = scheduler.tasks()
        XCTAssertEqual(tasks.count, 1)
        XCTAssertEqual(tasks[0].runAttemptCount, 0)
        XCTAssertEqual(UUID(uuidString: tasks[0].id)?.uuidString.lowercased(), tasks[0].id)
        scheduler.cancel()
    }

    func testCancelLeavesNothingEnqueuedOrRunningAndScheduleBringsItBack() async throws {
        let scheduler = scheduler()
        scheduler.schedule(intervalMinutes: 15)
        _ = await eventually { scheduler.tasks().first?.state == .enqueued && self.target.notified.get().count == 1 }
        scheduler.cancel()
        XCTAssertEqual(scheduler.tasks().map(\.state), [.cancelled])
        XCTAssertFalse(scheduler.isScheduled)

        scheduler.schedule(intervalMinutes: 15)
        XCTAssertEqual(Set(scheduler.tasks().map(\.state)).subtracting([.cancelled]).isEmpty, false)
        XCTAssertTrue(scheduler.tasks().contains { [.enqueued, .running].contains($0.state) })
        scheduler.cancel()
    }

    func testANewScheduleReplacesThePreviousOne() async throws {
        let scheduler = scheduler()
        scheduler.schedule(intervalMinutes: 15)
        let first = try XCTUnwrap(scheduler.tasks().last?.id)
        scheduler.schedule(intervalMinutes: 60)
        let tasks = scheduler.tasks()
        XCTAssertEqual(tasks.count, 2)
        XCTAssertEqual(tasks[0].id, first)
        XCTAssertEqual(tasks[0].state, .cancelled)
        XCTAssertNotEqual(tasks[1].id, first)
        XCTAssertNotEqual(tasks[1].state, .cancelled)
        scheduler.cancel()
        for _ in 0..<5 { scheduler.schedule(intervalMinutes: 15) }
        XCTAssertEqual(scheduler.tasks().count, PeriodicUpdateScheduler.historyLimit + 1, "cancelled entries are pruned")
        scheduler.cancel()
    }

    func testAFailedRunIsRetriedWithBackoffAndCountsItsAttempts() async throws {
        target.update.set(.failed(reason: "offline"))
        let time = FakeTime()
        let waits = time.waits
        let scheduler = scheduler(sleep: time.sleep, clock: time.clock)
        scheduler.schedule(intervalMinutes: 15)
        let retried = await eventually { waits.get().count >= 3 }
        XCTAssertTrue(retried)
        scheduler.cancel()
        // 30 s, 60 s, 120 s … never longer than the interval.
        XCTAssertEqual(Array(waits.get().prefix(3)), [30_000, 60_000, 120_000])
        XCTAssertGreaterThanOrEqual(target.notified.get().count, 3)
    }

    func testRunNowRunsTheScheduledJobAndNothingWithoutOne() async throws {
        let scheduler = scheduler()
        await scheduler.runNow()
        XCTAssertTrue(target.notified.get().isEmpty, "no job scheduled: nothing to run (cmd jobscheduler run -f)")

        scheduler.schedule(intervalMinutes: 15)
        _ = await eventually { self.target.notified.get().count == 1 }
        await scheduler.runNow()
        XCTAssertEqual(target.notified.get().count, 2)
        XCTAssertEqual(scheduler.tasks().last?.state, .enqueued)
        scheduler.cancel()
    }

    func testWhereBackgroundTasksAcceptTheRequestTheyTakeOver() async throws {
        let submitted = Locked<[Date]>([])
        let cancelled = Locked(0)
        let submitter = PeriodicUpdateScheduler.BackgroundSubmitter(
            submit: { date in submitted.withLock { $0.append(date) } },
            cancel: { cancelled.withLock { $0 += 1 } }
        )
        let scheduler = scheduler(submitter: submitter)
        scheduler.schedule(intervalMinutes: 15)
        XCTAssertEqual(submitted.get().count, 1)
        XCTAssertEqual(submitted.get()[0].timeIntervalSinceNow, 900, accuracy: 5)
        _ = await eventually { self.target.notified.get().count == 1 }

        // A background launch submits the next request, then runs.
        let succeeded = await scheduler.runFromBackground()
        XCTAssertTrue(succeeded)
        XCTAssertEqual(submitted.get().count, 2)
        XCTAssertEqual(target.notified.get().count, 2)

        scheduler.cancel()
        XCTAssertEqual(cancelled.get(), 1)
    }

    // A real iPhone, 2026-12-04: the app stayed in front for 40 minutes at a
    // 15-minute interval and updated once, at start. The accepted background
    // request used to switch the in-process schedule off, and iOS starts that
    // task only while the app is in the background, when it chooses to.
    func testWhereBackgroundTasksAcceptTheRequestTheAppStillUpdatesEveryIntervalWhileItRuns() async throws {
        let submitted = Locked(0)
        let submitter = PeriodicUpdateScheduler.BackgroundSubmitter(submit: { _ in submitted.withLock { $0 += 1 } }, cancel: {})
        let time = FakeTime()
        let scheduler = scheduler(submitter: submitter, sleep: time.sleep, clock: time.clock)
        scheduler.schedule(intervalMinutes: 15)
        XCTAssertEqual(submitted.get(), 1, "the background road is asked too")

        let ranAgain = await eventually { self.target.notified.get().count >= 3 }
        XCTAssertTrue(ranAgain, "one run at start, then one per interval, with no background launch at all")
        scheduler.cancel()
        XCTAssertEqual(Array(time.waits.get().prefix(2)), [900_000, 900_000])
    }

    func testWhenTheAppComesToTheFrontAnOverdueUpdateRunsAtOnceAndAFreshOneDoesNot() async throws {
        let time = FakeTime()
        let center = NotificationCenter()
        let scheduler = scheduler(sleep: time.sleepForEver, clock: time.clock, activationCenter: center)
        scheduler.schedule(intervalMinutes: 15)
        _ = await eventually { self.target.notified.get().count == 1 && scheduler.tasks().last?.state == .enqueued }

        // In front again after 5 minutes: nothing is due.
        time.now.withLock { $0 += 5 * 60_000 }
        center.post(name: Notification.Name("UIApplicationDidBecomeActiveNotification"), object: nil)
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(target.notified.get().count, 1)

        // The phone slept through the night: the loop's timer did not count it, the wall clock did.
        time.now.withLock { $0 += 8 * 3_600_000 }
        center.post(name: Notification.Name("UIApplicationDidBecomeActiveNotification"), object: nil)
        let caughtUp = await eventually { self.target.notified.get().count == 2 }
        XCTAssertTrue(caughtUp, "an overdue update runs when the app becomes active")

        // Twice in a row (scene + app notifications): still one run.
        center.post(name: Notification.Name("UIApplicationDidBecomeActiveNotification"), object: nil)
        center.post(name: Notification.Name("NSApplicationDidBecomeActiveNotification"), object: nil)
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(target.notified.get().count, 2)
        scheduler.cancel()

        // No job scheduled: becoming active runs nothing.
        time.now.withLock { $0 += 8 * 3_600_000 }
        center.post(name: Notification.Name("UIApplicationDidBecomeActiveNotification"), object: nil)
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(target.notified.get().count, 2)
    }

    func testARunByAnotherRoadMovesTheNextOneInsteadOfRunningTwice() async throws {
        let submitter = PeriodicUpdateScheduler.BackgroundSubmitter(submit: { _ in }, cancel: {})
        let time = FakeTime()
        let gate = Locked(false)
        // The loop's timer "fires" only when the test opens the gate.
        let scheduler = scheduler(submitter: submitter, sleep: { ms in
            time.waits.withLock { $0.append(ms) }
            while !gate.get() { try? await Task.sleep(nanoseconds: 2_000_000) }
            gate.set(false)
        }, clock: time.clock)
        scheduler.schedule(intervalMinutes: 15)
        _ = await eventually { self.target.notified.get().count == 1 && time.waits.get().count == 1 }

        // 14 minutes in, iOS launches the background task: it runs.
        time.now.withLock { $0 += 14 * 60_000 }
        let succeeded = await scheduler.runFromBackground()
        XCTAssertTrue(succeeded)
        XCTAssertEqual(target.notified.get().count, 2)

        // A minute later the loop's 15-minute timer fires: the job ran a minute ago, so it waits what is left.
        time.now.withLock { $0 += 60_000 }
        gate.set(true)
        let waitedAgain = await eventually { time.waits.get().count == 2 }
        XCTAssertTrue(waitedAgain)
        XCTAssertEqual(target.notified.get().count, 2, "not a second run a minute after the first")
        XCTAssertEqual(time.waits.get().last, 14 * 60_000)
        scheduler.cancel()
    }

    // A phone whose clock ran two days ahead is corrected: the last run then
    // lies in the future. The wait used to restart at every look, so nothing
    // ran until the clock had passed the old time — two days without updates.
    func testAClockSetBackBehindTheLastRunCostsOneIntervalNotTheWholeDifference() async throws {
        let time = FakeTime()
        let gate = Locked(false)
        // The loop's timer "fires" only when the test opens the gate.
        let scheduler = scheduler(sleep: { ms in
            time.waits.withLock { $0.append(ms) }
            while !gate.get() { try? await Task.sleep(nanoseconds: 2_000_000) }
            gate.set(false)
        }, clock: time.clock)
        scheduler.schedule(intervalMinutes: 15)
        _ = await eventually { self.target.notified.get().count == 1 && time.waits.get().count == 1 }

        // The clock is corrected by two days; the loop's 15-minute timer fires.
        time.now.withLock { $0 += 15 * 60_000 - 2 * 86_400_000 }
        gate.set(true)
        let waitedAgain = await eventually { time.waits.get().count == 2 }
        XCTAssertTrue(waitedAgain)
        XCTAssertEqual(time.waits.get().last, 15 * 60_000, "the wait restarts from the corrected clock")
        XCTAssertEqual(target.notified.get().count, 1)

        // One interval after that the update runs, two days before the clock passes the old time.
        time.now.withLock { $0 += 15 * 60_000 }
        gate.set(true)
        let ranAgain = await eventually { self.target.notified.get().count == 2 }
        XCTAssertTrue(ranAgain, "a clock set back delays the next update by one interval at most")
        scheduler.cancel()
    }

    func testAfterAClockSetBackTheAppComingToTheFrontStillCatchesUp() async throws {
        let time = FakeTime()
        let center = NotificationCenter()
        let scheduler = scheduler(sleep: time.sleepForEver, clock: time.clock, activationCenter: center)
        scheduler.schedule(intervalMinutes: 15)
        _ = await eventually { self.target.notified.get().count == 1 && scheduler.tasks().last?.state == .enqueued }
        let active = Notification.Name("UIApplicationDidBecomeActiveNotification")

        // Corrected by two days, in front five minutes later: nothing is due yet.
        time.now.withLock { $0 += 5 * 60_000 - 2 * 86_400_000 }
        center.post(name: active, object: nil)
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(target.notified.get().count, 1)

        // In front again an hour later: overdue by the corrected clock.
        time.now.withLock { $0 += 3_600_000 }
        center.post(name: active, object: nil)
        let caughtUp = await eventually { self.target.notified.get().count == 2 }
        XCTAssertTrue(caughtUp, "the update does not wait for the clock to pass the old time")
        scheduler.cancel()
    }

    func testWhereBackgroundTasksRefuseTheInProcessSchedulerRuns() async throws {
        struct Unavailable: Error {}
        let submitter = PeriodicUpdateScheduler.BackgroundSubmitter(submit: { _ in throw Unavailable() }, cancel: {})
        let scheduler = scheduler(submitter: submitter)
        XCTAssertTrue(scheduler.schedule(intervalMinutes: 15))
        let ran = await eventually { self.target.notified.get().count == 1 }
        XCTAssertTrue(ran)
        scheduler.cancel()
    }
}
