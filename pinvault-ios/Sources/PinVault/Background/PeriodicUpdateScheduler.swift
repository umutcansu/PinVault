import Foundation
#if canImport(BackgroundTasks) && os(iOS)
import BackgroundTasks
#endif

/// Schedules the periodic certificate update (the WorkManager periodic job of
/// Android, unique work `ssl_cert_update`, policy REPLACE).
///
/// Two roads run the same job, and one run at a time:
///
/// - **In the process**, always: the first run right away, then one per
///   interval while the app runs, a failed run retried with backoff. When the
///   app becomes active again (``appBecameActive()``, wired to the platform's
///   notification) a run that is overdue by the wall clock starts at once: a
///   timer does not count the time the device slept.
/// - **In the background**, where the platform takes the request: a
///   `BGAppRefreshTaskRequest` with ``PinVault/backgroundTaskIdentifier`` (the
///   app calls `PinVault.registerBackgroundTask()` at launch); every run
///   submits the next one. `submit` throws on the simulator, and without the
///   Info.plist entry or the registered handler.
///
/// Until 2.15.0 a device whose request was accepted ran the job once and then
/// left everything to the background road. iOS starts that task only while
/// the app is in the background, and when it chooses to (often hours later, or
/// never for an app the user swiped away), so an app that stayed open never
/// updated again.
///
/// ``tasks()`` reports the job the way `getScheduledWorkInfo` does: ENQUEUED
/// between runs, RUNNING during one, CANCELLED after ``cancel()`` or when a new
/// schedule replaced it (kept in the list for a while, like WorkManager's
/// finished work), with the retry count of the current period.
final class PeriodicUpdateScheduler: @unchecked Sendable {

    private static let log = PinVaultLog.tag("SSLCertificateUpdater")

    /// What one run does; returns the worker's result.
    typealias Work = @Sendable (_ runAttemptCount: Int) async -> CertificateUpdateWorker.Result

    /// Submits a background request whose earliest start is the given date; throws when the platform refuses.
    struct BackgroundSubmitter: Sendable {
        let submit: @Sendable (_ earliestBegin: Date) throws -> Void
        let cancel: @Sendable () -> Void
    }

    /// The first retry waits this long, doubling after that (WorkManager's exponential backoff).
    static let backoffBaseMs: Int64 = 30_000
    /// Cancelled entries kept in ``tasks()``.
    static let historyLimit = 3

    private struct Entry {
        var info: ScheduledTaskInfo
        let intervalMs: Int64
        /// False where the background road took the request (it is cancelled with the job).
        let inProcess: Bool
        var loop: Task<Void, Never>?
        /// When the last run ended (wall clock), by whichever road; nil = never ran.
        var lastRunEndedMs: Int64?
        /// How long after that the next one is due: the interval, or the backoff after a run that asks for a retry.
        var nextDelayMs: Int64 = 0

        /// Milliseconds until the next run is due at `now` (0 or less = due).
        ///
        /// A wall clock found behind the last run (a phone whose clock ran
        /// ahead and was corrected) restarts the wait from `now`, and that is
        /// remembered: the job is then late by one delay at most. Answering
        /// "one more delay" without remembering it gave the same answer at
        /// every look, so nothing ran until the clock had passed the old time.
        mutating func untilDue(_ now: Int64) -> Int64 {
            guard let last = lastRunEndedMs else { return 0 }
            if now < last {
                lastRunEndedMs = now
                return nextDelayMs
            }
            return last + nextDelayMs - now
        }
    }

    private struct State {
        var current: Entry?
        var history: [ScheduledTaskInfo] = []
    }

    private let state = Locked(State())
    /// One run at a time (the loop, a background launch, the E2E hook).
    private let runGate = AsyncGate()
    private let work: Work
    private let onChange: @Sendable () -> Void
    private let backgroundSubmitter: @Sendable () -> BackgroundSubmitter?
    private let sleep: @Sendable (_ milliseconds: Int64) async -> Void
    private let clock: @Sendable () -> Int64
    private let activation = Locked<(center: NotificationCenter, tokens: [any NSObjectProtocol])?>(nil)

    /// The notifications that say the app is in front again (UIKit, AppKit); by
    /// name, so the library needs neither framework.
    static let activationNotifications = [
        Notification.Name("UIApplicationDidBecomeActiveNotification"),
        Notification.Name("NSApplicationDidBecomeActiveNotification")
    ]

    /// - Parameters:
    ///   - backgroundSubmitter: the BGTaskScheduler road, asked at every
    ///     schedule; nil = in-process only (tests, macOS, no registered handler).
    ///   - onChange: called whenever ``tasks()`` changes (the E2E report).
    ///   - clock: wall-clock milliseconds, for "is a run overdue".
    ///   - activationCenter: where ``activationNotifications`` are observed; nil = not observed.
    init(
        work: @escaping Work,
        onChange: @escaping @Sendable () -> Void = {},
        backgroundSubmitter: @escaping @Sendable () -> BackgroundSubmitter? = { nil },
        sleep: @escaping @Sendable (_ milliseconds: Int64) async -> Void = { try? await Task.sleep(nanoseconds: UInt64(max($0, 0)) * 1_000_000) },
        clock: @escaping @Sendable () -> Int64 = { Int64((Date().timeIntervalSince1970 * 1000).rounded(.down)) },
        activationCenter: NotificationCenter? = nil
    ) {
        self.work = work
        self.onChange = onChange
        self.backgroundSubmitter = backgroundSubmitter
        self.sleep = sleep
        self.clock = clock
        if let activationCenter {
            let tokens = Self.activationNotifications.map { name in
                activationCenter.addObserver(forName: name, object: nil, queue: nil) { [weak self] _ in self?.appBecameActive() }
            }
            activation.set((activationCenter, tokens))
        }
    }

    deinit {
        state.withLock { $0.current?.loop?.cancel() }
        if let activation = activation.get() { activation.tokens.forEach(activation.center.removeObserver) }
    }

    // MARK: Scheduling

    /// Schedules the job every `intervalMinutes` (at least one), replacing the
    /// one scheduled before. Returns whether it was scheduled.
    @discardableResult
    func schedule(intervalMinutes: Int64) -> Bool {
        let intervalMs = max(intervalMinutes, 1) * 60_000
        let info = ScheduledTaskInfo(id: UUID().uuidString.lowercased(), state: .enqueued, runAttemptCount: 0)

        var inProcess = true
        if let submitter = backgroundSubmitter() {
            do {
                try submitter.submit(Date().addingTimeInterval(TimeInterval(intervalMs) / 1000))
                inProcess = false
            } catch {
                Self.log.d("BGTaskScheduler refused the request (\(error)) — the in-process scheduler runs the periodic update")
            }
        }

        let replaced = state.withLock { state -> Entry? in
            let previous = state.current
            if let previous { state.history = Self.trimmed(state.history + [Self.cancelled(previous.info)]) }
            state.current = Entry(info: info, intervalMs: intervalMs, inProcess: inProcess, loop: nil)
            return previous
        }
        replaced?.loop?.cancel()
        // A new WorkManager periodic job runs once right away, then one per
        // interval while the app runs — also where the background road took the
        // request: that one only covers the time the app is not in front.
        let loop = Task { [weak self] () -> Void in
            await self?.runLoop(id: info.id)
        }
        state.withLock { state in
            if state.current?.info.id == info.id { state.current?.loop = loop } else { loop.cancel() }
        }
        Self.log.d("Periodic certificate updates scheduled — every \(intervalMs / 60_000) minutes")
        onChange()
        return true
    }

    /// Cancels the job (its entry stays listed as CANCELLED).
    func cancel() {
        let removed = state.withLock { state -> Entry? in
            guard let current = state.current else { return nil }
            state.history = Self.trimmed(state.history + [Self.cancelled(current.info)])
            state.current = nil
            return current
        }
        removed?.loop?.cancel()
        if let removed, !removed.inProcess { backgroundSubmitter()?.cancel() }
        Self.log.d("Periodic certificate updates cancelled")
        onChange()
    }

    /// The scheduled job and the ones replaced or cancelled recently, newest last.
    func tasks() -> [ScheduledTaskInfo] {
        state.withLock { state in state.history + (state.current.map { [$0.info] } ?? []) }
    }

    /// True while a job is scheduled.
    var isScheduled: Bool { state.withLock { $0.current != nil } }

    // MARK: Running

    /// Runs the scheduled job now (`cmd jobscheduler run -f`); nothing when none is scheduled.
    func runNow() async {
        guard let id = state.withLock({ $0.current?.info.id }) else {
            Self.log.d("No periodic certificate update is scheduled — nothing to run")
            return
        }
        _ = await runOnce(id: id)
    }

    /// The app is in front again: a run that is overdue by the wall clock
    /// starts now. The loop's timer cannot be trusted with that (it does not
    /// count the time the device slept), and the background road is the
    /// platform's to grant. Nothing when no job is scheduled, one is running,
    /// or the next is not due yet.
    func appBecameActive() {
        let now = clock()
        let due = state.withLock { state -> String? in
            guard let current = state.current, current.info.state != .running,
                  let wait = state.current?.untilDue(now), wait <= 0 else { return nil }
            return current.info.id
        }
        guard let due else { return }
        Self.log.d("App became active and the periodic update is overdue — running it now")
        Task { [weak self] in _ = await self?.runOnce(id: due, onlyIfDue: true) }
    }

    /// A background launch of the job (`BGAppRefreshTask`): the next request
    /// is submitted first, then the job runs. Returns whether it succeeded.
    func runFromBackground() async -> Bool {
        let (id, intervalMs) = state.withLock { ($0.current?.info.id, $0.current?.intervalMs) }
        if let intervalMs, let submitter = backgroundSubmitter() {
            try? submitter.submit(Date().addingTimeInterval(TimeInterval(intervalMs) / 1000))
        }
        guard let id else {
            // The process was started for the job: nothing in memory says it was scheduled.
            return await work(0) != .failure
        }
        return await runOnce(id: id) != .failure
    }

    /// The in-process schedule: the first run right away (a new WorkManager
    /// periodic job runs as soon as it is enqueued), then one whenever the
    /// next is due — an interval after the last run by ANY road, or the backoff
    /// after a run that asks for a retry. A run another road made meanwhile
    /// (a background launch, the app becoming active, ``runNow()``) moves the
    /// due time, so the loop sleeps what is left instead of running twice.
    private func runLoop(id: String) async {
        while !Task.isCancelled {
            guard let wait = state.withLock({ state -> Int64? in
                guard state.current?.info.id == id else { return nil }
                return state.current?.untilDue(clock())
            }) else { return }
            if wait > 0 {
                await sleep(wait)
                if Task.isCancelled { return }
            }
            guard await runOnce(id: id, onlyIfDue: true) != nil else {
                if state.withLock({ $0.current?.info.id != id }) { return }
                continue
            }
        }
    }

    /// One run of job `id`: RUNNING while it runs, then ENQUEUED again with the
    /// retry count (WorkManager's `runAttemptCount`: reset by a success or a failure).
    @discardableResult
    private func runOnce(id: String) async -> CertificateUpdateWorker.Result {
        await runOnce(id: id, onlyIfDue: false) ?? .failure
    }

    /// ``runOnce(id:)``; with `onlyIfDue` nothing runs (nil) when, once it is
    /// this caller's turn, the job is no longer due — another road ran it while
    /// this one waited. Nil also when `id` is not the current job.
    private func runOnce(id: String, onlyIfDue: Bool) async -> CertificateUpdateWorker.Result? {
        await runGate.lock()
        defer { runGate.unlock() }
        if onlyIfDue {
            let now = clock()
            let due: Bool = state.withLock { state -> Bool in
                guard state.current?.info.id == id, let wait = state.current?.untilDue(now) else { return false }
                return wait <= 0
            }
            if !due { return nil }
        }
        guard let attempts = updateState(id, { info in
            info.state = .running
        }) else { return nil }
        onChange()
        let result = await work(attempts)
        let ended = clock()
        state.withLock { state in
            guard var entry = state.current, entry.info.id == id else { return }
            entry.info.state = .enqueued
            entry.info.runAttemptCount = result == .retry ? entry.info.runAttemptCount + 1 : 0
            entry.lastRunEndedMs = ended
            entry.nextDelayMs = result == .retry
                ? min(Self.backoffBaseMs << min(max(entry.info.runAttemptCount - 1, 0), 20), entry.intervalMs)
                : entry.intervalMs
            state.current = entry
        }
        onChange()
        return result
    }

    /// Changes job `id` while it is the current one; returns its run attempt count before the change, nil when it is not.
    private func updateState(_ id: String, _ change: (inout ScheduledTaskInfo) -> Void) -> Int? {
        state.withLock { state in
            guard var entry = state.current, entry.info.id == id else { return nil }
            let attempts = entry.info.runAttemptCount
            change(&entry.info)
            state.current = entry
            return attempts
        }
    }

    private static func cancelled(_ info: ScheduledTaskInfo) -> ScheduledTaskInfo {
        var copy = info
        copy.state = .cancelled
        return copy
    }

    private static func trimmed(_ history: [ScheduledTaskInfo]) -> [ScheduledTaskInfo] {
        Array(history.suffix(historyLimit))
    }
}

#if canImport(BackgroundTasks) && os(iOS)
extension PeriodicUpdateScheduler.BackgroundSubmitter {
    /// `BGTaskScheduler` with `identifier` (a `BGAppRefreshTaskRequest`).
    static func appRefresh(_ identifier: String) -> PeriodicUpdateScheduler.BackgroundSubmitter {
        PeriodicUpdateScheduler.BackgroundSubmitter(
            submit: { earliestBegin in
                let request = BGAppRefreshTaskRequest(identifier: identifier)
                request.earliestBeginDate = earliestBegin
                try BGTaskScheduler.shared.submit(request)
            },
            cancel: { BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: identifier) }
        )
    }
}
#endif
