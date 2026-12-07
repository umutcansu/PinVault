// Bounds what a refused TLS handshake may cost the config server. Copy this
// file together with PinVaultAlamofire.swift or PinVaultKingfisher.swift (both
// use it).
//
// After a refused handshake the glue code fetches the config once and sends
// the request again when the config changed (the server's certificate
// changed). A refused handshake is something anyone on the network path can
// cause, and each fetch is a request to the config server, so the fetches are
// bounded here (the library's own sessions bound theirs in the same way):
//   - at most `maxRefetches` (6) fetches per `window` (5 minutes), whatever the hosts;
//   - a host whose recovery brought no new config `maxFailuresPerHost` (3)
//     times within the window gets no further fetch until the window has passed;
//   - one fetch at a time: requests refused together share it, and a request
//     refused before a fetch finished takes that fetch's outcome.
// Nothing here decides trust: a retried request is judged by the pins again.

import Foundation
import PinVault

public final class PinVaultRecoveryGate: @unchecked Sendable {
    public static let shared = PinVaultRecoveryGate()

    /// Config fetches allowed per `windowNanos`, across all hosts.
    public static let maxRefetches = 6
    /// Recoveries of one host that brought no new config, per `windowNanos`.
    public static let maxFailuresPerHost = 3
    public static let windowNanos: UInt64 = 5 * 60 * 1_000_000_000
    /// Hosts kept (host names come from requests); the oldest goes first.
    static let maxTrackedHosts = 64

    private let refetch: @Sendable () async -> Bool
    private let now: @Sendable () -> UInt64

    private let lock = NSLock()
    /// Host → when its handshake was last refused.
    private var refusedAt: [String: UInt64] = [:]
    /// Host → when its recoveries brought no new config (current window).
    private var failures: [String: [UInt64]] = [:]
    /// When the fetches of the current window started.
    private var refetches: [UInt64] = []
    private var last: (finishedAt: UInt64, updated: Bool)?
    private var flight: Task<Bool, Never>?

    /// - Parameters:
    ///   - refetch: fetches the config; true when it brought a new one.
    ///   - now: a monotonic clock in nanoseconds (tests set both).
    public init(
        refetch: @escaping @Sendable () async -> Bool = {
            if case .updated = await PinVault.shared.updateNow() { return true }
            return false
        },
        now: @escaping @Sendable () -> UInt64 = { DispatchTime.now().uptimeNanoseconds }
    ) {
        self.refetch = refetch
        self.now = now
    }

    /// The trust check refused a handshake to `host`.
    public func noteRefusal(host: String) {
        let host = host.lowercased()
        let time = now()
        lock.withLock {
            refusedAt[host] = time
            Self.trim(&refusedAt) { $0 }
        }
    }

    /// Call when a request to `host` failed. True: the config changed since the
    /// handshake was refused, send the request again (once). False: no refusal
    /// was noted for the host, nothing new came, or the budget is spent.
    public func recover(host: String) async -> Bool {
        let host = host.lowercased()
        let step: Step = lock.withLock {
            let time = now()
            guard let refused = refusedAt[host], time &- refused < Self.windowNanos else { return .answer(false) }
            if let last, last.finishedAt >= refused { return .answer(last.updated) }
            if let flight { return .join(flight) }

            refetches.removeAll { time &- $0 >= Self.windowNanos }
            failures[host]?.removeAll { time &- $0 >= Self.windowNanos }
            guard refetches.count < Self.maxRefetches,
                  (failures[host]?.count ?? 0) < Self.maxFailuresPerHost else { return .answer(false) }
            refetches.append(time)
            let task = Task { [self] in
                let updated = await refetch()
                let finished = now()
                lock.withLock {
                    last = (finished, updated)
                    flight = nil
                }
                return updated
            }
            flight = task
            return .join(task)
        }
        switch step {
        case .answer(let retry):
            return retry
        case .join(let task):
            let updated = await task.value
            if !updated {
                let time = now()
                lock.withLock {
                    failures[host, default: []].append(time)
                    Self.trim(&failures) { $0.last ?? 0 }
                }
            }
            return updated
        }
    }

    private enum Step {
        case answer(Bool)
        case join(Task<Bool, Never>)
    }

    private static func trim<Value>(_ hosts: inout [String: Value], age: (Value) -> UInt64) {
        while hosts.count > maxTrackedHosts, let oldest = hosts.min(by: { age($0.value) < age($1.value) }) {
            hosts.removeValue(forKey: oldest.key)
        }
    }
}
