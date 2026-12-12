import Foundation

/// The freshness and version decisions of config intake, as pure functions:
/// no clock, no store. `SSLCertificateUpdater` asks here and words the
/// refusal; the Android library has the same two functions
/// (`ssl/ConfigIntakeRules.kt`), and both are held to ONE list of cases,
/// `Fixtures/parity/config-intake.json` (`ConfigIntakeParityTests`). Before,
/// the limits lived inside each platform's updater and no test named them:
/// one platform could move a bound and the fleets would disagree on which
/// configs they accept.
enum ConfigIntakeRules {

    /// How far ahead of the device clock a config's issuedAt may be.
    static let maxClockSkewMs: Int64 = 60 * 60 * 1000
    /// Longest accepted expiresAt - issuedAt.
    static let maxValidityMs: Int64 = 30 * 24 * 60 * 60 * 1000
    /// Largest accepted step of a per-host version over the stored one (and the highest first version).
    static let maxVersionJump: Int64 = 1_000_000

    enum WindowProblem: String {
        /// A signed config without issuedAt or expiresAt.
        case missingTimes = "missing_times"
        /// issuedAt more than ``maxClockSkewMs`` ahead of the device clock.
        case issuedAhead = "issued_ahead"
        /// expiresAt has passed (by the clock expiry is judged with).
        case expired
        /// expiresAt - issuedAt above ``maxValidityMs``.
        case windowTooLong = "window_too_long"
        /// expiresAt more than ``maxValidityMs`` + ``maxClockSkewMs`` from now.
        case expiresTooFar = "expires_too_far"
    }

    /// Why a config with these times is refused, or nil. Checked in this
    /// order; `expiryNow` (the trusted clock's answer, which reads the store)
    /// is asked once the first two pass, and always then — also for a config
    /// without expiresAt — so a store that cannot be read stops the intake
    /// (its error is rethrown) as it did before these rules were split out
    /// of the updater. The sums and the difference are saturating: the times
    /// are the server's numbers.
    static func windowProblem(
        issuedAt: Int64, expiresAt: Int64, signed: Bool, now: Int64, expiryNow: () throws -> Int64
    ) rethrows -> WindowProblem? {
        if signed, issuedAt <= 0 || expiresAt <= 0 { return .missingTimes }
        if issuedAt > saturating(now, plus: maxClockSkewMs) { return .issuedAhead }
        let judgedNow = try expiryNow()
        if expiresAt > 0, expiresAt <= judgedNow { return .expired }
        if issuedAt > 0, expiresAt > 0, saturating(expiresAt, minus: issuedAt) > maxValidityMs { return .windowTooLong }
        if expiresAt > saturating(saturating(now, plus: maxValidityMs), plus: maxClockSkewMs) { return .expiresTooFar }
        return nil
    }

    enum VersionProblem: String {
        /// A host never seen before, starting above ``maxVersionJump``.
        case firstTooHigh = "first_too_high"
        /// Below the highest version this device accepted for the host.
        case downgrade
        /// More than ``maxVersionJump`` above it.
        case jump
    }

    /// Why a host at `version` is refused over `watermark` (nil = never seen), or nil.
    static func versionProblem(watermark: Int?, version: Int) -> VersionProblem? {
        guard let watermark else {
            // Nothing to jump from: the first version is capped instead.
            return Int64(version) > maxVersionJump ? .firstTooHigh : nil
        }
        if version < watermark { return .downgrade }
        if saturating(Int64(version), minus: Int64(watermark)) > maxVersionJump { return .jump }
        return nil
    }

    enum KeySetVersionProblem: String {
        /// Not above the set in force: keep that one.
        case notNewer = "not_newer"
        /// More than ``maxVersionJump`` above it: refused (versions never go back down).
        case jump
    }

    /// Why a signing-key set at `version` is not taken over the set in force at
    /// `current` (0 = compiled-in keys, no set applied yet), or nil. The first set
    /// is exempt from the jump limit (date-style versions are in the field). The
    /// server refuses such an upload the same way (review 2026-12-12, A3).
    static func keySetVersionProblem(current: Int, version: Int) -> KeySetVersionProblem? {
        if version <= current { return .notNewer }
        if current > 0, saturating(Int64(version), minus: Int64(current)) > maxVersionJump { return .jump }
        return nil
    }

    private static func saturating(_ a: Int64, plus b: Int64) -> Int64 {
        let (sum, overflow) = a.addingReportingOverflow(b)
        return overflow ? (b > 0 ? .max : .min) : sum
    }

    private static func saturating(_ a: Int64, minus b: Int64) -> Int64 {
        let (difference, overflow) = a.subtractingReportingOverflow(b)
        return overflow ? (b < 0 ? .max : .min) : difference
    }
}
