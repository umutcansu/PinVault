package io.github.umutcansu.pinvault.ssl

/**
 * The freshness and version decisions of config intake, as pure functions:
 * no clock, no store. [SSLCertificateUpdater] asks here and words the
 * refusal; the iOS library has the same two functions
 * (`TLS/ConfigIntakeRules.swift`), and both are held to ONE list of cases,
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/config-intake.json`
 * (`ConfigIntakeParityTest`). Before, the limits lived inside each platform's
 * updater and no test named them: one platform could move a bound and the
 * fleets would disagree on which configs they accept.
 */
internal object ConfigIntakeRules {

    /** How far ahead of the device clock a config's issuedAt may be. */
    const val MAX_CLOCK_SKEW_MS = 60L * 60 * 1000

    /** Longest accepted expiresAt - issuedAt. */
    const val MAX_VALIDITY_MS = 30L * 24 * 60 * 60 * 1000

    /** Largest accepted step of a per-host version over the stored one (and the highest first version). */
    const val MAX_VERSION_JUMP = 1_000_000L

    enum class WindowProblem {
        /** A signed config without issuedAt or expiresAt. */
        MISSING_TIMES,
        /** issuedAt more than [MAX_CLOCK_SKEW_MS] ahead of the device clock. */
        ISSUED_AHEAD,
        /** expiresAt has passed (by the clock expiry is judged with). */
        EXPIRED,
        /** expiresAt - issuedAt above [MAX_VALIDITY_MS]. */
        WINDOW_TOO_LONG,
        /** expiresAt more than [MAX_VALIDITY_MS] + [MAX_CLOCK_SKEW_MS] from now. */
        EXPIRES_TOO_FAR
    }

    /**
     * Why a config with these times is refused, or null. Checked in this
     * order; [expiryNow] (the trusted clock's answer, which reads the store)
     * is asked only when the first two pass.
     */
    inline fun windowProblem(issuedAt: Long, expiresAt: Long, signed: Boolean, now: Long, expiryNow: () -> Long): WindowProblem? {
        if (signed && (issuedAt <= 0L || expiresAt <= 0L)) return WindowProblem.MISSING_TIMES
        if (issuedAt > now + MAX_CLOCK_SKEW_MS) return WindowProblem.ISSUED_AHEAD
        if (expiresAt > 0L && expiresAt <= expiryNow()) return WindowProblem.EXPIRED
        if (issuedAt > 0L && expiresAt > 0L && expiresAt - issuedAt > MAX_VALIDITY_MS) return WindowProblem.WINDOW_TOO_LONG
        if (expiresAt > now + MAX_VALIDITY_MS + MAX_CLOCK_SKEW_MS) return WindowProblem.EXPIRES_TOO_FAR
        return null
    }

    enum class VersionProblem {
        /** A host never seen before, starting above [MAX_VERSION_JUMP]. */
        FIRST_TOO_HIGH,
        /** Below the highest version this device accepted for the host. */
        DOWNGRADE,
        /** More than [MAX_VERSION_JUMP] above it. */
        JUMP
    }

    /** Why a host at [version] is refused over [watermark] (null = never seen), or null. */
    fun versionProblem(watermark: Int?, version: Int): VersionProblem? = when {
        // Nothing to jump from: the first version is capped instead — a host
        // started at Int.MAX_VALUE would leave no version above it.
        watermark == null -> if (version > MAX_VERSION_JUMP) VersionProblem.FIRST_TOO_HIGH else null
        version < watermark -> VersionProblem.DOWNGRADE
        version.toLong() - watermark > MAX_VERSION_JUMP -> VersionProblem.JUMP
        else -> null
    }

    enum class KeySetVersionProblem {
        /** Not above the set in force: keep that one. */
        NOT_NEWER,
        /** More than [MAX_VERSION_JUMP] above it: refused (versions never go back down). */
        JUMP
    }

    /**
     * Why a signing-key set at [version] is not taken over the set in force at
     * [current] (0 = compiled-in keys, no set applied yet), or null. The first
     * set is exempt from the jump limit (date-style versions are in the field).
     * The server refuses such an upload the same way (review 2026-12-12, A3).
     */
    fun keySetVersionProblem(current: Int, version: Int): KeySetVersionProblem? = when {
        version <= current -> KeySetVersionProblem.NOT_NEWER
        current > 0 && version.toLong() - current > MAX_VERSION_JUMP -> KeySetVersionProblem.JUMP
        else -> null
    }
}
