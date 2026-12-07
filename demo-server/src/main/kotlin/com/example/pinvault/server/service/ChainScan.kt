package com.example.pinvault.server.service

import com.example.pinvault.server.model.PinConfig
import kotlinx.serialization.Serializable
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.concurrent.Callable
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * "Check every pinned host now": each pinned host is probed once and its
 * stored pins are compared with the chain it serves, by the device's rule
 * ([PinChain]). Started by an operator, never on a timer.
 *
 * Built for the chain changes Chrome's P-256 decision brings (2027-03-15):
 * a CA that replaces its chain leaves a backup pin that matches nothing, and
 * nothing shows it while the leaf pin still works. The scan reports what it
 * can see from THIS server — a CDN may serve another chain elsewhere, and a
 * probe trusts any certificate, so it is not evidence against an attacker.
 *
 * What it reports per host, and what it does not claim:
 *  - `state`: `matched`, `not_matching` (devices would refuse what is served),
 *    `unreachable`, `refused` (the egress filter), `wildcard` (an entry with
 *    no `LIVE_CHECK_HOST_MAP` target), `not_scanned` (the round's time ran out).
 *    Only `not_matching` is a failure: a host that did not answer never is.
 *  - `matchedBy`: `leaf` or `issuer` — which kind of pin carries the host.
 *  - `pinsNotServed`: stored pins not in the served chain. The server cannot
 *    tell a dead CA pin from the site's backup key the operator holds (a
 *    declared backup is never served), so it counts, it does not judge.
 *  - `keyWarnings` ([KeyWarnings]) for a publicly trusted chain only.
 *
 * Limits: one scan at a time server-wide (`409 scan_running`) and a cool-down
 * after it (`429 scan_cooldown`); each target (address, port, SNI) is probed
 * once however many Config APIs pin it; at most [maxConcurrent] probes at a
 * time on the scan's own threads (never the pin-write gate's); the round
 * stops after [budgetMs], the rest is `not_scanned`.
 */
class ChainScanner(
    private val gate: LiveCertificateGate,
    /** Whether a chain validates against the public trust store (`CertificateService.isPubliclyTrusted`). */
    private val publiclyTrusted: (List<X509Certificate>) -> Boolean,
    /** Reads the chain served at a URL (`CertificateService.readServedChain`), for the Config API's own pins. */
    private val readUrl: (String) -> List<X509Certificate>,
    private val maxConcurrent: Int = 8,
    private val budgetMs: Long = 120_000,
    private val cooldownMs: Long = 30_000,
    private val clock: () -> Long = System::currentTimeMillis
) {
    @Serializable
    data class HostScan(
        val configApiId: String,
        val hostname: String,
        val state: String,
        val matchedBy: String? = null,
        val pinsNotServed: Int = 0,
        val publiclyTrusted: Boolean? = null,
        val keyWarnings: List<String> = emptyList(),
        /** Subjects of the served P-256 CA certificates the warnings are about (public chains only). */
        val p256Cas: List<String> = emptyList(),
        /** Key kinds of the served chain, leaf first (`EC P-256`, `RSA 2048`, …). */
        val chainKeys: List<String> = emptyList(),
        /** Why it could not be checked; in the scan's own answer only (it may name a resolved address). */
        val error: String? = null
    )

    @Serializable
    data class Summary(
        val hosts: Int,
        val matched: Int,
        val notMatching: Int,
        val notChecked: Int,
        val p256Ca: Int,
        val issuerBackupP256: Int
    )

    @Serializable
    data class Result(
        val startedAt: String,
        val finishedAt: String,
        /** False when the round's time ran out before every host was probed. */
        val complete: Boolean,
        val hosts: List<HostScan>,
        /** The Config API's own pins, when the request named the address it is reached at. */
        val bootstrap: HostScan? = null,
        val summary: Summary,
        /** The one Config API the scan was limited to; null for a scan of all of them. */
        val configApiId: String? = null
    )

    /** The last scan with the pin state of every scope it read, for "stale" answers. */
    class Last(val result: Result, val stateHashes: Map<String, String>)

    /** A scan that cannot start now: `scan_running` (409) or `scan_cooldown` (429, [retryAfterSeconds]). */
    class Busy(val reason: String, val retryAfterSeconds: Long) : IllegalStateException(reason)

    private val running = AtomicBoolean(false)
    @Volatile private var finishedAt = 0L
    @Volatile var last: Last? = null
        private set

    /** The scan's own probe threads; a host that drips bytes holds one of these, never a gate thread. */
    private val probePool: ExecutorService = Executors.newCachedThreadPool { r -> Thread(r, "chain-scan-probe").apply { isDaemon = true } }

    /**
     * Scans [configs] (scope → its pin set) and, with [bootstrapUrl], the
     * Config API's own [bootstrapPins] at that address.
     *
     * [only]: the one Config API [configs] was limited to (null = all of
     * them); the result carries it, and such a result goes stale only by that
     * scope's pins.
     *
     * @throws Busy when a scan runs or has just finished.
     */
    fun scan(
        configs: Map<String, PinConfig>,
        bootstrapUrl: String? = null,
        bootstrapPins: List<String> = emptyList(),
        only: String? = null
    ): Result {
        val now = clock()
        if (!running.compareAndSet(false, true)) throw Busy("scan_running", 5)
        var ran = false
        try {
            val wait = finishedAt + cooldownMs - now
            if (finishedAt > 0 && wait > 0) throw Busy("scan_cooldown", (wait + 999) / 1000)
            ran = true
            val result = run(configs, bootstrapUrl, bootstrapPins, now).copy(configApiId = only)
            last = Last(result, configs.mapValues { PinDiff.stateHash(it.value) })
            return result
        } finally {
            if (ran) finishedAt = clock()
            running.set(false)
        }
    }

    private fun run(configs: Map<String, PinConfig>, bootstrapUrl: String?, bootstrapPins: List<String>, startedAt: Long): Result {
        val entries = configs.toSortedMap().flatMap { (scope, config) -> config.pins.map { scope to it } }
        // One probe per target: the same host pinned by several Config APIs, or two
        // names mapped to one target with the same SNI, give the same chain.
        val byTarget = entries.groupBy { (_, pin) -> gate.targetOf(pin) }
        val probed = mutableMapOf<LiveCertificateGate.ProbeTarget, LiveCertificateGate.Probe>()
        val targets = byTarget.keys.filterNotNull()
        val workers = Executors.newFixedThreadPool(maxConcurrent.coerceAtLeast(1)) { r -> Thread(r, "chain-scan").apply { isDaemon = true } }
        var complete = true
        try {
            val tasks = targets.map { target -> Callable { target to gate.probeHost(byTarget.getValue(target).first().second, probePool) } }
            val futures = workers.invokeAll(tasks, budgetMs, java.util.concurrent.TimeUnit.MILLISECONDS)
            futures.forEach { future ->
                if (future.isCancelled) complete = false
                else runCatching { future.get() }.getOrNull()?.let { (target, probe) -> probed[target] = probe }
            }
        } finally {
            workers.shutdownNow()
        }

        val hosts = entries.map { (scope, pin) ->
            val target = gate.targetOf(pin)
            when {
                // Not probeable: a wildcard without a LIVE_CHECK_HOST_MAP target (or mapped to
                // another wildcard), or a name a pin entry may not hold. The gate says which.
                target == null -> gate.unprobeable(pin).let { why ->
                    HostScan(scope, pin.hostname, if (why == LiveCertificateGate.WILDCARD_ERROR) STATE_WILDCARD else STATE_UNREACHABLE, error = why)
                }
                probed[target] == null -> HostScan(scope, pin.hostname, STATE_NOT_SCANNED)
                else -> classify(scope, pin.hostname, pin.sha256, probed.getValue(target), bootstrap = false)
            }
        }
        val bootstrap = bootstrapUrl?.let { url -> scanBootstrap(url, bootstrapPins) }
        val all = hosts + listOfNotNull(bootstrap)
        return Result(
            startedAt = Instant.ofEpochMilli(startedAt).toString(),
            finishedAt = Instant.ofEpochMilli(clock()).toString(),
            complete = complete,
            hosts = hosts,
            bootstrap = bootstrap,
            summary = Summary(
                hosts = all.size,
                matched = all.count { it.state == STATE_MATCHED },
                notMatching = all.count { it.state == STATE_NOT_MATCHING },
                notChecked = all.count { it.state != STATE_MATCHED && it.state != STATE_NOT_MATCHING },
                p256Ca = all.count { KeyWarnings.P256_CA in it.keyWarnings },
                issuerBackupP256 = all.count { KeyWarnings.ISSUER_BACKUP_P256 in it.keyWarnings || KeyWarnings.BOOTSTRAP_ISSUER_BACKUP_P256 in it.keyWarnings }
            )
        )
    }

    private fun scanBootstrap(url: String, pins: List<String>): HostScan {
        val future = probePool.submit<List<X509Certificate>> { readUrl(url) }
        return try {
            val chain = future.get(budgetMs.coerceAtMost(30_000), java.util.concurrent.TimeUnit.MILLISECONDS)
            val check = LiveCertificateGate.HostCheck(BOOTSTRAP, url, true, chain.map { PinChain.spkiPin(it) }, PinChain.satisfies(chain, pins))
            classify("", BOOTSTRAP, pins, LiveCertificateGate.Probe(check, chain), bootstrap = true)
        } catch (e: java.util.concurrent.TimeoutException) {
            future.cancel(true)
            HostScan("", BOOTSTRAP, STATE_UNREACHABLE, error = "no complete TLS handshake in time")
        } catch (e: java.util.concurrent.ExecutionException) {
            val cause = e.cause ?: e
            HostScan("", BOOTSTRAP, if (cause is EgressRefusedException && !cause.unresolved) STATE_REFUSED else STATE_UNREACHABLE, error = cause.message ?: cause.javaClass.simpleName)
        }
    }

    private fun classify(scope: String, hostname: String, pins: List<String>, probe: LiveCertificateGate.Probe, bootstrap: Boolean): HostScan {
        val chain = probe.chain
        if (chain.isNullOrEmpty()) {
            return HostScan(scope, hostname, if (probe.check.refused) STATE_REFUSED else STATE_UNREACHABLE, error = probe.check.error)
        }
        val served = chain.map { PinChain.spkiPin(it) }
        val kinds = chain.map { KeyKind.of(it) }
        val matched = PinChain.satisfies(chain, pins)
        val public = publiclyTrusted(chain)
        val p256Cas = KeyWarnings.p256CaIndexes(chain, kinds)
        val warnings = if (!public) emptyList() else buildList {
            if (p256Cas.isNotEmpty()) add(KeyWarnings.P256_CA)
            if (p256Cas.any { served[it] in pins }) add(if (bootstrap) KeyWarnings.BOOTSTRAP_ISSUER_BACKUP_P256 else KeyWarnings.ISSUER_BACKUP_P256)
        }
        return HostScan(
            configApiId = scope,
            hostname = hostname,
            state = if (matched) STATE_MATCHED else STATE_NOT_MATCHING,
            matchedBy = when {
                !matched -> null
                served[0] in pins -> "leaf"
                else -> "issuer"
            },
            pinsNotServed = pins.distinct().count { it !in served },
            publiclyTrusted = public,
            keyWarnings = warnings,
            p256Cas = if (public) p256Cas.map { chain[it].subjectX500Principal.name } else emptyList(),
            chainKeys = kinds.map { it.label }
        )
    }

    /**
     * The last result, and whether it is stale: a scanned scope's pins changed
     * since, or (for a scan of every Config API) another scope got pins. A
     * scan limited to one Config API says nothing about the others, so their
     * pins never make it stale.
     */
    fun lastFor(configs: Map<String, PinConfig>): Pair<Result, Boolean>? {
        val previous = last ?: return null
        val stale = previous.stateHashes.any { (scope, hash) -> configs[scope]?.let { PinDiff.stateHash(it) } != hash } ||
            (previous.result.configApiId == null &&
                configs.keys.any { it !in previous.stateHashes && configs.getValue(it).pins.isNotEmpty() })
        return previous.result to stale
    }

    companion object {
        const val STATE_MATCHED = "matched"
        const val STATE_NOT_MATCHING = "not_matching"
        const val STATE_UNREACHABLE = "unreachable"
        const val STATE_REFUSED = "refused"
        const val STATE_WILDCARD = "wildcard"
        const val STATE_NOT_SCANNED = "not_scanned"

        /** The name the Config API's own pins are reported under. */
        const val BOOTSTRAP = "(config-api)"
    }
}
