package com.example.pinvault.server.service

import com.example.pinvault.server.route.ServerTlsPins
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.time.Duration
import java.time.Instant

/**
 * Keeps the Config API's own certificate current without anyone pressing
 * "Renew (same key)": checked on a timer (Main: shortly after start, then
 * twice a day), a certificate within [renewWithin] of its end is reissued over
 * the SAME key — the plan `POST /api/v1/server-tls-pins/renew` makes — and the
 * listeners that serve it are restarted ([reload]).
 *
 * Why it may run without an approval: it changes no trust. The pins apps hold
 * and the stored backup key stay exactly as they are; only the certificate's
 * dates and serial move. What it prevents is the one thing a config cannot
 * fix: a certificate that ran out, which every phone refuses even with the
 * right pin. Every run that changes something is audited as `system`
 * (`bootstrap_cert_auto_renewed`, and to the webhook like any audit entry).
 *
 * A certificate this server cannot reissue (a CA issued it, the pins were read
 * from a proxy's URL, the served key is not a bootstrap pin) is left alone;
 * the refusal is audited once per reason (`bootstrap_cert_auto_renew_skipped`),
 * and the expiry monitor keeps warning as before.
 *
 * A certificate that is NOT YET valid by this clock is reissued too, whatever
 * its end date (review 2026-12-03): a server clock pushed forward (spoofed NTP)
 * made a renewal back-dated only by `CLOCK_SKEW_MS`, phones refused it once the
 * clock was right again, and every later run said "not due" until someone
 * renewed it by hand. Now the first run after the clock is corrected repairs it.
 */
class ConfigApiCertAutoRenew(
    private val planner: CertChangePlanner,
    private val serverTlsPins: ServerTlsPins,
    private val renewWithin: Duration = Duration.ofDays(DEFAULT_RENEW_DAYS),
    private val audit: AuditLog? = null,
    /** Restarts the listeners that serve the Config API's keystore, so the renewed certificate is presented. */
    private val reload: () -> Unit,
    private val clock: () -> Instant = Instant::now
) {
    sealed interface Result {
        /** More than [renewWithin] left; nothing done. */
        data class NotDue(val validUntil: Instant) : Result
        /** This server cannot reissue it; [reason] is the planner's (`no_keystore`, `not_self_signed`, `key_not_published`). */
        data class Skipped(val reason: String) : Result
        data class Renewed(val before: Instant, val validUntil: Instant) : Result
        data class Failed(val message: String) : Result
    }

    private var lastSkipped: String? = null

    /** One check; renews when due. Never throws (a timer thread must not die on it). */
    fun runOnce(): Result = try {
        // The same monitor as ServerTlsPins.apply: a regenerate, rotate or manual
        // renewal cannot slip in between reading the certificate and installing.
        synchronized(serverTlsPins) { check() }
    } catch (e: Exception) {
        val message = e.message ?: e.javaClass.simpleName
        println("Config API certificate auto-renewal failed: $message")
        audit?.record("bootstrap_cert_auto_renew_failed", "Automatic renewal of the Config API certificate failed: $message", actor = ACTOR, ip = "")
        Result.Failed(message)
    }

    private fun check(): Result {
        // Pins read from a proxy's URL: the certificate (and its date) lives at the
        // proxy, which renews it. Nothing to say on every start.
        val served = serverTlsPins.served() ?: return Result.Skipped("no_keystore")
        val validUntil = served.notAfter.toInstant()
        val notYetValid = served.notBefore.toInstant().isAfter(clock())
        if (!notYetValid && validUntil.isAfter(clock().plus(renewWithin))) return Result.NotDue(validUntil)

        val plan = try {
            planner.check(CertChangePlanner.Kind.BOOTSTRAP_RENEW, "", null)
            planner.plan(CertChangePlanner.Kind.BOOTSTRAP_RENEW, "", null, null, ByteArray(0))
        } catch (e: PlanRefused) {
            val reason = (e.body["reason"] as? JsonPrimitive)?.content ?: "refused"
            return skipped(reason, e.message ?: reason)
        }
        serverTlsPins.apply(plan)
        lastSkipped = null
        val renewedUntil = Instant.parse(plan.notAfter)
        val why = if (notYetValid) " — it was not valid yet by this server's clock (valid from ${served.notBefore.toInstant()})" else ""
        println("Config API certificate renewed over the same key: valid until $renewedUntil (was $validUntil)$why")
        // Recorded before the listeners restart: the renewal is installed now, and a
        // slow or failing restart (mTLS listeners and mock hosts go through one
        // coalesced restart) must not leave it unaudited.
        audit?.record(
            "bootstrap_cert_auto_renewed",
            "Config API TLS certificate renewed automatically over the same key: valid until ${plan.notAfter.take(10)} " +
                "(was ${validUntil.toString().take(10)}); bootstrap pins unchanged" +
                (if (notYetValid) "; the old one was not valid yet by this server's clock" else ""),
            detail = buildJsonObject {
                put("certificate", plan.publicJson())
                put("previousValidUntil", validUntil.toString())
                if (notYetValid) put("previousValidFrom", served.notBefore.toInstant().toString())
            },
            actor = ACTOR, ip = ""
        )
        reload()
        return Result.Renewed(validUntil, renewedUntil)
    }

    private fun skipped(reason: String, message: String): Result {
        if (lastSkipped != reason) {
            lastSkipped = reason
            println("Config API certificate is not renewed automatically: $message")
            audit?.record(
                "bootstrap_cert_auto_renew_skipped",
                "The Config API certificate is not renewed automatically ($reason): $message",
                target = reason, actor = ACTOR, ip = ""
            )
        }
        return Result.Skipped(reason)
    }

    companion object {
        const val ACTOR = "system"
        const val DEFAULT_RENEW_DAYS = 30L
    }
}
