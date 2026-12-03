package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import com.example.pinvault.server.service.ConfigApiCertAutoRenew
import com.example.pinvault.server.service.ConfigApiCertAutoRenew.Result
import kotlinx.serialization.json.jsonPrimitive
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.time.Duration
import java.time.Instant
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertTrue

/**
 * The timer behind "the Config API certificate never runs out": due → the
 * same-key renewal is installed, the listeners reload, and it is audited as
 * `system`; not due → nothing; not this server's to reissue → left alone,
 * audited once.
 */
class ConfigApiCertAutoRenewTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun GovernanceHarness.regenerate() {
        val initial = call("POST", "/api/v1/server-tls-pins/regenerate", ALICE)
        assertEquals("applied", approve(initial.changeRequestId).json["status"]!!.jsonPrimitive.content)
    }

    private fun GovernanceHarness.renewer(clock: () -> Instant, reloads: MutableList<String>) =
        ConfigApiCertAutoRenew(planner, serverPins, Duration.ofDays(30), audit, reload = { reloads += "reload" }, clock = clock)

    @Test
    fun `nothing happens while more than the window is left`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val before = h.certService.servedCertificate("demo-server")!!
            val reloads = mutableListOf<String>()
            val result = h.renewer({ Instant.now() }, reloads).runOnce()
            assertIs<Result.NotDue>(result)
            assertEquals(before.serialNumber, h.certService.servedCertificate("demo-server")!!.serialNumber)
            assertTrue(reloads.isEmpty())
            assertTrue("bootstrap_cert_auto_renewed" !in h.actions())
        }
    }

    @Test
    fun `within the window it renews over the same key, reloads the listeners and audits as system`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val pins = h.serverPins.pins
            val before = h.certService.servedCertificate("demo-server")!!
            val backup = File(tmp.root, "certs/demo-server.backup.jks").readBytes()
            val reloads = mutableListOf<String>()
            // 340 days later: 25 days before the one-year certificate runs out.
            val result = h.renewer({ Instant.now().plus(Duration.ofDays(340)) }, reloads).runOnce()

            assertIs<Result.Renewed>(result)
            val after = h.certService.servedCertificate("demo-server")!!
            assertTrue(before.publicKey.encoded.contentEquals(after.publicKey.encoded), "same key")
            assertTrue(after.serialNumber != before.serialNumber)
            assertEquals(pins, h.serverPins.pins)
            assertTrue(backup.contentEquals(File(tmp.root, "certs/demo-server.backup.jks").readBytes()), "backup untouched")
            assertEquals(listOf("reload"), reloads)
            val entry = h.auditStore.page(50, 0).first { it.action == "bootstrap_cert_auto_renewed" }
            assertEquals("system", entry.actor)
            assertTrue(entry.summary.contains("bootstrap pins unchanged"), entry.summary)
        }
    }

    @Test
    fun `a certificate not yet valid by this clock is renewed, whatever its end date`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val before = h.certService.servedCertificate("demo-server")!!
            val reloads = mutableListOf<String>()
            // The certificate was made while the clock ran ahead: by the (corrected)
            // clock it starts in two days, so phones refuse it although it ends in a year.
            val result = h.renewer({ before.notBefore.toInstant().minus(Duration.ofDays(2)) }, reloads).runOnce()
            assertIs<Result.Renewed>(result)
            val after = h.certService.servedCertificate("demo-server")!!
            assertTrue(before.publicKey.encoded.contentEquals(after.publicKey.encoded), "same key")
            assertTrue(after.serialNumber != before.serialNumber)
            assertEquals(listOf("reload"), reloads)
            val entry = h.auditStore.page(50, 0).first { it.action == "bootstrap_cert_auto_renewed" }
            assertTrue(entry.summary.contains("not valid yet"), entry.summary)
        }
    }

    @Test
    fun `a certificate that already ran out is renewed too`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val result = h.renewer({ Instant.now().plus(Duration.ofDays(400)) }, mutableListOf()).runOnce()
            assertIs<Result.Renewed>(result)
            assertTrue(h.certService.servedCertificate("demo-server")!!.notAfter.toInstant().isAfter(Instant.now().plus(Duration.ofDays(360))))
        }
    }

    @Test
    fun `a certificate this server cannot reissue is left alone and the refusal is audited once`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val pins = h.serverPins.pins
            // The pins now name other keys (as after a fetch from a proxy's URL); the keystore still serves the old one.
            h.serverPins.apply(
                com.example.pinvault.server.service.CertPlan(
                    "fetched", "localhost", listOf(pins[1], "C".repeat(43) + "="), "CN=x", "CN=x", "", "", ""
                )
            )
            val before = h.certService.servedCertificate("demo-server")!!
            val reloads = mutableListOf<String>()
            val renewer = h.renewer({ Instant.now().plus(Duration.ofDays(340)) }, reloads)

            assertEquals(Result.Skipped("key_not_published"), renewer.runOnce())
            assertEquals(Result.Skipped("key_not_published"), renewer.runOnce())
            assertEquals(before.serialNumber, h.certService.servedCertificate("demo-server")!!.serialNumber)
            assertTrue(reloads.isEmpty())
            assertEquals(1, h.actions().count { it == "bootstrap_cert_auto_renew_skipped" }, "audited once, not every twelve hours")
        }
    }

    @Test
    fun `no keystore (pins read from a URL) is skipped without an audit entry`() {
        GovernanceHarness(tmp.root).use { h ->
            val result = h.renewer({ Instant.now() }, mutableListOf()).runOnce()
            assertEquals(Result.Skipped("no_keystore"), result)
            assertTrue(h.actions().none { it.startsWith("bootstrap_cert_auto_renew") })
        }
    }
}
