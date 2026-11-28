package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import com.example.pinvault.server.model.HostPin
import com.example.pinvault.server.service.LiveCertificateGate
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * With two-person approval, a pin write the live gate refuses is refused when
 * it is REQUESTED — `PUT /api/v1/certificate-config`, `POST /api/v1/config/{id}/update`
 * and a snapshot restore, as host certificate changes already were. Before, the
 * check result only went onto the card: the second admin approved a change that
 * then failed with 422 when it was applied.
 */
class LiveGateAtRequestTest {
    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-livegate-").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private val ca = TestPki.ca("CN=Live CA")
    private val served = TestPki.leaf(ca, "CN=api.example.com").second
    private val servedPin = TestPki.pin(served)
    private val other = TestPki.pin(TestPki.leaf(TestPki.ca("CN=Other CA"), "CN=api.example.com").second)
    private val other2 = TestPki.pin(TestPki.leaf(TestPki.ca("CN=Other CA 2"), "CN=api.example.com").second)

    private fun gate(mode: LiveCertificateGate.Mode) =
        LiveCertificateGate(mode, probe = { _, _, _, _ -> listOf(served) })

    private fun pinsBody(vararg pins: String) =
        """{"version":0,"forceUpdate":false,"pins":[{"hostname":"api.example.com","sha256":[${pins.joinToString(",") { "\"$it\"" }}]}]}"""

    @Test
    fun `a pin set the live host fails is refused when requested, not after approval`() {
        GovernanceHarness(dir, liveGate = gate(LiveCertificateGate.Mode.ENFORCE)).use { h ->
            for (path in listOf("/api/v1/certificate-config", "/api/v1/config/${h.scope}/update")) {
                val method = if (path.endsWith("/update")) "POST" else "PUT"
                val refused = h.call(method, path, ALICE, pinsBody(other, other2))
                assertEquals(422, refused.status, "$method $path: ${refused.body}")
                assertNotNull(refused.json["liveCheck"], "the pin editor's 422, so the dashboard can ask for a reason")
            }
            assertTrue(h.approvals.list("pending").isEmpty(), "nobody is asked to approve what the gate will refuse")
            assertEquals(2, h.actions().count { it == "live_check_blocked" })
            assertTrue(h.actions().none { it == "change_requested" })

            // A set that holds the served pin is asked for as before.
            val ok = h.call("PUT", "/api/v1/certificate-config", ALICE, pinsBody(servedPin, other))
            assertEquals(202, ok.status, ok.body)
            assertEquals("true", h.detail(ok.changeRequestId)["liveCheck"]!!.jsonObject["passed"]!!.jsonPrimitive.content)
            assertEquals("applied", h.approve(ok.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertEquals(listOf(servedPin, other), h.pinsOf("api.example.com"))
        }
    }

    @Test
    fun `an override reason or warn mode still creates the request, the card shows the failure`() {
        GovernanceHarness(dir, liveGate = gate(LiveCertificateGate.Mode.ENFORCE)).use { h ->
            val pending = h.call("PUT", "/api/v1/certificate-config?liveCheckOverride=planned%20switch", ALICE, pinsBody(other, other2))
            assertEquals(202, pending.status, pending.body)
            assertEquals("false", h.detail(pending.changeRequestId)["liveCheck"]!!.jsonObject["passed"]!!.jsonPrimitive.content)
            assertEquals("applied", h.approve(pending.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertTrue(h.actions().contains("live_check_overridden"))
        }
        val warnDir = File(dir, "warn").also { it.mkdirs() }
        GovernanceHarness(warnDir, liveGate = gate(LiveCertificateGate.Mode.WARN)).use { h ->
            val pending = h.call("PUT", "/api/v1/certificate-config", ALICE, pinsBody(other, other2))
            assertEquals(202, pending.status, pending.body)
            assertFalse(h.actions().contains("live_check_blocked"))
        }
    }

    @Test
    fun `a restore the live host fails is refused when requested`() {
        GovernanceHarness(dir, liveGate = gate(LiveCertificateGate.Mode.ENFORCE)).use { h ->
            // Snapshot 1: pins the host no longer serves; then the current set, which it does.
            h.pins.save(h.scope, h.pins.load(h.scope).copy(pins = listOf(HostPin("api.example.com", listOf(other, other2), version = 1))))
            val old = h.snapshots.list(h.scope).first().id
            h.pins.save(h.scope, h.pins.load(h.scope).copy(pins = listOf(HostPin("api.example.com", listOf(servedPin, other), version = 2))))

            val refused = h.call("POST", "/api/v1/pin-snapshots/$old/restore?configApiId=${h.scope}", ALICE, "{}")
            assertEquals(422, refused.status, refused.body)
            assertNotNull(refused.json["liveCheck"])
            assertTrue(h.approvals.list("pending").isEmpty())
            assertTrue(h.actions().contains("live_check_blocked"))
            assertEquals(listOf(servedPin, other), h.pinsOf("api.example.com"), "nothing restored")
        }
    }
}
