package com.example.pinvault.server

import com.example.pinvault.server.service.ServerEnv
import com.example.pinvault.server.service.ServerSetting
import com.example.pinvault.server.service.ServerSettingsCatalog
import com.example.pinvault.server.service.attestation.AttestationService
import com.example.pinvault.server.service.attestation.TokenAnomalyDetector
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * The start-up reads the dashboard's settings through the catalog, so the
 * default and the range the dashboard shows are the ones in force.
 * `CLIENT_CERT_TTL_DAYS` used to be 1–825 on the dashboard and 1–3650 at
 * start-up.
 */
class ServerSettingsReadersTest {

    private lateinit var savedOverlay: Map<String, String>

    @BeforeTest
    fun setUp() { savedOverlay = ServerEnv.overlay }

    @AfterTest
    fun tearDown() { ServerEnv.overlay = savedOverlay }

    /** Only where the environment of the test run leaves the setting alone. */
    private fun with(key: String, value: String, block: () -> Unit) {
        if (ServerEnv.lockedByEnvironment(key)) return
        ServerEnv.overlay = savedOverlay + (key to value)
        block()
    }

    @Test
    fun `a number outside the catalog's range is brought to its bound, with a warning`() {
        with("CLIENT_CERT_TTL_DAYS", "3650") {
            val warnings = mutableListOf<String>()
            assertEquals(825, ServerSettingsCatalog.number("CLIENT_CERT_TTL_DAYS", warn = { warnings += it }))
            assertTrue(warnings.single().contains("CLIENT_CERT_TTL_DAYS=3650"), warnings.toString())
        }
        with("CLIENT_CERT_TTL_DAYS", "30") { assertEquals(30, ServerSettingsCatalog.number("CLIENT_CERT_TTL_DAYS")) }
        with("CLIENT_CERT_TTL_DAYS", "30d") {
            // Not a number: the default applies (longer than the 30 the operator meant), so it is said.
            val warnings = mutableListOf<String>()
            assertEquals(90, ServerSettingsCatalog.number("CLIENT_CERT_TTL_DAYS", warn = { warnings += it }))
            assertTrue(warnings.single().contains("CLIENT_CERT_TTL_DAYS='30d' is not a number"), warnings.toString())
        }
        with("CLIENT_CERT_TTL_DAYS", "") {
            val warnings = mutableListOf<String>()
            assertEquals(90, ServerSettingsCatalog.number("CLIENT_CERT_TTL_DAYS", warn = { warnings += it }))
            assertTrue(warnings.isEmpty(), "unset or blank is the default, silently")
        }
    }

    @Test
    fun `a strict number refuses what is not in range`() {
        with("ATTESTATION_ANOMALY_TTL_SECONDS", "5") {
            assertFailsWith<IllegalStateException> { ServerSettingsCatalog.number("ATTESTATION_ANOMALY_TTL_SECONDS", strict = true) }
        }
        with("ATTESTATION_ANOMALY_TTL_SECONDS", "an hour") {
            assertFailsWith<IllegalStateException> { ServerSettingsCatalog.number("ATTESTATION_ANOMALY_TTL_SECONDS", strict = true) }
        }
        with("ATTESTATION_ANOMALY_TTL_SECONDS", " ") {
            assertEquals(3600, ServerSettingsCatalog.number("ATTESTATION_ANOMALY_TTL_SECONDS", strict = true))
        }
    }

    @Test
    fun `a switch reads true, on, false, off and nothing else`() {
        val key = "HOST_CLIENT_CERT_REQUIRE_GRANT"
        with(key, "off") { assertEquals(false, ServerSettingsCatalog.bool(key)) }
        with(key, "FALSE") { assertEquals(false, ServerSettingsCatalog.bool(key)) }
        with(key, "on") { assertEquals(true, ServerSettingsCatalog.bool(key)) }
        with(key, "ture") { assertFailsWith<IllegalStateException> { ServerSettingsCatalog.bool(key) } }
        if (!ServerEnv.lockedByEnvironment(key)) {
            ServerEnv.overlay = savedOverlay - key
            assertEquals(true, ServerSettingsCatalog.bool(key), "unset is the catalog's default")
        }
    }

    @Test
    fun `the catalog's defaults are the code's`() {
        fun default(key: String) = ServerSettingsCatalog.find(key)!!.default
        assertEquals(TokenAnomalyDetector.DEFAULT_MAX_ADDRESSES.toString(), default("PINVAULT_TOKEN_ANOMALY_MAX_ADDRESSES"))
        assertEquals(TokenAnomalyDetector.DEFAULT_MAX_REQUESTS.toString(), default("PINVAULT_TOKEN_ANOMALY_MAX_REQUESTS"))
        assertEquals(AttestationService.DEFAULT_ANOMALY_TTL_SECONDS.toString(), default("ATTESTATION_ANOMALY_TTL_SECONDS"))
        // Every default is a value the setting itself accepts (an empty TEXT means "not set").
        ServerSettingsCatalog.all.filter { it.kind != ServerSetting.Kind.TEXT }.forEach {
            assertEquals(null, it.problem(it.default), "${it.key} default '${it.default}'")
        }
    }
}
