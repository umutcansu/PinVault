package com.example.pinvault.server.route

import com.example.pinvault.server.store.ClientCertStore
import com.example.pinvault.server.store.ClientIdentityStore
import com.example.pinvault.server.store.DatabaseManager
import io.ktor.http.HttpStatusCode
import java.io.File
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * The checks both enrollment handlers (Config API and management port) make
 * before a token is spent. The management copy had its own, without the
 * client id rules.
 */
class TokenEnrollmentTest {

    private lateinit var dbFile: File
    private lateinit var certs: ClientCertStore
    private lateinit var identities: ClientIdentityStore
    private val now = "2026-11-30T00:00:00Z"

    @BeforeTest
    fun setUp() {
        dbFile = File.createTempFile("pinvault-token-enrollment-", ".db")
        val db = DatabaseManager(dbFile.absolutePath)
        certs = ClientCertStore(db)
        identities = ClientIdentityStore(db)
    }

    @AfterTest
    fun tearDown() { dbFile.delete() }

    private fun check(clientId: String, deviceUid: String? = null, boundUid: String? = null) =
        TokenEnrollment.precheck(clientId, deviceUid, boundUid, certs, identities)

    private fun refusal(checked: TokenEnrollment.Checked): TokenEnrollment.Refusal =
        (checked as? TokenEnrollment.Checked.Refused)?.refusal ?: fail("expected a refusal")

    private fun passed(checked: TokenEnrollment.Checked): String? =
        (checked as? TokenEnrollment.Checked.Passed ?: fail("expected a pass: ${(checked as TokenEnrollment.Checked.Refused).refusal.body}")).deviceUid

    @Test
    fun `a client id the server uses itself, or one with markup, is refused`() {
        assertTrue(refusal(check("client-ca")).body.contains("reserved_client_id"))
        val markup = refusal(check("<b>tablet</b>"))
        assertEquals(HttpStatusCode.BadRequest, markup.status)
        assertTrue(markup.body.contains("invalid_client_id"))
        assertNull(markup.report, "a malformed request is not an enrollment refusal to log")
        assertTrue(refusal(check("tablet-1", deviceUid = "a b")).body.contains("invalid_device_uid"))
    }

    @Test
    fun `a token bound to a device enrolls that device only`() {
        assertEquals("device-a", passed(check("tablet-1", deviceUid = null, boundUid = "device-a")), "no device named: the token's")
        assertEquals("device-a", passed(check("tablet-1", deviceUid = "device-a", boundUid = "device-a")))
        val other = refusal(check("tablet-1", deviceUid = "device-b", boundUid = "device-a"))
        assertEquals(HttpStatusCode.Forbidden, other.status)
        assertTrue(other.body.contains("device_uid_mismatch"))
        assertNull(passed(check("tablet-1")), "an unbound token and no device id: none stored")
    }

    @Test
    fun `a revoked client id stays revoked`() {
        assertTrue(certs.addUnlessRevoked("tablet-1", "PinVault Client: tablet-1", "fp-1", now))
        certs.revoke("tablet-1")
        val revoked = refusal(check("tablet-1"))
        assertEquals(HttpStatusCode.Forbidden, revoked.status)
        assertTrue(revoked.body.contains("\"revoked\""))
    }

    @Test
    fun `a device enrolled under one client id is not given a second`() {
        assertTrue(certs.addUnlessRevoked("tablet-1", "PinVault Client: tablet-1", "fp-1", now, deviceUid = "device-a"))
        val held = refusal(check("tablet-2", deviceUid = "device-a"))
        assertEquals(HttpStatusCode.Conflict, held.status)
        assertTrue(held.report!!.contains("enrolled as tablet-1"))
        // A token bound to the device may take it from an identity that only CLAIMED it
        // (review 2026-12-12, F2): the write decides; the precheck lets it through.
        assertEquals("device-a", passed(check("tablet-2", boundUid = "device-a")))
        // A PROVEN holder blocks it, bound token or not; the token's device counts when the body names none.
        assertTrue(certs.addUnlessRevoked("tablet-p", "PinVault Client: tablet-p", "fp-p", now, deviceUid = "device-p", deviceUidProven = true))
        assertEquals(HttpStatusCode.Conflict, refusal(check("tablet-3", boundUid = "device-p")).status)
        // The same client id asking again replaces its own identity.
        assertEquals("device-a", passed(check("tablet-1", deviceUid = "device-a")))
    }
}
