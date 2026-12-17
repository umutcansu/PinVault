package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import com.example.pinvault.server.service.ApprovalService
import com.example.pinvault.server.service.AuditLog
import com.example.pinvault.server.service.ChangeDescriber
import com.example.pinvault.server.service.PinAffectingRoutes
import com.example.pinvault.server.store.AuditLogStore
import com.example.pinvault.server.store.ChangeRequestStore
import com.example.pinvault.server.store.DatabaseManager
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * Review 2026-11-12: cards whose change depends on state other than pins —
 * the bootstrap certificate's backup key, which API a port serves, a vault
 * file's policy, a device's key — carried no staleness check. Two requests
 * approved out of order then did what neither card said (a rotate installed a
 * replaced backup; a secret upload landed under a policy made public in
 * between). They now record `stateRefs`, checked again at approval.
 */
class ApprovalStateRefsTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() { dir = kotlin.io.path.createTempDirectory("pinvault-state-refs-").toFile() }

    @AfterTest
    fun tearDown() { dir.deleteRecursively() }

    private fun status(h: GovernanceHarness, id: Long) = h.changeRequest(id).status

    @Test
    fun `every gated operation says how its card is kept from going stale`() {
        assertEquals(PinAffectingRoutes.operations, ChangeDescriber.STALENESS.keys,
            "an operation without a Staleness entry in ChangeDescriber.STALENESS, or an entry for one that is gone")
    }

    @Test
    fun `a vault upload is stale when the file's policy changed in between`() {
        GovernanceHarness(dir).use { h ->
            val path = "/api/v1/config-apis/${h.scope}/vault/secret.bin"
            val first = h.call("PUT", path, ALICE, "v1".toByteArray(), contentType = "application/octet-stream")
            assertEquals(202, first.status, first.body)
            assertEquals("applied", h.approve(first.changeRequestId).json["status"]!!.jsonPrimitive.content)

            // #1: new content, no ?policy — the card says "access token".
            val upload = h.call("PUT", path, ALICE, "secret-v2".toByteArray(), contentType = "application/octet-stream")
            assertEquals(202, upload.status, upload.body)
            assertTrue(h.changeRequest(upload.changeRequestId).summary.contains("access token"), h.changeRequest(upload.changeRequestId).summary)
            assertNotNull(h.detail(upload.changeRequestId)[ApprovalService.STATE_REFS])

            // #2: the file is made public, approved first.
            val policy = h.call("PUT", "$path/policy", ALICE, """{"access_policy":"public","encryption":"plain"}""")
            assertEquals(202, policy.status, policy.body)
            assertEquals("applied", h.approve(policy.changeRequestId).json["status"]!!.jsonPrimitive.content)

            val late = h.approve(upload.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertTrue(late.body.contains("vault file secret.bin", ignoreCase = true), late.body)
            assertEquals("stale", status(h, upload.changeRequestId))
            assertEquals("v1", h.vaultFiles.get(h.scope, "secret.bin")!!.content.toString(Charsets.UTF_8), "the secret never landed under the public policy")
            assertTrue(h.actions().contains("change_stale"))
        }
    }

    /**
     * Review 2026-12-12, F3: a policy card described against a harmless v1
     * opened the v2 that was uploaded under a strict policy in between.
     */
    @Test
    fun `a vault policy change is stale when the file was replaced in between`() {
        GovernanceHarness(dir).use { h ->
            val path = "/api/v1/config-apis/${h.scope}/vault/corp.json"
            val first = h.call("PUT", "$path?policy=token&encryption=plain", ALICE, "stub-v1".toByteArray(), contentType = "application/octet-stream")
            assertEquals("applied", h.approve(first.changeRequestId).json["status"]!!.jsonPrimitive.content)

            val open = h.call("PUT", "$path/policy", ALICE, """{"access_policy":"public","encryption":"plain"}""")
            assertEquals(202, open.status, open.body)
            assertNotNull(h.detail(open.changeRequestId)[ApprovalService.STATE_REFS])
            assertTrue(h.changeRequest(open.changeRequestId).summary.contains("v1"), h.changeRequest(open.changeRequestId).summary)

            val secret = h.call("PUT", "$path?policy=token_mtls&encryption=at_rest", ALICE, "secret-v2".toByteArray(), contentType = "application/octet-stream")
            assertEquals("applied", h.approve(secret.changeRequestId).json["status"]!!.jsonPrimitive.content)

            val late = h.approve(open.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertEquals("stale", status(h, open.changeRequestId))
            assertEquals("token_mtls", h.vaultFiles.meta(h.scope, "corp.json")!!.accessPolicy, "v2 kept the policy it was uploaded under")
        }
    }

    @Test
    fun `a vault delete is stale when a newer version was uploaded in between`() {
        GovernanceHarness(dir).use { h ->
            val path = "/api/v1/config-apis/${h.scope}/vault/notes.txt"
            val first = h.call("PUT", path, ALICE, "v1".toByteArray(), contentType = "application/octet-stream")
            assertEquals("applied", h.approve(first.changeRequestId).json["status"]!!.jsonPrimitive.content)

            val delete = h.call("DELETE", path, ALICE)
            assertEquals(202, delete.status, delete.body)
            assertNotNull(h.detail(delete.changeRequestId)[ApprovalService.STATE_REFS])

            val second = h.call("PUT", path, ALICE, "v2".toByteArray(), contentType = "application/octet-stream")
            assertEquals("applied", h.approve(second.changeRequestId).json["status"]!!.jsonPrimitive.content)

            val late = h.approve(delete.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertEquals("v2", h.vaultFiles.get(h.scope, "notes.txt")!!.content.toString(Charsets.UTF_8), "the newer version was not deleted")
        }
    }

    @Test
    fun `an unchanged vault file lets the upload through`() {
        GovernanceHarness(dir).use { h ->
            val path = "/api/v1/config-apis/${h.scope}/vault/model.bin"
            val upload = h.call("PUT", path, ALICE, "v1".toByteArray(), contentType = "application/octet-stream")
            assertEquals("applied", h.approve(upload.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertEquals("v1", h.vaultFiles.get(h.scope, "model.bin")!!.content.toString(Charsets.UTF_8))
        }
    }

    @Test
    fun `a bootstrap rotate is stale after a regenerate replaced the backup it would promote`() {
        GovernanceHarness(dir).use { h ->
            val initial = h.call("POST", "/api/v1/server-tls-pins/regenerate", ALICE)
            val first = h.approve(initial.changeRequestId)
            assertEquals("applied", first.json["status"]!!.jsonPrimitive.content, first.body)

            val rotate = h.call("POST", "/api/v1/server-tls-pins/rotate-to-backup", ALICE)
            assertEquals(202, rotate.status, rotate.body)
            val regenerate = h.call("POST", "/api/v1/server-tls-pins/regenerate", ALICE)
            assertEquals(202, regenerate.status, regenerate.body)
            assertEquals("applied", h.approve(regenerate.changeRequestId).json["status"]!!.jsonPrimitive.content)
            val regenerated = h.serverPins.pins

            val late = h.approve(rotate.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertTrue(late.body.contains("Config API TLS certificate"), late.body)
            assertEquals("stale", status(h, rotate.changeRequestId))
            assertEquals(regenerated, h.serverPins.pins, "the regenerated pins stay; the rotate did not install the old backup")
        }
    }

    @Test
    fun `a device key reset is stale when another key was registered after it was requested`() {
        GovernanceHarness(dir).use { h ->
            h.deviceKeys.register("dev-1", h.scope, "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----", timestamp = "2026-11-12T00:00:00Z")
            val reset = h.call("DELETE", "/api/v1/config-apis/${h.scope}/vault/devices/dev-1/public-key", ALICE)
            assertEquals(202, reset.status, reset.body)
            assertTrue(h.changeRequest(reset.changeRequestId).summary.contains("(key "), h.changeRequest(reset.changeRequestId).summary)

            h.deviceKeys.register("dev-1", h.scope, "-----BEGIN PUBLIC KEY-----\nBBBB\n-----END PUBLIC KEY-----", timestamp = "2026-11-12T00:01:00Z")
            val late = h.approve(reset.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertNotNull(h.deviceKeys.get("dev-1", h.scope), "the key registered after the request was not removed")
        }
    }

    // ── The mechanism, without a server ───────────────────────────────

    private val dbFile = File.createTempFile("pinvault-state-refs-", ".db").also { it.deleteOnExit() }

    @Test
    fun `a start is stale when another API took the port, and a ref that vanished counts as moved`() {
        val db = DatabaseManager(dbFile.absolutePath)
        val holders = mutableMapOf<String, String?>("port|8091" to null)
        val replays = mutableListOf<Long>()
        val approvals = ApprovalService(
            store = ChangeRequestStore(db), audit = AuditLog(AuditLogStore(db), null), required = 2, managementPort = 1,
            describe = { _ ->
                ApprovalService.Description("staging", "Start Config API staging on port 8091 — that port serves this scope's pins", JsonObject(emptyMap()),
                    stateRefs = mapOf("port|8091" to (holders["port|8091"] ?: ApprovalService.MISSING_STATE)))
            },
            stateOf = { holders[it] },
            replay = { cr, _, _ -> replays += cr.id; 200 to "{}" }
        )
        fun submit() = approvals.submit("alice", "config_api_lifecycle", "POST", "/api/v1/config-apis/start", query = "",
            contentType = "application/json", body = """{"id":"staging","port":8091}""".toByteArray()).changeRequestId

        val clean = submit()
        assertEquals("applied", approvals.approve(clean, "bob").status)

        val stale = submit()
        holders["port|8091"] = "prod"
        val refused = assertFailsWith<ApprovalService.Refused> { approvals.approve(stale, "bob") }
        assertTrue(refused.message!!.contains("port 8091"), refused.message)
        assertEquals("stale", approvals.get(stale)!!.status)
        assertEquals(listOf(clean), replays)
        dbFile.delete()
    }

    // ── Review 2026-12-17, F3: a vault token is run by its requester up to a day after its approval ──

    private val tokenBody = """{"deviceId":"dev-1"}"""

    private fun upload(h: GovernanceHarness, key: String, content: String) {
        val put = h.call("PUT", "/api/v1/config-apis/${h.scope}/vault/$key?policy=token&encryption=plain", ALICE,
            content.toByteArray(), contentType = "application/octet-stream")
        assertEquals(202, put.status, put.body)
        assertEquals("applied", h.approve(put.changeRequestId).json["status"]!!.jsonPrimitive.content)
    }

    private fun applied(h: GovernanceHarness, method: String, path: String, json: String? = null) {
        val asked = if (json == null) h.call(method, path, ALICE) else h.call(method, path, ALICE, json)
        assertEquals(202, asked.status, asked.body)
        assertEquals("applied", h.approve(asked.changeRequestId).json["status"]!!.jsonPrimitive.content)
    }

    /** The token request for [key], approved and not yet run. */
    private fun approvedToken(h: GovernanceHarness, key: String): Long {
        val asked = h.call("POST", "/api/v1/config-apis/${h.scope}/vault/$key/tokens", ALICE, tokenBody)
        assertEquals(202, asked.status, asked.body)
        assertNotNull(h.detail(asked.changeRequestId)[ApprovalService.STATE_REFS], "the card records what it names")
        assertEquals("approved", h.approve(asked.changeRequestId).json["status"]!!.jsonPrimitive.content)
        return asked.changeRequestId
    }

    private fun run(h: GovernanceHarness, key: String) = h.call("POST", "/api/v1/config-apis/${h.scope}/vault/$key/tokens", ALICE, tokenBody)

    @Test
    fun `no approval is asked for a vault token of a file that is not there`() {
        GovernanceHarness(dir).use { h ->
            val asked = run(h, "unborn-secret.txt")
            assertEquals(404, asked.status, asked.body)
            assertEquals("vault_file_not_found", asked.json["error"]!!.jsonPrimitive.content)
            assertTrue(h.changeRequests.list(null).isEmpty(), "nothing waits for an approver")
        }
    }

    @Test
    fun `an approved vault token request does not outlive the file it was approved for`() {
        GovernanceHarness(dir).use { h ->
            val path = "/api/v1/config-apis/${h.scope}/vault/corp.key"
            upload(h, "corp.key", "harmless-v1")
            val id = approvedToken(h, "corp.key")
            val card = h.changeRequest(id).summary
            assertTrue(card.contains("v1, access token, encryption plain"), card)

            // The file is deleted — its tokens with it — and another one is uploaded under the name.
            applied(h, "DELETE", path)
            upload(h, "corp.key", "NEW-CONFIDENTIAL-CORP-KEY")

            val late = run(h, "corp.key")
            assertEquals(409, late.status, late.body)
            assertEquals("change_stale", late.json["error"]!!.jsonPrimitive.content)
            assertTrue(late.body.contains("vault file corp.key", ignoreCase = true), late.body)
            assertEquals("stale", status(h, id))
            assertTrue(h.vaultTokens.listForFile(h.scope, "corp.key").isEmpty(), "no token was minted for the new file")
            assertTrue(h.actions().contains("change_stale"))

            // Sent once more it is a new request, with a card for the file that is there now.
            val fresh = run(h, "corp.key")
            assertEquals(202, fresh.status, fresh.body)
            assertTrue(h.changeRequest(fresh.changeRequestId).summary.contains("v2,"), h.changeRequest(fresh.changeRequestId).summary)
        }
    }

    @Test
    fun `an approved vault token request is stale once the file was saved again`() {
        GovernanceHarness(dir).use { h ->
            upload(h, "feed.json", "v1")
            val id = approvedToken(h, "feed.json")
            upload(h, "feed.json", "v2")
            assertEquals(409, run(h, "feed.json").status)
            assertEquals("stale", status(h, id))
            assertTrue(h.vaultTokens.listForFile(h.scope, "feed.json").isEmpty())
        }
    }

    @Test
    fun `a vault token request is stale at approval when the file was replaced in between`() {
        GovernanceHarness(dir).use { h ->
            upload(h, "feed.json", "v1")
            val asked = run(h, "feed.json")
            assertEquals(202, asked.status, asked.body)
            upload(h, "feed.json", "v2")
            val late = h.approve(asked.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertEquals("stale", status(h, asked.changeRequestId))
        }
    }

    @Test
    fun `an approved vault token request for an alias does not outlive the alias`() {
        GovernanceHarness(dir).use { h ->
            val alias = "/api/v1/config-apis/${h.scope}/vault-aliases/active-feed"
            upload(h, "public-feed", "open")
            upload(h, "prod-feed", "RESTRICTED")
            applied(h, "PUT", alias, """{"target":"public-feed"}""")
            val id = approvedToken(h, "active-feed")
            assertTrue(h.changeRequest(id).summary.contains("active-feed is an alias: the token opens file public-feed now"), h.changeRequest(id).summary)

            applied(h, "DELETE", alias)
            applied(h, "PUT", alias, """{"target":"prod-feed"}""")

            val late = run(h, "active-feed")
            assertEquals(409, late.status, late.body)
            assertTrue(late.body.contains("vault alias active-feed", ignoreCase = true), late.body)
            assertEquals("stale", status(h, id))
            assertTrue(h.vaultTokens.listForFile(h.scope, "active-feed").isEmpty())
        }
    }

    @Test
    fun `an approved vault token request runs once while its file is as it was`() {
        GovernanceHarness(dir).use { h ->
            upload(h, "model.bin", "v1")
            val id = approvedToken(h, "model.bin")
            // Another file of the scope changes: not what this card names.
            upload(h, "other.bin", "x")
            val answer = run(h, "model.bin")
            assertEquals(200, answer.status, answer.body)
            assertNotNull(answer.json["token"])
            assertEquals(1, h.vaultTokens.listForFile(h.scope, "model.bin").size)
            h.eventually("the run is recorded") { status(h, id) == "applied" }
        }
    }

    // ── Scan 2026-12-17: a certificate or an enrollment token for a client id ──
    // Both run when their requester sends them again, up to a day after the
    // approval, and both hand over an identity: a generated certificate takes
    // the id at once (the keys it held are retired), a token lets whoever holds
    // it enroll as the id. Their cards said "a new identity" whatever the id
    // was, and nothing was compared at the run.

    private val generate = "/api/v1/client-certs/generate"
    private val mintToken = "/api/v1/enrollment-tokens/generate"
    private val enrolledAt = "2026-12-17T10:00:00Z"

    @Test
    fun `the card of a certificate or a token for an active identity says whose place it takes`() {
        GovernanceHarness(dir).use { h ->
            h.clientCerts.add("kiosk-1", "kiosk-1", "AA:BB:CC:DD", enrolledAt, deviceUid = "dev-9")
            for (path in listOf(generate, mintToken)) {
                val asked = h.call("POST", path, ALICE, """{"clientId":"kiosk-1"}""")
                assertEquals(202, asked.status, asked.body)
                val card = h.changeRequest(asked.changeRequestId).summary
                assertTrue(card.contains("active identity"), card)
                assertTrue(card.contains("dev-9"), "the device it is enrolled for: $card")
                assertNotNull(h.detail(asked.changeRequestId)[ApprovalService.STATE_REFS], "the card records what it names")
            }
        }
    }

    @Test
    fun `an id that is the device another identity is enrolled for gets no certificate request, and its token card says so`() {
        GovernanceHarness(dir).use { h ->
            h.clientCerts.add("kiosk-1", "kiosk-1", "AA:BB:CC:DD", enrolledAt, deviceUid = "dev-9")
            // The certificate would be refused when it runs: no approval is asked for it.
            val made = h.call("POST", generate, ALICE, """{"clientId":"dev-9"}""")
            assertEquals(409, made.status, made.body)
            assertTrue(made.body.contains("device_already_enrolled"), made.body)
            assertTrue(h.changeRequests.list("pending").isEmpty(), "no request was stored")
            // A token is used later, when the holder may be gone: its card says who holds the device now.
            val asked = h.call("POST", mintToken, ALICE, """{"clientId":"dev-9"}""")
            assertEquals(202, asked.status, asked.body)
            val card = h.changeRequest(asked.changeRequestId).summary
            assertTrue(card.contains("kiosk-1"), "the identity that holds the device: $card")
        }
    }

    @Test
    fun `a certificate approved for a new id is not made once the id became an identity`() {
        GovernanceHarness(dir).use { h ->
            val body = """{"clientId":"new-1"}"""
            val asked = h.call("POST", generate, ALICE, body)
            assertEquals(202, asked.status, asked.body)
            assertEquals("approved", h.approve(asked.changeRequestId).json["status"]!!.jsonPrimitive.content)
            // A device enrolls under the id before the requester comes back.
            h.clientCerts.add("new-1", "new-1", "11:22:33:44", enrolledAt, deviceUid = "dev-1")

            val late = h.call("POST", generate, ALICE, body)
            assertEquals(409, late.status, late.body)
            assertTrue(late.body.contains("change_stale"), late.body)
            assertEquals("stale", status(h, asked.changeRequestId))
            assertEquals("11:22:33:44", h.clientCerts.get("new-1")!!.fingerprint, "the device's certificate is still the id's")
        }
    }

    @Test
    fun `an enrollment token approved for a new id is not minted once the id became an identity`() {
        GovernanceHarness(dir).use { h ->
            val body = """{"clientId":"new-2"}"""
            val asked = h.call("POST", mintToken, ALICE, body)
            assertEquals(202, asked.status, asked.body)
            assertEquals("approved", h.approve(asked.changeRequestId).json["status"]!!.jsonPrimitive.content)
            h.clientCerts.add("new-2", "new-2", "11:22:33:44", enrolledAt)

            val late = h.call("POST", mintToken, ALICE, body)
            assertEquals(409, late.status, late.body)
            assertEquals("stale", status(h, asked.changeRequestId))
            assertTrue(h.enrollmentTokens.getAll().isEmpty(), "no token was minted")
        }
    }

    @Test
    fun `an enrollment token request is stale at approval when its id became an identity in between`() {
        GovernanceHarness(dir).use { h ->
            val asked = h.call("POST", mintToken, ALICE, """{"clientId":"new-3"}""")
            assertEquals(202, asked.status, asked.body)
            h.clientCerts.add("new-3", "new-3", "11:22:33:44", enrolledAt)
            val late = h.approve(asked.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertEquals("stale", status(h, asked.changeRequestId))
        }
    }

    @Test
    fun `an enrollment token approved for a new id is minted while the id is as it was`() {
        GovernanceHarness(dir).use { h ->
            val body = """{"clientId":"new-4","deviceUid":"dev-4"}"""
            val asked = h.call("POST", mintToken, ALICE, body)
            assertEquals(202, asked.status, asked.body)
            assertEquals("approved", h.approve(asked.changeRequestId).json["status"]!!.jsonPrimitive.content)
            // Another identity enrolls: not what this card names.
            h.clientCerts.add("someone-else", "someone-else", "55:66", enrolledAt, deviceUid = "dev-5")
            val answer = h.call("POST", mintToken, ALICE, body)
            assertEquals(200, answer.status, answer.body)
            assertNotNull(answer.json["token"])
            assertEquals(1, h.enrollmentTokens.getAll().size)
        }
    }

    @Test
    fun `a certificate is not generated or uploaded under the device id of another identity`() {
        GovernanceHarness(dir, required = 1).use { h ->
            h.clientCerts.add("kiosk-1", "kiosk-1", "AA:BB:CC:DD", enrolledAt, deviceUid = "dev-9")
            val made = h.call("POST", generate, ALICE, """{"clientId":"dev-9"}""")
            assertEquals(409, made.status, made.body)
            assertTrue(made.body.contains("device_already_enrolled"), made.body)
            assertTrue(made.body.contains("kiosk-1"), "names the identity that holds the device: ${made.body}")
            assertEquals(null, h.clientCerts.get("dev-9"))
            assertTrue(h.actions().none { it == "client_cert_generated" }, h.actions().toString())
        }
    }
}
