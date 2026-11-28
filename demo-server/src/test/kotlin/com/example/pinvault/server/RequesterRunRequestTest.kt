package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import com.example.pinvault.server.GovernanceHarness.Companion.BOB
import com.example.pinvault.server.GovernanceHarness.Companion.SHARED
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * `GET /api/v1/change-requests/{id}/request`: the dashboard's Run button for an
 * approved request whose answer carries a secret. The stored request goes back
 * to its requester only, while it is approved and not yet run; sending it again
 * byte for byte runs it once through the gate, as repeating it by hand does.
 */
class RequesterRunRequestTest {
    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-run-").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun GovernanceHarness.stored(id: Long, key: String) = call("GET", "/api/v1/change-requests/$id/request", key)

    @Test
    fun `the requester gets the approved request back and sending it again runs it once`() {
        GovernanceHarness(dir).use { h ->
            val sent = """{"clientId":"dev-42"}"""
            val pending = h.call("POST", "/api/v1/enrollment-tokens/generate", ALICE, sent)
            assertEquals(202, pending.status, pending.body)
            val id = pending.changeRequestId
            assertEquals(409, h.stored(id, ALICE).status, "not before it is approved")

            assertEquals("approved", h.approve(id).json["status"]!!.jsonPrimitive.content)
            assertEquals(409, h.stored(id, BOB).status, "the approver never gets it")
            assertEquals(409, h.stored(id, SHARED).status, "nor the shared key")
            assertEquals(404, h.stored(id + 100, ALICE).status)

            val answer = h.stored(id, ALICE)
            assertEquals(200, answer.status, answer.body)
            assertEquals("no-store", answer.headers.firstValue("Cache-Control").orElse(""))
            val json = answer.json
            assertEquals("enrollment_token", json["operation"]!!.jsonPrimitive.content)
            assertEquals("POST", json["method"]!!.jsonPrimitive.content)
            assertEquals("/api/v1/enrollment-tokens/generate", json["path"]!!.jsonPrimitive.content)
            val body = java.util.Base64.getDecoder().decode(json["bodyBase64"]!!.jsonPrimitive.content)
            assertEquals(sent, body.toString(Charsets.UTF_8), "byte for byte")
            assertTrue(!answer.body.contains("\"token\""), "the request, never an answer")

            // What the Run button does: the same method, path, query, type and bytes.
            val run = h.call(json["method"]!!.jsonPrimitive.content, json["path"]!!.jsonPrimitive.content, ALICE, body,
                contentType = json["contentType"]!!.jsonPrimitive.content)
            assertEquals(200, run.status, run.body)
            assertNotNull(run.json["token"])

            assertEquals(409, h.stored(id, ALICE).status, "spent: nothing left to run")
            assertEquals(202, h.call("POST", "/api/v1/enrollment-tokens/generate", ALICE, sent).status, "a second run is a new request")
        }
    }

    @Test
    fun `a change that runs at approval has no stored request to hand out`() {
        GovernanceHarness(dir).use { h ->
            val pending = h.call("PUT", "/api/v1/enrollment-open", ALICE, """{"enabled":true}""")
            assertEquals(202, pending.status, pending.body)
            assertEquals(409, h.stored(pending.changeRequestId, ALICE).status)
            assertEquals("applied", h.approve(pending.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertEquals(409, h.stored(pending.changeRequestId, ALICE).status)
        }
    }
}
