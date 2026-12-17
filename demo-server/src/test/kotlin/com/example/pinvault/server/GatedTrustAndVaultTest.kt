package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import com.example.pinvault.server.GovernanceHarness.Companion.BOB
import com.example.pinvault.server.GovernanceHarness.Companion.SHARED
import com.example.pinvault.server.GovernanceHarness.Companion.multipart
import com.example.pinvault.server.service.ApprovalService
import com.example.pinvault.server.service.PinAffectingRoutes
import io.ktor.http.HttpMethod
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.security.MessageDigest
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Two-person approval beyond pins: who the mTLS listeners trust, who may
 * enroll, and what the vault hands to devices. One admin used to be able to
 * do all of it alone while `PIN_CHANGE_APPROVALS=2` was on.
 */
class GatedTrustAndVaultTest {

    private lateinit var dir: File

    private var savedOverlay: Map<String, String> = emptyMap()

    @BeforeTest
    fun setUp() {
        // Older clients that do not negotiate a P12 password get CLIENT_P12_PASSWORD (no default since 2.4.2).
        savedOverlay = com.example.pinvault.server.service.ServerEnv.overlay
        com.example.pinvault.server.service.ServerEnv.overlay = savedOverlay + ("CLIENT_P12_PASSWORD" to "legacy-p12-test")
        dir = kotlin.io.path.createTempDirectory("pinvault-gated-").toFile()
    }

    @AfterTest
    fun tearDown() {
        com.example.pinvault.server.service.ServerEnv.overlay = savedOverlay
        dir.deleteRecursively()
    }

    private fun sha256Hex(bytes: ByteArray) =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    // ── What is gated, and what is not ──────────────────────────────────

    @Test
    fun `trust material, enrollment and vault writes are gated under their own operations`() {
        val expected = mapOf(
            (HttpMethod.Post to "/api/v1/client-certs/upload") to "client_cert_upload",
            (HttpMethod.Post to "/api/v1/client-certs/generate") to "client_cert_generate",
            (HttpMethod.Post to "/api/v1/enrollment-policies") to "enrollment_policy_create",
            (HttpMethod.Put to "/api/v1/enrollment-open") to "enrollment_open",
            (HttpMethod.Post to "/api/v1/enrollment-tokens/generate") to "enrollment_token",
            (HttpMethod.Put to "/api/v1/config-apis/prod/vault/model.bin") to "vault_upload",
            (HttpMethod.Delete to "/api/v1/config-apis/prod/vault/model.bin") to "vault_delete",
            (HttpMethod.Put to "/api/v1/config-apis/prod/vault/model.bin/policy") to "vault_policy",
            (HttpMethod.Post to "/api/v1/config-apis/prod/vault/model.bin/tokens") to "vault_token_issue",
            (HttpMethod.Delete to "/api/v1/config-apis/prod/vault/tokens/7") to "vault_token_revoke",
            (HttpMethod.Delete to "/api/v1/config-apis/prod/vault/devices/dev-1/public-key") to "device_key_reset",
            (HttpMethod.Put to "/api/v1/config-apis/prod/vault-enabled") to "vault_enabled"
        )
        for ((request, op) in expected) assertEquals(op, PinAffectingRoutes.match(request.first, request.second), request.toString())
        assertEquals("prod", PinAffectingRoutes.scopeOf("/api/v1/config-apis/prod/vault/model.bin", "configApiId=other"))
        assertEquals("prod", PinAffectingRoutes.scopeOf("/api/v1/config-apis/prod/vault-enabled", ""))
        // An alias route too: its card was written for default-tls, or for whatever ?configApiId= said.
        assertEquals("prod", PinAffectingRoutes.scopeOf("/api/v1/config-apis/prod/vault-aliases/current", "configApiId=other"))
        assertEquals("prod", PinAffectingRoutes.scopeOf("/api/v1/config-apis/prod/vault-aliases/current", ""))

        // Emergencies and a second person's own decisions take effect at once.
        for ((method, path) in listOf(
            HttpMethod.Delete to "/api/v1/client-certs/dev-1",                   // revocation
            HttpMethod.Post to "/api/v1/client-certs/dev-1/forget",
            HttpMethod.Post to "/api/v1/enrollment-policies/p1/stop",            // stopping a leaked code
            HttpMethod.Delete to "/api/v1/enrollment-open",                      // closing code-less applications
            HttpMethod.Post to "/api/v1/enrollment-requests/r1/approve",         // itself the second person
            HttpMethod.Post to "/api/v1/enrollment-requests/r1/reject",
            HttpMethod.Get to "/api/v1/config-apis/prod/vault",
            HttpMethod.Get to "/api/v1/config-apis/prod/vault/model.bin/tokens"
        )) assertNull(PinAffectingRoutes.match(method, path), "$method $path")
        assertTrue(PinAffectingRoutes.operations.containsAll(PinAffectingRoutes.requesterRun))
    }

    @Test
    fun `APPROVAL_EXEMPT_OPERATIONS names known operations only`() {
        assertEquals(emptySet(), ApprovalService.exemptFromEnv(emptyMap()))
        assertEquals(
            setOf("enrollment_token", "vault_token_revoke"),
            ApprovalService.exemptFromEnv(mapOf("APPROVAL_EXEMPT_OPERATIONS" to " enrollment_token, vault_token_revoke ,"))
        )
        // A typo must not leave the operator believing something is exempt — or gated.
        val error = assertFailsWith<IllegalArgumentException> {
            ApprovalService.exemptFromEnv(mapOf("APPROVAL_EXEMPT_OPERATIONS" to "enrollment_tokens"))
        }
        assertTrue(error.message!!.contains("enrollment_tokens"), error.message)
    }

    @Test
    fun `an exempt operation runs at once, everything else still waits`() {
        GovernanceHarness(dir, exempt = setOf("enrollment_token")).use { h ->
            val token = h.call("POST", "/api/v1/enrollment-tokens/generate", ALICE, """{"clientId":"dev-1"}""")
            assertEquals(200, token.status, token.body)
            assertNotNull(token.json["token"])
            // Even the shared key may use an operation that is not gated.
            assertEquals(200, h.call("POST", "/api/v1/enrollment-tokens/generate", SHARED, """{"clientId":"dev-2"}""").status)

            assertEquals(202, h.call("PUT", "/api/v1/enrollment-open", ALICE, """{"enabled":true}""").status)
            val me = h.call("GET", "/api/v1/admin/me", ALICE).json
            assertEquals(listOf("enrollment_token"), me["approvalExemptOperations"]!!.jsonArray.map { it.jsonPrimitive.content })
        }
    }

    // ── Client certificates ─────────────────────────────────────────────

    private fun uploadBody(cert: java.security.cert.X509Certificate, clientId: String?) =
        multipart(clientId?.let { mapOf("clientId" to it) } ?: emptyMap(), TestPki.pem(cert), "client.pem")

    @Test
    fun `a CA, a certificate signer or a non-client leaf is never trusted as a client certificate`() {
        GovernanceHarness(dir, required = 1).use { h ->
            val ca = TestPki.ca("CN=Rogue CA")
            val key = TestPki.keys()
            val self = { extra: (String, java.security.PublicKey, String, java.security.PrivateKey) -> java.security.cert.X509Certificate ->
                extra("CN=client-1", key.public, "CN=client-1", key.private)
            }
            val refused = mapOf(
                "a CA" to ca.cert,
                "keyCertSign without the CA flag" to self { s, k, i, p -> TestPki.build(s, k, i, p, ca = false, keyCertSign = true) },
                "a server-only leaf" to self { s, k, i, p -> TestPki.build(s, k, i, p, eku = listOf("1.3.6.1.5.5.7.3.1")) },
                "an expired leaf" to self { s, k, i, p -> TestPki.build(s, k, i, p, notAfter = java.util.Date(System.currentTimeMillis() - 60_000)) }
            )
            for ((what, cert) in refused) {
                val (type, body) = uploadBody(cert, "client-1")
                val answer = h.call("POST", "/api/v1/client-certs/upload", ALICE, body, type)
                assertEquals(400, answer.status, "$what: ${answer.body}")
                assertEquals("invalid_client_certificate", answer.json["error"]!!.jsonPrimitive.content, what)
            }
            assertNull(h.certService.getTrustStore()?.getCertificate("client-1"), "nothing reached the truststore")
            assertTrue(h.clientCerts.getAll().isEmpty())
            assertTrue(h.trustRefreshes.isEmpty(), "no listener was restarted for a refused upload")

            // An id that is not an identifier (it becomes a truststore alias and a row the dashboard prints).
            val leaf = self { s, k, i, p -> TestPki.build(s, k, i, p, eku = listOf("1.3.6.1.5.5.7.3.2")) }
            for (id in listOf("<img src=x>", "a b", "x".repeat(65), "../ca")) {
                val (type, body) = uploadBody(leaf, id)
                val answer = h.call("POST", "/api/v1/client-certs/upload", ALICE, body, type)
                assertEquals(400, answer.status, "$id: ${answer.body}")
                assertEquals("invalid_client_id", answer.json["error"]!!.jsonPrimitive.content)
            }

            // An end-entity client certificate that says clientAuth is accepted.
            val (type, body) = uploadBody(leaf, "client-1")
            val accepted = h.call("POST", "/api/v1/client-certs/upload", ALICE, body, type)
            assertEquals(200, accepted.status, accepted.body)
            assertNotNull(h.certService.getTrustStore()!!.getCertificate("client-1"))
            assertEquals(listOf("client cert uploaded: client-1"), h.trustRefreshes)
            val entry = h.auditStore.page(10, 0, "client_cert_uploaded").single()
            assertEquals("client-1", entry.target)
            assertTrue(entry.summary.contains("CN=client-1"), entry.summary)

            // Without an extended key usage it does not say what it is for: refused.
            val plain = self { s, k, i, p -> TestPki.build(s, k, i, p, basicConstraints = false) }
            val (type2, body2) = uploadBody(plain, "client-2")
            val noEku = h.call("POST", "/api/v1/client-certs/upload", ALICE, body2, type2)
            assertEquals(400, noEku.status, noEku.body)
            assertEquals("invalid_client_certificate", noEku.json["error"]!!.jsonPrimitive.content)
            // A v1 certificate cannot say it is not a CA, and JSSE lets such an anchor sign: refused.
            val v1 = org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(
                org.bouncycastle.cert.jcajce.JcaX509v1CertificateBuilder(
                    org.bouncycastle.asn1.x500.X500Name("CN=client-3"), java.math.BigInteger.ONE,
                    java.util.Date(System.currentTimeMillis() - 60_000), java.util.Date(System.currentTimeMillis() + 86_400_000),
                    org.bouncycastle.asn1.x500.X500Name("CN=client-3"), key.public
                ).build(org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(key.private))
            )
            val (type3, body3) = uploadBody(v1, "client-3")
            val refusedV1 = h.call("POST", "/api/v1/client-certs/upload", ALICE, body3, type3)
            assertEquals(400, refusedV1.status, refusedV1.body)
            assertTrue(refusedV1.body.contains("version 1"), refusedV1.body)
            assertNull(h.certService.getTrustStore()!!.getCertificate("client-2"))
            assertNull(h.certService.getTrustStore()!!.getCertificate("client-3"))
        }
    }

    @Test
    fun `generate and upload never bring a revoked client id back`() {
        GovernanceHarness(dir, required = 1).use { h ->
            assertEquals(200, h.call("POST", "/api/v1/client-certs/generate", ALICE, """{"clientId":"dev-1"}""").status)
            h.clientCerts.revoke("dev-1")
            h.certService.removeFromTrustStore("dev-1")
            val refreshes = h.trustRefreshes.size

            val generated = h.call("POST", "/api/v1/client-certs/generate", ALICE, """{"clientId":"dev-1"}""")
            assertEquals(409, generated.status, generated.body)
            assertEquals("revoked", generated.json["error"]!!.jsonPrimitive.content)

            val key = TestPki.keys()
            val (type, body) = uploadBody(TestPki.build("CN=dev-1", key.public, "CN=dev-1", key.private), "dev-1")
            assertEquals(409, h.call("POST", "/api/v1/client-certs/upload", ALICE, body, type).status)

            assertTrue(h.clientCerts.get("dev-1")!!.revoked, "INSERT OR REPLACE … revoked = 0 used to un-revoke it")
            assertNull(h.certService.getTrustStore()?.getCertificate("dev-1"), "and put its new certificate into the truststore")
            assertEquals(refreshes, h.trustRefreshes.size)

            // An id of the wrong shape is refused before anything is generated.
            val bad = h.call("POST", "/api/v1/client-certs/generate", ALICE, """{"clientId":"x, O=Evil"}""")
            assertEquals(400, bad.status, bad.body)
            assertEquals("invalid_client_id", bad.json["error"]!!.jsonPrimitive.content)
        }
    }

    @Test
    fun `a certificate upload waits for a second admin, who is shown what will be trusted`() {
        GovernanceHarness(dir).use { h ->
            val key = TestPki.keys()
            val cert = TestPki.build("CN=partner-gateway", key.public, "CN=partner-gateway", key.private, eku = listOf("1.3.6.1.5.5.7.3.2"))
            // F-8: under another id than its CN carries it is refused when requested —
            // every request with it would be attributed to `partner-gateway`.
            val (wrongType, wrongBody) = uploadBody(cert, "partner")
            val mismatch = h.call("POST", "/api/v1/client-certs/upload", ALICE, wrongBody, wrongType)
            assertEquals(400, mismatch.status, mismatch.body)
            assertEquals("subject_mismatch", mismatch.json["error"]!!.jsonPrimitive.content)
            assertTrue(mismatch.json["message"]!!.jsonPrimitive.content.contains("partner-gateway"), mismatch.body)

            val (type, body) = uploadBody(cert, "partner-gateway")
            val pending = h.call("POST", "/api/v1/client-certs/upload", ALICE, body, type)
            assertEquals(202, pending.status, pending.body)
            assertNull(h.certService.getTrustStore()?.getCertificate("partner-gateway"), "nothing is trusted before approval")

            val cr = h.changeRequest(pending.changeRequestId)
            assertTrue(cr.summary.contains("CN=partner-gateway") && cr.summary.contains("as partner-gateway"), cr.summary)
            val shown = h.detail(cr.id)
            assertEquals("client_cert_upload", shown["operation"]!!.jsonPrimitive.content)
            assertEquals(sha256Hex(cert.encoded), shown["clientCertificate"]!!.jsonObject["fingerprint"]!!.jsonPrimitive.content)

            // A CA is refused when it is requested: nobody is asked to approve it.
            val (caType, caBody) = uploadBody(TestPki.ca("CN=Rogue CA").cert, "rogue")
            val refused = h.call("POST", "/api/v1/client-certs/upload", ALICE, caBody, caType)
            assertEquals(400, refused.status, refused.body)
            assertTrue(refused.body.contains("CA certificate"), refused.body)

            val approved = h.approve(cr.id)
            assertEquals("applied", approved.json["status"]!!.jsonPrimitive.content, approved.body)
            assertNotNull(h.certService.getTrustStore()!!.getCertificate("partner-gateway"))
            assertEquals("alice (approved by bob)", h.auditStore.page(10, 0, "client_cert_uploaded").single().actor)
        }
    }

    // ── Answers that carry a secret: run by the requester after approval ─

    @Test
    fun `an enrollment token is minted for its requester only after another admin approved`() {
        GovernanceHarness(dir).use { h ->
            val request = """{"clientId":"dev-42"}"""
            val pending = h.call("POST", "/api/v1/enrollment-tokens/generate", ALICE, request)
            assertEquals(202, pending.status, pending.body)
            assertTrue(pending.json["runAfterApproval"]!!.jsonPrimitive.content.toBoolean())
            assertTrue(h.enrollmentTokens.getAll().isEmpty(), "no token exists before approval")
            val id = pending.changeRequestId

            // The shared key can neither ask nor approve; nobody approves their own.
            assertEquals(409, h.call("POST", "/api/v1/enrollment-tokens/generate", SHARED, request).status)
            assertEquals(409, h.approve(id, ALICE).status)

            val approved = h.approve(id)
            assertEquals(200, approved.status, approved.body)
            assertEquals("approved", approved.json["status"]!!.jsonPrimitive.content)
            assertTrue(h.enrollmentTokens.getAll().isEmpty(), "approving mints nothing: the approver never sees a token")
            assertFalse(approved.body.contains("\"token\""), approved.body)

            // Another admin sending the same request does not ride on alice's approval…
            val bob = h.call("POST", "/api/v1/enrollment-tokens/generate", BOB, request)
            assertEquals(202, bob.status, bob.body)
            // …and a different request of alice's is a new request.
            assertEquals(202, h.call("POST", "/api/v1/enrollment-tokens/generate", ALICE, """{"clientId":"dev-43"}""").status)

            val run = h.call("POST", "/api/v1/enrollment-tokens/generate", ALICE, request)
            assertEquals(200, run.status, run.body)
            val token = run.json["token"]!!.jsonPrimitive.content
            assertEquals("dev-42", h.enrollmentTokens.validate(token))
            assertEquals("no-store", run.headers.firstValue("Cache-Control").orElse(""))

            // The run is recorded after the answer went out (the gate's ResponseSent hook).
            h.eventually("the run of #$id is recorded and audited") {
                h.changeRequest(id).status == "applied" && h.actions().contains("change_applied")
            }
            val done = h.changeRequest(id)
            assertEquals("applied", done.status)
            assertEquals(200, done.resultStatus)
            assertNull(done.resultBody, "the token is not kept with the change request")
            assertFalse(h.auditStore.page(200, 0).any { token in it.summary || token in it.detail }, "nor in the audit log")
            val created = h.auditStore.page(10, 0, "enrollment_token_created").single()
            assertEquals("alice (approved by bob)", created.actor)
            assertTrue(h.actions().contains("change_applied"))

            // It ran once: the same request again waits for a new approval.
            val again = h.call("POST", "/api/v1/enrollment-tokens/generate", ALICE, request)
            assertEquals(202, again.status, again.body)
            assertEquals(1, h.enrollmentTokens.getAll().size)
        }
    }

    @Test
    fun `an approved request that was not run can be withdrawn, and a generated P12 reaches its requester`() {
        GovernanceHarness(dir).use { h ->
            val first = h.call("POST", "/api/v1/client-certs/generate", ALICE, """{"clientId":"kiosk-1"}""")
            assertEquals(202, first.status, first.body)
            assertEquals("approved", h.approve(first.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertEquals(200, h.call("POST", "/api/v1/change-requests/${first.changeRequestId}/reject", BOB, """{"reason":"wrong kiosk"}""").status)
            assertEquals(202, h.call("POST", "/api/v1/client-certs/generate", ALICE, """{"clientId":"kiosk-1"}""").status, "the approval is gone")
            assertNull(h.clientCerts.get("kiosk-1"))

            val second = h.call("POST", "/api/v1/client-certs/generate", ALICE, """{"clientId":"kiosk-2"}""")
            h.approve(second.changeRequestId)
            val p12 = h.call("POST", "/api/v1/client-certs/generate", ALICE, """{"clientId":"kiosk-2"}""")
            assertEquals(200, p12.status, p12.body)
            // A real PKCS#12, byte for byte (a replayed answer would have gone through a String).
            assertEquals(0x30, p12.bytes[0].toInt())
            assertNotNull(h.clientCerts.get("kiosk-2"))
            assertEquals("alice (approved by bob)", h.auditStore.page(10, 0, "client_cert_generated").single().actor)
        }
    }

    @Test
    fun `enrollment codes and the code-less switch wait, closing the switch does not`() {
        GovernanceHarness(dir).use { h ->
            val body = """{"name":"field-2026","maxDevices":50,"validDays":30,"requireApproval":false}"""
            val pending = h.call("POST", "/api/v1/enrollment-policies", ALICE, body)
            assertEquals(202, pending.status, pending.body)
            assertTrue(h.policies.getAll().isEmpty())
            val summary = h.changeRequest(pending.changeRequestId).summary
            assertTrue(summary.contains("field-2026") && summary.contains("50") && summary.contains("WITHOUT approval"), summary)
            h.approve(pending.changeRequestId)
            val created = h.call("POST", "/api/v1/enrollment-policies", ALICE, body)
            assertEquals(200, created.status, created.body)
            assertEquals(25, created.json["code"]!!.jsonPrimitive.content.replace("-", "").length)

            val open = h.call("PUT", "/api/v1/enrollment-open", ALICE, """{"enabled":true}""")
            assertEquals(202, open.status, open.body)
            assertNull(h.policies.openPolicy(), "still closed")
            assertTrue(h.changeRequest(open.changeRequestId).summary.contains("ON"))
            assertEquals("applied", h.approve(open.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertTrue(h.policies.openPolicy()!!.acceptsNewDevices())

            // Closing it is an emergency action: one admin, at once.
            val closed = h.call("DELETE", "/api/v1/enrollment-open", ALICE)
            assertEquals(200, closed.status, closed.body)
            assertFalse(closed.json["enabled"]!!.jsonPrimitive.content.toBoolean())
            assertFalse(h.policies.openPolicy()?.acceptsNewDevices() == true)
        }
    }

    // ── Vault ───────────────────────────────────────────────────────────

    @Test
    fun `replacing a vault file, opening it to everyone and minting a token each need a second admin`() {
        GovernanceHarness(dir).use { h ->
            h.vaultFiles.put(h.scope, "model.bin", "signed-v1".toByteArray(), "token_mtls", "at_rest")
            val base = "/api/v1/config-apis/${h.scope}/vault"
            val replacement = "malicious-v2".toByteArray()

            // Replace the content.
            val upload = h.call("PUT", "$base/model.bin", ALICE, replacement, "application/octet-stream")
            assertEquals(202, upload.status, upload.body)
            assertEquals("signed-v1", h.vaultFiles.get(h.scope, "model.bin")!!.content.decodeToString())
            val uploadRequest = h.changeRequest(upload.changeRequestId)
            assertEquals(h.scope, uploadRequest.configApiId)
            assertTrue(uploadRequest.summary.contains("replace vault file model.bin (v1)"), uploadRequest.summary)
            val shown = h.detail(upload.changeRequestId)["vaultFile"]!!.jsonObject
            assertEquals(sha256Hex(replacement), shown["sha256"]!!.jsonPrimitive.content, "the approver can compare the content hash")
            assertEquals(replacement.size.toString(), shown["size"]!!.jsonPrimitive.content)
            assertEquals("token_mtls", shown["accessPolicy"]!!.jsonPrimitive.content, "an upload without ?policy= keeps the file's own")

            // Open it to everyone.
            val policy = h.call("PUT", "$base/model.bin/policy", ALICE, """{"access_policy":"public","encryption":"plain"}""")
            assertEquals(202, policy.status, policy.body)
            assertEquals("token_mtls", h.vaultFiles.meta(h.scope, "model.bin")!!.accessPolicy)
            val policySummary = h.changeRequest(policy.changeRequestId).summary
            assertTrue(policySummary.contains("token_mtls → public") && policySummary.contains("anyone"), policySummary)

            // Mint a token, reset a device key, delete, switch the vault off.
            val token = h.call("POST", "$base/model.bin/tokens", ALICE, """{"deviceId":"dev-1"}""")
            assertEquals(202, token.status, token.body)
            assertTrue(h.vaultTokens.listForFile(h.scope, "model.bin").isEmpty())
            assertEquals(202, h.call("DELETE", "$base/devices/dev-1/public-key?purpose=user_auth", ALICE).status)
            assertEquals(202, h.call("DELETE", "$base/model.bin", ALICE).status)
            h.registry.ensureRegistered(h.scope, 8443, "tls")
            assertEquals(202, h.call("PUT", "/api/v1/config-apis/${h.scope}/vault-enabled", ALICE, """{"enabled":false}""").status)
            assertNotNull(h.vaultFiles.meta(h.scope, "model.bin"))
            assertTrue(h.registry.isVaultEnabled(h.scope))

            // Reads are not held.
            assertEquals(200, h.call("GET", base, ALICE).status)

            // Approval applies the upload exactly as it was requested…
            assertEquals("applied", h.approve(upload.changeRequestId).json["status"]!!.jsonPrimitive.content)
            val stored = h.vaultFiles.get(h.scope, "model.bin")!!
            assertEquals("malicious-v2", stored.content.decodeToString())
            assertEquals(2, stored.version)
            val audited = h.auditStore.page(10, 0, "vault_file_uploaded").single()
            assertEquals("alice (approved by bob)", audited.actor)
            assertTrue(audited.detail.contains(sha256Hex(replacement)), audited.detail)

            // …and the token request, asked for v1, is not approved for the v2 that just landed
            // (review 2026-12-17, F3): asked again, it goes to its requester alone, once.
            assertEquals(409, h.approve(token.changeRequestId).status)
            assertEquals("stale", h.changeRequest(token.changeRequestId).status)
            val tokenAgain = h.call("POST", "$base/model.bin/tokens", ALICE, """{"deviceId":"dev-1"}""")
            assertEquals(202, tokenAgain.status, tokenAgain.body)
            assertEquals("approved", h.approve(tokenAgain.changeRequestId).json["status"]!!.jsonPrimitive.content)
            val minted = h.call("POST", "$base/model.bin/tokens", ALICE, """{"deviceId":"dev-1"}""")
            assertEquals(200, minted.status, minted.body)
            assertNotNull(minted.json["token"])
            val tokenId = h.vaultTokens.listForFile(h.scope, "model.bin").single().id

            val revoke = h.call("DELETE", "$base/tokens/$tokenId", ALICE)
            assertEquals(202, revoke.status, revoke.body)
            assertTrue(h.changeRequest(revoke.changeRequestId).summary.contains("device dev-1, file model.bin"))
            assertFalse(h.vaultTokens.listForFile(h.scope, "model.bin").single().revoked)
        }
    }

    @Test
    fun `vault cards say what will be true - the scope in the path, the end state, the aliases a change reaches`() {
        GovernanceHarness(dir).use { h ->
            val api = "/api/v1/config-apis/${h.scope}"
            h.vaultFiles.put(h.scope, "model", "one".toByteArray(), "token")

            // The Config API of an alias request is the one in its path, whatever a query beside it says.
            val make = h.call("PUT", "$api/vault-aliases/current?configApiId=ghost", ALICE, """{"target":"model"}""")
            assertEquals(202, make.status, make.body)
            assertEquals(h.scope, h.changeRequest(make.changeRequestId).configApiId)
            assertTrue(h.changeRequest(make.changeRequestId).summary.startsWith("${h.scope}: new vault alias current"), h.changeRequest(make.changeRequestId).summary)
            assertEquals("applied", h.approve(make.changeRequestId).json["status"]!!.jsonPrimitive.content)

            // A request that opens the content says so even when the file is open already:
            // closed in between, the approval would open it again under a card that said nothing.
            h.vaultFiles.setInfo(h.scope, "model", null, null, true)
            val open = h.call("PUT", "$api/vault/model/policy", ALICE, """{"access_policy":"token","encryption":"plain","panel_editable":true,"label":"Model"}""")
            assertEquals(202, open.status, open.body)
            val openCard = h.changeRequest(open.changeRequestId).summary
            assertTrue(openCard.contains("content OPEN to the dashboard") && openCard.contains("stored versions") && openCard.contains("label \"Model\""), openCard)
            h.call("POST", "/api/v1/change-requests/${open.changeRequestId}/reject", BOB)

            // A token for an alias: the card says it is one and what it opens.
            val token = h.call("POST", "$api/vault/current/tokens", ALICE, """{"deviceId":"dev-1"}""")
            assertEquals(202, token.status, token.body)
            assertTrue(h.changeRequest(token.changeRequestId).summary.contains("current is an alias: the token opens file model now"), h.changeRequest(token.changeRequestId).summary)
            h.call("POST", "/api/v1/change-requests/${token.changeRequestId}/reject", BOB)

            // Pointing an alias elsewhere says how many tokens follow it.
            h.vaultFiles.put(h.scope, "model-2", "two".toByteArray(), "token")
            h.vaultTokens.put(h.scope, "current", "dev-1", "a".repeat(64), "2026-01-01T00:00:00Z")
            val move = h.call("PUT", "$api/vault-aliases/current", ALICE, """{"target":"model-2"}""")
            assertEquals(202, move.status, move.body)
            assertTrue(h.changeRequest(move.changeRequestId).summary.contains("the 1 token(s) issued for current open the new file"), h.changeRequest(move.changeRequestId).summary)
            h.call("POST", "/api/v1/change-requests/${move.changeRequestId}/reject", BOB)

            // Deleting the file names the aliases removed with it; an alias is not deleted as a file.
            val delete = h.call("DELETE", "$api/vault/model", ALICE)
            assertEquals(202, delete.status, delete.body)
            assertTrue(h.changeRequest(delete.changeRequestId).summary.contains("alias(es) current are removed with it and their tokens are revoked"),
                h.changeRequest(delete.changeRequestId).summary)
            h.call("POST", "/api/v1/change-requests/${delete.changeRequestId}/reject", BOB)
            assertEquals(400, h.call("DELETE", "$api/vault/current", ALICE).status)
            assertNotNull(h.vaultFiles.alias(h.scope, "current"))

            // Going back to a version stored under other rules says both of them.
            h.vaultFiles.put(h.scope, "model", "two".toByteArray(), "public", "at_rest")
            val restore = h.call("POST", "$api/vault/model/versions/1/restore", ALICE)
            assertEquals(202, restore.status, restore.body)
            assertTrue(h.changeRequest(restore.changeRequestId).summary.contains("(v1 was stored under access token, encryption plain)"), h.changeRequest(restore.changeRequestId).summary)
        }
    }

    @Test
    fun `an alias, pointing it elsewhere and opening a file to the dashboard each need a second admin`() {
        GovernanceHarness(dir).use { h ->
            val api = "/api/v1/config-apis/${h.scope}"
            h.vaultFiles.put(h.scope, "model-v3", "three".toByteArray(), "token_mtls")
            h.vaultFiles.put(h.scope, "model-v4", "four".toByteArray(), "public")

            // A new alias: the card names the file and its access rule.
            val make = h.call("PUT", "$api/vault-aliases/current-model", ALICE, """{"target":"model-v3"}""")
            assertEquals(202, make.status, make.body)
            assertTrue("\"operation\":\"vault_alias\"" in h.changeRequest(make.changeRequestId).detail, h.changeRequest(make.changeRequestId).detail)
            assertTrue(h.changeRequest(make.changeRequestId).summary.contains("new vault alias current-model answers with file model-v3 (v1, access token_mtls"),
                h.changeRequest(make.changeRequestId).summary)
            assertNull(h.vaultFiles.alias(h.scope, "current-model"))
            assertEquals("applied", h.approve(make.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertEquals("model-v3", h.vaultFiles.alias(h.scope, "current-model")!!.targetKey)

            // Pointing it at a public file says so; a card whose file changed since is stale.
            val move = h.call("PUT", "$api/vault-aliases/current-model", ALICE, """{"target":"model-v4"}""")
            assertEquals(202, move.status, move.body)
            val card = h.changeRequest(move.changeRequestId).summary
            assertTrue(card.contains("model-v3 → file model-v4") && card.contains("anyone who reaches the Config API"), card)
            h.vaultFiles.put(h.scope, "model-v4", "swapped".toByteArray())
            val stale = h.approve(move.changeRequestId)
            assertEquals(409, stale.status, stale.body)
            assertEquals("model-v3", h.vaultFiles.alias(h.scope, "current-model")!!.targetKey)

            // Opening a file's content to the dashboard is a change the approver is told about.
            val open = h.call("PUT", "$api/vault/model-v3/policy", ALICE, """{"access_policy":"token_mtls","encryption":"plain","panel_editable":true}""")
            assertEquals(202, open.status, open.body)
            assertTrue(h.changeRequest(open.changeRequestId).summary.contains("content OPEN to the dashboard"), h.changeRequest(open.changeRequestId).summary)
            assertEquals(403, h.call("GET", "$api/vault/model-v3/content", ALICE).status)
            assertEquals("applied", h.approve(open.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertEquals(200, h.call("GET", "$api/vault/model-v3/content", ALICE).status, "a read is not held")

            // A save from the editor waits like any upload, and is stale once someone else saved.
            val save = h.call("PUT", "$api/vault/model-v3?ifVersion=1", ALICE, "three, edited".toByteArray(), "application/octet-stream")
            assertEquals(202, save.status, save.body)
            h.vaultFiles.put(h.scope, "model-v3", "someone else".toByteArray())
            assertEquals(409, h.approve(save.changeRequestId).status)
            assertEquals("someone else", h.vaultFiles.get(h.scope, "model-v3")!!.content.decodeToString())
            // Asked for against a version that is already gone: refused at once, no card.
            assertEquals(400, h.call("PUT", "$api/vault/model-v3?ifVersion=1", ALICE, "late".toByteArray(), "application/octet-stream").status)

            // Going back to an earlier version waits; the card says what comes back and is stale once the file moved.
            val restore = h.call("POST", "$api/vault/model-v3/versions/1/restore", ALICE)
            assertEquals(202, restore.status, restore.body)
            val restoreCard = h.changeRequest(restore.changeRequestId).summary
            assertTrue(restoreCard.contains("bring back the content of v1 (5 bytes") && restoreCard.contains("replacing v2"), restoreCard)
            assertEquals("applied", h.approve(restore.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertEquals("three", h.vaultFiles.get(h.scope, "model-v3")!!.content.decodeToString())
            assertEquals(3, h.vaultFiles.meta(h.scope, "model-v3")!!.version)
            val late = h.call("POST", "$api/vault/model-v3/versions/2/restore", ALICE)
            assertEquals(202, late.status, late.body)
            h.vaultFiles.put(h.scope, "model-v3", "moved on".toByteArray())
            assertEquals(409, h.approve(late.changeRequestId).status)
            assertEquals("moved on", h.vaultFiles.get(h.scope, "model-v3")!!.content.decodeToString())

            // Removing the alias waits too.
            val remove = h.call("DELETE", "$api/vault-aliases/current-model", ALICE)
            assertEquals(202, remove.status, remove.body)
            assertNotNull(h.vaultFiles.alias(h.scope, "current-model"))
            assertEquals("applied", h.approve(remove.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertNull(h.vaultFiles.alias(h.scope, "current-model"))
        }
    }

    @Test
    fun `a gated upload is capped while it is read, and a malformed one is refused, never stored blind`() {
        GovernanceHarness(dir, vaultMax = 1_000, adminBodyMax = 2_000).use { h ->
            val base = "/api/v1/config-apis/${h.scope}/vault"
            assertEquals(413, h.call("PUT", "$base/big", ALICE, ByteArray(1_001), "application/octet-stream").status)
            assertEquals(202, h.call("PUT", "$base/big", ALICE, ByteArray(1_000), "application/octet-stream").status)
            assertEquals(413, h.call("POST", "/api/v1/client-certs/upload", ALICE, ByteArray(2_001), "multipart/form-data; boundary=x").status)

            val unknownPolicy = h.call("PUT", "$base/model?policy=everyone", ALICE, "x".toByteArray(), "application/octet-stream")
            assertEquals(400, unknownPolicy.status, unknownPolicy.body)
            val noDevice = h.call("POST", "$base/model/tokens", ALICE, "{}")
            assertEquals(400, noDevice.status, noDevice.body)
            assertEquals(1, h.approvals.list("pending").size, "only the well-formed upload is waiting")
        }
    }

    @Test
    fun `revoking a vault token of another Config API is refused`() {
        GovernanceHarness(dir, required = 1).use { h ->
            h.vaultFiles.put("other", "f", "x".toByteArray(), "token", "plain")
            val generated = com.example.pinvault.server.service.VaultAccessTokenService(h.vaultTokens).generate("other", "f", "dev-1")
            assertEquals(404, h.call("DELETE", "/api/v1/config-apis/${h.scope}/vault/tokens/${generated.id}", ALICE).status)
            assertFalse(h.vaultTokens.info(generated.id)!!.revoked)
            assertEquals(200, h.call("DELETE", "/api/v1/config-apis/other/vault/tokens/${generated.id}", ALICE).status)
            assertEquals("vault_token_revoked", h.auditStore.page(1, 0, "vault_token_revoked").single().action)
        }
    }
}
