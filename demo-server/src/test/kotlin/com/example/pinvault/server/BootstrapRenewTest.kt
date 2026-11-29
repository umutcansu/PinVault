package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.time.Instant
import java.util.Date
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/**
 * `POST /api/v1/server-tls-pins/renew`: the Config API's own certificate
 * reissued over the same key. The pins apps carry and the stored backup key
 * must not move — that is the whole point (a yearly "switch to backup"
 * spends the one backup apps hold, and the next one needs an app release).
 */
class BootstrapRenewTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private val dir: File get() = tmp.root

    private fun GovernanceHarness.regenerate() {
        val initial = call("POST", "/api/v1/server-tls-pins/regenerate", ALICE)
        assertEquals("applied", approve(initial.changeRequestId).json["status"]!!.jsonPrimitive.content)
    }

    private fun GovernanceHarness.backupBytes(): ByteArray = File(dir, "certs/demo-server.backup.jks").readBytes()

    @Test
    fun `renew keeps the key, the pins and the backup and gives the certificate a new validity`() {
        GovernanceHarness(dir).use { h ->
            h.regenerate()
            val pins = h.serverPins.pins
            val before = h.certService.servedCertificate("demo-server")!!
            val backup = h.backupBytes()

            val renew = h.call("POST", "/api/v1/server-tls-pins/renew", ALICE)
            assertEquals(202, renew.status, renew.body)
            val card = h.changeRequest(renew.changeRequestId).summary
            assertTrue(card.contains("renewed certificate"), card)
            assertTrue(card.contains("stay"), "the card says the pins do not change: $card")
            assertEquals("renewed", h.detail(renew.changeRequestId)["certificate"]!!.jsonObject["source"]!!.jsonPrimitive.content)

            val applied = h.approve(renew.changeRequestId)
            assertEquals("applied", applied.json["status"]!!.jsonPrimitive.content, applied.body)

            val after = h.certService.servedCertificate("demo-server")!!
            assertEquals(pins, h.serverPins.pins, "bootstrap pins unchanged")
            assertTrue(before.publicKey.encoded.contentEquals(after.publicKey.encoded), "same key")
            assertNotEquals(before.serialNumber, after.serialNumber, "a new certificate")
            assertEquals(before.subjectX500Principal, after.subjectX500Principal)
            assertTrue(h.certService.isSelfSigned(after))
            assertTrue(after.notBefore.toInstant() < Instant.now().minusSeconds(30 * 60), "back-dated for phones whose clock is behind")
            assertTrue(after.notAfter.toInstant() > Instant.now().plusSeconds(364L * 86_400))
            assertTrue(backup.contentEquals(h.backupBytes()), "the stored backup key is kept, unused")
            val oldNames = before.subjectAlternativeNames.map { it[1].toString() }
            val newNames = after.subjectAlternativeNames.map { it[1].toString() }
            assertTrue(newNames.containsAll(oldNames), "no name is dropped: $oldNames → $newNames")

            // And the backup still works afterwards: renewing did not spend it.
            val rotate = h.call("POST", "/api/v1/server-tls-pins/rotate-to-backup", ALICE)
            assertEquals("applied", h.approve(rotate.changeRequestId).json["status"]!!.jsonPrimitive.content)
            assertEquals(pins[1], h.serverPins.pins[0], "the old backup now serves")
        }
    }

    @Test
    fun `GET reports the end date and that the certificate can be renewed`() {
        GovernanceHarness(dir).use { h ->
            h.regenerate()
            val answer = h.call("GET", "/api/v1/server-tls-pins", ALICE)
            assertEquals(200, answer.status, answer.body)
            val served = h.certService.servedCertificate("demo-server")!!
            assertEquals(served.notAfter.toInstant().toString(), answer.json["validUntil"]!!.jsonPrimitive.content)
            assertTrue(answer.json["renewable"]!!.jsonPrimitive.boolean)
        }
    }

    @Test
    fun `renew is refused when the served key is no longer among the bootstrap pins`() {
        GovernanceHarness(dir).use { h ->
            h.regenerate()
            val pins = h.serverPins.pins
            // The pins point elsewhere (as after a fetch from a proxy's URL); the keystore still serves the old key.
            h.serverPins.apply(
                com.example.pinvault.server.service.CertPlan(
                    "fetched", "localhost", listOf(pins[1], "B".repeat(43) + "="), "CN=x", "CN=x", "", "", ""
                )
            )

            val renew = h.call("POST", "/api/v1/server-tls-pins/renew", ALICE)
            assertEquals(409, renew.status, renew.body)
            assertEquals("key_not_published", renew.json["reason"]!!.jsonPrimitive.content)
            assertTrue(!Json.parseToJsonElement(h.call("GET", "/api/v1/server-tls-pins", ALICE).body).jsonObject["renewable"]!!.jsonPrimitive.boolean)
        }
    }

    @Test
    fun `renew is refused for a certificate a CA issued and when the server holds no keystore`() {
        GovernanceHarness(dir).use { h ->
            val none = h.call("POST", "/api/v1/server-tls-pins/renew", ALICE)
            assertEquals(409, none.status, none.body)
            assertEquals("no_keystore", none.json["reason"]!!.jsonPrimitive.content)

            // A leaf signed by a (test) CA, uploaded as the Config API's certificate.
            val caKeys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            val leafKeys = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            val now = System.currentTimeMillis()
            val caName = X500Name("CN=Test CA")
            val ca = JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(caName, BigInteger.ONE, Date(now - 60_000), Date(now + 86_400_000), caName, caKeys.public)
                    .addExtension(Extension.basicConstraints, true, BasicConstraints(true))
                    .build(JcaContentSignerBuilder("SHA256withRSA").build(caKeys.private))
            )
            val leaf = JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(caName, BigInteger.TWO, Date(now - 60_000), Date(now + 86_400_000), X500Name("CN=localhost"), leafKeys.public)
                    .build(JcaContentSignerBuilder("SHA256withRSA").build(caKeys.private))
            )
            val p12 = KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                setKeyEntry("server", leafKeys.private, "pw".toCharArray(), arrayOf(leaf, ca))
            }
            val bytes = java.io.ByteArrayOutputStream().also { p12.store(it, "pw".toCharArray()) }.toByteArray()
            val (type, body) = GovernanceHarness.multipart(mapOf("password" to "pw", "format" to "pkcs12"), bytes, "server.p12")
            val upload = h.call("POST", "/api/v1/server-tls-pins/upload", ALICE, body, contentType = type)
            assertEquals(202, upload.status, upload.body)
            assertEquals("applied", h.approve(upload.changeRequestId).json["status"]!!.jsonPrimitive.content)

            val renew = h.call("POST", "/api/v1/server-tls-pins/renew", ALICE)
            assertEquals(409, renew.status, renew.body)
            assertEquals("not_self_signed", renew.json["reason"]!!.jsonPrimitive.content)
        }
    }

    @Test
    fun `a renew is stale after a rotate moved the key it would reissue`() {
        GovernanceHarness(dir).use { h ->
            h.regenerate()
            val renew = h.call("POST", "/api/v1/server-tls-pins/renew", ALICE)
            assertEquals(202, renew.status, renew.body)
            val rotate = h.call("POST", "/api/v1/server-tls-pins/rotate-to-backup", ALICE)
            assertEquals("applied", h.approve(rotate.changeRequestId).json["status"]!!.jsonPrimitive.content)
            val rotated = h.certService.servedCertificate("demo-server")!!

            val late = h.approve(renew.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertTrue(h.certService.servedCertificate("demo-server")!!.publicKey.encoded.contentEquals(rotated.publicKey.encoded),
                "the rotated key keeps serving; the old key was not put back")
        }
    }
}
