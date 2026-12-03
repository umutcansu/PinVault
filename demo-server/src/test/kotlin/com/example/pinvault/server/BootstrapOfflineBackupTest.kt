package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.util.Base64
import java.util.Date
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Offline backups of the Config API certificate: keys kept off the server
 * whose pins apps carry with the primary and the stored backup. Adding and
 * removing a pin changes only the list; "rotate-to-offline" moves the
 * certificate onto such a key (the way out when the server's disk was read)
 * and makes a new stored backup. Every step is a gated `bootstrap_pins` change.
 */
class BootstrapOfflineBackupTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private class OfflineKey(val keys: KeyPair) {
        val pin: String = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(keys.public.encoded))

        /** As `offline-keygen.sh tls` writes it: a PKCS#12 with the key and a placeholder certificate. */
        fun p12(password: String = "kasa-parolasi-123"): ByteArray {
            val name = X500Name("CN=PinVault offline backup")
            val cert = JcaX509CertificateConverter().getCertificate(
                JcaX509v3CertificateBuilder(name, BigInteger.TEN, Date(), Date(System.currentTimeMillis() + 86_400_000L * 3650), name, keys.public)
                    .build(JcaContentSignerBuilder("SHA256withRSA").build(keys.private))
            )
            val ks = KeyStore.getInstance("PKCS12").apply { load(null, null); setKeyEntry("server", keys.private, password.toCharArray(), arrayOf(cert)) }
            return java.io.ByteArrayOutputStream().also { ks.store(it, password.toCharArray()) }.toByteArray()
        }

        companion object {
            fun make() = OfflineKey(KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair())
        }
    }

    private fun GovernanceHarness.applied(answer: GovernanceHarness.Answer) {
        assertEquals(202, answer.status, answer.body)
        val approved = approve(answer.changeRequestId)
        assertEquals("applied", approved.json["status"]!!.jsonPrimitive.content, approved.body)
    }

    private fun GovernanceHarness.regenerate() = applied(call("POST", "/api/v1/server-tls-pins/regenerate", ALICE))

    private fun GovernanceHarness.addOffline(pin: String) =
        call("POST", "/api/v1/server-tls-pins/offline-pins", ALICE, """{"pin":"$pin"}""")

    private fun GovernanceHarness.rotateToOffline(p12: ByteArray, password: String = "kasa-parolasi-123"): GovernanceHarness.Answer {
        val (type, body) = GovernanceHarness.multipart(mapOf("password" to password, "format" to "pkcs12"), p12, "offline.p12")
        return call("POST", "/api/v1/server-tls-pins/rotate-to-offline", ALICE, body, contentType = type)
    }

    private fun GovernanceHarness.servedPin(): String =
        certService.spkiSha256(certService.servedCertificate("demo-server")!!.publicKey)

    @Test
    fun `a certificate authority's key is never an offline backup, and the card shows the pin in full`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            // The server's own client CA and a CA of the JVM trust store: apps match
            // bootstrap pins along the served chain, so either would trust what it signs.
            val clientCa = h.certService.spkiSha256(h.certService.clientCaCertificate().publicKey)
            val publicCa = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm())
                .apply { init(null as KeyStore?) }.trustManagers.filterIsInstance<javax.net.ssl.X509TrustManager>().first()
                .acceptedIssuers.first().let { h.certService.spkiSha256(it.publicKey) }
            for (pin in listOf(clientCa, publicCa)) {
                val refused = h.addOffline(pin)
                assertEquals(422, refused.status, refused.body)
                assertEquals("backup_is_ca", refused.json["reason"]!!.jsonPrimitive.content, refused.body)
            }
            assertTrue(h.changeRequests.list(null).none { it.status == "pending" }, "nobody is asked to approve a CA's pin")
            assertTrue(h.serverPins.offline.isEmpty())

            val key = OfflineKey.make()
            val add = h.addOffline(key.pin)
            assertEquals(202, add.status, add.body)
            assertTrue(h.changeRequest(add.changeRequestId).summary.contains(key.pin), h.changeRequest(add.changeRequestId).summary)
        }
    }

    @Test
    fun `offline pins join the bootstrap pins and survive every other change`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val own = h.serverPins.pins
            val one = OfflineKey.make()
            val two = OfflineKey.make()

            val add = h.addOffline(one.pin)
            assertTrue(h.changeRequest(add.changeRequestId).summary.contains("offline backup pin added"), h.changeRequest(add.changeRequestId).summary)
            h.applied(add)
            h.applied(h.addOffline(two.pin))
            assertEquals(own + listOf(one.pin, two.pin), h.serverPins.pins)
            assertEquals(listOf(one.pin, two.pin), h.serverPins.offline)
            assertEquals(listOf(one.pin, two.pin), File(tmp.root, "server.offline.pins").readLines())
            assertEquals(own, File(tmp.root, "server.pins").readLines(), "the certificate's own pins file is unchanged")

            val get = h.call("GET", "/api/v1/server-tls-pins", ALICE).json
            assertEquals(own[0], get["primaryPin"]!!.jsonPrimitive.content)
            assertEquals(own[1], get["backupPin"]!!.jsonPrimitive.content)
            assertEquals((own + listOf(one.pin, two.pin)), get["pins"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertEquals(listOf(one.pin, two.pin), get["offlinePins"]!!.jsonArray.map { it.jsonPrimitive.content })

            // Renewal keeps all of them; so do a switch to the stored backup and a regenerate.
            h.applied(h.call("POST", "/api/v1/server-tls-pins/renew", ALICE))
            assertEquals(own + listOf(one.pin, two.pin), h.serverPins.pins)
            h.applied(h.call("POST", "/api/v1/server-tls-pins/rotate-to-backup", ALICE))
            assertEquals(listOf(one.pin, two.pin), h.serverPins.offline)
            assertEquals(own[1], h.serverPins.pins[0])
            h.regenerate()
            assertEquals(listOf(one.pin, two.pin), h.serverPins.offline)
            assertEquals(4, h.serverPins.pins.size)
        }
    }

    @Test
    fun `rotate-to-offline serves the offline key, makes a new stored backup and keeps the other offline pins`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val (oldPrimary, oldBackup) = h.serverPins.pins
            val oldBackupFile = File(tmp.root, "certs/demo-server.backup.jks").readBytes()
            val one = OfflineKey.make()
            val two = OfflineKey.make()
            h.applied(h.addOffline(one.pin))
            h.applied(h.addOffline(two.pin))

            val rotate = h.rotateToOffline(one.p12())
            val card = h.changeRequest(rotate.changeRequestId).summary
            assertTrue(card.contains("moved onto offline backup key"), card)
            assertEquals("offline_promoted", h.detail(rotate.changeRequestId)["certificate"]!!.jsonObject["source"]!!.jsonPrimitive.content)
            h.applied(rotate)

            assertEquals(one.pin, h.servedPin(), "the offline key now serves")
            val pins = h.serverPins.pins
            assertEquals(one.pin, pins[0])
            assertEquals(two.pin, pins[2])
            assertEquals(3, pins.size)
            assertFalse(oldPrimary in pins, "the old primary leaves the list")
            assertFalse(oldBackup in pins, "the old stored backup leaves the list: it was on the same disk")
            assertEquals(listOf(two.pin), h.serverPins.offline)
            assertFalse(oldBackupFile.contentEquals(File(tmp.root, "certs/demo-server.backup.jks").readBytes()), "a new stored backup")
            assertEquals(pins[1], h.certService.backupPin("demo-server"))
            val served = h.certService.servedCertificate("demo-server")!!
            assertTrue(h.certService.isSelfSigned(served))
            assertTrue(served.subjectAlternativeNames.any { it[1] == "localhost" }, "the names phones connect with are kept")
        }
    }

    @Test
    fun `refusals - duplicate, malformed, unknown and foreign keys, wrong password`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val own = h.serverPins.pins
            val one = OfflineKey.make()
            h.applied(h.addOffline(one.pin))

            val duplicate = h.addOffline(one.pin)
            assertEquals(409, duplicate.status, duplicate.body)
            assertEquals("pin_already_listed", duplicate.json["reason"]!!.jsonPrimitive.content)
            assertEquals(409, h.addOffline(own[0]).status, "the served key's pin is no offline backup")

            val malformed = h.addOffline("not-a-pin")
            assertEquals(400, malformed.status, malformed.body)
            assertEquals("invalid_pin", malformed.json["reason"]!!.jsonPrimitive.content)

            val removeUnknown = h.call("POST", "/api/v1/server-tls-pins/offline-pins/remove", ALICE, """{"pin":"${own[1]}"}""")
            assertEquals(404, removeUnknown.status, "only an offline pin can be removed this way, not the stored backup")

            val foreign = h.rotateToOffline(OfflineKey.make().p12())
            assertEquals(409, foreign.status, foreign.body)
            assertEquals("not_an_offline_pin", foreign.json["reason"]!!.jsonPrimitive.content)

            val wrongPassword = h.rotateToOffline(one.p12(), password = "yanlis-parola-000")
            assertEquals(400, wrongPassword.status, wrongPassword.body)
            assertEquals(own + one.pin, h.serverPins.pins, "nothing changed")
        }
    }

    @Test
    fun `removing an offline pin takes it out of the list only`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val own = h.serverPins.pins
            val one = OfflineKey.make()
            h.applied(h.addOffline(one.pin))
            val remove = h.call("POST", "/api/v1/server-tls-pins/offline-pins/remove", ALICE, """{"pin":"${one.pin}"}""")
            assertTrue(h.changeRequest(remove.changeRequestId).summary.contains("offline backup pin removed"))
            h.applied(remove)
            assertEquals(own, h.serverPins.pins)
            assertTrue(h.serverPins.offline.isEmpty())
            assertFalse(File(tmp.root, "server.offline.pins").exists())
        }
    }

    @Test
    fun `an offline pin change is stale after the list moved`() {
        GovernanceHarness(tmp.root).use { h ->
            h.regenerate()
            val one = OfflineKey.make()
            val add = h.addOffline(one.pin)
            assertEquals(202, add.status)
            h.applied(h.addOffline(OfflineKey.make().pin))
            val late = h.approve(add.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertFalse(one.pin in h.serverPins.pins)
        }
    }
}
