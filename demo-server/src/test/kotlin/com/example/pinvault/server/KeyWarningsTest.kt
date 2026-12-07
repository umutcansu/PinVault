package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import com.example.pinvault.server.service.CertificateService
import com.example.pinvault.server.service.EgressFilter
import com.example.pinvault.server.service.KeyKind
import com.example.pinvault.server.service.KeyWarnings
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X962Parameters
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Chrome stops trusting P-256 CA keys on 2027-03-15. Pins read from a URL
 * report it: the key kind is read by OID, a dated warning is given only for
 * a publicly trusted chain, and the backup pin is named when it is such a
 * CA's. Never a refusal.
 */
class KeyWarningsTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-key-warnings-").toFile()
        if (java.security.Security.getProvider("BC") == null) {
            java.security.Security.addProvider(org.bouncycastle.jce.provider.BouncyCastleProvider())
        }
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun ecKeys(curve: String, provider: String? = null): KeyPair =
        (if (provider == null) KeyPairGenerator.getInstance("EC") else KeyPairGenerator.getInstance("EC", provider))
            .apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun service(anchors: List<X509Certificate>? = null) = CertificateService(
        File(dir, "certs").also { it.mkdirs() }, egress = EgressFilter(allowPrivate = true),
        publicTrustAnchors = anchors?.let { list ->
            java.security.KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                list.forEachIndexed { i, c -> setCertificateEntry("anchor$i", c) }
            }
        }
    )

    /** root → intermediate → leaf for 127.0.0.1, the CA keys on [caCurve]. */
    private inner class Chain(caCurve: String = "secp256r1") {
        val rootKeys = ecKeys(caCurve)
        val root = TestPki.build("CN=Test Root", rootKeys.public, "CN=Test Root", rootKeys.private, ca = true)
        val interKeys = ecKeys(caCurve)
        val inter = TestPki.build("CN=Test Intermediate", interKeys.public, "CN=Test Root", rootKeys.private, ca = true)
        val leafKeys = ecKeys("secp256r1")
        val leaf = TestPki.build("CN=site", leafKeys.public, "CN=Test Intermediate", interKeys.private).let { withIpSan(it, leafKeys, interKeys) }
    }

    /** The leaf again with an IP subjectAltName (the fetch asks the certificate for 127.0.0.1). */
    private fun withIpSan(template: X509Certificate, keys: KeyPair, signer: KeyPair): X509Certificate {
        val builder = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
            org.bouncycastle.asn1.x500.X500Name(template.issuerX500Principal.name), java.math.BigInteger.valueOf(System.nanoTime()),
            template.notBefore, template.notAfter, org.bouncycastle.asn1.x500.X500Name(template.subjectX500Principal.name), keys.public
        )
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, org.bouncycastle.asn1.x509.BasicConstraints(false))
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.subjectAlternativeName, false,
            org.bouncycastle.asn1.x509.GeneralNames(org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.iPAddress, "127.0.0.1")))
        val holder = builder.build(org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(signer.private))
        return org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(holder)
    }

    private fun serve(chain: Chain, block: (String) -> Unit) =
        TestPki.SwitchableTlsServer().use { site -> site.serve(chain.leafKeys.private, arrayOf(chain.leaf, chain.inter)); block(site.url) }

    @Test
    fun `key kinds are read by OID, and only prime256v1 counts as P-256`() {
        assertEquals(KeyKind("EC", "P-256", 256), KeyKind.of(ecKeys("secp256r1").public.encoded))
        assertEquals(KeyKind("EC", "P-384", 384), KeyKind.of(ecKeys("secp384r1").public.encoded))
        assertEquals(KeyKind("EC", "P-521", 521), KeyKind.of(ecKeys("secp521r1").public.encoded))
        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        assertEquals(KeyKind("RSA", null, 2048), KeyKind.of(rsa.public.encoded))
        assertEquals("RSA 2048", KeyKind.of(rsa.public.encoded).label)
        assertEquals("Ed25519", KeyKind.of(KeyPairGenerator.getInstance("Ed25519").generateKeyPair().public.encoded).algorithm)

        // 256-bit curves that are not P-256.
        val k1 = KeyKind.of(ecKeys("secp256k1", "BC").public.encoded)
        assertEquals("secp256k1", k1.curve)
        assertFalse(k1.isP256)
        val brainpool = KeyKind.of(ecKeys("brainpoolP256r1", "BC").public.encoded)
        assertEquals("1.3.36.3.3.2.8.1.1.7", brainpool.curve, "an unnamed curve is reported by its OID")
        assertFalse(brainpool.isP256)

        // P-256 written with explicit parameters names no curve: not claimed as P-256.
        val named = SubjectPublicKeyInfo.getInstance(ecKeys("secp256r1").public.encoded)
        val explicit = SubjectPublicKeyInfo(
            AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, X962Parameters(org.bouncycastle.asn1.x9.ECNamedCurveTable.getByName("P-256"))),
            named.publicKeyData.bytes
        ).encoded
        assertEquals(KeyKind("EC", "explicit", null), KeyKind.of(explicit))
        assertFalse(KeyKind.of(explicit).isP256)

        // Unreadable: unknown, never an exception.
        assertEquals("unknown", KeyKind.of(byteArrayOf(1, 2, 3)).algorithm)
        assertFalse(KeyKind.of(byteArrayOf(1, 2, 3)).isP256)
    }

    @Test
    fun `a publicly trusted chain with a P-256 CA warns, and names the issuer backup`() {
        val chain = Chain()
        serve(chain) { url ->
            val result = service(anchors = listOf(chain.root)).fetchFromUrl(url)
            assertTrue(result.publiclyTrusted)
            assertEquals(listOf(KeyWarnings.P256_CA, KeyWarnings.ISSUER_BACKUP_P256), result.keyWarnings)
            assertEquals(listOf(chain.inter.subjectX500Principal.name), result.p256Cas, "only what was served: the root is not")
            assertEquals("P-256", result.certInfo.publicKeyCurve)
            assertEquals(256, result.certInfo.publicKeyBits)

            // The site's own second key as the backup: the chain is still affected, the backup is not.
            val own = TestPki.pin(TestPki.ca("CN=The Site's Second Key").cert)
            val withOwn = service(anchors = listOf(chain.root)).fetchFromUrl(url, backupPin = own)
            assertEquals(listOf(KeyWarnings.P256_CA), withOwn.keyWarnings)
        }
    }

    @Test
    fun `a private CA gets no dated warning, and a P-384 CA none at all`() {
        val chain = Chain()
        serve(chain) { url ->
            val result = service().fetchFromUrl(url)
            assertFalse(result.publiclyTrusted)
            assertEquals(emptyList(), result.keyWarnings, "Chrome's decision says nothing about private CAs")
            assertEquals(emptyList(), result.p256Cas)
        }
        val p384 = Chain(caCurve = "secp384r1")
        serve(p384) { url ->
            val result = service(anchors = listOf(p384.root)).fetchFromUrl(url)
            assertTrue(result.publiclyTrusted)
            assertEquals(emptyList(), result.keyWarnings, "a P-256 leaf under a P-384 CA is not what Chrome distrusts")
        }
    }

    @Test
    fun `the approval card and the audit log carry the warnings, the save is not refused`() {
        val chain = Chain()
        serve(chain) { url ->
            GovernanceHarness(dir, publicTrustAnchors = listOf(chain.root)).use { h ->
                val pending = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"$url","trustIssuer":true}""")
                assertEquals(202, pending.status, pending.body)
                val card = h.detail(pending.changeRequestId)["certificate"]!!.jsonObject
                assertEquals(listOf(KeyWarnings.P256_CA, KeyWarnings.ISSUER_BACKUP_P256), card["keyWarnings"]!!.jsonArray.map { it.jsonPrimitive.content })
                assertEquals(listOf(chain.inter.subjectX500Principal.name), card["p256Cas"]!!.jsonArray.map { it.jsonPrimitive.content })
            }
            GovernanceHarness(File(dir, "one").also { it.mkdirs() }, required = 1, publicTrustAnchors = listOf(chain.root)).use { h ->
                val added = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"$url","trustIssuer":true}""")
                assertEquals(200, added.status, added.body)
                assertEquals(listOf(KeyWarnings.P256_CA, KeyWarnings.ISSUER_BACKUP_P256), added.json["keyWarnings"]!!.jsonArray.map { it.jsonPrimitive.content })
                assertEquals(listOf(TestPki.pin(chain.leaf), TestPki.pin(chain.inter)), h.pinsOf("127.0.0.1"))
                val entry = h.auditStore.page(50, 0).first { it.action == "pins_key_warning" }
                assertEquals("127.0.0.1", entry.target)
                assertTrue(entry.detail.contains(KeyWarnings.ISSUER_BACKUP_P256), entry.detail)
            }
        }
    }

    @Test
    fun `a host without warnings gets no audit row of its own and no warning fields`() {
        val chain = Chain()
        serve(chain) { url ->
            GovernanceHarness(dir, required = 1).use { h ->
                val added = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"$url","trustIssuer":true}""")
                assertEquals(200, added.status, added.body)
                assertTrue(added.json["keyWarnings"] == null || added.json["keyWarnings"] is kotlinx.serialization.json.JsonNull, added.body)
                assertFalse("pins_key_warning" in h.actions())
            }
        }
    }

    @Test
    fun `the Config API's own pins get the bootstrap wording`() {
        assertEquals(listOf(KeyWarnings.P256_CA, KeyWarnings.BOOTSTRAP_ISSUER_BACKUP_P256),
            KeyWarnings.forBootstrap(listOf(KeyWarnings.P256_CA, KeyWarnings.ISSUER_BACKUP_P256)))
        assertNull(KeyWarnings.forBootstrap(null))

        val chain = Chain()
        serve(chain) { url ->
            GovernanceHarness(dir, required = 1, publicTrustAnchors = listOf(chain.root)).use { h ->
                val fetched = h.call("POST", "/api/v1/server-tls-pins/fetch-from-url", ALICE, """{"url":"$url","trustIssuer":true}""")
                assertEquals(200, fetched.status, fetched.body)
                assertEquals(listOf(KeyWarnings.P256_CA, KeyWarnings.BOOTSTRAP_ISSUER_BACKUP_P256),
                    fetched.json["keyWarnings"]!!.jsonArray.map { it.jsonPrimitive.content })
                val entry = h.auditStore.page(50, 0).first { it.action == "bootstrap_pins_changed" }
                assertTrue(entry.detail.contains(KeyWarnings.BOOTSTRAP_ISSUER_BACKUP_P256), entry.detail)
            }
        }
    }

    @Test
    fun `a plan stored before the warnings decodes and shows none`() {
        val old = """{"source":"fetched","hostname":"api.example.com","pins":["${"A".repeat(43)}=","${"B".repeat(43)}="],
            "subject":"CN=api","issuer":"CN=ca","notBefore":"2026-01-01T00:00:00Z","notAfter":"2027-01-01T00:00:00Z",
            "fingerprint":"AB","backupFromIssuer":true,"publiclyTrusted":true}"""
        val plan = com.example.pinvault.server.service.CertPlan.decode(old.toByteArray())
        assertNull(plan.keyWarnings)
        assertFalse("keyWarnings" in plan.publicJson())
    }
}
