package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import com.example.pinvault.server.service.CertPlan
import com.example.pinvault.server.service.CertificateService
import com.example.pinvault.server.service.EgressFilter
import com.example.pinvault.server.service.FetchChoiceRefused
import com.example.pinvault.server.service.IssuerNotPinnableException
import com.example.pinvault.server.service.PinChain
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.security.KeyPair
import java.security.cert.X509Certificate
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * "Add host from URL" checks the served chain: an issuer pin devices would
 * never honour (the library's `ChainPinMatcher`) is refused, only that one
 * issuer is ever pinned, and public trust / host name are reported but never
 * refuse a fetch.
 */
class FetchChainCheckTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-fetch-chain-").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun service(anchors: List<X509Certificate>? = null) = CertificateService(
        File(dir, "certs").also { it.mkdirs() }, egress = EgressFilter(allowPrivate = true),
        publicTrustAnchors = anchors?.let { list ->
            java.security.KeyStore.getInstance("PKCS12").apply {
                load(null, null)
                list.forEachIndexed { i, c -> setCertificateEntry("anchor$i", c) }
            }
        }
    )

    /** root → intermediate → leaf for 127.0.0.1 (or [san]). */
    private class Chain(san: String = "127.0.0.1") {
        val root = TestPki.ca("CN=Test Root")
        val interKeys = TestPki.keys()
        val inter = TestPki.build("CN=Test Intermediate", interKeys.public, root.cert.subjectX500Principal.name, root.keys.private, ca = true)
        val leafKeys = TestPki.keys()
        val leaf = issued(leafKeys, "CN=site", inter.subjectX500Principal.name, interKeys, san)
    }

    private fun serve(key: KeyPair, vararg chain: X509Certificate, block: (String) -> Unit) =
        TestPki.SwitchableTlsServer().use { site -> site.serve(key.private, arrayOf(*chain)); block(site.url) }

    @Test
    fun `an issuer that did not sign the leaf is refused, also at the route`() {
        val chain = Chain()
        // Same name as the real issuer (a keystore refuses a chain whose names do not link), another key.
        val stranger = TestPki.ca("CN=Test Intermediate")
        serve(chain.leafKeys, chain.leaf, stranger.cert) { url ->
            val e = assertFailsWith<IssuerNotPinnableException> { service().fetchFromUrl(url) }
            assertTrue(e.message!!.contains("does not chain"), e.message)
            // With the site's own second pin nothing above the leaf is looked at.
            val own = TestPki.pin(TestPki.ca("CN=Site backup").cert)
            assertEquals(listOf(TestPki.pin(chain.leaf), own), service().fetchFromUrl(url, own).sha256Pins)

            GovernanceHarness(dir, required = 1).use { h ->
                val refused = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"$url"}""")
                assertEquals(422, refused.status, refused.body)
                assertEquals("issuer_not_pinnable", refused.json["reason"]!!.jsonPrimitive.content)
                assertNull(h.pinsOf("127.0.0.1"), "no host was added")
            }
        }
    }

    @Test
    fun `an issuer that is not a CA is refused`() {
        val signerKeys = TestPki.keys()
        val notCa = TestPki.build("CN=Not a CA", signerKeys.public, "CN=Not a CA", signerKeys.private, ca = false, keyCertSign = true)
        val leafKeys = TestPki.keys()
        val leaf = issued(leafKeys, "CN=site", notCa.subjectX500Principal.name, signerKeys, "127.0.0.1")
        serve(leafKeys, leaf, notCa) { url ->
            val e = assertFailsWith<IssuerNotPinnableException> { service().fetchFromUrl(url) }
            assertTrue(e.message!!.contains("not a CA"), e.message)
        }
    }

    @Test
    fun `only the issuer is pinned however long the chain is, and a pinChain field changes nothing`() {
        val chain = Chain()
        serve(chain.leafKeys, chain.leaf, chain.inter, chain.root.cert) { url ->
            val expected = listOf(TestPki.pin(chain.leaf), TestPki.pin(chain.inter))
            assertEquals(expected, service().fetchFromUrl(url).sha256Pins)
            GovernanceHarness(dir, required = 1).use { h ->
                // An option that pinned the whole chain was tried and dropped: every CA pin widens what devices accept.
                val added = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"$url","pinChain":true}""")
                assertEquals(200, added.status, added.body)
                assertEquals(expected, h.pinsOf("127.0.0.1"))
                assertEquals(expected, added.json["sha256Pins"]!!.jsonArray.map { it.jsonPrimitive.content })
                assertFalse(added.json["publiclyTrusted"]!!.jsonPrimitive.boolean)
                assertTrue(added.json["hostnameMatches"]!!.jsonPrimitive.boolean)
            }
        }
    }

    @Test
    fun `a backup pin that is a trusted root the site does not serve is refused as a CA's`() {
        val chain = Chain()
        val own = TestPki.pin(TestPki.ca("CN=The Site's Second Key").cert)
        // The usual chain on the wire: leaf and intermediate, the root left out.
        serve(chain.leafKeys, chain.leaf, chain.inter) { url ->
            val refused = assertFailsWith<FetchChoiceRefused> {
                service(anchors = listOf(chain.root.cert)).fetchFromUrl(url, backupPin = TestPki.pin(chain.root.cert))
            }
            assertEquals(422, refused.status)
            assertEquals("backup_is_ca", refused.reason)
            assertEquals(chain.root.cert.subjectX500Principal.name, refused.extra["caSubject"])
            // A key that is nobody's CA here is the operator's word, as before.
            assertEquals(listOf(TestPki.pin(chain.leaf), own),
                service(anchors = listOf(chain.root.cert)).fetchFromUrl(url, backupPin = own).sha256Pins)
        }
    }

    @Test
    fun `the approval card shows public trust and host name`() {
        val chain = Chain()
        serve(chain.leafKeys, chain.leaf, chain.inter, chain.root.cert) { url ->
            GovernanceHarness(dir).use { h ->
                val pending = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"$url"}""")
                assertEquals(202, pending.status, pending.body)
                val card = h.detail(pending.changeRequestId)["certificate"]!!.jsonObject
                assertEquals(2, card["pins"]!!.jsonArray.size)
                assertTrue(card["backupFromIssuer"]!!.jsonPrimitive.boolean)
                assertFalse(card["publiclyTrusted"]!!.jsonPrimitive.boolean)
                assertTrue(card["hostnameMatches"]!!.jsonPrimitive.boolean)
            }
        }
    }

    @Test
    fun `the name asked of the certificate is the host being pinned, not the address read`() {
        val named = Chain(san = "api.example.com")
        serve(named.leafKeys, named.leaf, named.inter) { url ->
            // Read from an address (127.0.0.1), pinned as api.example.com: devices will ask for that name.
            assertFalse(service().fetchFromUrl(url).hostnameMatches)
            assertTrue(service().fetchFromUrl(url, pinnedHost = "api.example.com").hostnameMatches)
            assertTrue(service().fetchFromUrl(url, pinnedHost = "api.example.com:8443").hostnameMatches, "a port is not part of the name")
            assertTrue(service().planFetched(url, "api.example.com", pinnedHost = "api.example.com").publicJson()["hostnameMatches"]!!.jsonPrimitive.boolean)
            assertFalse(service().fetchFromUrl(url, pinnedHost = "other.example.com").hostnameMatches)
            // A pattern cannot be asked of a certificate: the address read stands in.
            assertFalse(service().fetchFromUrl(url, pinnedHost = "*.example.com").hostnameMatches)
        }
    }

    @Test
    fun `an expired certificate is refused as expired, not as a broken chain`() {
        val chain = Chain()
        val expired = issued(chain.leafKeys, "CN=site", chain.inter.subjectX500Principal.name, chain.interKeys, "127.0.0.1", validForMs = -60_000)
        serve(chain.leafKeys, expired, chain.inter) { url ->
            val e = assertFailsWith<IssuerNotPinnableException> { service().fetchFromUrl(url) }
            assertTrue(e.message!!.contains("expired"), e.message)
        }
    }

    @Test
    fun `the live check counts an issuer pin only where devices would`() {
        val chain = Chain()
        val good = listOf(chain.leaf, chain.inter, chain.root.cert)
        assertTrue(PinChain.satisfies(good, setOf(TestPki.pin(chain.inter))))
        assertTrue(PinChain.satisfies(good, setOf(TestPki.pin(chain.root.cert))))
        // Signed by a certificate that is not a CA: PKIX alone would take it as the anchor.
        val signerKeys = TestPki.keys()
        val notCa = TestPki.build("CN=Not a CA", signerKeys.public, "CN=Not a CA", signerKeys.private, ca = false, keyCertSign = true)
        val leaf = issued(TestPki.keys(), "CN=site", notCa.subjectX500Principal.name, signerKeys, "127.0.0.1")
        assertFalse(PinChain.satisfies(listOf(leaf, notCa), setOf(TestPki.pin(notCa))))
        assertTrue(PinChain.satisfies(listOf(leaf, notCa), setOf(TestPki.pin(leaf))), "the leaf's own pin always counts")
    }

    @Test
    fun `public trust and host name are reported, never refused`() {
        val chain = Chain()
        serve(chain.leafKeys, chain.leaf, chain.inter) { url ->
            val trusted = service(anchors = listOf(chain.root.cert)).fetchFromUrl(url)
            assertTrue(trusted.publiclyTrusted, "the chain reaches an injected anchor")
            assertTrue(trusted.hostnameMatches)
            assertFalse(service().fetchFromUrl(url).publiclyTrusted, "a private root is not in the JVM's trust store")
        }
        val other = Chain(san = "other.example.com")
        serve(other.leafKeys, other.leaf, other.inter) { url ->
            val result = service().fetchFromUrl(url)
            assertFalse(result.hostnameMatches, "issued for another name")
            assertFalse(result.publiclyTrusted)
            assertEquals(listOf(TestPki.pin(other.leaf), TestPki.pin(other.inter)), result.sha256Pins, "the fetch still succeeds")
            val shown = service().planFetched(url).publicJson()
            assertFalse(shown["publiclyTrusted"]!!.jsonPrimitive.boolean)
            assertFalse(shown["hostnameMatches"]!!.jsonPrimitive.boolean)
        }
    }

    @Test
    fun `a plan stored before the new fields decodes and shows none of them`() {
        val old = """{"source":"fetched","hostname":"api.example.com","pins":["${"A".repeat(43)}=","${"B".repeat(43)}="],
            "subject":"CN=api","issuer":"CN=ca","notBefore":"2026-01-01T00:00:00Z","notAfter":"2027-01-01T00:00:00Z",
            "fingerprint":"AB","fetchedFrom":"api.example.com (1.2.3.4:443)","backupFromIssuer":true}"""
        val plan = CertPlan.decode(old.toByteArray())
        assertNull(plan.publiclyTrusted)
        assertNull(plan.hostnameMatches)
        val shown = plan.publicJson()
        assertTrue(shown["backupFromIssuer"]!!.jsonPrimitive.boolean)
        assertFalse("publiclyTrusted" in shown || "hostnameMatches" in shown, shown.toString())
    }

    private companion object {
        /** An end-entity certificate with a subjectAltName (IP literal or DNS name). */
        fun issued(keys: KeyPair, subject: String, issuer: String, signer: KeyPair, san: String, validForMs: Long = 86_400_000): X509Certificate {
            val builder = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
                org.bouncycastle.asn1.x500.X500Name(issuer), java.math.BigInteger.valueOf(System.nanoTime()),
                java.util.Date(System.currentTimeMillis() - 120_000), java.util.Date(System.currentTimeMillis() + validForMs),
                org.bouncycastle.asn1.x500.X500Name(subject), keys.public
            )
            builder.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, org.bouncycastle.asn1.x509.BasicConstraints(false))
            val type = if (san.first().isDigit()) org.bouncycastle.asn1.x509.GeneralName.iPAddress else org.bouncycastle.asn1.x509.GeneralName.dNSName
            builder.addExtension(org.bouncycastle.asn1.x509.Extension.subjectAlternativeName, false,
                org.bouncycastle.asn1.x509.GeneralNames(org.bouncycastle.asn1.x509.GeneralName(type, san)))
            val holder = builder.build(org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(signer.private))
            return org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(holder)
        }
    }
}
