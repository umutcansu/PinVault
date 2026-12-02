package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.security.KeyPair
import java.security.cert.X509Certificate
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Fetch refusals: the operator chooses the backup explicitly — a second key
 * of the site (`backupPin`) XOR the issuing CA (`trustIssuer: true`) — and
 * the save may name the leaf it expects (`expectedLeafPin`, else 409
 * `served_changed`).
 */
class AddHostChoiceTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-add-host-choice-").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    /** root → intermediate → leaf. */
    private class Chain(leafName: String = "CN=site") {
        val root = TestPki.ca("CN=Choice Root")
        val interKeys: KeyPair = TestPki.keys()
        val inter: X509Certificate = TestPki.build("CN=Choice Intermediate", interKeys.public, root.cert.subjectX500Principal.name, root.keys.private, ca = true)
        val leafKeys: KeyPair = TestPki.keys()
        val leaf: X509Certificate = TestPki.build(leafName, leafKeys.public, inter.subjectX500Principal.name, interKeys.private)
        val served get() = arrayOf(leaf, inter, root.cert)
    }

    private fun JsonObject.str(name: String): String? = this[name]?.jsonPrimitive?.content

    private fun site(chain: Chain, block: (TestPki.SwitchableTlsServer) -> Unit) =
        TestPki.SwitchableTlsServer().use { site -> site.serve(chain.leafKeys.private, chain.served); block(site) }

    @Test
    fun `trustIssuer pins the leaf and the issuer, and the default without either stays the issuer`() {
        val chain = Chain()
        site(chain) { site ->
            GovernanceHarness(dir, required = 1).use { h ->
                val added = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE,
                    """{"url":"${site.url}","trustIssuer":true,"expectedLeafPin":"${TestPki.pin(chain.leaf)}"}""")
                assertEquals(200, added.status, added.body)
                assertEquals(listOf(TestPki.pin(chain.leaf), TestPki.pin(chain.inter)), h.pinsOf("127.0.0.1"))
            }
            GovernanceHarness(File(dir, "second").also { it.mkdirs() }, required = 1).use { h ->
                assertEquals(200, h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"${site.url}"}""").status)
                assertEquals(listOf(TestPki.pin(chain.leaf), TestPki.pin(chain.inter)), h.pinsOf("127.0.0.1"), "API default: the issuer")
            }
        }
    }

    @Test
    fun `a backup pin that is the CA's or the leaf's is refused, and nothing is saved`() {
        val chain = Chain()
        site(chain) { site ->
            GovernanceHarness(dir, required = 1).use { h ->
                for (ca in listOf(chain.inter, chain.root.cert)) {
                    val refused = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"${site.url}","backupPin":"${TestPki.pin(ca)}"}""")
                    assertEquals(422, refused.status, refused.body)
                    assertEquals("backup_is_ca", refused.json.str("reason"))
                    assertEquals(ca.subjectX500Principal.name, refused.json.str("caSubject"))
                    assertTrue(refused.json.str("error")!!.contains(ca.subjectX500Principal.name), refused.body)
                }
                val leaf = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"${site.url}","backupPin":"${TestPki.pin(chain.leaf)}"}""")
                assertEquals(422, leaf.status, leaf.body)
                assertEquals("backup_is_leaf", leaf.json.str("reason"))
                assertNull(h.pinsOf("127.0.0.1"))
            }
        }
    }

    @Test
    fun `backupPin with trustIssuer, trustIssuer false alone, and a non-boolean trustIssuer are refused before any connection`() {
        val own = TestPki.pin(TestPki.ca("CN=Own").cert)
        TestPki.SwitchableTlsServer().use { site ->
            GovernanceHarness(dir, required = 1).use { h ->
                val both = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"${site.url}","backupPin":"$own","trustIssuer":true}""")
                assertEquals(400, both.status, both.body)
                assertEquals("backup_and_issuer", both.json.str("reason"))
                val none = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"${site.url}","trustIssuer":false}""")
                assertEquals(400, none.status, none.body)
                assertEquals("backup_required", none.json.str("reason"))
                val text = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, """{"url":"${site.url}","trustIssuer":"true"}""")
                assertEquals(400, text.status, text.body)
                assertEquals("invalid_field", text.json.str("reason"))
                assertEquals(0, site.handshakes.get(), "nothing was read from the site")
            }
        }
    }

    @Test
    fun `a backupPin or expectedLeafPin that is not a non-empty string is refused, never read as not given`() {
        val chain = Chain()
        site(chain) { site ->
            GovernanceHarness(dir, required = 1).use { h ->
                // Read as "no pin given", each of these would have stored the CA's pin unasked
                // or switched the served_changed check off.
                for (field in listOf(
                    "\"backupPin\":\"\"", "\"backupPin\":\"   \"", "\"backupPin\":123", "\"backupPin\":[\"x\"]", "\"backupPin\":{}",
                    "\"expectedLeafPin\":[\"x\"]", "\"expectedLeafPin\":7", "\"expectedLeafPin\":\"\""
                )) {
                    val refused = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE, "{\"url\":\"${site.url}\",$field}")
                    assertEquals(400, refused.status, "$field: ${refused.body}")
                    assertEquals("invalid_field", refused.json.str("reason"), field)
                }
                assertEquals(0, site.handshakes.get(), "nothing was read from the site")
                assertNull(h.pinsOf("127.0.0.1"))
                // null is "not given", as for trustIssuer.
                val added = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE,
                    "{\"url\":\"${site.url}\",\"backupPin\":null,\"expectedLeafPin\":null,\"trustIssuer\":true}")
                assertEquals(200, added.status, added.body)
            }
        }
    }

    @Test
    fun `a site that serves another certificate than the one expected is refused with served_changed, add and re-pin alike`() {
        val chain = Chain()
        val next = Chain(leafName = "CN=site-renewed")
        site(chain) { site ->
            GovernanceHarness(dir, required = 1).use { h ->
                val previewed = TestPki.pin(chain.leaf)
                site.serve(next.leafKeys.private, next.served)
                val refused = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE,
                    """{"url":"${site.url}","trustIssuer":true,"expectedLeafPin":"$previewed"}""")
                assertEquals(409, refused.status, refused.body)
                assertEquals("served_changed", refused.json.str("reason"))
                assertEquals(previewed, refused.json.str("expectedLeafPin"))
                assertEquals(TestPki.pin(next.leaf), refused.json.str("servedLeafPin"))
                assertNull(h.pinsOf("127.0.0.1"))

                // Saved with the leaf served now.
                val again = TestPki.pin(next.leaf)
                val added = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE,
                    """{"url":"${site.url}","trustIssuer":true,"expectedLeafPin":"$again"}""")
                assertEquals(200, added.status, added.body)

                // The same rule when an existing host is pinned again from its URL.
                site.serve(chain.leafKeys.private, chain.served)
                val repin = h.call("POST", "/api/v1/hosts/127.0.0.1/fetch-cert-url", ALICE,
                    """{"url":"${site.url}","trustIssuer":true,"expectedLeafPin":"$again"}""")
                assertEquals(409, repin.status, repin.body)
                assertEquals("served_changed", repin.json.str("reason"))
                assertEquals(listOf(TestPki.pin(next.leaf), TestPki.pin(next.inter)), h.pinsOf("127.0.0.1"), "unchanged")
            }
        }
    }

    @Test
    fun `with approvals on a stale preview is refused when requested, not after an approval`() {
        val chain = Chain()
        site(chain) { site ->
            GovernanceHarness(dir).use { h ->
                val refused = h.call("POST", "/api/v1/hosts/fetch-from-url", ALICE,
                    """{"url":"${site.url}","trustIssuer":true,"expectedLeafPin":"${TestPki.pin(chain.inter)}"}""")
                assertEquals(409, refused.status, refused.body)
                assertEquals("served_changed", refused.json.str("reason"))
                assertTrue(h.changeRequests.list(null).isEmpty(), "no request was stored")
            }
        }
    }
}
