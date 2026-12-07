package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import com.example.pinvault.server.model.HostPin
import com.example.pinvault.server.model.PinConfig
import com.example.pinvault.server.service.ChainScanner
import com.example.pinvault.server.service.EgressFilter
import com.example.pinvault.server.service.KeyWarnings
import com.example.pinvault.server.service.LiveCertificateGate
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * "Check every pinned host now": each target probed once, by the device's
 * rule, on the scan's own threads, one scan at a time; a host that does not
 * answer is never "not matching"; the result names which kind of pin carries
 * a host and counts the stored pins it does not serve without judging them.
 */
class ChainScanTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-chain-scan-").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    /** A CA and a leaf it signed, served as [leaf, ca]. */
    private class Site {
        val ca = TestPki.ca("CN=Example Test CA")
        private val issued = TestPki.leaf(ca)
        val leaf: X509Certificate = issued.second
        val chain = listOf(leaf, ca.cert)
        val leafPin = TestPki.pin(leaf)
        val caPin = TestPki.pin(ca.cert)
    }

    private val ownBackup = TestPki.pin(TestPki.ca("CN=The Site's Second Key").cert)

    /** A gate whose probe answers from [served] (host:port → chain); anything else does not answer. */
    private fun gate(
        served: Map<String, List<X509Certificate>>,
        calls: MutableList<String> = Collections.synchronizedList(mutableListOf()),
        hostMap: Map<String, String> = emptyMap(),
        egress: EgressFilter? = null,
        delay: (String) -> Long = { 0 }
    ) = LiveCertificateGate(LiveCertificateGate.Mode.OFF, hostMap = hostMap, timeoutMs = 2_000, egress = egress) { host, port, sni, _ ->
        calls += "$host:$port|$sni"
        Thread.sleep(delay(host))
        served["$host:$port"] ?: throw java.net.ConnectException("Connection refused")
    }

    private fun scanner(gate: LiveCertificateGate, public: Boolean = false, budgetMs: Long = 20_000, cooldownMs: Long = 0,
                        readUrl: (String) -> List<X509Certificate> = { error("no bootstrap here") }) =
        ChainScanner(gate, publiclyTrusted = { public }, readUrl = readUrl, budgetMs = budgetMs, cooldownMs = cooldownMs)

    private fun config(vararg pins: HostPin) = PinConfig(pins = pins.toList())

    @Test
    fun `hosts are classified by the device's rule, and what did not answer is never not_matching`() {
        val a = Site(); val b = Site(); val c = Site()
        val result = scanner(gate(mapOf(
            "leaf.example.com:443" to a.chain, "issuer.example.com:443" to b.chain, "wrong.example.com:443" to c.chain
        ))).scan(mapOf("default-tls" to config(
            HostPin("leaf.example.com", listOf(a.leafPin, ownBackup)),
            HostPin("issuer.example.com", listOf(TestPki.pin(TestPki.ca("CN=old leaf").cert), b.caPin)),
            HostPin("wrong.example.com", listOf(TestPki.pin(TestPki.ca("CN=x").cert), TestPki.pin(TestPki.ca("CN=y").cert))),
            HostPin("down.example.com", listOf(a.leafPin, a.caPin)),
            HostPin("*.wild.example.com", listOf(a.leafPin, a.caPin))
        )))
        val byHost = result.hosts.associateBy { it.hostname }
        byHost.getValue("leaf.example.com").let {
            assertEquals(ChainScanner.STATE_MATCHED, it.state)
            assertEquals("leaf", it.matchedBy)
            assertEquals(1, it.pinsNotServed, "the site's own backup key is never served: counted, not judged")
            assertEquals(listOf("EC P-256", "EC P-256"), it.chainKeys)
        }
        byHost.getValue("issuer.example.com").let {
            assertEquals(ChainScanner.STATE_MATCHED, it.state)
            assertEquals("issuer", it.matchedBy)
            assertEquals(1, it.pinsNotServed)
        }
        assertEquals(ChainScanner.STATE_NOT_MATCHING, byHost.getValue("wrong.example.com").state)
        assertNull(byHost.getValue("wrong.example.com").matchedBy)
        assertEquals(ChainScanner.STATE_UNREACHABLE, byHost.getValue("down.example.com").state)
        assertTrue(byHost.getValue("down.example.com").error!!.contains("refused"))
        assertEquals(ChainScanner.STATE_WILDCARD, byHost.getValue("*.wild.example.com").state)
        assertEquals(ChainScanner.Summary(hosts = 5, matched = 2, notMatching = 1, notChecked = 2, p256Ca = 0, issuerBackupP256 = 0), result.summary)
        assertTrue(result.complete)
    }

    @Test
    fun `a target refused by the egress filter is its own state`() {
        val site = Site()
        val result = scanner(gate(mapOf("10.0.0.5:443" to site.chain), egress = EgressFilter(allowPrivate = false)))
            .scan(mapOf("default-tls" to config(HostPin("10.0.0.5", listOf(site.leafPin, site.caPin)))))
        assertEquals(ChainScanner.STATE_REFUSED, result.hosts.single().state)
        assertEquals(0, result.summary.notMatching)
    }

    @Test
    fun `a name that does not resolve is unreachable, not refused`() {
        val site = Site()
        val result = scanner(gate(emptyMap(), egress = EgressFilter(allowPrivate = true)))
            .scan(mapOf("default-tls" to config(HostPin("nothing-here.invalid", listOf(site.leafPin, site.caPin)))))
        assertEquals(ChainScanner.STATE_UNREACHABLE, result.hosts.single().state)
        assertTrue(result.hosts.single().error!!.contains("does not resolve"))
    }

    @Test
    fun `each target is probed once, but another SNI on the same target is another probe`() {
        val site = Site()
        val calls = Collections.synchronizedList(mutableListOf<String>())
        val g = gate(mapOf("api.example.com:443" to site.chain, "edge.example.net:443" to site.chain), calls,
            hostMap = mapOf("a.example.com" to "edge.example.net:443", "b.example.com" to "edge.example.net:443"))
        val pins = listOf(site.leafPin, site.caPin)
        val result = scanner(g).scan(mapOf(
            "default-tls" to config(HostPin("api.example.com", pins), HostPin("a.example.com", pins), HostPin("b.example.com", pins)),
            "staging" to config(HostPin("api.example.com", pins))
        ))
        assertEquals(4, result.hosts.size)
        assertTrue(result.hosts.all { it.state == ChainScanner.STATE_MATCHED }, result.hosts.toString())
        assertEquals(1, calls.count { it.startsWith("api.example.com:443") }, "the same host in two Config APIs: one probe")
        assertEquals(setOf("edge.example.net:443|a.example.com", "edge.example.net:443|b.example.com"),
            calls.filter { it.startsWith("edge.") }.toSet(), "one target, two names asked for: two probes")
    }

    @Test
    fun `the round stops at its budget and says so`() {
        val site = Site()
        val g = gate(mapOf("slow.example.com:443" to site.chain, "fast.example.com:443" to site.chain), delay = { if (it.startsWith("slow")) 1_500 else 0 })
        val started = System.nanoTime()
        val result = scanner(g, budgetMs = 400).scan(mapOf("default-tls" to config(
            HostPin("slow.example.com", listOf(site.leafPin, site.caPin)), HostPin("fast.example.com", listOf(site.leafPin, site.caPin))
        )))
        assertTrue(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - started) < 1_400, "the scan did not wait for the slow host")
        assertFalse(result.complete)
        val byHost = result.hosts.associateBy { it.hostname }
        assertEquals(ChainScanner.STATE_NOT_SCANNED, byHost.getValue("slow.example.com").state)
        assertEquals(ChainScanner.STATE_MATCHED, byHost.getValue("fast.example.com").state)
    }

    @Test
    fun `one scan at a time, and a cool-down after it`() {
        val site = Site()
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val g = LiveCertificateGate(LiveCertificateGate.Mode.OFF, timeoutMs = 5_000) { _, _, _, _ ->
            entered.countDown(); release.await(5, TimeUnit.SECONDS); site.chain
        }
        val s = scanner(g, cooldownMs = 60_000)
        val configs = mapOf("default-tls" to config(HostPin("api.example.com", listOf(site.leafPin, site.caPin))))
        val first = thread { s.scan(configs) }
        assertTrue(entered.await(5, TimeUnit.SECONDS))
        assertEquals("scan_running", assertFailsWith<ChainScanner.Busy> { s.scan(configs) }.reason)
        release.countDown(); first.join(5_000)
        val cooling = assertFailsWith<ChainScanner.Busy> { s.scan(configs) }
        assertEquals("scan_cooldown", cooling.reason)
        assertTrue(cooling.retryAfterSeconds in 1..60)
    }

    @Test
    fun `dated warnings only for a public chain, and the backup is named when it is that CA's`() {
        val site = Site()
        val g = gate(mapOf("api.example.com:443" to site.chain, "own.example.com:443" to site.chain))
        val configs = mapOf("default-tls" to config(
            HostPin("api.example.com", listOf(site.leafPin, site.caPin)),
            HostPin("own.example.com", listOf(site.leafPin, ownBackup))
        ))
        val public = scanner(g, public = true).scan(configs).hosts.associateBy { it.hostname }
        assertEquals(listOf(KeyWarnings.P256_CA, KeyWarnings.ISSUER_BACKUP_P256), public.getValue("api.example.com").keyWarnings)
        assertEquals(listOf(KeyWarnings.P256_CA), public.getValue("own.example.com").keyWarnings)
        assertTrue(public.getValue("api.example.com").publiclyTrusted!!)
        val private = scanner(g, public = false).scan(configs).hosts
        assertTrue(private.all { it.keyWarnings.isEmpty() }, "Chrome's decision does not concern private CAs")
    }

    @Test
    fun `the Config API's own pins are checked at the address given, with the bootstrap wording`() {
        val site = Site()
        val result = scanner(gate(emptyMap()), public = true, readUrl = { url -> assertEquals("https://config.example.com", url); site.chain })
            .scan(emptyMap(), "https://config.example.com", listOf(site.leafPin, site.caPin))
        val b = result.bootstrap!!
        assertEquals(ChainScanner.BOOTSTRAP, b.hostname)
        assertEquals(ChainScanner.STATE_MATCHED, b.state)
        assertEquals(listOf(KeyWarnings.P256_CA, KeyWarnings.BOOTSTRAP_ISSUER_BACKUP_P256), b.keyWarnings)
        assertEquals(1, result.summary.issuerBackupP256)
    }

    @Test
    fun `the last result goes stale when a scanned scope's pins change`() {
        val site = Site()
        val s = scanner(gate(mapOf("api.example.com:443" to site.chain)))
        val before = mapOf("default-tls" to config(HostPin("api.example.com", listOf(site.leafPin, site.caPin))))
        assertNull(s.lastFor(before))
        s.scan(before)
        assertFalse(s.lastFor(before)!!.second)
        val after = mapOf("default-tls" to config(HostPin("api.example.com", listOf(site.leafPin, ownBackup))))
        assertTrue(s.lastFor(after)!!.second)
    }

    @Test
    fun `a scan of one Config API carries its id and is not stale because another one has pins`() {
        val site = Site()
        val s = scanner(gate(mapOf("api.example.com:443" to site.chain)))
        val pinned = config(HostPin("api.example.com", listOf(site.leafPin, site.caPin)))
        val all = mapOf("default-tls" to pinned, "other" to pinned)

        val one = s.scan(all.filterKeys { it == "default-tls" }, only = "default-tls")
        assertEquals("default-tls", one.configApiId)
        assertFalse(s.lastFor(all)!!.second, "the other Config API was not scanned: its pins say nothing about this result")
        assertFalse(s.lastFor(all + ("other" to config(HostPin("api.example.com", listOf(site.leafPin, ownBackup)))))!!.second)
        assertTrue(s.lastFor(all + ("default-tls" to config(HostPin("api.example.com", listOf(site.leafPin, ownBackup)))))!!.second)

        // A scan of everything still goes stale when another Config API gets pins.
        val everything = s.scan(mapOf("default-tls" to pinned))
        assertNull(everything.configApiId)
        assertTrue(s.lastFor(all)!!.second)
    }

    @Test
    fun `a probe still running when the round's time runs out is cancelled`() {
        val site = Site()
        val started = java.util.concurrent.CountDownLatch(1)
        val interrupted = java.util.concurrent.CountDownLatch(1)
        val slow = LiveCertificateGate(LiveCertificateGate.Mode.OFF, timeoutMs = 10_000) { _, _, _, _ ->
            started.countDown()
            try {
                Thread.sleep(30_000)
            } catch (e: InterruptedException) {
                interrupted.countDown()
                throw e
            }
            site.chain
        }
        val result = scanner(slow, budgetMs = 300).scan(mapOf("default-tls" to config(HostPin("slow.example.com", listOf(site.leafPin, site.caPin)))))
        assertFalse(result.complete)
        assertEquals(ChainScanner.STATE_NOT_SCANNED, result.hosts.single().state)
        assertTrue(started.await(2, java.util.concurrent.TimeUnit.SECONDS))
        assertTrue(interrupted.await(2, java.util.concurrent.TimeUnit.SECONDS), "the probe outlived the round that started it")
    }

    @Test
    fun `an entry that cannot be probed gets the gate's reason, wildcard or bad name`() {
        val site = Site()
        val pins = listOf(site.leafPin, site.caPin)
        val gate = gate(emptyMap(), hostMap = mapOf("*.mapped.example.com" to "*.other.example.com"))
        val result = scanner(gate).scan(mapOf("default-tls" to config(
            HostPin("*.wild.example.com", pins), HostPin("*.mapped.example.com", pins), HostPin("bad name", pins)
        )))
        val byHost = result.hosts.associateBy { it.hostname }
        for (name in listOf("*.wild.example.com", "*.mapped.example.com")) {
            assertEquals(ChainScanner.STATE_WILDCARD, byHost.getValue(name).state, name)
            assertEquals(LiveCertificateGate.WILDCARD_ERROR, byHost.getValue(name).error, name)
        }
        assertEquals(ChainScanner.STATE_UNREACHABLE, byHost.getValue("bad name").state)
        // The live check says the same about each entry: one rule, in the gate.
        gate.checkPins(listOf(HostPin("*.wild.example.com", pins), HostPin("bad name", pins))).checks.forEach { check ->
            assertEquals(byHost.getValue(check.hostname).error, check.error, check.hostname)
            assertNull(check.probed)
        }
    }

    @Test
    fun `the route answers, keeps counts only in the audit log, and refuses a bad request`() {
        val site = TestPki.SwitchableTlsServer()
        val pki = Site()
        site.use { server ->
            val leafKeys = TestPki.keys()
            val leaf = TestPki.build("CN=localhost", leafKeys.public, pki.ca.cert.subjectX500Principal.name, pki.ca.keys.private)
            server.serve(leafKeys.private, arrayOf(leaf, pki.ca.cert))
            val host = "127.0.0.1:${server.port}"
            GovernanceHarness(dir, required = 1).use { h ->
                h.pins.save("default-tls", PinConfig(pins = listOf(HostPin(host, listOf(TestPki.pin(leaf), pki.caPin)))))
                val before = h.actions().size

                val answer = h.call("POST", "/api/v1/pins/chain-scan", ALICE, "")
                assertEquals(200, answer.status, answer.body)
                val scanned = answer.json["hosts"]!!.jsonArray.single().jsonObject
                assertEquals(ChainScanner.STATE_MATCHED, scanned["state"]!!.jsonPrimitive.content)
                assertEquals("leaf", scanned["matchedBy"]!!.jsonPrimitive.content)

                val rows = h.auditStore.page(50, 0)
                val row = rows.first { it.action == "pins_chain_scan" }
                assertFalse(row.detail.contains("127.0.0.1"), "counts only: ${row.detail}")
                assertEquals(1, kotlinx.serialization.json.Json.parseToJsonElement(row.detail).jsonObject["matched"]!!.jsonPrimitive.int)
                assertEquals(before + 1, h.actions().size, "one named row, no generic http row: ${h.actions()}")

                val last = h.call("GET", "/api/v1/pins/chain-scan", ALICE, "")
                assertTrue(last.json["scanned"]!!.jsonPrimitive.boolean)
                assertFalse(last.json["stale"]!!.jsonPrimitive.boolean)

                assertEquals(400, h.call("POST", "/api/v1/pins/chain-scan", ALICE, """{"bootstrapUrl":"http://config.example.com"}""").status)
                assertEquals(400, h.call("POST", "/api/v1/pins/chain-scan", ALICE, "not json").status)
                // JSON, but not an object: refused, never read as "no body" (which would start a scan).
                for (body in listOf("[]", "\"https://config.example.com\"", "5")) {
                    val refused = h.call("POST", "/api/v1/pins/chain-scan", ALICE, body)
                    assertEquals(400, refused.status, body)
                    assertEquals("invalid_body", refused.json["reason"]!!.jsonPrimitive.content, body)
                }
                assertEquals(404, h.call("POST", "/api/v1/pins/chain-scan?configApiId=nope", ALICE, "").status)
            }
        }
    }
}
