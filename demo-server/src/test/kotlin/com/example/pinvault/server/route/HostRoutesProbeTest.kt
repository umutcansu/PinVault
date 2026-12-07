package com.example.pinvault.server.route

import com.example.pinvault.server.TestPki
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `ping-remote` used to build a `sh -c` pipeline with the raw `{hostname}`
 * path segment inside it — a command-injection hole reachable by anyone with
 * the admin key (or by anyone at all under ALLOW_ANONYMOUS_ADMIN=true).
 *
 * The fix has two parts, both pinned here: the hostname must match a strict
 * shape before it is passed to a subprocess as a plain argument, and the SPKI
 * pin is derived in-process from the certificate `openssl s_client` prints
 * instead of through a shell pipeline.
 */
class HostRoutesProbeTest {

    @Test
    fun `hostname shape accepts plain hostnames and IPv4 literals`() {
        for (ok in listOf("api.example.com", "192.168.1.20", "localhost", "a", "x-y.z1", "mtls-host.local")) {
            assertTrue(PROBE_HOSTNAME_REGEX.matches(ok), "expected '$ok' to be accepted")
        }
    }

    @Test
    fun `hostname shape rejects shell metacharacters, paths and option injection`() {
        val payloads = listOf(
            "",
            "\$(id)",
            "x;id",
            "x|id",
            "x`id`",
            "x&&id",
            "x id",
            "x\nid",
            "../etc/passwd",
            "a/b",
            "-z",              // would be parsed as an option by nc / openssl
            "*.example.com",   // wildcard patterns cannot be connected to
            "host:443",
            "k".repeat(254)
        )
        for (bad in payloads) {
            assertFalse(PROBE_HOSTNAME_REGEX.matches(bad), "expected '$bad' to be rejected")
        }
    }

    @Test
    fun `every certificate of a showcerts chain is pinned, leaf first, up to the first block that is not one`() {
        val twice = """
            CONNECTED(00000003)
            ---
            Certificate chain
             0 s:CN = pin-test
            $TEST_CERT_PEM
             1 s:CN = pin-test
            $TEST_CERT_PEM
            ---
            Server certificate
            -----BEGIN CERTIFICATE-----
            broken
            -----END CERTIFICATE-----
            $TEST_CERT_PEM
        """.trimIndent()
        val chain = chainPinsFromSClientOutput(twice)
        assertEquals(2, chain.size, "the broken block ends the chain; nothing after it is read")
        assertEquals("+tFmnCJqJcHgCcn1ZyYyv7XNljP3Ks5Q3MWm3BV8Nn8=", chain[0])
        assertEquals(chain[0], spkiPinFromSClientOutput(twice), "the leaf's pin is the first of the chain")
        assertTrue(chainPinsFromSClientOutput("connect: Connection refused").isEmpty())
    }

    @Test
    fun `spki pin is derived from the certificate in s_client output`() {
        // Simulates `openssl s_client` output: the leaf PEM block surrounded by
        // handshake chatter. Expected pin computed independently with
        // `openssl x509 -pubkey | openssl pkey -outform der | openssl dgst -sha256 | base64`.
        val output = """
            CONNECTED(00000003)
            depth=0 CN = pin-test
            verify error:num=18:self signed certificate
            ---
            Certificate chain
             0 s:CN = pin-test
               i:CN = pin-test
            ---
            Server certificate
            $TEST_CERT_PEM
            subject=CN = pin-test
            issuer=CN = pin-test
            ---
            Verify return code: 18 (self signed certificate)
            DONE
        """.trimIndent()

        assertEquals("+tFmnCJqJcHgCcn1ZyYyv7XNljP3Ks5Q3MWm3BV8Nn8=", spkiPinFromSClientOutput(output))
    }

    @Test
    fun `no certificate in output yields null instead of a bogus pin`() {
        assertNull(spkiPinFromSClientOutput(""))
        assertNull(spkiPinFromSClientOutput("timeout"))
        assertNull(spkiPinFromSClientOutput("connect: Connection refused\nconnect:errno=61"))
        assertNull(spkiPinFromSClientOutput("-----BEGIN CERTIFICATE-----\nnot base64 at all\n-----END CERTIFICATE-----"))
    }

    /** A CA on [curve] and a P-256 leaf it issued; [leafKeys] lets a second chain keep the first one's leaf key. */
    private class Site(curve: String, name: String, leafKeys: java.security.KeyPair? = null) {
        val caKeys = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(java.security.spec.ECGenParameterSpec(curve)) }.generateKeyPair()
        val ca = TestPki.build("CN=$name", caKeys.public, "CN=$name", caKeys.private, ca = true)
        val leafKeys = leafKeys ?: TestPki.keys()
        val leaf = TestPki.build("CN=localhost", this.leafKeys.public, "CN=$name", caKeys.private)
        val chain = listOf(leaf, ca)
        val leafPin = TestPki.pin(leaf)
        val caPin = TestPki.pin(ca)
    }

    private fun strings(answer: kotlinx.serialization.json.JsonObject, name: String) = answer.getValue(name).jsonArray.map { it.jsonPrimitive.content }

    @Test
    fun `the answer names the key of every served certificate and counts the pins devices accept now`() {
        val site = Site("secp384r1", "Probe CA A")
        val answer = pingRemoteAnswer(site.chain, listOf(site.leafPin, site.caPin), 443, 12)
        assertEquals(listOf("EC P-256", "EC P-384"), strings(answer, "chainKeys"), "leaf first, as chainPins")
        assertEquals(listOf(site.leafPin, site.caPin), strings(answer, "chainPins"))
        assertEquals("leaf", answer.getValue("matchedVia").jsonPrimitive.content)
        assertEquals(listOf(site.caPin), strings(answer, "issuerPins"))
        assertEquals(2, answer.getValue("livePins").jsonPrimitive.int)
        assertEquals(0, answer.getValue("pinsNotServed").jsonPrimitive.int)
        assertEquals(443, answer.getValue("port").jsonPrimitive.int)
        assertTrue(answer.getValue("reachable").jsonPrimitive.boolean)
    }

    @Test
    fun `after a CA change the old CA's pin is no longer live, the host still matches by its own key`() {
        val before = Site("secp256r1", "Probe CA old")
        val after = Site("secp384r1", "Probe CA new", leafKeys = before.leafKeys)
        val answer = pingRemoteAnswer(after.chain, listOf(before.leafPin, before.caPin), 443, 0)
        assertTrue(answer.getValue("pinMatch").jsonPrimitive.boolean)
        assertEquals("leaf", answer.getValue("matchedVia").jsonPrimitive.content)
        assertEquals(1, answer.getValue("livePins").jsonPrimitive.int, "one pin left: the next key change breaks the host")
        assertEquals(1, answer.getValue("pinsNotServed").jsonPrimitive.int)
        assertTrue(strings(answer, "issuerPins").isEmpty())
    }

    @Test
    fun `a host pinned by its CA alone matches through the issuer`() {
        val site = Site("secp256r1", "Probe CA B")
        val spare = TestPki.pin(TestPki.ca("CN=Spare").cert)
        val answer = pingRemoteAnswer(site.chain, listOf(spare, site.caPin, site.caPin), 8443, 0)
        assertEquals("issuer", answer.getValue("matchedVia").jsonPrimitive.content)
        assertEquals(1, answer.getValue("livePins").jsonPrimitive.int, "a pin stored twice is one pin")
        assertEquals(1, answer.getValue("pinsNotServed").jsonPrimitive.int)
    }

    @Test
    fun `a pin of a served certificate devices would not honour is no match`() {
        // The second certificate is not a CA: the library's matcher refuses its pin, so must the answer.
        val other = TestPki.keys()
        val notACa = TestPki.build("CN=Not a CA", other.public, "CN=Not a CA", other.private)
        val leafKeys = TestPki.keys()
        val leaf = TestPki.build("CN=localhost", leafKeys.public, "CN=Not a CA", other.private)
        val stored = TestPki.pin(notACa)
        val answer = pingRemoteAnswer(listOf(leaf, notACa), listOf(stored, TestPki.pin(TestPki.ca("CN=Spare").cert)), 443, 0)
        assertFalse(answer.getValue("pinMatch").jsonPrimitive.boolean)
        assertEquals(kotlinx.serialization.json.JsonNull, answer.getValue("matchedVia"))
        assertEquals(0, answer.getValue("livePins").jsonPrimitive.int)
        assertEquals(listOf(stored), strings(answer, "issuerPins"), "still shown as a pin of a certificate above the leaf")
    }

    @Test
    fun `the certificates are read from showcerts output in the order served`() {
        val site = Site("secp384r1", "Probe CA C")
        val output = "CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN = localhost\n" + String(TestPki.pem(site.leaf)) +
            " 1 s:CN = Probe CA C\n" + String(TestPki.pem(site.ca)) + "---\nServer certificate\n"
        val chain = chainFromSClientOutput(output)
        assertEquals(site.chain, chain)
        assertEquals(listOf(site.leafPin, site.caPin), chainPinsFromSClientOutput(output))
        assertTrue(chainFromSClientOutput("connect: Connection refused").isEmpty())
    }

    private companion object {
        val TEST_CERT_PEM = """
            -----BEGIN CERTIFICATE-----
            MIICojCCAYoCCQDdxTX3GwI38zANBgkqhkiG9w0BAQsFADATMREwDwYDVQQDDAhw
            aW4tdGVzdDAeFw0yNjA5MTcxODIzMDZaFw0yNjEwMTcxODIzMDZaMBMxETAPBgNV
            BAMMCHBpbi10ZXN0MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAzvcn
            C79aePKxSuJYYohiPPQhV/Eo/U48RjFhLAjy8tx6YJ+lg68FvM+9QbXytOCHFyV/
            nlgknM4p8Tzis847xA0GXeDA5xPUMdHM6N/y2Ti5qB1VAMuPJiXHQCIemgQhDF+I
            qXnyaBuuS+6hr3lNSTgwkqTKJTCzY939gj/Qju2HC81QuznTdbZDYV0YJNrJo1DY
            NubclqJ2LP+Yz8tmm+1GtPqeP5Rh4/oyksg3PQ0KaB2qNMXsLYJOL/O197DFmcQx
            ImIrUJ5eOnmmqxVijafLCH1i3R7ydZTdhbWd+2mB740u8SlVrP8MMlzv1xi1FVgQ
            MfgYxZJSYqFq5+INvwIDAQABMA0GCSqGSIb3DQEBCwUAA4IBAQDI0Vd3Wn4Pvyrv
            QaqXVlU9KH8jhHPmBb5zKGP2tqmfni/8nxQajro2zVI4ClTpiojgQuLmoTH5Uu2q
            kFJyOgB0zVJqfXmd4jtAxoEB7qNg1DW6odhCNBwrPsINSg/0qHiutXJls53Pab0S
            OjVvMUEZvL7lHINN7A+f1/1+BtP2FQpfOi+lq/xeLrWZ3mDnLMQeS9HumwGdpNlc
            qgYPuZrcvOjuzBu0Rc4RPqU7zGhdvP1OAxjqa6IN3JG5vvuASZ1b3/bp4NWMKsKW
            Nzxf6YsJOCRUqwRQn8Nv1Egm4+gbsx4hnqnbXy3x1D16DDb/NmTTmo8xXGKwdIsy
            TwbUL/y2
            -----END CERTIFICATE-----
        """.trimIndent()
    }
}
