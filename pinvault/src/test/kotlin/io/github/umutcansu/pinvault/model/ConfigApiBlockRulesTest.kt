package io.github.umutcansu.pinvault.model

import io.github.umutcansu.pinvault.api.CertificateConfigApi
import io.github.umutcansu.pinvault.api.SignedConfigSource
import io.github.umutcansu.pinvault.internal.ConfigApiClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * The rules a Config API block is held to at init, whichever way it was
 * built: https, bootstrap pins, and — when it has signing keys — configs that
 * are really verified.
 */
class ConfigApiBlockRulesTest {

    private val pins = listOf(HostPin("config.example.com", listOf("A".repeat(43) + "=", "B".repeat(43) + "=")))
    private fun newKey(): String = java.util.Base64.getEncoder().encodeToString(
        java.security.KeyPairGenerator.getInstance("EC")
            .apply { initialize(java.security.spec.ECGenParameterSpec("secp256r1")) }.generateKeyPair().public.encoded
    )

    // Real keys: a block is held to having as many signing keys the library can verify with as it requires.
    private val key = newKey()
    private val secondKey = newKey()
    private val recoveryKey = newKey()

    private fun builder(url: String = "https://config.example.com") =
        ConfigApiBlock.Builder("api", url).bootstrapPins(pins).signaturePublicKey(key)

    private open class PlainApi : CertificateConfigApi {
        override suspend fun healthCheck() = true
        override suspend fun fetchConfig(currentVersion: Int): CertificateConfig = CertificateConfig(pins = emptyList())
        override suspend fun downloadHostClientCert(hostname: String) = ByteArray(0)
        override suspend fun downloadVaultFile(endpoint: String) = ByteArray(0)
        override suspend fun enroll(token: String?, deviceId: String?, deviceAlias: String?, deviceUid: String?) =
            EnrollmentResult(ByteArray(0), null)
    }

    private class EnvelopeApi : PlainApi(), SignedConfigSource {
        override suspend fun fetchSignedConfig(currentVersion: Int) = SignedConfigResponse("{}", "")
    }

    // ── Keys and options: one set of rules for the builder and the constructor ──

    private fun constructed(
        keys: List<String> = listOf(key),
        required: Int = 1,
        recovery: List<String> = emptyList(),
        requiredRecovery: Int = 1,
        proof: Boolean = false
    ) = ConfigApiBlock(
        id = "api", configUrl = "https://config.example.com/", bootstrapPins = pins,
        signaturePublicKey = keys.firstOrNull(), signaturePublicKeys = keys, requiredSignatures = required,
        recoveryPublicKeys = recovery, requiredRecoverySignatures = requiredRecovery, tokenProof = proof
    )

    @Test
    fun `a block must have as many signing keys the library can verify with as it requires`() {
        val rsa = java.util.Base64.getEncoder().encodeToString(
            java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public.encoded
        )
        // One good key and one of another kind, one signature required: fine, the other key signs nothing.
        assertNull(constructed(keys = listOf(key, rsa), required = 1).configurationError())
        // Two required: the raw count allows it, the usable count does not.
        val error = constructed(keys = listOf(key, rsa), required = 2).configurationError()
        assertTrue(error, error!!.contains("requiredSignatures(2)") && error.contains("1 of the 2 configured"))
        // The same key written twice is one key.
        val pem = "-----BEGIN PUBLIC KEY-----\n" + key.chunked(64).joinToString("\n") + "\n-----END PUBLIC KEY-----"
        assertNotNull(constructed(keys = listOf(key, pem), required = 2).configurationError())
        // No usable key at all: the block would start and refuse every config.
        val none = constructed(keys = listOf("not-a-key"), required = 1).configurationError()
        assertTrue(none, none!!.contains("0 of the 1 configured"))
    }

    @Test
    fun `the constructor cannot ask for more signatures than it has keys`() {
        assertNull(constructed().configurationError())
        // Used to pass init and then verify nothing: two signatures of one key never come.
        assertTrue(constructed(required = 2).configurationError()!!.contains("requiredSignatures(2)"))
        assertTrue(constructed(required = 0).configurationError()!!.contains("requiredSignatures(0)"))
        assertNull(constructed(keys = listOf(key, secondKey), required = 2).configurationError())
    }

    @Test
    fun `the constructor keeps recovery keys apart from signing keys`() {
        val recovery = recoveryKey
        assertNull(constructed(recovery = listOf(recovery)).configurationError())
        assertTrue(constructed(recovery = listOf(key)).configurationError()!!.contains("must not also be a signing key"))
        assertTrue(constructed(recovery = listOf(recovery), requiredRecovery = 2).configurationError()!!.contains("requiredRecoverySignatures(2)"))
    }

    @Test
    fun `proof of possession without attestation is refused on both paths`() {
        assertTrue(constructed(proof = true).configurationError()!!.contains("needs attestation()"))
        try {
            builder().proofOfPossession().build()
            fail("the builder refuses it too")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("needs attestation()"))
        }
    }

    @Test
    fun `a block cannot ask for more signatures than are ever read`() {
        val seventeen = List(17) { newKey() }
        val signing = constructed(keys = seventeen, required = 17).configurationError()
        assertTrue(signing, signing!!.contains("at most 16 signatures are read") && signing.contains("requiredSignatures(17)"))
        assertNull(constructed(keys = seventeen, required = 16).configurationError())

        val recovery = constructed(recovery = List(17) { newKey() }, requiredRecovery = 17).configurationError()
        assertTrue(recovery, recovery!!.contains("at most 16 signatures are read") && recovery.contains("requiredRecoverySignatures(17)"))
        assertNull(constructed(recovery = List(16) { newKey() }, requiredRecovery = 16).configurationError())

        try {
            builder().signaturePublicKeys(*seventeen.toTypedArray()).requiredSignatures(17).build()
            fail("the builder refuses it too")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message, e.message!!.contains("at most 16 signatures are read"))
        }
    }

    @Test
    fun `the builder still throws on the key rules`() {
        try {
            builder().signaturePublicKeys(key, secondKey).requiredSignatures(3).build()
            fail("three signatures of two keys")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("requiredSignatures(3)"))
        }
    }

    // ── clientCertLabel: never a host identity's entry ──────────────────

    @Test
    fun `the builder and the constructor refuse a label that is not a block label`() {
        for ((bad, expected) in listOf(
            "host_api.bank.com" to "must not start with 'host_'",
            "host_x" to "must not start with 'host_'",
            "" to "must not be empty",
            "a".repeat(129) to "at most 128",
            "kimlik-ç" to "printable ASCII",
            "tab\there" to "printable ASCII",
        )) {
            try {
                builder().clientCertLabel(bad).build()
                fail("the builder accepted '$bad'")
            } catch (e: IllegalArgumentException) {
                assertTrue(e.message, e.message!!.contains("clientCertLabel") && e.message!!.contains(expected))
            }
            val error = constructed().copy(clientCertLabel = bad).configurationError()
            assertTrue("constructor accepted '$bad': $error", error != null && error.contains(expected))
            assertNotNull(ConfigApiClient.configurationError(constructed().copy(clientCertLabel = bad), null))
        }
        // What the rule allows: any other printable ASCII label up to 128, the default included.
        for (good in listOf("default", "acme", "a".repeat(128), "Host_x", "x host_", "my label")) {
            assertEquals(good, builder().clientCertLabel(good).build().clientCertLabel)
            assertNull(constructed().copy(clientCertLabel = good).configurationError())
        }
    }

    @Test
    fun `the file reader's label rule is the block's`() {
        for (label in listOf("host_x", "", "a".repeat(129), "é", "acme")) {
            assertEquals(ConfigApiBlock.clientCertLabelProblem(label), io.github.umutcansu.pinvault.config.SecurityFile.labelProblem(label))
        }
    }

    // ── https and bootstrap pins ────────────────────────────────────────

    @Test
    fun `a block built with the constructor is held to the same rules as the builder`() {
        // The data-class constructor has no checks of its own.
        val noPins = ConfigApiBlock(id = "api", configUrl = "https://config.example.com/", bootstrapPins = emptyList())
        assertTrue(noPins.configurationError()!!.contains("bootstrapPins"))

        val http = ConfigApiBlock(id = "api", configUrl = "http://config.example.com/", bootstrapPins = pins)
        assertTrue(http.configurationError()!!.contains("configUrl must be an https:// URL"))

        assertNull(ConfigApiBlock(id = "api", configUrl = "https://config.example.com/", bootstrapPins = pins, signaturePublicKey = key).configurationError())
        assertNull(ConfigApiBlock(id = "api", configUrl = "HTTPS://config.example.com/", bootstrapPins = pins, signaturePublicKey = key).configurationError())
    }

    @Test
    fun `a block built with the constructor and no signing key is refused unless it says allowUnsigned`() {
        // The builder refuses this in build(); the constructor used to let a
        // block run unsigned with no flag for the release guard to see.
        val noKey = ConfigApiBlock(id = "api", configUrl = "https://config.example.com/", bootstrapPins = pins)
        val error = noKey.configurationError()
        assertNotNull(error)
        assertTrue(error, error!!.contains("signaturePublicKey") && error.contains("allowUnsigned()"))
        assertNotNull(ConfigApiClient.configurationError(noKey, null))
        // A blank key is no key.
        assertNotNull(noKey.copy(signaturePublicKey = " ").configurationError())
        // allowUnpinnedConfigApi is about pins and https, not about signatures.
        assertNotNull(noKey.copy(allowUnpinnedConfigApi = true).configurationError())

        // Either form of the key satisfies it, and so does the explicit opt-out…
        assertNull(noKey.copy(signaturePublicKey = key).configurationError())
        assertNull(noKey.copy(signaturePublicKeys = listOf(key)).configurationError())
        val optedOut = noKey.copy(allowUnsigned = true)
        assertNull(optedOut.configurationError())
        // …which is exactly what a release build refuses: the flag is visible now.
        assertTrue(optedOut.allowUnsigned)
    }

    @Test
    fun `enrollment and renewal URLs must be https too`() {
        assertTrue(builder().enrollmentUrl("http://config.example.com:8091").build().configurationError()!!.contains("enrollmentUrl"))
        assertTrue(builder().renewalUrl("http://config.example.com:8093").build().configurationError()!!.contains("renewalUrl"))
        assertNull(builder().enrollmentUrl("https://config.example.com:8091").renewalUrl("https://config.example.com:8093").build().configurationError())
    }

    @Test
    fun `allowUnpinnedConfigApi is the explicit way out`() {
        val block = ConfigApiBlock.Builder("api", "http://10.0.2.2:8090").allowUnsigned().allowUnpinnedConfigApi().build()
        assertTrue(block.allowUnpinnedConfigApi)
        assertNull(block.configurationError())

        // The PinVaultConfig builder accepts a block without pins only with it.
        PinVaultConfig.Builder().configApi("api", "http://10.0.2.2:8090") { allowUnsigned(); allowUnpinnedConfigApi() }.build()
        try {
            PinVaultConfig.Builder().configApi("api", "https://config.example.com") { allowUnsigned() }.build()
            fail("bootstrap pins are required")
        } catch (e: IllegalArgumentException) {
            assertTrue(e.message!!.contains("bootstrapPins"))
        }
    }

    // ── serverScope ─────────────────────────────────────────────────────

    @Test
    fun `serverScope is carried on the block and off by default`() {
        assertNull(builder().build().serverScope)
        val block = builder().serverScope(" default-tls ").build()
        assertEquals("default-tls", block.serverScope)
        assertFalse(block == builder().build())
        try {
            builder().serverScope("  ")
            fail("a blank scope is a mistake")
        } catch (e: IllegalArgumentException) {
            // expected
        }
    }

    // ── A block that looks signed is verified, or says it is not ────────

    @Test
    fun `signing keys with a custom API that has no envelopes is refused`() {
        val error = ConfigApiClient.configurationError(builder().build(), PlainApi())
        assertNotNull(error)
        assertTrue(error, error!!.contains("SignedConfigSource") && error.contains("allowUnsigned()"))
    }

    @Test
    fun `a custom API that hands over envelopes is accepted`() {
        assertNull(ConfigApiClient.configurationError(builder().build(), EnvelopeApi()))
    }

    @Test
    fun `allowUnsigned accepts the unverified custom API, in the app's own words`() {
        assertNull(ConfigApiClient.configurationError(builder().allowUnsigned().build(), PlainApi()))
        // No signing keys at all: nothing looks signed.
        val unsigned = ConfigApiBlock.Builder("api", "https://config.example.com").bootstrapPins(pins).allowUnsigned().build()
        assertNull(ConfigApiClient.configurationError(unsigned, PlainApi()))
    }

    @Test
    fun `the library's own client needs nothing extra`() {
        assertNull(ConfigApiClient.configurationError(builder().build(), null))
        // The block's own rules still come first.
        assertNotNull(ConfigApiClient.configurationError(builder("http://config.example.com").build(), null))
    }

    // ── clientCertHosts ──────────────────────────────────────────────────

    @Test
    fun `clientCertHosts takes host-port or https URLs and nothing without a port`() {
        val block = builder().clientCertHosts("api.example.com:8092", "https://mtls.example.com:9443/").build()
        assertEquals(listOf("https://api.example.com:8092/", "https://mtls.example.com:9443/"), block.clientCertHosts)
        for (bad in listOf("api.example.com", "http://api.example.com:80/", "https://api.example.com/")) {
            try {
                builder().clientCertHosts(bad)
                fail("accepted $bad")
            } catch (expected: IllegalArgumentException) {
            }
        }
    }

    @Test
    fun `clientCertHosts refuses user info, whose colon is not a port`() {
        // `:1` inside the user info used to count as "has a port".
        for (bad in listOf(
            "https://user:1@api.example.com/",
            "https://user:1@api.example.com:443/",
            "https://api.example.com\\@evil.example.com:443/",
            "https://api.example.com:/",
            "https://api.example.com:99999/",
        )) {
            try {
                builder().clientCertHosts(bad)
                fail("accepted $bad")
            } catch (expected: IllegalArgumentException) {
            }
        }
        // A port that happens to be the default is still written, so it counts.
        assertEquals(listOf("https://api.example.com:443/"), builder().clientCertHosts("https://api.example.com:443/").build().clientCertHosts)
    }
}
