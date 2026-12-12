package com.example.pinvault.server

import com.example.pinvault.server.route.scopedVaultAdminRoutes
import com.example.pinvault.server.route.vaultRoutes
import com.example.pinvault.server.service.ConfigSigningService
import com.example.pinvault.server.service.VaultAccessTokenService
import com.example.pinvault.server.service.VaultEncryptionService
import com.example.pinvault.server.store.DatabaseManager
import com.example.pinvault.server.store.DevicePublicKeyStore
import com.example.pinvault.server.store.VaultDistributionStore
import com.example.pinvault.server.store.VaultFileStore
import com.example.pinvault.server.store.VaultFileTokenStore
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.routing.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.*
import java.io.File
import java.security.MessageDigest
import kotlin.test.*

/**
 * Proves vault file CONTENT signing (integrity). A device that distributes a
 * trust anchor (truststore/CA) must be able to reject a tampered file even if
 * the server/DB/mirror is compromised — the signature, verified client-side
 * against the Config API's ECDSA key, is what guarantees that.
 *
 * Asserts:
 *  - a 200 download carries an X-Vault-Signature valid over key+version+hash
 *  - that same signature does NOT verify against tampered content
 *  - a 304 carries no signature for a client that does not read one there,
 *    and the file's signatures again for one that does (`keykinds`): after a
 *    signing-key rotation the device's copy has none by the new key
 *  - with no signer wired, no signature header is emitted (back-compat)
 */
class VaultFileSignatureTest {

    private val testApi = "sign-api"
    private lateinit var db: DatabaseManager
    private lateinit var vaultFileStore: VaultFileStore
    private lateinit var distStore: VaultDistributionStore
    private lateinit var tokenStore: VaultFileTokenStore
    private lateinit var publicKeyStore: DevicePublicKeyStore
    private lateinit var tokenService: VaultAccessTokenService
    private lateinit var encryptionService: VaultEncryptionService
    private lateinit var signingService: ConfigSigningService
    private lateinit var dbFile: File
    private lateinit var keyFile: File

    @BeforeTest
    fun setUp() {
        dbFile = File.createTempFile("pinvault-vaultsig-", ".db").apply { deleteOnExit() }
        // delete() so ConfigSigningService generates a fresh keypair into it
        keyFile = File.createTempFile("pinvault-vaultsig-key-", ".pem").apply { delete(); deleteOnExit() }
        db = DatabaseManager(dbFile.absolutePath)
        vaultFileStore = VaultFileStore(db)
        distStore = VaultDistributionStore(db)
        tokenStore = VaultFileTokenStore(db)
        publicKeyStore = DevicePublicKeyStore(db)
        tokenService = VaultAccessTokenService(tokenStore)
        encryptionService = VaultEncryptionService()
        signingService = ConfigSigningService(keyFile)
    }

    @AfterTest
    fun tearDown() {
        dbFile.delete()
        keyFile.delete()
    }

    /** Same canonical the server/client build — kept in lock-step here on purpose. */
    private fun canonical(key: String, version: Int, content: ByteArray): String {
        val hex = MessageDigest.getInstance("SHA-256").digest(content)
            .joinToString("") { "%02x".format(it.toInt() and 0xFF) }
        return "pinvault-vault-file:v1:$key:$version:$hex"
    }

    private fun ApplicationTestBuilder.configureApp(
        withSigner: Boolean = true,
        downloadSlots: com.example.pinvault.server.service.ConcurrencyLimiter? = com.example.pinvault.server.service.ConcurrencyLimiter(4)
    ) {
        install(ContentNegotiation) { json(Json { ignoreUnknownKeys = true }) }
        routing {
            // Vault administration is served by the management listener only.
            scopedVaultAdminRoutes(vaultFileStore, distStore, tokenStore, tokenService, publicKeyStore = publicKeyStore)
            vaultRoutes(testApi, vaultFileStore, distStore, tokenStore,
                publicKeyStore, tokenService, encryptionService,
                if (withSigner) signingService else null, downloadSlots = downloadSlots)
        }
    }

    @Test
    fun `200 download carries a signature valid over key+version+hash`() = testApplication {
        configureApp()
        val content = "trust-anchor-bytes".toByteArray()
        client.put("/api/v1/config-apis/$testApi/vault/ts?policy=public") {
            setBody(content); contentType(ContentType.Application.OctetStream)
        }

        val resp = client.get("/api/v1/vault/ts?version=0")
        assertEquals(HttpStatusCode.OK, resp.status)
        val version = resp.headers["X-Vault-Version"]!!.toInt()
        val sig = resp.headers["X-Vault-Signature"]
        assertNotNull(sig, "a 200 download must carry X-Vault-Signature")
        assertTrue(
            signingService.verify(canonical("ts", version, content), sig!!),
            "signature must verify over the canonical key+version+hash"
        )
    }

    /** The v2 canonical: names the Config API (ConfigSignatureVerifier.vaultCanonicalV2 on the client). */
    private fun canonicalV2(scope: String, key: String, version: Int, content: ByteArray): String =
        canonical(key, version, content).replaceFirst("pinvault-vault-file:v1:", "pinvault-vault-file:v2:$scope:")

    @Test
    fun `a download also carries v2 signatures that name its Config API`() = testApplication {
        configureApp()
        val content = "scoped-anchor".toByteArray()
        client.put("/api/v1/config-apis/$testApi/vault/ts-v2?policy=public") {
            setBody(content); contentType(ContentType.Application.OctetStream)
        }
        val resp = client.get("/api/v1/vault/ts-v2?version=0")
        assertEquals(HttpStatusCode.OK, resp.status)
        val version = resp.headers["X-Vault-Version"]!!.toInt()
        assertTrue(canonicalV2(testApi, "ts-v2", version, content).startsWith("pinvault-vault-file:v2:$testApi:ts-v2:$version:"))

        // X-Vault-Signature-V2: the primary signer's Base64 signature over the v2 canonical.
        val single = assertNotNull(resp.headers["X-Vault-Signature-V2"])
        assertTrue(signingService.verify(canonicalV2(testApi, "ts-v2", version, content), single))
        // X-Vault-Signatures-V2: `keyId:signature`, comma-separated — the v1 headers' encoding.
        val entries = assertNotNull(resp.headers["X-Vault-Signatures-V2"]).split(',').map { it.trim().split(':', limit = 2) }
        assertEquals(1, entries.size)
        val (keyId, signature) = entries.single()
        assertEquals(signingService.signers.single().keyId, keyId)
        assertTrue(signingService.verify(canonicalV2(testApi, "ts-v2", version, content), signature))

        // It is for this Config API only, and no v1 signature; v1 stays for older clients.
        assertFalse(signingService.verify(canonicalV2("other-api", "ts-v2", version, content), single))
        assertFalse(signingService.verify(canonical("ts-v2", version, content), single))
        assertTrue(signingService.verify(canonical("ts-v2", version, content), resp.headers["X-Vault-Signature"]!!))
        // A 304 carries none of them.
        val notModified = client.get("/api/v1/vault/ts-v2?version=$version")
        assertEquals(HttpStatusCode.NotModified, notModified.status)
        assertNull(notModified.headers["X-Vault-Signature-V2"])
    }

    @Test
    fun `cached vault signatures are kept per Config API and scheme`() {
        val cached = com.example.pinvault.server.service.SignedConfigService(signingService, cacheEnabled = true)
        val content = "same bytes".toByteArray()
        val a = cached.vaultSignatures("api-a", "model", 2, content)
        val b = cached.vaultSignatures("api-b", "model", 2, content)
        assertEquals(a.v1.single().signature.isNotEmpty(), true)
        assertTrue(signingService.verify(canonicalV2("api-a", "model", 2, content), a.v2.single().signature))
        assertTrue(signingService.verify(canonicalV2("api-b", "model", 2, content), b.v2.single().signature))
        assertFalse(signingService.verify(canonicalV2("api-a", "model", 2, content), b.v2.single().signature),
            "another Config API's cached entry is never served")
        assertSame(a, cached.vaultSignatures("api-a", "model", 2, content), "served from the cache")
    }

    @Test
    fun `signature does not verify against tampered content`() = testApplication {
        configureApp()
        val content = "real".toByteArray()
        client.put("/api/v1/config-apis/$testApi/vault/ts2?policy=public") {
            setBody(content); contentType(ContentType.Application.OctetStream)
        }

        val resp = client.get("/api/v1/vault/ts2?version=0")
        val version = resp.headers["X-Vault-Version"]!!.toInt()
        val sig = resp.headers["X-Vault-Signature"]!!
        assertFalse(
            signingService.verify(canonical("ts2", version, "TAMPERED".toByteArray()), sig),
            "the signature must NOT verify once content is altered"
        )
    }

    @Test
    fun `304 not modified carries no signature`() = testApplication {
        configureApp()
        client.put("/api/v1/config-apis/$testApi/vault/ts3?policy=public") {
            setBody("v".toByteArray()); contentType(ContentType.Application.OctetStream)
        }
        val current = vaultFileStore.get(testApi, "ts3")!!.version

        val resp = client.get("/api/v1/vault/ts3?version=$current")
        assertEquals(HttpStatusCode.NotModified, resp.status)
        assertNull(resp.headers["X-Vault-Signature"], "304 must not carry a signature")
    }

    @Test
    fun `a not modified answer brings the signatures again to a client that reads them there`() = testApplication {
        configureApp()
        val content = "trust-anchor-bytes".toByteArray()
        client.put("/api/v1/config-apis/$testApi/vault/ts5?policy=public") {
            setBody(content); contentType(ContentType.Application.OctetStream)
        }
        val current = vaultFileStore.get(testApi, "ts5")!!.version

        // Nothing was downloaded yet, so nothing is cached: the file is signed for this answer.
        val cold = client.get("/api/v1/vault/ts5?version=$current") { header("X-PinVault-Features", "keykinds") }
        assertEquals(HttpStatusCode.NotModified, cold.status)
        assertTrue(signingService.verify(canonical("ts5", current, content), cold.headers["X-Vault-Signature"]!!))
        assertTrue(signingService.verify(canonicalV2(testApi, "ts5", current, content), cold.headers["X-Vault-Signature-V2"]!!))
        assertNotNull(cold.headers["X-Vault-Signatures-V2"])

        // Among other features, and from the cache now.
        val warm = client.get("/api/v1/vault/ts5?version=$current") { header("X-PinVault-Features", "redelivery, keykinds ,forbidden-as-409") }
        assertEquals(cold.headers["X-Vault-Signature"], warm.headers["X-Vault-Signature"], "the cached signature, not a new one")

        // A device that says it holds a NEWER version gets no signature: none could verify for its copy.
        val ahead = client.get("/api/v1/vault/ts5?version=${current + 1}") { header("X-PinVault-Features", "keykinds") }
        assertEquals(HttpStatusCode.NotModified, ahead.status)
        assertNull(ahead.headers["X-Vault-Signature"])
        assertNull(ahead.headers["X-Vault-Signature-V2"])

        // A client that does not ask gets none, as before.
        val old = client.get("/api/v1/vault/ts5?version=$current") { header("X-PinVault-Features", "redelivery,multisig,keyset") }
        assertNull(old.headers["X-Vault-Signature"])
    }

    @Test
    fun `a not modified answer opens and signs the file only within the download slots`() = testApplication {
        // No slot free for this address (as when four downloads are running from it).
        configureApp(downloadSlots = com.example.pinvault.server.service.ConcurrencyLimiter(0))
        val content = "slot-bound".toByteArray()
        client.put("/api/v1/config-apis/$testApi/vault/ts7?policy=public") {
            setBody(content); contentType(ContentType.Application.OctetStream)
        }
        val current = vaultFileStore.get(testApi, "ts7")!!.version
        // Cold cache: the file would have to be read and signed. Without a slot the
        // answer is a plain "not modified" (before: read and signed regardless).
        val cold = client.get("/api/v1/vault/ts7?version=$current") { header("X-PinVault-Features", "keykinds") }
        assertEquals(HttpStatusCode.NotModified, cold.status)
        assertNull(cold.headers["X-Vault-Signature"])
        assertNull(cold.headers["X-Vault-Signature-V2"])
        // A download (also refused without a slot) is the same rule.
        assertEquals(HttpStatusCode.TooManyRequests, client.get("/api/v1/vault/ts7?version=0").status)
    }

    @Test
    fun `an alias gets the signatures of its own version on a not modified answer`() = testApplication {
        configureApp()
        val content = "aliased-bytes".toByteArray()
        client.put("/api/v1/config-apis/$testApi/vault/ts8?policy=public") {
            setBody(content); contentType(ContentType.Application.OctetStream)
        }
        // Bump the file so its version differs from the alias's own counter.
        client.put("/api/v1/config-apis/$testApi/vault/ts8?policy=public") {
            setBody(content); contentType(ContentType.Application.OctetStream)
        }
        val alias = vaultFileStore.setAlias(testApi, "ts8-current", "ts8")
        assertTrue(alias.version != vaultFileStore.get(testApi, "ts8")!!.version, "the test needs two different counters")
        // Cold cache: before, the alias name was looked up as a file (null) and the
        // file's version compared with the alias's — no signature ever came.
        val resp = client.get("/api/v1/vault/ts8-current?version=${alias.version}") { header("X-PinVault-Features", "keykinds") }
        assertEquals(HttpStatusCode.NotModified, resp.status)
        assertEquals(alias.version.toString(), resp.headers["X-Vault-Version"])
        assertTrue(signingService.verify(canonical("ts8-current", alias.version, content), resp.headers["X-Vault-Signature"]!!),
            "signed over the alias's name and version, as the 200 is")
        assertTrue(signingService.verify(canonicalV2(testApi, "ts8-current", alias.version, content), resp.headers["X-Vault-Signature-V2"]!!))
    }

    @Test
    fun `a not modified answer signs an end_to_end file only for a device with a key on file`() = testApplication {
        configureApp()
        val content = "true".toByteArray()
        client.put("/api/v1/config-apis/$testApi/vault/flag?policy=token&encryption=end_to_end") {
            setBody(content); contentType(ContentType.Application.OctetStream)
        }
        val current = vaultFileStore.get(testApi, "flag")!!.version
        val token = tokenService.generate(testApi, "flag", "no-key-device")
        suspend fun ask(device: String, t: String) = client.get("/api/v1/vault/flag?version=$current") {
            header("X-PinVault-Features", "keykinds")
            header("X-Device-Id", device)
            header("X-Vault-Token", t)
        }

        // A token and device id but no device key: the 200 would be a 412, and the
        // 304 gives no signature over the (guessable) plaintext either.
        val keyless = ask("no-key-device", token.plaintext)
        assertEquals(HttpStatusCode.NotModified, keyless.status)
        assertNull(keyless.headers["X-Vault-Signature"])
        assertNull(keyless.headers["X-Vault-Signature-V2"])
        assertNull(keyless.headers["X-Vault-Signatures-V2"])
        assertEquals(HttpStatusCode.PreconditionFailed, client.get("/api/v1/vault/flag?version=0") {
            header("X-Device-Id", "no-key-device"); header("X-Vault-Token", token.plaintext)
        }.status)

        // The same device once its key is on file: the signatures come, as on the 200.
        val pair = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val pem = "-----BEGIN PUBLIC KEY-----\n" +
            java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(pair.public.encoded) +
            "\n-----END PUBLIC KEY-----\n"
        publicKeyStore.register("no-key-device", testApi, pem, timestamp = "2026-12-12T00:00:00Z")
        val keyed = ask("no-key-device", token.plaintext)
        assertEquals(HttpStatusCode.NotModified, keyed.status)
        assertTrue(signingService.verify(canonical("flag", current, content), keyed.headers["X-Vault-Signature"]!!))
    }

    @Test
    fun `no signer wired means no signature header`() = testApplication {
        configureApp(withSigner = false)
        client.put("/api/v1/config-apis/$testApi/vault/ts4?policy=public") {
            setBody("x".toByteArray()); contentType(ContentType.Application.OctetStream)
        }
        val resp = client.get("/api/v1/vault/ts4?version=0")
        assertEquals(HttpStatusCode.OK, resp.status)
        assertNull(resp.headers["X-Vault-Signature"])
    }
}
