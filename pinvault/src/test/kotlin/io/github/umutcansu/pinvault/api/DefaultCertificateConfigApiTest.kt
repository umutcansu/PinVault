package io.github.umutcansu.pinvault.api

import com.google.gson.Gson
import io.github.umutcansu.pinvault.model.CertificateConfig
import io.github.umutcansu.pinvault.model.EnrollmentRefusal
import io.github.umutcansu.pinvault.model.EnrollmentRefusedException
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.SignedConfigResponse
import io.github.umutcansu.pinvault.ssl.DynamicSSLManager
import io.github.umutcansu.pinvault.util.TestCertUtil
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.*
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.util.Base64

@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class DefaultCertificateConfigApiTest {

    private lateinit var server: MockWebServer
    private lateinit var sslManager: DynamicSSLManager
    private val gson = Gson()

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
        sslManager = mockk()
        every { sslManager.buildBootstrapClient(any()) } returns OkHttpClient()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    private fun createApi(signaturePublicKey: String? = null, allowServerGeneratedKey: Boolean = false): DefaultCertificateConfigApi {
        return DefaultCertificateConfigApi(
            configUrl = server.url("/").toString(),
            signaturePublicKey = signaturePublicKey,
            bootstrapPins = listOf(HostPin("test.com", listOf("h1", "h2"))),
            sslManager = sslManager,
            allowServerGeneratedKey = allowServerGeneratedKey
        )
    }

    @Test
    fun `healthCheck returns true when status is ok`() = runTest {
        server.enqueue(MockResponse().setBody("""{"status":"ok"}"""))

        val api = createApi()
        assertTrue(api.healthCheck())
    }

    @Test
    fun `healthCheck returns false when status is not ok`() = runTest {
        server.enqueue(MockResponse().setBody("""{"status":"degraded"}"""))

        val api = createApi()
        assertFalse(api.healthCheck())
    }

    @Test
    fun `healthCheck returns false on network error`() = runTest {
        val api = createApi()
        server.shutdown()

        assertFalse(api.healthCheck())
    }

    @Test
    fun `fetchConfig without signature parses config directly`() = runTest {
        val config = CertificateConfig(
            version = 3,
            pins = listOf(
                HostPin("api.example.com", listOf("hash1", "hash2"), version = 3)
            )
        )
        server.enqueue(MockResponse().setBody(gson.toJson(config)))

        val api = createApi(signaturePublicKey = null)
        val result = api.fetchConfig(1)

        assertEquals(3, result.version)
        assertEquals(1, result.pins.size)
        assertEquals("api.example.com", result.pins[0].hostname)
    }

    @Test
    fun `fetchConfig with valid signature verifies and parses`() = runTest {
        val ecKeyPair = TestCertUtil.generateEcKeyPair()
        val publicKeyBase64 = Base64.getEncoder().encodeToString(ecKeyPair.public.encoded)

        val now = System.currentTimeMillis()
        val config = CertificateConfig(
            version = 5,
            pins = listOf(
                HostPin("secure.example.com", listOf("pin1", "pin2"), version = 5)
            ),
            issuedAt = now,
            expiresAt = now + 3600_000L
        )
        val payload = gson.toJson(config)
        val signature = TestCertUtil.signPayload(payload, ecKeyPair.private)

        val signedResponse = SignedConfigResponse(payload = payload, signature = signature)
        server.enqueue(MockResponse().setBody(gson.toJson(signedResponse)))

        val api = createApi(signaturePublicKey = publicKeyBase64)
        val result = api.fetchConfig(1)

        assertEquals(5, result.version)
        assertEquals("secure.example.com", result.pins[0].hostname)
    }

    @Test
    fun `fetchConfig rejects signed config missing expiresAt`() = runTest {
        val ecKeyPair = TestCertUtil.generateEcKeyPair()
        val publicKeyBase64 = Base64.getEncoder().encodeToString(ecKeyPair.public.encoded)

        // Payload omits issuedAt/expiresAt — simulates a legacy server (or an
        // attacker stripping the freshness fields before re-signing with a
        // leaked key). The client must reject regardless of signature validity.
        val config = CertificateConfig(
            version = 5,
            pins = listOf(HostPin("a.com", listOf("p1", "p2"), version = 5))
        )
        val payload = gson.toJson(config)
        val signature = TestCertUtil.signPayload(payload, ecKeyPair.private)
        val signedResponse = SignedConfigResponse(payload = payload, signature = signature)
        server.enqueue(MockResponse().setBody(gson.toJson(signedResponse)))

        val api = createApi(signaturePublicKey = publicKeyBase64)
        try {
            api.fetchConfig(1)
            fail("Expected SecurityException for missing expiresAt")
        } catch (e: SecurityException) {
            assertTrue(e.message!!.contains("expiresAt"))
        }
    }

    @Test
    fun `fetchConfig rejects signed config with expired window`() = runTest {
        val ecKeyPair = TestCertUtil.generateEcKeyPair()
        val publicKeyBase64 = Base64.getEncoder().encodeToString(ecKeyPair.public.encoded)

        // expiresAt in the past — captured-and-replayed signed payload after
        // its freshness window has elapsed. Even though signature is valid,
        // client must refuse to apply.
        val now = System.currentTimeMillis()
        val config = CertificateConfig(
            version = 5,
            pins = listOf(HostPin("a.com", listOf("p1", "p2"), version = 5)),
            issuedAt = now - 86_400_000L,
            expiresAt = now - 60_000L
        )
        val payload = gson.toJson(config)
        val signature = TestCertUtil.signPayload(payload, ecKeyPair.private)
        val signedResponse = SignedConfigResponse(payload = payload, signature = signature)
        server.enqueue(MockResponse().setBody(gson.toJson(signedResponse)))

        val api = createApi(signaturePublicKey = publicKeyBase64)
        try {
            api.fetchConfig(1)
            fail("Expected SecurityException for expired config")
        } catch (e: SecurityException) {
            assertTrue(e.message!!.contains("expired") || e.message!!.contains("replay"))
        }
    }

    @Test
    fun `fetchConfig with invalid signature throws SecurityException`() = runTest {
        val ecKeyPair = TestCertUtil.generateEcKeyPair()
        val publicKeyBase64 = Base64.getEncoder().encodeToString(ecKeyPair.public.encoded)

        val signedResponse = SignedConfigResponse(
            payload = """{"version":1,"pins":[]}""",
            signature = "aW52YWxpZHNpZ25hdHVyZQ=="  // invalid signature
        )
        server.enqueue(MockResponse().setBody(gson.toJson(signedResponse)))

        val api = createApi(signaturePublicKey = publicKeyBase64)

        try {
            api.fetchConfig(0)
            fail("Expected SecurityException")
        } catch (e: SecurityException) {
            assertTrue(e.message!!.contains("tampering"))
        }
    }

    @Test
    fun `fetchConfig passes currentVersion as query parameter`() = runTest {
        val config = CertificateConfig(
            version = 1,
            pins = listOf(HostPin("a.com", listOf("h1", "h2")))
        )
        server.enqueue(MockResponse().setBody(gson.toJson(config)))

        val api = createApi()
        api.fetchConfig(42)

        val request = server.takeRequest()
        assertTrue(request.requestUrl.toString().contains("currentVersion=42"))
    }

    @Test
    fun `downloadHostClientCert returns binary bytes`() = runTest {
        val expectedBytes = byteArrayOf(0x50, 0x4B, 0x03, 0x04, 0x10, 0x20)
        server.enqueue(
            MockResponse()
                .setBody(okio.Buffer().write(expectedBytes))
                .setHeader("Content-Type", "application/octet-stream")
        )

        val api = createApi()
        val result = api.downloadHostClientCert("host.com")

        assertArrayEquals(expectedBytes, result)
    }

    @Test
    fun `downloadHostClientCert constructs correct URL path`() = runTest {
        server.enqueue(
            MockResponse()
                .setBody(okio.Buffer().write(byteArrayOf(0x01)))
                .setHeader("Content-Type", "application/octet-stream")
        )

        val api = createApi()
        api.downloadHostClientCert("api.example.com")

        val request = server.takeRequest()
        assertTrue(request.path!!.contains("api/v1/client-certs/api.example.com/download"))
    }

    // ── P12 passwords: negotiated per response, never carried by the app ──

    private fun opens(p12: ByteArray, password: String) =
        runCatching { java.security.KeyStore.getInstance("PKCS12").load(p12.inputStream(), password.toCharArray()) }.isSuccess

    @Test
    fun `a host client certificate sent with a one-off password comes back under the block password`() = runTest {
        val oneOff = TestCertUtil.generateSelfSigned(cn = "host-client", password = "one-off-7Qx").p12Bytes
        server.enqueue(
            MockResponse()
                .setBody(okio.Buffer().write(oneOff))
                .setHeader("Content-Type", "application/octet-stream")
                .setHeader("X-P12-Password", "one-off-7Qx")
        )
        val api = DefaultCertificateConfigApi(
            configUrl = server.url("/").toString(),
            bootstrapPins = listOf(HostPin("test.com", listOf("h1", "h2"))),
            sslManager = sslManager,
            clientKeyPassword = "block-pass"
        )
        val bytes = api.downloadHostClientCert("host.com")

        assertEquals("p12password", server.takeRequest().getHeader("X-PinVault-Features"))
        assertTrue(opens(bytes, "block-pass"))
        assertFalse(opens(bytes, "one-off-7Qx"))
    }

    @Test
    fun `enrollment asks for a one-off password and returns it with the bundle`() = runTest {
        val bundle = TestCertUtil.generateSelfSigned(cn = "device", password = "one-off-9Kz").p12Bytes
        server.enqueue(
            MockResponse()
                .setBody(okio.Buffer().write(bundle))
                .setHeader("X-P12-SHA256", "hash")
                .setHeader("X-P12-Password", "one-off-9Kz")
        )
        val result = createApi().enroll(token = "t", deviceId = null, deviceAlias = null, deviceUid = null)

        assertEquals("p12password", server.takeRequest().getHeader("X-PinVault-Features"))
        assertEquals("one-off-9Kz", result.p12Password)
        assertFalse("the password stays out of logs", result.toString().contains("one-off-9Kz"))
    }

    // ── Several signers and signing-key sets on the wire ────────────────────

    private fun apiWithTrust(trust: io.github.umutcansu.pinvault.crypto.SignatureTrust) = DefaultCertificateConfigApi(
        configUrl = server.url("/").toString(),
        bootstrapPins = listOf(HostPin("test.com", listOf("h1", "h2"))),
        sslManager = sslManager,
        signatureTrust = trust
    )

    private fun freshConfigPayload(version: Int = 7): String {
        val now = System.currentTimeMillis()
        return gson.toJson(
            CertificateConfig(
                version = version,
                pins = listOf(HostPin("secure.example.com", listOf("pin1", "pin2"), version = version)),
                issuedAt = now,
                expiresAt = now + 3600_000L
            )
        )
    }

    private fun b64(key: java.security.PublicKey) = Base64.getEncoder().encodeToString(key.encoded)

    @Test
    fun `fetchConfig accepts an envelope carrying all signatures for a 2-of-2 block`() = runTest {
        val k1 = TestCertUtil.generateEcKeyPair()
        val k2 = TestCertUtil.generateEcKeyPair()
        val trust = io.github.umutcansu.pinvault.crypto.SignatureTrust(
            "default", listOf(b64(k1.public), b64(k2.public)), 2, emptyList(), 1, null
        )
        val payload = freshConfigPayload()
        val first = TestCertUtil.signPayload(payload, k1.private)
        val second = TestCertUtil.signPayload(payload, k2.private)

        // Only the legacy single field → one signer → rejected.
        server.enqueue(MockResponse().setBody(gson.toJson(SignedConfigResponse(payload, first))))
        try {
            apiWithTrust(trust).fetchConfig(1)
            fail("Expected SecurityException for 1 of 2 signatures")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("1 of 2 required signatures valid"))
        }

        server.enqueue(
            MockResponse().setBody(
                gson.toJson(
                    SignedConfigResponse(
                        payload = payload,
                        signature = first,
                        signatures = listOf(
                            io.github.umutcansu.pinvault.model.SignatureEntry(signature = first),
                            io.github.umutcansu.pinvault.model.SignatureEntry(signature = second)
                        )
                    )
                )
            )
        )
        assertEquals(7, apiWithTrust(trust).fetchConfig(1).version)
    }

    @Test
    fun `fetchConfig applies a key set and accepts a config signed by the key it introduces`() = runTest {
        val oldKey = TestCertUtil.generateEcKeyPair()
        val newKey = TestCertUtil.generateEcKeyPair()
        val recovery = TestCertUtil.generateEcKeyPair()
        val trust = io.github.umutcansu.pinvault.crypto.SignatureTrust(
            "default", listOf(b64(oldKey.public)), 1, listOf(b64(recovery.public)), 1, null
        )
        val keySetPayload = """{"type":"pinvault-signing-keys","version":1,"keys":["${b64(newKey.public)}"]}"""
        val keySet = io.github.umutcansu.pinvault.model.SignedKeySet(
            keySetPayload,
            listOf(io.github.umutcansu.pinvault.model.SignatureEntry(signature = TestCertUtil.signPayload(keySetPayload, recovery.private)))
        )
        val payload = freshConfigPayload()
        server.enqueue(
            MockResponse().setBody(
                gson.toJson(SignedConfigResponse(payload, TestCertUtil.signPayload(payload, newKey.private), signingKeys = keySet))
            )
        )

        assertEquals(7, apiWithTrust(trust).fetchConfig(1).version)
        assertEquals(1, trust.keySetVersion())

        // The old key is revoked from now on, even without a set in the response.
        val next = freshConfigPayload(version = 8)
        server.enqueue(MockResponse().setBody(gson.toJson(SignedConfigResponse(next, TestCertUtil.signPayload(next, oldKey.private)))))
        try {
            apiWithTrust(trust).fetchConfig(7)
            fail("Expected SecurityException for a revoked key")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("revoked by signing-key set v1"))
        }
    }

    @Test
    fun `fetchConfig rejects the whole response when its key set is forged`() = runTest {
        val signingKey = TestCertUtil.generateEcKeyPair()
        val recovery = TestCertUtil.generateEcKeyPair()
        val attacker = TestCertUtil.generateEcKeyPair()
        val trust = io.github.umutcansu.pinvault.crypto.SignatureTrust(
            "default", listOf(b64(signingKey.public)), 1, listOf(b64(recovery.public)), 1, null
        )
        val keySetPayload = """{"type":"pinvault-signing-keys","version":5,"keys":["${b64(attacker.public)}"]}"""
        val forged = io.github.umutcansu.pinvault.model.SignedKeySet(
            keySetPayload,
            listOf(io.github.umutcansu.pinvault.model.SignatureEntry(signature = TestCertUtil.signPayload(keySetPayload, signingKey.private)))
        )
        val payload = freshConfigPayload()
        server.enqueue(
            MockResponse().setBody(
                gson.toJson(SignedConfigResponse(payload, TestCertUtil.signPayload(payload, signingKey.private), signingKeys = forged))
            )
        )

        try {
            apiWithTrust(trust).fetchConfig(1)
            fail("Expected SecurityException for a forged key set")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("Signing-key set rejected"))
        }
        assertEquals(0, trust.keySetVersion())
    }

    @Test
    fun `signed config requests advertise what this client understands`() = runTest {
        val key = TestCertUtil.generateEcKeyPair()
        val payload = freshConfigPayload()
        server.enqueue(MockResponse().setBody(gson.toJson(SignedConfigResponse(payload, TestCertUtil.signPayload(payload, key.private)))))

        createApi(signaturePublicKey = b64(key.public)).fetchConfig(1)

        val features = server.takeRequest().getHeader("X-PinVault-Features").orEmpty().split(',').map { it.trim() }
        assertTrue(features.toString(), features.containsAll(listOf("redelivery", "multisig", "keyset")))
    }

    // ── CSR enrollment and renewal ──────────────────────────────────────────

    private val csr = byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00)
    private val chainJson = """{"clientId":"dev-1","chain":["-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----","-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----"]}"""

    @Test
    fun `enrollWithCsr sends the CSR and the csr feature and reads a PEM chain`() = runTest {
        server.enqueue(
            MockResponse().setBody(chainJson)
                .setHeader("Content-Type", "application/json")
                .setHeader("X-PinVault-Cert-Format", "pem-chain")
        )
        val result = createApi().enrollWithCsr("tok", null, "alias", "uid", csr)

        val request = server.takeRequest()
        assertEquals("/api/v1/client-certs/enroll", request.path)
        // Only csr: without allowServerGeneratedKey() the device must not invite a server-made key.
        assertEquals("csr", request.getHeader("X-PinVault-Features"))
        val body = org.json.JSONObject(request.body.readUtf8())
        assertEquals("tok", body.getString("token"))
        assertEquals("alias", body.getString("deviceAlias"))
        assertEquals(Base64.getEncoder().encodeToString(csr), body.getString("csr"))

        assertTrue(result.isCertificateChain)
        assertEquals(2, result.certificateChainPem!!.size)
        assertEquals(0, result.p12Bytes.size)
    }

    @Test
    fun `a CSR enrollment offers p12password only when the block accepts a server-made key`() = runTest {
        repeat(2) {
            server.enqueue(MockResponse().setBody(chainJson).setHeader("X-PinVault-Cert-Format", "pem-chain"))
        }
        createApi(allowServerGeneratedKey = true).enrollWithCsr("tok", null, "alias", "uid", csr)
        val features = server.takeRequest().getHeader("X-PinVault-Features").orEmpty().split(',').map { it.trim() }
        assertEquals(listOf("p12password", "csr"), features)

        createApi().enrollWithCsr("tok", null, "alias", "uid", csr)
        assertEquals("csr", server.takeRequest().getHeader("X-PinVault-Features"))
        // The P12 path is unchanged.
        assertEquals("p12password", createApi().enrollmentFeatures(csr = false))
    }

    @Test
    fun `enrollment goes to the enrollment URL when one is set`() = runTest {
        val tls = MockWebServer().also { it.start() }
        try {
            tls.enqueue(MockResponse().setBody(chainJson).setHeader("X-PinVault-Cert-Format", "pem-chain"))
            val api = DefaultCertificateConfigApi(
                configUrl = server.url("/").toString(),
                bootstrapPins = listOf(HostPin("test.com", listOf("h1", "h2"))),
                sslManager = sslManager,
                enrollmentUrl = tls.url("/").toString()
            )
            assertTrue(api.enrollWithCsr("tok", null, null, null, csr).isCertificateChain)
            assertEquals("/api/v1/client-certs/enroll", tls.takeRequest().path)
            assertEquals(0, server.requestCount)
        } finally {
            tls.shutdown()
        }
    }

    @Test
    fun `enrollWithCsr falls back to a P12 when the server ignores the CSR`() = runTest {
        val bundle = TestCertUtil.generateSelfSigned(cn = "device", password = "changeit").p12Bytes
        server.enqueue(MockResponse().setBody(okio.Buffer().write(bundle)).setHeader("X-P12-SHA256", "hash"))

        val result = createApi().enrollWithCsr("tok", null, null, null, csr)

        assertFalse(result.isCertificateChain)
        assertArrayEquals(bundle, result.p12Bytes)
        assertEquals("hash", result.p12Hash)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `a refused enrollment carries the server's reason`() = runTest {
        server.enqueue(
            MockResponse().setResponseCode(409).setHeader("Content-Type", "application/json")
                .setBody("""{"error":"device_already_enrolled","message":"This device is enrolled under another client id."}""")
        )
        try {
            createApi().enrollWithCsr("tok", null, null, "uid", csr)
            fail("expected a refusal")
        } catch (e: EnrollmentRefusedException) {
            assertEquals(409, e.httpStatus)
            assertEquals("device_already_enrolled", e.serverError)
            assertEquals("This device is enrolled under another client id.", e.serverMessage)
            assertEquals(EnrollmentRefusal.DEVICE_ALREADY_ENROLLED, e.refusal)
        }
    }

    @Test
    fun `a refusal without a JSON body still says it was refused`() = runTest {
        server.enqueue(MockResponse().setResponseCode(413).setBody("<html>too large</html>"))
        try {
            createApi().enroll("tok", null, null, null)
            fail("expected a refusal")
        } catch (e: EnrollmentRefusedException) {
            assertEquals(413, e.httpStatus)
            assertNull(e.serverError)
            assertEquals(EnrollmentRefusal.OTHER, e.refusal)
        }
    }

    @Test
    fun `a server error is a failure, not a refusal`() = runTest {
        server.enqueue(MockResponse().setResponseCode(503).setBody("""{"error":"busy"}"""))
        try {
            createApi().enrollWithCsr("tok", null, null, null, csr)
            fail("expected an exception")
        } catch (e: EnrollmentRefusedException) {
            fail("a 5xx is no refusal: ${e.message}")
        } catch (e: Exception) {
            assertTrue(e.message!!.contains("503"))
        }
    }

    @Test
    fun `refusals map to what the app can do about them`() {
        assertEquals(EnrollmentRefusal.INVALID_TOKEN, EnrollmentRefusedException(401, "Gecersiz token").refusal)
        assertEquals(EnrollmentRefusal.REVOKED, EnrollmentRefusedException(403, "revoked").refusal)
        assertEquals(
            EnrollmentRefusal.TOKEN_REQUIRED,
            EnrollmentRefusedException(403, "Token required for enrollment. Generate a token via management API").refusal
        )
        assertEquals(EnrollmentRefusal.DEVICE_ALREADY_ENROLLED, EnrollmentRefusedException(409, "device_already_enrolled").refusal)
        assertEquals(EnrollmentRefusal.REJECTED, EnrollmentRefusedException(403, "enrollment_rejected").refusal)
        assertEquals(EnrollmentRefusal.LIMIT_REACHED, EnrollmentRefusedException(403, "enrollment_limit_reached").refusal)
        assertEquals(EnrollmentRefusal.EXPIRED, EnrollmentRefusedException(410, "enrollment_request_expired").refusal)
        assertEquals(EnrollmentRefusal.OTHER, EnrollmentRefusedException(429, "too_many_pending_requests").refusal)
        assertEquals(EnrollmentRefusal.OTHER, EnrollmentRefusedException(400, "invalid_csr").refusal)
        assertEquals(EnrollmentRefusal.DEVICE_ALREADY_ENROLLED, EnrollmentRefusedException(409, "identity_already_enrolled").refusal)
        EnrollmentRefusedException(403, "csr_required", "Open enrollment issues certificates only over a CSR").let {
            assertEquals(EnrollmentRefusal.CSR_REQUIRED, it.refusal)
            assertEquals("Open enrollment issues certificates only over a CSR", it.serverMessage)
        }
        assertEquals(EnrollmentRefusal.ATTESTATION_FAILED, EnrollmentRefusedException(403, "attestation_required").refusal)
        assertEquals(EnrollmentRefusal.ATTESTATION_FAILED, EnrollmentRefusedException(403, "attestation_invalid", "challenge_mismatch").refusal)
    }

    @Test
    fun `a 202 means the device waits for approval, with the request id`() = runTest {
        server.enqueue(
            MockResponse().setResponseCode(202).setHeader("Content-Type", "application/json").setHeader("Retry-After", "15")
                .setBody("""{"status":"pending","requestId":"r-123","clientId":"field-7k2m9x","message":"Waiting for an administrator."}""")
        )
        try {
            createApi().enrollWithCsr("K7QM2-XRT9V-4NWDP-J6E8B-HC3MA", null, "Pixel", "uid", csr)
            fail("expected to wait")
        } catch (e: io.github.umutcansu.pinvault.model.EnrollmentPendingException) {
            assertEquals("r-123", e.requestId)
            assertEquals("field-7k2m9x", e.clientId)
            assertEquals("Waiting for an administrator.", e.serverMessage)
            assertEquals(15, e.retryAfterSeconds)
        }
    }

    @Test
    fun `a 202 without a request id is a failure`() = runTest {
        server.enqueue(MockResponse().setResponseCode(202).setBody("""{"status":"pending"}"""))
        try {
            createApi().enrollWithCsr("code", null, null, null, csr)
            fail("expected an exception")
        } catch (e: io.github.umutcansu.pinvault.model.EnrollmentPendingException) {
            fail("no request id to ask again with: ${e.message}")
        } catch (e: Exception) {
            assertTrue(e.message!!.contains("requestId"))
        }
    }

    @Test
    fun `asking again sends the request id with the CSR and no token`() = runTest {
        server.enqueue(MockResponse().setBody(chainJson).setHeader("X-PinVault-Cert-Format", "pem-chain"))
        val result = createApi().enrollWithCsr(null, null, "Pixel", "uid", csr, requestId = "r-123")

        val body = org.json.JSONObject(server.takeRequest().body.readUtf8())
        assertEquals("r-123", body.getString("requestId"))
        assertFalse(body.has("token"))
        assertEquals(Base64.getEncoder().encodeToString(csr), body.getString("csr"))
        assertTrue(result.isCertificateChain)
    }

    @Test
    fun `enrollWithCsr rejects a chain answer without a chain`() = runTest {
        server.enqueue(MockResponse().setBody("""{"clientId":"x"}""").setHeader("X-PinVault-Cert-Format", "pem-chain"))
        try {
            createApi().enrollWithCsr("tok", null, null, null, csr)
            fail("expected an exception")
        } catch (e: Exception) {
            assertTrue(e.message!!.contains("chain"))
        }
    }

    @Test
    fun `renewClientCert over the block returns the issued chain`() = runTest {
        server.enqueue(MockResponse().setBody(chainJson))
        val response = createApi().renewClientCert("dev-1", csr, null)

        val request = server.takeRequest()
        assertEquals("/api/v1/client-certs/renew", request.path)
        assertEquals("csr", request.getHeader("X-PinVault-Features"))
        val body = org.json.JSONObject(request.body.readUtf8())
        assertEquals("dev-1", body.getString("clientId"))
        assertEquals(Base64.getEncoder().encodeToString(csr), body.getString("csr"))

        val issued = response as io.github.umutcansu.pinvault.model.ClientCertRenewalResponse.Issued
        assertEquals(2, issued.certificateChainPem.size)
    }

    @Test
    fun `renewClientCert uses the recovery URL verbatim when given`() = runTest {
        val recovery = MockWebServer().also { it.start() }
        try {
            recovery.enqueue(MockResponse().setBody(chainJson))
            val response = createApi().renewClientCert("dev-1", csr, recovery.url("/recover/").toString())

            assertEquals(0, server.requestCount)
            assertEquals("/recover/api/v1/client-certs/renew", recovery.takeRequest().path)
            assertTrue(response is io.github.umutcansu.pinvault.model.ClientCertRenewalResponse.Issued)
        } finally {
            recovery.shutdown()
        }
    }

    @Test
    fun `a clientCertEndpoint with a trailing slash never yields a double slash`() = runTest {
        val api = DefaultCertificateConfigApi(
            configUrl = server.url("/").toString(),
            clientCertEndpoint = "x/",
            bootstrapPins = listOf(HostPin("test.com", listOf("h1", "h2"))),
            sslManager = sslManager
        )
        server.enqueue(MockResponse().setBody(chainJson))
        api.renewClientCert("dev-1", csr, null)
        assertEquals("/x/renew", server.takeRequest().path)

        server.enqueue(MockResponse().setBody(okio.Buffer().write(byteArrayOf(0x01))).setHeader("Content-Type", "application/octet-stream"))
        api.downloadHostClientCert("api.example.com")
        assertEquals("/x/api.example.com/download", server.takeRequest().path)
    }

    @Test
    fun `renewClientCert maps 403 reenroll_required, 404 unsupported and other codes to failures`() = runTest {
        val api = createApi()

        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"reenroll_required","message":"revoked"}"""))
        val refused = api.renewClientCert("dev-1", csr) as io.github.umutcansu.pinvault.model.ClientCertRenewalResponse.ReenrollRequired
        assertEquals("revoked", refused.reason)

        server.enqueue(MockResponse().setResponseCode(404))
        assertEquals(io.github.umutcansu.pinvault.model.ClientCertRenewalResponse.Unsupported, api.renewClientCert("dev-1", csr))

        server.enqueue(MockResponse().setResponseCode(429).setBody("""{"error":"rate_limited"}"""))
        try {
            api.renewClientCert("dev-1", csr)
            fail("expected an exception")
        } catch (e: Exception) {
            assertTrue(e.message!!.contains("429"))
        }

        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"something_else"}"""))
        try {
            api.renewClientCert("dev-1", csr)
            fail("expected an exception")
        } catch (e: Exception) {
            assertTrue(e.message!!.contains("403"))
        }
    }

    @Test
    fun `rebuildBootstrapClient asks the SSL manager for a fresh client and requests use it`() = runTest {
        val api = createApi()
        io.mockk.verify(exactly = 1) { sslManager.buildBootstrapClient(any()) }

        api.rebuildBootstrapClient()
        io.mockk.verify(exactly = 2) { sslManager.buildBootstrapClient(any()) }

        // Retrofit calls resolve the client per request, so they keep working after a rebuild.
        server.enqueue(MockResponse().setBody("""{"status":"ok"}"""))
        assertTrue(api.healthCheck())
    }

    @Test
    fun `registerDevicePublicKey sends the key proof headers only when it has a proof`() = runTest {
        server.enqueue(MockResponse().setBody("""{"registered":"true"}"""))
        server.enqueue(MockResponse().setBody("""{"registered":"true"}"""))
        val api = createApi()

        api.registerDevicePublicKey("android-07", "PEM")
        val plain = server.takeRequest()
        assertEquals("/api/v1/vault/devices/android-07/public-key", plain.path)
        assertNull(plain.getHeader("X-Vault-Key"))
        assertNull(plain.getHeader("X-Vault-Token"))

        api.registerDevicePublicKey("android-07", "PEM", DeviceKeyProof("secret-model", "tok-123"))
        val proven = server.takeRequest()
        assertEquals("secret-model", proven.getHeader("X-Vault-Key"))
        assertEquals("tok-123", proven.getHeader("X-Vault-Token"))
    }

    @Test
    fun `registerDevicePublicKey reports a refused key change and a foreign certificate`() = runTest {
        server.enqueue(MockResponse().setResponseCode(409).setBody("""{"error":"key_change_requires_proof"}"""))
        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"device_identity_mismatch"}"""))
        val api = createApi()

        val conflict = runCatching { api.registerDevicePublicKey("android-07", "PEM") }.exceptionOrNull()
        assertTrue(conflict?.message.orEmpty(), conflict?.message.orEmpty().contains("409"))
        val foreign = runCatching { api.registerDevicePublicKey("android-07", "PEM") }.exceptionOrNull()
        assertTrue(foreign?.message.orEmpty(), foreign?.message.orEmpty().contains("403"))
    }

    @Test
    fun `user-auth registration sends the purpose and the attestation chain, leaf first`() = runTest {
        server.enqueue(MockResponse().setBody("""{"registered":"true"}"""))
        server.enqueue(MockResponse().setBody("""{"registered":"true"}"""))
        val api = createApi()

        api.registerUserAuthPublicKey("android-07", "PEM", listOf("bGVhZg==", "cm9vdA=="))
        val body = org.json.JSONObject(server.takeRequest().body.readUtf8())
        assertEquals("user_auth", body.getString("purpose"))
        assertEquals("RSA-OAEP-SHA256", body.getString("algorithm"))
        val chain = body.getJSONArray("attestationChain")
        assertEquals(listOf("bGVhZg==", "cm9vdA=="), (0 until chain.length()).map { chain.getString(it) })

        api.registerUserAuthPublicKey("android-07", "PEM", emptyList())
        assertFalse("no chain, no field", org.json.JSONObject(server.takeRequest().body.readUtf8()).has("attestationChain"))
    }

    @Test
    fun `user-auth registration refusals say what to do`() = runTest {
        server.enqueue(MockResponse().setResponseCode(409).setBody("""{"error":"user_auth_key_exists"}"""))
        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"attestation_required"}"""))
        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"attestation_invalid","reason":"challenge mismatch"}"""))
        server.enqueue(MockResponse().setResponseCode(409).setBody("""{"error":"key_change_requires_proof"}"""))
        val api = createApi()

        val exists = runCatching { api.registerUserAuthPublicKey("android-07", "PEM", listOf("bGVhZg==")) }.exceptionOrNull()
        assertTrue(exists is UserAuthKeyRefusedException)
        assertTrue(exists!!.message, exists.message!!.contains("administrator must reset this device's user-auth key"))
        val required = runCatching { api.registerUserAuthPublicKey("android-07", "PEM", emptyList()) }.exceptionOrNull()
        assertTrue(required!!.message, required.message!!.contains("attestation_required"))
        val invalid = runCatching { api.registerUserAuthPublicKey("android-07", "PEM", listOf("bGVhZg==")) }.exceptionOrNull()
        assertTrue(invalid!!.message, invalid.message!!.contains("attestation_invalid") && invalid.message!!.contains("challenge mismatch"))
        val other = runCatching { api.registerUserAuthPublicKey("android-07", "PEM", emptyList()) }.exceptionOrNull()
        assertFalse(other is UserAuthKeyRefusedException)
        assertTrue(other!!.message, other.message!!.contains("409"))
    }

    @Test
    fun `a key proof never prints its token`() {
        assertFalse(DeviceKeyProof("secret-model", "tok-123").toString().contains("tok-123"))
    }

    // ── Enrollment key attestation ──────────────────────────────────────

    private fun chainAnswer() = MockResponse().setBody(chainJson).setHeader("X-PinVault-Cert-Format", "pem-chain")

    @Test
    fun `a CSR enrollment carries the key's attestation chain, leaf first, on every path`() = runTest {
        repeat(3) { server.enqueue(chainAnswer()) }
        val api = createApi()
        val attestation = listOf("bGVhZg==", "aW50ZXJtZWRpYXRl", "cm9vdA==")

        // A token or an enrollment code: the device id travels as deviceUid.
        api.enrollWithCsr("tok", null, "Pixel", "android-07", csr, null, attestation)
        // No token (open mode, an application without a code): deviceId and deviceUid.
        api.enrollWithCsr(null, "android-07", "Pixel", "android-07", csr, null, attestation)
        // Asking again for a request that waits for approval: the same key, the same chain.
        api.enrollWithCsr(null, null, "Pixel", "android-07", csr, "r-123", attestation)

        repeat(3) { round ->
            val body = org.json.JSONObject(server.takeRequest().body.readUtf8())
            val sent = body.getJSONArray("attestationChain")
            assertEquals("request $round", attestation, (0 until sent.length()).map { sent.getString(it) })
            assertEquals("android-07", body.getString("deviceUid"))
            assertTrue(body.has("csr"))
        }
    }

    @Test
    fun `no attestation chain, no field`() = runTest {
        server.enqueue(chainAnswer())
        server.enqueue(chainAnswer())
        val api = createApi()
        api.enrollWithCsr("tok", null, null, "uid", csr, null, emptyList())
        api.enrollWithCsr("tok", null, null, "uid", csr)      // the method written against 2.1
        repeat(2) { assertFalse(org.json.JSONObject(server.takeRequest().body.readUtf8()).has("attestationChain")) }
    }

    @Test
    fun `attestation refusals carry the server's reason`() = runTest {
        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"attestation_required"}"""))
        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"attestation_invalid","reason":"not_hardware_backed"}"""))
        val api = createApi()

        val required = runCatching { api.enrollWithCsr("tok", null, null, "uid", csr, null, emptyList()) }.exceptionOrNull()
        assertEquals(EnrollmentRefusal.ATTESTATION_FAILED, (required as EnrollmentRefusedException).refusal)
        assertEquals("attestation_required", required.serverError)

        val invalid = runCatching { api.enrollWithCsr("tok", null, null, "uid", csr, null, listOf("bGVhZg==")) }.exceptionOrNull()
        assertEquals(EnrollmentRefusal.ATTESTATION_FAILED, (invalid as EnrollmentRefusedException).refusal)
        assertEquals("attestation_invalid", invalid.serverError)
        assertEquals("the reason reaches Refused.message", "not_hardware_backed", invalid.serverMessage)
    }

    // ── Vault signatures that name the Config API (v2) ──────────────────

    @Test
    fun `a vault download reads the v2 signature headers next to the v1 ones`() = runTest {
        server.enqueue(
            MockResponse().setBody("content")
                .setHeader("X-Vault-Version", "4")
                .setHeader("X-Vault-Signature", "djE=")
                .setHeader("X-Vault-Signatures", "k1:djE=")
                .setHeader("X-Vault-Signature-V2", "djI=")
                .setHeader("X-Vault-Signatures-V2", "k1:djI=, k2:djJi")
        )
        val response = createApi().downloadVaultFileWithMeta("api/v1/vault/flags")

        assertEquals("djE=", response.signature)
        assertEquals(listOf(io.github.umutcansu.pinvault.model.SignatureEntry("k1", "djE=")), response.signatures)
        assertEquals("djI=", response.signatureV2)
        assertEquals(
            listOf(
                io.github.umutcansu.pinvault.model.SignatureEntry("k1", "djI="),
                io.github.umutcansu.pinvault.model.SignatureEntry("k2", "djJi")
            ),
            response.signaturesV2
        )
    }

    @Test
    fun `a server without v2 headers leaves them null`() = runTest {
        server.enqueue(MockResponse().setBody("content").setHeader("X-Vault-Version", "4").setHeader("X-Vault-Signature", "djE="))
        val response = createApi().downloadVaultFileWithMeta("api/v1/vault/flags")
        assertNull(response.signatureV2)
        assertNull(response.signaturesV2)
    }

    // ── Bodies are read with a ceiling (L-13) ───────────────────────────

    private val oneMiB = 1L shl 20

    private fun apiWithLimits(vaultBodyLimit: Long) = DefaultCertificateConfigApi(
        configUrl = server.url("/").toString(),
        bootstrapPins = listOf(HostPin("test.com", listOf("h1", "h2"))),
        sslManager = sslManager,
        vaultBodyLimit = vaultBodyLimit
    )

    @Test
    fun `a config body over 1 MiB is refused by its Content-Length before it is read`() = runTest {
        server.enqueue(MockResponse().setBody(okio.Buffer().write(ByteArray((oneMiB + 1).toInt()) { ' '.code.toByte() })))

        try {
            createApi().fetchConfig(1)
            fail("expected the body to be refused")
        } catch (e: io.github.umutcansu.pinvault.internal.ResponseTooLargeException) {
            assertEquals(oneMiB, e.maxBytes)
            assertEquals(oneMiB + 1, e.declared)
        }
    }

    @Test
    fun `a chunked config body is cut off at the limit while it is read`() = runTest {
        // No Content-Length: the refusal can only come from counting.
        server.enqueue(MockResponse().setChunkedBody(okio.Buffer().write(ByteArray((oneMiB + 1).toInt()) { ' '.code.toByte() }), 16 * 1024))

        try {
            createApi().fetchConfig(1)
            fail("expected the body to be refused")
        } catch (e: io.github.umutcansu.pinvault.internal.ResponseTooLargeException) {
            assertNull("not from a declared length", e.declared)
        }
    }

    @Test
    fun `a vault download over its limit is refused, declared or chunked, and one at the limit is read`() = runTest {
        val api = apiWithLimits(vaultBodyLimit = 1_000)

        server.enqueue(MockResponse().setBody(okio.Buffer().write(ByteArray(1_001))).setHeader("X-Vault-Version", "4"))
        try {
            api.downloadVaultFileWithMeta("api/v1/vault/model")
            fail("expected the body to be refused")
        } catch (e: io.github.umutcansu.pinvault.internal.ResponseTooLargeException) {
            assertEquals(1_001L, e.declared)
        }

        server.enqueue(MockResponse().setChunkedBody(okio.Buffer().write(ByteArray(1_001)), 256).setHeader("X-Vault-Version", "4"))
        try {
            api.downloadVaultFileWithMeta("api/v1/vault/model")
            fail("expected the body to be refused")
        } catch (e: io.github.umutcansu.pinvault.internal.ResponseTooLargeException) {
            assertNull(e.declared)
        }

        server.enqueue(MockResponse().setBody(okio.Buffer().write(ByteArray(1_000))).setHeader("X-Vault-Version", "4"))
        assertEquals(1_000, api.downloadVaultFileWithMeta("api/v1/vault/model").content.size)

        // The one-argument download reads with the same ceiling.
        server.enqueue(MockResponse().setBody(okio.Buffer().write(ByteArray(1_001))))
        try {
            api.downloadVaultFile("api/v1/vault/model")
            fail("expected the body to be refused")
        } catch (e: io.github.umutcansu.pinvault.internal.ResponseTooLargeException) {
            assertEquals(1_000L, e.maxBytes)
        }
    }

    @Test
    fun `a long error body is cut, not refused, so the status still reaches the router`() = runTest {
        server.enqueue(MockResponse().setResponseCode(412).setBody(okio.Buffer().write(ByteArray(5_000) { 'x'.code.toByte() })))

        try {
            apiWithLimits(vaultBodyLimit = 1_000).downloadVaultFileWithMeta("api/v1/vault/model")
            fail("expected the refusal")
        } catch (e: VaultFetchHttpException) {
            assertEquals(412, e.code)
            assertEquals(200, e.body!!.length)
        }
    }

    @Test
    fun `an oversized P12 or enrollment answer is refused`() = runTest {
        val tooBig = okio.Buffer().write(ByteArray((256 shl 10) + 1))
        server.enqueue(MockResponse().setBody(tooBig.clone()).setHeader("Content-Type", "application/octet-stream"))
        server.enqueue(MockResponse().setBody(tooBig.clone()).setHeader("X-P12-SHA256", "hash"))
        val api = createApi()

        val p12 = runCatching { api.downloadHostClientCert("host.com") }.exceptionOrNull()
        assertTrue("$p12", p12 is io.github.umutcansu.pinvault.internal.ResponseTooLargeException)
        val enrollment = runCatching { api.enroll("tok", null, null, null) }.exceptionOrNull()
        assertTrue("$enrollment", enrollment is io.github.umutcansu.pinvault.internal.ResponseTooLargeException)
    }
}
