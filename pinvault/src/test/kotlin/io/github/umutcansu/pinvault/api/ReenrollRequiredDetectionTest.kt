package io.github.umutcansu.pinvault.api

import io.github.umutcansu.pinvault.model.ClientCertRenewalResponse
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.ssl.DynamicSSLManager
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * A revoked identity is answered `403 {"error":"reenroll_required"}` on every
 * mTLS request. Every request of a Config API reports it — not only renewal,
 * which used to be the only place it was read.
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class ReenrollRequiredDetectionTest {

    private lateinit var server: MockWebServer
    private val reasons = mutableListOf<String>()

    /** What each refused connection had presented as its client certificate; null = none. */
    private val presentedCertificates = mutableListOf<java.security.cert.X509Certificate?>()

    /** What each connection refused as `device_identity_mismatch` had presented. */
    private val notBound = mutableListOf<java.security.cert.X509Certificate?>()

    private val mismatch = MockResponse().setResponseCode(403)
        .setBody("""{"error":"device_identity_mismatch","message":"The client certificate does not belong to device dev-1."}""")

    private val revoked = MockResponse().setResponseCode(403)
        .setBody("""{"error":"reenroll_required","message":"This identity was revoked."}""")

    @Before
    fun setUp() {
        server = MockWebServer()
        server.start()
    }

    @After
    fun tearDown() {
        server.shutdown()
    }

    private fun createApi(): DefaultCertificateConfigApi {
        val sslManager = mockk<DynamicSSLManager>()
        // The real manager adds the interceptor to its bootstrap client; so does this one.
        every { sslManager.buildBootstrapClient(any(), any()) } answers {
            OkHttpClient.Builder().apply { secondArg<Interceptor?>()?.let { addInterceptor(it) } }.build()
        }
        return DefaultCertificateConfigApi(
            configUrl = server.url("/").toString(),
            bootstrapPins = listOf(HostPin("test.com", listOf("h1", "h2"))),
            sslManager = sslManager,
            onReenrollRequired = { reason, presented ->
                reasons += reason
                presentedCertificates += presented
            },
            onDeviceIdNotBound = { presented -> notBound += presented }
        )
    }

    private suspend fun expectFailure(block: suspend () -> Unit) {
        try {
            block()
            fail("The refused request should still fail")
        } catch (_: Exception) {
        }
    }

    @Test
    fun `config fetch refused as reenroll_required is reported`() = runTest {
        server.enqueue(revoked)
        expectFailure { createApi().fetchConfig(currentVersion = 3) }
        assertEquals(listOf("This identity was revoked."), reasons)
        // No client certificate on this connection: the listener is told so,
        // and nothing is wiped on the strength of such an answer.
        assertEquals(listOf<java.security.cert.X509Certificate?>(null), presentedCertificates)
    }

    @Test
    fun `vault file download refused as reenroll_required is reported`() = runTest {
        server.enqueue(revoked)
        expectFailure { createApi().downloadVaultFileWithMeta("api/v1/vault/ml-model", deviceId = "dev-1") }
        assertEquals(listOf("This identity was revoked."), reasons)
    }

    @Test
    fun `device key registration refused as reenroll_required is reported`() = runTest {
        server.enqueue(revoked)
        try {
            createApi().registerDevicePublicKey("dev-1", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")
        } catch (_: Exception) {
        }
        assertEquals(listOf("This identity was revoked."), reasons)
    }

    @Test
    fun `a refused renewal is reported and still read as ReenrollRequired`() = runTest {
        server.enqueue(revoked)
        val response = createApi().renewClientCert("dev-1", ByteArray(8))
        // The interceptor only peeks: the renewal code still reads the body.
        assertEquals("This identity was revoked.", (response as ClientCertRenewalResponse.ReenrollRequired).reason)
        assertEquals(listOf("This identity was revoked."), reasons)
    }

    @Test
    fun `a missing message falls back to the error code`() = runTest {
        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"reenroll_required"}"""))
        expectFailure { createApi().fetchConfig(currentVersion = 0) }
        assertEquals(listOf("reenroll_required"), reasons)
    }

    @Test
    fun `other refusals are not reported`() = runTest {
        server.enqueue(MockResponse().setResponseCode(403).setBody("""{"error":"device_identity_mismatch"}"""))
        server.enqueue(MockResponse().setResponseCode(403).setBody("<html>forbidden</html>"))
        server.enqueue(MockResponse().setResponseCode(401).setBody("""{"error":"reenroll_required"}"""))
        server.enqueue(MockResponse().setResponseCode(409).setBody("""{"error":"device_identity_mismatch"}"""))
        val api = createApi()
        repeat(4) { expectFailure { api.fetchConfig(currentVersion = 0) } }
        assertTrue(reasons.isEmpty())
        // The mismatch went to its own hook, and only the 403 one.
        assertEquals(1, notBound.size)
    }

    @Test
    fun `a device id mismatch on a vault download goes to its own hook, not the re-enroll one`() = runTest {
        server.enqueue(mismatch)
        expectFailure { createApi().downloadVaultFileWithMeta("api/v1/vault/ml-model", deviceId = "dev-1") }
        assertTrue(reasons.isEmpty())
        // No client certificate on this connection: the client is told so and ignores it.
        assertEquals(listOf<java.security.cert.X509Certificate?>(null), notBound)
    }

    @Test
    fun `the app hears the code of a mismatch, never the server's message`() {
        val event = io.github.umutcansu.pinvault.PinVault.deviceIdNotBoundEvent("api")
        assertEquals(ClientCertRenewalStatus.DEVICE_ID_NOT_BOUND, event.status)
        assertEquals("device_identity_mismatch", event.failureReason)
        assertEquals("api", event.configApiId)
        assertEquals(0L, event.notAfterEpochMs)
        assertEquals(null, event.via)
    }

    @Test
    fun `a device id mismatch on device key registration is reported`() = runTest {
        server.enqueue(mismatch)
        try {
            createApi().registerDevicePublicKey("dev-1", "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----")
        } catch (_: Exception) {
        }
        assertEquals(1, notBound.size)
        assertTrue(reasons.isEmpty())
    }
}
