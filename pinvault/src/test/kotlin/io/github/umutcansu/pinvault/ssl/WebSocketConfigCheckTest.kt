package io.github.umutcansu.pinvault.ssl

import io.github.umutcansu.pinvault.internal.BridgeNetworking
import io.github.umutcansu.pinvault.model.CertificateConfig
import io.github.umutcansu.pinvault.model.ConfigExpiredException
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.UnpinnedHostException
import io.github.umutcansu.pinvault.util.TestCertUtil
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.KeyStore
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException

/**
 * OkHttp runs a WebSocket upgrade without network interceptors, so the
 * per-request check ([PinnedConnectionInterceptor]) never saw one: over a
 * pooled connection a `wss://` socket opened after the config had expired.
 * [WebSocketConfigCheck] asks the live config before the upgrade goes out.
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class WebSocketConfigCheckTest {

    private val password = "changeit"
    private val serverCert = TestCertUtil.generateSelfSigned(cn = "localhost", password = password)
    private lateinit var server: MockWebServer
    private lateinit var manager: DynamicSSLManager
    private var now = 1_800_000_000_000L
    private val hour = 3_600_000L

    @Before
    fun setUp() {
        manager = DynamicSSLManager().also { it.clock = { now } }
        server = MockWebServer()
        val ks = KeyStore.getInstance("PKCS12").apply { load(serverCert.p12Bytes.inputStream(), password.toCharArray()) }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, password.toCharArray()) }
        val ctx = SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
        server.useHttps(ctx.socketFactory, false)
        server.start()
    }

    @After
    fun tearDown() = server.shutdown()

    private fun config(expiresAt: Long = 0L, host: String = server.hostName) = CertificateConfig(
        version = 1,
        pins = listOf(HostPin(host, listOf(serverCert.sha256Pin, serverCert.sha256Pin), version = 1)),
        expiresAt = expiresAt
    )

    private fun appClient(config: () -> CertificateConfig?): OkHttpClient =
        OkHttpClient.Builder().hostnameVerifier { _, _ -> true }
            .also { manager.applyTo(it, config); manager.addWebSocketCheck(it, config) }.build()

    private class Outcome : WebSocketListener() {
        val done = CountDownLatch(1)
        @Volatile var opened: Response? = null
        @Volatile var failure: Throwable? = null

        override fun onOpen(webSocket: WebSocket, response: Response) {
            opened = response
            webSocket.close(1000, null)
            done.countDown()
        }

        override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
            failure = t
            done.countDown()
        }

        fun await() = apply { assertTrue("the listener heard nothing", done.await(5, TimeUnit.SECONDS)) }
    }

    private val serverSide = object : WebSocketListener() {
        override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
            webSocket.close(code, null)
        }
    }

    /** A plain request, so the client has a pooled TLS connection the upgrade can take. */
    private fun warmUp(client: OkHttpClient) {
        server.enqueue(MockResponse().setBody("ok"))
        client.newCall(Request.Builder().url(server.url("/")).build()).execute().use { assertEquals(200, it.code) }
        assertEquals(1, client.connectionPool.connectionCount())
    }

    private fun openSocket(client: OkHttpClient): Outcome {
        server.enqueue(MockResponse().withWebSocketUpgrade(serverSide))
        val outcome = Outcome()
        client.newWebSocket(Request.Builder().url(server.url("/ws")).build(), outcome)
        return outcome.await()
    }

    @Test
    fun `an upgrade within the config's lifetime opens`() {
        val live = config(expiresAt = now + hour)
        val client = appClient { live }
        warmUp(client)
        val outcome = openSocket(client)
        assertNull("${outcome.failure}", outcome.failure)
        assertNotNull(outcome.opened)
    }

    @Test
    fun `an upgrade over a pooled connection is refused once the config has expired`() {
        val live = config(expiresAt = now + hour)
        val client = appClient { live }
        warmUp(client)
        now += 2 * hour

        val outcome = openSocket(client)

        assertNull("the socket must not open on an expired config", outcome.opened)
        val failure = outcome.failure
        assertTrue("same type as a failed handshake: $failure", failure is SSLHandshakeException)
        assertTrue(failure!!.cause!!.cause is ConfigExpiredException)
        assertEquals("only the warm-up request reached the server", 1, server.requestCount)
    }

    @Test
    fun `an upgrade is refused after the config was dropped`() {
        var live: CertificateConfig? = config()
        val client = appClient { live }
        warmUp(client)
        live = null

        val outcome = openSocket(client)

        assertNull(outcome.opened)
        assertTrue("${outcome.failure}", outcome.failure is SSLHandshakeException)
        assertEquals(1, server.requestCount)
    }

    @Test
    fun `an upgrade to a host the config does not cover is refused before anything is sent`() {
        val live = config(host = "api.example.com")
        val client = appClient { live }
        val outcome = openSocket(client)
        assertNull(outcome.opened)
        assertTrue("${outcome.failure?.cause}", outcome.failure?.cause is UnpinnedHostException)
        assertEquals(0, server.requestCount)
    }

    @Test
    fun `an upgrade refused for an expired config is recovered by a refetch, as a request is`() {
        var live = config(expiresAt = now + hour)
        var refetches = 0
        val recovery = PinRecoveryInterceptor(updater = {
            refetches++
            live = config(expiresAt = now + 3 * hour)
            true
        })
        val client = manager.buildDynamicClient({ live }, recoveryInterceptor = recovery)
            .newBuilder().hostnameVerifier { _, _ -> true }.build()
        warmUp(client)
        now += 2 * hour

        val outcome = openSocket(client)

        assertNull("${outcome.failure}", outcome.failure)
        assertNotNull("the socket opens after the refetch", outcome.opened)
        assertEquals(1, refetches)
    }

    // An app client limited to HTTP/1.1 shares its pooled connections with the
    // upgrade (OkHttp's WebSocket call is HTTP/1.1 only, so its address matches).
    @Test
    fun `an http1-only client's pooled connection does not carry an upgrade once its pin is gone`() {
        val rotated = CertificateConfig(
            version = 2,
            pins = listOf(HostPin(server.hostName, listOf(TestCertUtil.generateSelfSigned(cn = "rotated").sha256Pin, TestCertUtil.generateSelfSigned(cn = "rotated2").sha256Pin), version = 2))
        )
        var live: CertificateConfig = config()
        val client = OkHttpClient.Builder().hostnameVerifier { _, _ -> true }
            .protocols(listOf(okhttp3.Protocol.HTTP_1_1))
            .also { manager.applyTo(it) { live }; manager.addWebSocketCheck(it) { live } }.build()
        warmUp(client)
        live = rotated
        manager.onPinsChanged()   // what HttpClientProvider.swap does

        val outcome = openSocket(client)

        assertNull("the socket must not open over a connection its pins no longer admit", outcome.opened)
        assertTrue("${outcome.failure}", outcome.failure is SSLHandshakeException)
    }

    @Test
    fun `the bridge hook asks the same check of an applyTo client`() {
        var live: CertificateConfig? = config(expiresAt = now + hour)
        val pinned = appClient { live }
        val upgrade = Request.Builder().url(server.url("/ws")).header("Upgrade", "websocket").build()
        BridgeNetworking.checkWebSocketUpgrade(pinned, upgrade)
        BridgeNetworking.checkWebSocketUpgrade(pinned, Request.Builder().url(server.url("/")).build())

        now += 2 * hour
        val refused = runCatching { BridgeNetworking.checkWebSocketUpgrade(pinned, upgrade) }.exceptionOrNull()
        assertTrue("$refused", refused is SSLHandshakeException)
        // A plain request is the network interceptor's business, not this hook's.
        BridgeNetworking.checkWebSocketUpgrade(pinned, Request.Builder().url(server.url("/")).build())
        live = null
    }
}
