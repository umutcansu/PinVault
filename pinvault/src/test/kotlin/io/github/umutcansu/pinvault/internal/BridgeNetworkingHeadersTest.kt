package io.github.umutcansu.pinvault.internal

import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/**
 * Review 2026-12-12, F6: `PinVault.fetch` refused a caller's `Host`,
 * `PinVault-Token` and `PinVault-Proof`, React Native's global fetch / XHR
 * sent them on the pinned connection.
 */
class BridgeNetworkingHeadersTest {

    private lateinit var server: MockWebServer
    private lateinit var client: OkHttpClient

    @Before
    fun setUp() {
        server = MockWebServer().also { it.start() }
        val builder = OkHttpClient.Builder()
        BridgeNetworking.hardenBuilder(builder, httpsOnly = false, wrapCookieJar = false)
        client = builder.build()
    }

    @After
    fun tearDown() = server.shutdown()

    @Test
    fun `a caller's Host, PinVault-Token or PinVault-Proof is refused before anything is sent`() {
        for (name in listOf("Host", "host", "PinVault-Token", "pinvault-proof")) {
            val e = runCatching { client.newCall(Request.Builder().url(server.url("/x")).header(name, "v").build()).execute() }.exceptionOrNull()
            assertTrue("$name: ${e?.message}", e is java.io.IOException && e.message!!.contains("may not set"))
        }
        assertEquals("nothing reached the server", 0, server.requestCount)
        server.enqueue(MockResponse().setBody("ok"))
        client.newCall(Request.Builder().url(server.url("/x")).header("Authorization", "Bearer app").build()).execute().use {
            assertEquals(200, it.code)
        }
    }

    @Test
    fun `a WebSocket call, which carries OkHttp's own Upgrade and Connection, still opens`() {
        server.enqueue(MockResponse().withWebSocketUpgrade(object : WebSocketListener() {}))
        val opened = CountDownLatch(1)
        val ws = client.newWebSocket(Request.Builder().url(server.url("/ws")).build(), object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) = opened.countDown()
        })
        assertTrue(opened.await(5, TimeUnit.SECONDS))
        ws.close(1000, null)
    }

    @Test
    fun `the guard is added once however often the builder is hardened`() {
        val builder = OkHttpClient.Builder()
        repeat(3) { BridgeNetworking.hardenBuilder(builder, httpsOnly = false, wrapCookieJar = false) }
        assertEquals(1, builder.interceptors().count { it.javaClass.simpleName == "CallerHeaderGuard" })
    }
}
