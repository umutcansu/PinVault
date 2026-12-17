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

    /**
     * Scan 2026-12-17: React Native's `NetworkingModule` adds JS headers with
     * `Headers.Builder.addUnsafeNonAscii`, which checks the name and takes the
     * value as it is, and OkHttp's HTTP/1.1 writer puts the value on the wire
     * unchanged: `"b\r\nHost: other"` wrote a `Host:` line of its own, ahead of
     * OkHttp's, and the guard saw no `Host` header at all.
     */
    @Test
    fun `a header value with a line break in it is refused before anything is sent`() {
        for (value in listOf("b\r\nHost: other.example.org", "b\nHost: other.example.org", "b\rX", "b\u0000c",
            "b\r\nTransfer-Encoding: chunked", "b\r\n\r\nGET /other HTTP/1.1")) {
            val headers = okhttp3.Headers.Builder().addUnsafeNonAscii("X-App", value).build()
            val e = runCatching { client.newCall(Request.Builder().url(server.url("/x")).headers(headers).build()).execute() }.exceptionOrNull()
            assertTrue("${value.replace("\r", "\\r").replace("\n", "\\n")}: ${e?.message}", e is java.io.IOException && e.message!!.contains("may not set"))
            assertTrue("the message carries no line break", !e!!.message!!.contains('\n') && !e.message!!.contains('\r'))
        }
        assertEquals("nothing reached the server", 0, server.requestCount)
        // What addUnsafeNonAscii is there for stays allowed: a value outside ASCII, a tab inside one.
        server.enqueue(MockResponse().setBody("ok"))
        val usual = okhttp3.Headers.Builder().addUnsafeNonAscii("X-App", "çğ ünlü\tdeğer").add("Accept", "*/*").build()
        client.newCall(Request.Builder().url(server.url("/x")).headers(usual).build()).execute().use { assertEquals(200, it.code) }
    }

    /**
     * Scan 2026-12-17 (second reader): `Request.Builder.method` takes any
     * non-empty string and the HTTP/1.1 writer opens the request line with it —
     * tried against a plain listener, `"GET /evil HTTP/1.1\r\nHost: evil…\r\nX-Rest:"`
     * sent a request line and a `Host` of its own.
     */
    @Test
    fun `a method that is not an HTTP method is refused before anything is sent`() {
        for (method in listOf("GET /evil HTTP/1.1\r\nHost: other.example.org\r\nX-Rest:", "GE T", "GET\n", "GET\t")) {
            val e = runCatching { client.newCall(Request.Builder().url(server.url("/x")).method(method, null).build()).execute() }.exceptionOrNull()
            assertTrue("${method.replace("\r", "\\r").replace("\n", "\\n")}: ${e?.message}", e is java.io.IOException && e.message!!.contains("may not"))
            assertTrue("the message carries no line break", !e!!.message!!.contains('\n') && !e.message!!.contains('\r'))
        }
        assertEquals("nothing reached the server", 0, server.requestCount)
        for (method in listOf("GET", "DELETE", "PROPFIND", "M-SEARCH")) {
            server.enqueue(MockResponse().setBody("ok"))
            client.newCall(Request.Builder().url(server.url("/x")).method(method, null).build()).execute().use { assertEquals(method, 200, it.code) }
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
