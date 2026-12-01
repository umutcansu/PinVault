package com.example.pinvault.server

import com.example.pinvault.server.plugin.http1Only
import com.example.pinvault.server.plugin.receiveLimitedBytes
import com.example.pinvault.server.service.CertificateService
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import java.io.File
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.net.http.HttpTimeoutException
import java.security.cert.X509Certificate
import java.time.Duration
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.test.*

/**
 * A request without a body over HTTP/2, as a browser sends it (one HEADERS
 * frame with END_STREAM), to a handler that reads the body — the dashboard's
 * "Renew (same key)" over `MANAGEMENT_HTTPS_PORT` (GitHub issue #2).
 *
 * With HTTP/2 on, Ktor 3.1.3 never ends that body and the read waits until the
 * client gives up. The management listener is HTTP/1.1 only ([http1Only]) and
 * answers at once. If the first test starts failing after a Ktor upgrade, the
 * engine answers bodyless HTTP/2 requests now and [http1Only] can go.
 */
class Http2BodylessRequestTest {

    private lateinit var certsDir: File
    private val servers = mutableListOf<EmbeddedServer<*, *>>()

    @BeforeTest
    fun setUp() {
        certsDir = File(System.getProperty("java.io.tmpdir"), "pinvault-h2-certs-${System.nanoTime()}").also { it.mkdirs() }
    }

    @AfterTest
    fun tearDown() {
        servers.forEach { it.stop(100, 500) }
        certsDir.deleteRecursively()
    }

    private fun start(configure: NettyApplicationEngine.Configuration.() -> Unit): Int {
        val certService = CertificateService(certsDir)
        val keystorePath = certService.generateCertificate("h2-${servers.size}", "localhost").keystorePath
        val keyStore = com.example.pinvault.server.service.ServerKeyStores.load(File(keystorePath), CertificateService.KEYSTORE_PASSWORD.toCharArray())
        val port = java.net.ServerSocket(0).use { it.localPort }
        servers += embeddedServer(Netty, applicationEnvironment {}, configure = {
            sslConnector(
                keyStore = keyStore,
                keyAlias = "server",
                keyStorePassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() },
                privateKeyPassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() }
            ) { this.port = port; this.host = "127.0.0.1" }
            configure()
        }) {
            routing {
                post("/read-body") {
                    val body = call.receiveLimitedBytes(1024) ?: return@post
                    call.respondText("read ${body.size} bytes")
                }
            }
        }.also { it.start(wait = false) }
        return port
    }

    /** A browser-like client: HTTP/2 when the server offers it. */
    private fun bodylessPost(port: Int): HttpResponse<String> {
        val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers() = arrayOf<X509Certificate>()
        })
        val client = HttpClient.newBuilder()
            .sslContext(SSLContext.getInstance("TLS").apply { init(null, trustAll, null) })
            .version(HttpClient.Version.HTTP_2)
            .connectTimeout(Duration.ofSeconds(5))
            .build()
        return client.send(
            HttpRequest.newBuilder(URI("https://127.0.0.1:$port/read-body"))
                .timeout(Duration.ofSeconds(3))
                .POST(HttpRequest.BodyPublishers.noBody())
                .build(),
            HttpResponse.BodyHandlers.ofString()
        )
    }

    @Test
    fun `with HTTP 2 on, reading the body of a bodyless request never ends`() {
        val port = start { }
        assertFailsWith<HttpTimeoutException> { bodylessPost(port) }
    }

    @Test
    fun `the management listener speaks HTTP 1_1 and answers a bodyless request at once`() {
        val port = start { http1Only() }
        val response = bodylessPost(port)
        assertEquals(200, response.statusCode())
        assertEquals("read 0 bytes", response.body())
        assertEquals(HttpClient.Version.HTTP_1_1, response.version())
    }
}
