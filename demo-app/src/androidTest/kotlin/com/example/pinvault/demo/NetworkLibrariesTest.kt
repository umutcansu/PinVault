package com.example.pinvault.demo

import android.graphics.Bitmap
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import coil3.request.ErrorResult
import coil3.request.ImageRequest
import coil3.request.SuccessResult
import com.android.volley.toolbox.RequestFuture
import com.android.volley.toolbox.StringRequest
import com.android.volley.toolbox.Volley
import com.apollographql.apollo.api.Adapter
import com.apollographql.apollo.api.CompiledField
import com.apollographql.apollo.api.CompiledNotNullType
import com.apollographql.apollo.api.CustomScalarAdapters
import com.apollographql.apollo.api.ObjectType
import com.apollographql.apollo.api.Query
import com.apollographql.apollo.api.json.JsonReader
import com.apollographql.apollo.api.json.JsonWriter
import com.bumptech.glide.Glide
import com.bumptech.glide.load.engine.DiskCacheStrategy
import com.example.pinvault.demo.networklibraries.PinVaultStack
import com.example.pinvault.demo.networklibraries.pinGlide
import com.example.pinvault.demo.networklibraries.pinnedApolloClient
import com.example.pinvault.demo.networklibraries.pinnedCoilImageLoader
import com.example.pinvault.demo.networklibraries.pinnedKtorClient
import com.example.pinvault.demo.networklibraries.pinnedRetrofit
import io.github.umutcansu.pinvault.PinVault
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.InitResult
import io.github.umutcansu.pinvault.model.PinVaultConfig
import io.ktor.client.request.get
import io.ktor.client.statement.bodyAsText
import kotlinx.coroutines.runBlocking
import okhttp3.CertificatePinner
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import okio.Buffer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import retrofit2.http.GET
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

/**
 * The networking libraries that take an OkHttpClient (Retrofit, Ktor's OkHttp
 * engine, Coil, Glide, Apollo) and Volley over [PinVaultStack]: one request
 * each to a TLS server on the device whose certificate the static config pins,
 * and the same request to a second server with another certificate, which
 * must be refused. No demo-server needed (the pin change is in
 * [VolleyPinRecoveryTest]).
 */
@RunWith(AndroidJUnit4::class)
class NetworkLibrariesTest {

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext

    private val pinnedCert = certificate()
    private val otherCert = certificate()
    private val pinned = server(pinnedCert)
    private val other = server(otherCert)

    private fun certificate() = HeldCertificate.Builder().addSubjectAlternativeName(HOST).build()

    private fun server(cert: HeldCertificate) = MockWebServer().apply {
        useHttps(HandshakeCertificates.Builder().heldCertificate(cert).build().sslSocketFactory(), false)
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse = when (request.path) {
                "/text" -> MockResponse().setBody("hello over a pinned connection")
                "/image.png" -> MockResponse().setHeader("Content-Type", "image/png").setBody(Buffer().write(png()))
                "/graphql" -> MockResponse().setHeader("Content-Type", "application/json")
                    .setBody("""{"data":{"hello":"pinned"}}""")
                else -> MockResponse().setResponseCode(404)
            }
        }
    }

    private fun png(): ByteArray = ByteArrayOutputStream().also {
        Bitmap.createBitmap(4, 3, Bitmap.Config.ARGB_8888).compress(Bitmap.CompressFormat.PNG, 100, it)
    }.toByteArray()

    // Not server.url(): its host name is the canonical one ("localhost"), the certificate names the address.
    private fun url(server: MockWebServer, path: String) = "https://$HOST:${server.port}$path"

    @Before
    fun setUp() = runBlocking {
        try { PinVault.reset() } catch (_: Exception) {}
        pinned.start(InetAddress.getByName(HOST), 0)
        other.start(InetAddress.getByName(HOST), 0)
        val pin = CertificatePinner.pin(pinnedCert.certificate).removePrefix("sha256/")
        val result = PinVault.init(context, PinVaultConfig.static(HostPin(HOST, listOf(pin, BACKUP_PIN))))
        assertTrue("init: $result", result is InitResult.Ready)
    }

    @After
    fun tearDown() {
        pinned.shutdown()
        other.shutdown()
        try { PinVault.reset() } catch (_: Exception) {}
    }

    private fun assertRefused(what: String, block: () -> Unit) {
        try {
            block()
            fail("$what: a certificate the config does not pin was accepted")
        } catch (e: Throwable) {
            if (e is AssertionError) throw e
            assertTrue("$what: refused by the pin check, got $e", e.hasCause<javax.net.ssl.SSLException>())
        }
    }

    private inline fun <reified T : Throwable> Throwable.hasCause(): Boolean =
        generateSequence(this) { it.cause }.any { it is T }

    interface TextApi {
        @GET("text") suspend fun text(): String
    }

    @Test
    fun retrofit() = runBlocking {
        assertEquals("hello over a pinned connection", pinnedRetrofit(url(pinned, "/")).create(TextApi::class.java).text())
        assertRefused("Retrofit") { runBlocking { pinnedRetrofit(url(other, "/")).create(TextApi::class.java).text() } }
    }

    @Test
    fun ktorOkHttpEngine() = runBlocking {
        pinnedKtorClient().use { client ->
            assertEquals("hello over a pinned connection", client.get(url(pinned, "/text")).bodyAsText())
            assertRefused("Ktor") { runBlocking { client.get(url(other, "/text")).bodyAsText() } }
        }
    }

    @Test
    fun coil() = runBlocking {
        val loader = pinnedCoilImageLoader(context)
        val ok = loader.execute(ImageRequest.Builder(context).data(url(pinned, "/image.png")).build())
        assertTrue("Coil: $ok", ok is SuccessResult)
        assertEquals(4, (ok as SuccessResult).image.width)
        val refused = loader.execute(ImageRequest.Builder(context).data(url(other, "/image.png")).build())
        assertTrue("Coil: $refused", refused is ErrorResult)
        assertTrue("Coil: ${(refused as ErrorResult).throwable}", refused.throwable.hasCause<javax.net.ssl.SSLException>())
    }

    @Test
    fun glide() {
        pinGlide(context)
        fun load(server: MockWebServer) = Glide.with(context).asBitmap().load(url(server, "/image.png"))
            .skipMemoryCache(true).diskCacheStrategy(DiskCacheStrategy.NONE)
            .submit().get(20, TimeUnit.SECONDS)
        assertEquals(4, load(pinned).width)
        try {
            load(other)
            fail("Glide: a certificate the config does not pin was accepted")
        } catch (e: ExecutionException) {
            // Glide wraps the cause in a GlideException whose root causes hold the handshake failure.
            val glide = e.cause as com.bumptech.glide.load.engine.GlideException
            assertTrue("Glide: $glide", glide.rootCauses.any { it.hasCause<javax.net.ssl.SSLException>() })
        }
        assertEquals(1, pinned.requestCount)
    }

    @Test
    fun apollo() = runBlocking {
        val ok = pinnedApolloClient(url(pinned, "/graphql")).query(HelloQuery()).execute()
        assertEquals("pinned", ok.dataOrThrow().hello)
        val refused = pinnedApolloClient(url(other, "/graphql")).query(HelloQuery()).execute()
        assertTrue("Apollo: ${refused.exception}", refused.exception?.hasCause<javax.net.ssl.SSLException>() == true)
    }

    @Test
    fun volley() {
        val queue = Volley.newRequestQueue(context, PinVaultStack())
        fun get(server: MockWebServer): String {
            val future = RequestFuture.newFuture<String>()
            queue.add(StringRequest(url(server, "/text"), future, future))
            return future.get(20, TimeUnit.SECONDS)
        }
        assertEquals("hello over a pinned connection", get(pinned))
        assertRefused("Volley") { get(other) }
        queue.stop()
    }

    /** `query { hello }` without Apollo's code generator. */
    class HelloQuery : Query<HelloQuery.Data> {
        data class Data(val hello: String) : Query.Data

        override fun document() = "query Hello { hello }"
        override fun name() = "Hello"
        override fun id() = "hello"
        override fun serializeVariables(writer: JsonWriter, customScalarAdapters: CustomScalarAdapters, withDefaultValues: Boolean) {}
        override fun rootField(): CompiledField =
            CompiledField.Builder("data", CompiledNotNullType(ObjectType.Builder("Query").build())).build()

        override fun adapter() = object : Adapter<Data> {
            override fun fromJson(reader: JsonReader, customScalarAdapters: CustomScalarAdapters): Data {
                var hello: String? = null
                reader.beginObject()
                while (reader.hasNext()) {
                    if (reader.nextName() == "hello") hello = reader.nextString() else reader.skipValue()
                }
                reader.endObject()
                return Data(requireNotNull(hello))
            }

            override fun toJson(writer: JsonWriter, customScalarAdapters: CustomScalarAdapters, value: Data) {
                writer.beginObject().name("hello").value(value.hello).endObject()
            }
        }
    }

    private companion object {
        const val HOST = "127.0.0.1"
        // A well-formed second pin: every host carries a primary and a backup.
        const val BACKUP_PIN = "EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE="
    }
}
