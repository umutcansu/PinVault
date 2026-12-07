package com.example.pinvault.demo

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.android.volley.RequestQueue
import com.android.volley.toolbox.RequestFuture
import com.android.volley.toolbox.StringRequest
import com.android.volley.toolbox.Volley
import com.example.pinvault.demo.networklibraries.PinVaultStack
import io.github.umutcansu.pinvault.PinVault
import io.github.umutcansu.pinvault.model.InitResult
import io.github.umutcansu.pinvault.model.PinVaultConfig
import kotlinx.coroutines.runBlocking
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.junit.After
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit

/**
 * Volley over [PinVaultStack] against the demo-server (the Espresso setup:
 * demo-server on the host, `adb` emulator reaching it as 10.0.2.2): the mock
 * host the config pins answers, the other mock host's certificate is refused,
 * and after the server gives the pinned host a new certificate the next
 * request recovers on its own (mismatch → config refetch → retry).
 */
@RunWith(AndroidJUnit4::class)
class VolleyPinRecoveryTest {

    private val context get() = InstrumentationRegistry.getInstrumentation().targetContext
    private lateinit var queue: RequestQueue

    @Before
    fun setUp() = runBlocking {
        try { PinVault.reset() } catch (_: Exception) {}
        val config = PinVaultConfig.Builder()
            .configApi("default", TestConfig.TLS_CONFIG_URL) {
                bootstrapPins(TestConfig.BOOTSTRAP_PINS)
                configEndpoint("api/v1/certificate-config?signed=false")
                allowUnsigned()
            }
            .build()
        val result = PinVault.init(context, config)
        assertTrue("init: $result", result is InitResult.Ready)
        queue = Volley.newRequestQueue(context, PinVaultStack())
    }

    @After
    fun tearDown() {
        queue.stop()
        try { PinVault.reset() } catch (_: Exception) {}
    }

    private fun get(url: String): String {
        val future = RequestFuture.newFuture<String>()
        queue.add(StringRequest(url, future, future))
        return future.get(60, TimeUnit.SECONDS)
    }

    @Test
    fun rightPinPassesAndAPinChangeRecovers() {
        val first = get(TestConfig.TLS_HOST_URL)
        assertTrue(first, first.contains("\"status\":\"ok\""))

        val before = PinVault.pinsForHost(TestConfig.HOST_IP)
        regenerateCertificate(TestConfig.HOST_IP)
        val after = get(TestConfig.TLS_HOST_URL) // old pin × new certificate → recovery → 200
        assertTrue("the device took the new pins: $before", PinVault.pinsForHost(TestConfig.HOST_IP) != before)
        assertTrue("a new certificate answered: $after", servedPin(after) != servedPin(first))
    }

    @Test
    fun wrongPinIsRefused() {
        // Same host name, the port that serves the other mock host's certificate.
        val otherPort = if (TestConfig.TLS_HOST_PORT == 8443) 8444 else 8443
        try {
            get("https://${TestConfig.HOST_IP}:$otherPort/health")
            fail("a certificate the config does not pin was accepted")
        } catch (e: ExecutionException) {
            val chain = generateSequence<Throwable>(e) { it.cause }.toList()
            assertTrue("refused by the pin check: $chain", chain.any { it is javax.net.ssl.SSLException })
        }
    }

    private fun servedPin(health: String) = Regex("\"serverCertPin\":\"([^\"]+)\"").find(health)?.groupValues?.get(1)

    /** The operator's "new certificate" button (management API), as PinMismatchRecoveryTest. */
    private fun regenerateCertificate(hostname: String) {
        val client = okhttp3.OkHttpClient.Builder().readTimeout(15, TimeUnit.SECONDS).build()
        val request = Request.Builder()
            .url("${TestConfig.MANAGEMENT_URL}/api/v1/hosts/$hostname/regenerate-cert")
            .header("X-API-Key", TestConfig.ADMIN_API_KEY)
            .header("X-Scope", "default")
            .post("".toRequestBody("application/json".toMediaType()))
            .build()
        client.newCall(request).execute().use { assertTrue("regenerate-cert: ${it.code}", it.isSuccessful) }
        Thread.sleep(3000) // the mock host restarts with the new certificate
    }
}
