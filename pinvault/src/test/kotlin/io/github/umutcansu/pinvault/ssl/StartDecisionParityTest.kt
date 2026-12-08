package io.github.umutcansu.pinvault.ssl

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import io.github.umutcansu.pinvault.api.CertificateConfigApi
import io.github.umutcansu.pinvault.model.CertificateConfig
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.InitResult
import io.github.umutcansu.pinvault.store.CertificateConfigStore
import io.mockk.coEvery
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * What a start decides for each stored state and server answer, from ONE
 * file: `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/start-offline.json`.
 * The iOS library (`StartDecisionParityTests`) reads the same file. The two
 * platforms once differed here (a refused config stayed in the iOS sessions;
 * a rollback mark was never cleared on iOS). Gradle does not know the JSON as
 * a test input: after a change to it alone, run with `--rerun-tasks`.
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class StartDecisionParityTest {

    private val doc: JsonObject by lazy {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/start-offline.json")
        assertTrue("run from the pinvault module directory (${file.absolutePath})", file.isFile)
        JsonParser.parseString(file.readText(Charsets.UTF_8)).asJsonObject
    }

    private fun config(raw: JsonObject): CertificateConfig {
        val version = raw["version"].asInt
        return CertificateConfig(
            version = version,
            pins = listOf(HostPin("api.test", raw.getAsJsonArray("pins").map { it.asString.repeat(43) + "=" }, version = version)),
            forceUpdate = raw["forceUpdate"].asBoolean,
            issuedAt = raw["issuedAt"].asLong,
            expiresAt = raw["expiresAt"].asLong
        )
    }

    @Test
    fun `every start decision is the shared one`() = runTest {
        val now = doc["now"].asLong
        val configs = doc.getAsJsonObject("configs").entrySet().associate { (name, raw) -> name to config(raw.asJsonObject) }
        val cases = doc.getAsJsonArray("cases").map { it.asJsonObject }
        assertTrue(cases.size >= 16)

        val mismatches = mutableListOf<String>()
        for ((index, c) in cases.withIndex()) {
            val storedName = c["stored"].takeUnless { it.isJsonNull }?.asString
            val server = c["server"].asString
            val expect = c.getAsJsonObject("expect")

            val prefs = ApplicationProvider.getApplicationContext<Context>()
                .getSharedPreferences("start_parity_$index", Context.MODE_PRIVATE)
            prefs.edit().clear().commit()
            val store = CertificateConfigStore.createForTest(prefs).also { it.clock = { now } }
            val provider = HttpClientProvider(DynamicSSLManager())
            val api = mockk<CertificateConfigApi>()
            storedName?.let { store.save(configs.getValue(it)) }
            when (server) {
                "down" -> coEvery { api.fetchConfig(any()) } throws java.io.IOException("offline")
                "stored" -> coEvery { api.fetchConfig(any()) } returns configs.getValue(storedName ?: "current")
                "newer" -> coEvery { api.fetchConfig(any()) } returns configs.getValue("newer")
                "newerUnhealthy" -> coEvery { api.fetchConfig(any()) } returns configs.getValue("newer")
                else -> error("unknown server answer $server")
            }
            coEvery { api.healthCheck() } returns (server != "newerUnhealthy")
            val updater = SSLCertificateUpdater(
                context = mockk(relaxed = true),
                configApi = api,
                configStore = store,
                httpClientProvider = provider,
                maxRetryCount = 1,
                clock = { now }
            )

            val result = updater.initializeAndUpdate()
            val actualResult: String
            var actualVersion: Int? = null
            var actualError: String? = null
            when (result) {
                is InitResult.Ready -> { actualResult = "ready"; actualVersion = result.version }
                is InitResult.Failed -> {
                    actualResult = "failed"
                    val bare = result.exception?.javaClass?.simpleName?.removeSuffix("Exception") ?: "null"
                    actualError = bare.replaceFirstChar { it.lowercase() }
                }
            }
            val loaded = provider.currentConfig?.version

            val expectedVersion = expect["version"]?.takeUnless { it.isJsonNull }?.asInt
            val expectedError = expect["error"]?.takeUnless { it.isJsonNull }?.asString
            val expectedLoaded = expect["loadedVersion"]?.takeUnless { it.isJsonNull }?.asInt
            if (actualResult != expect["result"].asString || actualVersion != expectedVersion ||
                actualError != expectedError || loaded != expectedLoaded
            ) {
                mismatches += "stored=${storedName ?: "none"} server=$server: expected $expect, got " +
                    "{result=$actualResult, version=$actualVersion, error=$actualError} loadedVersion=$loaded"
            }
        }
        assertTrue("differs from start-offline.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }
}
