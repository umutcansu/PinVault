package io.github.umutcansu.pinvault

import io.github.umutcansu.pinvault.internal.ConfigApiClient
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.PinVaultConfig
import io.github.umutcansu.pinvault.model.UpdateResult
import io.github.umutcansu.pinvault.ssl.SSLCertificateUpdater
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertSame
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * `PinVault.updateNow()` (and the worker, which calls it) goes through the
 * default block's [ConfigApiClient], which refuses when the block's
 * configuration does; it used to call the block's updater directly.
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class UpdateNowRoutingTest {

    private fun field(name: String) = PinVault::class.java.getDeclaredField(name).apply { isAccessible = true }
    private val initialized = field("initialized")
    private val runningConfig = field("pinManagerConfig")
    private val clients = field("configApiClients")
    private val updater = field("updater")

    private val pins = listOf(HostPin("api.example.com", listOf("A".repeat(43) + "=", "E".repeat(43) + "=")))

    @After
    fun tearDown() {
        initialized.setBoolean(PinVault, false)
        runningConfig.set(PinVault, null)
        clients.set(PinVault, emptyMap<String, ConfigApiClient>())
    }

    @Test
    fun `updateNow goes through the default block, never straight to its updater`() = runTest {
        val config = PinVaultConfig.Builder()
            .configApi("api", "https://api.example.com/") { bootstrapPins(pins); allowUnsigned() }
            .build()
        val refusal = UpdateResult.Failed("refused by the block's configuration", IllegalStateException())
        val client = mockk<ConfigApiClient> { coEvery { updateNow() } returns refusal }
        val directUpdater = mockk<SSLCertificateUpdater>()
        runningConfig.set(PinVault, config)
        clients.set(PinVault, mapOf("api" to client))
        updater.set(PinVault, directUpdater)
        initialized.setBoolean(PinVault, true)

        assertSame(refusal, PinVault.updateNow())
        coVerify(exactly = 0) { directUpdater.updateNow() }
    }

    @Test
    fun `attestationStatus before init is a failed status, not an exception`() {
        val status = PinVault.attestationStatus("api")
        assertSame(io.github.umutcansu.pinvault.model.AttestationResult.FAILED, status.result)
        org.junit.Assert.assertEquals("api", status.configApiId)
        org.junit.Assert.assertEquals("PinVault not initialized", status.lastError)
    }

    @Test
    fun `cancelPeriodicUpdates works without an initialized PinVault`() {
        val context = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        androidx.work.testing.WorkManagerTestInitHelper.initializeTestWorkManager(context)
        val workManager = androidx.work.WorkManager.getInstance(context)
        val request = androidx.work.PeriodicWorkRequestBuilder<io.github.umutcansu.pinvault.worker.CertificateUpdateWorker>(
            1, java.util.concurrent.TimeUnit.HOURS
        ).build()
        workManager.enqueueUniquePeriodicWork("ssl_cert_update", androidx.work.ExistingPeriodicWorkPolicy.REPLACE, request).result.get()

        PinVault.cancelPeriodicUpdates(context)

        val infos = workManager.getWorkInfosForUniqueWork("ssl_cert_update").get()
        org.junit.Assert.assertTrue("$infos", infos.all { it.state == androidx.work.WorkInfo.State.CANCELLED })
    }

    @Test
    fun `static-pin mode updates through its own updater`() = runTest {
        val static = UpdateResult.AlreadyCurrent
        val staticUpdater = mockk<SSLCertificateUpdater> { coEvery { updateNow() } returns static }
        runningConfig.set(PinVault, PinVaultConfig.static(pins.first()))
        updater.set(PinVault, staticUpdater)
        initialized.setBoolean(PinVault, true)

        assertSame(static, PinVault.updateNow())
    }
}
