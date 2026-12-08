package io.github.umutcansu.pinvault

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.InitResult
import io.github.umutcansu.pinvault.model.PinVaultConfig
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

/**
 * An init that arrives while another one is setting the library up waits for
 * that one's result: it used to answer Ready at once, before any config was
 * loaded, and set nothing up (iOS `testTwoStartsAtOnceSetUpOnceAndBothAnswerTheSameResult`).
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class ConcurrentInitTest {

    private val initialized = PinVault::class.java.getDeclaredField("initialized").apply { isAccessible = true }
    private val runningConfig = PinVault::class.java.getDeclaredField("pinManagerConfig").apply { isAccessible = true }
    private val starting = PinVault::class.java.getDeclaredField("starting").apply { isAccessible = true }

    private val config = PinVaultConfig.static(HostPin("api.example.com", listOf("A".repeat(43) + "=", "E".repeat(43) + "=")))

    @After
    fun tearDown() {
        initialized.setBoolean(PinVault, false)
        runningConfig.set(PinVault, null)
        starting.set(PinVault, null)
    }

    @Test
    fun `an init that arrives while another runs waits for it and gets its failure`() = runTest {
        // The running init is faked: set up, its first fetch not answered yet.
        val running = CompletableDeferred<InitResult>()
        runningConfig.set(PinVault, config)
        initialized.setBoolean(PinVault, true)
        starting.set(PinVault, running)

        val second = async { PinVault.init(ApplicationProvider.getApplicationContext<Context>(), config) }
        runCurrent()
        assertFalse("no answer before the running init has one", second.isCompleted)

        val failure = InitResult.Failed("No stored config and backend unreachable", null)
        // Like a failing init: uninitialized again before it answers.
        initialized.setBoolean(PinVault, false)
        running.complete(failure)

        assertSame(failure, second.await())
        assertSame("the waiting init set nothing up", config, runningConfig.get(PinVault))
    }

    @Test
    fun `reset lets go of a running init, whose failure then leaves the newer setup alone`() {
        val running = CompletableDeferred<InitResult>()
        starting.set(PinVault, running)

        PinVault.reset()
        assertNull("the next init sets up afresh instead of waiting", starting.get(PinVault))

        // The init reset() let go of fails later, while a newer one is up.
        val newer = CompletableDeferred<InitResult>()
        starting.set(PinVault, newer)
        initialized.setBoolean(PinVault, true)
        val initFailed = PinVault::class.java.getDeclaredMethod("initFailed", Any::class.java).apply { isAccessible = true }
        initFailed.invoke(PinVault, running)
        assertTrue("the newer setup stays initialized", initialized.getBoolean(PinVault))
        assertSame(newer, starting.get(PinVault))

        // Its own failure still counts.
        initFailed.invoke(PinVault, newer)
        assertFalse(initialized.getBoolean(PinVault))
    }

    @Test
    fun `a failing init's slot is not taken over by the next one`() = runTest {
        val running = CompletableDeferred<InitResult>()
        starting.set(PinVault, running)
        val failure = InitResult.Failed("Force update required but backend unreachable", null)
        val second = async { PinVault.init(ApplicationProvider.getApplicationContext<Context>(), config) }
        runCurrent()
        running.complete(failure)
        assertSame(failure, second.await())
        assertSame(running, starting.get(PinVault))
        assertFalse(initialized.getBoolean(PinVault))
        starting.set(PinVault, null)
        assertNull(starting.get(PinVault))
    }
}
