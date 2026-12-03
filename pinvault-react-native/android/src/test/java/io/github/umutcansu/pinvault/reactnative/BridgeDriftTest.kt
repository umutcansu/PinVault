package io.github.umutcansu.pinvault.reactnative

import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

/**
 * The React Native and Flutter bridges carry copies of the same code. The
 * repository's `scripts/check-bridge-drift.sh` compares them (identical pairs,
 * and the three policy files against their recorded differences); nothing ran
 * it automatically, so a fix made in one copy only could go unseen. This test
 * runs it whenever the bridge's unit tests run. Outside the repository (the
 * package installed from npm) there is no script and nothing to compare.
 */
class BridgeDriftTest {

    @Test
    fun `the React Native and Flutter copies have not drifted`() {
        val script = generateSequence(File("").canonicalFile) { it.parentFile }
            .map { File(it, "scripts/check-bridge-drift.sh") }
            .firstOrNull { it.isFile }
        assumeTrue("not inside the PinVault repository", script != null)
        val process = ProcessBuilder("sh", script!!.path).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        assertEquals(output, 0, process.waitFor())
    }
}
