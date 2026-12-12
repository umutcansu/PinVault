package io.github.umutcansu.pinvault.ssl

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The freshness and version decisions of config intake, from ONE file:
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/config-intake.json`. The
 * iOS library (`ConfigIntakeParityTests`) reads the same file. A bound one
 * platform moved and the other did not is a signed config one fleet accepts
 * and the other refuses.
 */
class ConfigIntakeParityTest {

    private val vectors: JsonObject by lazy {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/config-intake.json")
        assertTrue("run from the pinvault module directory (${file.absolutePath})", file.isFile)
        JsonParser.parseString(file.readText(Charsets.UTF_8)).asJsonObject
    }

    private fun check(mismatches: List<String>) =
        assertTrue("differs from config-intake.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())

    private fun JsonObject.problem(): String? = this["problem"].takeUnless { it.isJsonNull }?.asString

    @Test
    fun `a config's times are accepted and refused as the shared vectors say`() {
        val cases = vectors.getAsJsonArray("window")
        assertTrue(cases.size() >= 19)
        check(cases.mapNotNull { v ->
            val o = v.asJsonObject
            val actual = ConfigIntakeRules.windowProblem(
                o["issuedAt"].asLong, o["expiresAt"].asLong, o["signed"].asBoolean, o["now"].asLong
            ) { o["expiryNow"].asLong }?.name?.lowercase()
            if (actual == o.problem()) null else "${o["name"]}: expected ${o.problem()}, got $actual"
        })
    }

    @Test
    fun `a host's version is accepted and refused as the shared vectors say`() {
        val cases = vectors.getAsJsonArray("versions")
        assertTrue(cases.size() >= 12)
        check(cases.mapNotNull { v ->
            val o = v.asJsonObject
            val watermark = o["watermark"].takeUnless { it.isJsonNull }?.asInt
            val actual = ConfigIntakeRules.versionProblem(watermark, o["version"].asInt)?.name?.lowercase()
            if (actual == o.problem()) null else "${o["name"]}: expected ${o.problem()}, got $actual"
        })
    }

    @Test
    fun `the clock that judges expiry is not asked when the times are already refused`() {
        var asked = false
        val problem = ConfigIntakeRules.windowProblem(issuedAt = 0, expiresAt = 0, signed = true, now = 1) { asked = true; 1 }
        assertEquals(ConfigIntakeRules.WindowProblem.MISSING_TIMES, problem)
        assertTrue("it reads the store", !asked)
    }

    @Test
    fun `a signing-key set's version is accepted and refused as the shared vectors say`() {
        val cases = vectors.getAsJsonArray("keySets")
        assertTrue(cases.size() >= 10)
        check(cases.mapNotNull { v ->
            val o = v.asJsonObject
            val actual = ConfigIntakeRules.keySetVersionProblem(o["current"].asInt, o["version"].asInt)?.name?.lowercase()
            if (actual == o.problem()) null else "${o["name"]}: expected ${o.problem()}, got $actual"
        })
    }
}
