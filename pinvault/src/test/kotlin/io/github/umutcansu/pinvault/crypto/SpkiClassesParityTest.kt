package io.github.umutcansu.pinvault.crypto

import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.AlgorithmParameters
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec

/**
 * The class the library gives a public key, from ONE file:
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/spki-classes.json`. The
 * iOS library (`SpkiClassesParityTests`) and the server
 * (`SpkiClassesParityTest`) read the same file. A key one platform verifies
 * with and another skips or refuses is a signing-key set that works on one
 * fleet only.
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class SpkiClassesParityTest {

    private val fixture by lazy {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/spki-classes.json")
        assertTrue("run from the pinvault module directory (${file.absolutePath})", file.isFile)
        JsonParser.parseString(file.readText(Charsets.UTF_8)).asJsonObject
    }

    private val cases by lazy { fixture.getAsJsonArray("cases").map { it.asJsonObject } }

    @Test
    fun `keys are classed as the shared cases say`() {
        assertTrue(cases.size >= 75)
        val mismatches = cases.mapNotNull { c ->
            val actual = SpkiKeys.read(c["text"].asString).keyClass.label
            if (actual == c["class"].asString) null else "${c["name"].asString}: expected ${c["class"].asString}, got $actual"
        }
        assertTrue("differs from spki-classes.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }

    @Test
    fun `every spelling of a key has one text form, and a malformed key has none`() {
        cases.forEach { c ->
            val expected = c["canonical"].takeUnless { it.isJsonNull }?.asString
            assertEquals(c["name"].asString, expected, SpkiKeys.read(c["text"].asString).canonical)
        }
    }

    @Test
    fun `the one text form reads back as itself`() {
        cases.mapNotNull { c -> c["canonical"].takeUnless { it.isJsonNull }?.asString }.distinct().forEach { canonical ->
            assertEquals(canonical, SpkiKeys.read(canonical).canonical)
        }
    }

    @Test
    fun `the curve constants are the JDK's`() {
        val names = mapOf(KeyClass.EC_P256 to "secp256r1", KeyClass.EC_P384 to "secp384r1", KeyClass.EC_P521 to "secp521r1")
        assertEquals(3, SpkiKeys.CURVES.size)
        SpkiKeys.CURVES.forEach { curve ->
            val spec = AlgorithmParameters.getInstance("EC").run {
                init(ECGenParameterSpec(names.getValue(curve.keyClass)))
                getParameterSpec(ECParameterSpec::class.java)
            }
            val p = (spec.curve.field as ECFieldFp).p
            assertEquals("${curve.keyClass} p", p, curve.p)
            assertEquals("${curve.keyClass} p in the shared file", p, java.math.BigInteger(fixture.getAsJsonObject("fieldPrimes")[curve.keyClass.label].asString, 16))
            assertEquals("${curve.keyClass} b", spec.curve.b, curve.b)
            assertEquals("${curve.keyClass} a = p - 3", p.subtract(java.math.BigInteger.valueOf(3)), spec.curve.a)
        }
    }
}
