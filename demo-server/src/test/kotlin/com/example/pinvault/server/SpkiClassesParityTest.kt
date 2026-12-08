package com.example.pinvault.server

import com.example.pinvault.server.service.signing.KeyClass
import com.example.pinvault.server.service.signing.SpkiKeys
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.security.AlgorithmParameters
import java.security.spec.ECFieldFp
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The class the server gives a public key, against the cases the Android and
 * iOS libraries are held to
 * (`pinvault-ios/Tests/PinVaultTests/Fixtures/parity/spki-classes.json`): a
 * key the server signs with or publishes in a key set and a device skips or
 * refuses takes pin updates away from that device.
 */
class SpkiClassesParityTest {

    private val fixture by lazy {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/spki-classes.json")
        assertTrue(file.isFile, "run from the demo-server directory (${file.absolutePath})")
        Json.parseToJsonElement(file.readText(Charsets.UTF_8)).jsonObject
    }

    private val cases by lazy { fixture["cases"]!!.jsonArray.map { it.jsonObject } }

    @Test
    fun `keys are classed as the shared cases say`() {
        assertTrue(cases.size >= 75)
        val mismatches = cases.mapNotNull { c ->
            val expected = c["class"]!!.jsonPrimitive.content
            val actual = SpkiKeys.read(c["text"]!!.jsonPrimitive.content).keyClass.label
            if (actual == expected) null else "${c["name"]!!.jsonPrimitive.content}: expected $expected, got $actual"
        }
        assertTrue(mismatches.isEmpty(), "differs from spki-classes.json:\n" + mismatches.joinToString("\n"))
    }

    @Test
    fun `every spelling of a key has one text form, and a malformed key has none`() {
        cases.forEach { c ->
            val expected = c["canonical"]!!.jsonPrimitive.takeIf { it.isString }?.content
            assertEquals(expected, SpkiKeys.read(c["text"]!!.jsonPrimitive.content).canonical, c["name"]!!.jsonPrimitive.content)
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
            assertEquals(p, curve.p, "${curve.keyClass} p")
            assertEquals(p, java.math.BigInteger(fixture["fieldPrimes"]!!.jsonObject[curve.keyClass.label]!!.jsonPrimitive.content, 16), "${curve.keyClass} p in the shared file")
            assertEquals(spec.curve.b, curve.b, "${curve.keyClass} b")
            assertEquals(p.subtract(java.math.BigInteger.valueOf(3)), spec.curve.a, "${curve.keyClass} a = p - 3")
        }
    }
}
