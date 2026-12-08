package io.github.umutcansu.pinvault.crypto

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File

/**
 * The library's signature check against ONE file:
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/signature-vectors.json`.
 * The iOS library (`SignatureVectorsParityTests`) and the server
 * (`SignatureVectorsParityTest`) read the same file. A signature one platform
 * verifies and another refuses is a config one fleet takes and the other does
 * not.
 *
 * This runs on the JVM's own providers; `SignatureVectorsDeviceTest`
 * (androidTest) runs the same vectors with a phone's.
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class SignatureVectorsParityTest {

    private val vectors: JsonObject by lazy {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/signature-vectors.json")
        assertTrue("run from the pinvault module directory (${file.absolutePath})", file.isFile)
        JsonParser.parseString(file.readText(Charsets.UTF_8)).asJsonObject
    }

    private val keys by lazy { vectors.getAsJsonArray("keys").map { it.asJsonObject } }
    private val message by lazy { vectors["message"].asString }

    @Test
    fun `a key is a signing key exactly when the shared vectors say so`() {
        assertTrue(keys.size >= 10)
        val mismatches = keys.mapNotNull { k ->
            val expected = k["signingKey"].asBoolean
            val actual = ConfigSignatureVerifier.canonicalKey(k["spki"].asString) != null
            if (actual == expected) null else "${k["id"].asString}: expected signingKey=$expected, got $actual"
        }
        assertTrue("differs from signature-vectors.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }

    @Test
    fun `nothing verifies under a key that is not a signing key`() {
        val verified = keys.filterNot { it["signingKey"].asBoolean }
            .filter { k -> !k["signature"].isJsonNull && ConfigSignatureVerifier.verifyQuietly(message, k["signature"].asString, k["spki"].asString) }
            .map { it["id"].asString }
        assertTrue("keys that are not signing keys and still verify: $verified", verified.isEmpty())
    }

    @Test
    fun `signatures verify and fail as the shared vectors say`() {
        val byId = keys.associate { it["id"].asString to it["spki"].asString }
        val cases = vectors.getAsJsonArray("signatures").map { it.asJsonObject }
        assertTrue(cases.size >= 25)
        val mismatches = cases.mapNotNull { v ->
            val expected = v["verifies"].asBoolean
            val actual = ConfigSignatureVerifier.verifyQuietly(message, v["signature"].asString, byId.getValue(v["key"].asString))
            if (actual == expected) null else "${v["name"].asString}: expected verifies=$expected, got $actual"
        }
        assertTrue("differs from signature-vectors.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }
}
