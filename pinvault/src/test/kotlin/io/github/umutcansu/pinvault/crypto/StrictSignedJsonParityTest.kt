package io.github.umutcansu.pinvault.crypto

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.util.Base64

/**
 * The structural rule for signed JSON ([SignedJson]), from ONE file:
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/strict-signed-json.json`,
 * which the server (`StrictSignedJsonParityTest`) and iOS
 * (`StrictSignedJsonParityTests`) read too. Review 2026-12-12, F1: one signed
 * text, read differently by two parsers, was two different sets.
 */
class StrictSignedJsonParityTest {

    companion object {
        /** The bytes a fixture case stands for: its text, its Base64 bytes, or a padded object of an exact size. */
        fun bytesOf(o: JsonObject): ByteArray = when {
            o.has("base64") -> Base64.getDecoder().decode(o["base64"].asString)
            o.has("padTo") -> {
                val total = o["padTo"].asInt
                val pad = o["padChar"].asString
                val frame = "{\"a\":\"\"}".toByteArray(Charsets.UTF_8).size
                val padBytes = pad.toByteArray(Charsets.UTF_8).size
                ("{\"a\":\"" + pad.repeat((total - frame) / padBytes) + "\"}").toByteArray(Charsets.UTF_8)
                    .also { check(it.size == total) { "padTo $total with '$pad' does not come out exact" } }
            }
            else -> o["text"].asString.toByteArray(Charsets.UTF_8)
        }
    }

    @Test
    fun `signed JSON is accepted and refused as the shared cases say`() {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/strict-signed-json.json")
        assertTrue("run from the pinvault module directory (${file.absolutePath})", file.isFile)
        val cases = JsonParser.parseString(file.readText(Charsets.UTF_8)).asJsonObject.getAsJsonArray("cases")
        assertTrue(cases.size() >= 50)
        val mismatches = cases.mapNotNull { v ->
            val o = v.asJsonObject
            val problem = SignedJson.problem(bytesOf(o))
            val ok = o["ok"].asBoolean
            if ((problem == null) == ok) null else "${o["name"].asString}: expected ${if (ok) "accepted" else "refused"}, got ${problem ?: "accepted"}"
        }
        assertTrue("differs from strict-signed-json.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }
}
