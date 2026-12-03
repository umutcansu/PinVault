package io.github.umutcansu.pinvault.internal

import com.google.gson.GsonBuilder
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/** The hook the React Native / Flutter bridges call before their own parsers ([BridgeSecurityFile]). */
class BridgeSecurityFileTest {

    private val pinA = "x4qg2Ca8dUOIfMYEGlR50p4ygjFpJb7emumz/ppRMSI="
    private val pinB = "609TJ66QBh0UWFLa4K85gbE/n8A3FGbboV5YlwWP3G8="

    private fun problem(text: String) = BridgeSecurityFile.fileProblem(text.toByteArray(Charsets.UTF_8))

    private fun refused(text: String, part: String) {
        val p = problem(text)
        assertNotNull("accepted: $text", p)
        assertTrue("'$p' lacks '$part'", p!!.contains(part))
    }

    // ── jsonProblem ──────────────────────────────────────────────────────────

    @Test fun `jsonProblem refuses what a lenient parser would take`() {
        listOf(
            """{"a":1,"a":2}""" to "given twice",
            """{"a":1,}""" to "not valid JSON",
            """{"a":1} x""" to "not valid JSON",
            """{"a":1 /* c */}""" to "not valid JSON",
            """{'a':1}""" to "not valid JSON",
            """{"a":"\x"}""" to "not valid JSON",
            """[1]""" to "must be a JSON object",
            """{"a":0x10}""" to "not valid JSON",
        ).forEach { (text, part) ->
            val p = BridgeSecurityFile.jsonProblem(text, asciiOnly = false)
            assertNotNull("accepted: $text", p)
            assertTrue("'$p' lacks '$part'", p!!.contains(part))
        }
    }

    @Test fun `jsonProblem takes free text values only when asked to`() {
        val text = """{"deviceAlias":"Ayşe'nin telefonu"}"""
        assertNull(BridgeSecurityFile.jsonProblem(text, asciiOnly = false))
        assertTrue(BridgeSecurityFile.jsonProblem(text, asciiOnly = true)!!.contains("ASCII"))
        // Keys are ASCII and at most 128 characters either way.
        assertTrue(BridgeSecurityFile.jsonProblem("""{"Key":1}""", asciiOnly = false)!!.contains("ASCII"))
        assertTrue(BridgeSecurityFile.jsonProblem("""{"${"k".repeat(129)}":1}""", asciiOnly = false)!!.contains("128"))
        assertNull(BridgeSecurityFile.jsonProblem("""{"${"k".repeat(128)}":1}""", asciiOnly = false))
    }

    @Test fun `jsonProblem bounds size and depth`() {
        assertTrue(BridgeSecurityFile.jsonProblem("""{"a":"${"x".repeat(100)}"}""", false, maxChars = 50)!!.contains("larger"))
        val deep = "{\"a\":".repeat(12) + "1" + "}".repeat(12)
        assertTrue(BridgeSecurityFile.jsonProblem(deep, false)!!.contains("nested too deeply"))
    }

    // ── fileProblem ──────────────────────────────────────────────────────────

    @Test fun `fileProblem leaves what a file must contain to the bridge`() {
        // A block JS completes, a vault entry without endpoint or a declared block, an empty file.
        assertNull(problem("""{"configApis":[{"id":"default","serverScope":"default-tls"}]}"""))
        assertNull(problem("""{"vaultFiles":[{"key":"statement","configApi":"nowhere"}]}"""))
        assertNull(problem("{}"))
        // Requiredness and the probe build are skipped, the fields present are not.
        assertNull(problem("""{"configApis":[{"id":"a","requiredSignatures":3,"signaturePublicKeys":["k"]}]}"""))
    }

    @Test fun `fileProblem judges every field that is present`() {
        refused("""{"configApis":[{"id":"a","url":"https://good\\@evil/"}]}""", "configApis[0].url")
        refused("""{"configApis":[{"id":"a","maxClientCertLifetimeDays":826}]}""", "maxClientCertLifetimeDays")
        refused("""{"configApis":[{"id":"a"}],"staticPins":{"pins":[{"hostname":"h.example","sha256":["$pinA","$pinB"]}]}}""", "staticPins")
        refused("""{"require":{"requireCaTrust":[]}}""", "require.requireCaTrust")
        refused("""{"ios":{"resolve":{"h.example":"1.2.3.4/x"}}}""", "ios.resolve")
        refused("""{"configApis":[{"id":"a"},{"id":"a"}]}""", "declared twice")
        refused("""{"configApis":[{"id":"a","bootstrapPins":[{"hostname":"h.example","sha256":["$pinA"]}]}]}""", "bootstrapPins")
        refused("""{"configApis":[{"id":"a","pinEndpoint":"x"}]}""", "pinEndpoint")
        // 2.14.0: the five block values a bridge release build takes from the file are judged in the partial mode too.
        refused("""{"configApis":[{"id":"a","configEndpoint":"/x"}]}""", "configApis[0].configEndpoint")
        refused("""{"configApis":[{"id":"a","clientCertLabel":"host_api.example.com"}]}""", "configApis[0].clientCertLabel")
        refused("""{"configApis":[{"id":"ä"}]}""", "ASCII")
        refused("""{"vaultFiles":[{"key":"k","endpoint":"../admin"}]}""", "vaultFiles[0].endpoint")
        refused("""{"vaultFiles":[{"key":"a/b"}]}""", "vaultFiles[0].key")
        refused("""{"require":{"expectedSignerSha256":["abc"]}}""", "require.expectedSignerSha256")
        refused("""{"a":1,"a":1}""", "given twice")
    }

    @Test fun `fileProblem refuses bytes that are not UTF-8 rather than replacing them`() {
        val bytes = "{\"configApis\":[{\"id\":\"a".toByteArray() + byteArrayOf(0xC3.toByte()) + "\"}]}".toByteArray()
        assertEquals("not UTF-8", BridgeSecurityFile.fileProblem(bytes))
        assertTrue(BridgeSecurityFile.fileProblem(ByteArray(256 * 1024 + 1) { ' '.code.toByte() })!!.contains("larger"))
    }

    @Test fun `fileDigest is the SHA-256 of the bytes`() {
        assertEquals(
            "07691832165f0df081e6264b6c8a1e5b619ab3316bd5d5af34a8382b3f7b6b26",
            BridgeSecurityFile.fileDigest("pinvault".toByteArray())
        )
    }

    /**
     * Every debug case of the shared fixture without options: an accepted file
     * passes, a refused one is refused — except where the verdict is a rule
     * the partial mode leaves to the bridge (what a file must contain, the
     * probe build). The bridges' own parity tests carry the same list.
     */
    @Test fun `the shared fixture through the partial mode`() {
        val fixture = JsonParser.parseString(
            File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/security-file.json").readText(Charsets.UTF_8)
        ).asJsonObject
        val gson = GsonBuilder().disableHtmlEscaping().serializeNulls().create()
        val bridgeRules = setOf(
            "url is required: with no code around the file, nothing else names where the block talks to",
            "bootstrap pins are required unless the block allows an unpinned Config API",
            "signing keys are required unless the block allows unsigned configs",
            "neither Config APIs nor static pins",
            "a vault file on a Config API the file does not declare",
            "a vault file without configApi goes to the library's default id ('default'), which this file does not declare",
            "a vault file on an optional block the app did not start",
            "an optional block that breaks a builder rule is refused even when not started",
        )
        val mismatches = fixture.getAsJsonArray("cases").map { it.asJsonObject }
            .filter { !it.has("options") && it["release"]?.asBoolean != true }
            .mapNotNull { case: JsonObject ->
                val name = case["name"].asString
                val text = case["fileText"]?.asString ?: gson.toJson(case.getAsJsonObject("file"))
                val accepted = case.getAsJsonObject("expect")["accepted"].asBoolean
                val p = problem(text)
                when {
                    name in bridgeRules -> if (p != null) "$name: listed as the bridge's rule, but refused here ($p)" else null
                    accepted && p != null -> "$name: refused ($p)"
                    !accepted && p == null -> "$name: accepted"
                    else -> null
                }
            }
        assertTrue(mismatches.joinToString("\n"), mismatches.isEmpty())
    }
}
