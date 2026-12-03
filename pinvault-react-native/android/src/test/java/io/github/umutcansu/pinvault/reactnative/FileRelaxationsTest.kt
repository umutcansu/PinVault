package io.github.umutcansu.pinvault.reactnative

import io.github.umutcansu.pinvault.model.EnvironmentGuard
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.File

/**
 * 2.14.0: a relaxation the native security file states counts in a release
 * build only with the app's native acknowledgement ([FileRelaxations]). The
 * shared cases (`parity/bridge-relaxations.json`) run through the pure rule;
 * the rest drives the real [ConfigParser.parse] and the start log.
 *
 * Gradle does not know the JSON as a test input: a change to it alone needs
 * `--rerun-tasks`.
 */
class FileRelaxationsTest {

    private val meta = NativeSecurity.ACCEPT_RELAXATIONS_META_DATA

    @Test fun `every case of the shared fixture gets its verdict`() {
        val file = File("../../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/bridge-relaxations.json")
        assertTrue("run from the bridge's android module directory (${file.absolutePath})", file.isFile)
        val cases = JSONObject(file.readText(Charsets.UTF_8)).getJSONArray("cases")
        assertTrue(cases.length() > 0)
        val mismatches = (0 until cases.length()).map { cases.getJSONObject(it) }.mapNotNull { case ->
            val name = case.getString("name")
            val native = case.optJSONObject("file")?.let { NativeSecurity.parse(it.toString(), "assets/pinvault_security.json") }
            // A list is the iOS array; the Android value is one text, so the test joins it.
            val acknowledged: Any? = when (val raw = case.get("acknowledged")) {
                JSONObject.NULL -> null
                is JSONArray -> (0 until raw.length()).joinToString(", ") { raw.getString(it) }
                else -> raw
            }
            val release = case.getBoolean("release")
            val expect = case.getJSONObject("expect")
            val verdict = FileRelaxations.judge(native, acknowledged, release)
            val message = if (release) verdict.refusal else verdict.debugWarning
            when {
                !release && verdict.refusal != null -> "$name: a debug build refused (${verdict.refusal})"
                release && expect.getBoolean("refused") != (verdict.refusal != null) ->
                    "$name: refused = ${verdict.refusal != null} (${verdict.refusal}), expected ${expect.getBoolean("refused")}"
                else -> {
                    val wanted = expect.optJSONArray(if (release) "errorContains" else "debugWarningContains")
                    val fragments = (0 until (wanted?.length() ?: 0)).map { wanted!!.getString(it).replace("ACCEPT_FILE_RELAXATIONS", meta) }
                    when {
                        !release && wanted != null && wanted.length() == 0 && message != null -> "$name: warned ($message), expected no warning"
                        fragments.any { message?.contains(it) != true } -> "$name: '$message' lacks one of $fragments"
                        else -> null
                    }
                }
            }
        }
        assertTrue("differs from bridge-relaxations.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }

    // ── Through the real parser ─────────────────────────────────────────────

    private val pinA = "x4qg2Ca8dUOIfMYEGlR50p4ygjFpJb7emumz/ppRMSI="
    private val pinB = "609TJ66QBh0UWFLa4K85gbE/n8A3FGbboV5YlwWP3G8="
    private val tokens = VaultTokenStore()
    private val noGuard: (Long) -> EnvironmentGuard = { EnvironmentGuard { true } }
    private val unsignedFile = NativeSecurity.parse(
        """{"configApis":[{"id":"default","url":"https://h.example:8081/","bootstrapPins":[{"hostname":"h.example","sha256":["$pinA","$pinB"]}],"allowUnsigned":true}]}""",
        "assets/pinvault_security.json",
    )
    private val js = """{"configApis":[{"id":"default","url":"https://h.example:8081/"}]}"""

    private fun parse(acknowledged: Any?, release: Boolean = true) =
        ConfigParser.parse(js, tokens, noGuard, null, unsignedFile, release, acknowledged = acknowledged)

    @Test fun `a release start with an unacknowledged relaxation is refused with the line to add`() {
        try {
            parse(null)
            fail("accepted")
        } catch (e: BridgeInputException) {
            assertTrue(e.message, e.message!!.contains("""<meta-data android:name="$meta" android:value="default:allowUnsigned"/>"""))
        }
    }

    @Test fun `an acknowledged relaxation builds the block with it on`() {
        val block = parse("default:allowUnsigned").config.configApis.getValue("default")
        assertTrue(block.allowUnsigned)
        assertNull(parse("default:allowUnsigned").relaxationWarning)
    }

    @Test fun `a debug build starts and carries the warning line`() {
        val parsed = parse(null, release = false)
        assertTrue(parsed.config.configApis.getValue("default").allowUnsigned)
        assertTrue(parsed.relaxationWarning!!.contains("release build of this app would refuse"))
        assertTrue(parsed.relaxationWarning!!.contains("default:allowUnsigned"))
    }

    @Test fun `a value the build tools typed as a number or boolean is a problem, not silence`() {
        listOf<Any>(1, true, 1.5f).forEach { typed ->
            val problems = FileRelaxations.problems(unsignedFile, typed)
            assertTrue("$typed: $problems", problems.any { it.contains(meta) && it.contains("must be text of the form id:relaxation") })
            try {
                parse(typed)
                fail("accepted $typed")
            } catch (e: BridgeInputException) {
                assertTrue(e.message!!.contains("must be text"))
            }
        }
    }

    @Test fun `the start log line lists the acknowledged entries`() {
        val n = unsignedFile
        assertEquals("PinVault: native security file assets/pinvault_security.json, SHA-256 ${n.sha256}, acknowledged relaxations: none", n.startLogLine())
        assertEquals("PinVault: native security file assets/pinvault_security.json, SHA-256 ${n.sha256}, acknowledged relaxations: none", n.startLogLine(""))
        assertEquals("PinVault: native security file assets/pinvault_security.json, SHA-256 ${n.sha256}, acknowledged relaxations: default:allowUnsigned, b:allowServerGeneratedKey",
            n.startLogLine("default:allowUnsigned,\n b:allowServerGeneratedKey"))
        assertTrue(n.startLogLine(1).endsWith("acknowledged relaxations: (not text)"))
    }
}
