package io.github.umutcansu.pinvault.flutter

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
 * 2.14.0: the four endpoints and the client certificate label of a block, a
 * vault entry's `endpoint` and the `label` argument of the enrollment methods
 * come from the native security file (`parity/bridge-file-values.json`, shared
 * with the iOS bridges and the React Native one). The block cases drive the real
 * [ConfigParser.parse]; the label cases [LabelPolicy.check], which
 * [PinVaultFlutterPlugin] calls from every method that takes a label (checked below).
 *
 * Gradle does not know the JSON as a test input: a change to it alone needs
 * `--rerun-tasks`.
 */
class BridgeFileValuesTest {

    private val fixture = File("../../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/bridge-file-values.json").let {
        assertTrue("run from the bridge's android module directory (${it.absolutePath})", it.isFile)
        JSONObject(it.readText(Charsets.UTF_8))
    }

    private fun nativeFile(case: JSONObject): NativeSecurity {
        val file = JSONObject(fixture.getJSONObject("baseFile").toString())
        val block = file.getJSONArray("configApis").getJSONObject(0)
        case.optJSONObject("fileBlock")?.let { extra -> extra.keys().forEach { block.put(it, extra.get(it)) } }
        case.optJSONObject("fileVault")?.let { file.put("vaultFiles", JSONArray().put(it)) }
        return NativeSecurity.parse(file.toString(), "assets/pinvault_security.json")
    }

    /** The minimal Dart config for the base file: the block with its id and url, plus the case's values. */
    private fun jsConfig(case: JSONObject): String {
        val block = JSONObject().put("id", "default-tls").put("url", "https://config.example.com:8091/")
        case.optJSONObject("jsBlock")?.let { extra -> extra.keys().forEach { block.put(it, extra.get(it)) } }
        val config = JSONObject().put("configApis", JSONArray().put(block))
        case.optJSONObject("jsVault")?.let { config.put("vaultFiles", JSONArray().put(it)) }
        return config.toString()
    }

    @Test fun `every case of the shared fixture gets its verdict`() {
        val cases = fixture.getJSONArray("cases")
        assertTrue(cases.length() > 0)
        val mismatches = (0 until cases.length()).map { cases.getJSONObject(it) }.mapNotNull { case ->
            val name = case.getString("name")
            val release = case.getBoolean("release")
            val expect = case.getJSONObject("expect")
            val native = nativeFile(case)
            var block: io.github.umutcansu.pinvault.model.ConfigApiBlock? = null
            val error = try {
                if (case.has("labelArgument")) {
                    val label = case.getJSONObject("labelArgument").let { if (it.isNull("label")) null else it.getString("label") }
                    LabelPolicy.check(label, native, release)
                } else {
                    val parsed = ConfigParser.parse(jsConfig(case), VaultTokenStore(), { EnvironmentGuard { true } }, null, native, release)
                    block = parsed.config.configApis.getValue("default-tls")
                }
                null
            } catch (e: IllegalArgumentException) {
                e.message ?: ""
            }
            val wanted = expect.optJSONArray("errorContains")?.let { a -> (0 until a.length()).map { a.getString(it) } }.orEmpty()
            when {
                expect.getBoolean("refused") != (error != null) -> "$name: refused = ${error != null} ($error)"
                error != null && wanted.any { it !in error } -> "$name: '$error' lacks one of $wanted"
                else -> expect.optJSONObject("block")?.let { want ->
                    val b = block!!
                    val have = mapOf(
                        "configEndpoint" to b.configEndpoint, "enrollmentEndpoint" to b.enrollmentEndpoint,
                        "clientCertEndpoint" to b.clientCertEndpoint, "vaultReportEndpoint" to b.vaultReportEndpoint,
                        "clientCertLabel" to b.clientCertLabel,
                    )
                    want.keys().asSequence().mapNotNull { k ->
                        if (have[k] != want.getString(k)) "$name: block.$k = ${have[k]}, expected ${want.getString(k)}" else null
                    }.firstOrNull()
                }
            }
        }
        assertTrue("differs from bridge-file-values.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }

    // ── What the fixture cannot say ─────────────────────────────────────────

    private val file = """{"configApis":[{"id":"default-tls","url":"https://config.example.com:8091/",
        "bootstrapPins":[{"hostname":"config.example.com","sha256":["6js491FVyjNMXgvTpgowb2wKqkcpeypJ9ZG3yenXSto=","DYlpWroRQVTPdfRJ/IED+iWC/BjHVRH3xU2QaYdaW+Q="]}],
        "signaturePublicKeys":["MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE04VXLFV69g8w89xqPOaHxxsyaVspZIAfSL8WRNMYy0wAvVkQmrZJvLHdx3O89Y8jdHNnn92lGy5QtW1//HXZVA=="],
        "serverScope":"default-tls"%s}]%s}"""

    private fun native(block: String = "", top: String = "") = NativeSecurity.parse(file.format(block, top), "assets/pinvault_security.json")

    private fun parse(js: String, native: NativeSecurity, release: Boolean) =
        ConfigParser.parse(js, VaultTokenStore(), { EnvironmentGuard { true } }, null, native, release)

    @Test fun `a custom label Dart gives is refused with the line to copy into the file, not a hint to drop it`() {
        try {
            parse("""{"configApis":[{"id":"default-tls","url":"https://config.example.com:8091/","clientCertLabel":"acme"}]}""", native(), true)
            fail("accepted")
        } catch (e: BridgeInputException) {
            assertTrue(e.message, e.message!!.contains("""copy "clientCertLabel": "acme" into that block"""))
            assertTrue(e.message, e.message!!.contains("look unenrolled"))
        }
    }

    @Test fun `the value handed to the library is the file's string, and nothing when Dart only repeats the default`() {
        val js = """{"configApis":[{"id":"default-tls","url":"https://config.example.com:8091/","healthEndpoint":"health","clientCertLabel":"default"}]}"""
        val block = parse(js, native(), true).config.configApis.getValue("default-tls")
        assertEquals("health", block.healthEndpoint)
        assertEquals("default", block.clientCertLabel)
        val fromFile = parse(js.replace(""""clientCertLabel":"default"""", """"clientCertLabel":"acme""""), native(""","clientCertLabel":"acme""""), true)
        assertEquals("acme", fromFile.config.configApis.getValue("default-tls").clientCertLabel)
    }

    @Test fun `a debug build takes what a release build would refuse, and says so in its warning line`() {
        val js = """{"configApis":[{"id":"default-tls","url":"https://config.example.com:8091/","configEndpoint":"x/config","clientCertLabel":"acme"}],
            "vaultFiles":[{"key":"statement","endpoint":"api/v1/vault/statement"}]}"""
        val parsed = parse(js, native(top = ""","vaultFiles":[{"key":"statement","configApi":"default-tls"}]"""), false)
        val block = parsed.config.configApis.getValue("default-tls")
        assertEquals("x/config", block.configEndpoint)
        assertEquals("acme", block.clientCertLabel)
        val warning = parsed.relaxationWarning!!
        assertTrue(warning, warning.startsWith("PinVault: a release build of this app would refuse to start: "))
        listOf("configApis[0].configEndpoint", "configApis[0].clientCertLabel", "vaultFiles[0].endpoint").forEach {
            assertTrue("'$warning' lacks '$it'", warning.contains(it))
        }
        // Nothing to say when Dart repeats the file and the defaults.
        assertNull(parse("""{"configApis":[{"id":"default-tls","url":"https://config.example.com:8091/","configEndpoint":"api/v1/certificate-config"}]}""",
            native(), false).relaxationWarning)
    }

    @Test fun `the label rule needs no file outside a release build`() {
        LabelPolicy.check("anything", null, true)
        LabelPolicy.check("acme prod 2", null, false)
        try {
            LabelPolicy.check("", null, false)
            fail("accepted an empty label")
        } catch (e: BridgeInputException) {
            assertTrue(e.message!!.startsWith("label:"))
        }
    }

    /**
     * Every method-channel call that hands a label to the library passes it through the plugin's
     * label check first: the plugin needs a Flutter engine, so the source is read instead.
     */
    @Test fun `every method that takes a label checks it`() {
        val source = File("src/main/kotlin/io/github/umutcansu/pinvault/flutter/PinVaultFlutterPlugin.kt").readText()
        val labelMethods = listOf("enrollForResult", "isEnrolled", "isEnrollmentPending", "enrollmentVerificationCode", "enrolledClientCN",
            "enrolledClientNotAfter", "unenroll", "identityKeySecurityLevel")
        // Each branch of the method-channel `when` that calls one of them.
        val branches = Regex("""\n            "(\w+)" -> """).findAll(source).map { m ->
            val end = source.indexOf("\n            \"", m.range.last).let { if (it < 0) source.length else it }
            m.groupValues[1] to source.substring(m.range.last, end)
        }.filter { (_, body) -> labelMethods.any { Regex("""PinVault\.$it\(""").containsMatchIn(body) } }.toList()
        assertEquals(labelMethods, branches.map { it.first })
        branches.forEach { (name, body) ->
            val unwrapped = body.replace("checkedLabel(call.arguments as? String)", "").replace("checkedLabel(call.argument<String?>(\"label\"))", "")
            assertTrue("$name does not check its label", body.contains("checkedLabel("))
            assertTrue("$name hands the library an unchecked label",
                "call.arguments as? String" !in unwrapped && "call.argument<String?>(\"label\")" !in unwrapped)
        }
        // Every library call with a label is in one of those branches.
        val calls = Regex("""PinVault\.(\w+)\(""").findAll(source).map { it.groupValues[1] }.filter { it in labelMethods }.toList()
        assertEquals(calls.size, branches.sumOf { (_, body) -> Regex("""PinVault\.(\w+)\(""").findAll(body).count { it.groupValues[1] in labelMethods } })
    }
}
