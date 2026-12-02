package io.github.umutcansu.pinvault.flutter

import org.json.JSONObject
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The libraries' shared security file fixture
 * (`pinvault-ios/Tests/PinVaultTests/Fixtures/parity/security-file.json`)
 * through this bridge's native-file reader ([NativeSecurity.parse], debug, no
 * Dart config): every case without `options` and `release` gets the library's
 * verdict here too — one file, one verdict, whoever reads it.
 *
 * Gradle does not know the JSON as a test input: a change to it alone needs
 * `--rerun-tasks`.
 */
class SecurityFileParityTest {

    /**
     * The cases whose refusal is a rule the library's partial reading leaves to
     * this bridge (`BridgeSecurityFile.fileProblem`): what a file must contain,
     * the vault entries' cross-references and the probe build. Here Dart may still
     * supply part of a block, and only the config says which blocks start — the
     * bridge applies them when Dart calls `start` (SecurityPolicy, ConfigParser).
     * The iOS bridges carry the same list.
     */
    private val bridgeRules = mapOf(
        "url is required: with no code around the file, nothing else names where the block talks to" to
            "requiredness: Dart gives url in a debug build; a release build requires it in the file (SecurityPolicy)",
        "bootstrap pins are required unless the block allows an unpinned Config API" to
            "requiredness: Dart gives them in a debug build; a release build requires them in the file (SecurityPolicy)",
        "signing keys are required unless the block allows unsigned configs" to
            "requiredness: Dart gives them in a debug build; a release build requires them in the file (SecurityPolicy)",
        "a vault file on a Config API the file does not declare" to
            "vault cross-reference: the vault entry's block is resolved against the config Dart starts",
        "a vault file without configApi goes to the library's default id ('default'), which this file does not declare" to
            "vault cross-reference: the default block is resolved against the config Dart starts",
        "a vault file on an optional block the app did not start" to
            "vault cross-reference: which blocks start is the Dart config's",
        "an optional block that breaks a builder rule is refused even when not started" to
            "probe build: the builder judges a block when Dart starts it",
    )

    @Test fun `every debug case of the shared fixture gets the library's verdict`() {
        val file = File("../../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/security-file.json")
        assertTrue("run from the bridge's android module directory (${file.absolutePath})", file.isFile)
        val cases = JSONObject(file.readText(Charsets.UTF_8)).getJSONArray("cases")
        val seen = mutableSetOf<String>()
        val mismatches = (0 until cases.length()).map { cases.getJSONObject(it) }
            .filter { !it.has("options") && !it.optBoolean("release", false) }
            .mapNotNull { case ->
                val name = case.getString("name")
                seen += name
                val text = if (case.has("fileText")) case.getString("fileText") else case.getJSONObject("file").toString()
                val accepted = case.getJSONObject("expect").getBoolean("accepted")
                val error = try {
                    NativeSecurity.parse(text, "assets/pinvault_security.json")
                    null
                } catch (e: BridgeInputException) {
                    e
                }
                when {
                    // A listed case must need the exception: this reader accepts the file.
                    name in bridgeRules -> error?.let { "$name: listed as the bridge's rule, but refused here (${it.message}); drop it from the list" }
                    accepted && error != null -> "$name: refused (${error.message}), expected accepted"
                    !accepted && error == null -> "$name: accepted, expected refused"
                    else -> null
                }
            }
        val stale = bridgeRules.keys - seen
        assertTrue("listed but not in the fixture: $stale", stale.isEmpty())
        assertTrue("differs from security-file.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }
}
