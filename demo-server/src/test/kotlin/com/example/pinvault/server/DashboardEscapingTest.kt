package com.example.pinvault.server

import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.test.fail

/**
 * Y2: a vault upload with `?policy=<button data-action="approveChange" …>`
 * was stored as sent and interpolated into the vault tab's innerHTML, where
 * the dashboard's click dispatcher turned the next admin's click anywhere on
 * the page into the approval of another admin's change.
 *
 * The server now refuses unknown policy/encryption values (VaultUploadValidationTest);
 * these checks keep the panel from trusting them either.
 */
class DashboardEscapingTest {

    private fun script(name: String): String =
        javaClass.classLoader.getResource("static/js/$name")?.readText() ?: fail("static/js/$name is not on the classpath")

    /** `${…}` interpolations on lines that build markup (not toasts, prompts or lookups) whose expression mentions [field]. */
    private fun markupInterpolations(source: String, field: Regex): List<String> =
        source.lines()
            .filterNot { line -> listOf("toast(", "confirm(", "prompt(", "getElementById(").any { it in line } }
            .flatMap { line -> Regex("\\$\\{([^}]*)}").findAll(line).map { it.groupValues[1].trim() } }
            .filter { expr -> field.containsMatchIn(expr) && !expr.startsWith("t(") && !LITERAL_CHOICE.matches(expr) }

    /** `x === 'a' ? 'b' : 'c'`: the value is only compared, the output is a literal. */
    private val LITERAL_CHOICE = Regex("^[\\w.?]+ === '[^']*' \\? '[^']*' : '[^']*'$")

    @Test
    fun `the vault tab escapes the stored policy and encryption`() {
        val vault = script("app-vault.js")
        val unescaped = markupInterpolations(vault, Regex("access_policy|encryption|curPolicy|curEncryption"))
            .filterNot { it.startsWith("esc(") || it.startsWith("encodeURIComponent(") }
        assertTrue(unescaped.isEmpty(), "unescaped vault metadata in markup: $unescaped")
        assertTrue("esc(f.access_policy" in vault && "esc(f.encryption" in vault)
    }

    @Test
    fun `the key attestation shown next to requests and certificates is escaped and labelled in both languages`() {
        val sections = script("app-sections.js")
        val start = sections.indexOf("function attestationBadge(")
        assertTrue(start >= 0, "attestationBadge not found")
        val body = sections.substring(start, sections.indexOf("\n}\n", start))
        // The device-sent reason and level reach the page only through esc().
        assertTrue("esc(text)" in body && "esc(hint)" in body, body)
        assertTrue("attestationBadge(r.attestation" in sections, "waiting requests show it")
        assertTrue("attestationBadge(c.attestation" in sections, "the client certificate list shows it")
        val i18n = script("app-i18n.js")
        for (key in listOf("thRequestKey", "keyAttested", "keyNotAttested", "keyUnchecked", "keyServerMade",
            "keyAttestedHint", "keyNotAttestedHint", "keyUncheckedHint", "keyServerMadeHint")) {
            assertTrue(Regex("\\b$key:").findAll(i18n).count() == 2, "$key in TR and EN")
        }
    }

    @Test
    fun `the setup wizard escapes what the server sends and labels every check in both languages`() {
        val setup = script("app-setup.js")
        val unescaped = markupInterpolations(setup, Regex("\\b(c\\.(current|fix|id|level)|a\\.(id|mode|port)|e\\.message|code|env)\\b"))
            // setupFixBox / setupEnvBox / setupLevelBadge / setupSelected build the markup and escape (checked below).
            .filterNot { it.startsWith("esc(") || Regex("^setup[A-Z]\\w*\\(").containsMatchIn(it) }
        assertTrue(unescaped.isEmpty(), "unescaped server values in the setup wizard: $unescaped")
        // The helpers that build markup from those values escape them.
        assertTrue("<pre class=\"json-box\">${'$'}{esc(fix)}</pre>" in setup && "${'$'}{esc(text)}" in setup && "${'$'}{esc(code)}" in setup)
        // Every checklist item the server can send has a title and a reason, in TR and EN.
        val ids = com.example.pinvault.server.service.SetupReport.checks(emptyMap()).map { it.id } +
            com.example.pinvault.server.service.SetupReport.checks(mapOf("ALLOW_TEST_HOOKS" to "true")).map { it.id }
        for (id in ids.toSet()) {
            for (key in listOf("setup_$id", "setup_${id}_why")) {
                assertTrue(Regex("\\b$key:").findAll(setup).count() == 2, "$key in TR and EN")
            }
        }
    }

    @Test
    fun `the setup wizard's how-to steps cover every check in both languages and escape what the server sends`() {
        val howto = script("app-setup-howto.js")
        val setup = script("app-setup.js")
        // Server values reach the how-to markup only through esc() or a setup helper.
        val unescaped = markupInterpolations(howto, Regex("\\b(c\\.(current|fix|id|level|key|configApiId)|h\\.\\w+|fix|apiId|key)\\b"))
            .filterNot { it.startsWith("esc(") || Regex("^setup[A-Z]\\w*\\(").containsMatchIn(it) || it == "colspan || 4" }
        assertTrue(unescaped.isEmpty(), "unescaped values in the how-to markup: $unescaped")
        assertTrue("<pre class=\"json-box\">${'$'}{esc(c.fix)}</pre>" in howto, "the .env fix is escaped")
        // Every server check has steps in TR and EN, and the last step is the verification.
        val serverIds = (com.example.pinvault.server.service.SetupReport.checks(emptyMap()) +
            com.example.pinvault.server.service.SetupReport.checks(mapOf("ALLOW_TEST_HOOKS" to "true"))).map { it.id }.toSet()
        // Every certificate check the wizard labels (setupc_<id>) except the plain count.
        val certIds = Regex("\\bsetupc_([a-z0-9_]+):").findAll(setup).map { it.groupValues[1] }
            .filterNot { it.endsWith("_why") || it == "enrolled_devices" }.toSet()
        for (id in serverIds + certIds) {
            assertTrue(Regex("\\bsetuph_$id:").findAll(howto).count() == 2, "setuph_$id in TR and EN")
        }
        for (key in listOf("setupHowto", "setupHowtoClose", "setupHowtoVerify", "setupHowtoRestart", "setupOrderTitle", "setupOrder", "setupNextTitle",
            "setupNext_dependency", "setupNext_paste", "setupNext_token", "setupNext_guard", "setupNext_integrity", "setupNext_run", "setupNext_release", "setupNext_rerun")) {
            assertTrue(Regex("\\b$key:").findAll(howto).count() == 2, "$key in TR and EN")
        }
        // The wizard draws them: the button and row under every checklist row, the order card, the next-steps card.
        for (hook in listOf("setupHowtoButton(", "setupHowtoRow(", "setupHowtoHostRow(", "setupOrderCard()", "setupNextStepsCard()")) {
            assertTrue(hook in setup, "$hook is used by the wizard")
        }
        val index = javaClass.classLoader.getResource("static/index.html")?.readText() ?: fail("index.html")
        assertTrue(index.indexOf("app-setup.js") < index.indexOf("app-setup-howto.js"), "the how-to script loads after the wizard")
        val main = script("app-main.js")
        for (handler in listOf("toggleSetupHowto", "setupGoSetting")) {
            assertTrue(Regex("\\b$handler\\b").containsMatchIn(main), "$handler must be a registered action")
        }
    }

    @Test
    fun `host and Config API names are escaped where they become markup`() {
        val hosts = script("app-hosts.js")
        val unescaped = markupInterpolations(hosts, Regex("\\b(p\\.hostname|host\\.hostname|apiId|configApiId|commonName|api\\.mode)\\b"))
            .filterNot { it.startsWith("esc(") || it.startsWith("encodeURIComponent(") || it.startsWith("(currentConfig.pins.find(") }
        assertTrue(unescaped.isEmpty(), "unescaped admin-controlled values in markup: $unescaped")
    }

    @Test
    fun `revoke and forget show the unverified device ids, escaped, and cascade only after a confirm`() {
        val sections = script("app-sections.js")
        fun body(name: String): String {
            val start = Regex("(async )?function $name\\(").find(sections)?.range?.first ?: fail("$name not found")
            return sections.substring(start, sections.indexOf("\n}\n", start))
        }
        // The default calls never cascade.
        assertTrue("cascadeUnverified" !in body("revokeClientCert"), "a revoke must not cascade by default")
        assertTrue("cascadeUnverified" !in body("forgetClientIdentity"), "a forget must not cascade by default")
        assertTrue("showUnverifiedDevices(" in body("revokeClientCert"))
        assertTrue("/devices`" in body("forgetClientIdentity"), "forget asks which ids it would leave before forgetting")
        // The cascade asks first.
        for (name in listOf("cascadeRevokeClientCert", "doForgetClientIdentity")) {
            val fn = body(name)
            assertTrue(fn.indexOf("confirm(") in 0 until fn.indexOf("apiFetch("), "$name must confirm before it calls the server")
        }
        // Device ids are whatever the enrolling party sent: escaped where they become markup.
        val notice = body("showUnverifiedDevices")
        assertTrue("esc(d)" in notice && "esc(id)" in notice)
        val i18n = script("app-i18n.js")
        for (key in listOf("unverifiedAfterRevoke", "unverifiedBeforeForget", "unverifiedExplain", "cascadeConfirm", "cascadeRevokeBtn", "forgetCascadeBtn")) {
            assertTrue(Regex("\\b$key:").findAll(i18n).count() == 2, "$key needs a text in both languages")
        }
        val main = script("app-main.js")
        for (handler in listOf("cascadeRevokeClientCert", "doForgetClientIdentity", "dismissUnverifiedNotice")) {
            assertTrue(handler in main, "$handler must be a registered action")
        }
    }

    @Test
    fun `the approval card shows trust roots and changed values, escaped, in both languages`() {
        val js = script("app-governance.js")
        // A managed trust root that a change adds or removes, by value (review 2026-11-09).
        assertTrue(js.contains("const roots = d.trustRoots || {};"), "the card reads the stored trust root diff")
        assertTrue(js.contains("rootsAdded.map(h => pinChip(h, 'add')).concat(rootsRemoved.map(h => pinChip(h, 'del')))"), "roots are drawn as pin chips (pinChip escapes)")
        // Settings and attestation changes: name, before → after, through factsTable (which escapes both cells).
        assertTrue(js.contains("factsTable(t('diffChangesTitle'), d.changes.map(c => [c.name, `\${shown(c.before)} → \${shown(c.after)}`]))"), "changed values go through factsTable")
        assertTrue(js.contains("esc(t('diffFloorLowered', d.floorLowered.join(', ')))"), "the lowered floor flags are escaped")
        val i18n = script("app-i18n.js")
        for (key in listOf("diffTrustRoots", "diffTrustRootsNote", "diffChangesTitle", "diffUnset", "diffNoValueChange", "diffFloorLowered")) {
            assertTrue(Regex("\\b$key:").findAll(i18n).count() == 2, "$key needs a text in both languages")
        }
    }

    @Test
    fun `approving or rejecting a change asks first and shows what it is`() {
        val governance = script("app-governance.js")
        fun body(name: String): String {
            val start = governance.indexOf("async function $name(")
            assertTrue(start >= 0, "$name not found")
            return governance.substring(start, governance.indexOf("\n}\n", start))
        }
        val approve = body("approveChange")
        assertTrue(approve.indexOf("confirm(") in 0 until approve.indexOf("apiFetch("), "approveChange must confirm before it calls the server")
        assertTrue("changeRequestFor(" in approve, "the confirmation must describe the request as the server has it")
        val reject = body("rejectChange")
        // The question is the in-page dialog (pvInputDialog) since window.prompt() went away.
        val asks = listOf("pvInputDialog(", "prompt(").map { reject.indexOf(it) }.filter { it >= 0 }.minOrNull() ?: -1
        assertTrue(asks in 0 until reject.indexOf("apiFetch("), "rejectChange must ask before it calls the server")
        assertTrue(Regex("\\bapproveConfirm:").findAll(script("app-i18n.js")).count() == 2, "approveConfirm needs a text in both languages")
    }

    @Test
    fun `the settings import preview escapes every line the file and the server send`() {
        val transfer = script("app-transfer.js")
        // Every markup interpolation is esc(…), t(…) or one of these, whose parts are esc(…) themselves.
        val allowed = setOf(
            "rows", "transferPreviewHtml()", "changes.length && !problems.length ? '' : 'disabled'",
            "c.before == null ? '<span class=\"muted\">—</span>' : esc(c.before)",
            "c.after == null ? '<span class=\"muted\">—</span>' : esc(c.after)",
            // Plain text joined before esc(t('xferFloor', floor)).
            "s", "flags.join(', ')"
        )
        val loose = transfer.lines()
            .filterNot { line -> listOf("toast(", "confirm(", "prompt(", "getElementById(").any { it in line } }
            .flatMap { line -> Regex("\\$\\{([^}]*)}").findAll(line).map { it.groupValues[1].trim() } }
            .filterNot { it.startsWith("esc(") || it.startsWith("t(") || it in allowed }
            // The start of a nested template: its own interpolations are checked on their own.
            .filterNot { Regex("^(problems|skipped|floor)[.\\w]*( \\? `|\\.map\\()").containsMatchIn(it) }
        assertTrue(loose.isEmpty(), "unescaped interpolation(s) in the settings import preview: $loose")
        for (field in listOf("c.item", "c.section", "s.item", "s.reason", "x")) {
            assertTrue("esc($field" in transfer || "esc(transferSection($field" in transfer, "$field reaches the page through esc()")
        }
        val i18n = listOf(script("app-transfer.js"))
        for (key in listOf("xferTitle", "xferHint", "xferExport", "xferImport", "xferApply", "xferConfirm", "xferRefused")) {
            assertTrue(Regex("\\b$key:").findAll(i18n.single()).count() == 2, "$key in TR and EN")
        }
    }
}
