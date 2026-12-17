package com.example.pinvault.server.service

import com.example.pinvault.server.model.HostPin
import com.example.pinvault.server.model.PinConfig
import com.example.pinvault.server.model.PinConfigHistoryEntry
import com.example.pinvault.server.route.LiveGateDecision
import com.example.pinvault.server.route.isValidIdentifier
import com.example.pinvault.server.route.liveGateDecision
import com.example.pinvault.server.route.vaultUploadError
import com.example.pinvault.server.service.attestation.AttestationPolicy
import com.example.pinvault.server.service.attestation.AttestationService
import com.example.pinvault.server.service.attestation.FlagAction
import com.example.pinvault.server.store.AttestationPolicyStore
import com.example.pinvault.server.store.ConfigApiRegistry
import com.example.pinvault.server.store.DeviceHostAclStore
import com.example.pinvault.server.store.EnrollmentPolicyStore
import com.example.pinvault.server.store.PinConfigHistoryStore
import com.example.pinvault.server.store.PinConfigStore
import com.example.pinvault.server.store.VaultFileStore
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import java.security.MessageDigest
import java.time.Instant

/**
 * The settings export and import (`GET /api/v1/settings/export`,
 * `POST /api/v1/settings/import[/preview]`).
 *
 * The file is versioned JSON ([FORMAT], [FORMAT_VERSION]) that a person can
 * read: the dashboard's saved server settings, every Config API with its
 * port, mode and vault switch, each one's pins and managed trust roots, its
 * default and per-device host lists, its vault files' policies and its
 * attestation policy. Enrollment policies are written for information only.
 *
 * NO SECRET goes in: keystores, the config-signing key, token secrets, API
 * keys, host client certificates, vault file contents and enrollment codes
 * stay on the server they belong to (decided 2026-11-30). The importing
 * server keeps its own.
 *
 * An import only adds and updates (decided 2026-11-30): a host, root,
 * host-list name or setting the file does not mention stays as it is, and
 * nothing is removed. A Config API the file names and this server lacks is
 * created STOPPED (nothing listens until an admin starts it). Pin versions
 * never go back: a host whose entry changes gets the next version here,
 * whatever number the file carries.
 *
 * The preview, the approval card ([ChangeDescriber], operation
 * `settings_import`) and the handler all plan with [plan], so what a second
 * admin approves is what is written; the card's `stateKey` is the plan's
 * fingerprint, and an approval after anything it lists moved is stale.
 */
class SettingsTransfer(
    private val pins: PinConfigStore,
    private val history: PinConfigHistoryStore,
    private val settings: ServerSettingsStore?,
    private val registry: ConfigApiRegistry,
    /** The Config APIs this server knows (running and stopped). */
    private val configApis: () -> List<ApiInfo>,
    /** Lists a Config API the import registered as stopped (the dashboard shows it; nothing listens). */
    private val addStopped: (id: String, port: Int, mode: String) -> Unit,
    private val hostAcl: DeviceHostAclStore,
    private val vaultFiles: VaultFileStore,
    private val attestation: AttestationService? = null,
    private val attestationPolicies: AttestationPolicyStore? = null,
    private val enrollmentPolicies: EnrollmentPolicyStore? = null,
    private val liveGate: LiveCertificateGate? = null,
    private val audit: AuditLog? = null,
    /** The environment a settings change is checked against (would the next start come up?). */
    private val env: () -> Map<String, String> = System::getenv,
    /** Whether this server's environment fixes a setting (then the file's value is left out); a parameter for the tests. */
    private val lockedByEnvironment: (String) -> Boolean = ServerEnv::lockedByEnvironment
) {
    data class ApiInfo(val id: String, val port: Int, val mode: String, val running: Boolean)

    /** The file is refused: [error] is the machine-readable reason, [details] one line each. */
    class BadFile(val error: String, message: String, val details: List<String> = listOf(message)) : IllegalArgumentException(message) {
        fun body(): JsonObject = buildJsonObject {
            put("error", error)
            put("message", message ?: error)
            putJsonArray("details") { details.forEach { add(it) } }
        }
    }

    /** The plan cannot be written as it is (the server would not start, the live check failed, the floor needs approval). */
    class Refused(val status: HttpStatusCode, val error: String, message: String, val details: List<String> = listOf(message)) :
        IllegalStateException(message) {
        fun body(): JsonObject = buildJsonObject {
            put("error", error)
            put("message", message ?: error)
            putJsonArray("details") { details.forEach { add(it) } }
        }
    }

    /** One line of the difference: [before] / [after] null = not set (or not there). */
    data class Change(val section: String, val scope: String, val item: String, val before: String?, val after: String?)

    /** One thing of the file that is not written, and why. */
    data class Skip(val section: String, val scope: String, val item: String, val reason: String)

    /**
     * [before] = the file when planned, its version too: the write is refused
     * once any of it moved. Without the version a relaxation planned against a
     * harmless v1 opened the secret v2 uploaded under the same policy in
     * between (review 2026-12-17, F2 — the import's copy of 2026-12-12 F3).
     */
    class VaultChange(
        val scope: String, val key: String, val accessPolicy: String, val encryption: String, val expiresAt: String?, val expiryChanges: Boolean,
        val before: Before
    ) {
        data class Before(val accessPolicy: String, val encryption: String, val expiresAt: String?, val version: Int)
    }

    class Plan internal constructor(
        val exportedAt: String,
        val exportedBy: String,
        val changes: List<Change>,
        val skipped: List<Skip>,
        /** Config APIs to create (stopped). */
        val newApis: List<ApiInfo>,
        /** Per scope whose pins or roots change: what it holds and what it will hold. */
        val pinChanges: Map<String, Pair<PinConfig, PinConfig>>,
        val vaultEnabled: Map<String, Boolean>,
        /** Names to add to each scope's default host list. */
        val defaultAclAdds: Map<String, List<String>>,
        /** (scope, device) → names to grant. */
        val deviceAclAdds: Map<Pair<String, String>, List<String>>,
        val vaultChanges: List<VaultChange>,
        /** Per scope: the policy to store (approved relaxations not yet set) and the floor flags it lowers. */
        val attestationChanges: Map<String, Pair<AttestationPolicy, List<String>>>,
        val settingsChange: ServerSettingsChange?,
        /** What stops the plan from being written; empty when it can be. */
        val problems: List<String>,
        /** The live certificate check per scope whose pins change (null when it is off). */
        internal val liveChecks: Map<String, LiveGateDecision>,
        /** The saved settings [settingsChange] was planned from: the write is refused once they moved. */
        internal val settingsBase: Map<String, String>? = null,
        /** Per scope in [attestationChanges]: the stored policy version it was planned from (0 = none stored). */
        internal val attestationBase: Map<String, Int> = emptyMap()
    ) {
        val isEmpty: Boolean get() = changes.isEmpty()
        val floorLowered: Map<String, List<String>> get() = attestationChanges.mapValues { it.value.second }.filterValues { it.isNotEmpty() }

        /** The fingerprint the approval card is kept by: any line of the difference that moves makes it stale. */
        fun stateKey(): String {
            val text = buildString {
                changes.forEach { append("c\u0000${it.section}\u0000${it.scope}\u0000${it.item}\u0000${it.before ?: "\u0001"}\u0000${it.after ?: "\u0001"}\n") }
                skipped.forEach { append("s\u0000${it.section}\u0000${it.scope}\u0000${it.item}\u0000${it.reason}\n") }
                problems.forEach { append("p\u0000$it\n") }
                floorLowered.toSortedMap().forEach { (s, f) -> append("f\u0000$s\u0000${f.sorted().joinToString(",")}\n") }
            }
            return MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it) }
        }

        /** One line for the card and the audit entry: the count first, the line is cut at its end. */
        fun summary(): String {
            val bySection = changes.groupingBy { it.section }.eachCount()
            val head = "Import settings from the file of ${ApprovalService.plainText(exportedBy, 60).ifEmpty { "an unknown admin" }}" +
                (exportedAt.takeIf { it.isNotEmpty() }?.let { " (${ApprovalService.plainText(it, 40).take(19)})" } ?: "") +
                " — ${changes.size} change${if (changes.size == 1) "" else "s"}"
            val parts = SECTIONS.mapNotNull { s -> bySection[s]?.let { "$it $s" } }
            val floor = floorLowered.takeIf { it.isNotEmpty() }?.let { f ->
                "; LOWERS the attestation floor: " + f.entries.joinToString { (s, flags) -> "$s ${flags.joinToString()}" }
            } ?: ""
            return head + (if (parts.isEmpty()) ": nothing to change" else ": " + parts.joinToString(", ")) + floor +
                (if (skipped.isEmpty()) "" else "; ${skipped.size} item(s) of the file left out") +
                (if (newApis.isEmpty()) "" else "; creates ${newApis.joinToString { it.id }} (stopped)")
        }

        fun toJson(): JsonObject = buildJsonObject {
            put("format", FORMAT)
            put("formatVersion", FORMAT_VERSION)
            put("exportedAt", exportedAt)
            put("exportedBy", exportedBy)
            put("summary", summary())
            putJsonArray("changes") {
                changes.forEach { c ->
                    add(buildJsonObject {
                        put("section", c.section); put("scope", c.scope); put("item", c.item)
                        put("before", c.before); put("after", c.after)
                    })
                }
            }
            putJsonArray("skipped") {
                skipped.forEach { s -> add(buildJsonObject { put("section", s.section); put("scope", s.scope); put("item", s.item); put("reason", s.reason) }) }
            }
            putJsonArray("newConfigApis") { newApis.forEach { add(buildJsonObject { put("id", it.id); put("port", it.port); put("mode", it.mode) }) } }
            putJsonArray("problems") { problems.forEach { add(it) } }
            putJsonObject("floorLowered") { floorLowered.forEach { (s, f) -> putJsonArray(s) { f.forEach { add(it) } } } }
            putJsonObject("liveCheck") {
                liveChecks.forEach { (s, d) ->
                    putJsonObject(s) {
                        put("outcome", d.outcome)
                        d.result?.let { put("result", Json.encodeToJsonElement(LiveCertificateGate.Result.serializer(), it)) }
                    }
                }
            }
        }

        /**
         * `{"name", "before", "after"}` rows: the table the dashboard draws on an
         * approval card, and the `settings_imported` audit detail. Values are
         * NEVER cut: a second admin approves every host name, pin and setting
         * value in full (a row cut at 200 characters let names past the cut be
         * approved unseen — review 2026-12-03). Control characters are blanked.
         */
        fun cardRows(): JsonArray = buildJsonArray {
            changes.forEach { c ->
                add(buildJsonObject {
                    put("name", ApprovalService.plainText("${c.scope.ifEmpty { "server" }} · ${c.section} · ${c.item}", Int.MAX_VALUE))
                    put("before", c.before?.let { ApprovalService.plainText(it, Int.MAX_VALUE) })
                    put("after", c.after?.let { ApprovalService.plainText(it, Int.MAX_VALUE) })
                })
            }
        }

        /**
         * The live certificate check per scope whose pins change, for the card
         * (the shape the pin editor's card stores as `liveCheck`): a warning or
         * an override is shown to the approver, not only a refusal.
         */
        fun liveCheckDetail(): JsonObject = buildJsonObject {
            liveChecks.forEach { (scope, d) ->
                d.result?.let { put(scope, Json.encodeToJsonElement(LiveCertificateGate.Result.serializer(), it)) }
            }
        }
    }

    // ── Export ──────────────────────────────────────────────────────────

    /** Every Config API this server knows: the listeners' own list, and registered rows it does not hold. */
    private fun knownApis(): List<ApiInfo> {
        val listed = configApis().associateBy { it.id }
        val rows = registry.rows().filter { it.id !in listed }.map { ApiInfo(it.id, it.port, it.mode, false) }
        return (listed.values + rows).sortedBy { it.id }
    }

    /** The export file (see the class comment). Records `settings_exported` with what it holds. */
    fun export(now: Instant = Instant.now()): JsonObject {
        val actor = AuditContext.actor()
        val apis = knownApis()
        var hostCount = 0
        val file = buildJsonObject {
            put("format", FORMAT)
            put("formatVersion", FORMAT_VERSION)
            put("exportedAt", now.toString())
            put("exportedBy", actor)
            put("note", "PinVault settings. No secrets: keystores, signing keys, token secrets, API keys, host client certificates, " +
                "vault file contents and enrollment codes are not in this file. An import only adds and updates; it removes nothing.")
            settings?.let { store ->
                putJsonObject("serverSettings") {
                    putJsonObject("values") { store.values().toSortedMap().forEach { (k, v) -> put(k, v) } }
                }
            }
            putJsonArray("configApis") {
                apis.forEach { api ->
                    val config = pins.load(api.id)
                    hostCount += config.pins.size
                    add(buildJsonObject {
                        put("id", api.id)
                        put("port", api.port)
                        put("mode", api.mode)
                        put("vaultEnabled", registry.isVaultEnabled(api.id))
                        putJsonArray("pins") {
                            config.pins.sortedBy { it.hostname.lowercase() }.forEach { p ->
                                add(buildJsonObject {
                                    put("hostname", p.hostname)
                                    putJsonArray("sha256") { p.sha256.forEach { add(it) } }
                                    put("version", p.version)
                                    put("forceUpdate", p.forceUpdate)
                                    put("mtls", p.mtls)
                                })
                            }
                        }
                        putJsonArray("trustRoots") { config.trustRoots.forEach { add(it) } }
                        putJsonArray("defaultHostAcl") { hostAcl.listDefault(api.id).sorted().forEach { add(it) } }
                        putJsonObject("deviceHostAcl") {
                            hostAcl.devicesWithAcl(api.id).forEach { (device, hosts) -> putJsonArray(device) { hosts.forEach { add(it) } } }
                        }
                        putJsonArray("vaultFiles") {
                            vaultFiles.summaries(api.id).sortedBy { it.key }.forEach { f ->
                                add(buildJsonObject {
                                    put("key", f.key)
                                    put("accessPolicy", f.accessPolicy)
                                    put("encryption", f.encryption)
                                    put("expiresAt", f.expiresAt)
                                    put("version", f.version)
                                })
                            }
                        }
                        // Only a policy an admin stored: a scope on the server default follows ATTESTATION_POLICY_DEFAULT.
                        attestation?.policyFor(api.id)?.takeIf { it.version > 0 }?.let { p ->
                            putJsonObject("attestationPolicy") {
                                putJsonObject("flags") { p.flags.toSortedMap().forEach { (k, v) -> put(k, v) } }
                                put("revealReasons", p.revealReasons)
                                put("tokenTtlSeconds", p.tokenTtlSeconds)
                                put("attestIntervalSeconds", p.attestIntervalSeconds)
                            }
                        }
                    })
                }
            }
            enrollmentPolicies?.let { store ->
                putJsonObject("info") {
                    put("enrollmentPoliciesNote", "For information only: an import never creates an enrollment policy (its code is shown once and cannot be moved).")
                    putJsonArray("enrollmentPolicies") {
                        store.getAll().forEach { p ->
                            add(buildJsonObject {
                                put("name", p.name); put("maxDevices", p.maxDevices); put("usedCount", p.usedCount)
                                put("requireApproval", p.requireApproval); put("expiresAt", p.expiresAt); put("stopped", p.stoppedAt != null)
                            })
                        }
                    }
                }
            }
        }
        audit?.record(
            "settings_exported",
            "Settings exported by $actor: ${apis.size} Config API(s), $hostCount host(s); no secrets in the file",
            detail = buildJsonObject {
                put("configApis", apis.size); put("hosts", hostCount)
                put("serverSettings", settings?.values()?.size ?: 0)
            },
            actor = actor
        )
        return file
    }

    // ── Plan ────────────────────────────────────────────────────────────

    /**
     * What importing [body] would change here, now. Throws [BadFile] for a
     * file that is not a settings export of this format version, or that
     * carries a value this server refuses. Runs the live certificate check
     * (network) for every scope whose pins change, when it is on.
     */
    fun plan(body: ByteArray, liveOverride: String? = null): Plan {
        val root = try {
            Json.parseToJsonElement(body.decodeToString()) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: throw BadFile("invalid_file", "The file is not JSON: choose a file this panel exported.")
        val format = (root["format"] as? JsonPrimitive)?.contentOrNull
        if (format != FORMAT) throw BadFile("not_a_settings_file", "This is not a PinVault settings file (\"format\": \"$FORMAT\" is missing).")
        val version = (root["formatVersion"] as? JsonPrimitive)?.takeUnless { it.isString }?.intOrNull
            ?: throw BadFile("invalid_file", "formatVersion is missing or not a number.")
        if (version != FORMAT_VERSION) {
            throw BadFile("unsupported_format_version",
                "The file is format version $version; this server reads version $FORMAT_VERSION. Export it again from a server of the same release.")
        }
        val errors = mutableListOf<String>()
        val changes = mutableListOf<Change>()
        val skipped = mutableListOf<Skip>()
        val problems = mutableListOf<String>()

        // Server settings ───────────────────────────────────────────────
        var settingsChange: ServerSettingsChange? = null
        var settingsBase: Map<String, String>? = null
        when (val section = root["serverSettings"]) {
            null, is JsonNull -> Unit
            !is JsonObject -> errors += "serverSettings must be an object"
            else -> {
                val values = section["values"] as? JsonObject
                if (values == null) errors += "serverSettings.values must be an object"
                else if (settings == null) skipped += Skip(SETTINGS, "", "every value", "this server keeps no dashboard settings")
                else {
                    val kept = LinkedHashMap<String, JsonElement>()
                    for ((key, element) in values) {
                        val text = (element as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
                        when {
                            ServerSettingsCatalog.find(key) == null -> errors += "serverSettings.$key: not a setting the dashboard may change"
                            text == null -> errors += "serverSettings.$key: must be a string"
                            text.isEmpty() -> skipped += Skip(SETTINGS, "", key, "an empty value: an import never clears a setting")
                            lockedByEnvironment(key) -> skipped += Skip(SETTINGS, "", key, "set in this server's environment; change it there")
                            else -> kept[key] = JsonPrimitive(text)
                        }
                    }
                    if (kept.isNotEmpty()) {
                        val base = settings.values()
                        val change = ServerSettingsChange.plan(base, JsonObject(kept), env())
                        errors += change.errors.map { "serverSettings.$it" }
                        problems += change.startProblems.map { "The server would not start with these settings: $it" }
                        if (change.errors.isEmpty()) {
                            settingsChange = change
                            settingsBase = base
                            change.changed.forEach { (key, v) -> changes += Change(SETTINGS, "", key, v.first, v.second) }
                        }
                    }
                }
            }
        }

        // Config APIs ───────────────────────────────────────────────────
        val known = knownApis().associateBy { it.id }
        val newApis = mutableListOf<ApiInfo>()
        val pinChanges = linkedMapOf<String, Pair<PinConfig, PinConfig>>()
        val vaultEnabled = linkedMapOf<String, Boolean>()
        val defaultAclAdds = linkedMapOf<String, List<String>>()
        val deviceAclAdds = linkedMapOf<Pair<String, String>, List<String>>()
        val vaultChanges = mutableListOf<VaultChange>()
        val attestationChanges = linkedMapOf<String, Pair<AttestationPolicy, List<String>>>()
        val attestationBase = linkedMapOf<String, Int>()
        val liveChecks = linkedMapOf<String, LiveGateDecision>()
        val seen = HashSet<String>()

        val apis = when (val element = root["configApis"]) {
            null, is JsonNull -> emptyList()
            is JsonArray -> element
            else -> { errors += "configApis must be an array"; emptyList() }
        }
        if (apis.size > MAX_CONFIG_APIS) errors += "configApis: at most $MAX_CONFIG_APIS"
        for ((index, element) in apis.take(MAX_CONFIG_APIS).withIndex()) {
            val api = element as? JsonObject
            if (api == null) { errors += "configApis[$index] must be an object"; continue }
            val id = (api["id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (id == null || !isValidIdentifier(id)) { errors += "configApis[$index].id: letters, digits, '.', '_', ':' and '-' only, at most 64"; continue }
            if (!seen.add(id)) { errors += "configApis: $id is listed twice"; continue }
            val port = (api["port"] as? JsonPrimitive)?.takeUnless { it.isString }?.intOrNull
            val mode = (api["mode"] as? JsonPrimitive)?.takeIf { it.isString }?.content ?: "tls"
            if (port == null || port !in 1..65535) { errors += "$id.port must be 1..65535"; continue }
            if (mode !in setOf("tls", "mtls")) { errors += "$id.mode must be \"tls\" or \"mtls\""; continue }
            val here = known[id]
            if (here == null) {
                newApis += ApiInfo(id, port, mode, false)
                changes += Change(CONFIG_APIS, id, "Config API", null, "port $port, $mode — created stopped")
            } else if (here.port != port || here.mode != mode) {
                skipped += Skip(CONFIG_APIS, id, "port and mode",
                    "port ${here.port} ${here.mode} here, $port $mode in the file: not changed (stop and start it from the Config API page)")
            }

            // Vault switch.
            api["vaultEnabled"]?.takeUnless { it is JsonNull }?.let { v ->
                val enabled = (v as? JsonPrimitive)?.takeUnless { it.isString }?.booleanOrNull
                if (enabled == null) errors += "$id.vaultEnabled must be true or false"
                else {
                    val current = if (here == null) true else registry.isVaultEnabled(id)
                    if (current != enabled) {
                        vaultEnabled[id] = enabled
                        changes += Change(CONFIG_APIS, id, "vault downloads", onOff(current), onOff(enabled))
                    }
                }
            }

            planPins(id, api, errors, changes, liveOverride)?.let { (current, planned, live) ->
                pinChanges[id] = current to planned
                live?.let {
                    liveChecks[id] = it
                    if (it.blocked) problems += "$id: live certificate check failed: ${it.result?.describe() ?: "blocked"}"
                }
            }
            planAcl(id, api, errors, changes, defaultAclAdds, deviceAclAdds)
            planVault(id, here == null, api, errors, changes, skipped, vaultChanges)
            planAttestation(id, api, errors, changes, skipped, attestationChanges, attestationBase)
        }

        if (errors.isNotEmpty()) {
            throw BadFile("invalid_settings_file", "The file has ${errors.size} value(s) this server refuses: ${errors.first()}", errors.take(50))
        }
        return Plan(
            exportedAt = (root["exportedAt"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
            exportedBy = (root["exportedBy"] as? JsonPrimitive)?.contentOrNull.orEmpty(),
            changes = changes, skipped = skipped, newApis = newApis, pinChanges = pinChanges,
            vaultEnabled = vaultEnabled, defaultAclAdds = defaultAclAdds, deviceAclAdds = deviceAclAdds,
            vaultChanges = vaultChanges, attestationChanges = attestationChanges, settingsChange = settingsChange,
            problems = problems, liveChecks = liveChecks, settingsBase = settingsBase, attestationBase = attestationBase
        )
    }

    private fun onOff(value: Boolean) = if (value) "on" else "off"

    private fun pinText(pin: HostPin): String =
        pin.sha256.joinToString(", ") +
            (if (pin.mtls) ", mTLS" else "") + (if (pin.forceUpdate) ", force update" else "")

    private fun strings(element: JsonElement?, what: String, errors: MutableList<String>): List<String>? = when (element) {
        null, is JsonNull -> null
        is JsonArray -> element.map { e ->
            (e as? JsonPrimitive)?.takeIf { it.isString }?.content ?: run { errors += "$what must be an array of strings"; return null }
        }
        else -> { errors += "$what must be an array of strings"; null }
    }

    /** The scope's pins after the file's entries are laid over them: same rules and versioning as `PUT /api/v1/certificate-config`. */
    private fun planPins(
        id: String, api: JsonObject, errors: MutableList<String>, changes: MutableList<Change>, liveOverride: String?
    ): Triple<PinConfig, PinConfig, LiveGateDecision?>? {
        val entries = when (val element = api["pins"]) {
            null, is JsonNull -> emptyList()
            is JsonArray -> element
            else -> { errors += "$id.pins must be an array"; return null }
        }
        val roots = strings(api["trustRoots"], "$id.trustRoots", errors).orEmpty().map { it.trim() }
        val sent = entries.mapIndexedNotNull { i, element ->
            val entry = element as? JsonObject ?: run { errors += "$id.pins[$i] must be an object"; return@mapIndexedNotNull null }
            val hostname = (entry["hostname"] as? JsonPrimitive)?.takeIf { it.isString }?.content
                ?: run { errors += "$id.pins[$i].hostname must be a string"; return@mapIndexedNotNull null }
            val sha256 = strings(entry["sha256"], "$id.pins[$i].sha256", errors) ?: run {
                if (entry["sha256"] == null) errors += "$id.pins[$i].sha256 is required"
                return@mapIndexedNotNull null
            }
            fun flag(name: String): Boolean? = when (val v = entry[name]) {
                null, is JsonNull -> false
                else -> (v as? JsonPrimitive)?.takeUnless { it.isString }?.booleanOrNull ?: run { errors += "$id.pins[$i].$name must be true or false"; null }
            }
            val force = flag("forceUpdate") ?: return@mapIndexedNotNull null
            val mtls = flag("mtls") ?: return@mapIndexedNotNull null
            HostPin(hostname, sha256, version = 1, forceUpdate = force, mtls = mtls)
        }
        PinConfigRules.duplicateHosts(sent.map { it.hostname }).forEach { errors += "$id.pins: $it is listed twice" }

        val current = pins.load(id)
        val byLower = current.pins.associateBy { it.hostname.lowercase() }
        val replaced = HashMap<String, HostPin>()
        for (pin in sent) {
            val old = byLower[pin.hostname.lowercase()]
            if (old == null) {
                replaced[pin.hostname.lowercase()] = pin
                changes += Change(PINS, id, pin.hostname, null, pinText(pin) + " (new host)")
                continue
            }
            val candidate = old.copy(sha256 = pin.sha256, forceUpdate = pin.forceUpdate, mtls = pin.mtls)
            if (candidate != old) {
                val next = candidate.copy(version = old.version + 1)
                replaced[old.hostname.lowercase()] = next
                changes += Change(PINS, id, old.hostname, pinText(old) + " (v${old.version})", pinText(next) + " (v${next.version})")
            }
        }
        val newRoots = roots.filter { it !in current.trustRoots }.distinct()
        newRoots.forEach { changes += Change(TRUST_ROOTS, id, it, null, "added") }
        if (replaced.isEmpty() && newRoots.isEmpty()) {
            (PinConfigRules.errors(sent) + PinConfigRules.trustRootErrors(roots)).forEach { errors += "$id: $it" }
            return null
        }
        val merged = current.pins.map { replaced.remove(it.hostname.lowercase()) ?: it } + replaced.values
        val planned = current.copy(pins = merged, trustRoots = current.trustRoots + newRoots)
        (PinConfigRules.errors(planned.pins) + PinConfigRules.trustRootErrors(planned.trustRoots)).forEach { errors += "$id: $it" }
        val live = liveGate?.takeIf { it.enabled }?.let { liveGateDecision(it, current, planned, liveOverride) }
        return Triple(current, planned, live)
    }

    private fun planAcl(
        id: String, api: JsonObject, errors: MutableList<String>, changes: MutableList<Change>,
        defaultAdds: MutableMap<String, List<String>>, deviceAdds: MutableMap<Pair<String, String>, List<String>>
    ) {
        strings(api["defaultHostAcl"], "$id.defaultHostAcl", errors)?.let { names ->
            val current = hostAcl.listDefault(id)
            try {
                val change = HostAclChange.plan(current, JsonObject(mapOf("hostnames" to JsonArray((current + names).distinct().map(::JsonPrimitive)))))
                if (change.added.isNotEmpty()) {
                    defaultAdds[id] = change.added
                    changes += Change(HOST_ACL, id, "default host list", "${current.size} host(s)", "adds ${change.added.joinToString()}")
                }
            } catch (e: HostAclChange.BadBody) {
                errors += "$id.defaultHostAcl: ${e.message}"
            }
        }
        when (val element = api["deviceHostAcl"]) {
            null, is JsonNull -> Unit
            !is JsonObject -> errors += "$id.deviceHostAcl must be an object of device id → host names"
            else -> for ((device, list) in element) {
                if (!isValidIdentifier(device)) { errors += "$id.deviceHostAcl: device id '${ApprovalService.plainText(device, 64)}' is not an identifier"; continue }
                val names = strings(list, "$id.deviceHostAcl.$device", errors) ?: continue
                val current = hostAcl.listForDevice(id, device)
                try {
                    val change = HostAclChange.plan(current, JsonObject(mapOf("hostnames" to JsonArray((current + names).distinct().map(::JsonPrimitive)))))
                    if (change.added.isNotEmpty()) {
                        deviceAdds[id to device] = change.added
                        changes += Change(HOST_ACL, id, "device $device", "${current.size} host(s)", "adds ${change.added.joinToString()}")
                    }
                } catch (e: HostAclChange.BadBody) {
                    errors += "$id.deviceHostAcl.$device: ${e.message}"
                }
            }
        }
    }

    private fun planVault(
        id: String, newApi: Boolean, api: JsonObject, errors: MutableList<String>, changes: MutableList<Change>,
        skipped: MutableList<Skip>, out: MutableList<VaultChange>
    ) {
        val files = when (val element = api["vaultFiles"]) {
            null, is JsonNull -> return
            is JsonArray -> element
            else -> { errors += "$id.vaultFiles must be an array"; return }
        }
        for ((i, element) in files.withIndex()) {
            val file = element as? JsonObject ?: run { errors += "$id.vaultFiles[$i] must be an object"; null } ?: continue
            val key = (file["key"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            val policy = (file["accessPolicy"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            val encryption = (file["encryption"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            if (key == null || policy == null || encryption == null) { errors += "$id.vaultFiles[$i]: key, accessPolicy and encryption are required"; continue }
            val refusal = vaultUploadError(key, policy, encryption)
            if (refusal != null) { errors += "$id.vaultFiles.$key: $refusal"; continue }
            val expiry = try {
                when (val v = file["expiresAt"]) {
                    null, is JsonNull -> null
                    else -> VaultExpiry.parse((v as? JsonPrimitive)?.contentOrNull)
                }
            } catch (e: VaultExpiry.Invalid) {
                errors += "$id.vaultFiles.$key: ${e.message}"; continue
            }
            val here = if (newApi) null else vaultFiles.meta(id, key)
            if (here == null) {
                skipped += Skip(VAULT, id, key, "no such file on this server: upload it first, then import again (contents are never in the file)")
                continue
            }
            val policyMoves = here.accessPolicy != policy || here.encryption != encryption
            // An absent or null expiry keeps the file's own (an import never clears one).
            val expiryMoves = expiry != null && expiry != here.expiresAt
            if (!policyMoves && !expiryMoves) continue
            out += VaultChange(id, key, policy, encryption, expiry, expiryMoves, VaultChange.Before(here.accessPolicy, here.encryption, here.expiresAt, here.version))
            // The version is on the card, and so in its fingerprint (Plan.stateKey): another content is another card.
            changes += Change(VAULT, id, key,
                "v${here.version}: ${here.accessPolicy}, ${here.encryption}" + (here.expiresAt?.let { ", until ${it.take(10)}" } ?: ""),
                "$policy, $encryption" + ((if (expiryMoves) expiry else here.expiresAt)?.let { ", until ${it.take(10)}" } ?: "") +
                    (if (policy == "public" && here.accessPolicy != "public") " (anyone who reaches the Config API can download it)" else ""))
        }
    }

    private fun planAttestation(
        id: String, api: JsonObject, errors: MutableList<String>, changes: MutableList<Change>,
        skipped: MutableList<Skip>, out: MutableMap<String, Pair<AttestationPolicy, List<String>>>,
        base: MutableMap<String, Int>
    ) {
        val element = api["attestationPolicy"]?.takeUnless { it is JsonNull } ?: return
        val body = element as? JsonObject ?: run { errors += "$id.attestationPolicy must be an object"; return }
        val service = attestation
        if (service == null || attestationPolicies == null) {
            skipped += Skip(ATTESTATION, id, "policy", "attestation is not available on this server")
            return
        }
        val current = service.policyFor(id)
        val fields = JsonObject(body.filterKeys { it in setOf("flags", "revealReasons", "tokenTtlSeconds", "attestIntervalSeconds") })
        val requested = AttestationPolicy.parse(fields, current).getOrElse { e ->
            errors += "$id.attestationPolicy: ${e.message}"; return
        }
        val rows = buildList {
            (current.flags.keys + requested.flags.keys).distinct().sorted().forEach { flag ->
                if (current.flags[flag] != requested.flags[flag]) add(Triple(flag, current.flags[flag], requested.flags[flag]))
            }
            if (current.revealReasons != requested.revealReasons) add(Triple("revealReasons", current.revealReasons.toString(), requested.revealReasons.toString()))
            if (current.tokenTtlSeconds != requested.tokenTtlSeconds) add(Triple("tokenTtlSeconds", current.tokenTtlSeconds.toString(), requested.tokenTtlSeconds.toString()))
            if (current.attestIntervalSeconds != requested.attestIntervalSeconds) {
                add(Triple("attestIntervalSeconds", current.attestIntervalSeconds.toString(), requested.attestIntervalSeconds.toString()))
            }
        }
        if (rows.isEmpty()) return
        // The handler's floor rule (`PUT …/attestation/policy`): a floor flag
        // that is not lowered already takes an approved change — this one.
        val floor = service.policyFloor
        val lowered = floor.filter { requested.flags[it] != FlagAction.REJECT.wire }
        val newlyLowered = lowered - current.approvedRelaxations.toSet()
        val stored = if (floor.isEmpty()) requested else requested.copy(approvedRelaxations = lowered)
        out[id] = stored to newlyLowered
        base[id] = current.version
        rows.forEach { (name, before, after) -> changes += Change(ATTESTATION, id, name, before, after) }
    }

    // ── Apply ───────────────────────────────────────────────────────────

    /**
     * Writes [plan]. [approvedReplay] = this is the replay of a change a second
     * admin approved (the only way the attestation floor is lowered). Throws
     * [Refused] before anything is written when the plan cannot be applied,
     * and [com.example.pinvault.server.store.StaleConfigException] when a
     * scope's pins moved since the plan (nothing of the pins written then).
     */
    fun apply(plan: Plan, approvedReplay: Boolean): JsonObject {
        if (plan.problems.isNotEmpty()) {
            throw Refused(HttpStatusCode.UnprocessableEntity, "import_refused", plan.problems.first(), plan.problems)
        }
        plan.floorLowered.takeIf { it.isNotEmpty() && !approvedReplay }?.let { f ->
            val lowered = f.entries.joinToString("; ") { (s, flags) -> "$s: ${flags.joinToString()}" }
            audit?.record("attestation_policy_floor_refused", "Settings import refused: it lowers the production floor ($lowered) without a second admin")
            throw Refused(HttpStatusCode.Forbidden, "two_person_approval_required",
                "The file lowers attestation flags the production floor holds at reject ($lowered): that needs a second admin " +
                    "(PIN_CHANGE_APPROVALS=2, settings_import not exempt).")
        }
        val actor = AuditContext.actor()

        // Everything the plan read is checked BEFORE anything is written
        // (review 2026-12-03: a Config API used to be created and then the
        // pins refused as stale, and settings / attestation were written from
        // a snapshot taken before the live probes, reverting a change made in
        // between). Pins: every touched scope's lock is held from the check to
        // the save. Settings: the store's monitor is held from the check to the
        // conditional save. Attestation: a conditional put on the version read.
        val scopes = plan.pinChanges.keys.sorted()
        fun underPinLocks(i: Int, body: () -> Map<String, PinConfig>): Map<String, PinConfig> {
            if (i == scopes.size) return body()
            return pins.locked(scopes[i]) {
                val (current, _) = plan.pinChanges.getValue(scopes[i])
                if (pins.load(scopes[i]) != current) throw com.example.pinvault.server.store.StaleConfigException(scopes[i])
                underPinLocks(i + 1, body)
            }
        }
        val done = mutableListOf<String>()
        try {
            underPinLocks(0) {
                val settingsStore = settings
                if (settingsStore == null) checkedAndWritten(plan, actor, done, null)
                else synchronized(settingsStore) { checkedAndWritten(plan, actor, done, settingsStore) }
            }
        } catch (e: Exception) {
            // Something was already written: the audit log says what, the answer says why.
            if (done.isNotEmpty()) {
                audit?.record(
                    "settings_import_failed",
                    "Settings import stopped after ${done.size} step(s): ${ApprovalService.plainText(e.message ?: e.javaClass.simpleName, 300)}",
                    target = plan.exportedBy.take(64),
                    detail = buildJsonObject {
                        putJsonArray("done") { done.forEach { add(it) } }
                        put("changes", plan.cardRows())
                    },
                    actor = actor
                )
            }
            throw e
        }

        audit?.record(
            "settings_imported",
            plan.summary(),
            target = plan.exportedBy.take(64),
            detail = buildJsonObject {
                put("changes", plan.cardRows())
                put("skipped", plan.skipped.size)
                putJsonArray("newConfigApis") { plan.newApis.forEach { add(it.id) } }
                put("settingsPendingRestart", plan.settingsChange?.changed?.isNotEmpty() == true)
                plan.liveCheckDetail().takeIf { it.isNotEmpty() }?.let { put("liveCheck", it) }
            },
            actor = actor
        )
        return JsonObject(plan.toJson() + mapOf(
            "applied" to JsonPrimitive(true),
            "settingsPendingRestart" to JsonPrimitive(plan.settingsChange?.changed?.isNotEmpty() == true)
        ))
    }

    /** The pin history the pin editor writes, for the hosts and roots the import moved. */
    private fun stale(what: String): Nothing = throw Refused(
        HttpStatusCode.Conflict, "stale_import",
        "$what changed while the import was being prepared; nothing was written. Preview the file again."
    )

    /**
     * Called with every touched scope's pin lock held (and the settings store's
     * monitor, when there is one): checks what the plan read that the locks do
     * not cover, then writes. [done] grows with each step written, for the
     * audit entry of an import that stops half-way.
     */
    private fun checkedAndWritten(plan: Plan, actor: String, done: MutableList<String>, settingsStore: ServerSettingsStore?): Map<String, PinConfig> {
        // Checks: nothing is written when any fails.
        plan.settingsChange?.takeIf { it.changed.isNotEmpty() }?.let {
            if (settingsStore != null && settingsStore.values() != plan.settingsBase) stale("The saved server settings")
        }
        plan.attestationChanges.keys.forEach { scope ->
            val now = attestation?.policyFor(scope)?.version
            if (now != null && now != plan.attestationBase[scope]) stale("The attestation policy of $scope")
        }
        plan.vaultChanges.forEach { v ->
            val here = vaultFiles.meta(v.scope, v.key) ?: stale("Vault file ${v.scope}/${v.key} (it is gone)")
            if (here.version != v.before.version) stale("Vault file ${v.scope}/${v.key} (v${here.version} now, v${v.before.version} when the import was planned)")
            if (here.accessPolicy != v.before.accessPolicy || here.encryption != v.before.encryption || here.expiresAt != v.before.expiresAt) {
                stale("The policy of vault file ${v.scope}/${v.key}")
            }
        }
        plan.newApis.forEach { api ->
            if (knownApis().any { it.id == api.id }) stale("Config API ${api.id} (it exists now)")
        }

        // 1. Config APIs the file names and this server lacks: registered, not started.
        plan.newApis.forEach { api ->
            registry.registerStopped(api.id, api.port, api.mode)
            pins.ensureConfigExists(api.id)
            addStopped(api.id, api.port, api.mode)
            done += "config_api ${api.id}"
            audit?.record("config_api_created_stopped", "Config API ${api.id} (port ${api.port}, ${api.mode}) created by a settings import; it is stopped until an admin starts it",
                api.id, actor = actor)
        }

        // 2. Pins (the locks are held; each scope was compared to the plan).
        val savedPins = plan.pinChanges.keys.sorted().associateWith { s ->
            val (current, planned) = plan.pinChanges.getValue(s)
            pins.save(s, planned, expected = current).also { done += "pins $s" }
        }
        val now = Instant.now().toString()
        savedPins.forEach { (scope, after) -> recordHistory(scope, plan.pinChanges.getValue(scope).first, after, now) }
        plan.liveChecks.forEach { (scope, d) -> auditLiveCheck(scope, d, actor) }

        // 3. The rest, each with the audit event its own route writes.
        plan.vaultEnabled.forEach { (scope, enabled) ->
            registry.setVaultEnabled(scope, enabled)
            done += "vault switch $scope"
        }
        plan.defaultAclAdds.forEach { (scope, names) ->
            names.forEach { hostAcl.addDefault(scope, it) }
            done += "default host list $scope"
            audit?.record("host_acl_changed", "Default hosts every device may reach: +${names.size} −0 (settings import)",
                scope, "default", detail = buildJsonObject { putJsonArray("added") { names.forEach { add(it) } }; putJsonArray("removed") {} }, actor = actor)
        }
        plan.deviceAclAdds.forEach { (key, names) ->
            names.forEach { hostAcl.grant(key.first, key.second, it, now) }
            done += "host list ${key.first}/${key.second}"
            audit?.record("host_acl_changed", "Hosts device ${key.second} may reach: +${names.size} −0 (settings import)",
                key.first, key.second, detail = buildJsonObject { putJsonArray("added") { names.forEach { add(it) } }; putJsonArray("removed") {} }, actor = actor)
        }
        plan.vaultChanges.forEach { v ->
            // The version again, inside the store's own transaction: an upload between the check above and here.
            if (!vaultFiles.updatePolicy(v.scope, v.key, v.accessPolicy, v.encryption, ifVersion = v.before.version)) {
                stale("Vault file ${v.scope}/${v.key} (it was saved again or is gone)")
            }
            if (v.expiryChanges) vaultFiles.setExpiry(v.scope, v.key, v.expiresAt)
            done += "vault policy ${v.scope}/${v.key}"
            audit?.record(
                "vault_policy_changed",
                "Vault file ${v.key}: access ${v.before.accessPolicy} → ${v.accessPolicy}, encryption ${v.before.encryption} → ${v.encryption}" +
                    (if (v.expiryChanges) ", valid until ${v.expiresAt?.take(10) ?: "(no expiry)"}" else "") + " (settings import)",
                v.scope, v.key,
                detail = buildJsonObject {
                    put("accessPolicy", v.accessPolicy); put("encryption", v.encryption)
                    put("previousAccessPolicy", v.before.accessPolicy); put("previousEncryption", v.before.encryption)
                    if (v.expiryChanges) { put("expiresAt", v.expiresAt ?: ""); put("previousExpiresAt", v.before.expiresAt ?: "") }
                },
                actor = actor
            )
        }
        plan.attestationChanges.forEach { (scope, change) ->
            val store = attestationPolicies ?: return@forEach
            val stored = try {
                store.put(scope, change.first, actor, expectedVersion = plan.attestationBase[scope] ?: 0)
            } catch (e: AttestationPolicyStore.VersionMoved) {
                stale("The attestation policy of $scope")
            }
            done += "attestation policy $scope"
            audit?.record("attestation_policy_updated", "Attestation policy of $scope is now v${stored.version} (settings import)",
                scope, "policy", detail = Json.parseToJsonElement(stored.toJson()), actor = actor)
        }
        plan.settingsChange?.let { change ->
            if (change.changed.isNotEmpty()) {
                val store = settingsStore ?: return@let
                if (!store.saveIfUnchanged(plan.settingsBase ?: emptyMap(), change.saved)) stale("The saved server settings")
                done += "server settings"
            }
        }
        return savedPins
    }

    /** What the pin editor records for a live check that did not pass (`passesLiveGate`); a refusal never gets here. */
    private fun auditLiveCheck(scope: String, decision: LiveGateDecision, actor: String) {
        val result = decision.result ?: return
        if (result.passed) return
        val detail = Json.encodeToJsonElement(LiveCertificateGate.Result.serializer(), result)
        val hosts = result.failures().joinToString(",") { it.hostname }
        when (decision.outcome) {
            "warn" -> audit?.record("live_check_warning", result.describe() + " (settings import)", scope, hosts, detail, actor = actor)
            "overridden" -> audit?.record(
                "live_check_overridden",
                "Override \"${decision.overrideReason.orEmpty().take(200)}\": ${result.describe()} (settings import)", scope, hosts, detail, actor = actor
            )
        }
    }

    private fun recordHistory(scope: String, before: PinConfig, after: PinConfig, now: String) {
        val old = before.pins.associateBy { it.hostname }
        after.pins.forEach { pin ->
            val was = old[pin.hostname]
            val event = when {
                was == null -> "host_added"
                was.sha256 != pin.sha256 -> "pins_updated"
                was.mtls != pin.mtls -> if (pin.mtls) "mtls_enabled" else "mtls_disabled"
                was.version != pin.version -> "host_updated"
                else -> null
            } ?: return@forEach
            history.add(scope, PinConfigHistoryEntry(hostname = pin.hostname, version = pin.version, timestamp = now,
                event = event, pinPrefix = pin.sha256.firstOrNull()?.take(12) ?: ""))
        }
        if (before.trustRoots.toSet() != after.trustRoots.toSet()) {
            history.add(scope, PinConfigHistoryEntry(hostname = "*", version = after.computedVersion(), timestamp = now,
                event = "trust_roots_updated", pinPrefix = after.trustRoots.firstOrNull()?.take(12) ?: ""))
            audit?.record("trust_roots_updated", "Managed trust roots of $scope set to ${after.trustRoots.size} root(s) by a settings import",
                configApiId = scope, detail = buildJsonObject { put("count", after.trustRoots.size) })
        }
    }

    companion object {
        const val FORMAT = "pinvault-settings"
        const val FORMAT_VERSION = 1
        const val MAX_CONFIG_APIS = 200

        const val SETTINGS = "server settings"
        const val CONFIG_APIS = "Config APIs"
        const val PINS = "pins"
        const val TRUST_ROOTS = "trust roots"
        const val HOST_ACL = "host lists"
        const val VAULT = "vault files"
        const val ATTESTATION = "attestation"
        val SECTIONS = listOf(SETTINGS, CONFIG_APIS, PINS, TRUST_ROOTS, HOST_ACL, VAULT, ATTESTATION)
    }
}
