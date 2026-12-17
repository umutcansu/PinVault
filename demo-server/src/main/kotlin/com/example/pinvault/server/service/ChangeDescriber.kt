package com.example.pinvault.server.service

import com.example.pinvault.server.model.HostPin
import com.example.pinvault.server.model.PinConfig
import com.example.pinvault.server.plugin.MultipartForm
import com.example.pinvault.server.route.LiveCheckRejection
import com.example.pinvault.server.route.isReservedClientId
import com.example.pinvault.server.route.isValidIdentifier
import com.example.pinvault.server.route.liveGateDecision
import com.example.pinvault.server.route.vaultUploadError
import com.example.pinvault.server.service.ApprovalService.ChangeInput
import com.example.pinvault.server.service.ApprovalService.Description
import com.example.pinvault.server.store.PinConfigStore
import com.example.pinvault.server.store.VaultFileStore
import com.example.pinvault.server.store.VaultFileTokenStore
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.security.MessageDigest

/**
 * What a pending change does, in words — and numbers — an approver can judge.
 *
 * Built from the request as it was sent, with the SAME code its handler runs
 * ([CertChangePlanner] for certificates, [MultipartForm] for uploads): the
 * summary never shows a field the handler does not read. A certificate change
 * is planned here, in full, and the plan stored with the request
 * ([Description.prepared]); the approval installs that plan. A request that
 * cannot be described is refused — nobody is asked to approve what they
 * cannot see. (Moved out of Main.kt so the tests can cover it.)
 */
class ChangeDescriber(
    private val pinConfigStore: PinConfigStore,
    private val planner: CertChangePlanner,
    private val liveGate: LiveCertificateGate,
    /** A fingerprint of a Config API's current pins (see [ApprovalService]). */
    private val stateHash: (configApiId: String) -> String,
    private val vaultFiles: VaultFileStore? = null,
    private val vaultTokens: VaultFileTokenStore? = null,
    /** The scope the management listener writes when a request names none. */
    private val defaultScope: String = "default-tls",
    private val audit: AuditLog? = null,
    /**
     * Why a client certificate upload under an id would replace something that
     * exists (an active identity, a truststore entry), or null — the handler's
     * check, made when the upload is requested.
     */
    private val clientIdInUse: ((String) -> String?)? = null,
    /** The identities a `client_cert_generate` or `enrollment_token` card names by client id; null = not mounted. */
    private val clientCerts: com.example.pinvault.server.store.ClientCertStore? = null,
    /** The running Config API that listens on a port, or null (a start there stops it). */
    private val portHolder: ((Int) -> String?)? = null,
    /** The stored pin sets a `pins_restore` brings back; null = the route is not mounted. */
    private val snapshots: com.example.pinvault.server.store.PinSnapshotStore? = null,
    /** The settings saved from the dashboard, as `PUT /api/v1/server-settings` reads them; null = not mounted. */
    private val settingsSaved: (() -> Map<String, String>)? = null,
    /** The policy an `attestation_policy` change starts from; null = not mounted. */
    private val attestation: com.example.pinvault.server.service.attestation.AttestationService? = null,
    /** The device an `attestation_device` change acts on; null = not mounted. */
    private val attestedDevices: com.example.pinvault.server.store.AttestedDeviceStore? = null,
    /** The lists a `host_acl` change is compared with; null = not mounted. */
    private val hostAcl: com.example.pinvault.server.store.DeviceHostAclStore? = null,
    /** A device's registered key (PEM) a `device_key_reset` drops: (scope, deviceId, userAuth) → key or null. */
    private val deviceKeyOf: ((scope: String, deviceId: String, userAuth: Boolean) -> String?)? = null,
    /** The planner a `settings_import` card is the preview of; null = the import route is not mounted. */
    private val settingsTransfer: SettingsTransfer? = null,
    /**
     * What each generation of apps makes of a signing-key set
     * ([SigningKeySetService.verdicts], the upload's own check); null = one
     * unnamed generation, nothing to show.
     */
    private val keySetVerdicts: ((payload: String, signatures: List<com.example.pinvault.server.model.SignatureEntry>) -> List<SigningKeySetService.Verdict>)? = null,
    /** The curve a regenerated signing key would be on (`P-256` or `P-384`); null = not known here. */
    private val regenerateCurve: (() -> String?)? = null
) {
    /** A gated operation nobody wrote a card for: refused, never shown as a bare name and path. */
    class Undescribed(op: String) : IllegalStateException("there is no approval card for '$op' yet")

    /**
     * How a card of each gated operation is kept from going stale. Every
     * operation must say (`ApprovalCardsTest` fails on one that does not), so
     * a new card cannot be added without deciding it.
     */
    enum class Staleness {
        /** Computed against the scope's pins: `baseHash` (+ `scopeHashes`). */
        PIN_STATE,
        /** Described again at approval and compared (`stateKey`). */
        STATE_KEY,
        /** Fingerprints of what it acts on, by reference (`stateRefs`, [stateOf]). */
        STATE_REFS,
        /** The card states the end state itself ("turn X on", "delete Y"): nothing it says can go out of date. */
        END_STATE,
        /**
         * The requester sends it again after approval and it runs as it is then
         * (its answer carries a secret). What such a card records in `stateRefs`
         * is compared once more at that run ([ApprovalService.claim]).
         */
        REQUESTER_RUN
    }

    /**
     * The current fingerprint of a reference a card recorded in
     * [ApprovalService.Description.stateRefs], or null when its object does
     * not exist. Cheap: never plans, fetches or generates anything.
     */
    fun stateOf(ref: String): String? {
        val parts = ref.split('|')
        // A reference that is not of a shape this class writes names nothing
        // that can be compared. It is an error — the approval then treats the
        // card as stale — and never "does not exist": that answer is the same
        // before and after, so such a card could not go stale at all (a scope
        // with a '|' in its name did that; review 2026-11-14, S3).
        fun malformed(): Nothing = throw IllegalArgumentException("malformed state reference")
        return when (parts.first()) {
            "bootstrap" -> if (parts.size == 1) planner.bootstrapState() else malformed()
            "port" -> (parts.takeIf { it.size == 2 }?.get(1)?.toIntOrNull() ?: malformed()).let { portHolder?.invoke(it) }
            "vault" -> if (parts.size == 3) vaultState(parts[1], parts[2]) else malformed()
            "vault-alias" -> if (parts.size == 3) vaultFiles?.alias(parts[1], parts[2])?.let { "${it.targetKey}|v${it.version}" } else malformed()
            "device-key" -> if (parts.size == 4) deviceKeyOf?.invoke(parts[1], parts[3], parts[2] == "user_auth")?.let { sha256Hex(it.toByteArray(Charsets.UTF_8)) } else malformed()
            "client-id" -> if (parts.size == 2) clientIdState(parts[1]) else malformed()
            else -> malformed()
        }
    }

    /**
     * What a client id is now: the identity under it (when it was enrolled,
     * the device it is tied to — not its certificate, which a renewal
     * changes) and the identity that holds the id as a DEVICE id. Null =
     * neither exists.
     */
    private fun clientIdState(id: String): String? {
        val row = clientCerts?.get(id)
        val holder = clientCerts?.activeHolderOf(id, exceptId = id)
        if (row == null && holder == null) return null
        val identity = when {
            row == null -> "-"
            row.revoked -> "revoked"
            else -> "active|${row.createdAt}|${row.deviceUid ?: "-"}|${if (row.deviceUidProven) "proven" else "claimed"}"
        }
        return "$identity|device-of:${holder ?: "-"}"
    }

    /** What an approver must know about the client id a certificate or a token is for, and the reference that keeps it true. */
    private class ClientIdNote(val active: String, val heldBy: String?, val stateRefs: Map<String, String>)

    private fun clientIdNote(id: String?): ClientIdNote {
        if (id == null || clientCerts == null) return ClientIdNote("", null, emptyMap())
        val row = clientCerts.get(id)?.takeIf { !it.revoked }
        val active = row?.let {
            " — $id is an active identity (certificate ${ApprovalService.plainText(it.fingerprint, 80).take(17)}…, enrolled ${ApprovalService.plainText(it.createdAt, 40)}" +
                (it.deviceUid?.let { d -> ", ${if (row.deviceUidProven) "proven for" else "claiming"} device ${ApprovalService.plainText(d, 80)}" } ?: "") + ")"
        } ?: ""
        return ClientIdNote(active, clientCerts.activeHolderOf(id, exceptId = id), mapOf(ref("client-id", id)))
    }

    private fun vaultState(scope: String, key: String): String? =
        vaultFiles?.meta(scope, key)?.let { "v${it.version}|${it.accessPolicy}|${it.encryption}|${it.expiresAt ?: "-"}" + if (it.panelEditable) "|editable" else "" }

    /** [ref] with its current fingerprint, for [ApprovalService.Description.stateRefs]. */
    private fun ref(vararg parts: String): Pair<String, String> {
        val ref = parts.joinToString("|")
        return ref to (stateOf(ref) ?: ApprovalService.MISSING_STATE)
    }

    private val lenient = Json { ignoreUnknownKeys = true }

    fun describe(input: ChangeInput): Description {
        val op = input.op
        val path = input.path
        // The scope and host the handler will act on — a path segment beats a
        // same-named query parameter there, so it must here too.
        val scope = PinAffectingRoutes.scopeOf(path, input.query)
        val detail = buildJsonObject { put("operation", op) }
        val json: JsonObject? by lazy { runCatching { Json.parseToJsonElement(input.body.decodeToString()).jsonObject }.getOrNull() }
        // Body fields are the requester's text: one line, bounded, before an approver sees them.
        fun bodyField(name: String): String? =
            (json?.get(name) as? JsonPrimitive)?.content?.let { ApprovalService.plainText(it, 120) }

        planner.kindOf(path)?.let { kind -> return describeCertificate(input, kind, scope, detail) }

        return when (op) {
            "pins_update" -> {
                val incoming = lenient.decodeFromString(PinConfig.serializer(), input.body.decodeToString())
                // The handler's rules, now: nobody is asked to approve a config devices would refuse.
                PinConfigRules.errors(incoming.pins).takeIf { it.isNotEmpty() }?.let { errors ->
                    throw ApprovalService.Refused(HttpStatusCode.BadRequest, errors.take(5).joinToString("; "))
                }
                val current = pinConfigStore.load(scope)
                // The handler's precondition: an editor that says which state it
                // loaded is refused once the scope moved.
                if (input.baseState != null && input.baseState != PinDiff.stateHash(current)) {
                    throw ApprovalService.Refused(HttpStatusCode.Conflict, "stale_config",
                        com.example.pinvault.server.route.staleConfigBody(scope, PinDiff.stateHash(current)))
                }
                // What the write will store: the handler's own function.
                val versioned = PinUpdate.plan(current, incoming, json?.containsKey("trustRoots") == true)
                PinConfigRules.trustRootErrors(versioned.trustRoots).takeIf { it.isNotEmpty() }?.let { errors ->
                    throw ApprovalService.Refused(HttpStatusCode.BadRequest, errors.take(5).joinToString("; "))
                }
                val diff = PinDiff.of(current, versioned)
                val live = liveGateOrRefuse(input, scope, current, versioned)
                Description(
                    configApiId = scope,
                    summary = "$scope: " + diff.summary().ifEmpty { "no pin change" },
                    detail = JsonObject(
                        detail + diff.toJson() + (live?.let {
                            mapOf("liveCheck" to Json.encodeToJsonElement(LiveCertificateGate.Result.serializer(), it))
                        } ?: emptyMap())
                    ),
                    baseHash = stateHash(scope)
                )
            }
            "pins_restore" -> {
                // The handler's own checks, made now: the snapshot exists, its
                // scope is the request's, the set it would publish is valid.
                val id = path.removeSuffix("/restore").substringAfterLast('/').toLongOrNull()
                val snap = id?.let { snapshots?.get(it) }
                    ?: throw ApprovalService.Refused(HttpStatusCode.NotFound, "snapshot_not_found")
                if (ExactQuery.parse(input.query)["configApiId"]?.let { it != snap.configApiId } == true) {
                    throw ApprovalService.Refused(HttpStatusCode.Conflict, "scope_mismatch")
                }
                // The host as the handler reads it — the same function on the same
                // bytes (the gate lets only UTF-8 through). A body it cannot read is
                // refused here and there; it is never a whole-scope restore.
                val host = try {
                    PinRestore.requestedHost(input.body)
                } catch (e: PinRestore.BadBody) {
                    throw ApprovalService.Refused(HttpStatusCode.BadRequest, e.message ?: "invalid body",
                        buildJsonObject { put("error", "invalid_body"); put("message", e.message ?: "invalid body") })
                }
                val current = pinConfigStore.load(snap.configApiId)
                val planned = try {
                    PinRestore.plan(current, snap, host)
                } catch (e: PinRestore.Refused) {
                    throw ApprovalService.Refused(HttpStatusCode.NotFound, ApprovalService.plainText(e.message ?: "refused", 200))
                }
                (PinConfigRules.errors(planned.pins) + PinConfigRules.trustRootErrors(planned.trustRoots)).takeIf { it.isNotEmpty() }?.let { errors ->
                    throw ApprovalService.Refused(HttpStatusCode.BadRequest, errors.take(5).joinToString("; "))
                }
                val diff = PinDiff.of(current, planned)
                val live = liveGateOrRefuse(input, snap.configApiId, current, planned)
                Description(
                    configApiId = snap.configApiId,
                    summary = "${snap.configApiId}: restore ${host?.let { ApprovalService.plainText(it, 120) } ?: "the pin set"} from snapshot ${snap.id} (${snap.takenAt.take(19)}, by ${snap.actor}) — " +
                        diff.summary().ifEmpty { "no pin change" },
                    detail = JsonObject(
                        detail + diff.toJson() + mapOf(
                            "snapshotId" to JsonPrimitive(snap.id), "snapshotTakenAt" to JsonPrimitive(snap.takenAt)
                        ) + (live?.let {
                            mapOf("liveCheck" to Json.encodeToJsonElement(LiveCertificateGate.Result.serializer(), it))
                        } ?: emptyMap())
                    ),
                    baseHash = stateHash(snap.configApiId)
                )
            }
            "force_on", "force_off" -> {
                val host = PinAffectingRoutes.hostOf(path)
                val what = if (op == "force_on") "Force update ON" else "Force update OFF"
                Description(scope, "$scope: $what for ${host ?: "every host"}", detail)
            }
            "host_cert" -> describeHostFlag(input, scope, detail)
            "config_api_delete" -> {
                // The handler's checks: an id that is not an identifier is refused, not described.
                com.example.pinvault.server.route.configApiRequestError(json, start = false)?.let { throw IllegalArgumentException(it) }
                Description(bodyField("id") ?: "", "Delete Config API ${bodyField("id")} and all of its pins", detail)
            }
            "config_api_lifecycle" -> {
                val start = path.endsWith("/start")
                com.example.pinvault.server.route.configApiRequestError(json, start)?.let { throw IllegalArgumentException(it) }
                val id = bodyField("id")
                if (!start) {
                    Description(id ?: "", "Stop Config API $id — devices on its port reach no config until it is started again", detail)
                } else {
                    val port = (json?.get("port") as? JsonPrimitive)?.intOrNull ?: 0
                    val mode = bodyField("mode") ?: "tls"
                    // Starting on a port another API holds stops that one: the port
                    // then serves THIS scope's pins — a change of what devices get
                    // there without one pin edited.
                    val holder = portHolder?.invoke(port)?.takeIf { it != id }
                    Description(
                        id ?: "",
                        "Start Config API ${id ?: "(new id)"} on port $port as ${mode.uppercase()}" +
                            (if (mode == "mtls") " (devices must present a client certificate)" else " (no client certificate asked)") +
                            (holder?.let { " — STOPS Config API $it, which holds that port now; the port then serves ${id ?: "the new"}'s pins" }
                                ?: " — that port serves this scope's pins"),
                        JsonObject(detail + mapOf("mode" to JsonPrimitive(mode), "port" to JsonPrimitive(port)) +
                            (holder?.let { mapOf("replaces" to JsonPrimitive(it)) } ?: emptyMap())),
                        // The card names what it stops (or that nothing is stopped): it must still be so.
                        stateRefs = mapOf(ref("port", port.toString()))
                    )
                }
            }
            "signing_key" -> {
                val curve = regenerateCurve?.invoke()
                Description(
                    "", "Replace the primary config-signing key" + (curve?.let { " with a new $it key" } ?: ""),
                    if (curve == null) detail else JsonObject(detail + mapOf("curve" to JsonPrimitive(curve)))
                )
            }
            "host_acl" -> describeHostAcl(scope, PinAffectingRoutes.deviceOf(path), detail, json)
            "signing_keyset" -> {
                // Read from the WHOLE payload: it used to be cut to 120 characters
                // first, which no real payload survives as JSON, so every card said
                // "v?" and named neither the keys nor how many must sign.
                // A payload the devices would read differently from this card (two `keys`
                // members: iOS takes the first, the card the last) gets no card at all
                // (review 2026-12-12, F1). The upload refuses it the same way.
                (json?.get("payload") as? JsonPrimitive)?.takeIf { it.isString }?.content?.let { payload ->
                    com.example.pinvault.server.service.signing.SignedJson.problem(payload)?.let {
                        throw IllegalArgumentException("The signing-key set payload is not plain signed JSON: $it")
                    }
                }
                val set = (json?.get("payload") as? JsonPrimitive)?.takeIf { it.isString }?.content
                    ?.let { runCatching { Json.parseToJsonElement(it).jsonObject }.getOrNull() }
                fun text(name: String) = (set?.get(name) as? JsonPrimitive)?.content?.let { ApprovalService.plainText(it, 32) }
                fun texts(name: String) = (set?.get(name) as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content } ?: emptyList()
                val version = text("version")
                // A key is named by the SHA-256 of its encoding: the Base64 text of every P-256 key starts the same.
                val keys = texts("keys").map { key ->
                    sha256Hex(runCatching { java.util.Base64.getDecoder().decode(key.trim()) }.getOrElse { key.toByteArray(Charsets.UTF_8) }).take(16)
                }
                val required = text("requiredSignatures")
                val scopes = (texts("configApiIds") + listOfNotNull(text("configApiId"))).distinct().map { ApprovalService.plainText(it, 64) }
                // What kind of key each one is, as the devices read it (ec-p256, ec-p384, …), in the order of keySha256.
                val classes = texts("keys").map { com.example.pinvault.server.service.signing.SigningKeys.keyClassOf(it).label }
                // Each generation of apps in the field, and whether it would take this set: the upload's own check.
                val payloadText = (json?.get("payload") as? JsonPrimitive)?.takeIf { it.isString }?.content
                // Every entry keeps its place: devices read the first 16 entries, so an entry
                // that is not a signature still takes one of them (an empty one verifies nothing).
                val entries = (json?.get("signatures") as? JsonArray)?.map { entry ->
                    com.example.pinvault.server.model.SignatureEntry(
                        signature = ((entry as? JsonObject)?.get("signature") as? JsonPrimitive)?.takeIf { it.isString }?.content.orEmpty()
                    )
                }.orEmpty()
                val verdicts = if (payloadText != null && set != null) keySetVerdicts?.invoke(payloadText, entries).orEmpty() else emptyList()
                val refusing = verdicts.filter { it.problem != null }
                Description(
                    "",
                    "Publish signing-key set v${version ?: "?"}" + (if (set == null) "" else
                        ": ${keys.size} signing key(s)" +
                            (classes.filter { it != "ec-p256" }.distinct().takeIf { it.isNotEmpty() }?.let { " (${classes.groupingBy { c -> c }.eachCount().entries.joinToString { (c, n) -> "$n $c" }})" } ?: "") +
                            ", ${required ?: "?"} signature(s) required, for " +
                            (if (scopes.isEmpty()) "NO named Config API" else "Config API ${scopes.joinToString(", ")}")) +
                        (if (refusing.isEmpty()) "" else " — WOULD BE REFUSED by the apps of generation ${refusing.joinToString { it.generation }}"),
                    if (set == null) detail else JsonObject(detail + mapOf("keySet" to buildJsonObject {
                        version?.let { put("version", it) }
                        required?.let { put("requiredSignatures", it) }
                        putJsonArray("keySha256") { keys.forEach { add(JsonPrimitive(it)) } }
                        putJsonArray("keyClasses") { classes.forEach { add(JsonPrimitive(it)) } }
                        putJsonArray("configApiIds") { scopes.forEach { add(JsonPrimitive(it)) } }
                        if (verdicts.isNotEmpty()) {
                            putJsonArray("generations") {
                                verdicts.forEach { verdict ->
                                    add(buildJsonObject {
                                        put("name", verdict.generation)
                                        put("recoverySignatures", verdict.recoverySignatures)
                                        put("recoveryRequired", verdict.recoveryRequired)
                                        put("signaturesRequired", verdict.signaturesRequired)
                                        put("accepted", verdict.problem == null)
                                        verdict.problem?.let { put("problem", ApprovalService.plainText(it, 300)) }
                                    })
                                }
                            }
                        }
                    }))
                )
            }

            // ── Who the mTLS listeners let in ───────────────────────────
            "client_cert_upload" -> {
                val form = MultipartForm.parse(input.contentType, input.body)
                    ?: throw IllegalArgumentException("a multipart/form-data body with the certificate is required")
                // The same checks the handler makes: one end-entity client certificate, never a CA.
                val cert = planner.clientCertificate(form.file ?: throw IllegalArgumentException("the certificate file is missing"))
                // As the handler: without a clientId, the id the certificate's own CN carries.
                val id = form.fields["clientId"]?.trim()?.takeIf { it.isNotEmpty() }
                    ?: com.example.pinvault.server.route.clientIdOfSubject(cert.subjectX500Principal)
                require(id == null || isValidIdentifier(id)) { "clientId: letters, digits, '.', '_', ':' and '-' only, at most 64" }
                require(id == null || !isReservedClientId(id)) { "clientId '$id' is reserved by the server" }
                id?.let { clientIdInUse?.invoke(it) }?.let { throw ApprovalService.Refused(HttpStatusCode.Conflict, it) }
                // ...and the id it is recorded under is the id it authenticates as.
                com.example.pinvault.server.route.uploadedSubjectMismatch(cert, id ?: "")?.let { why ->
                    throw ApprovalService.Refused(HttpStatusCode.BadRequest, why,
                        buildJsonObject { put("error", "subject_mismatch"); put("message", why) })
                }
                val fingerprint = sha256Hex(cert.encoded)
                Description(
                    "", "Trust client certificate ${ApprovalService.plainText(cert.subjectX500Principal.name, 120)} as " +
                        "${id ?: "a new id"} on every mTLS listener (SHA-256 ${fingerprint.take(16)}…, valid until ${cert.notAfter.toInstant()})",
                    JsonObject(detail + mapOf("clientCertificate" to buildJsonObject {
                        id?.let { put("clientId", it) }
                        put("subject", cert.subjectX500Principal.name)
                        put("issuer", cert.issuerX500Principal.name)
                        put("fingerprint", fingerprint)
                        put("notBefore", cert.notBefore.toInstant().toString())
                        put("notAfter", cert.notAfter.toInstant().toString())
                    }))
                )
            }
            "client_cert_generate" -> {
                val id = bodyField("clientId")
                require(id == null || isValidIdentifier(id)) { "clientId: letters, digits, '.', '_', ':' and '-' only, at most 64" }
                require(id == null || !isReservedClientId(id)) { "clientId '$id' is reserved by the server" }
                val note = clientIdNote(id)
                // The handler's refusal, made when the certificate is asked for: nobody approves what will not run.
                note.heldBy?.let { holder ->
                    throw ApprovalService.Refused(HttpStatusCode.Conflict, "device_already_enrolled", buildJsonObject {
                        put("error", "device_already_enrolled")
                        put("message", "Client id $id is the device id identity $holder is enrolled for. Revoke $holder first, or use another id.")
                        put("heldBy", holder)
                    })
                }
                Description("", "Generate a client certificate (P12 with its private key) for ${id ?: "a new client id"}: " +
                    (if (note.active.isEmpty()) "a new identity every mTLS listener accepts"
                    else "it REPLACES that identity${note.active}: the keys it holds are retired and the device that has them is cut off, " +
                        "a device it only claimed is no longer tied to it, and whoever gets this P12 is $id on every mTLS listener"),
                    detail, stateRefs = note.stateRefs)
            }
            "enrollment_policy_create" -> {
                val name = bodyField("name") ?: throw IllegalArgumentException("name is required")
                val maxDevices = (json?.get("maxDevices") as? JsonPrimitive)?.intOrNull ?: throw IllegalArgumentException("maxDevices is required")
                val validDays = (json?.get("validDays") as? JsonPrimitive)?.intOrNull ?: throw IllegalArgumentException("validDays is required")
                // The handler's default: approval unless turned off explicitly.
                val requireApproval = (json?.get("requireApproval") as? JsonPrimitive)?.booleanOrNull ?: true
                Description("", "Enrollment code $name: up to $maxDevices device(s) for $validDays day(s), " +
                    if (requireApproval) "each approved by an administrator" else "WITHOUT approval — every device that has the code gets a certificate",
                    JsonObject(detail + mapOf(
                        "maxDevices" to JsonPrimitive(maxDevices), "validDays" to JsonPrimitive(validDays),
                        "requireApproval" to JsonPrimitive(requireApproval)
                    )))
            }
            "enrollment_open" -> {
                val enabled = (json?.get("enabled") as? JsonPrimitive)?.booleanOrNull ?: throw IllegalArgumentException("enabled: true or false")
                Description("", if (enabled) "Turn code-less applications ON: any device that reaches a Config API may ask to enroll (each waits for approval)"
                else "Turn code-less applications OFF", JsonObject(detail + mapOf("enabled" to JsonPrimitive(enabled))))
            }
            "enrollment_token" -> {
                val id = bodyField("clientId")
                require(id == null || isValidIdentifier(id)) { "clientId: letters, digits, '.', '_', ':' and '-' only, at most 64" }
                require(id == null || !isReservedClientId(id)) { "clientId '$id' is reserved by the server" }
                val device = bodyField("deviceUid")
                require(device == null || isValidIdentifier(device)) { "deviceUid: letters, digits, '.', '_', ':' and '-' only, at most 64" }
                val note = clientIdNote(id)
                Description("", "One-time enrollment token for ${id?.let { "client id $it" } ?: "a new client id"}" +
                    (device?.let { " bound to device $it" } ?: "") + ": whoever holds it enrolls one device" +
                    (if (note.active.isEmpty()) "" else " AS $id, in place of that identity${note.active}") +
                    (note.heldBy?.let { " — $id is also the device id identity $it is enrolled for: an enrollment under it is refused while $it is active" } ?: ""),
                    detail, stateRefs = note.stateRefs)
            }

            // ── Vault: what devices are handed ──────────────────────────
            "vault_upload", "vault_delete", "vault_policy", "vault_restore", "vault_token_issue", "vault_token_revoke", "device_key_reset" ->
                describeVault(input, scope, detail, json)
            "vault_alias" -> describeAlias(input, scope, detail, json)
            "vault_enabled" -> {
                val enabled = (json?.get("enabled") as? JsonPrimitive)?.booleanOrNull ?: throw IllegalArgumentException("'enabled' boolean required")
                Description(scope, "$scope: turn vault downloads ${if (enabled) "ON" else "OFF"}", JsonObject(detail + mapOf("enabled" to JsonPrimitive(enabled))))
            }

            // ── Settings and attestation: what the server enforces ──────
            "server_settings" -> describeSettings(detail, json)
            "settings_import" -> describeImport(input, detail)
            "attestation_policy" -> describeAttestationPolicy(input, scope, detail)
            "attestation_device" -> describeAttestationDevice(input, scope, detail, json)
            "attestation_token_secrets" ->
                Description("", "Read the PinVault-Token secrets: the keys every backend verifies tokens with are shown to the requester", detail)
            "attestation_token_secret_rotate" ->
                Description("", "Rotate the PinVault-Token key: new tokens are signed with a new key; the current one stays for verification until it is deleted", detail)
            "attestation_token_secret_delete" -> {
                val kid = ApprovalService.plainText(path.substringAfterLast('/'), 80)
                Description("", "Delete PinVault-Token key $kid: tokens signed with it no longer verify at any backend",
                    JsonObject(detail + mapOf("kid" to JsonPrimitive(kid))))
            }
            // An operation the gate knows and this class does not: refused
            // (ApprovalService answers 400), never a card that only names it.
            else -> throw Undescribed(op)
        }
    }

    /** `{"name": …, "before": …, "after": …}` rows the dashboard shows as a table (null = unset / the default). */
    private fun changesJson(changes: List<Triple<String, String?, String?>>): JsonElement = buildJsonArray {
        changes.forEach { (name, before, after) -> add(buildJsonObject { put("name", name); put("before", before); put("after", after) }) }
    }

    /** SHA-256 (hex) of the state a card was computed from (`Description.stateKey`). */
    private fun stateKey(vararg parts: String?): String = sha256Hex(parts.joinToString("\u0000") { it ?: "\u0001" }.toByteArray(Charsets.UTF_8))

    private fun errorBody(error: String, details: List<String>): JsonObject = buildJsonObject {
        put("error", error); putJsonArray("details") { details.forEach { add(it) } }
    }

    /**
     * A host ACL write — a device's list or the scope's default. The card is
     * the handler's own plan ([HostAclChange]): the summary used to show the
     * first ten names of a line cut at 300 characters while the handler
     * applied the whole array, so names past the cut were approved unseen.
     * Every name granted and taken away is in the detail, and the card is
     * stale once the list it was compared with moved.
     */
    private fun describeHostAcl(scope: String, device: String?, detail: JsonObject, json: JsonObject?): Description {
        val acl = hostAcl ?: throw IllegalStateException("host ACLs are not available on this server")
        val current = if (device != null) acl.listForDevice(scope, device) else acl.listDefault(scope)
        val change = try {
            HostAclChange.plan(current, json)
        } catch (e: HostAclChange.BadBody) {
            throw ApprovalService.Refused(HttpStatusCode.BadRequest, e.message ?: "invalid hostnames")
        }
        fun shown(names: List<String>) = names.take(10).joinToString(", ") + if (names.size > 10) " … (+${names.size - 10} more, all in the detail)" else ""
        return Description(
            scope,
            // The counts first: the line is cut at its end, the detail lists every name.
            "$scope: +${change.added.size} −${change.removed.size} " +
                (device?.let { "hosts device ${ApprovalService.plainText(it, 80)} may reach" } ?: "default hosts every device may reach") +
                " (${change.desired.size} after the change)" +
                (if (change.added.isNotEmpty()) " — added: ${shown(change.added)}" else "") +
                (if (change.removed.isNotEmpty()) " — removed: ${shown(change.removed)}" else "") +
                (if (change.isEmpty) " — no change" else ""),
            JsonObject(detail + mapOf(
                "added" to JsonArray(change.added.map { JsonPrimitive(it) }),
                "removed" to JsonArray(change.removed.map { JsonPrimitive(it) })
            ) + (device?.let { mapOf("deviceId" to JsonPrimitive(ApprovalService.plainText(it, 80))) } ?: emptyMap())),
            stateKey = stateKey("host_acl", scope, device, current.sorted().joinToString("\u0002"))
        )
    }

    /** A settings save: every key it changes, with the saved value before and after (`ServerSettingsChange`, the handler's plan). */
    private fun describeSettings(detail: JsonObject, json: JsonObject?): Description {
        val saved = settingsSaved ?: throw IllegalStateException("server settings are not available on this server")
        val values = json?.get("values") as? JsonObject
            ?: throw ApprovalService.Refused(HttpStatusCode.BadRequest, "Expected {\"values\": {...}}", errorBody("invalid_body", listOf("Expected {\"values\": {...}}")))
        val change = ServerSettingsChange.plan(saved(), values)
        if (change.errors.isNotEmpty()) {
            throw ApprovalService.Refused(HttpStatusCode.BadRequest, change.errors.take(5).joinToString("; "), errorBody("invalid_settings", change.errors))
        }
        if (change.startProblems.isNotEmpty()) {
            throw ApprovalService.Refused(HttpStatusCode.BadRequest, change.startProblems.take(5).joinToString("; "), errorBody("would_not_start", change.startProblems))
        }
        fun shown(value: String?) = value?.let { ApprovalService.plainText(it, 80) } ?: "(server default)"
        val rows = change.changed.map { (key, v) -> Triple(key, v.first, v.second) }
        // The saved value of every key the body names: the card is a difference
        // from these, and an approval after one of them moved is stale.
        val current = saved()
        return Description(
            "",
            // The count first: a long list is cut at the end of the line, never silently.
            "Server settings for the next start (${rows.size} change${if (rows.size == 1) "" else "s"}): " +
                rows.joinToString("; ") { (key, before, after) -> "$key: ${shown(before)} → ${shown(after)}" }.ifEmpty { "no change" },
            JsonObject(detail + mapOf("changes" to changesJson(rows))),
            stateKey = stateKey("settings", *values.keys.sorted().map { "$it=${current[it] ?: "\u0001"}" }.toTypedArray())
        )
    }

    /**
     * A settings import: the preview, line by line ([SettingsTransfer.plan],
     * the handler's own planner). Refused like the handler refuses it — a bad
     * file, a server that would not start, a failed live check — so nobody is
     * asked to approve what could not be written.
     */
    private fun describeImport(input: ChangeInput, detail: JsonObject): Description {
        val transfer = settingsTransfer ?: throw IllegalStateException("settings import is not available on this server")
        val plan = try {
            transfer.plan(input.body, ExactQuery.parse(input.query)["liveCheckOverride"])
        } catch (e: SettingsTransfer.BadFile) {
            throw ApprovalService.Refused(HttpStatusCode.BadRequest, e.message ?: e.error, e.body())
        }
        if (plan.problems.isNotEmpty()) {
            plan.liveChecks.forEach { (scope, decision) ->
                val live = decision.result
                if (decision.blocked && live != null) {
                    audit?.record("live_check_blocked", live.describe(), scope, live.failures().joinToString(",") { it.hostname },
                        Json.encodeToJsonElement(LiveCertificateGate.Result.serializer(), live), actor = input.requestedBy.ifEmpty { "unknown" })
                }
            }
            throw ApprovalService.Refused(HttpStatusCode.UnprocessableEntity, plan.problems.take(3).joinToString("; "), errorBody("import_refused", plan.problems))
        }
        return Description(
            "",
            plan.summary(),
            JsonObject(detail + mapOf(
                // Every value in full (cardRows never cuts) and the live check of
                // every scope whose pins change, warn and override included.
                "changes" to plan.cardRows(),
                "liveChecks" to plan.liveCheckDetail(),
                "skipped" to buildJsonArray { plan.skipped.forEach { s -> add(ApprovalService.plainText("${s.scope.ifEmpty { "server" }} · ${s.section} · ${s.item}: ${s.reason}", 300)) } }
            ) + (plan.floorLowered.takeIf { it.isNotEmpty() }?.let { f ->
                mapOf("floorLowered" to JsonArray(f.flatMap { (s, flags) -> flags.map { JsonPrimitive("$s: $it") } }))
            } ?: emptyMap())),
            stateKey = plan.stateKey()
        )
    }

    /** An attestation policy change: every flag and number that moves, and whether it lowers the production floor. */
    private fun describeAttestationPolicy(input: ChangeInput, scope: String, detail: JsonObject): Description {
        val service = attestation ?: throw IllegalStateException("attestation is not available on this server")
        val current = service.policyFor(scope)
        val requested = com.example.pinvault.server.service.attestation.AttestationPolicy.parse(input.body.decodeToString(), current).getOrElse { e ->
            throw ApprovalService.Refused(HttpStatusCode.BadRequest, "invalid policy: ${e.message ?: "cannot be read"}",
                buildJsonObject { put("error", "invalid_policy"); put("message", e.message ?: "invalid policy") })
        }
        val reject = com.example.pinvault.server.service.attestation.FlagAction.REJECT.wire
        // The handler's floor rule: these flags stay reject unless a second admin approves — which is this card.
        val newlyLowered = service.policyFloor.filter { requested.flags[it] != reject } - current.approvedRelaxations.toSet()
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
        return Description(
            scope,
            // What matters most first: the line is cut at its end.
            "$scope: attestation policy" +
                (if (newlyLowered.isEmpty()) "" else " — LOWERS the production floor: ${newlyLowered.joinToString()} no longer reject") +
                " (${rows.size} change${if (rows.size == 1) "" else "s"}) — " +
                rows.joinToString("; ") { (name, before, after) -> "$name: ${before ?: "(unset)"} → ${after ?: "(unset)"}" }.ifEmpty { "no change" },
            JsonObject(detail + mapOf("changes" to changesJson(rows)) +
                (if (newlyLowered.isEmpty()) emptyMap() else mapOf("floorLowered" to JsonArray(newlyLowered.map { JsonPrimitive(it) })))),
            // The policy the body is laid over (the handler merges the body's flags onto
            // it) and the floor it is held to: a card computed on another policy is stale.
            stateKey = stateKey("policy", scope, current.toJson(), service.policyFloor.sorted().joinToString(","))
        )
    }

    /**
     * An attestation device change — three routes share the operation: an
     * override (PUT: forcePass / forceFail / annotations), forgetting the
     * device's key (DELETE) and clearing its token anomaly (DELETE …/anomaly).
     */
    private fun describeAttestationDevice(input: ChangeInput, scope: String, detail: JsonObject, json: JsonObject?): Description {
        val devices = attestedDevices ?: throw IllegalStateException("attestation is not available on this server")
        val segments = input.path.trim('/').split('/')   // api, v1, config-apis, {id}, attestation, devices, {deviceId}[, anomaly]
        val deviceId = segments.getOrNull(6)?.replace("%2F", "/") ?: throw IllegalArgumentException("the device id is missing")
        val shownId = ApprovalService.plainText(deviceId, 80)
        val before = devices.get(scope, deviceId)
        val withDevice = JsonObject(detail + mapOf("deviceId" to JsonPrimitive(shownId)))
        // What the three routes read or delete of the device: a card computed on
        // another key, override or anomaly than the device has at approval is stale.
        val deviceState = stateKey(
            "device", scope, deviceId,
            before?.let {
                listOf(it.registered, it.spkiSha256, it.forcePass, it.forceFail, it.annotations.joinToString("\u0002"), it.anomalyAt).joinToString("\u0003")
            }
        )
        if (segments.getOrNull(7) == "anomaly") {
            if (before?.anomalyAt == null) {
                throw ApprovalService.Refused(HttpStatusCode.NotFound, "no_anomaly", buildJsonObject { put("error", "no_anomaly") })
            }
            return Description(
                scope,
                "$scope: clear the token anomaly of device $shownId (${ApprovalService.plainText(before.anomalyReason ?: "no reason given", 80)}) — " +
                    "its attestations no longer raise token_anomaly",
                withDevice, stateKey = deviceState
            )
        }
        if (input.method.equals("DELETE", ignoreCase = true)) {
            before ?: throw ApprovalService.Refused(HttpStatusCode.NotFound, "device_not_found", buildJsonObject { put("error", "device_not_found") })
            // Forgetting deletes the device's whole row: say everything that goes with the key.
            val alsoDropped = buildList {
                if (before.forceFail) add("its forceFail override (the device is REJECTED today whatever it reports)")
                if (before.forcePass) add("its forcePass override")
                if (before.annotations.isNotEmpty()) add("its annotations (${before.annotations.joinToString()})")
                if (before.anomalyAt != null) add("its token anomaly")
            }
            return Description(
                scope,
                "$scope: forget attestation device $shownId — " +
                    (if (before.registered) "its registered key (${before.spkiSha256?.take(16) ?: "?"}…) is dropped and the NEXT key to attest under this id is accepted"
                    else "it has no registered key yet") +
                    (if (alsoDropped.isEmpty()) "" else "; ALSO dropped: ${alsoDropped.joinToString(", ")}") +
                    (if (before.keyMismatches > 0) " (${before.keyMismatches} key mismatch(es) seen)" else ""),
                JsonObject(withDevice + mapOf(
                    "registered" to JsonPrimitive(before.registered), "keyMismatches" to JsonPrimitive(before.keyMismatches),
                    "changes" to changesJson(buildList {
                        if (before.registered) add(Triple("registered key", before.spkiSha256?.take(16)?.plus("…") ?: "?", null))
                        if (before.forceFail) add(Triple("forceFail", "true", null))
                        if (before.forcePass) add(Triple("forcePass", "true", null))
                        if (before.annotations.isNotEmpty()) add(Triple("annotations", before.annotations.joinToString(), null))
                        if (before.anomalyAt != null) add(Triple("token anomaly", before.anomalyReason ?: "reported", null))
                    })
                )),
                stateKey = deviceState
            )
        }
        if (!com.example.pinvault.server.service.attestation.AttestationService.DEVICE_ID.matches(deviceId)) {
            throw ApprovalService.Refused(HttpStatusCode.BadRequest, "invalid_device_id", buildJsonObject {
                put("error", "invalid_device_id"); put("message", "Letters, digits, '.', '_', ':' and '-' only, at most 64.")
            })
        }
        val body = json ?: throw ApprovalService.Refused(HttpStatusCode.BadRequest, "invalid_json", buildJsonObject {
            put("error", "invalid_json"); put("message", "The body must be a JSON object.")
        })
        val set = when (val parsed = com.example.pinvault.server.route.DeviceOverride.parse(body, before)) {
            is com.example.pinvault.server.route.DeviceOverride.Invalid -> throw ApprovalService.Refused(HttpStatusCode.BadRequest, parsed.message, parsed.body())
            is com.example.pinvault.server.route.DeviceOverride.Set -> parsed
        }
        val wasPass = before?.forcePass ?: false
        val wasFail = before?.forceFail ?: false
        val wasAnnotations = before?.annotations ?: emptyList()
        val rows = buildList {
            if (wasPass != set.forcePass) add(Triple("forcePass", wasPass.toString(), set.forcePass.toString()))
            if (wasFail != set.forceFail) add(Triple("forceFail", wasFail.toString(), set.forceFail.toString()))
            if (wasAnnotations != set.annotations) add(Triple("annotations", wasAnnotations.joinToString().ifEmpty { "(none)" }, set.annotations.joinToString().ifEmpty { "(none)" }))
        }
        val effect = when {
            set.forcePass && !wasPass -> " — forcePass: this device PASSES attestation whatever it reports"
            set.forceFail && !wasFail -> " — forceFail: this device is REJECTED whatever it reports"
            else -> ""
        }
        return Description(
            scope,
            "$scope: attestation device $shownId${if (before == null) " (not seen yet)" else ""} — " +
                rows.joinToString("; ") { (name, old, new) -> "$name: $old → $new" }.ifEmpty { "no change" } + effect,
            JsonObject(withDevice + mapOf("changes" to changesJson(rows))),
            stateKey = deviceState
        )
    }

    /**
     * A certificate change: planned now, in full. The approver sees the pins
     * (SPKI hashes), the certificate's subject and validity and the Config
     * APIs whose published pins change; the approval installs this plan.
     */
    /**
     * The live gate, as the handler will run it ([liveGateDecision], override
     * reason from the query): a change it would refuse is refused NOW, with the
     * pin editor's 422, rather than after someone approved it. Null when the
     * gate is off; otherwise the result the card shows (passed, warn, overridden).
     */
    private fun liveGateOrRefuse(input: ChangeInput, scope: String, current: PinConfig?, updated: PinConfig): LiveCertificateGate.Result? {
        val decision = liveGateDecision(liveGate, current, updated, ExactQuery.parse(input.query)["liveCheckOverride"])
        val live = decision.result
        if (decision.blocked && live != null) {
            audit?.record("live_check_blocked", live.describe(), scope, live.failures().joinToString(",") { it.hostname },
                Json.encodeToJsonElement(LiveCertificateGate.Result.serializer(), live), actor = input.requestedBy.ifEmpty { "unknown" })
            throw ApprovalService.Refused(
                HttpStatusCode.UnprocessableEntity, "Live certificate check failed: ${live.describe()}",
                Json.encodeToJsonElement(
                    LiveCheckRejection.serializer(),
                    LiveCheckRejection("Live certificate check failed: ${live.describe()}", live, liveGate.allowOverride)
                ).jsonObject
            )
        }
        return live
    }

    private fun describeCertificate(input: ChangeInput, kind: CertChangePlanner.Kind, scope: String, detail: JsonObject): Description {
        val hostInPath = if (kind.host && !kind.adds) PinAffectingRoutes.hostOf(input.path) else null
        val plan = try {
            planner.check(kind, scope, hostInPath)
            planner.plan(kind, scope, hostInPath, input.contentType, input.body)
        } catch (e: PlanRefused) {
            throw ApprovalService.Refused(e.status, e.message ?: "refused", e.body)
        }
        val host = plan.hostname
        val pins = plan.pins.joinToString(", ") { it.take(12) + "…" }
        // The key kinds are named when one of them is not what this server has always made
        // (SERVER_CERT_KEY, or an uploaded key): the approver sees a 3072-bit backup arrive.
        val kinds = listOfNotNull(plan.keyKind?.let { "key $it" }, plan.backupKeyKind?.let { "new backup key $it" })
            .takeIf { listOfNotNull(plan.keyKind, plan.backupKeyKind).any { kind -> kind != "RSA 2048" } }
            ?.joinToString(", ", prefix = ", ") ?: ""
        val certificate = "${plan.source} certificate ${ApprovalService.plainText(plan.subject, 80)}, valid until ${plan.notAfter.take(10)}" + kinds +
            (plan.fetchedFrom?.let { " (read from ${ApprovalService.plainText(it, 80)})" } ?: "")

        if (!kind.host) {
            val pinsLine = if (plan.pins.toSet() == planner.currentBootstrapPins().toSet())
                "bootstrap pins stay $pins (same key) — apps keep connecting without an update"
            else "bootstrap pins become $pins — apps hold them as bootstrap pins"
            val offlineNow = planner.currentOfflineBootstrapPins()
            val offlineNext = plan.offlinePins ?: offlineNow
            fun short(pin: String) = pin.take(12) + "…"
            val what = when (plan.source) {
                // In full: the approver compares it with the key the operator holds.
                "offline_pin_added" -> "Config API offline backup pin added: ${(offlineNext - offlineNow.toSet()).joinToString()}"
                "offline_pin_removed" -> "Config API offline backup pin removed: ${(offlineNow - offlineNext.toSet()).joinToString()}"
                "offline_promoted" -> "Config API TLS certificate moved onto offline backup key ${short(plan.pins.first())} (a new stored backup is made) → $certificate"
                else -> "Config API TLS certificate → $certificate"
            }
            return Description(
                "", "$what; $pinsLine",
                JsonObject(detail + mapOf("certificate" to plan.publicJson())), prepared = plan.encode(),
                // A rotate promotes the backup that is stored now; a regenerate approved in between replaces it.
                stateRefs = mapOf(ref("bootstrap"))
            )
        }

        // Every Config API that pins the host gets the new pins; a new host only its own scope.
        val scopes = if (kind.adds) listOf(scope) else planner.scopesPinning(host)
        val gateScope = (listOf(scope) + scopes).firstOrNull { s -> kind.adds || pinConfigStore.load(s).pins.any { it.hostname == host } } ?: scope
        val current = pinConfigStore.load(gateScope)
        val updated = if (kind.adds) current.copy(pins = current.pins + HostPin(host, plan.pins, version = 1))
        else current.copy(pins = current.pins.map { if (it.hostname == host) it.copy(sha256 = plan.pins, version = it.version + 1) else it })

        val live = liveGateOrRefuse(input, gateScope, current, updated)

        val extra = buildMap<String, JsonElement> {
            put("certificate", plan.publicJson())
            put("scopes", JsonArray(scopes.map { JsonPrimitive(it) }))
            // The other Config APIs the new pins go to: a change approved there in
            // between makes this plan stale too, not only one in [scope] (review
            // 2026-11-11). ApprovalService re-checks every one.
            val others = scopes.filter { it != scope }
            if (others.isNotEmpty()) put(ApprovalService.SCOPE_HASHES, JsonObject(others.associateWith { JsonPrimitive(stateHash(it)) }))
            if (live != null && live.checks.isNotEmpty()) put("liveCheck", Json.encodeToJsonElement(LiveCertificateGate.Result.serializer(), live))
        }
        return Description(
            configApiId = scope,
            summary = "$host: ${if (kind.adds) "add host with " else ""}$certificate; pins become $pins — changes " +
                if (scopes.isEmpty()) "no published pins (no Config API pins this host)" else "Config API ${scopes.joinToString(", ")}",
            detail = JsonObject(detail + PinDiff.of(current, updated).toJson() + extra),
            // Pins changed in between: a plan made against the old state is not applied.
            baseHash = stateHash(scope),
            prepared = plan.encode()
        )
    }

    /** `host_cert` routes that change no certificate: the mTLS flag and the host's client certificate. */
    private fun describeHostFlag(input: ChangeInput, scope: String, detail: JsonObject): Description {
        val host = PinAffectingRoutes.hostOf(input.path) ?: "?"
        return when (input.path.substringAfterLast('/')) {
            "toggle-mtls" -> {
                val on = runCatching { Json.parseToJsonElement(input.body.decodeToString()).jsonObject["mtls"]?.jsonPrimitive?.booleanOrNull }.getOrNull() ?: false
                Description(scope, "$scope: mark $host as ${if (on) "mTLS (devices present a client certificate)" else "TLS only (no client certificate)"}", detail)
            }
            "upload-client-cert" -> {
                val form = MultipartForm.parse(input.contentType, input.body)
                    ?: throw IllegalArgumentException("a multipart/form-data body with the P12 is required")
                val p12 = form.file ?: throw IllegalArgumentException("the P12 file is missing")
                // The entry the handler stores: the P12's only private key (more than one is refused).
                val password = form.fields["password"]?.takeIf { it.isNotEmpty() }
                    ?: throw IllegalArgumentException("the P12's password is required")
                val cert = planner.hostClientCertificate(p12, password)
                Description(
                    scope, "$scope: devices use client certificate ${ApprovalService.plainText(cert.subjectX500Principal.name, 100)} " +
                        "(key ${LiveCertificateGate.spkiPin(cert).take(12)}…, valid until ${cert.notAfter.toInstant().toString().take(10)}) for $host",
                    JsonObject(detail + mapOf("clientCertificate" to buildJsonObject {
                        put("subject", cert.subjectX500Principal.name)
                        put("fingerprint", sha256Hex(cert.encoded))
                        put("notAfter", cert.notAfter.toInstant().toString())
                    }))
                )
            }
            else -> Description(scope, "$host: ${input.path.substringAfterLast('/')}", detail)
        }
    }

    /** `PUT` / `DELETE …/vault-aliases/{alias}`: which file a name devices ask for answers with. */
    private fun describeAlias(input: ChangeInput, scope: String, detail: JsonObject, json: JsonObject?): Description {
        val name = input.path.substringAfterLast('/')
        val current = vaultFiles?.alias(scope, name)
        if (input.method.equals("DELETE", ignoreCase = true)) {
            return Description(scope, "$scope: remove vault alias $name" +
                (current?.let { " (answers with ${it.targetKey}); devices asking for it get nothing, its tokens are revoked" } ?: " (no such alias now)"),
                detail, stateRefs = mapOf(ref("vault-alias", scope, name)))
        }
        val target = (json?.get("target") as? JsonPrimitive)?.takeIf { it.isString }?.content
        com.example.pinvault.server.route.vaultAliasError(name, target)?.let { throw IllegalArgumentException(it) }
        val file = vaultFiles?.meta(scope, target!!) ?: throw IllegalArgumentException("there is no vault file '$target' in $scope")
        require(vaultFiles.meta(scope, name) == null) { "'$name' is a vault file in $scope: an alias needs a name of its own" }
        return Description(
            scope,
            "$scope: " + (if (current == null) "new vault alias $name answers with" else "vault alias $name: ${current.targetKey} →") +
                " file $target (v${file.version}, access ${file.accessPolicy}, encryption ${file.encryption})" +
                (if (file.accessPolicy == "public") " — anyone who reaches the Config API can download it under this name too" else "") +
                "; every device that fetches $name takes the new content" +
                (vaultTokens?.listForFile(scope, name)?.count { !it.revoked }?.takeIf { it > 0 && current != null }
                    ?.let { ", and the $it token(s) issued for $name open the new file" } ?: ""),
            JsonObject(detail + mapOf("vaultAlias" to buildJsonObject {
                put("alias", name); put("target", target)
                put("accessPolicy", file.accessPolicy); put("encryption", file.encryption)
                current?.let { put("previousTarget", it.targetKey) }
            })),
            // The alias as it is and the file it will answer with: either one changed is another change.
            stateRefs = mapOf(ref("vault-alias", scope, name), ref("vault", scope, target!!))
        )
    }

    private fun describeVault(input: ChangeInput, scope: String, detail: JsonObject, json: JsonObject?): Description {
        val segments = PinAffectingRoutes.vaultSegments(input.path)
        val query = ExactQuery.parse(input.query)
        return when (input.op) {
            "vault_upload" -> {
                val key = segments.first()
                val policy = query["policy"]
                val encryption = query["encryption"]
                vaultUploadError(key, policy, encryption)?.let { throw IllegalArgumentException(it) }
                val current = vaultFiles?.meta(scope, key)
                require(current != null || vaultFiles?.alias(scope, key) == null) { "'$key' is an alias in $scope: remove the alias first, or pick another name" }
                val digest = sha256Hex(input.body)
                // What the store does with an absent value: keep the file's own, else the defaults.
                val newPolicy = policy ?: current?.accessPolicy ?: "token"
                val newEncryption = encryption ?: current?.encryption ?: "plain"
                val expiry = query["expiresAt"]?.let { VaultExpiry.parse(it) ?: "" }   // "" = cleared; null = kept
                val newExpiry = if (expiry != null) expiry.ifEmpty { null } else current?.expiresAt
                // The handler's rules: `editable` true or false, `ifVersion` the version the writer edited.
                val editable = query["editable"]?.let { it.toBooleanStrictOrNull() ?: throw IllegalArgumentException("editable must be true or false") }
                val ifVersion = query["ifVersion"]?.let { it.toIntOrNull()?.takeIf { v -> v >= 0 } ?: throw IllegalArgumentException("ifVersion must be a version number, or 0 for a new file") }
                if (ifVersion != null && ifVersion != (current?.version ?: 0)) {
                    throw IllegalArgumentException("vault file $key is at v${current?.version ?: 0} now, not v$ifVersion: it was saved in between")
                }
                val editableNote = when {
                    editable == null || editable == (current?.panelEditable ?: false) -> ""
                    editable -> ", content OPENED to the dashboard (${com.example.pinvault.server.route.VaultFileInfo.OPEN_MEANS})"
                    else -> ", content closed to the dashboard"
                }
                Description(
                    scope,
                    "$scope: ${if (current == null) "upload new vault file $key" else "replace vault file $key (v${current.version})"} — " +
                        "${input.body.size} bytes, SHA-256 ${digest.take(16)}…, access " +
                        (if (current != null && current.accessPolicy != newPolicy) "${current.accessPolicy} → $newPolicy" else newPolicy) +
                        ", encryption " + (if (current != null && current.encryption != newEncryption) "${current.encryption} → $newEncryption" else newEncryption) +
                        (newExpiry?.let { ", valid until ${it.take(10)}" } ?: "") + editableNote +
                        // Aliases an earlier server's delete left behind: the store removes them, they do not answer with this file.
                        (vaultFiles?.orphanedAliasesOf(scope, key)?.takeIf { it.isNotEmpty() }
                            ?.let { "; alias(es) ${it.joinToString()} of the deleted file of this name are removed, not pointed at this one" } ?: ""),
                    JsonObject(detail + mapOf("vaultFile" to buildJsonObject {
                        put("key", key); put("size", input.body.size); put("sha256", digest)
                        put("accessPolicy", newPolicy); put("encryption", newEncryption)
                        newExpiry?.let { put("expiresAt", it) }
                        editable?.let { put("panelEditable", it) }
                        current?.let { put("replacesVersion", it.version); put("previousAccessPolicy", it.accessPolicy); put("previousEncryption", it.encryption) }
                    })),
                    // An absent ?policy / ?encryption keeps the file's own: the content
                    // would land under a policy changed in between (token → public).
                    stateRefs = mapOf(ref("vault", scope, key))
                )
            }
            "vault_restore" -> {
                val key = segments.first()
                val version = segments.getOrNull(2)?.toIntOrNull() ?: throw IllegalArgumentException("Invalid version")
                val current = vaultFiles?.meta(scope, key) ?: throw IllegalArgumentException("there is no vault file '$key' in $scope")
                require(version != current.version) { "v$version is the file's current version" }
                val stored = vaultFiles.versions(scope, key).firstOrNull { it.version == version }
                    ?: throw IllegalArgumentException("version $version of '$key' is not stored (any more)")
                query["ifVersion"]?.let {
                    val expected = it.toIntOrNull()?.takeIf { v -> v > 0 } ?: throw IllegalArgumentException("ifVersion must be the file's version")
                    require(expected == current.version) { "vault file $key is at v${current.version} now, not v$expected: it was saved in between" }
                }
                Description(
                    scope,
                    "$scope: vault file $key — bring back the content of v$version (${stored.size} bytes" +
                        (stored.sha256?.let { ", SHA-256 ${it.take(16)}…" } ?: "") + ", stored ${stored.createdAt.take(10)}) as v${current.version + 1}, " +
                        "replacing v${current.version}; access ${current.accessPolicy} and encryption ${current.encryption} stay as they are now" +
                        (if (stored.accessPolicy != current.accessPolicy || stored.encryption != current.encryption)
                            " (v$version was stored under access ${stored.accessPolicy}, encryption ${stored.encryption})" else ""),
                    JsonObject(detail + mapOf("vaultFile" to buildJsonObject {
                        put("key", key); put("restoredFrom", version); put("size", stored.size)
                        stored.sha256?.let { put("sha256", it) }
                        put("replacesVersion", current.version); put("accessPolicy", current.accessPolicy); put("encryption", current.encryption)
                    })),
                    // The file as the card describes it: saved or re-ruled in between is another change.
                    stateRefs = mapOf(ref("vault", scope, key))
                )
            }
            "vault_delete" -> {
                val key = segments.first()
                val current = vaultFiles?.meta(scope, key)
                require(current != null || vaultFiles?.alias(scope, key) == null) { "'$key' is an alias in $scope, not a file: remove it as an alias" }
                val aliases = vaultFiles?.aliases(scope)?.filter { it.targetKey == key }?.map { it.alias }.orEmpty()
                Description(scope, "$scope: delete vault file $key" + (current?.let { " (v${it.version}, ${it.accessPolicy})" } ?: " (no such file now)") +
                    (if (aliases.isNotEmpty()) "; alias(es) ${aliases.joinToString()} are removed with it and their tokens are revoked" else ""), detail,
                    // The version the card names: deleting a newer one uploaded in between loses data nobody approved losing.
                    stateRefs = mapOf(ref("vault", scope, key)))
            }
            "vault_policy" -> {
                val key = segments.first()
                val policy = (json?.get("access_policy") as? JsonPrimitive)?.content ?: throw IllegalArgumentException("access_policy field required")
                val encryption = (json?.get("encryption") as? JsonPrimitive)?.content ?: throw IllegalArgumentException("encryption field required")
                vaultUploadError(key, policy, encryption)?.let { throw IllegalArgumentException(it) }
                val current = vaultFiles?.meta(scope, key)
                // The handler's rule: absent keeps the file's expiry, null/"" clears it, a date sets it.
                val expiryField = json?.get("expires_at")
                val expiry = if (expiryField == null) null
                    else (VaultExpiry.parse((expiryField as? JsonPrimitive)?.takeIf { it !is kotlinx.serialization.json.JsonNull }?.content) ?: "")
                val expiryNote = when {
                    expiry == null -> ""
                    expiry.isEmpty() -> ", no expiry" + (current?.expiresAt?.let { " (was ${it.take(10)})" } ?: "")
                    else -> ", valid until ${expiry.take(10)}" + (current?.expiresAt?.let { " (was ${it.take(10)})" } ?: "")
                }
                val info = com.example.pinvault.server.route.VaultFileInfo.read(json ?: JsonObject(emptyMap()))
                Description(
                    scope,
                    "$scope: vault file $key" + (current?.let { " (v${it.version})" } ?: "") +
                        " — access ${current?.accessPolicy ?: "?"} → $policy, encryption ${current?.encryption ?: "?"} → $encryption" +
                        (if (policy == "public") " (anyone who reaches the Config API can download it)" else "") + expiryNote + info.endState(),
                    JsonObject(detail + mapOf("vaultFile" to buildJsonObject {
                        put("key", key); put("accessPolicy", policy); put("encryption", encryption)
                        expiry?.let { put("expiresAt", it) }
                        info.label?.let { put("label", it) }
                        info.description?.let { put("description", it) }
                        info.panelEditable?.let { put("panelEditable", it) }
                        current?.let { put("version", it.version); put("previousAccessPolicy", it.accessPolicy); put("previousEncryption", it.encryption); it.expiresAt?.let { e -> put("previousExpiresAt", e) } }
                    })),
                    // The file the card was described against (review 2026-12-12, F3): a policy
                    // that opens a harmless v1 must not open a secret v2 uploaded in between.
                    stateRefs = mapOf(ref("vault", scope, key))
                )
            }
            "vault_token_issue" -> {
                val key = segments.first()
                val device = (json?.get("deviceId") as? JsonPrimitive)?.content ?: throw IllegalArgumentException("deviceId field required")
                require(isValidIdentifier(device)) { "deviceId: letters, digits, '.', '_', ':' and '-' only, at most 64" }
                val alias = vaultFiles?.alias(scope, key)
                val file = vaultFiles?.meta(scope, alias?.targetKey ?: key)
                // The handler's rule, here too: the gate answers before the handler
                // runs, so a token for a name that is not there yet was approved and
                // opened whatever was uploaded under it later (review 2026-12-17, F3).
                if (vaultFiles != null && file == null && alias == null) throw ApprovalService.Refused(
                    HttpStatusCode.NotFound, "vault_file_not_found",
                    buildJsonObject { put("error", "vault_file_not_found"); put("message", "Upload the file before issuing tokens for it.") })
                val what = file?.let { "v${it.version}, access ${it.accessPolicy}, encryption ${it.encryption}" }
                Description(scope, "$scope: vault token for device $device to download $key" +
                    (if (alias == null && what != null) " ($what)" else "") + " (replaces the device's earlier token for it)" +
                    (alias?.let {
                        " — $key is an alias: the token opens file ${it.targetKey} now (${what ?: "which is not there"}; alias v${it.version})" +
                            ", and whichever file the alias answers with later"
                    } ?: ""),
                    JsonObject(detail + mapOf("vaultToken" to buildJsonObject {
                        put("key", key); put("deviceId", device)
                        alias?.let { put("alias", true); put("target", it.targetKey); put("aliasVersion", it.version) }
                        file?.let { put("version", it.version); put("accessPolicy", it.accessPolicy); put("encryption", it.encryption) }
                    })),
                    // The file (or alias) the approver saw: checked when it is approved AND when
                    // its requester runs it, up to APPROVAL_TTL_HOURS later. A delete revokes the
                    // name's tokens so that a later file under it is not opened by them; an
                    // approved request kept across the delete minted a fresh one for that file.
                    // Versions only rise (the watermarks), so a name made again never matches.
                    stateRefs = mapOf(if (alias != null) ref("vault-alias", scope, key) else ref("vault", scope, key)))
            }
            "vault_token_revoke" -> {
                val id = segments.last().toLongOrNull() ?: throw IllegalArgumentException("Invalid tokenId")
                val token = vaultTokens?.info(id)?.takeIf { it.configApiId == scope }
                Description(scope, "$scope: revoke vault token #$id" +
                    (token?.let { " (device ${it.deviceId}, file ${it.vaultKey})" } ?: " (no such token in this Config API)"), detail)
            }
            else -> { // device_key_reset
                val device = segments.getOrNull(1) ?: "?"
                val purpose = query["purpose"] ?: "e2e"
                require(purpose == "e2e" || purpose == "user_auth") { "purpose must be \"e2e\" or \"user_auth\"" }
                val keyRef = ref("device-key", scope, purpose, device)
                Description(scope, "$scope: forget the ${if (purpose == "user_auth") "user-auth key" else "E2E key"} of device " +
                    "${ApprovalService.plainText(device, 80)}" +
                    (if (keyRef.second == ApprovalService.MISSING_STATE) " (none registered now)" else " (key ${keyRef.second.take(12)}…)") +
                    " — the next key registered for it counts as its first",
                    JsonObject(detail + mapOf("keyFingerprint" to JsonPrimitive(keyRef.second))),
                    // The key the card names: a key registered in between is not the one approved for removal.
                    stateRefs = mapOf(keyRef))
            }
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    companion object {
        /**
         * [Staleness] of every gated operation ([PinAffectingRoutes.operations]).
         * An operation whose routes differ says each way its routes use.
         */
        val STALENESS: Map<String, Set<Staleness>> = mapOf(
            "pins_update" to setOf(Staleness.PIN_STATE),
            "pins_restore" to setOf(Staleness.PIN_STATE),
            "force_on" to setOf(Staleness.END_STATE),
            "force_off" to setOf(Staleness.END_STATE),
            "host_add" to setOf(Staleness.PIN_STATE),
            // Certificate changes against the pins of every scope that pins the host;
            // toggle-mtls and upload-client-cert state the end state.
            "host_cert" to setOf(Staleness.PIN_STATE, Staleness.END_STATE),
            "config_api_delete" to setOf(Staleness.END_STATE),
            // Start: which API the port serves now (`port|n`); stop: the end state.
            "config_api_lifecycle" to setOf(Staleness.STATE_REFS, Staleness.END_STATE),
            "bootstrap_pins" to setOf(Staleness.STATE_REFS),
            "signing_key" to setOf(Staleness.END_STATE),
            "signing_keyset" to setOf(Staleness.END_STATE),
            "server_settings" to setOf(Staleness.STATE_KEY),
            // The preview, described again at approval: any line of the difference that moved.
            "settings_import" to setOf(Staleness.STATE_KEY),
            "host_acl" to setOf(Staleness.STATE_KEY),
            // Checked again by its handler when it runs (an id in use is refused then).
            "client_cert_upload" to setOf(Staleness.END_STATE),
            // Run by their requester; the identity under the client id they name is fingerprinted again then.
            "client_cert_generate" to setOf(Staleness.REQUESTER_RUN, Staleness.STATE_REFS),
            "enrollment_policy_create" to setOf(Staleness.REQUESTER_RUN),
            "enrollment_open" to setOf(Staleness.END_STATE),
            "enrollment_token" to setOf(Staleness.REQUESTER_RUN, Staleness.STATE_REFS),
            "vault_upload" to setOf(Staleness.STATE_REFS),
            "vault_delete" to setOf(Staleness.STATE_REFS),
            "vault_policy" to setOf(Staleness.STATE_REFS),
            "vault_restore" to setOf(Staleness.STATE_REFS),
            // Run by its requester, and the file or alias it names is fingerprinted again then.
            "vault_token_issue" to setOf(Staleness.REQUESTER_RUN, Staleness.STATE_REFS),
            "vault_token_revoke" to setOf(Staleness.END_STATE),
            "device_key_reset" to setOf(Staleness.STATE_REFS),
            "vault_enabled" to setOf(Staleness.END_STATE),
            "vault_alias" to setOf(Staleness.STATE_REFS),
            "attestation_policy" to setOf(Staleness.STATE_KEY),
            "attestation_device" to setOf(Staleness.STATE_KEY),
            "attestation_token_secrets" to setOf(Staleness.REQUESTER_RUN),
            "attestation_token_secret_rotate" to setOf(Staleness.END_STATE),
            "attestation_token_secret_delete" to setOf(Staleness.END_STATE)
        )
    }
}
