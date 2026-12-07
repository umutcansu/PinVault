package com.example.pinvault.server.service

import com.example.pinvault.server.plugin.MultipartForm
import com.example.pinvault.server.store.HostStore
import com.example.pinvault.server.store.PinConfigStore
import io.ktor.http.HttpStatusCode
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** A certificate change that cannot be planned or applied; [body] is answered as it is. */
class PlanRefused(val status: HttpStatusCode, val body: JsonObject) :
    Exception((body["error"] as? JsonPrimitive)?.content ?: "refused") {
    constructor(status: HttpStatusCode, error: String) : this(status, buildJsonObject { put("error", error) })
}

/**
 * Turns a certificate-changing admin request into a [CertPlan].
 *
 * ONE implementation for both readers of such a request: the route handler
 * (approvals off: plan and apply at once) and the description an approver is
 * shown (approvals on: plan now, apply exactly that plan on approval). What is
 * shown is therefore what is installed — a field the handler does not use
 * cannot appear in the summary, because the summary is made from the plan and
 * the plan from what this class reads.
 */
class CertChangePlanner(
    private val certService: CertificateService,
    private val pinConfigStore: PinConfigStore,
    private val hostStore: HostStore,
    /** Keystore id and current pins of the Config API's own TLS certificate (the apps' bootstrap pins). */
    private val serverCertId: String = "demo-server",
    private val bootstrapPins: () -> List<String> = { emptyList() },
    /** The pins of the Config API's OFFLINE backup keys (part of [bootstrapPins]; kept off this server). */
    private val offlineBootstrapPins: () -> List<String> = { emptyList() }
) {
    enum class Kind(val host: Boolean, val adds: Boolean) {
        ADD_GENERATED(true, true), ADD_FETCHED(true, true), ADD_UPLOADED(true, true),
        REGENERATE(true, false), ROTATE(true, false), UPLOAD(true, false), FETCH(true, false),
        BOOTSTRAP_REGENERATE(false, false), BOOTSTRAP_ROTATE(false, false), BOOTSTRAP_RENEW(false, false),
        BOOTSTRAP_UPLOAD(false, false), BOOTSTRAP_FETCH(false, false),
        BOOTSTRAP_OFFLINE_ADD(false, false), BOOTSTRAP_OFFLINE_REMOVE(false, false), BOOTSTRAP_ROTATE_OFFLINE(false, false)
    }

    /** The apps' bootstrap pins as published now. */
    fun currentBootstrapPins(): List<String> = bootstrapPins()

    /** The offline backup pins as published now (a part of [currentBootstrapPins]). */
    fun currentOfflineBootstrapPins(): List<String> = offlineBootstrapPins()

    /**
     * A fingerprint of what a bootstrap change starts from: the apps' current
     * bootstrap pins and the stored backup key's pin. A bootstrap card is
     * stale when it moved (a rotate planned against one backup must not run
     * after a regenerate replaced it).
     */
    fun bootstrapState(): String =
        bootstrapPins().sorted().joinToString(",") + "|" + (certService.backupPin(serverCertId) ?: "-") +
            "|" + offlineBootstrapPins().sorted().joinToString(",")

    /** The planned change behind an admin route (a canonical path), or null when the route plans no certificate. */
    fun kindOf(canonicalPath: String): Kind? = ROUTES.firstOrNull { it.first.matches(canonicalPath) }?.second

    /** Keystore file id of a host (`certs/<id>.jks`). */
    fun keystoreId(hostname: String): String = hostname.replace(".", "_")

    /**
     * What must hold about the stored state for [kind] to go ahead — when the
     * change is requested AND again when it is applied (a host added or
     * removed in between).
     */
    fun check(kind: Kind, scope: String, hostname: String?) {
        when (kind) {
            Kind.REGENERATE, Kind.ROTATE, Kind.UPLOAD, Kind.FETCH -> {
                hostStore.get(hostname.orEmpty(), scope) ?: throw PlanRefused(HttpStatusCode.NotFound, "Host bulunamadi")
            }
            else -> Unit
        }
        if (kind == Kind.ROTATE) {
            val host = hostname.orEmpty()
            val backupPin = certService.backupPin(keystoreId(host))
                ?: throw PlanRefused(HttpStatusCode.Conflict, reason("no_backup_key",
                    "No stored backup key for $host: its pins were fetched from a URL, or its certificate was " +
                        "generated before backup keys were kept. Regenerate the certificate to get one."))
            val published = pinConfigStore.load(scope).pins.find { it.hostname == host }?.sha256.orEmpty()
            if (backupPin !in published) {
                throw PlanRefused(HttpStatusCode.Conflict, reason("backup_not_published",
                    "The stored backup key's pin is not in $host's pin list, so devices would reject it. " +
                        "Publish it first, or regenerate the certificate."))
            }
        }
        if (kind == Kind.BOOTSTRAP_ROTATE) {
            val backupPin = certService.backupPin(serverCertId)
                ?: throw PlanRefused(HttpStatusCode.Conflict, reason("no_backup_key",
                    "No stored backup key for the config server certificate: its pins were fetched from a URL, or it was " +
                        "generated before backup keys were kept. Regenerate it to get one (apps then need the new pins)."))
            if (backupPin !in bootstrapPins()) {
                throw PlanRefused(HttpStatusCode.Conflict, reason("backup_not_published",
                    "The stored backup key's pin is not among the current bootstrap pins, so apps would reject it."))
            }
        }
        if (kind == Kind.BOOTSTRAP_RENEW) {
            val served = certService.servedCertificate(serverCertId)
                ?: throw PlanRefused(HttpStatusCode.Conflict, reason("no_keystore",
                    "This server holds no certificate for the Config API: its pins were fetched from a URL, so the " +
                        "certificate is served elsewhere (a proxy). Renew it there with the same key."))
            if (!certService.isSelfSigned(served)) {
                throw PlanRefused(HttpStatusCode.Conflict, reason("not_self_signed",
                    "The Config API certificate was issued by ${served.issuerX500Principal.name.take(80)}, so only that CA can renew it. " +
                        "Have it reissued over the same key and upload it: the pins and the stored backup stay."))
            }
            if (certService.spkiSha256(served.publicKey) !in bootstrapPins()) {
                throw PlanRefused(HttpStatusCode.Conflict, reason("key_not_published",
                    "The key the Config API serves is not among the bootstrap pins, so renewing it would not help apps. " +
                        "Rotate to the backup key or regenerate."))
            }
        }
    }

    /** A host that is being ADDED must not be pinned in [scope] yet. */
    fun checkNew(scope: String, hostname: String) {
        val pins = pinConfigStore.load(scope).pins
        // Ignoring case, as the library compares names: `API.example.com` next
        // to `api.example.com` is one host listed twice, and devices refuse the
        // whole config.
        if (PinConfigRules.pinned(pins, hostname)) {
            throw PlanRefused(HttpStatusCode.Conflict, "Bu hostname zaten mevcut: $hostname")
        }
        if (pins.size >= PinConfigRules.MAX_HOSTS) {
            throw PlanRefused(HttpStatusCode.BadRequest, "Config already has ${pins.size} hosts (at most ${PinConfigRules.MAX_HOSTS})")
        }
    }

    /**
     * The plan for [kind], made from the request as it was sent. [hostname] is
     * the `{hostname}` of the path for a change to an existing host; for a new
     * host the plan names it (the `hostname` field, or the URL's host).
     */
    fun plan(kind: Kind, scope: String, hostname: String?, contentType: String?, body: ByteArray): CertPlan {
        val plan = when (kind) {
            Kind.ADD_GENERATED -> {
                val name = jsonField(body, "hostname") ?: throw PlanRefused(HttpStatusCode.BadRequest, "hostname gerekli")
                // Checked BEFORE a key is made: the name goes into the certificate's
                // subject (`CN=<name>`), and a name that is not a host name either
                // broke the X.500 parser (500) or cost a 2048-bit RSA key generation
                // for a plan the host-name check below refuses anyway (ZAP 2026-11-18).
                HostPatternRules.error(name)?.let { throw PlanRefused(HttpStatusCode.BadRequest, it) }
                certService.planGenerated(name)
            }
            Kind.ADD_FETCHED -> fetched(body, null)
            Kind.ADD_UPLOADED -> {
                val form = form(contentType, body)
                val host = form.fields["hostname"]?.trim()?.takeIf { it.isNotEmpty() }
                    ?: throw PlanRefused(HttpStatusCode.BadRequest, "hostname gerekli")
                imported(form, host)
            }
            Kind.REGENERATE -> certService.planGenerated(hostname!!)
            Kind.ROTATE -> certService.planRotation(keystoreId(hostname!!), hostname)
            Kind.UPLOAD -> imported(form(contentType, body), hostname!!, keepBackupOf = keystoreId(hostname))
            Kind.FETCH -> fetched(body, hostname!!, pinnedHost = hostname)
            Kind.BOOTSTRAP_REGENERATE -> certService.planGenerated(BOOTSTRAP_HOST)
            Kind.BOOTSTRAP_ROTATE -> certService.planRotation(serverCertId, BOOTSTRAP_HOST)
            // The pins stay exactly as apps hold them; check() made sure the served key is one of them.
            Kind.BOOTSTRAP_RENEW -> certService.planRenewal(serverCertId, BOOTSTRAP_HOST, bootstrapPins().filter { it !in offlineBootstrapPins() })
            Kind.BOOTSTRAP_UPLOAD -> imported(form(contentType, body), BOOTSTRAP_HOST, keepBackupOf = serverCertId)
            // The same warnings, worded for pins apps carry compiled in.
            Kind.BOOTSTRAP_FETCH -> fetched(body, BOOTSTRAP_HOST).let { it.copy(keyWarnings = KeyWarnings.forBootstrap(it.keyWarnings)) }
            Kind.BOOTSTRAP_OFFLINE_ADD, Kind.BOOTSTRAP_OFFLINE_REMOVE -> offlinePinChange(kind, jsonField(body, "pin"))
            Kind.BOOTSTRAP_ROTATE_OFFLINE -> offlinePromotion(form(contentType, body))
        }.let { if (kind.host) it else withOfflinePins(kind, it) }
        // The same host-name rules the library applies: an entry every device
        // would refuse is refused here, before anything is planned or stored.
        // The pins too (two distinct, well-formed): an uploaded keystore whose
        // backup is its primary would otherwise publish one pin twice.
        PinConfigRules.hostErrors(plan.hostname, plan.pins).firstOrNull()?.let { throw PlanRefused(HttpStatusCode.BadRequest, it) }
        // A host's keystore is certs/<host>.jks, in the folder of the server's
        // own keystores. A host named like one of them would overwrite it —
        // the client CA (every device must enroll again), the server CA, the
        // Config API's own certificate — and the server would then quietly
        // make new ones. Refused before anything is written.
        if (kind.host && isReservedKeystoreId(keystoreId(plan.hostname))) {
            throw PlanRefused(HttpStatusCode.BadRequest, reason("reserved_host_name",
                "'${plan.hostname}' is the name of one of this server's own keystores and cannot be a host with a certificate here. " +
                    "Pin it from its URL or by hand, or use another name."))
        }
        if (kind.adds) checkNew(scope, plan.hostname)
        return plan
    }

    /**
     * A bootstrap plan with the offline backups added: they stay in the list
     * apps carry whatever happens to the certificate's own two keys. A plan
     * that changes the offline list itself (add, remove, promote) already
     * says what it is.
     */
    private fun withOfflinePins(kind: Kind, plan: CertPlan): CertPlan {
        if (plan.offlinePins != null) return plan
        val offline = offlineBootstrapPins().filter { it !in plan.pins }
        return plan.copy(pins = (plan.pins + offline).distinct(), offlinePins = offline)
    }

    /** Adds or removes one offline backup pin: the list changes, nothing else (no key, no certificate). */
    private fun offlinePinChange(kind: Kind, pin: String?): CertPlan {
        val value = pin ?: throw PlanRefused(HttpStatusCode.BadRequest, reason("pin_required", "The pin (SHA-256 of the key, Base64) is required."))
        PinConfigRules.pinError(value)?.let { throw PlanRefused(HttpStatusCode.BadRequest, reason("invalid_pin", it)) }
        val all = bootstrapPins()
        val offline = offlineBootstrapPins()
        val nextOffline = if (kind == Kind.BOOTSTRAP_OFFLINE_ADD) {
            if (value in all) throw PlanRefused(HttpStatusCode.Conflict, reason("pin_already_listed", "This pin is already among the bootstrap pins."))
            // An offline backup is a KEY the operator holds, never a CA's: apps
            // match bootstrap pins along the served chain (ChainPinMatcher), so a
            // CA's pin here would accept every certificate that CA issues for the
            // Config API's address (review 2026-12-03, as `backup_is_ca` for hosts).
            try {
                DeclaredBackups.checkNotAKnownCa(listOf(value), certService.knownCaPins(), BOOTSTRAP_HOST)
            } catch (e: FetchChoiceRefused) {
                throw fetchRefusal(e)
            }
            offline + value
        } else {
            if (value !in offline) throw PlanRefused(HttpStatusCode.NotFound, reason("not_an_offline_pin", "This pin is not one of the offline backup pins."))
            offline - value
        }
        val own = all.filter { it !in offline }
        val served = certService.servedCertificate(serverCertId)
        return CertPlan(
            source = if (kind == Kind.BOOTSTRAP_OFFLINE_ADD) "offline_pin_added" else "offline_pin_removed",
            hostname = BOOTSTRAP_HOST,
            pins = (own + nextOffline).distinct(),
            subject = served?.subjectX500Principal?.name ?: "",
            issuer = served?.issuerX500Principal?.name ?: "",
            notBefore = served?.notBefore?.toInstant()?.toString() ?: "",
            notAfter = served?.notAfter?.toInstant()?.toString() ?: "",
            fingerprint = "",
            offlinePins = nextOffline
        )
    }

    /**
     * The Config API certificate moved onto an offline backup key: the key in
     * the uploaded file must be one of the offline pins (apps carry it), and it
     * leaves the offline list — it now serves. The certificate's own two pins
     * become that key and a NEW stored backup; the other offline pins stay.
     */
    private fun offlinePromotion(form: MultipartForm): CertPlan {
        val bytes = form.file ?: throw PlanRefused(HttpStatusCode.BadRequest, "Dosya gerekli")
        val password = form.fields["password"]?.takeIf { it.isNotEmpty() }
            ?: throw PlanRefused(HttpStatusCode.BadRequest, reason("password_required", "The keystore's password is required."))
        val (plan, offlinePin) = try {
            certService.planOfflinePromotion(serverCertId, BOOTSTRAP_HOST, bytes, password, form.fields["format"] ?: "pkcs12")
        } catch (e: Exception) {
            throw PlanRefused(HttpStatusCode.BadRequest, reason("invalid_keystore", "Import hatasi: ${e.message}"))
        }
        val offline = offlineBootstrapPins()
        if (offlinePin !in offline) {
            throw PlanRefused(HttpStatusCode.Conflict, reason("not_an_offline_pin",
                "The key in the file is not one of the offline backup pins, so apps would refuse it. Its pin: $offlinePin"))
        }
        val remaining = offline - offlinePin
        return plan.copy(pins = (plan.pins + remaining).distinct(), offlinePins = remaining)
    }

    /** An uploaded client certificate, checked as the upload handler checks it (one end-entity certificate, never a CA). */
    fun clientCertificate(bytes: ByteArray): java.security.cert.X509Certificate = certService.parseUploadedClientCertificate(bytes)

    /** The certificate of the single key entry of a host client P12, as the upload handler reads it. */
    fun hostClientCertificate(p12: ByteArray, password: String): java.security.cert.X509Certificate =
        certService.hostClientKeyEntry(p12, password).second

    /** The Config APIs whose published pins of [hostname] a change to its certificate rewrites. */
    fun scopesPinning(hostname: String): List<String> =
        hostStore.listConfigApisFor(hostname).filter { scope -> pinConfigStore.load(scope).pins.any { it.hostname == hostname } }.sorted()

    /**
     * A fetch request's fields: `url`; the backup choice — `backupPin` (the
     * operator's second pin of the site) or `trustIssuer: true` (the CA's
     * pin), neither = the CA (the API default); `expectedLeafPin` (the leaf
     * the operator expects). [pinnedHost]: the name the certificate is asked
     * for when it is not the URL's host (see [CertificateService.fetchFromUrl]).
     */
    private fun fetched(body: ByteArray, hostname: String?, pinnedHost: String? = null): CertPlan {
        val url = jsonField(body, "url") ?: throw PlanRefused(HttpStatusCode.BadRequest, "url gerekli")
        val trustIssuer = jsonBoolean(body, "trustIssuer")
        val backupPin = jsonOptionalString(body, "backupPin")
        val expectedLeafPin = jsonOptionalString(body, "expectedLeafPin")
        return try {
            certService.planFetched(url, hostname, backupPin, pinnedHost, trustIssuer, expectedLeafPin)
        } catch (e: Exception) {
            throw fetchRefusal(e)
        }
    }

    /** A JSON boolean field; absent or null = null, any other type is refused (400 `invalid_field`). */
    private fun jsonBoolean(body: ByteArray, name: String): Boolean? {
        val value = runCatching { (Json.parseToJsonElement(body.decodeToString()) as JsonObject)[name] }.getOrNull() ?: return null
        if (value is kotlinx.serialization.json.JsonNull) return null
        val primitive = value as? JsonPrimitive
        return primitive?.takeUnless { it.isString }?.content?.toBooleanStrictOrNull()
            ?: throw PlanRefused(HttpStatusCode.BadRequest, reason("invalid_field", "$name must be true or false."))
    }

    /**
     * A JSON string field that changes what is trusted when it is read as
     * "not given": absent or null = null; a blank string, a number, a list or
     * an object is refused (400 `invalid_field`) — a `backupPin` that could
     * not be read would otherwise silently become the CA's pin, and an
     * unreadable `expectedLeafPin` would switch its check off.
     */
    private fun jsonOptionalString(body: ByteArray, name: String): String? {
        val value = runCatching { (Json.parseToJsonElement(body.decodeToString()) as JsonObject)[name] }.getOrNull() ?: return null
        if (value is kotlinx.serialization.json.JsonNull) return null
        return (value as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.takeIf { it.isNotEmpty() }
            ?: throw PlanRefused(HttpStatusCode.BadRequest, reason("invalid_field", "$name must be a non-empty string; leave it out when there is none."))
    }

    private fun form(contentType: String?, body: ByteArray): MultipartForm =
        MultipartForm.parse(contentType, body)
            ?: throw PlanRefused(HttpStatusCode.BadRequest, reason("invalid_multipart", "A multipart/form-data body is required."))

    /** Whether [id] (a host's keystore id) names a keystore the server keeps for itself; file names compare without case. */
    fun isReservedKeystoreId(id: String): Boolean = id.lowercase() in (OWN_KEYSTORE_IDS + serverCertId.lowercase())

    private fun imported(form: MultipartForm, hostname: String, keepBackupOf: String? = null): CertPlan {
        val bytes = form.file ?: throw PlanRefused(HttpStatusCode.BadRequest, "Dosya gerekli")
        val password = form.fields["password"]?.takeIf { it.isNotEmpty() }
            ?: throw PlanRefused(HttpStatusCode.BadRequest, reason("password_required", "The keystore's password is required."))
        return try {
            certService.planImported(bytes, password, form.fields["format"] ?: "jks", hostname, keepBackupOf)
        } catch (e: Exception) {
            throw PlanRefused(HttpStatusCode.BadRequest, "Import hatasi: ${e.message}")
        }
    }

    private fun jsonField(body: ByteArray, name: String): String? = runCatching {
        ((Json.parseToJsonElement(body.decodeToString()) as JsonObject)[name] as? JsonPrimitive)
            ?.takeIf { it.isString }?.content?.trim()?.takeIf { it.isNotEmpty() }
    }.getOrNull()

    private fun reason(reason: String, error: String) = buildJsonObject { put("reason", reason); put("error", error) }

    companion object {
        /** The answer to a failed read of a URL's certificate (one mapping, one set of reasons). */
        fun fetchRefusal(e: Exception): PlanRefused = when (e) {
            is PlanRefused -> e
            is FetchChoiceRefused -> PlanRefused(HttpStatusCode.fromValue(e.status), buildJsonObject {
                put("reason", e.reason); put("error", e.message ?: e.reason)
                e.extra.forEach { (k, v) -> put(k, v) }
            })
            is NoSecondCertificateException -> PlanRefused(HttpStatusCode.UnprocessableEntity, refusal("no_second_certificate", e.message ?: ""))
            is IssuerNotPinnableException -> PlanRefused(HttpStatusCode.UnprocessableEntity, refusal("issuer_not_pinnable", e.message ?: ""))
            is EgressRefusedException -> PlanRefused(HttpStatusCode.BadRequest, refusal("target_not_allowed", e.message ?: "This address may not be fetched."))
            else -> PlanRefused(HttpStatusCode.BadRequest, "Baglanti hatasi: ${e.message}")
        }

        private fun refusal(reason: String, error: String) = buildJsonObject { put("reason", reason); put("error", error) }

        /** The name the Config API's own certificate is issued for. */
        const val BOOTSTRAP_HOST = "localhost"

        /** `certs/<id>.jks` files the server keeps for itself (CertificateService), besides its own certificate's. */
        private val OWN_KEYSTORE_IDS = setOf("client-ca", "server-ca", "recovery", "client-truststore")

        private val ROUTES = listOf(
            Regex("^/api/v1/hosts/generate-cert$") to Kind.ADD_GENERATED,
            Regex("^/api/v1/management/hosts/[^/]+/generate-cert$") to Kind.ADD_GENERATED,
            Regex("^/api/v1/hosts/fetch-from-url$") to Kind.ADD_FETCHED,
            Regex("^/api/v1/hosts/upload-cert$") to Kind.ADD_UPLOADED,
            Regex("^/api/v1/hosts/[^/]+/regenerate-cert$") to Kind.REGENERATE,
            Regex("^/api/v1/hosts/[^/]+/rotate-to-backup$") to Kind.ROTATE,
            Regex("^/api/v1/hosts/[^/]+/upload-cert$") to Kind.UPLOAD,
            Regex("^/api/v1/hosts/[^/]+/fetch-cert-url$") to Kind.FETCH,
            Regex("^/api/v1/server-tls-pins/regenerate$") to Kind.BOOTSTRAP_REGENERATE,
            Regex("^/api/v1/server-tls-pins/rotate-to-backup$") to Kind.BOOTSTRAP_ROTATE,
            Regex("^/api/v1/server-tls-pins/renew$") to Kind.BOOTSTRAP_RENEW,
            Regex("^/api/v1/server-tls-pins/offline-pins$") to Kind.BOOTSTRAP_OFFLINE_ADD,
            Regex("^/api/v1/server-tls-pins/offline-pins/remove$") to Kind.BOOTSTRAP_OFFLINE_REMOVE,
            Regex("^/api/v1/server-tls-pins/rotate-to-offline$") to Kind.BOOTSTRAP_ROTATE_OFFLINE,
            Regex("^/api/v1/server-tls-pins/upload$") to Kind.BOOTSTRAP_UPLOAD,
            Regex("^/api/v1/server-tls-pins/fetch-from-url$") to Kind.BOOTSTRAP_FETCH
        )
    }
}
