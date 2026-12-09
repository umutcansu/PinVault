package com.example.pinvault.server.service

import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray

/**
 * A certificate change worked out in full before anything is written: the
 * pins devices will be given, the certificate behind the first of them and,
 * for a certificate this server serves itself, the keystores to install.
 *
 * With two-person approval the plan is made when the change is REQUESTED and
 * stored with the change request. The approver is shown these pins, and the
 * approval installs exactly this plan: nothing is fetched or generated a
 * second time, so what is applied cannot differ from what was approved (a
 * URL that serves another certificate an hour later, a key generated anew).
 * Without approvals the same plan is made and applied in one request.
 */
@Serializable
data class CertPlan(
    /** `generated`, `uploaded`, `rotated` (the stored backup key takes over), `renewed` (same key, new validity) or `fetched`. */
    val source: String,
    /** The pinned host whose pins change. */
    val hostname: String,
    /** The pins to publish: the certificate's key first, the backup second. */
    val pins: List<String>,
    val subject: String,
    val issuer: String,
    val notBefore: String,
    val notAfter: String,
    /** SHA-256 of the certificate, hex with colons. */
    val fingerprint: String,
    /** `host:port` the certificate was read from (`fetched` only). */
    val fetchedFrom: String? = null,
    /** Base64 JKS for `<id>.jks` (null for `fetched`: the server holds no key). */
    val keystore: String? = null,
    /** Base64 JKS for `<id>.backup.jks`. */
    val backupKeystore: String? = null,
    /**
     * `fetched` only: the backup pin is the issuer's, so the approver is told
     * that the CA's key, not a second key of the site, is what the second pin
     * trusts. False when the requester supplied the backup pin.
     */
    val backupFromIssuer: Boolean = false,
    /**
     * Config API certificate only: the pins in [pins] that belong to OFFLINE
     * backup keys (kept off this server, e.g. in a safe; apps carry their pins
     * next to the primary and the stored backup). Null: the plan does not say
     * (a request stored before offline backups existed) — the server keeps the
     * list it has.
     */
    val offlinePins: List<String>? = null,
    /**
     * `fetched` only, information for the approver (never a refusal): the
     * served chain validates against the server JVM's trust store, and the
     * certificate names the host being pinned. Null in a plan stored before they
     * were recorded — shown as nothing rather than as a false "no".
     */
    val publiclyTrusted: Boolean? = null,
    val hostnameMatches: Boolean? = null,
    /**
     * `fetched` only: codes from [KeyWarnings] (a publicly trusted chain with a
     * P-256 CA key, a backup pin that is such a CA's), shown to the approver
     * and kept in the audit log. Information, never a refusal. Null in a plan
     * stored before they were recorded.
     */
    val keyWarnings: List<String>? = null,
    /** `fetched` only: subjects of the served P-256 CA certificates the warnings are about. */
    val p256Cas: List<String>? = null,
    /**
     * The kind of the key the certificate is over (`RSA 2048`, `RSA 3072`,
     * `EC P-256`, …) and, when this plan MAKES a new stored backup key, that
     * key's kind (`SERVER_CERT_KEY` decides it; a rotation can leave the two
     * different). Null in a plan stored before they were recorded, and
     * [backupKeyKind] null when the plan keeps the backup it found.
     */
    val keyKind: String? = null,
    val backupKeyKind: String? = null
) {
    /** What an approver is shown and the audit log keeps: everything but the keystores. */
    fun publicJson(): JsonObject = buildJsonObject {
        put("source", source)
        put("hostname", hostname)
        putJsonArray("pins") { pins.forEach { add(it) } }
        put("subject", subject)
        put("issuer", issuer)
        put("notBefore", notBefore)
        put("notAfter", notAfter)
        put("fingerprint", fingerprint)
        keyKind?.let { put("keyKind", it) }
        backupKeyKind?.let { put("backupKeyKind", it) }
        fetchedFrom?.let { put("fetchedFrom", it) }
        if (source == "fetched") {
            put("backupFromIssuer", backupFromIssuer)
            publiclyTrusted?.let { put("publiclyTrusted", it) }
            hostnameMatches?.let { put("hostnameMatches", it) }
            keyWarnings?.takeIf { it.isNotEmpty() }?.let { list -> putJsonArray("keyWarnings") { list.forEach { add(it) } } }
            p256Cas?.takeIf { it.isNotEmpty() }?.let { list -> putJsonArray("p256Cas") { list.forEach { add(it) } } }
        }
        offlinePins?.let { list -> putJsonArray("offlinePins") { list.forEach { add(it) } } }
    }

    fun encode(): ByteArray = Json.encodeToString(serializer(), this).toByteArray(Charsets.UTF_8)

    companion object {
        private val lenient = Json { ignoreUnknownKeys = true }

        fun decode(bytes: ByteArray): CertPlan = lenient.decodeFromString(serializer(), bytes.toString(Charsets.UTF_8))
    }
}
