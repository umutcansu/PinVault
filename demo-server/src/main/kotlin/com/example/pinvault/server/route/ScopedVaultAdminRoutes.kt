package com.example.pinvault.server.route

import com.example.pinvault.server.service.queryExact
import com.example.pinvault.server.plugin.receiveLimitedBytes
import com.example.pinvault.server.service.VaultAccessTokenService
import com.example.pinvault.server.service.VaultExpiry
import com.example.pinvault.server.store.ExpirySetting
import com.example.pinvault.server.store.VaultDistributionStore
import com.example.pinvault.server.store.VaultFileStore
import com.example.pinvault.server.store.VaultFileTokenStore
import com.example.pinvault.server.store.VaultAliasTargetMissing
import com.example.pinvault.server.store.VaultFileSummary
import com.example.pinvault.server.store.VaultNameTaken
import com.example.pinvault.server.store.VaultVersionConflict
import io.ktor.http.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.serialization.json.*
import java.time.Instant

/**
 * V2 scope-aware admin endpoints for the management server (port 8090).
 *
 * All paths live under `/api/v1/config-apis/{configApiId}/vault/...` so the
 * web UI can operate on one Config API's vault at a time. This mirrors the
 * backend's per-Config-API scoping: the same `key` can exist independently
 * in multiple APIs, so every admin action must name the scope explicitly.
 *
 * This is the ONLY place vault administration is served: the device-facing
 * Config API ports carry the download, the download report and device-key
 * registration, nothing else. Every write here is under two-person approval
 * when it is on (`vault_upload`, `vault_delete`, `vault_policy`,
 * `vault_token_issue`, `vault_token_revoke`, `device_key_reset`) and is
 * audited under its own action.
 *
 * Routes:
 *   GET    /api/v1/config-apis/{id}/vault                      — list files
 *   PUT    /api/v1/config-apis/{id}/vault/{key}?policy=&encryption=  — upload
 *   DELETE /api/v1/config-apis/{id}/vault/{key}                — delete
 *   PUT    /api/v1/config-apis/{id}/vault/{key}/policy         — change policy
 *   GET    /api/v1/config-apis/{id}/vault/{key}/tokens         — list tokens
 *   POST   /api/v1/config-apis/{id}/vault/{key}/tokens         — issue token
 *   DELETE /api/v1/config-apis/{id}/vault/tokens/{tokenId}     — revoke token
 *   GET    /api/v1/config-apis/{id}/vault/distributions        — all distributions
 *   GET    /api/v1/config-apis/{id}/vault/distributions/{key}  — by key
 *   GET    /api/v1/config-apis/{id}/vault/distributions/device/{deviceId} — by device
 *   GET    /api/v1/config-apis/{id}/vault/stats                — stats
 *   DELETE /api/v1/config-apis/{id}/vault/devices/{deviceId}/public-key — reset a device's E2E key
 *          (`?purpose=user_auth`: its user-auth key)
 *   GET    /api/v1/config-apis/{id}/vault/devices/user-auth-keys — user-auth keys with their attestation
 *   GET    /api/v1/config-apis/{id}/vault/devices/{deviceId}/keys — one device's E2E and user-auth key
 */
fun Route.scopedVaultAdminRoutes(
    vaultFileStore: VaultFileStore,
    distStore: VaultDistributionStore,
    tokenStore: VaultFileTokenStore,
    tokenService: VaultAccessTokenService,
    /** Device E2E keys, for the reset endpoint; null = no reset endpoint. */
    publicKeyStore: com.example.pinvault.server.store.DevicePublicKeyStore? = null,
    audit: com.example.pinvault.server.service.AuditLog? = null,
    /** The largest file an upload may carry (`VAULT_MAX_FILE_BYTES`); a larger one gets 413. */
    maxFileBytes: Long = DEFAULT_VAULT_MAX_FILE_BYTES
) {
    fun sha256Hex(bytes: ByteArray): String =
        java.security.MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    route("/api/v1/config-apis/{configApiId}/vault") {

        // ── File CRUD ────────────────────────────────────────────────

        /** List all files in this Config API's scope. */
        get {
            val cid = call.pathParameters["configApiId"]!!
            val entries = vaultFileStore.summaries(cid).map {
                mapOf(
                    "key" to it.key,
                    "version" to it.version.toString(),
                    "size" to it.size.toString(),
                    "access_policy" to it.accessPolicy,
                    "encryption" to it.encryption,
                    "expires_at" to (it.expiresAt ?: ""),
                    "label" to (it.label ?: ""),
                    "description" to (it.description ?: ""),
                    "panel_editable" to it.panelEditable.toString()
                )
            }
            call.respond(entries)
        }

        /** Upload or overwrite a file. `?policy=` and `?encryption=` set metadata. */
        put("/{key}") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]
                ?: return@put call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing key"))
            val policy = call.request.queryExact("policy")
            val encryption = call.request.queryExact("encryption")
            // The same rules as the Config API upload: a key the device route
            // can serve, and only known policy / encryption values.
            vaultUploadError(key, policy, encryption)?.let {
                return@put call.respond(HttpStatusCode.BadRequest, mapOf("error" to it))
            }
            // `?expiresAt=`: absent keeps the file's own, empty clears it, a date sets it.
            val expiresAt = try {
                call.request.queryExact("expiresAt")?.let { ExpirySetting(VaultExpiry.parse(it)) }
            } catch (e: VaultExpiry.Invalid) {
                return@put call.respond(HttpStatusCode.BadRequest, mapOf("error" to (e.message ?: "invalid expiresAt")))
            }
            // `?editable=`: whether the dashboard may show and edit the content; absent keeps the file's own.
            val editable = when (call.request.queryExact("editable")) {
                null -> null
                "true" -> true
                "false" -> false
                else -> return@put call.respond(HttpStatusCode.BadRequest, mapOf("error" to "invalid_editable", "message" to "editable must be true or false"))
            }
            // `?ifVersion=`: the version the writer edited (0: the file must not exist yet).
            val ifVersion = call.request.queryExact("ifVersion")?.let {
                it.toIntOrNull()?.takeIf { v -> v >= 0 }
                    ?: return@put call.respond(HttpStatusCode.BadRequest, mapOf("error" to "invalid_if_version", "message" to "ifVersion must be a version number, or 0 for a new file"))
            }
            // Read into memory whole and stored in one row: capped while reading.
            val bytes = call.receiveLimitedBytes(maxFileBytes) ?: return@put

            val before = vaultFileStore.meta(cid, key)
            // Aliases an earlier server's delete left pointing at this name: put() removes them.
            val orphaned = vaultFileStore.orphanedAliasesOf(cid, key)
            try {
                vaultFileStore.put(cid, key, bytes, policy, encryption, expiresAt, panelEditable = editable, expectedVersion = ifVersion)
            } catch (e: VaultVersionConflict) {
                // Someone saved in between: nothing is written, the editor shows what is there now.
                return@put call.respond(HttpStatusCode.Conflict, mapOf(
                    "error" to "version_conflict", "currentVersion" to e.current.toString(),
                    "message" to if (e.current == 0) "There is no file '$key' any more." else if (e.expected == 0) "A file '$key' already exists (v${e.current})."
                        else "File '$key' is at v${e.current} now, not v${e.expected}: it was saved in between."))
            } catch (e: VaultNameTaken) {
                return@put call.respond(HttpStatusCode.Conflict, mapOf(
                    "error" to "name_is_alias", "message" to "'$key' is an alias in this Config API. Remove the alias first, or pick another name."))
            }
            val entry = vaultFileStore.meta(cid, key)!!
            // Gone with the old file: their tokens too (revoked at the delete already, unless issued since).
            val droppedAliases = orphaned.filter { vaultFileStore.alias(cid, it) == null }
            droppedAliases.forEach { tokenStore.revokeForFile(cid, it) }
            audit?.record(
                "vault_file_uploaded",
                "Vault file $key ${if (before == null) "uploaded" else "replaced (v${before.version} → v${entry.version})"}: " +
                    "${bytes.size} bytes, ${entry.accessPolicy}, ${entry.encryption}" +
                    (entry.expiresAt?.let { ", valid until ${it.take(10)}" } ?: "") +
                    (if (droppedAliases.isNotEmpty()) "; alias(es) ${droppedAliases.joinToString()} of the deleted file of this name removed" else ""),
                cid, key,
                detail = buildJsonObject {
                    put("version", entry.version)
                    put("size", bytes.size)
                    put("sha256", sha256Hex(bytes))
                    put("accessPolicy", entry.accessPolicy)
                    put("encryption", entry.encryption)
                    entry.expiresAt?.let { put("expiresAt", it) }
                    if (entry.panelEditable) put("panelEditable", true)
                }
            )

            call.response.header("X-Vault-Version", entry.version.toString())
            call.respond(HttpStatusCode.OK, mapOf(
                "key" to key,
                "version" to entry.version.toString(),
                "access_policy" to entry.accessPolicy,
                "encryption" to entry.encryption,
                "expires_at" to (entry.expiresAt ?: "")
            ))
        }

        delete("/{key}") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]
                ?: return@delete call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing key"))
            val before = vaultFileStore.meta(cid, key)
            // An alias is removed as an alias: here its tokens would go and the name stay.
            if (before == null && vaultFileStore.alias(cid, key) != null) return@delete call.respond(HttpStatusCode.Conflict, mapOf(
                "error" to "name_is_alias", "message" to "'$key' is an alias, not a file: remove it under vault-aliases."))
            // Its aliases go with it (VaultFileStore.delete): one left behind would answer,
            // silently, with whatever is uploaded under this name later.
            val orphaned = vaultFileStore.delete(cid, key)
            // Its tokens go with it: a file uploaded under the same name later is
            // another file, and the devices of this one must not open it. The same
            // holds for a token issued for an alias of it: the alias would answer
            // with that later file.
            val revoked = tokenStore.revokeForFile(cid, key)
            val aliasRevoked = orphaned.sumOf { tokenStore.revokeForFile(cid, it) }
            if (before != null || revoked > 0 || aliasRevoked > 0) audit?.record("vault_file_deleted",
                "Vault file $key" + (before?.let { " (v${it.version})" } ?: "") + " deleted" + (if (revoked > 0) "; $revoked token(s) revoked" else "") +
                    (if (orphaned.isNotEmpty()) "; alias(es) ${orphaned.joinToString()} removed with it" +
                        (if (aliasRevoked > 0) ", $aliasRevoked token(s) of theirs revoked" else "") else ""), cid, key)
            call.respond(HttpStatusCode.OK, mapOf("deleted" to key, "status" to "ok"))
        }

        /**
         * The file's content as text, for the dashboard's editor. Only for a
         * file an administrator switched on (`panel_editable`), only UTF-8, and
         * only up to [VAULT_EDITOR_MAX_BYTES]: everything else can be uploaded
         * and replaced but is never read back. Each read is audited.
         *
         * A save is the upload route with `?ifVersion=<the version read here>`.
         */
        get("/{key}/content") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]
                ?: return@get call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing key"))
            val meta = vaultFileStore.meta(cid, key)
                ?: return@get call.respond(HttpStatusCode.NotFound, mapOf("error" to "vault_file_not_found"))
            if (!meta.panelEditable) return@get call.respond(HttpStatusCode.Forbidden, mapOf(
                "error" to "not_editable", "message" to "This file is not open to the dashboard. Switch \"editable in the dashboard\" on for it first."))
            // Checked on the stored length first: a large file is not decrypted to be refused.
            val stored = vaultFileStore.contentSize(cid, key) ?: 0
            if (stored > VAULT_EDITOR_MAX_BYTES) return@get call.respond(HttpStatusCode.PayloadTooLarge, mapOf(
                "error" to "too_large_to_edit", "message" to "The editor opens files up to ${VAULT_EDITOR_MAX_BYTES / 1024} KiB; this one is $stored bytes."))
            val entry = vaultFileStore.get(cid, key)
                ?: return@get call.respond(HttpStatusCode.NotFound, mapOf("error" to "vault_file_not_found"))
            if (entry.content.size > VAULT_EDITOR_MAX_BYTES) return@get call.respond(HttpStatusCode.PayloadTooLarge, mapOf(
                "error" to "too_large_to_edit", "message" to "The editor opens files up to ${VAULT_EDITOR_MAX_BYTES / 1024} KiB; this one is ${entry.content.size} bytes."))
            val text = strictUtf8(entry.content) ?: return@get call.respond(HttpStatusCode.UnsupportedMediaType, mapOf(
                "error" to "not_text", "message" to "This file is not UTF-8 text."))
            audit?.record("vault_file_viewed", "Vault file $key (v${entry.version}) opened in the dashboard", cid, key,
                detail = buildJsonObject { put("version", entry.version); put("size", entry.content.size) })
            call.response.header(HttpHeaders.CacheControl, "no-store")
            call.respond(HttpStatusCode.OK, buildJsonObject {
                put("key", key); put("version", entry.version); put("text", text)
                put("access_policy", entry.accessPolicy); put("encryption", entry.encryption)
            })
        }

        /** Change access_policy and encryption without changing content. */
        put("/{key}/policy") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]
                ?: return@put call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing key"))
            val body = call.receive<JsonObject>()
            val policy = body["access_policy"]?.jsonPrimitive?.content
                ?: return@put call.respond(HttpStatusCode.BadRequest,
                    mapOf("error" to "access_policy field required"))
            val encryption = body["encryption"]?.jsonPrimitive?.content
                ?: return@put call.respond(HttpStatusCode.BadRequest,
                    mapOf("error" to "encryption field required"))

            // The caller's mistake: 400, never the 500 of a failed require (ZAP 2026-11-18).
            if (policy !in VALID_POLICIES) return@put call.respond(HttpStatusCode.BadRequest,
                mapOf("error" to "invalid_access_policy", "message" to "access_policy must be one of ${VALID_POLICIES.joinToString()}"))
            if (encryption !in VALID_ENCRYPTIONS) return@put call.respond(HttpStatusCode.BadRequest,
                mapOf("error" to "invalid_encryption", "message" to "encryption must be one of ${VALID_ENCRYPTIONS.joinToString()}"))
            // `expires_at`: absent keeps the file's own; "" or null clears it; a date sets it.
            val expiryField = body["expires_at"]
            val expiresAt = try {
                if (expiryField == null) null
                else ExpirySetting(VaultExpiry.parse((expiryField as? JsonPrimitive)?.takeIf { it !is kotlinx.serialization.json.JsonNull }?.content))
            } catch (e: VaultExpiry.Invalid) {
                return@put call.respond(HttpStatusCode.BadRequest, mapOf("error" to (e.message ?: "invalid expires_at")))
            }

            // What administrators see of the file, and whether the dashboard may open it:
            // each one absent keeps the file's own; an empty label / description clears it.
            val info = try { VaultFileInfo.read(body) } catch (e: IllegalArgumentException) {
                return@put call.respond(HttpStatusCode.BadRequest, mapOf("error" to "invalid_file_info", "message" to (e.message ?: "invalid")))
            }

            val before = vaultFileStore.meta(cid, key)
            val ok = vaultFileStore.updatePolicy(cid, key, policy, encryption)
            if (!ok) return@put call.respond(HttpStatusCode.NotFound, mapOf("error" to "File not found"))
            if (expiresAt != null) vaultFileStore.setExpiry(cid, key, expiresAt.value)
            if (info.any) vaultFileStore.setInfo(cid, key, info.label, info.description, info.panelEditable)
            val expiryNote = expiresAt?.let { ", valid until ${it.value?.take(10) ?: "(no expiry)"}" } ?: ""
            audit?.record(
                "vault_policy_changed",
                "Vault file $key: access ${before?.accessPolicy ?: "?"} → $policy, encryption ${before?.encryption ?: "?"} → $encryption$expiryNote" +
                    info.note(before),
                cid, key,
                detail = buildJsonObject {
                    put("accessPolicy", policy); put("encryption", encryption)
                    before?.let { put("previousAccessPolicy", it.accessPolicy); put("previousEncryption", it.encryption) }
                    expiresAt?.let { put("expiresAt", it.value ?: ""); put("previousExpiresAt", before?.expiresAt ?: "") }
                    info.label?.let { put("label", it) }
                    info.description?.let { put("description", it) }
                    info.panelEditable?.let { put("panelEditable", it); put("previousPanelEditable", before?.panelEditable ?: false) }
                }
            )
            call.respond(HttpStatusCode.OK, mapOf("updated" to "true", "expires_at" to (if (expiresAt != null) expiresAt.value ?: "" else before?.expiresAt ?: "")))
        }

        // ── Stored versions ─────────────────────────────────────────

        /** The versions of the file that are still stored (the newest 20, within 32 MiB), newest first, without content. */
        get("/{key}/versions") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]!!
            val meta = vaultFileStore.meta(cid, key)
                ?: return@get call.respond(HttpStatusCode.NotFound, mapOf("error" to "vault_file_not_found"))
            call.respond(buildJsonArray {
                for (v in vaultFileStore.versions(cid, key)) add(buildJsonObject {
                    put("version", v.version); put("size", v.size)
                    put("access_policy", v.accessPolicy); put("encryption", v.encryption)
                    v.sha256?.let { put("sha256", it) }
                    v.restoredFrom?.let { put("restored_from", it) }
                    put("created_at", v.createdAt)
                    put("current", v.version == meta.version)
                })
            })
        }

        /** An earlier version's content as text: the same rules as `GET /{key}/content`, and audited like it. */
        get("/{key}/versions/{version}/content") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]!!
            val version = call.pathParameters["version"]?.toIntOrNull()
                ?: return@get call.respond(HttpStatusCode.BadRequest, mapOf("error" to "invalid_version"))
            val meta = vaultFileStore.meta(cid, key)
                ?: return@get call.respond(HttpStatusCode.NotFound, mapOf("error" to "vault_file_not_found"))
            if (!meta.panelEditable) return@get call.respond(HttpStatusCode.Forbidden, mapOf(
                "error" to "not_editable", "message" to "This file is not open to the dashboard. Switch \"editable in the dashboard\" on for it first."))
            val storedSize = vaultFileStore.versions(cid, key).firstOrNull { it.version == version }?.size ?: 0
            if (storedSize > VAULT_EDITOR_MAX_BYTES) return@get call.respond(HttpStatusCode.PayloadTooLarge, mapOf(
                "error" to "too_large_to_edit", "message" to "The editor opens files up to ${VAULT_EDITOR_MAX_BYTES / 1024} KiB; this version is $storedSize bytes."))
            val content = try { vaultFileStore.versionContent(cid, key, version) } catch (e: com.example.pinvault.server.service.VaultKeyMismatchException) {
                return@get call.respond(HttpStatusCode.Conflict, mapOf("error" to "version_unreadable", "message" to (e.message ?: "unreadable")))
            } ?: return@get call.respond(HttpStatusCode.NotFound, mapOf(
                "error" to "vault_version_not_found", "message" to "Version $version of '$key' is not stored (any more)."))
            if (content.size > VAULT_EDITOR_MAX_BYTES) return@get call.respond(HttpStatusCode.PayloadTooLarge, mapOf(
                "error" to "too_large_to_edit", "message" to "The editor opens files up to ${VAULT_EDITOR_MAX_BYTES / 1024} KiB; this version is ${content.size} bytes."))
            val text = strictUtf8(content) ?: return@get call.respond(HttpStatusCode.UnsupportedMediaType, mapOf(
                "error" to "not_text", "message" to "This version is not UTF-8 text."))
            audit?.record("vault_file_viewed", "Vault file $key: earlier version v$version opened in the dashboard", cid, key,
                detail = buildJsonObject { put("version", version); put("size", content.size) })
            call.response.header(HttpHeaders.CacheControl, "no-store")
            call.respond(HttpStatusCode.OK, buildJsonObject { put("key", key); put("version", version); put("text", text) })
        }

        /**
         * Go back to an earlier version: its content becomes the file's NEXT
         * version (devices refuse a lower one), under the access policy,
         * encryption and expiry the file has now. Works for any file, text or
         * not, and never shows the content. `?ifVersion=` as on upload.
         */
        post("/{key}/versions/{version}/restore") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]!!
            val version = call.pathParameters["version"]?.toIntOrNull()
                ?: return@post call.respond(HttpStatusCode.BadRequest, mapOf("error" to "invalid_version"))
            val ifVersion = call.request.queryExact("ifVersion")?.let {
                it.toIntOrNull()?.takeIf { v -> v > 0 }
                    ?: return@post call.respond(HttpStatusCode.BadRequest, mapOf("error" to "invalid_if_version", "message" to "ifVersion must be the file's version"))
            }
            val before = vaultFileStore.meta(cid, key)
                ?: return@post call.respond(HttpStatusCode.NotFound, mapOf("error" to "vault_file_not_found"))
            if (version == before.version) return@post call.respond(HttpStatusCode.BadRequest, mapOf(
                "error" to "already_current", "message" to "v$version is the file's current version."))
            val source = vaultFileStore.versions(cid, key).firstOrNull { it.version == version }
            val restored = try {
                vaultFileStore.restore(cid, key, version, expectedVersion = ifVersion)
            } catch (e: VaultVersionConflict) {
                return@post call.respond(HttpStatusCode.Conflict, mapOf(
                    "error" to "version_conflict", "currentVersion" to e.current.toString(),
                    "message" to "File '$key' is at v${e.current} now, not v${e.expected}: it was saved in between."))
            } catch (e: com.example.pinvault.server.service.VaultKeyMismatchException) {
                return@post call.respond(HttpStatusCode.Conflict, mapOf("error" to "version_unreadable", "message" to (e.message ?: "unreadable")))
            } ?: return@post call.respond(HttpStatusCode.NotFound, mapOf(
                "error" to "vault_version_not_found", "message" to "Version $version of '$key' is not stored (any more)."))
            val row = vaultFileStore.versions(cid, key).firstOrNull { it.version == restored }
            audit?.record("vault_file_restored",
                "Vault file $key: content of v$version brought back as v$restored (was v${before.version}); ${row?.size ?: 0} bytes, ${before.accessPolicy}, ${before.encryption}" +
                    (source?.takeIf { it.accessPolicy != before.accessPolicy || it.encryption != before.encryption }
                        ?.let { " (v$version was stored under ${it.accessPolicy}, ${it.encryption})" } ?: ""),
                cid, key, detail = buildJsonObject {
                    put("version", restored); put("restoredFrom", version); put("previousVersion", before.version)
                    row?.sha256?.let { put("sha256", it) }
                })
            call.respond(HttpStatusCode.OK, mapOf("key" to key, "version" to restored.toString(), "restored_from" to version.toString()))
        }

        // ── Token management ────────────────────────────────────────

        get("/{key}/tokens") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]
                ?: return@get call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing key"))
            call.respond(tokenStore.listForFile(cid, key))
        }

        post("/{key}/tokens") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]
                ?: return@post call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing key"))
            val body = call.receive<JsonObject>()
            val deviceId = body["deviceId"]?.jsonPrimitive?.contentOrNull
                ?: return@post call.respond(HttpStatusCode.BadRequest,
                    mapOf("error" to "deviceId field required"))

            // Stored, matched against X-Device-Id and printed in the dashboard.
            if (!isValidIdentifier(deviceId)) {
                return@post call.respond(HttpStatusCode.BadRequest, mapOf(
                    "error" to "invalid_device_id", "message" to "Letters, digits, '.', '_', ':' and '-' only, at most 64."))
            }

            // A token for a file that does not exist would open whatever is
            // uploaded under that name later, unseen by whoever uploads it.
            // An alias takes tokens of its own: they open whichever file it answers with.
            if (vaultFileStore.meta(cid, key) == null && vaultFileStore.alias(cid, key) == null) {
                return@post call.respond(HttpStatusCode.NotFound, mapOf(
                    "error" to "vault_file_not_found", "message" to "Upload the file before issuing tokens for it."))
            }

            val generated = tokenService.generate(cid, key, deviceId)
            audit?.record("vault_token_issued", "Vault token issued to device $deviceId for file $key (replaces any earlier one)",
                cid, key, detail = buildJsonObject { put("deviceId", deviceId); put("tokenId", generated.id) })
            // The token exists in plain text only in this answer.
            call.response.header(HttpHeaders.CacheControl, "no-store")
            call.respond(HttpStatusCode.OK, mapOf(
                "id" to generated.id.toString(),
                "token" to generated.plaintext,     // plaintext shown once
                "deviceId" to generated.deviceId,
                "createdAt" to generated.createdAt
            ))
        }

        delete("/tokens/{tokenId}") {
            val id = call.pathParameters["tokenId"]?.toLongOrNull()
                ?: return@delete call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Invalid tokenId"))
            val cid = call.pathParameters["configApiId"]!!
            // The id is global: a token of another Config API is not this route's to revoke.
            val token = tokenStore.info(id)?.takeIf { it.configApiId == cid }
                ?: return@delete call.respond(HttpStatusCode.NotFound, mapOf("error" to "Token not found"))
            if (tokenStore.revoke(id)) {
                audit?.record("vault_token_revoked", "Vault token of device ${token.deviceId} for file ${token.vaultKey} revoked",
                    cid, token.vaultKey, detail = buildJsonObject { put("deviceId", token.deviceId); put("tokenId", id) })
                call.respond(HttpStatusCode.OK, mapOf("revoked" to "true"))
            } else call.respond(HttpStatusCode.NotFound, mapOf("error" to "Token not found"))
        }

        // ── Distribution history + stats (scoped) ───────────────────


        get("/distributions") {
            val cid = call.pathParameters["configApiId"]!!
            call.respond(distStore.getAll(cid))
        }

        get("/distributions/{key}") {
            val cid = call.pathParameters["configApiId"]!!
            val key = call.pathParameters["key"]
                ?: return@get call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing key"))
            call.respond(distStore.getByKey(cid, key))
        }

        get("/distributions/device/{deviceId}") {
            val cid = call.pathParameters["configApiId"]!!
            val deviceId = call.pathParameters["deviceId"]
                ?: return@get call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing deviceId"))
            call.respond(distStore.getByDevice(cid, deviceId))
        }

        get("/stats") {
            val cid = call.pathParameters["configApiId"]!!
            call.respond(distStore.getStats(cid))
        }

        // ── E2E device keys ─────────────────────────────────────────

        /**
         * Forget a device's E2E key in this scope (or with `?purpose=user_auth`
         * its user-auth key), so its next registration counts as the first: a
         * device that lost its key and has no token to prove itself with, or a
         * slot someone else took first.
         */
        /**
         * The user-auth keys of this scope with what Android Key Attestation
         * said about each (`attestation`: null = not checked).
         */
        if (publicKeyStore != null) get("/devices/user-auth-keys") {
            val cid = call.pathParameters["configApiId"]!!
            call.respond(publicKeyStore.userAuthKeys().listForConfigApi(cid))
        }

        /**
         * One device's two keys (`e2e`, `userAuth`; null = none registered),
         * each with its `algorithm` — the MGF1 hash its files are wrapped with
         * (Android `RSA-OAEP-SHA256`, iOS `RSA-OAEP-SHA256-MGF1-SHA256`).
         */
        if (publicKeyStore != null) get("/devices/{deviceId}/keys") {
            val cid = call.pathParameters["configApiId"]!!
            val deviceId = call.pathParameters["deviceId"]!!
            val e2e = publicKeyStore.get(deviceId, cid)
            val userAuth = publicKeyStore.userAuthKeys().get(deviceId, cid)
            val json = Json { encodeDefaults = true }
            call.respondText(buildJsonObject {
                put("deviceId", deviceId)
                put("e2e", e2e?.let { json.encodeToJsonElement(com.example.pinvault.server.store.DevicePublicKey.serializer(), it) } ?: JsonNull)
                put("userAuth", userAuth?.let { json.encodeToJsonElement(com.example.pinvault.server.store.DevicePublicKey.serializer(), it) } ?: JsonNull)
            }.toString(), ContentType.Application.Json)
        }

        if (publicKeyStore != null) delete("/devices/{deviceId}/public-key") {
            val cid = call.pathParameters["configApiId"]!!
            val deviceId = call.pathParameters["deviceId"]
                ?: return@delete call.respond(HttpStatusCode.BadRequest, mapOf("error" to "Missing deviceId"))
            // `?purpose=user_auth`: the device's user-auth key instead of its E2E key.
            val purpose = call.request.queryExact("purpose") ?: "e2e"
            if (purpose != "e2e" && purpose != "user_auth") {
                return@delete call.respond(HttpStatusCode.BadRequest, mapOf(
                    "error" to "unsupported_purpose",
                    "message" to "purpose must be \"e2e\" or \"user_auth\"."))
            }
            val userAuth = purpose == "user_auth"
            val removed = (if (userAuth) publicKeyStore.userAuthKeys() else publicKeyStore).delete(deviceId, cid)
            if (removed) {
                audit?.record("device_key_reset", "${if (userAuth) "User-auth key" else "E2E key"} of device $deviceId removed by an administrator",
                    cid, deviceId, detail = if (userAuth) buildJsonObject { put("purpose", "user_auth") } else null)
            }
            call.respond(if (removed) HttpStatusCode.OK else HttpStatusCode.NotFound,
                mapOf("removed" to removed.toString(), "deviceId" to deviceId))
        }
    }

    /**
     * Aliases: a second name a file is served under. The app asks for the
     * alias; which file answers is decided here and can be changed without an
     * app update. An alias has no content, policy or encryption of its own —
     * the file's apply — and a version of its own that only rises.
     *
     *   GET    /api/v1/config-apis/{id}/vault-aliases          — list
     *   PUT    /api/v1/config-apis/{id}/vault-aliases/{alias}  — make, or point at another file (`{"target": "<key>"}`)
     *   DELETE /api/v1/config-apis/{id}/vault-aliases/{alias}  — remove (its tokens are revoked)
     *
     * Both writes wait for a second admin when approvals are on (`vault_alias`).
     */
    route("/api/v1/config-apis/{configApiId}/vault-aliases") {
        get {
            val cid = call.pathParameters["configApiId"]!!
            val aliases = vaultFileStore.aliases(cid)
            // Metadata of the files they answer with; no content is loaded for a listing.
            val files = aliases.map { it.targetKey }.distinct().mapNotNull { key -> vaultFileStore.meta(cid, key)?.let { key to it } }.toMap()
            call.respond(buildJsonArray {
                for (alias in aliases) add(buildJsonObject {
                    put("alias", alias.alias); put("target", alias.targetKey); put("version", alias.version)
                    put("updated_at", alias.updatedAt)
                    // False: the file was deleted; devices asking for the alias get nothing.
                    put("target_exists", alias.targetKey in files)
                    files[alias.targetKey]?.let { put("target_version", it.version); put("access_policy", it.accessPolicy); put("encryption", it.encryption) }
                })
            })
        }

        put("/{alias}") {
            val cid = call.pathParameters["configApiId"]!!
            val name = call.pathParameters["alias"]!!
            val target = (call.receive<JsonObject>()["target"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            vaultAliasError(name, target)?.let {
                return@put call.respond(HttpStatusCode.BadRequest, mapOf("error" to "invalid_alias", "message" to it))
            }
            val before = vaultFileStore.alias(cid, name)
            val alias = try {
                vaultFileStore.setAlias(cid, name, target!!)
            } catch (e: VaultNameTaken) {
                return@put call.respond(HttpStatusCode.Conflict, mapOf(
                    "error" to "name_is_file", "message" to "'$name' is a vault file in this Config API. An alias needs a name of its own."))
            } catch (e: VaultAliasTargetMissing) {
                return@put call.respond(HttpStatusCode.NotFound, mapOf(
                    "error" to "vault_file_not_found", "message" to "There is no vault file '$target' here. An alias points at a file, never at another alias."))
            }
            if (before?.targetKey != alias.targetKey) audit?.record(
                "vault_alias_set",
                if (before == null) "Vault alias $name made: answers with file ${alias.targetKey} (v${alias.version})"
                else "Vault alias $name: ${before.targetKey} → ${alias.targetKey} (v${before.version} → v${alias.version})",
                cid, name,
                detail = buildJsonObject {
                    put("target", alias.targetKey); put("version", alias.version)
                    before?.let { put("previousTarget", it.targetKey); put("previousVersion", it.version) }
                })
            call.respond(HttpStatusCode.OK, buildJsonObject {
                put("alias", alias.alias); put("target", alias.targetKey); put("version", alias.version)
            })
        }

        delete("/{alias}") {
            val cid = call.pathParameters["configApiId"]!!
            val name = call.pathParameters["alias"]!!
            val before = vaultFileStore.alias(cid, name)
                ?: return@delete call.respond(HttpStatusCode.NotFound, mapOf("error" to "vault_alias_not_found"))
            vaultFileStore.deleteAlias(cid, name)
            // Tokens issued for the alias go with it: the name may become something else later.
            val revoked = tokenStore.revokeForFile(cid, name)
            audit?.record("vault_alias_deleted",
                "Vault alias $name (answered with ${before.targetKey}) removed" + if (revoked > 0) "; $revoked token(s) revoked" else "", cid, name,
                detail = buildJsonObject { put("target", before.targetKey); put("version", before.version) })
            call.respond(HttpStatusCode.OK, mapOf("deleted" to name, "status" to "ok"))
        }
    }
}

/** The largest file the dashboard's editor opens (`GET …/vault/{key}/content`). */
internal const val VAULT_EDITOR_MAX_BYTES = 256 * 1024

/** [bytes] as text when they are well-formed UTF-8 without NUL, else null: never a lossy decode that a save would write back. */
internal fun strictUtf8(bytes: ByteArray): String? = try {
    Charsets.UTF_8.newDecoder()
        .onMalformedInput(java.nio.charset.CodingErrorAction.REPORT)
        .onUnmappableCharacter(java.nio.charset.CodingErrorAction.REPORT)
        .decode(java.nio.ByteBuffer.wrap(bytes)).toString().takeIf { '\u0000' !in it }
} catch (e: java.nio.charset.CharacterCodingException) { null }

/** Why an alias [name] pointing at [target] must be refused, or null. Names follow the rules of file keys. */
internal fun vaultAliasError(name: String, target: String?): String? = when {
    vaultUploadError(name, null, null) != null -> "An alias name: letters, digits, '.', '_' and '-', at most 64, and not a reserved word."
    target == null -> "target: the key of the file the alias answers with"
    vaultUploadError(target, null, null) != null -> "target: a vault file key"
    target == name -> "An alias cannot point at itself."
    else -> null
}

/**
 * The optional `label`, `description` and `panel_editable` of a policy
 * request: what administrators see of a file, and whether the dashboard may
 * open it. Absent = keep; an empty label / description clears it.
 */
internal class VaultFileInfo(val label: String?, val description: String?, val panelEditable: Boolean?) {
    val any: Boolean get() = label != null || description != null || panelEditable != null

    /** What changed, for the audit entry and the approval card ("" when nothing did). */
    fun note(before: VaultFileSummary?): String = buildString {
        if (label != null && label != (before?.label ?: "")) append(if (label.isEmpty()) ", label removed" else ", label \"$label\"")
        if (description != null && description != (before?.description ?: "")) append(if (description.isEmpty()) ", description removed" else ", description changed")
        if (panelEditable != null && panelEditable != (before?.panelEditable ?: false)) {
            append(if (panelEditable) ", content OPENED to the dashboard ($OPEN_MEANS)" else ", content closed to the dashboard")
        }
    }

    /**
     * The same for the approval card, as the END state: whatever the request
     * sets, said in full. A card that printed only the difference to the file
     * as it was when requested said nothing for a file already open — and went
     * on to open it again after it had been closed in between.
     */
    fun endState(): String = buildString {
        if (label != null) append(if (label.isEmpty()) ", no label" else ", label \"$label\"")
        if (description != null) append(if (description.isEmpty()) ", no description" else ", description set")
        if (panelEditable != null) append(if (panelEditable) ", content OPEN to the dashboard ($OPEN_MEANS)" else ", content closed to the dashboard")
    }

    companion object {
        private val INVISIBLE = setOf(Character.FORMAT.toInt(), Character.LINE_SEPARATOR.toInt(), Character.PARAGRAPH_SEPARATOR.toInt())
        const val OPEN_MEANS = "administrators can read and edit it, and read its stored versions"
        const val MAX_LABEL = 80
        const val MAX_DESCRIPTION = 500

        /** @throws IllegalArgumentException with the caller's mistake */
        fun read(body: JsonObject): VaultFileInfo {
            fun text(field: String, max: Int): String? {
                val element = body[field] ?: return null
                if (element is JsonNull) return ""
                val value = (element as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()
                    ?: throw IllegalArgumentException("$field must be text")
                require(value.length <= max) { "$field: at most $max characters" }
                // Also the invisible ones (U+202E and its kind): they would reorder the text of an approval card.
                require(value.none { it.isISOControl() || Character.getType(it) in INVISIBLE }) { "$field: one line, no control or invisible formatting characters" }
                return value
            }
            val editable = body["panel_editable"]?.let {
                (it as? JsonPrimitive)?.takeIf { p -> !p.isString }?.booleanOrNull ?: throw IllegalArgumentException("panel_editable must be true or false")
            }
            return VaultFileInfo(text("label", MAX_LABEL), text("description", MAX_DESCRIPTION), editable)
        }
    }
}
