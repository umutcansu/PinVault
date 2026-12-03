package com.example.pinvault.server.route

import com.example.pinvault.server.plugin.ApprovedReplayKey
import com.example.pinvault.server.plugin.receiveLimitedBytes
import com.example.pinvault.server.service.SettingsTransfer
import com.example.pinvault.server.service.queryExact
import com.example.pinvault.server.store.StaleConfigException
import io.ktor.http.ContentDisposition
import io.ktor.http.ContentType
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.ApplicationCall
import io.ktor.server.response.header
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Settings export and import (management listener, admin key) — see
 * [SettingsTransfer] for what the file holds and what an import does.
 *
 * - `GET /api/v1/settings/export`: the file, as a download. Audited
 *   (`settings_exported`, who and when).
 * - `POST /api/v1/settings/import/preview` (body: the file): what an import
 *   would change here now. Writes nothing (`GateCoverageTest` lists it).
 * - `POST /api/v1/settings/import` (body: the file): writes it. Waits for a
 *   second admin with approvals on (operation `settings_import`); the card is
 *   the preview, and is stale once anything it lists moved.
 *
 * `?liveCheckOverride=<reason>` is read as on a pin write.
 */
fun Route.settingsTransferRoutes(
    transfer: SettingsTransfer,
    /** `ADMIN_UPLOAD_MAX_BYTES`: the cap the approval gate stores the body under (not the 64 KB device cap). */
    maxBodyBytes: Long = 1L shl 20
) {
    get("/api/v1/settings/export") {
        val now = Instant.now()
        val file = transfer.export(now)
        val name = "pinvault-settings-" + DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneOffset.UTC).format(now) + ".json"
        call.response.header(HttpHeaders.ContentDisposition,
            ContentDisposition.Attachment.withParameter(ContentDisposition.Parameters.FileName, name).toString())
        call.response.header(HttpHeaders.CacheControl, "no-store")
        call.respondText(PRETTY.encodeToString(JsonObject.serializer(), file), ContentType.Application.Json)
    }

    post("/api/v1/settings/import/preview") {
        val body = call.receiveLimitedBytes(maxBodyBytes) ?: return@post
        val plan = call.planOrAnswer(transfer, body) ?: return@post
        call.respondText(plan.toJson().toString(), ContentType.Application.Json)
    }

    post("/api/v1/settings/import") {
        val body = call.receiveLimitedBytes(maxBodyBytes) ?: return@post
        val plan = call.planOrAnswer(transfer, body) ?: return@post
        try {
            val result = transfer.apply(plan, approvedReplay = call.attributes.contains(ApprovedReplayKey))
            call.respondText(result.toString(), ContentType.Application.Json)
        } catch (e: SettingsTransfer.Refused) {
            call.respondText(e.body().toString(), ContentType.Application.Json, e.status)
        } catch (e: StaleConfigException) {
            call.respondText(buildJsonObject {
                put("error", "stale_config")
                put("message", "The pins of ${e.configApiId} changed while the import was being prepared; nothing was written. Preview the file again.")
            }.toString(), ContentType.Application.Json, HttpStatusCode.Conflict)
        }
    }
}

private val PRETTY = Json { prettyPrint = true }

/** [SettingsTransfer.plan] off the event loop (the live check probes hosts); a bad file is answered 400 and gives null. */
private suspend fun ApplicationCall.planOrAnswer(transfer: SettingsTransfer, body: ByteArray): SettingsTransfer.Plan? = try {
    val override = request.queryExact("liveCheckOverride")
    withContext(Dispatchers.IO) { transfer.plan(body, override) }
} catch (e: SettingsTransfer.BadFile) {
    respondText(e.body().toString(), ContentType.Application.Json, HttpStatusCode.BadRequest)
    null
}
