package com.example.pinvault.server.route

import com.example.pinvault.server.model.PinConfig
import com.example.pinvault.server.plugin.receiveLimitedBytes
import com.example.pinvault.server.service.AuditLog
import com.example.pinvault.server.service.ChainScanner
import com.example.pinvault.server.service.queryExact
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.call
import io.ktor.server.response.header
import io.ktor.server.response.respond
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put

/** The last chain scan, and whether a scanned scope's pins changed since. */
@Serializable
data class ChainScanAnswer(val scanned: Boolean, val stale: Boolean = false, val result: ChainScanner.Result? = null)

/**
 * `POST /api/v1/pins/chain-scan` — check every pinned host now
 * ([ChainScanner]); `?configApiId=` limits it to one Config API. Body
 * (optional): `{"bootstrapUrl": "https://config.example.com"}`, the address
 * apps reach the Config API at, to check its own (compiled-in) pins too.
 * `GET` answers the last scan (`scanned: false` before the first; `stale`
 * when pins changed since).
 *
 * Stores nothing: in the admin audit's read-only list (no signature cache
 * drop, no generic row), recorded once as `pins_chain_scan` with counts only
 * and not sent to the webhook. Management listener only.
 */
fun Route.chainScanRoutes(
    scanner: ChainScanner,
    configs: () -> Map<String, PinConfig>,
    bootstrapPins: () -> List<String>,
    audit: AuditLog?
) {
    post(CHAIN_SCAN_PATH) {
        val only = call.request.queryExact("configApiId")?.takeIf { it.isNotBlank() }
        val body = call.receiveLimitedBytes(16 * 1024) ?: return@post
        val invalidBody = mapOf("error" to "Body must be {\"bootstrapUrl\": \"https://…\"} or empty", "reason" to "invalid_body")
        val bootstrapUrl = if (body.isEmpty()) null else try {
            val json = Json.parseToJsonElement(body.decodeToString()) as? JsonObject
                ?: return@post call.respond(HttpStatusCode.BadRequest, invalidBody)
            json["bootstrapUrl"]?.let { value ->
                (value as? JsonPrimitive)?.takeIf { it.isString && it.content.isNotBlank() }?.content
                    ?: return@post call.respond(HttpStatusCode.BadRequest, mapOf("error" to "bootstrapUrl must be an https:// URL", "reason" to "invalid_field"))
            }
        } catch (e: Exception) {
            return@post call.respond(HttpStatusCode.BadRequest, invalidBody)
        }
        if (bootstrapUrl != null && !bootstrapUrl.startsWith("https://", ignoreCase = true)) {
            return@post call.respond(HttpStatusCode.BadRequest, mapOf("error" to "bootstrapUrl must be an https:// URL", "reason" to "invalid_field"))
        }
        val all = configs()
        val selected = if (only == null) all else all.filterKeys { it == only }
        if (only != null && selected.isEmpty()) {
            return@post call.respond(HttpStatusCode.NotFound, mapOf("error" to "No pins in Config API '$only'", "reason" to "unknown_config_api"))
        }
        val result = try {
            withContext(Dispatchers.IO) { scanner.scan(selected, bootstrapUrl, bootstrapPins(), only) }
        } catch (e: ChainScanner.Busy) {
            call.response.header(HttpHeaders.RetryAfter, e.retryAfterSeconds.toString())
            val status = if (e.reason == "scan_running") HttpStatusCode.Conflict else HttpStatusCode.TooManyRequests
            return@post call.respond(status, mapOf("error" to e.reason, "reason" to e.reason))
        }
        val s = result.summary
        audit?.record(
            "pins_chain_scan",
            "Chain scan: ${s.hosts} hosts, ${s.matched} matching, ${s.notMatching} not matching, ${s.notChecked} not checked, " +
                "${s.p256Ca} with a public P-256 CA, ${s.issuerBackupP256} with such a CA's pin",
            configApiId = only ?: "",
            // Counts only: host names, resolved addresses and mapped targets stay in the answer.
            detail = buildJsonObject {
                put("hosts", s.hosts); put("matched", s.matched); put("notMatching", s.notMatching)
                put("notChecked", s.notChecked); put("p256Ca", s.p256Ca); put("issuerBackupP256", s.issuerBackupP256)
                put("complete", result.complete); put("bootstrap", bootstrapUrl != null)
            },
            notify = false
        )
        call.respond(result)
    }

    get(CHAIN_SCAN_PATH) {
        val last = scanner.lastFor(configs())
        call.respond(if (last == null) ChainScanAnswer(scanned = false) else ChainScanAnswer(true, last.second, last.first))
    }
}

const val CHAIN_SCAN_PATH = "/api/v1/pins/chain-scan"
