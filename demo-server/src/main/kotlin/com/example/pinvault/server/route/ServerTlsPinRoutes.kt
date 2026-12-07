package com.example.pinvault.server.route

import com.example.pinvault.server.plugin.DEFAULT_ADMIN_BODY_MAX_BYTES
import com.example.pinvault.server.service.AuditLog
import com.example.pinvault.server.service.CertChangePlanner
import com.example.pinvault.server.service.CertPlan
import com.example.pinvault.server.service.CertificateService
import io.ktor.http.ContentType
import io.ktor.server.response.respondText
import io.ktor.server.routing.Route
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.File

/**
 * The pins of the Config API's own TLS certificate — what apps carry as
 * bootstrap pins — and the keystore behind them (`certs/<certId>.jks`).
 *
 * Two lists, one file each: the certificate's own pins (`<certId>.pins`:
 * the served key first, then the stored backup) and the OFFLINE backups
 * (`<certId>.offline.pins`): keys kept off this server, whose pins apps carry
 * too, so a server whose disk was read — primary and stored backup gone
 * together — can switch to one of them without an app update. [pins] is
 * both, in that order: what apps compile in.
 */
class ServerTlsPins(
    private val certService: CertificateService,
    private val pinsFile: File,
    val certId: String,
    initial: List<String>
) {
    private val offlineFile = File(pinsFile.path.removeSuffix(".pins") + ".offline.pins")

    @Volatile
    private var own: List<String> = initial

    /** Pins of the offline backup keys, in the order they were added. */
    @Volatile
    var offline: List<String> = if (offlineFile.exists()) offlineFile.readLines().map { it.trim() }.filter { it.isNotEmpty() } else emptyList()
        private set

    /** Every bootstrap pin apps carry: the served key, the stored backup, then the offline backups. */
    val pins: List<String> get() = (own + offline).distinct()

    /** The certificate's own pins: the served key first, the stored backup second. */
    val ownPins: List<String> get() = own

    /** The certificate this server serves for the Config API, or null (pins fetched from a URL). */
    fun served(): java.security.cert.X509Certificate? = certService.servedCertificate(certId)

    /** Whether [served] can be renewed over its key: self-signed, and its key is one of the pins apps hold. */
    fun renewable(served: java.security.cert.X509Certificate): Boolean =
        certService.isSelfSigned(served) && certService.spkiSha256(served.publicKey) in pins

    /**
     * Installs [plan] (its keystores, when it has any) and publishes its pins.
     * [CertPlan.offlinePins] says which of them are offline backups; a plan
     * that does not say keeps the offline list as it is.
     */
    @Synchronized
    fun apply(plan: CertPlan) {
        if (plan.keystore != null) certService.install(certId, plan)
        val nextOffline = plan.offlinePins ?: offline
        val nextOwn = plan.pins.filter { it !in nextOffline }
        pinsFile.writeText(nextOwn.joinToString("\n"))
        if (nextOffline.isEmpty()) offlineFile.delete() else offlineFile.writeText(nextOffline.joinToString("\n"))
        own = nextOwn
        offline = nextOffline
    }
}

/**
 * `/api/v1/server-tls-pins…`: read the bootstrap pins, and change the
 * certificate behind them (regenerate, switch to the stored backup key,
 * upload, or take the pins a URL serves). (Moved out of Main.kt so the tests
 * can mount them.)
 *
 * Every change is made as a [CertPlan] first — see [certPlan]: with
 * two-person approval the approver is shown the plan's pins and exactly that
 * plan is applied; nothing is generated or fetched a second time.
 */
fun Route.serverTlsPinRoutes(
    state: ServerTlsPins,
    planner: CertChangePlanner,
    httpsPort: Int,
    audit: AuditLog? = null,
    maxUploadBytes: Long = DEFAULT_ADMIN_BODY_MAX_BYTES
) {
    fun answer(plan: CertPlan?, extra: JsonObject = buildJsonObject { }): String = buildJsonObject {
        put("primaryPin", state.ownPins.getOrNull(0) ?: "")
        put("backupPin", state.ownPins.getOrNull(1) ?: "")
        // Every pin apps must carry, and which of them are offline backups.
        put("pins", kotlinx.serialization.json.JsonArray(state.pins.map { JsonPrimitive(it) }))
        put("offlinePins", kotlinx.serialization.json.JsonArray(state.offline.map { JsonPrimitive(it) }))
        extra.forEach { (name, value) -> put(name, value) }
        // A new certificate is served only by a listener started after it was installed.
        if (plan?.keystore != null) put("restartRequired", true)
    }.toString()

    get("/api/v1/server-tls-pins") {
        // What the panel needs to offer "renew": the served certificate's end date
        // and whether this server can reissue it over the same key.
        val served = runCatching { state.served() }.getOrNull()
        call.respondText(
            answer(null, buildJsonObject {
                put("httpsPort", httpsPort); put("hostname", CertChangePlanner.BOOTSTRAP_HOST)
                served?.let {
                    put("validUntil", it.notAfter.toInstant().toString())
                    put("renewable", state.renewable(it))
                }
            }),
            ContentType.Application.Json
        )
    }

    fun Route.change(path: String, kind: CertChangePlanner.Kind, done: String, extra: (CertPlan) -> JsonObject = { buildJsonObject { } }) =
        post("/api/v1/server-tls-pins/$path") {
            val plan = call.certPlan(planner, kind, "", null, maxUploadBytes) ?: return@post
            val before = state.pins
            state.apply(plan)
            audit?.record(
                "bootstrap_pins_changed",
                "Config API TLS certificate ${plan.source}: bootstrap pins ${before.joinToString { it.take(12) + "…" }.ifEmpty { "(none)" }} → " +
                    plan.pins.joinToString { it.take(12) + "…" },
                detail = buildJsonObject { put("certificate", plan.publicJson()) }
            )
            call.respondText(
                answer(plan, JsonObject(mapOf(done to JsonPrimitive(true)) + extra(plan))),
                ContentType.Application.Json
            )
        }

    change("regenerate", CertChangePlanner.Kind.BOOTSTRAP_REGENERATE, "regenerated")

    // Yedek anahtara geçiş (config sunucusunun kendi sertifikası):
    // uygulamalar bu sertifikanın iki pin'ini başlangıç pini olarak
    // taşır, yedeğe geçmek uygulama güncellemesi istemez. Yeni asıl
    // pin eski yedek olur; yeni yedeğin pin'i sonraki sürüme gömülür.
    change("rotate-to-backup", CertChangePlanner.Kind.BOOTSTRAP_ROTATE, "rotated")

    // Aynı anahtarla yenileme: sertifikanın süresi uzar, pin'ler ve saklı
    // yedek olduğu gibi kalır. Kendinden imzalı sertifika her yıl dolarken
    // yedeği harcamadan (ve uygulama güncellemesi istemeden) güncel tutulur.
    change("renew", CertChangePlanner.Kind.BOOTSTRAP_RENEW, "renewed")

    change("upload", CertChangePlanner.Kind.BOOTSTRAP_UPLOAD, "uploaded")

    // Çevrimdışı yedekler: anahtarı sunucuda olmayan, pin'i uygulamalarda olan
    // yedekler. Pin eklemek/kaldırmak yalnızca listeyi değiştirir (anahtar
    // gelmez); "rotate-to-offline" kasadan getirilen anahtarla sertifikayı
    // yeniden üretir — sunucunun diski okunduğunda (asıl + saklı yedek birlikte
    // gittiğinde) uygulama güncellemesi olmadan çıkış yolu.
    change("offline-pins", CertChangePlanner.Kind.BOOTSTRAP_OFFLINE_ADD, "offlinePinAdded")
    change("offline-pins/remove", CertChangePlanner.Kind.BOOTSTRAP_OFFLINE_REMOVE, "offlinePinRemoved")
    change("rotate-to-offline", CertChangePlanner.Kind.BOOTSTRAP_ROTATE_OFFLINE, "rotatedToOffline")

    // Fetch sadece pin'leri alır, keystore oluşturmaz — pin'leri kaydeder.
    change("fetch-from-url", CertChangePlanner.Kind.BOOTSTRAP_FETCH, "fetched") { plan ->
        buildJsonObject {
            put("hostname", plan.fetchedFrom?.substringBefore(' ') ?: "")
            plan.publiclyTrusted?.let { put("publiclyTrusted", it) }
            plan.hostnameMatches?.let { put("hostnameMatches", it) }
            plan.keyWarnings?.takeIf { it.isNotEmpty() }?.let { list -> put("keyWarnings", JsonArray(list.map { JsonPrimitive(it) })) }
            plan.p256Cas?.takeIf { it.isNotEmpty() }?.let { list -> put("p256Cas", JsonArray(list.map { JsonPrimitive(it) })) }
        }
    }
}
