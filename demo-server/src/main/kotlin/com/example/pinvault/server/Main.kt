package com.example.pinvault.server

import com.example.pinvault.server.service.queryExact
import com.example.pinvault.server.plugin.installAdminBodyLimit
import com.example.pinvault.server.model.HostActionResponse
import com.example.pinvault.server.model.HostPin
import com.example.pinvault.server.model.PinConfigHistoryEntry
import com.example.pinvault.server.route.setupRoutes
import com.example.pinvault.server.route.pinSnapshotRoutes
import com.example.pinvault.server.route.setupCertificatesRoute
import com.example.pinvault.server.route.serverSettingsRoutes
import com.example.pinvault.server.route.settingsTransferRoutes
import com.example.pinvault.server.route.adminVaultRoutes
import com.example.pinvault.server.route.attestationAdminRoutes
import com.example.pinvault.server.route.attestationRoutes
import com.example.pinvault.server.route.certificateConfigRoutes
import com.example.pinvault.server.route.clientCertAdminRoutes
import com.example.pinvault.server.route.configApiAdminRoutes
import com.example.pinvault.server.route.chainScanRoutes
import com.example.pinvault.server.route.serverTlsPinRoutes
import com.example.pinvault.server.route.clientCertRenewalRoute
import com.example.pinvault.server.route.clientCertRevocationRoutes
import com.example.pinvault.server.route.signingAdminRoutes
import com.example.pinvault.server.route.enrollmentPolicyRoutes
import com.example.pinvault.server.route.governanceRoutes
import com.example.pinvault.server.route.applyPinConfigUpdate
import com.example.pinvault.server.route.respondNoSecondCertificate
import com.example.pinvault.server.plugin.adminName
import com.example.pinvault.server.plugin.genericErrors
import com.example.pinvault.server.plugin.http1Only
import com.example.pinvault.server.plugin.receiveLimitedText
import com.example.pinvault.server.route.string
import com.example.pinvault.server.route.hostRoutes
import com.example.pinvault.server.route.managementConfigRoutes
import com.example.pinvault.server.route.scopedVaultAdminRoutes
import com.example.pinvault.server.route.vaultRoutes
import com.example.pinvault.server.store.HostRecord
import com.example.pinvault.server.service.CertificateService
import com.example.pinvault.server.service.ConfigApiManager
import com.example.pinvault.server.service.ConfigSigningService
import com.example.pinvault.server.service.MockServerManager
import com.example.pinvault.server.store.ClientCertStore
import com.example.pinvault.server.store.ClientDeviceStore
import com.example.pinvault.server.store.EnrollmentTokenStore
import com.example.pinvault.server.store.ConnectionHistoryStore
import com.example.pinvault.server.store.DatabaseManager
import com.example.pinvault.server.store.HostStore
import com.example.pinvault.server.store.PinConfigHistoryStore
import com.example.pinvault.server.store.PinConfigStore
import io.ktor.http.*
import io.ktor.http.content.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.plugins.calllogging.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.plugins.origin
import io.ktor.server.plugins.statuspages.*
import io.ktor.server.request.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import io.ktor.server.http.content.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.io.FileInputStream
import java.security.KeyStore

fun main(args: Array<String>) {
    // Before anything loads the TLS classes: they read these once.
    com.example.pinvault.server.service.TlsHardening.apply()
    // `--preflight`: the start-up checks of this version against a copy of the
    // data, before an upgrade; nothing is listened on, the data is not touched.
    if ("--preflight" in args) {
        kotlin.system.exitProcess(com.example.pinvault.server.service.Preflight.run { startServer(preflight = true) })
    }
    // Settings saved from the dashboard (setup wizard) fill in what the
    // environment leaves empty. If they stop the server from starting, they
    // are set aside with the reason and the process exits: the next start
    // (Docker restarts it) runs without them and the dashboard shows why.
    //
    // Whether they do is decided here, before anything is opened or listened
    // on, by reading them with the start-up's own parsers (SavedSettingsCheck)
    // — not by what fails later. Any failure with saved settings present used
    // to set them aside, so a port in use, a busy database or a missing file
    // also took PIN_CHANGE_APPROVALS=2 and the live check with it.
    val settings = com.example.pinvault.server.service.ServerSettingsStore.forDbPath(System.getenv("DB_PATH") ?: "pinvault.db")
    val saved = settings.read().values
    // A saved value the catalog no longer accepts (a hand-edited file, a range
    // changed by an upgrade) is left out on its own, with a warning: the other
    // saved settings stay in force.
    com.example.pinvault.server.service.SavedSettingsCheck.dropped(saved).forEach {
        System.err.println("WARNING: server-settings.json — $it")
    }
    val problems = com.example.pinvault.server.service.SavedSettingsCheck.problems(saved)
    if (problems.isNotEmpty()) {
        val reason = problems.joinToString("; ")
        System.err.println("Settings saved from the dashboard stopped the server from starting: $reason")
        System.err.println("They are set aside (server-settings.json, \"rejected\"); the next start runs without them.")
        settings.reject(reason)
        kotlin.system.exitProcess(1)
    }
    com.example.pinvault.server.service.ServerEnv.overlay = settings.values()
    // The management listener is bound: this start came up, whatever failed before it.
    managementListening = { settings.startSucceeded() }
    try {
        startServer()
    } catch (e: Throwable) {
        e.printStackTrace()
        val reason = e.message ?: e.javaClass.simpleName
        System.err.println("The server did not start: $reason")
        if (com.example.pinvault.server.service.ServerEnv.overlay.isNotEmpty()) {
            // The saved settings passed every check made above, so this failure
            // is most likely not theirs (a port in use, a busy database): they
            // are kept. But not every start-up rule is modelled there, and a
            // saved value that stops every start would keep the server down
            // with no dashboard to undo it: after MAX_FAILED_STARTS failures
            // in a row they are set aside, as any failure used to do at once.
            val limit = com.example.pinvault.server.service.ServerSettingsStore.MAX_FAILED_STARTS
            val failed = settings.startFailed(reason)
            if (failed.setAside) {
                System.err.println("Failed start ${failed.attempt} of $limit in a row with settings saved from the dashboard in force: " +
                    "they are set aside (server-settings.json, \"rejected\"); the next start runs without them.")
            } else {
                System.err.println("Failed start ${failed.attempt} of $limit in a row with settings saved from the dashboard in force. " +
                    "They passed their checks and are kept (server-settings.json); after $limit failed starts in a row they are set aside.")
            }
        }
        kotlin.system.exitProcess(1)
    }
}

/** Called once the management listener is bound (the server is up); [main] resets the failed-start count there. */
@Volatile
internal var managementListening: () -> Unit = {}

/**
 * Where the management listener (plain HTTP) binds: `MANAGEMENT_BIND`, or this
 * machine only. The default is the same with and without admin keys.
 */
internal fun managementBindAddress(configured: String?): String =
    configured?.trim()?.takeIf { it.isNotEmpty() } ?: "127.0.0.1"

/**
 * What a `--preflight` start reports once every start-up check has run
 * (null in a normal start, which goes on to listen).
 */
internal class PreflightFindings(
    val keySetProblems: List<com.example.pinvault.server.service.SigningKeySetService.SetProblem>,
    val signers: List<String>
)

internal fun startServer(preflight: Boolean = false): PreflightFindings? {
    // Before anything is read, written or listened on: no start without admin
    // keys (unless ALLOW_ANONYMOUS_ADMIN — it used to be noticed only after the
    // device listeners were already up), and none with the passwords that are
    // printed in the source code (unless ALLOW_DEMO_SECRETS).
    check(!com.example.pinvault.server.plugin.AdminRegistry.fromEnv().isEmpty || com.example.pinvault.server.service.ServerEnv.get("ALLOW_ANONYMOUS_ADMIN") == "true") {
        com.example.pinvault.server.plugin.NO_ADMIN_KEY_MESSAGE
    }
    com.example.pinvault.server.service.StartupSecrets.check()?.let { System.err.println(it) }
    // After the passwords: a guessable shared key is refused too (ALLOW_DEMO_SECRETS for local runs).
    com.example.pinvault.server.service.AdminKeyStrength.check()?.let { System.err.println(it) }
    // TRUSTED_PROXIES / CLIENT_IP_HEADER / TRUSTED_PROXIES_LISTENERS: a typo must stop the start, not trust nobody (or everybody).
    com.example.pinvault.server.plugin.TrustedProxies.validate()
    com.example.pinvault.server.plugin.TrustedProxies.rules.takeIf { it.isNotEmpty() }?.let {
        println("Client addresses: ${com.example.pinvault.server.plugin.TrustedProxies.header} from TRUSTED_PROXIES ${it.joinToString()} " +
            "on ${com.example.pinvault.server.plugin.TrustedProxies.listeners.joinToString { l -> l.wire }} (TRUSTED_PROXIES_LISTENERS)")
    }
    val dbPath = com.example.pinvault.server.service.ServerEnv.get("DB_PATH") ?: "pinvault.db"
    // keepOpen: one connection for the life of the process, so the WAL is not checkpointed and deleted every time the last per-call connection closes.
    val db = DatabaseManager(dbPath, keepOpen = true)
    val pinSnapshotStore = com.example.pinvault.server.store.PinSnapshotStore(db)
    val pinConfigStore = PinConfigStore(db, pinSnapshotStore, snapshotActor = { com.example.pinvault.server.service.AuditContext.actor() })
    val historyStore = PinConfigHistoryStore(db)
    val connectionStore = ConnectionHistoryStore(db)
    val clientDeviceStore = ClientDeviceStore(db)
    val hostStore = HostStore(db)
    val certsDir = File(com.example.pinvault.server.service.ServerEnv.get("CERTS_DIR") ?: "certs")
    val signingKeyFile = File(com.example.pinvault.server.service.ServerEnv.get("SIGNING_KEY_PATH") ?: "signing-key.pem")
    // Key material made on an earlier start and now missing stops the start
    // (KeyMaterialGuard; ALLOW_KEY_REGENERATION to make it again on purpose):
    // the signing key here, before the signer makes a new one; the certificates
    // below, before the certificate service does.
    val keyGuard = com.example.pinvault.server.service.KeyMaterialGuard(db)
    val signingKeyItems = run {
        val specs = (com.example.pinvault.server.service.ServerEnv.get("CONFIG_SIGNERS")?.takeIf { it.isNotBlank() } ?: "local")
            .split(',').map { it.trim().lowercase() }
        if ("local" in specs) listOf(com.example.pinvault.server.service.KeyMaterialGuard.Item(
            com.example.pinvault.server.service.KeyMaterialGuard.SIGNING_KEY, signingKeyFile
        )) else emptyList()
    }
    keyGuard.startProblem(signingKeyItems)?.let { error(it) }
    // Signers come from CONFIG_SIGNERS (default: the local key file above).
    val signingService = ConfigSigningService.fromEnv(signingKeyFile)
    val signingKeySetService = com.example.pinvault.server.service.SigningKeySetService.fromEnv(
        com.example.pinvault.server.store.SigningKeySetStore(db), signingService
    )
    // Narrowed signed views (`?hosts=`, X-Device-Id) a source address (CONFIG_VIEW_SIGN_RATE_LIMIT, 120)
    // or an mTLS client id (CONFIG_VIEW_SIGN_DEVICE_RATE_LIMIT, 30) may have signed per 10 minutes
    // (cache misses only; 0 = no limit). Each made-up value used to be a signing.
    val viewSignLimits = com.example.pinvault.server.service.ViewSignLimits.fromEnv()
    val signedConfigService = com.example.pinvault.server.service.SignedConfigService(signingService, signingKeySetService,
        viewLimits = viewSignLimits)
    if (signedConfigService.cacheForced) {
        println("CONFIG_SIGNATURE_CACHE turned on: an external signer is configured (${signingService.signers.joinToString { it.type }}); " +
            "every client is served the cached envelope, one signing per distinct content")
    }
    // ── Governance: who, what, when — and who else has to agree ─────────
    // Admin identities (API_KEY / ADMIN_KEYS), the hash-chained audit log,
    // webhook notifications, the live certificate gate and two-person
    // approval. Each one is off or inert until its env vars are set.
    val adminRegistry = com.example.pinvault.server.plugin.AdminRegistry.fromEnv()
    val auditStore = com.example.pinvault.server.store.AuditLogStore(db)
    val auditLog = com.example.pinvault.server.service.AuditLog(
        auditStore, com.example.pinvault.server.service.WebhookNotifier.fromEnv()
    )
    val liveGate = com.example.pinvault.server.service.LiveCertificateGate.fromEnv()
    val adminWritesFrozen = com.example.pinvault.server.plugin.adminWritesFrozenFromEnv()
    if (adminWritesFrozen) System.err.println("ADMIN_WRITES_FROZEN=true: admin changes are refused (423); devices are served as before")
    val approvalsRequired = com.example.pinvault.server.service.ApprovalService.requiredFromEnv()
    // The same rule a settings save is held to (ServerSettingsCatalog.startProblems).
    com.example.pinvault.server.service.ApprovalService.adminKeysProblem(approvalsRequired, adminRegistry)?.let { error(it) }

    // Pin writes: pre-sign the new config (signature cache) and record the
    // diff. Every pin-writing route funnels through PinConfigStore.save.
    // A scope written before host names were compared ignoring case may hold
    // one host twice; the save that merges them says which spellings.
    pinConfigStore.onCaseMerged = { scope, spellings ->
        auditLog.record(
            "host_names_merged",
            "$scope: ${spellings.joinToString(" and ")} were one host under ${spellings.size} spellings (devices ignore case); kept as ${spellings.first()}",
            configApiId = scope, target = spellings.first(),
            detail = kotlinx.serialization.json.buildJsonObject {
                put("spellings", kotlinx.serialization.json.JsonArray(spellings.map { kotlinx.serialization.json.JsonPrimitive(it) }))
            }
        )
    }
    pinConfigStore.onSaved = { scope, before, after ->
        // After the commit: drop every cached signature FIRST, then pre-sign.
        // A device request that loaded the old pins can then no longer cache
        // an envelope under the same generation as the new ones.
        signedConfigService.invalidate()
        signedConfigService.prewarm(scope) { pinConfigStore.load(scope).let { it.copy(forceUpdate = it.hasAnyForceUpdate()) } }
        auditLog.recordPinChange(scope, before, after)
    }

    // Invalid API keys: the first one is recorded (and notified) at once, the
    // rest of that minute are summed into one entry — visible, but no way to
    // flood the append-only log or the webhook from the device-facing ports.
    val authFailures = com.example.pinvault.server.service.AuthFailureRecorder(auditLog)
    com.example.pinvault.server.plugin.AuthFailures.listener = { remoteAddress, method, path ->
        authFailures.report(remoteAddress, method, path)
    }

    // Pins, flags and managed trust roots: whatever an approval card can show (PinDiff).
    fun stateHash(scope: String): String = com.example.pinvault.server.service.PinDiff.stateHash(pinConfigStore.load(scope))

    // What a pending change does, in words an approver can judge — and, for a
    // certificate change, the plan that is applied (see ChangeDescriber). It
    // needs stores that are created further down, hence the holder.
    var changeDescriber: com.example.pinvault.server.service.ChangeDescriber? = null

    // The largest vault file an administrator may upload: read into memory whole.
    val vaultMaxFileBytes = (com.example.pinvault.server.service.ServerEnv.get("VAULT_MAX_FILE_BYTES")?.toLongOrNull()
        ?: com.example.pinvault.server.route.DEFAULT_VAULT_MAX_FILE_BYTES).coerceIn(1, Int.MAX_VALUE.toLong() - 64)
    // ...and the largest JSON body, keystore or certificate.
    val adminUploadMaxBytes = (com.example.pinvault.server.service.ServerEnv.get("ADMIN_UPLOAD_MAX_BYTES")?.toLongOrNull()
        ?: com.example.pinvault.server.plugin.DEFAULT_ADMIN_BODY_MAX_BYTES).coerceIn(1024, 64L * 1024 * 1024)

    // VAULT_AT_REST_PASSWORD: change-request bodies and plans, and the PinVault-Token secrets, wait under it.
    val atRestCipher = com.example.pinvault.server.service.VaultAtRestCipher.fromEnv()
    val approvalService = com.example.pinvault.server.service.ApprovalService(
        // Bodies and plans wait encrypted: an uploaded P12 and its password, a generated key.
        store = com.example.pinvault.server.store.ChangeRequestStore(db, atRestCipher),
        audit = auditLog,
        required = approvalsRequired,
        ttlHours = com.example.pinvault.server.service.ServerEnv.get("APPROVAL_TTL_HOURS")?.toLongOrNull()?.coerceAtLeast(1) ?: 24,
        managementPort = com.example.pinvault.server.service.ServerEnv.get("PORT")?.toIntOrNull() ?: 8080,
        describe = { input -> (changeDescriber ?: error("The server is still starting")).describe(input) },
        stateHash = ::stateHash,
        // What a card names by reference (bootstrap certificate, port, vault file, device key), fingerprinted now.
        stateOf = { ref -> (changeDescriber ?: error("The server is still starting")).stateOf(ref) },
        exempt = com.example.pinvault.server.service.ApprovalService.exemptFromEnv().also { exempt ->
            if (exempt.isNotEmpty() && approvalsRequired > 1) {
                System.err.println("WARNING: APPROVAL_EXEMPT_OPERATIONS — these run WITHOUT a second admin: ${exempt.joinToString()}")
            }
        }
    )

    // Governance plugins for every listener: the audit context (and cache
    // invalidation on admin writes) and, with approvals on, the approval gate.
    fun Application.installGovernance(management: Boolean) {
        // An expired subscription or maintenance: admin changes refused, devices served (423).
        install(com.example.pinvault.server.plugin.AdminWritesFrozen) { frozen = adminWritesFrozen }
        install(com.example.pinvault.server.plugin.AdminAudit) {
            audit = auditLog
            onAdminWrite = { signedConfigService.invalidate() }
        }
        install(com.example.pinvault.server.plugin.ApprovalGate) {
            approvals = approvalService
            managementListener = management
            maxBodyBytes = { operation -> if (operation == "vault_upload") vaultMaxFileBytes else adminUploadMaxBytes }
        }
    }
    // The kind of key this start would GENERATE (CLIENT_CA_CURVE, SERVER_CA_CURVE, SERVER_CERT_KEY): read
    // at every start, so a value that is none of the choices stops it today, not the day a key is made.
    val serverKeyOptions = try {
        com.example.pinvault.server.service.ServerKeyOptions.fromEnv()
    } catch (e: IllegalArgumentException) {
        error(e.message ?: "a key option does not read")
    }
    val certService = CertificateService(certsDir, keyOptions = serverKeyOptions)
    val mockServerManager = MockServerManager()
    // Besides the pinned hosts' certificates (the hosts table), the monitor
    // watches whatever is added here once the stores exist: the Config API's
    // own certificate, the client and server CAs, host client certificates
    // and vault files with an expiry.
    val expirySources = mutableListOf<() -> List<com.example.pinvault.server.service.ExpiryCandidate>>()
    // The certificate MANAGEMENT_HTTPS_PORT loaded at start: Netty keeps it until
    // the process restarts, so a renewal of the keystore does not reach it.
    val managementHttpsCert = java.util.concurrent.atomic.AtomicReference<java.security.cert.X509Certificate?>(null)
    val certExpiryMonitor = com.example.pinvault.server.service.CertExpiryMonitor(hostStore, sources = expirySources)
    val httpPort = com.example.pinvault.server.service.ServerEnv.get("PORT")?.toIntOrNull() ?: 8080
    val httpsPort = com.example.pinvault.server.service.ServerEnv.get("HTTPS_PORT")?.toIntOrNull() ?: (httpPort + 1)
    // Certificate-renewal door for expired devices (TLS, no client cert, CA-pinned). 0 = off.
    val recoveryPort = com.example.pinvault.server.service.ServerEnv.get("RECOVERY_PORT")?.toIntOrNull() ?: (httpPort + 3)
    // bound (default) | proven: what ties an mTLS certificate to a device id (review 2026-12-12, F2).
    com.example.pinvault.server.route.DeviceIdBindingMode.provenOnly =
        com.example.pinvault.server.route.DeviceIdBindingMode.parse(com.example.pinvault.server.service.ServerEnv.get("DEVICE_ID_BINDING"))
    // Blank (`ENROLLMENT_MODE=` in .env.example) is the default, as for every other setting.
    val enrollmentMode = com.example.pinvault.server.service.ServerEnv.get("ENROLLMENT_MODE")
        ?.trim()?.lowercase()?.ifBlank { null } ?: "token"
    // Lifetime of certificates issued over device-held keys (CSR enrollment).
    // The catalog's range (1–825, the lifetime the libraries accept by default): a
    // longer one used to be issued here (up to 3650) while the dashboard refused it.
    val clientCertTtlDays = com.example.pinvault.server.service.ServerSettingsCatalog.number("CLIENT_CERT_TTL_DAYS")
    // E2E keys a source address may write over TLS per 10 minutes (0 = no limit), and
    // the most a Config API stores. Key registration asks for no credential there.
    val deviceKeyRateLimit = (com.example.pinvault.server.service.ServerEnv.get("DEVICE_KEY_RATE_LIMIT")?.toIntOrNull() ?: 30).coerceAtLeast(0)
    val deviceKeyLimit = (com.example.pinvault.server.service.ServerEnv.get("DEVICE_KEY_LIMIT")?.toIntOrNull() ?: 100_000).coerceAtLeast(1)
    // Refusals (400/401/403/404/409/411/413) a source address may collect per 10 minutes
    // on enrollment, key registration and the downloads before it is cut off with 429
    // (0 = no limit). Requests that are served are not counted.
    val deviceRefusalRateLimit = (com.example.pinvault.server.service.ServerEnv.get("DEVICE_REFUSAL_RATE_LIMIT")?.toIntOrNull() ?: 300).coerceAtLeast(0)
    // Reports (vault downloads, connections, config updates) a source address and a
    // device may file per 10 minutes (0 = no limit). They ask for no credential.
    val reportRateLimit = (com.example.pinvault.server.service.ServerEnv.get("REPORT_RATE_LIMIT")?.toIntOrNull() ?: 600).coerceAtLeast(0)
    val reportDeviceRateLimit = (com.example.pinvault.server.service.ServerEnv.get("REPORT_DEVICE_RATE_LIMIT")?.toIntOrNull() ?: 120).coerceAtLeast(0)
    // The least time between two restarts of the mTLS listeners (a server-made P12
    // enrollment or revocation changes the truststore they read at start).
    val mtlsRestartMinIntervalMs = (com.example.pinvault.server.service.ServerEnv.get("MTLS_RESTART_MIN_INTERVAL_SECONDS")?.toLongOrNull() ?: 5L).coerceIn(0, 3600) * 1000
    // User-auth keys: Android Key Attestation (USER_AUTH_ATTESTATION=off|warn|enforce,
    // ATTESTATION_PACKAGE_NAMES, ATTESTATION_SIGNER_SHA256, ATTESTATION_REQUIRE_VERIFIED_BOOT,
    // ATTESTATION_REVOKED_SERIALS_FILE). An unknown mode is a startup error.
    val userAuthAttestationMode = com.example.pinvault.server.service.UserAuthAttestationMode.parse(com.example.pinvault.server.service.ServerEnv.get("USER_AUTH_ATTESTATION"))
    // Also USER_AUTH_REQUIRE_PER_USE, ATTESTATION_MIN_PATCH_LEVEL and ATTESTATION_STATUS_MAX_AGE_HOURS.
    val userAuthAttestation = com.example.pinvault.server.service.AndroidKeyAttestation.fromEnv()
    println("USER_AUTH_ATTESTATION=${userAuthAttestationMode.name.lowercase()}" +
        (if (userAuthAttestation.packageNames.isEmpty()) "" else " — packages ${userAuthAttestation.packageNames.joinToString()}") +
        (if (userAuthAttestation.signerDigests.isEmpty()) "" else ", ${userAuthAttestation.signerDigests.size} signer digest(s)") +
        (if (userAuthAttestation.revokedSerials.isEmpty()) "" else ", ${userAuthAttestation.revokedSerials.size} revoked serial(s)") +
        (if (userAuthAttestation.requireVerifiedBoot) "" else ", verified boot NOT required") +
        (if (userAuthAttestation.requirePerUse) ", per-use user-auth keys only" else "") +
        (userAuthAttestation.minPatchLevel?.let { ", security patch $it or newer" } ?: "") +
        (if (userAuthAttestation.trustedBootKeys.isEmpty()) "" else ", ${userAuthAttestation.trustedBootKeys.size} trusted SelfSigned boot key(s)"))
    // Apple App Attest (ATTESTATION.md §12), optional: with APP_ATTEST_APP_IDS the server
    // verifies iOS apps' App Attest objects itself — at enrollment, on every attestation
    // round, and in place of the Android chain where a setting says enforce (enrollment,
    // user-auth keys, attestation registration) — against Apple's root in
    // APP_ATTEST_ROOT_CA_FILE; without a readable root it does not start. Nothing is sent to Apple.
    val appAttest = com.example.pinvault.server.service.attestation.AppAttestVerifier.fromEnv()
    // enforce without the package + signer binding refuses to start; warn without it
    // lets no attestation count (replacement then needs an administrator's reset).
    com.example.pinvault.server.service.UserAuthAttestationMode.startupCheck(userAuthAttestationMode, userAuthAttestation, appAttest = appAttest != null)
        ?.let { System.err.println(it) }
    // The attestation revocation list is re-read when its file changes (an
    // operator's cron job fetches Google's list; the server never goes to the
    // network): looked at on every verification and every 10 minutes here.
    userAuthAttestation.revocationListFile?.let { file ->
        println("ATTESTATION_REVOKED_SERIALS_FILE=${file.path} — re-read when it changes" +
            (com.example.pinvault.server.service.ServerEnv.get("ATTESTATION_STATUS_MAX_AGE_HOURS")?.let { "; no attestation passes once it is older than $it h" } ?: ""))
        java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "attestation-revocation-list").apply { isDaemon = true } }
            .scheduleAtFixedRate({ runCatching { userAuthAttestation.refreshRevocationList() } }, 10, 10, java.util.concurrent.TimeUnit.MINUTES)
    }
    // Client identity keys: Android Key Attestation of every CSR enrollment
    // (ENROLLMENT_ATTESTATION=off|warn|enforce, default warn), same verifier settings;
    // an iPhone's appAttestation in place of the chain when App Attest is configured.
    val enrollmentAttestationMode = com.example.pinvault.server.service.EnrollmentAttestationMode.parse(com.example.pinvault.server.service.ServerEnv.get("ENROLLMENT_ATTESTATION"))
    com.example.pinvault.server.service.EnrollmentAttestationMode.startupCheck(enrollmentAttestationMode, userAuthAttestation, appAttest = appAttest != null)
        ?.let { System.err.println(it) }
    val enrollmentAttestation = com.example.pinvault.server.service.EnrollmentAttestation(enrollmentAttestationMode, appAttest) { userAuthAttestation }
    // enforce without Google's revocation list: a phone whose attestation key was revoked still passes.
    if ((enrollmentAttestationMode == com.example.pinvault.server.service.EnrollmentAttestationMode.ENFORCE ||
            userAuthAttestationMode == com.example.pinvault.server.service.UserAuthAttestationMode.ENFORCE) &&
        userAuthAttestation.revocationListFile == null) {
        System.err.println("WARNING: attestation is enforced without ATTESTATION_REVOKED_SERIALS_FILE — keys from phones whose attestation " +
            "key Google revoked still pass. Fetch the list with scripts/fetch-attestation-status.sh and set ATTESTATION_STATUS_MAX_AGE_HOURS.")
    }
    // Server-made keys (P12): ENROLLMENT_P12=on (default, for older apps) | off.
    // Off — and under ENROLLMENT_ATTESTATION=enforce — no private key is made here.
    val enrollmentP12 = com.example.pinvault.server.service.ServerEnv.bool("ENROLLMENT_P12", default = true, expected = "on or off")
    // The enrolling device's integrity verdict (Play Integrity or a RASP product's
    // attestation): INTEGRITY_VERIFICATION=off|warn|enforce (default off), decoded
    // by INTEGRITY_VERIFIER_COMMAND (App Attest tokens by the verifier above).
    // Bound to the request's CSR and device id.
    val integrityMode = com.example.pinvault.server.service.IntegrityVerificationMode.parse(com.example.pinvault.server.service.ServerEnv.get("INTEGRITY_VERIFICATION"))
    val integrityVerifier = com.example.pinvault.server.service.CommandIntegrityVerifier.fromEnv(System::getenv)
    com.example.pinvault.server.service.IntegrityVerificationMode.startupCheck(integrityMode, integrityVerifier, appAttest = appAttest != null)
        ?.let { System.err.println(it) }
    val enrollmentIntegrity = com.example.pinvault.server.service.EnrollmentIntegrity(integrityMode, integrityVerifier, appAttest)
    println("INTEGRITY_VERIFICATION=${integrityMode.name.lowercase()}" +
        (if (integrityVerifier != null) " (verifier command set)" else "") +
        (if (appAttest != null) " (App Attest tokens verified here)" else ""))
    val serverMadeKeys = enrollmentP12 && !enrollmentAttestation.refusesServerMadeKeys && !enrollmentIntegrity.refusesServerMadeKeys
    println("ENROLLMENT_ATTESTATION=${enrollmentAttestationMode.name.lowercase()}, ENROLLMENT_P12=${if (enrollmentP12) "on" else "off"}" +
        (if (serverMadeKeys) "" else " — no server-made keys: devices enroll over a CSR only"))
    // A host's client certificate is one private key for the whole fleet. With
    // HOST_CLIENT_CERT_REQUIRE_GRANT (on unless set to false) it is handed out
    // only where the device host ACL names the device; a scope without an ACL
    // serves it to nobody (403 host_not_allowed).
    val requireHostCertGrant = com.example.pinvault.server.service.ServerSettingsCatalog.bool("HOST_CLIENT_CERT_REQUIRE_GRANT")
    println("HOST_CLIENT_CERT_REQUIRE_GRANT=$requireHostCertGrant" +
        (if (requireHostCertGrant) "" else " — a scope without a device host ACL hands host client certificates to every enrolled device"))
    // Test-only endpoints (short certificate lifetimes for the Espresso suite). Never in production.
    val allowTestHooks = com.example.pinvault.server.service.ServerEnv.get("ALLOW_TEST_HOOKS") == "true"
    if (allowTestHooks) System.err.println("WARNING: ALLOW_TEST_HOOKS=true — test-only endpoints are enabled")

    // Demo server sertifikası üret (yoksa)
    val serverCertId = "demo-server"
    val serverKeystorePath = File(certsDir, "$serverCertId.jks")

    // Keystores written under an older password (the old "changeit" default,
    // or KEYSTORE_PASSWORD_PREVIOUS) move to KEYSTORE_PASSWORD before anything
    // opens them.
    run {
        val keystores = buildList {
            add(serverKeystorePath)
            add(File(certsDir, "$serverCertId.backup.jks"))
            add(File(certsDir, "client-truststore.jks"))
            add(certService.clientCaFile())
            add(certService.serverCaFile())
            add(certService.serverCaBackupFile())
            add(certService.recoveryKeystoreFile())
            // A --preflight start reads a copy of certs/: a host keystore is taken from there, never from the real path.
            hostStore.getAll().mapNotNull { it.keystorePath }.mapNotNull { com.example.pinvault.server.service.Preflight.mapPath(it) }.forEach { path ->
                add(File(path))
                add(File(path.removeSuffix(".jks") + ".backup.jks"))
            }
        }
        val report = com.example.pinvault.server.service.KeystoreRekey(certService)
            .run(keystores, com.example.pinvault.server.store.HostClientCertStore(db))
        if (report.rekeyed.isNotEmpty()) println("KEYSTORE_PASSWORD: re-encrypted ${report.rekeyed.joinToString()}")
        if (report.converted.isNotEmpty()) println("Keystores: rewrote legacy JKS as PKCS12: ${report.converted.joinToString()}")
        if (report.unreadable.isNotEmpty()) {
            System.err.println("KEYSTORE_PASSWORD: ${report.unreadable.joinToString()} open with neither the current, the previous " +
                "(KEYSTORE_PASSWORD_PREVIOUS) nor the old default password; left as they are")
        }
    }
    val certificateItems = run {
        val g = com.example.pinvault.server.service.KeyMaterialGuard
        fun item(name: String, file: File, alwaysMade: Boolean = true) =
            com.example.pinvault.server.service.KeyMaterialGuard.Item(name, file, alwaysMade)
        listOf(
            item(g.CLIENT_CA, certService.clientCaFile()),
            item(g.SERVER_TLS, serverKeystorePath),
            item(g.SERVER_TLS_BACKUP, File(certsDir, "$serverCertId.backup.jks"), alwaysMade = false),
            item(g.SERVER_CA, certService.serverCaFile(), alwaysMade = recoveryPort > 0),
            item(g.SERVER_CA_BACKUP, certService.serverCaBackupFile(), alwaysMade = false)
        )
    }
    keyGuard.startProblem(certificateItems)?.let { error(it) }
    // The client CA that signs CSR-enrolled device certificates; every mTLS
    // listener trusts it through the client truststore.
    run {
        val fresh = !certService.clientCaFile().exists()
        val ca = certService.ensureClientCa()
        val kind = com.example.pinvault.server.service.CertificateService.keyKind(ca.publicKey)
        println("${if (fresh) "Generated" else "Loaded"} client CA ($kind) — SPKI ${certService.spkiSha256(ca.publicKey)}, valid until ${ca.notAfter.toInstant()}")
        // CLIENT_CA_CURVE is read when a CA is made; say so when the one in use is of another kind.
        if (kind != "EC ${serverKeyOptions.clientCaCurve.setting}") {
            println("  CLIENT_CA_CURVE=${serverKeyOptions.clientCaCurve.setting} applies to a client CA made from now on; this one stays $kind " +
                "(SECURE_OPERATIONS: \"Rotating the client CA\").")
        }
    }
    // The server CA behind the recovery listener; apps pin these two keys for <host>:RECOVERY_PORT.
    val serverCa = if (recoveryPort > 0) certService.ensureServerCa().also {
        val kind = com.example.pinvault.server.service.CertificateService.keyKind(it.certificate.publicKey)
        println("Server CA (recovery door, $kind) pins: ${it.pins.joinToString()} — valid until ${it.certificate.notAfter.toInstant()}")
        if (kind != "EC ${serverKeyOptions.serverCaCurve.setting}") {
            println("  SERVER_CA_CURVE=${serverKeyOptions.serverCaCurve.setting} applies to a server CA made from now on; this one stays $kind.")
        }
    } else null
    val serverCertResult = if (!serverKeystorePath.exists()) {
        println("Generating demo server TLS certificate...")
        certService.generateCertificate(serverCertId, "localhost")
    } else null
    println("Config API certificate key: ${certService.primaryKeyKind(serverCertId) ?: "?"}, stored backup key: ${certService.backupKeyKind(serverCertId) ?: "none"}" +
        (if (serverKeyOptions.serverCertKey.setting != "rsa-2048") " (SERVER_CERT_KEY=${serverKeyOptions.serverCertKey.setting} for keys made from now on)" else ""))
    // The CAs this start makes are made: one that goes missing while the server runs is an
    // error from here on, never a reason to make another (an enrollment request used to).
    certService.sealCas()
    // From now on a start that finds one of these missing refuses to run.
    keyGuard.record(signingKeyItems + certificateItems)
    if (preflight) {
        return PreflightFindings(
            keySetProblems = signingKeySetService.publishedSetProblems(),
            signers = signingService.signers.map { "${it.name}: ${it.keyClass.label}, ${it.digest.hash}" }
        )
    }

    // Server TLS pin'lerini oku/kaydet
    val serverPinsFile = File("certs/$serverCertId.pins")
    val initialServerTlsPins: List<String> = if (serverCertResult != null) {
        // İlk üretim — pin'leri dosyaya kaydet
        serverPinsFile.writeText(serverCertResult.sha256Pins.joinToString("\n"))
        serverCertResult.sha256Pins
    } else if (serverPinsFile.exists()) {
        serverPinsFile.readLines().filter { it.isNotBlank() }
    } else {
        // Pin dosyası yok — keystore'dan primary oku
        val ks = com.example.pinvault.server.service.ServerKeyStores.load(serverKeystorePath, CertificateService.KEYSTORE_PASSWORD.toCharArray())
        val cert = ks.getCertificate("server")
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded)
        listOf(java.util.Base64.getEncoder().encodeToString(digest))
    }
    val serverTlsPins = com.example.pinvault.server.route.ServerTlsPins(certService, serverPinsFile, serverCertId, initialServerTlsPins)
    // One planner for every certificate-changing route and for the description
    // an approver is shown: what is shown is what is installed.
    val certPlanner = com.example.pinvault.server.service.CertChangePlanner(
        certService, pinConfigStore, hostStore, serverCertId, bootstrapPins = { serverTlsPins.pins },
        offlineBootstrapPins = { serverTlsPins.offline }
    )

    // CONFIG_API_ADMIN_ROUTES: off (default, 2.6.0) | on. Off: the Config API listeners —
    // the ports devices reach, often from the internet — answer device endpoints only;
    // every admin route, key or no key, is 403 there and lives on the management port.
    // On: an admin key also works on those ports (2.5.0 and earlier did this by default).
    val configApiAdminRoutes = ConfigApiAdminRoutesSwitch.parse(com.example.pinvault.server.service.ServerEnv.get("CONFIG_API_ADMIN_ROUTES"))
    println("CONFIG_API_ADMIN_ROUTES=${if (configApiAdminRoutes) "on" else "off"}" +
        (if (configApiAdminRoutes) " — WARNING: admin routes answer on the Config API ports too (with the admin key); " +
            "set CONFIG_API_ADMIN_ROUTES=off to keep administration on the management port"
        else " — Config API ports serve devices only; administration is on the management port (CONFIG_API_ADMIN_ROUTES=on to change)"))
    // Config API manager (dinamik TLS/mTLS sunucuları)
    val configApiManager = ConfigApiManager(deviceOnly = !configApiAdminRoutes)
    // A signing-key set that names Config APIs must name every one this server relays it to.
    signingKeySetService.configApiIds = { (configApiManager.getAll() + configApiManager.getAllStopped()).map { it.id }.distinct() }
    // Invalid admin keys: one counter for every listener (ADMIN_AUTH_FAILURE_LIMIT, 0 = off).
    val adminAuthFailureLimit = (com.example.pinvault.server.service.ServerEnv.get("ADMIN_AUTH_FAILURE_LIMIT")?.toIntOrNull()
        ?: com.example.pinvault.server.plugin.DEFAULT_ADMIN_AUTH_FAILURE_LIMIT).coerceAtLeast(0)
    val adminFailureLimiter = if (adminAuthFailureLimit > 0) {
        com.example.pinvault.server.service.RateLimiter(maxAttempts = adminAuthFailureLimit, windowMs = 10 * 60_000)
    } else null
    configApiManager.adminFailureLimiter = adminFailureLimiter
    val clientCertStore = ClientCertStore(db)
    val hostClientCertStore = com.example.pinvault.server.store.HostClientCertStore(db)
    val enrollmentTokenStore = EnrollmentTokenStore(db)
    // Codes many devices enroll with (a device limit, an end date, optional approval).
    val enrollmentPolicyStore = com.example.pinvault.server.store.EnrollmentPolicyStore(db)
    // Requests nobody decides on lapse after this; code-less applications (the
    // dashboard's switch) may have this many waiting, and a source address may
    // make this many new ones per 10 minutes (0 = no limit).
    val enrollmentRequestTtl = java.time.Duration.ofHours((com.example.pinvault.server.service.ServerEnv.get("ENROLLMENT_REQUEST_TTL_HOURS")?.toLongOrNull() ?: 24L).coerceIn(1, 720))
    val openMaxPending = (com.example.pinvault.server.service.ServerEnv.get("OPEN_ENROLLMENT_MAX_PENDING")?.toIntOrNull() ?: 50).coerceIn(1, 10_000)
    val openRateLimit = (com.example.pinvault.server.service.ServerEnv.get("OPEN_ENROLLMENT_RATE_LIMIT")?.toIntOrNull() ?: 20).coerceAtLeast(0)
    val openLimiter = if (openRateLimit > 0) com.example.pinvault.server.service.RateLimiter(maxAttempts = openRateLimit, windowMs = 10 * 60_000) else null
    // Anyone holding a shared code can cause these; one entry a minute at most.
    val policyRefusals = com.example.pinvault.server.service.AuthFailureRecorder(
        auditLog, action = "client_cert_enroll_refused", what = "Enrollment with an enrollment code refused",
        attemptsLabel = "refused enrollment-code"
    )
    // The same for enrollments with a one-time token (or none, in open mode):
    // the token is not spent by a refusal, so its holder can repeat it at will.
    val enrollRefusals = com.example.pinvault.server.service.AuthFailureRecorder(
        auditLog, action = "client_cert_enroll_refused", what = "Enrollment refused",
        attemptsLabel = "refused enrollment"
    )
    // The management port's copy of enrollment: refusals with a valid token per client id, as on the Config APIs.
    val managementEnrollRefusals = com.example.pinvault.server.route.EnrollRefusalLog(auditLog, enrollRefusals, "")
    val clientIdentityStore = com.example.pinvault.server.store.ClientIdentityStore(db)
    // Renewal refusals per source address, and renewals per identity: two
    // tables. One shared table let a flood from new addresses fill it and shut
    // out every identity's renewal; the identity table holds every client id
    // (DEVICE_KEY_LIMIT + a quarter, or RATE_LIMIT_IDENTITY_KEYS) and, if flooded,
    // drops the least recently used one, never letting a renewal through uncounted.
    val renewLimiter = com.example.pinvault.server.service.RateLimiter()
    val renewIdentityLimiter = com.example.pinvault.server.service.RateLimiter(
        maxKeys = com.example.pinvault.server.service.RateLimiter.identityTableSize(deviceKeyLimit),
        overflow = com.example.pinvault.server.service.RateLimiter.Overflow.EVICT_LRU)
    // Certificates per client id, pickups, key replacements per identity
    // (ISSUANCE_RATE_LIMIT, PICKUP_RATE_LIMIT, PICKUP_SOURCE_RATE_LIMIT, KEY_REPLACEMENT_RATE_LIMIT).
    val enrollmentLimits = com.example.pinvault.server.service.EnrollmentLimits.fromEnv()
    val renewFailures = com.example.pinvault.server.service.AuthFailureRecorder(
        auditLog, action = "client_cert_auth_failed", what = "Client certificate renewal refused",
        attemptsLabel = "refused client certificate renewal"
    )
    val keyRefusals = com.example.pinvault.server.service.AuthFailureRecorder(
        auditLog, action = "device_key_refused", what = "E2E key registration refused",
        attemptsLabel = "refused E2E key registration"
    )
    val revokedRefusals = com.example.pinvault.server.service.AuthFailureRecorder(
        auditLog, action = "client_cert_revoked_refused", what = "Request with a revoked client certificate refused",
        attemptsLabel = "revoked client certificate"
    )
    val deviceIdRefusals = com.example.pinvault.server.service.AuthFailureRecorder(
        auditLog, action = "device_id_refused", what = "Request naming another device refused",
        attemptsLabel = "foreign X-Device-Id"
    )
    val keyLimiter = if (deviceKeyRateLimit > 0) {
        com.example.pinvault.server.service.RateLimiter(maxAttempts = deviceKeyRateLimit, windowMs = 10 * 60_000)
    } else null
    // One counter for every listener: an address cut off on one port is cut off on all.
    val refusalLimiter = if (deviceRefusalRateLimit > 0) {
        com.example.pinvault.server.service.RateLimiter(maxAttempts = deviceRefusalRateLimit, windowMs = 10 * 60_000)
    } else null
    val refusalCutOffs = com.example.pinvault.server.service.AuthFailureRecorder(
        auditLog, action = "device_rate_limited", what = "Device endpoint cut off",
        attemptsLabel = "rate-limited device endpoint"
    )
    // Tables keyed per Config API ("$configApiId|…") hold the limit once per Config API registered
    // at start (at least one; the default one registers below). One added later shares the room:
    // RATE_LIMIT_IDENTITY_KEYS / ATTESTATION_DEVICE_RATE_KEYS set the size outright.
    val configApisAtStart = com.example.pinvault.server.store.ConfigApiRegistry(db).count().coerceAtLeast(1)
    // Reports per device: the key is the device (client id or claimed id), not an address, so a
    // full table drops the least recently used device (EVICT_LRU) — PREFIX refused every new one.
    val reportLimits = com.example.pinvault.server.route.ReportLimits.of(reportRateLimit, reportDeviceRateLimit,
        deviceKeys = com.example.pinvault.server.service.RateLimiter.identityTableSize(perConfigApi(deviceKeyLimit, configApisAtStart)))
    // Vault downloads served at once per source address, on every listener
    // (VAULT_DOWNLOAD_CONCURRENCY, default 4; 0 = unlimited).
    val vaultDownloadSlots = ((com.example.pinvault.server.service.ServerEnv.get("VAULT_DOWNLOAD_CONCURRENCY")?.toIntOrNull() ?: 4).coerceAtLeast(0))
        .takeIf { it > 0 }?.let { com.example.pinvault.server.service.ConcurrencyLimiter(it) }
    // ...and in total, across every address and listener (VAULT_DOWNLOAD_CONCURRENCY_TOTAL,
    // default 16; 0 = unlimited). Each download holds the whole file (and its
    // per-device encrypted copy) in memory: a public 50 MB file fetched from a
    // handful of addresses at once would otherwise exhaust the heap.
    val vaultDownloadTotal = ((com.example.pinvault.server.service.ServerEnv.get("VAULT_DOWNLOAD_CONCURRENCY_TOTAL")?.toIntOrNull() ?: 16).coerceAtLeast(0))
        .takeIf { it > 0 }?.let { com.example.pinvault.server.service.ConcurrencyLimiter(it, maxKeys = 1) }
    // One-shot certificate lifetimes armed by the test hook, consumed by the next issuance.
    val testTtlOverrides = java.util.concurrent.ConcurrentHashMap<String, java.time.Duration>()
    val testTtlOverride: ((String) -> java.time.Duration?)? =
        if (allowTestHooks) { clientId -> testTtlOverrides.remove(clientId) } else null
    // VAULT_AT_REST_BIND_LEGACY=true: for the one start that upgrades a database written
    // before 2.10.0, whose vault blobs do not yet say which file they belong to (S2, 2026-11-14).
    val bindLegacyVaultBlobs = com.example.pinvault.server.service.ServerEnv.get("VAULT_AT_REST_BIND_LEGACY")?.trim()?.lowercase() == "true"
    val vaultFileStore = com.example.pinvault.server.store.VaultFileStore(db, bindLegacy = bindLegacyVaultBlobs)
    run {
        val m = com.example.pinvault.server.service.CertExpiryMonitor
        expirySources += {
            listOf(com.example.pinvault.server.service.ExpiryCandidate(
                m.KIND_CONFIG_API, "Config API TLS (${com.example.pinvault.server.service.CertChangePlanner.BOOTSTRAP_HOST})", "*",
                java.time.Instant.parse(certService.readCertInfo(serverKeystorePath.absolutePath, emptyList()).validUntil)
            ))
        }
        // The management HTTPS listener while it still serves a certificate the
        // keystore no longer holds (renewed since the start): it runs out on its
        // own date until the process restarts (review 2026-12-03).
        expirySources += {
            val loaded = managementHttpsCert.get()
            val current = runCatching {
                com.example.pinvault.server.service.ServerKeyStores.load(serverKeystorePath, CertificateService.KEYSTORE_PASSWORD.toCharArray())
                    .getCertificate("server")
            }.getOrNull()
            listOfNotNull(loaded?.takeIf { current != null && it != current }?.let {
                com.example.pinvault.server.service.ExpiryCandidate(
                    m.KIND_CONFIG_API, "Management HTTPS listener (restart the server to serve the renewed certificate)", "*",
                    it.notAfter.toInstant()
                )
            })
        }
        expirySources += {
            listOf(com.example.pinvault.server.service.ExpiryCandidate(m.KIND_CLIENT_CA, "Client CA", "*", certService.clientCaCertificate().notAfter.toInstant()))
        }
        expirySources += {
            listOfNotNull(serverCa?.let { com.example.pinvault.server.service.ExpiryCandidate(m.KIND_SERVER_CA, "Server CA (recovery door)", "*", it.certificate.notAfter.toInstant()) })
        }
        expirySources += {
            hostClientCertStore.allP12().mapNotNull { (hostname, scope, p12) ->
                runCatching { certService.hostClientKeyEntry(p12, CertificateService.KEYSTORE_PASSWORD).second.notAfter.toInstant() }
                    .getOrNull()?.let { com.example.pinvault.server.service.ExpiryCandidate(m.KIND_HOST_CLIENT_CERT, hostname, scope, it) }
            }
        }
        expirySources += {
            vaultFileStore.expiring().mapNotNull { f ->
                runCatching { java.time.Instant.parse(f.expiresAt) }.getOrNull()
                    ?.let { com.example.pinvault.server.service.ExpiryCandidate(m.KIND_VAULT_FILE, f.key, f.configApiId, it) }
            }
        }
    }
    // Every at_rest / end_to_end file ends up under the current VAULT_AT_REST_PASSWORD.
    vaultFileStore.secureStoredFiles().let { report ->
        if (report.encrypted.isNotEmpty()) println("Vault: encrypted ${report.encrypted.size} file(s) stored in the clear: ${report.encrypted.joinToString()}")
        if (report.rekeyed.isNotEmpty()) println("VAULT_AT_REST_PASSWORD: re-encrypted ${report.rekeyed.size} vault file(s): ${report.rekeyed.joinToString()}")
        if (report.unbound.isNotEmpty()) {
            System.err.println("Vault: ${report.unbound.joinToString()} stored in the form used before 2.10.0, which does not say which file " +
                "a blob belongs to; they are not opened and downloads of them fail. Upgrading from a version before 2.10.0: start once " +
                "with VAULT_AT_REST_BIND_LEGACY=true. Otherwise something else wrote them: upload the files again.")
        }
        if (bindLegacyVaultBlobs) {
            System.err.println("VAULT_AT_REST_BIND_LEGACY=true: vault blobs from before 2.10.0 were opened and bound to their files on this start. " +
                "Remove the variable now: with it, an unbound blob placed in a vault row is opened as that file.")
        }
        if (report.unreadable.isNotEmpty()) {
            System.err.println("VAULT_AT_REST_PASSWORD: ${report.unreadable.joinToString()} open with neither the current, the previous " +
                "(VAULT_AT_REST_PASSWORD_PREVIOUS) nor the demo password; downloads of them fail until one is supplied or they are uploaded again")
        }
    }
    // …and so does every stored version of them (the dashboard's "go back to this version").
    runCatching { vaultFileStore.secureStoredVersions() }
        .onFailure { System.err.println("Vault: the stored versions could not be re-encrypted on this start: ${it.message}") }
    val vaultDistStore = com.example.pinvault.server.store.VaultDistributionStore(db)
    val vaultTokenStore = com.example.pinvault.server.store.VaultFileTokenStore(db)
    val devicePublicKeyStore = com.example.pinvault.server.store.DevicePublicKeyStore(db)
    val deviceHostAclStore = com.example.pinvault.server.store.DeviceHostAclStore(db)
    val vaultTokenService = com.example.pinvault.server.service.VaultAccessTokenService(vaultTokenStore)
    val configApiRegistry = com.example.pinvault.server.store.ConfigApiRegistry(db)
    val vaultEncryptionService = com.example.pinvault.server.service.VaultEncryptionService()

    // ── Attestation (ATTESTATION.md): which app instances get pins and a token ──
    // ATTESTATION_ENABLED serves /api/v1/attest*; ATTESTATION_KEY_POLICY says what a
    // first registration's Android Key Attestation must do (same verifier settings as
    // above); ATTESTATION_POLICY_DEFAULT / _TOKEN_TTL_SECONDS / _INTERVAL_SECONDS /
    // _REVEAL_REASONS are the policy of a Config API with none stored.
    val attestationEnabled = com.example.pinvault.server.service.ServerSettingsCatalog.bool("ATTESTATION_ENABLED")
    val attestationKeyPolicy = com.example.pinvault.server.service.attestation.AttestationKeyPolicy.parse(com.example.pinvault.server.service.ServerEnv.get("ATTESTATION_KEY_POLICY"))
    // enforce without the package + signer binding refuses to start (as for the other two attestation modes).
    com.example.pinvault.server.service.attestation.AttestationKeyPolicy.startupCheck(attestationKeyPolicy, userAuthAttestation, appAttest = appAttest != null)
        ?.let { System.err.println(it) }
    // An iPhone has no Android chain: under any of the three enforce settings it is
    // refused unless App Attest (APP_ATTEST_APP_IDS) stands in for the chain.
    com.example.pinvault.server.service.attestation.AppAttestAdmission.iosRefusedWarning(
        enrollmentAttestationMode, userAuthAttestationMode, attestationKeyPolicy, appAttestConfigured = appAttest != null
    )?.let { System.err.println(it) }
    val attestationDefaults = com.example.pinvault.server.service.attestation.AttestationPolicyDefaults.fromEnv()
    val attestationNonceTtl = (com.example.pinvault.server.service.ServerEnv.get("ATTESTATION_NONCE_TTL_SECONDS")?.toIntOrNull() ?: 120).coerceIn(10, 3600)
    // Attestations per source address and per device id per 10 minutes (0 = off).
    val attestationRateLimit = (com.example.pinvault.server.service.ServerEnv.get("ATTESTATION_RATE_LIMIT")?.toIntOrNull() ?: 60).coerceAtLeast(0)
    val attestationDeviceRateLimit = (com.example.pinvault.server.service.ServerEnv.get("ATTESTATION_DEVICE_RATE_LIMIT")?.toIntOrNull() ?: 30).coerceAtLeast(0)
    // Most registered attestation devices per Config API (0 = unlimited); a new device beyond it gets 503.
    val attestationDeviceLimit = (com.example.pinvault.server.service.ServerEnv.get("ATTESTATION_DEVICE_LIMIT")?.toIntOrNull() ?: 100_000).coerceAtLeast(0)
    // The mock hosts refuse requests without a valid PinVault-Token, as an app's own API would.
    val mockHostRequireToken = com.example.pinvault.server.service.ServerSettingsCatalog.bool("MOCK_HOST_REQUIRE_TOKEN")
    // ...and, with PINVAULT_TOKEN_REQUIRE_CERT_BINDING, only over mTLS with the client
    // certificate the token's cnf.x5t#S256 names (ATTESTATION.md §5): a TLS mock host then refuses everything.
    val tokenRequireCertBinding = com.example.pinvault.server.service.ServerEnv.bool("PINVAULT_TOKEN_REQUIRE_CERT_BINDING", default = false)
    // MOCK_HOST_TOKEN_AUDIENCES: the Config API ids (the token's `aud`) a mock host accepts; unset = every
    // Config API this server runs.
    val mockHostTokenAudiences = com.example.pinvault.server.service.ServerEnv.get("MOCK_HOST_TOKEN_AUDIENCES")
        ?.split(',')?.map { it.trim() }?.filter { it.isNotEmpty() }?.toSet()?.takeIf { it.isNotEmpty() }
    // ...and, with PINVAULT_TOKEN_REQUIRE_PROOF (on unless set to false), only with a PinVault-Proof
    // per request signed by the device key the token's cnf.jkt names (ATTESTATION.md §5.1): a lifted
    // token is useless alone.
    val tokenRequireProof = com.example.pinvault.server.service.ServerSettingsCatalog.bool("PINVAULT_TOKEN_REQUIRE_PROOF")
    // PINVAULT_PROOF_PER_KEY_LIMIT: live proofs one device key may hold in a mock host's replay cache
    // (default 600, 0 = no limit): one device cannot fill the cache for the others (proof_quota).
    val proofPerKeyLimit = com.example.pinvault.server.service.ServerEnv.get("PINVAULT_PROOF_PER_KEY_LIMIT")?.trim()?.takeIf { it.isNotEmpty() }?.let {
        it.toIntOrNull()?.takeIf { v -> v >= 0 } ?: error("PINVAULT_PROOF_PER_KEY_LIMIT must be a number ≥ 0 (got '$it')")
    } ?: com.example.pinvault.server.service.attestation.PinVaultProof.ReplayCache.DEFAULT_PER_KEY_LIMIT
    // PINVAULT_TOKEN_PUBLIC_ORIGIN (S-2): the public origin a client's token/proof `htu` names
    // (scheme://host[:port], no path), set behind a proxy or load balancer. Without it the proof's
    // expected URL is built from each request's own Host header, so a proof captured for one backend
    // would verify at a second backend that loads the same token secrets and is reached under a
    // different Host. Unset = the request's origin (single-origin dev/demo).
    val tokenPublicOrigin = com.example.pinvault.server.service.ServerEnv.get("PINVAULT_TOKEN_PUBLIC_ORIGIN")?.trim()?.takeIf { it.isNotEmpty() }
    // PINVAULT_TOKEN_ANOMALY=warn|refuse: the mock hosts count each device's token use and report a
    // device over a limit, whose next rounds raise token_anomaly (ATTESTATION.md §5.2).
    val tokenAnomalyAction = when (com.example.pinvault.server.service.ServerEnv.get("PINVAULT_TOKEN_ANOMALY")?.trim()?.lowercase()) {
        null, "", "off" -> null
        "warn" -> com.example.pinvault.server.service.attestation.TokenAnomalyAction.WARN
        "refuse" -> com.example.pinvault.server.service.attestation.TokenAnomalyAction.REFUSE
        else -> error("PINVAULT_TOKEN_ANOMALY must be off, warn or refuse (got '${com.example.pinvault.server.service.ServerEnv.get("PINVAULT_TOKEN_ANOMALY")}')")
    }
    val tokenAnomalyDetector = tokenAnomalyAction?.let {
        com.example.pinvault.server.service.attestation.TokenAnomalyDetector(
            windowSeconds = com.example.pinvault.server.service.ServerEnv.get("PINVAULT_TOKEN_ANOMALY_WINDOW_SECONDS")?.trim()?.toLongOrNull()
                ?: com.example.pinvault.server.service.attestation.TokenAnomalyDetector.DEFAULT_WINDOW_SECONDS,
            maxAddresses = com.example.pinvault.server.service.ServerSettingsCatalog.number("PINVAULT_TOKEN_ANOMALY_MAX_ADDRESSES").toInt(),
            maxRequests = com.example.pinvault.server.service.ServerSettingsCatalog.number("PINVAULT_TOKEN_ANOMALY_MAX_REQUESTS").toInt()
        )
    }
    val attestationAnomalyTtl = com.example.pinvault.server.service.ServerSettingsCatalog.number("ATTESTATION_ANOMALY_TTL_SECONDS", strict = true)
    val attestationPolicyStore = com.example.pinvault.server.store.AttestationPolicyStore(db)
    val attestedDeviceStore = com.example.pinvault.server.store.AttestedDeviceStore(db)
    // PINVAULT_TOKEN_ALG: ES256 (default since 2.4.2) signs PinVault-Tokens with an EC key that never
    // leaves the server — backends verify with the public key (GET /api/v1/attestation/jwks); HS256 keeps
    // the shared secret for backends not moved yet. The keys are encrypted at rest; the first is made on
    // first use, and a server switched to another algorithm rotates once (the old key keeps verifying).
    val tokenAlg = when (com.example.pinvault.server.service.ServerEnv.get("PINVAULT_TOKEN_ALG")?.trim()?.uppercase()) {
        null, "", "ES256" -> com.example.pinvault.server.service.attestation.PinVaultToken.ALG_ES256
        "HS256" -> com.example.pinvault.server.service.attestation.PinVaultToken.ALG_HS256
        else -> error("PINVAULT_TOKEN_ALG must be ES256 or HS256 (got '${com.example.pinvault.server.service.ServerEnv.get("PINVAULT_TOKEN_ALG")}')")
    }
    val attestationTokenSecretStore = com.example.pinvault.server.store.AttestationTokenSecretStore(db, atRestCipher, alg = tokenAlg)
    println("PINVAULT_TOKEN_ALG=$tokenAlg" + if (tokenAlg == com.example.pinvault.server.service.attestation.PinVaultToken.ALG_HS256)
        " — every backend that verifies tokens holds the secret that signs them; ES256 gives them the public key only" else "")
    // Sealed secrets the password at hand cannot open stop the start here, like
    // the other secret checks: not a server that signs tokens with ciphertext.
    attestationTokenSecretStore.checkReadable()
    // Repeated rejections of a device with the same verdict, and repeated key mismatches: summarised per minute.
    val attestationRejections = com.example.pinvault.server.service.AuthFailureRecorder(
        auditLog, action = "attestation_rejected", what = "Attestation rejected",
        attemptsLabel = "repeated attestation rejection"
    )
    // Play Integrity (ATTESTATION.md §11), optional: with the Play Console response keys
    // (PLAY_INTEGRITY_DECRYPTION_KEY / _VERIFICATION_KEY) the server verifies the Google
    // verdict a report carries and raises play_integrity / play_integrity_missing;
    // without them the token is stored and nothing is raised.
    val playIntegrity = com.example.pinvault.server.service.attestation.PlayIntegrityVerifier.fromEnv(
        fallbackPackageNames = userAuthAttestation.packageNames
    )
    val attestationService = com.example.pinvault.server.service.attestation.AttestationService(
        attestationPolicyStore, attestedDeviceStore, attestationTokenSecretStore,
        nonces = com.example.pinvault.server.service.attestation.AttestationNonces(ttlSeconds = attestationNonceTtl),
        defaults = attestationDefaults, keyPolicy = attestationKeyPolicy, verifier = { userAuthAttestation },
        isDeviceRevoked = { id -> clientIdentityStore.isDeviceRevoked(id) },
        audit = auditLog, rejections = attestationRejections, deviceLimit = attestationDeviceLimit,
        playIntegrity = playIntegrity,
        appAttest = appAttest,
        // ATTESTATION_MIN_IOS_VERSION / ATTESTATION_IOS_TEAM_IDS: what an iOS report is held to.
        ios = com.example.pinvault.server.service.attestation.IosAttestationRules.fromEnv(),
        // A newer signing-key set resets the devices' config watermarks: config_rollback starts again under it.
        keySetVersion = { signingKeySetService.currentVersion() },
        // ATTESTATION_FRESH_INTERVAL_SECONDS / _GRACE_SECONDS: a fresh key attestation now and then (§3.1).
        fresh = com.example.pinvault.server.service.attestation.FreshAttestationSettings.fromEnv(),
        anomalyTtlSeconds = attestationAnomalyTtl
    )
    // The per-device table holds the fleet (ATTESTATION_DEVICE_LIMIT + a quarter, or ATTESTATION_DEVICE_RATE_KEYS): every device is counted.
    val attestationLimits = com.example.pinvault.server.route.AttestationLimits.of(attestationRateLimit, attestationDeviceRateLimit,
        deviceKeys = com.example.pinvault.server.service.RateLimiter.identityTableSize(
            if (attestationDeviceLimit == 0) 0 else perConfigApi(attestationDeviceLimit, configApisAtStart), name = "ATTESTATION_DEVICE_RATE_KEYS"))
    // Settings export / import (route/SettingsTransferRoutes.kt): the handler and the approval card plan with it.
    val settingsTransfer = com.example.pinvault.server.service.SettingsTransfer(
        pinConfigStore, historyStore, com.example.pinvault.server.service.ServerSettingsStore.forDbPath(dbPath), configApiRegistry,
        configApis = {
            configApiManager.getAll().map { com.example.pinvault.server.service.SettingsTransfer.ApiInfo(it.id, it.port, it.mode, true) } +
                configApiManager.getAllStopped().map { com.example.pinvault.server.service.SettingsTransfer.ApiInfo(it.id, it.port, it.mode, false) }
        },
        addStopped = { id, port, mode -> configApiManager.addStopped(id, port, mode, serverKeystorePath.absolutePath) },
        hostAcl = deviceHostAclStore, vaultFiles = vaultFileStore, attestation = attestationService,
        attestationPolicies = attestationPolicyStore, enrollmentPolicies = enrollmentPolicyStore, liveGate = liveGate, audit = auditLog
    )
    // Built here, not with the approval service above: its cards need the attestation service.
    changeDescriber = com.example.pinvault.server.service.ChangeDescriber(
        pinConfigStore, certPlanner, liveGate, ::stateHash, vaultFileStore, vaultTokenStore, audit = auditLog,
        snapshots = pinSnapshotStore,
        // The cards of a settings save and of an attestation policy / device change read what the handlers read.
        settingsSaved = { com.example.pinvault.server.service.ServerSettingsStore.forDbPath(dbPath).values() },
        attestation = attestationService, attestedDevices = attestedDeviceStore,
        hostAcl = deviceHostAclStore,
        // The key a device_key_reset card names (and must still be the one removed).
        deviceKeyOf = { scope, deviceId, userAuth ->
            (if (userAuth) devicePublicKeyStore.userAuthKeys() else devicePublicKeyStore).get(deviceId, scope)?.publicKeyPem
        },
        settingsTransfer = settingsTransfer,
        // A key-set card says what each generation of apps would make of the set.
        keySetVerdicts = signingKeySetService::verdicts,
        regenerateCurve = { signingService.regenerateCurve },
        // Which running API a start on a port would stop.
        portHolder = { port -> configApiManager.getAll().firstOrNull { it.port == port }?.id },
        // The upload handler's own refusal, made when the upload is requested.
        clientCerts = clientCertStore,
        clientIdInUse = { id ->
            when {
                clientCertStore.activeHolderOf(id, exceptId = id) != null ->
                    "Client id $id is the device id identity ${clientCertStore.activeHolderOf(id, exceptId = id)} is enrolled for: revoke it first, or use another id"
                clientCertStore.get(id)?.revoked == false || clientIdentityStore.get(id)?.revoked == false ->
                    "Client id $id is an active identity: revoke and forget it first, or use another id"
                certService.getTrustStore()?.containsAlias(id.lowercase()) == true ->
                    "The mTLS truststore already has an entry under $id: use another id"
                else -> null
            }
        }
    )
    println("ATTESTATION_ENABLED=${if (attestationEnabled) "true" else "false"}, ATTESTATION_KEY_POLICY=${attestationKeyPolicy.name.lowercase()}, " +
        "ATTESTATION_POLICY_DEFAULT=${attestationDefaults.profile} (token ${attestationDefaults.tokenTtlSeconds} s, re-attest every " +
        "${attestationDefaults.attestIntervalSeconds} s, reasons ${if (attestationDefaults.revealReasons) "revealed" else "hidden"}), " +
        "nonce ${attestationNonceTtl} s, limits $attestationRateLimit/address and $attestationDeviceRateLimit/device per 10 min" +
        (if (mockHostRequireToken) ", mock hosts require PinVault-Token" else "") +
        (if (mockHostRequireToken && tokenRequireCertBinding) " bound to the client certificate" else "") +
        (if (mockHostRequireToken && tokenRequireProof) " with a PinVault-Proof per request" else "") +
        (tokenAnomalyDetector?.let { d -> ", token anomalies (${tokenAnomalyAction!!.name.lowercase()}: > ${d.maxAddresses} addresses or > ${d.maxRequests} requests per ${d.windowSeconds} s, flag for $attestationAnomalyTtl s)" } ?: "") +
        attestationService.fresh.let { f ->
            if (f.enabled) ", fresh key attestation every ${f.intervalSeconds} s (overdue after ${f.graceSeconds} s more)" else ", no fresh key attestation"
        })
    if (playIntegrity != null) {
        println("PLAY_INTEGRITY: verifying play-integrity verdicts locally (device level ${playIntegrity.deviceLevel.name.lowercase()}, " +
            "app recognized ${if (playIntegrity.requireAppRecognized) "required" else "not required"}, packages " +
            (if (playIntegrity.packageNames.isEmpty()) "any" else playIntegrity.packageNames.joinToString()) +
            ", token at most ${playIntegrity.tokenMaxAgeSeconds} s old, verdict kept ${playIntegrity.verdictMaxAgeSeconds} s, a pass covers " +
            "rounds without a token for ${playIntegrity.stalePassSeconds} s, nonce ${if (playIntegrity.requireV2) "v2 only" else "v2 (v1 with a warning)"}" +
            (if (playIntegrity.requireLicensed) ", LICENSED required" else "") + ")")
        if (playIntegrity.packageNames.isEmpty()) {
            System.err.println("WARNING: PLAY_INTEGRITY_PACKAGE_NAMES and ATTESTATION_PACKAGE_NAMES are both empty — a Play Integrity " +
                "verdict for any app whose developer holds these keys passes. Set the package name.")
        }
    } else {
        println("PLAY_INTEGRITY: off (set PLAY_INTEGRITY_DECRYPTION_KEY and PLAY_INTEGRITY_VERIFICATION_KEY to verify Google verdicts)")
    }
    if (appAttest != null) {
        // The fingerprint lets the operator compare the file with the root Apple publishes.
        println("APP_ATTEST: verifying app-attest verdicts locally (apps ${appAttest.appIds.joinToString()}, environment " +
            "${appAttest.environment.wire}, verdict kept ${appAttest.verdictMaxAgeSeconds} s, client data " +
            "${if (appAttest.requireV2) "v2 only" else "v2 (v1 with a warning)"}; root " +
            appAttest.roots.joinToString { "${it.subjectX500Principal.name} SHA-256 ${com.example.pinvault.server.service.attestation.AttestationService.sha256Hex(it.encoded)}" } + ")" +
            "; stands in for the Android chain where enforce asks for one (enrollment, user-auth keys, attestation registration)")
    } else {
        println("APP_ATTEST: off (set APP_ATTEST_APP_IDS and APP_ATTEST_ROOT_CA_FILE to verify Apple App Attest)")
    }
    if (mockHostRequireToken) {
        mockServerManager.tokenVerifier = {
            keys = { attestationTokenSecretStore.verificationKeys() }
            // The audience is required: MOCK_HOST_TOKEN_AUDIENCES, or every Config API this server runs.
            audiences = mockHostTokenAudiences?.let { fixed -> { fixed } } ?: { configApiManager.getAll().map { it.id }.toSet() }
            requireCertBinding = tokenRequireCertBinding
            requireProof = tokenRequireProof
            proofReplay = com.example.pinvault.server.service.attestation.PinVaultProof.ReplayCache(perKeyLimit = proofPerKeyLimit)
            publicOrigin = tokenPublicOrigin
            tokenAnomalyDetector?.let { detector ->
                anomaly = detector
                anomalyAction = tokenAnomalyAction!!
                onAnomaly = { claims, found, address ->
                    attestationService.reportAnomaly(claims.audience, claims.deviceId, "${found.kind}: ${found.addresses} addresses, ${found.requests} requests in ${found.windowSeconds} s",
                        kotlinx.serialization.json.buildJsonObject {
                            put("kind", kotlinx.serialization.json.JsonPrimitive(found.kind))
                            put("addresses", kotlinx.serialization.json.JsonPrimitive(found.addresses))
                            put("requests", kotlinx.serialization.json.JsonPrimitive(found.requests))
                            put("windowSeconds", kotlinx.serialization.json.JsonPrimitive(found.windowSeconds))
                            put("lastAddress", kotlinx.serialization.json.JsonPrimitive(address))
                            put("reportedBy", kotlinx.serialization.json.JsonPrimitive("mock-host"))
                        }, actor = "mock-host", ip = address)
                }
            }
        }
    }

    // Shutdown hook
    Runtime.getRuntime().addShutdownHook(Thread {
        mockServerManager.stopAll()
        configApiManager.stopAll()
    })

    // Background cert expiry check (every 6 hours). Expiring and expired
    // certificates are also audited — and pushed to the webhook — once a day
    // per host, so nobody has to be looking at the dashboard to hear about it.
    val lastExpiryNotice = java.util.concurrent.ConcurrentHashMap<String, java.time.LocalDate>()
    fun checkCertExpiry() {
        certExpiryMonitor.logWarnings()
        val today = java.time.LocalDate.now()
        certExpiryMonitor.checkAll().filter { it.level != "ok" }.forEach { cert ->
            val key = "${cert.kind}|${cert.configApiId}|${cert.hostname}"
            if (lastExpiryNotice.put(key, today) != today) {
                val vault = cert.kind == com.example.pinvault.server.service.CertExpiryMonitor.KIND_VAULT_FILE
                val what = when (cert.kind) {
                    com.example.pinvault.server.service.CertExpiryMonitor.KIND_HOST -> "certificate"
                    com.example.pinvault.server.service.CertExpiryMonitor.KIND_VAULT_FILE -> "vault file"
                    else -> cert.kind.replace('_', ' ') + " certificate"
                }
                auditLog.record(
                    if (vault) "vault_file_expiring" else "cert_expiring",
                    if (cert.level == "expired") "${cert.hostname}: $what EXPIRED (${cert.validUntil})"
                    else "${cert.hostname}: $what expires in ${cert.daysRemaining} day(s) (${cert.validUntil})",
                    configApiId = cert.configApiId, target = cert.hostname, actor = "system",
                    detail = kotlinx.serialization.json.buildJsonObject {
                        put("kind", kotlinx.serialization.json.JsonPrimitive(cert.kind))
                        put("level", kotlinx.serialization.json.JsonPrimitive(cert.level))
                        put("validUntil", kotlinx.serialization.json.JsonPrimitive(cert.validUntil))
                        put("daysRemaining", kotlinx.serialization.json.JsonPrimitive(cert.daysRemaining))
                    }
                )
            }
        }
    }
    Thread {
        while (true) {
            try { Thread.sleep(6 * 60 * 60 * 1000L) } catch (_: InterruptedException) { break }
            try { checkCertExpiry() } catch (e: Exception) { println("Cert expiry check failed: ${e.message}") }
        }
    }.apply { isDaemon = true; name = "cert-expiry-checker" }.start()
    // Initial check on startup
    try { checkCertExpiry() } catch (e: Exception) { println("Cert expiry check failed: ${e.message}") }

    // Restarts every running mTLS listener against the current truststore file.
    //
    // A listener reads the truststore once, at start: adding a certificate to
    // the file afterwards does not make the running listener trust it, and
    // removing one does not make it stop. Enrollment and revocation already did
    // this; `POST /api/v1/client-certs/generate` and `/upload` wrote the file
    // and stopped there, so a client connecting with a certificate the operator
    // had just downloaded was rejected with "certificate unknown" until someone
    // restarted the server. All four paths now go through here.
    //
    // `restartMocks` is kept for the callers' signature; the mock mTLS hosts
    // are always restarted with the Config APIs now (see the assignment below).
    //
    // Declared as a captured `var` and assigned right after `configApiModuleFor`
    // below: the helper needs that function, and the enrollment callback inside
    // that function needs the helper. Kotlin local functions cannot
    // forward-reference, so the two are tied together through this holder.
    var refreshMtlsTrust: (reason: String, restartMocks: Boolean) -> Unit = { _, _ -> }

    // Who is refused on every listener that trusts the client CA: a revoked
    // identity, or a certificate over a key retired with a forgotten one. The
    // handshake accepts any certificate the CA issued until it expires, so the
    // mTLS Config APIs and the mock mTLS hosts check it on every request.
    val revocationGate: com.example.pinvault.server.plugin.RevocationGateConfig.() -> Unit = {
        isRevoked = { id -> clientCertStore.get(id)?.revoked == true || clientIdentityStore.get(id)?.revoked == true }
        isRetiredKey = { cert -> clientIdentityStore.isRetired(certService.spkiSha256(cert.publicKey)) }
        // The CN is believed only for the certificate on record for that id: a leaf
        // signed by an old per-certificate anchor naming another id is refused.
        isOnRecord = { id, cert -> com.example.pinvault.server.route.presentedLeafOnRecord(id, cert, clientCertStore, clientIdentityStore) }
        refusals = revokedRefusals
    }
    mockServerManager.revocationGate = revocationGate

    // Config API routing modülü — her API kendi configApiId ve mode'uyla scoped
    fun configApiModuleFor(configApiId: String, mode: String = "tls"): Application.() -> Unit = {
        // Device-facing header hardening (S-8): nosniff always, HSTS on the TLS
        // response. No CSP/XFO here — these listeners serve JSON, not HTML.
        install(com.example.pinvault.server.plugin.ApiSecurityHeaders)
        // An address that keeps being refused is cut off before anything is read or parsed.
        install(com.example.pinvault.server.plugin.DeviceRefusalLimit) {
            limiter = refusalLimiter
            refusals = refusalCutOffs
        }
        // Device-facing bodies are a few hundred bytes; refuse big ones unread.
        install(com.example.pinvault.server.plugin.ClientBodyLimit)
        // ...and the admin routes served here (CONFIG_API_ADMIN_ROUTES) have the admin cap.
        installAdminBodyLimit(adminUploadMaxBytes, vaultMaxFileBytes)
        // An iPhone cannot read a 403 on a connection that asked for its certificate.
        if (mode == "mtls") install(com.example.pinvault.server.plugin.ForbiddenAsConflict)
        // The handshake trusts the client CA, revocation is checked here, per request.
        if (mode == "mtls") install(com.example.pinvault.server.plugin.RevocationGate, revocationGate)
        // ...and X-Device-Id may only name the device the certificate belongs to.
        if (mode == "mtls") install(com.example.pinvault.server.plugin.DeviceIdBinding) {
            isBound = { certClientId, deviceId -> com.example.pinvault.server.route.certificateBoundTo(certClientId, deviceId, clientCertStore) }
            refusals = deviceIdRefusals
        }
        installGovernance(management = false)
        routing {
            certificateConfigRoutes(configApiId, pinConfigStore, historyStore, connectionStore, signingService, clientDeviceStore, certService, enrollmentTokenStore, clientCertStore, mockServerManager, hostClientCertStore, onClientCertEnrolled = {
                // Enrollment sonrası mTLS Config API'leri ve mock mTLS sunucularını
                // restart et (yeni truststore ile) — art arda gelen kayıtlar tek bir
                // restart'ta birleştirilir (CoalescedRestart).
                refreshMtlsTrust("new truststore", true)
            }, enrollmentMode = enrollmentMode, configApiMode = mode,
                deviceHostAclStore = deviceHostAclStore, requireHostCertGrant = requireHostCertGrant,
                signedConfigService = signedConfigService, keySetService = signingKeySetService,
                liveGate = liveGate, audit = auditLog,
                clientIdentityStore = clientIdentityStore,
                clientCertTtl = { java.time.Duration.ofDays(clientCertTtlDays) },
                testTtlOverride = testTtlOverride,
                renewLimiter = renewLimiter, renewFailures = renewFailures,
                policyEnrollment = com.example.pinvault.server.route.PolicyEnrollment(
                    configApiId, enrollmentPolicyStore, certService, clientIdentityStore, clientCertStore,
                    auditLog, policyRefusals,
                    ttlFor = { id -> testTtlOverride?.invoke(id) ?: java.time.Duration.ofDays(clientCertTtlDays) },
                    pendingTtl = enrollmentRequestTtl, openMaxPending = openMaxPending, openLimiter = openLimiter,
                    attestation = enrollmentAttestation, limits = enrollmentLimits,
                    integrity = enrollmentIntegrity
                ),
                reportLimits = reportLimits, enrollRefusals = enrollRefusals,
                enrollmentAttestation = enrollmentAttestation, enrollmentIntegrity = enrollmentIntegrity,
                p12Enrollment = enrollmentP12,
                enrollmentLimits = enrollmentLimits, renewIdentityLimiter = renewIdentityLimiter)
            hostRoutes(configApiId, pinConfigStore, hostStore, historyStore, certService, mockServerManager, hostClientCertStore,
                liveGate = liveGate, audit = auditLog, planner = certPlanner, maxUploadBytes = adminUploadMaxBytes)
            vaultRoutes(configApiId, vaultFileStore, vaultDistStore, vaultTokenStore,
                devicePublicKeyStore, vaultTokenService, vaultEncryptionService, signingService,
                // token_mtls: binds the presented client cert to X-Device-Id.
                clientCertStore = clientCertStore,
                // Dashboard's "vault enabled" switch. Read per request so the
                // toggle takes effect without restarting this listener.
                vaultEnabledProvider = { configApiRegistry.isVaultEnabled(configApiId) },
                signedConfigService = signedConfigService,
                // E2E key registration: who set or replaced which device's key.
                audit = auditLog, keyRefusals = keyRefusals,
                keyLimiter = keyLimiter, maxDeviceKeys = deviceKeyLimit,
                // A certificate alternating keys: per identity.
                keyReplacementLimiter = enrollmentLimits.keyReplacements,
                // A revoked device gets no token, end_to_end or user_auth file, on any listener.
                deviceRevoked = { id -> clientIdentityStore.isDeviceRevoked(id) },
                // User-auth keys: Android Key Attestation (USER_AUTH_ATTESTATION), an
                // iPhone's App Attest in its place when APP_ATTEST_APP_IDS is set.
                userAuthAttestation = userAuthAttestation, userAuthAttestationMode = userAuthAttestationMode,
                appAttest = appAttest,
                // Device ids a certificate proved it acts for: what revocation cuts off.
                deviceProven = { clientId, deviceId, proof -> clientIdentityStore.recordDeviceProof(clientId, deviceId, proof) },
                // Downloads at once per source address (VAULT_DOWNLOAD_CONCURRENCY, 0 = unlimited)
                // and in total (VAULT_DOWNLOAD_CONCURRENCY_TOTAL).
                downloadSlots = vaultDownloadSlots, downloadSlotsTotal = vaultDownloadTotal,
                reportLimits = reportLimits, maxFileBytes = vaultMaxFileBytes)
            // Attestation: the device endpoints (ATTESTATION_ENABLED), and the admin
            // API as every other admin route here (admin key; off with CONFIG_API_ADMIN_ROUTES=off).
            if (attestationEnabled) {
                attestationRoutes(configApiId, attestationService, pinConfigStore, signedConfigService,
                    deviceHostAclStore = deviceHostAclStore, limits = attestationLimits,
                    // The body's deviceId is held to the rule DeviceIdBinding holds X-Device-Id to.
                    isBound = { certClientId, deviceId -> com.example.pinvault.server.route.certificateBoundTo(certClientId, deviceId, clientCertStore) },
                    isProven = { certClientId, deviceId -> com.example.pinvault.server.route.certificateProvenFor(certClientId, deviceId, clientCertStore) })
            }
            attestationAdminRoutes(attestationService, attestationPolicyStore, attestedDeviceStore, attestationTokenSecretStore, auditLog)
            get("/health") {
                call.respond(mapOf("status" to "ok"))
            }
        }
    }

    // See the declaration above for why this is assigned here rather than
    // declared as a local function.
    //
    // Every request goes through one CoalescedRestart: the first runs at once,
    // those that follow within MTLS_RESTART_MIN_INTERVAL_SECONDS are folded into
    // a single restart when the interval is over. A run of server-made P12
    // enrollments (each one changes the truststore) used to restart every mTLS
    // listener once per request, and could keep them down. Mock mTLS hosts are
    // always restarted with the Config APIs — they read the same truststore.
    val mtlsRestarts = com.example.pinvault.server.service.CoalescedRestart(minIntervalMs = mtlsRestartMinIntervalMs) { reason ->
        configApiManager.getAll().filter { it.mode == "mtls" }.forEach { api ->
            println("Restarting mTLS Config API: ${api.id} ($reason)")
            configApiManager.start(
                api.id, api.port, api.mode, api.keystorePath,
                certService.getTrustStoreFile()?.absolutePath,
                configApiModuleFor(api.id, api.mode)
            )
        }
        mockServerManager.restartMtlsServers(certService)
    }
    refreshMtlsTrust = { reason, _ -> mtlsRestarts.request(reason) }

    // Varsayılan TLS config API başlat
    pinConfigStore.ensureConfigExists("default-tls")
    // The default listener is mounted directly here rather than through
    // POST /api/v1/config-apis/start, so nothing ever created its config_apis
    // row. Without one, per-scope settings keyed on that table — today the
    // vault_enabled switch — had nothing to update and answered 404 on the
    // very scope the sample app uses (E2E C09). Registering it here keeps the
    // registry complete; an existing row's vault_enabled is preserved.
    configApiRegistry.ensureRegistered("default-tls", httpsPort, "tls")
    configApiManager.start(
        id = "default-tls",
        port = httpsPort,
        mode = "tls",
        keystorePath = serverKeystorePath.absolutePath,
        configModule = configApiModuleFor("default-tls", "tls")
    )

    // Recovery listener: renewal only, its own CA-signed certificate. Checked
    // twice a day; a certificate within 30 days of expiry is reissued and the
    // listener restarted — apps pin the CA, so nothing changes for them.
    val recoveryListener = if (recoveryPort > 0) {
        com.example.pinvault.server.service.RecoveryListener(certService, recoveryPort) {
            clientCertRenewalRoute(
                "recovery", certService, clientIdentityStore,
                { clientId: String -> testTtlOverride?.invoke(clientId) ?: java.time.Duration.ofDays(clientCertTtlDays) },
                renewLimiter, renewFailures, auditLog, identityLimiter = renewIdentityLimiter
            )
        }.also { listener ->
            listener.start()
            java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "recovery-cert-refresh").apply { isDaemon = true } }
                .scheduleAtFixedRate({ runCatching { listener.refresh() }.onFailure { it.printStackTrace() } }, 12, 12, java.util.concurrent.TimeUnit.HOURS)
        }
    } else null

    // The Config API's own certificate: self-signed, one year, and its pins are the
    // apps' bootstrap pins. Checked a minute after start (a server that was down
    // when it ran out renews at once) and then twice a day; within
    // CONFIG_API_CERT_RENEW_DAYS (30) of its end it is reissued over the SAME key
    // and the listeners serving it restart — pins and backup unchanged.
    // CONFIG_API_CERT_AUTO_RENEW=false leaves it to "Renew (same key)" by hand.
    run {
        val env = com.example.pinvault.server.service.ServerEnv
        if (env.get("CONFIG_API_CERT_AUTO_RENEW")?.trim()?.lowercase() == "false") {
            println("Config API certificate auto-renewal: off (CONFIG_API_CERT_AUTO_RENEW=false)")
            return@run
        }
        val days = env.get("CONFIG_API_CERT_RENEW_DAYS")?.trim()?.toLongOrNull()?.takeIf { it in 1..300 }
            ?: com.example.pinvault.server.service.ConfigApiCertAutoRenew.DEFAULT_RENEW_DAYS
        val autoRenew = com.example.pinvault.server.service.ConfigApiCertAutoRenew(
            certPlanner, serverTlsPins, java.time.Duration.ofDays(days), auditLog,
            reload = {
                // The management HTTPS listener loaded the keystore at start and
                // cannot be restarted on its own: say so where operators look.
                if (managementHttpsCert.get() != null) {
                    val until = managementHttpsCert.get()?.notAfter?.toInstant()
                    println("MANAGEMENT_HTTPS_PORT still serves the previous certificate (valid until $until): restart the server")
                    auditLog.record(
                        "bootstrap_cert_restart_required",
                        "The Config API certificate was renewed; MANAGEMENT_HTTPS_PORT keeps serving the previous one (valid until " +
                            "${until?.toString()?.take(10)}) until the server restarts",
                        actor = "system", ip = ""
                    )
                }
                val keystore = serverKeystorePath.absolutePath
                configApiManager.getAll().filter { it.keystorePath == keystore }.forEach { api ->
                    if (api.mode == "mtls") {
                        // The mTLS restarts are coalesced (truststore changes); join them.
                        mtlsRestarts.request("Config API certificate renewed")
                    } else {
                        println("Restarting Config API ${api.id}: its certificate was renewed")
                        configApiManager.start(api.id, api.port, api.mode, api.keystorePath, null, configApiModuleFor(api.id, api.mode))
                    }
                }
            }
        )
        java.util.concurrent.Executors.newSingleThreadScheduledExecutor { r -> Thread(r, "config-api-cert-renew").apply { isDaemon = true } }
            .scheduleAtFixedRate({ autoRenew.runOnce() }, 1, 12 * 60, java.util.concurrent.TimeUnit.MINUTES)
        println("Config API certificate auto-renewal: on, $days days before it runs out")
    }

    // DB'deki config API'leri ve mock server'ları auto-start et
    data class ApiToStart(val id: String, val port: Int, val mode: String)
    data class MockToStart(val hostname: String, val keystorePath: String, val port: Int, val mtls: Boolean)

    val apisToStart = mutableListOf<ApiToStart>()
    val mocksToStart = mutableListOf<MockToStart>()

    db.connection().use { conn ->
        conn.prepareStatement("SELECT id, port, mode FROM config_apis WHERE auto_start = 1").use { stmt ->
            val rs = stmt.executeQuery()
            while (rs.next()) apisToStart.add(ApiToStart(rs.getString("id"), rs.getInt("port"), rs.getString("mode")))
        }
        conn.prepareStatement("SELECT hostname, keystore_path, mock_server_port, mock_server_mtls FROM hosts WHERE mock_server_port IS NOT NULL AND keystore_path IS NOT NULL").use { stmt ->
            val rs = stmt.executeQuery()
            while (rs.next()) mocksToStart.add(MockToStart(rs.getString("hostname"), rs.getString("keystore_path"), rs.getInt("mock_server_port"), rs.getInt("mock_server_mtls") == 1))
        }
    }

    // Registered but not started (a settings import creates them so): listed as stopped.
    configApiRegistry.rows().filter { !it.autoStart && it.id != "default-tls" }
        .forEach { configApiManager.addStopped(it.id, it.port, it.mode, serverKeystorePath.absolutePath) }

    for (api in apisToStart) {
        if (api.id != "default-tls" && !configApiManager.isRunning(api.id)) {
            try {
                val trustPath = if (api.mode == "mtls") certService.getTrustStoreFile()?.absolutePath?.takeIf { File(it).exists() } else null
                pinConfigStore.ensureConfigExists(api.id)
                configApiManager.start(api.id, api.port, api.mode, serverKeystorePath.absolutePath, trustPath, configApiModuleFor(api.id, api.mode))
                println("Auto-started config API: ${api.id} on port ${api.port} (${api.mode})")
            } catch (e: Exception) {
                println("Failed to auto-start config API ${api.id}: ${e.message}")
            }
        }
    }

    for (mock in mocksToStart) {
        if (!mockServerManager.isRunning(mock.hostname)) {
            try {
                // An mTLS mock comes back as one, or not at all: never as a TLS mock that lets
                // anyone in (startInMode — the same call a certificate change restarts mocks with).
                mockServerManager.startInMode(mock.hostname, mock.port, mock.keystorePath, mock.mtls, certService)
                println("Auto-started mock server: ${mock.hostname} on port ${mock.port} (${if (mock.mtls) "mTLS" else "TLS"})")
            } catch (e: Exception) {
                println("Failed to auto-start mock ${mock.hostname}: ${e.message}")
            }
        }
    }

    // Management server: dashboard, admin API and the device report endpoints.
    // With MANAGEMENT_HTTPS_PORT set, the same application also listens over TLS
    // with the server's own certificate — the one apps already pin — so devices
    // send their reports, and remote admins reach the dashboard, without
    // anything crossing the network in the clear. The sample host then
    // publishes the plain HTTP port on this machine only.
    val managementHttpsPort = com.example.pinvault.server.service.ServerEnv.get("MANAGEMENT_HTTPS_PORT")?.toIntOrNull()?.takeIf { it > 0 }
    // This listener is plain HTTP: listen on this machine only, unless
    // MANAGEMENT_BIND says where else (a container needs 0.0.0.0 and a
    // host-side publish on 127.0.0.1). Without admin keys the network is the
    // only thing between a stranger and the admin API; with keys the default
    // used to be every interface, and an X-API-Key read off the wire is an
    // admin for good (CleartextGuard covers the device endpoints only).
    val anonymousAdmin = adminRegistry.isEmpty
    val managementBind = managementBindAddress(com.example.pinvault.server.service.ServerEnv.get("MANAGEMENT_BIND"))
    if (com.example.pinvault.server.service.ServerEnv.get("MANAGEMENT_BIND").isNullOrBlank()) {
        println("Management API (plain HTTP) listens on 127.0.0.1:$httpPort only. For admins on other machines set " +
            "MANAGEMENT_HTTPS_PORT (TLS with the server certificate), or MANAGEMENT_BIND=0.0.0.0 behind something that " +
            "terminates TLS (a reverse proxy, a container published on 127.0.0.1).")
    }
    val bindsEverywhere = runCatching { java.net.InetAddress.getByName(managementBind).isAnyLocalAddress }.getOrDefault(false)
    val bindsLoopback = runCatching { java.net.InetAddress.getByName(managementBind).isLoopbackAddress }.getOrDefault(false)
    if (anonymousAdmin && !bindsLoopback) {
        System.err.println("WARNING: ALLOW_ANONYMOUS_ADMIN=true with MANAGEMENT_BIND=$managementBind — the admin API has no key and is not " +
            "limited to this machine by its address. It answers only connections from loopback (or ANONYMOUS_ADMIN_PEERS, e.g. a container's gateway) " +
            "addressed to localhost (or MANAGEMENT_ALLOWED_HOSTS); the Config API ports serve no admin route.")
    }
    // Refused cross-site / wrong-Host admin requests: one audit entry a minute at most.
    val browserRefusals = com.example.pinvault.server.service.AuthFailureRecorder(
        auditLog, action = "admin_request_refused", what = "Admin request refused",
        attemptsLabel = "refused admin request"
    )
    com.example.pinvault.server.plugin.BrowserGuardRefusals.listener = { remote, method, path, reason ->
        browserRefusals.report(remote, method, path, reason = reason)
    }
    embeddedServer(Netty, applicationEnvironment {}, configure = {
        // Browsers talk to this listener: HTTP/1.1 only, or a dashboard request
        // without a body never ends over HTTP/2 (ListenerProtocols.kt).
        http1Only()
        connector { host = managementBind; port = httpPort }
        // A specific address leaves loopback out: the approval replay and the
        // container health check still reach the server on 127.0.0.1.
        if (!bindsEverywhere && !bindsLoopback) connector { host = "127.0.0.1"; port = httpPort }
        if (managementHttpsPort != null) {
            val keyStore = com.example.pinvault.server.service.ServerKeyStores.load(serverKeystorePath, CertificateService.KEYSTORE_PASSWORD.toCharArray())
            managementHttpsCert.set(keyStore.getCertificate("server") as? java.security.cert.X509Certificate)
            sslConnector(
                keyStore = keyStore,
                keyAlias = "server",
                keyStorePassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() },
                privateKeyPassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() }
            ) { host = managementBind; port = managementHttpsPort }
            println("Management API also on https://$managementBind:$managementHttpsPort (server certificate)")
        }
    }) {
        install(ContentNegotiation) {
            json(Json {
                prettyPrint = true
                encodeDefaults = true
                ignoreUnknownKeys = true
            })
        }
        // Security headers (M-05), no Server header, HSTS on the TLS port (SecurityHeaders.kt).
        install(com.example.pinvault.server.plugin.SecurityHeaders)
        install(CallLogging)
        // Before anything that decides on the path (auth allowlist, approval gate).
        install(com.example.pinvault.server.plugin.EncodedPathGuard)
        // The client's address behind a trusted proxy (TRUSTED_PROXIES), before
        // anything counts or records by address.
        install(com.example.pinvault.server.plugin.ClientAddress) { listener = com.example.pinvault.server.plugin.TrustedProxies.Listener.MANAGEMENT }
        // This server also listens on plain HTTP: the device endpoints that take a
        // token or hand out a key (the enrollment copy below) are served over TLS
        // only — MANAGEMENT_HTTPS_PORT, or a Config API port — or to this machine.
        install(com.example.pinvault.server.plugin.CleartextGuard)
        install(com.example.pinvault.server.plugin.DeviceRefusalLimit) {
            limiter = refusalLimiter
            refusals = refusalCutOffs
        }
        install(com.example.pinvault.server.plugin.ClientBodyLimit)
        // Admin JSON bodies and uploads: ADMIN_UPLOAD_MAX_BYTES; vault files VAULT_MAX_FILE_BYTES.
        installAdminBodyLimit(adminUploadMaxBytes, vaultMaxFileBytes)
        // Other pages in an admin's browser: cross-site writes, form posts, and —
        // without admin keys — DNS rebinding (the Host must name this machine).
        install(com.example.pinvault.server.plugin.AdminBrowserGuard) {
            requireLocalHost = anonymousAdmin
            listenerPorts = setOfNotNull(httpPort, managementHttpsPort)
            allowedHosts = com.example.pinvault.server.service.ServerEnv.get("MANAGEMENT_ALLOWED_HOSTS").orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }.toSet()
            allowedOrigins = com.example.pinvault.server.service.ServerEnv.get("ADMIN_ALLOWED_ORIGINS").orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }.toSet()
        }
        install(com.example.pinvault.server.plugin.ApiKeyAuth) {
            failureLimit = adminAuthFailureLimit
            failureLimiter = adminFailureLimiter
        }
        installGovernance(management = true)
        // A generic answer with an error id; the detail goes to the log (ErrorPages.kt).
        install(StatusPages) { genericErrors() }

        routing {
            // Management server: tüm config API'lerin verilerine erişim
            // configApiId query param ile scoped: ?configApiId=default-tls
            certificateConfigRoutes("default-tls", pinConfigStore, historyStore, connectionStore, signingService, clientDeviceStore, hostClientCertStore = hostClientCertStore, enrollmentMode = enrollmentMode, deviceHostAclStore = deviceHostAclStore,
                signedConfigService = signedConfigService, keySetService = signingKeySetService,
                liveGate = liveGate, audit = auditLog, reportLimits = reportLimits)
            signingAdminRoutes(
                signingService, signedConfigService, signingKeySetService,
                actorOf = { it.adminName() },
                onKeysChanged = { event, summary, actor -> auditLog.record(event, summary, actor = actor) }
            )
            governanceRoutes(adminRegistry, auditLog, auditStore, approvalService, liveGate, signedConfigService)
            chainScanRoutes(
                com.example.pinvault.server.service.ChainScanner(
                    liveGate, publiclyTrusted = { certService.isPubliclyTrusted(it) },
                    readUrl = { url -> certService.readServedChain(url).chain }
                ),
                configs = { pinConfigStore.loadAll() }, bootstrapPins = { serverTlsPins.pins }, audit = auditLog
            )
            hostRoutes("default-tls", pinConfigStore, hostStore, historyStore, certService, mockServerManager, hostClientCertStore,
                liveGate = liveGate, audit = auditLog, planner = certPlanner, maxUploadBytes = adminUploadMaxBytes)
            // V2: per-Config-API scoped vault admin endpoints under
            // /api/v1/config-apis/{configApiId}/vault/...  — no more global
            // "default-tls"-fixed vault mount on the management server.
            scopedVaultAdminRoutes(vaultFileStore, vaultDistStore, vaultTokenStore, vaultTokenService,
                publicKeyStore = devicePublicKeyStore, audit = auditLog, maxFileBytes = vaultMaxFileBytes)
            adminVaultRoutes(db, deviceHostAclStore, configApiRegistry, audit = auditLog)
            // Attestation policies, devices, stats and the PinVault-Token secrets (ATTESTATION.md §6).
            attestationAdminRoutes(attestationService, attestationPolicyStore, attestedDeviceStore, attestationTokenSecretStore, auditLog)
            // Settings export / import (a dry-run preview, then a gated write).
            settingsTransferRoutes(settingsTransfer, adminUploadMaxBytes)

            // /api/v1/config/{configApiId}[/update], /api/v1/management/hosts/{configApiId}/generate-cert
            managementConfigRoutes(pinConfigStore, historyStore, hostStore, certService, liveGate, auditLog, certPlanner)

            // Stored pin sets and the one-click restore (a new version with the old pins).
            pinSnapshotRoutes(pinSnapshotStore, pinConfigStore, historyStore, liveGate, auditLog)

            get("/health") {
                call.respond(mapOf("status" to "ok"))
            }

            get("/api/v1/enrollment-mode") {
                call.respondText(
                    """{"mode":"$enrollmentMode","tokenRequired":${enrollmentMode != "open"},"openApplications":${enrollmentPolicyStore.openPolicy()?.acceptsNewDevices() == true}}""",
                    ContentType.Application.Json
                )
            }

            // The Config API's own TLS certificate and its pins (the apps' bootstrap pins).
            serverTlsPinRoutes(serverTlsPins, certPlanner, httpsPort, auditLog, adminUploadMaxBytes)

            // The setup wizard: production checklist from the environment, and the
            // public values (pins, keys, ports) an app's PinVault config is made of.
            // The setup wizard's settings: saved for the next start, applied by a restart.
            serverSettingsRoutes(
                com.example.pinvault.server.service.ServerSettingsStore.forDbPath(dbPath), auditLog,
                restartSupervised = com.example.pinvault.server.service.ServerEnv.get("PINVAULT_RESTART_ON_EXIT")?.trim()?.lowercase() == "true"
            )
            setupRoutes(env = { com.example.pinvault.server.service.ServerEnv.all() }) {
                com.example.pinvault.server.route.SetupFacts(
                    configApis = configApiManager.getAll().map { com.example.pinvault.server.route.SetupFacts.Api(it.id, it.port, it.mode, true) } +
                        configApiManager.getAllStopped().map { com.example.pinvault.server.route.SetupFacts.Api(it.id, it.port, it.mode, false) },
                    bootstrapHost = com.example.pinvault.server.service.CertChangePlanner.BOOTSTRAP_HOST,
                    bootstrapPins = serverTlsPins.pins,
                    signingKeys = signingService.signers.map { it.publicKeyBase64 },
                    requiredSignatures = signingKeySetService.status().requiredSignatures,
                    // What a build made today should carry: the newest recovery generation's keys.
                    recoveryKeys = signingKeySetService.newestRecoveryKeys,
                    clientCaPin = runCatching { certService.spkiSha256(certService.ensureClientCa().publicKey) }.getOrNull(),
                    recoveryPort = recoveryPort.takeIf { recoveryListener != null },
                    recoveryPins = serverCa?.pins.orEmpty(),
                    enrollmentMode = enrollmentMode,
                    attestationMode = enrollmentAttestationMode.name.lowercase(),
                    integrityMode = integrityMode.name.lowercase(),
                    configTtlSeconds = com.example.pinvault.server.service.ServerEnv.get("CONFIG_TTL_SECONDS")?.toLongOrNull() ?: 86_400,
                    publicHost = com.example.pinvault.server.route.parsePublicHost(com.example.pinvault.server.service.ServerEnv.get("SETUP_PUBLIC_HOST")),
                    publicPorts = com.example.pinvault.server.route.parsePublicPorts(com.example.pinvault.server.service.ServerEnv.get("SETUP_PUBLIC_PORTS")),
                    keySetProblems = runCatching { signingKeySetService.publishedSetProblems() }.getOrDefault(emptyList())
                )
            }

            // The wizard's "Certificates" step: every certificate and expiry to decide on before production.
            setupCertificatesRoute {
                val serverCert = runCatching { certService.readCertInfo(serverKeystorePath.absolutePath, serverTlsPins.pins) }.getOrNull()
                val listeners = configApiManager.getAll().map { com.example.pinvault.server.service.SetupCertificateFacts.Listener(it.id, it.port, it.mode, true) } +
                    configApiManager.getAllStopped().map { com.example.pinvault.server.service.SetupCertificateFacts.Listener(it.id, it.port, it.mode, false) }
                val clientCa = runCatching { certService.clientCaCertificate() }.getOrNull()
                val hostRecords = hostStore.getAll().associateBy { it.hostname to it.configApiId }
                val hosts = pinConfigStore.loadAll().flatMap { (scope, config) ->
                    config.pins.map { pin ->
                        val record = hostRecords[pin.hostname to scope]
                        val lastEvent = historyStore.getByHostname(pin.hostname).firstOrNull()?.event ?: ""
                        val source = when {
                            lastEvent.startsWith("cert_generated") || lastEvent == "cert_regenerated" || lastEvent == "cert_rotated_to_backup" -> "generated"
                            lastEvent == "cert_uploaded" -> "uploaded"
                            lastEvent == "fetched_from_url" || lastEvent == "cert_fetched" -> "fetched"
                            record?.keystorePath != null -> "generated"
                            else -> "manual"
                        }
                        val clientCertNotAfter = hostClientCertStore.getP12(pin.hostname, scope)?.let { p12 ->
                            runCatching { certService.hostClientKeyEntry(p12, CertificateService.KEYSTORE_PASSWORD).second.notAfter.toInstant().toString() }.getOrNull()
                        }
                        com.example.pinvault.server.service.SetupCertificateFacts.Host(
                            hostname = pin.hostname, configApiId = scope, source = source,
                            servedHere = mockServerManager.isRunning(pin.hostname),
                            notAfter = record?.certValidUntil,
                            backupKey = record?.keystorePath != null && runCatching { certService.backupPin(certPlanner.keystoreId(pin.hostname)) }.getOrNull() != null,
                            pinCount = pin.sha256.size, mtls = pin.mtls, clientCertNotAfter = clientCertNotAfter
                        )
                    }
                }
                com.example.pinvault.server.service.SetupCertificateFacts(
                    configApiCert = serverCert?.let {
                        com.example.pinvault.server.service.SetupCertificateFacts.ServerCertificate(
                            it.subject, it.issuer, it.subjectAltNames, it.validUntil, serverTlsPins.pins,
                            runCatching { certService.backupPin(serverCertId) }.getOrNull() != null,
                            keyKind = certService.primaryKeyKind(serverCertId), backupKeyKind = certService.backupKeyKind(serverCertId)
                        )
                    },
                    listeners = listeners,
                    publicHost = com.example.pinvault.server.route.parsePublicHost(com.example.pinvault.server.service.ServerEnv.get("SETUP_PUBLIC_HOST")),
                    clientCa = clientCa?.let { com.example.pinvault.server.service.SetupCertificateFacts.Authority(it.subjectX500Principal.name, it.notAfter.toInstant().toString(), certService.spkiSha256(it.publicKey), CertificateService.keyKind(it.publicKey)) },
                    clientCertTtlDays = clientCertTtlDays,
                    enrollmentMode = enrollmentMode,
                    activeIdentities = clientIdentityStore.getAll().count { !it.revoked },
                    p12Enrollment = serverMadeKeys,
                    serverCa = serverCa?.let { com.example.pinvault.server.service.SetupCertificateFacts.Authority(it.certificate.subjectX500Principal.name, it.certificate.notAfter.toInstant().toString(), it.pins.first(), CertificateService.keyKind(it.certificate.publicKey)) },
                    recoveryPort = recoveryPort.takeIf { recoveryListener != null },
                    recoveryRunning = recoveryListener?.isRunning == true,
                    hosts = hosts,
                    vaultFiles = vaultFileStore.expiring().map { com.example.pinvault.server.service.SetupCertificateFacts.VaultFile(it.configApiId, it.key, it.expiresAt) },
                    warnDays = com.example.pinvault.server.service.ServerEnv.get("CERT_EXPIRY_WARN_DAYS")?.toIntOrNull() ?: 30
                )
            }

            // ── Config API Management ────────────────────────

            // Start, stop and delete Config API listeners; the listings the dashboard draws them from.
            configApiAdminRoutes(
                configApiManager, pinConfigStore, certService, configApiRegistry, hostStore, mockServerManager, auditLog,
                serverKeystorePath, moduleFor = { id, mode -> configApiModuleFor(id, mode) }
            )

            // ── mTLS Client Cert Management ──────────────────

            get("/api/v1/mtls-status") {
                val certs = clientCertStore.getAll()
                val apis = configApiManager.getAll()
                val mtlsApis = apis.filter { it.mode == "mtls" }
                call.respondText(
                    """{"mtlsApiCount":${mtlsApis.size},"tlsApiCount":${apis.size - mtlsApis.size},"clientCerts":${certs.size},"activeCerts":${certs.count { !it.revoked }}}""",
                    ContentType.Application.Json
                )
            }

            get("/api/v1/client-certs") {
                call.respond(clientCertStore.getAll())
            }

            // What an app needs to reach the recovery door: port, the CA pins
            // to put under `<host>:<port>`, and how long its certificate lives.
            get("/api/v1/recovery-door") {
                val leaf = recoveryListener?.leaf
                val body = kotlinx.serialization.json.buildJsonObject {
                    put("enabled", kotlinx.serialization.json.JsonPrimitive(recoveryListener != null))
                    put("running", kotlinx.serialization.json.JsonPrimitive(recoveryListener?.isRunning == true))
                    put("port", kotlinx.serialization.json.JsonPrimitive(recoveryPort))
                    put("caPins", kotlinx.serialization.json.JsonArray(serverCa?.pins.orEmpty().map { kotlinx.serialization.json.JsonPrimitive(it) }))
                    put("caNotAfter", kotlinx.serialization.json.JsonPrimitive(serverCa?.certificate?.notAfter?.toInstant()?.toString()))
                    put("certificateNotAfter", kotlinx.serialization.json.JsonPrimitive(leaf?.notAfter?.toInstant()?.toString()))
                    put("clientCertTtlDays", kotlinx.serialization.json.JsonPrimitive(clientCertTtlDays))
                }
                call.respondText(body.toString(), ContentType.Application.Json)
            }

            // Server-made P12s, uploaded certificates and one-time enrollment tokens.
            clientCertAdminRoutes(
                certService, clientCertStore, clientIdentityStore, enrollmentTokenStore, auditLog,
                refreshMtlsTrust = { reason -> refreshMtlsTrust(reason, true) }, maxUploadBytes = adminUploadMaxBytes,
                serverMadeKeys = serverMadeKeys
            )

            // Revoke / forget a client identity; both also cut the device off the
            // vault (its tokens and keys) — see ClientCertRevocationRoutes.
            clientCertRevocationRoutes(clientCertStore, clientIdentityStore, certService, auditLog) { reason, restartMocks ->
                refreshMtlsTrust(reason, restartMocks)
            }

            // Enrollment codes many devices share, and the devices waiting for approval.
            enrollmentPolicyRoutes(enrollmentPolicyStore, clientCertStore, auditLog, enrollmentRequestTtl, openMaxPending, openRateLimit,
                approvalsRequired = approvalsRequired)

            // Test hook (ALLOW_TEST_HOOKS=true): the next certificate issued to
            // a client id gets this lifetime, so the Espresso suite can watch a
            // certificate run out in seconds instead of months.
            if (allowTestHooks) post("/api/v1/test-hooks/client-cert-ttl") {
                val json = try { Json.parseToJsonElement(call.receiveText()).jsonObject } catch (_: Exception) { null }
                val clientId = json?.get("clientId")?.jsonPrimitive?.content?.takeIf { it.isNotBlank() }
                val ttlSeconds = json?.get("ttlSeconds")?.jsonPrimitive?.content?.toLongOrNull()
                if (clientId == null || !com.example.pinvault.server.route.isValidIdentifier(clientId) ||
                    ttlSeconds == null || ttlSeconds !in 30L..86_400L) {
                    return@post call.respondText("""{"error":"clientId and ttlSeconds (30..86400) are required"}""", ContentType.Application.Json, HttpStatusCode.BadRequest)
                }
                testTtlOverrides[clientId] = java.time.Duration.ofSeconds(ttlSeconds)
                auditLog.record("test_hook_used", "Next certificate for $clientId will live $ttlSeconds s", target = clientId)
                call.respondText("""{"clientId":"$clientId","ttlSeconds":$ttlSeconds,"armed":true}""", ContentType.Application.Json)
            }

            // The management copy of enrollment (server-made P12, one-time token).
            // Never over plain HTTP from another machine: CleartextGuard answers
            // 403 tls_required before this runs — the token, the private key and
            // its password would cross the network readable (D2).
            post("/api/v1/client-certs/enroll") {
                // Server-made keys only: none at all with ENROLLMENT_P12=off or
                // ENROLLMENT_ATTESTATION=enforce — before the body is even read.
                if (!serverMadeKeys) {
                    return@post call.respondText(com.example.pinvault.server.route.CSR_REQUIRED_NO_P12, ContentType.Application.Json, HttpStatusCode.Forbidden)
                }
                // Read up to the body cap, whatever the headers declared (ClientBodyLimit).
                val body = call.receiveLimitedText() ?: return@post
                val json = try { Json.parseToJsonElement(body) as? kotlinx.serialization.json.JsonObject } catch (_: Exception) { null }
                    ?: return@post call.respondText("""{"error":"token gerekli"}""", ContentType.Application.Json, HttpStatusCode.BadRequest)
                val token = json.string("token")
                    ?: return@post call.respondText("""{"error":"token gerekli"}""", ContentType.Application.Json, HttpStatusCode.BadRequest)
                val deviceAlias = json.string("deviceAlias")
                var deviceUid = json.string("deviceUid")

                val clientId = enrollmentTokenStore.validate(token)
                    ?: return@post call.respondText("""{"error":"Geçersiz veya kullanılmış token"}""", ContentType.Application.Json, HttpStatusCode.Unauthorized)
                val remote = call.request.origin.remoteAddress
                val boundUid = enrollmentTokenStore.boundDeviceUid(token)
                // The Config API handler's own checks, all before the token is spent
                // (TokenEnrollment): identifier shapes, the token's device binding,
                // revocation, one active identity per device.
                when (val checked = com.example.pinvault.server.route.TokenEnrollment.precheck(clientId, deviceUid, boundUid, clientCertStore, clientIdentityStore)) {
                    is com.example.pinvault.server.route.TokenEnrollment.Checked.Passed -> deviceUid = checked.deviceUid
                    is com.example.pinvault.server.route.TokenEnrollment.Checked.Refused -> {
                        checked.refusal.report?.let { managementEnrollRefusals.refused(remote, clientId, it, authenticated = true) }
                        return@post call.respondText(checked.refusal.body, ContentType.Application.Json, checked.refusal.status)
                    }
                }
                // A password the client can use, before the token is spent.
                val wrapping = com.example.pinvault.server.service.P12Transfer.wrappingFor(call)
                    ?: return@post call.respondText(com.example.pinvault.server.service.P12Transfer.NEGOTIATION_REQUIRED,
                        ContentType.Application.Json, HttpStatusCode.BadRequest)
                // Spent before anything is issued, in one statement: a second
                // request racing with the same token gets 401, not a second P12.
                if (!enrollmentTokenStore.consume(token)) {
                    return@post call.respondText("""{"error":"Geçersiz veya kullanılmış token"}""", ContentType.Application.Json, HttpStatusCode.Unauthorized)
                }

                // The Config API handler's own issuing steps (TokenEnrollment).
                val result = when (val p12 = com.example.pinvault.server.route.TokenEnrollment.issueServerMadeP12(
                    clientId, wrapping.password, deviceAlias, deviceUid,
                    // Proven only by the token's binding or the device id as the client id (V20).
                    deviceUidProven = deviceUid != null && (deviceUid == clientId || deviceUid == boundUid),
                    configApiId = "", remote = remote,
                    certService = certService, clientCertStore = clientCertStore, clientIdentityStore = clientIdentityStore, audit = auditLog,
                    giveTokenBack = { enrollmentTokenStore.restore(token) },
                    displaces = deviceUid != null && deviceUid == boundUid
                )) {
                    is com.example.pinvault.server.route.TokenEnrollment.P12.Refused -> {
                        p12.refusal.report?.let { managementEnrollRefusals.refused(remote, clientId, it, authenticated = true) }
                        return@post call.respondText(p12.refusal.body, ContentType.Application.Json, p12.refusal.status)
                    }
                    is com.example.pinvault.server.route.TokenEnrollment.P12.Issued -> {
                        if (p12.anchorRemoved) refreshMtlsTrust("old client certificate anchor removed: $clientId", true)
                        p12.result
                    }
                }
                // Integrity header (H-05): the library refuses to install a P12 that
                // arrives without X-P12-SHA256; P12Transfer.respond sends it.
                call.response.header("Content-Disposition", "attachment; filename=\"$clientId.p12\"")
                com.example.pinvault.server.service.P12Transfer.respond(call, result.p12Bytes, wrapping)
            }

            // Scope-based device list, keyed by the identifier the per-device
            // host ACL uses (X-Device-Id / ANDROID_ID) rather than by hostname.
            // The Device-ACL manager in the dashboard called this endpoint
            // before it existed and silently rendered an empty table; the
            // per-host list (/api/v1/hosts/{h}/clients) answers a different
            // question and cannot fill it.
            //
            // Admin-only: X-API-Key required (not in the ApiKeyAuth allowlist).
            get("/api/v1/client-devices") {
                val configApiId = call.request.queryExact("configApiId") ?: "default-tls"
                call.respond(clientDeviceStore.getByConfigApi(configApiId))
            }

            // API documentation
            get("/docs") { call.respondRedirect("/static/docs.html") }

            // Certificate expiry monitoring
            get("/api/v1/cert-expiry") {
                call.respond(certExpiryMonitor.checkAll())
            }
            // Rich health. The response used to be built from nested
            // `mapOf(...)` with mixed String / Int / Map values, which
            // kotlinx.serialization cannot serialize without a declared
            // serializer — the endpoint answered 500 with
            // "Serializing collections of different element types is not yet
            // supported" on every call. It was never exercised (the Docker
            // probe hits the bare /health, and the dashboard did not use it),
            // so the failure went unnoticed. Typed response below.
            get("/api/v1/health") {
                val statuses = certExpiryMonitor.checkAll()
                val certStatus = certExpiryMonitor.getOverallStatus()
                call.respond(ServerHealth(
                    status = certStatus,
                    database = "connected",
                    configApis = ConfigApiHealth(
                        running = configApiManager.getAll().size,
                        stopped = configApiManager.getAllStopped().size
                    ),
                    certs = CertHealth(
                        status = certStatus,
                        nearExpiry = statuses.count { it.level != "ok" },
                        total = statuses.size
                    )
                ))
            }

            // Web UI
            get("/") {
                val html = Thread.currentThread().contextClassLoader
                    ?.getResourceAsStream("static/index.html")
                    ?.readBytes()?.toString(Charsets.UTF_8)
                    ?: "<h1>index.html not found</h1>"
                call.respondText(html, ContentType.Text.Html)
            }
            staticResources("/static", "static")
        }
    }.also {
        println("=".repeat(60))
        println("PinVault Demo Server")
        println("=".repeat(60))
        println("HTTP:         http://localhost:$httpPort (listening on $managementBind)")
        println("Config API:   https://localhost:$httpsPort (TLS)")
        println("Web UI:       http://localhost:$httpPort")
        println("Database:     $dbPath")
        if (enrollmentMode == "open") {
            println("Enrollment:   OPEN (WARNING — deviceId enrollment aktif, üretimde kullanmayın!)")
        } else {
            println("Enrollment:   TOKEN (güvenli — sadece enrollment token ile kayıt)")
        }
        println("Client certs: CSR over device keys, $clientCertTtlDays-day lifetime, renewal at POST /api/v1/client-certs/renew")
        if (recoveryPort > 0) println("Recovery:     https://localhost:$recoveryPort (TLS, renewal only — pin the server CA for <host>:$recoveryPort)")
        println("=".repeat(60))
        println("Pin Config Endpoints:")
        println("  GET  /api/v1/certificate-config")
        println("  PUT  /api/v1/certificate-config")
        println("  POST /api/v1/certificate-config/force-update")
        println("  GET  /api/v1/certificate-config/history/{hostname}")
        println("  GET  /api/v1/signing-key")
        println("")
        println("Host Management Endpoints:")
        println("  POST /api/v1/hosts/generate-cert")
        println("  POST /api/v1/hosts/fetch-from-url")
        println("  POST /api/v1/hosts/upload-cert")
        println("  GET  /api/v1/hosts/{hostname}/cert-info")
        println("  GET  /api/v1/hosts/{hostname}/status")
        println("  POST /api/v1/hosts/{hostname}/regenerate-cert")
        println("  POST /api/v1/hosts/{hostname}/start-mock")
        println("  POST /api/v1/hosts/{hostname}/stop-mock")
        println("")
        println("Connection History:")
        println("  GET  /api/v1/connection-history")
        println("  POST /api/v1/connection-history/web")
        println("  POST /api/v1/connection-history/client-report")
        println("  POST /api/v1/connection-history/config-update-report")
        if (attestationEnabled) {
            println("")
            println("Attestation (Config API ports; ATTESTATION.md):")
            println("  GET  /api/v1/attest/challenge")
            println("  POST /api/v1/attest")
        }
        println("=".repeat(60))
        println("ECDSA Public Key: ${signingService.publicKeyBase64}")
        signingService.signers.forEach { println("  signer ${it.name}: ${it.description} — keyId ${it.keyId} (${it.keyClass.label}, ${it.digest.setting})") }
        if (serverCertResult != null) {
            println("Server TLS Pins: ${serverCertResult.sha256Pins}")
        }
        println("=".repeat(60))
        // Raised by the engine after its connectors are bound.
        it.monitor.subscribe(io.ktor.server.application.ServerReady) { managementListening() }
    }.start(wait = true)
    return null
}

/**
 * Response of `GET /api/v1/health` — the richer sibling of the bare `/health`
 * probe. Declared as serializable types rather than nested `mapOf`, which
 * kotlinx.serialization rejects when the values are of mixed types.
 */
@kotlinx.serialization.Serializable
data class ServerHealth(
    /** Overall status derived from certificate expiry: ok / degraded / critical. */
    val status: String,
    val database: String,
    val configApis: ConfigApiHealth,
    val certs: CertHealth
)

@kotlinx.serialization.Serializable
data class ConfigApiHealth(val running: Int, val stopped: Int)

@kotlinx.serialization.Serializable
data class CertHealth(
    /** Same value as [ServerHealth.status]; kept for clients reading this block alone. */
    val status: String,
    /** Certificates in `warning` or `expired` state. */
    val nearExpiry: Int,
    val total: Int
)

/** `CONFIG_API_ADMIN_ROUTES`: off unless set to on (2.6.0; 2.5.0 and earlier: on unless set to off). */
internal object ConfigApiAdminRoutesSwitch {
    fun parse(raw: String?): Boolean = when (raw?.trim()?.lowercase()) {
        "on", "true" -> true
        null, "", "off", "false" -> false
        else -> error("CONFIG_API_ADMIN_ROUTES must be on or off (got '$raw')")
    }
}

/** [limit] once per Config API, capped where an int would overflow ([com.example.pinvault.server.service.RateLimiter.identityTableSize] caps the size). */
private fun perConfigApi(limit: Int, configApis: Int): Int = (limit.toLong() * configApis).coerceAtMost(Int.MAX_VALUE.toLong()).toInt()
