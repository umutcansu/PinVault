package com.example.pinvault.server.route

import io.ktor.client.request.delete
import com.example.pinvault.server.model.HostPin
import com.example.pinvault.server.model.PinConfig
import com.example.pinvault.server.service.AndroidKeyAttestation
import com.example.pinvault.server.service.AuditLog
import com.example.pinvault.server.service.ConfigSigningService
import com.example.pinvault.server.service.SignedConfigService
import com.example.pinvault.server.service.TestAttestationChains
import com.example.pinvault.server.service.attestation.AttestationKeyPolicy
import com.example.pinvault.server.service.attestation.AttestationNonces
import com.example.pinvault.server.service.attestation.AttestationPolicy
import com.example.pinvault.server.service.attestation.AttestationPolicyDefaults
import com.example.pinvault.server.service.attestation.AttestationService
import com.example.pinvault.server.service.attestation.FreshAttestationSettings
import com.example.pinvault.server.service.attestation.PinVaultToken
import com.example.pinvault.server.store.AttestationPolicyStore
import com.example.pinvault.server.store.AttestationTokenSecretStore
import com.example.pinvault.server.store.AttestedDeviceStore
import com.example.pinvault.server.store.AuditLogStore
import com.example.pinvault.server.store.DatabaseManager
import com.example.pinvault.server.store.DeviceHostAclStore
import com.example.pinvault.server.store.PinConfigStore
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.setBody
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.http.contentType
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.install
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** `GET /api/v1/attest/challenge` and `POST /api/v1/attest` (ATTESTATION.md §2). */
class AttestationRoutesTest {

    private lateinit var dir: File
    private lateinit var db: DatabaseManager
    private lateinit var pins: PinConfigStore
    private lateinit var policies: AttestationPolicyStore
    private lateinit var devices: AttestedDeviceStore
    private lateinit var secrets: AttestationTokenSecretStore
    private lateinit var auditStore: AuditLogStore
    private lateinit var envelopes: SignedConfigService
    private val pki = TestAttestationChains.Pki()

    /** The test clock: nonces, verdicts and the challenge's serverTime read it. */
    private var now = System.currentTimeMillis()
    private val scope = "default-tls"

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-attest-").toFile()
        db = DatabaseManager(File(dir, "db.sqlite").absolutePath)
        pins = PinConfigStore(db)
        policies = AttestationPolicyStore(db)
        devices = AttestedDeviceStore(db)
        secrets = AttestationTokenSecretStore(db)
        auditStore = AuditLogStore(db)
        envelopes = SignedConfigService(ConfigSigningService(File(dir, "k.pem")))
        pins.ensureConfigExists(scope)
        pins.save(scope, PinConfig(pins = listOf(
            HostPin("api.example.com", listOf("a".repeat(43) + "=", "b".repeat(43) + "="), version = 1),
            HostPin("cdn.example.com", listOf("c".repeat(43) + "=", "d".repeat(43) + "="), version = 1)
        )))
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun service(
        keyPolicy: AttestationKeyPolicy = AttestationKeyPolicy.WARN,
        verifier: AndroidKeyAttestation = pki.verifier(),
        defaults: AttestationPolicyDefaults = AttestationPolicyDefaults(),
        revoked: Set<String> = emptySet(),
        nonceTtl: Int = 120,
        keySetVersion: () -> Int = { 0 },
        fresh: FreshAttestationSettings = FreshAttestationSettings()
    ) = AttestationService(
        policies, devices, secrets,
        nonces = AttestationNonces(ttlSeconds = nonceTtl, clock = { now }),
        defaults = defaults, keyPolicy = keyPolicy, verifier = { verifier },
        isDeviceRevoked = { it in revoked }, audit = AuditLog(auditStore, null), rejections = null,
        clock = { Instant.ofEpochMilli(now) }, keySetVersion = keySetVersion, fresh = fresh
    )

    private fun ApplicationTestBuilder.app(service: AttestationService, limits: AttestationLimits? = null) {
        install(ContentNegotiation) { json(Json { encodeDefaults = true; ignoreUnknownKeys = true }) }
        routing {
            attestationRoutes(scope, service, pins, envelopes, deviceHostAclStore = DeviceHostAclStore(db), limits = limits, clock = { now })
        }
    }

    // ── A device ────────────────────────────────────────────────────────

    private fun ecKey(): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    private fun sign(key: PrivateKey, text: String): String = Base64.getEncoder().encodeToString(
        Signature.getInstance("SHA256withECDSA").run { initSign(key); update(text.toByteArray()); sign() }
    )

    /** A clean report of the sample app, with the given flags raised. */
    private fun report(
        vararg raised: String,
        packageName: String = TestAttestationChains.PACKAGE,
        signer: String = TestAttestationChains.SIGNER_HEX.chunked(2).joinToString(":"),
        keySecurityLevel: String = "strongbox",
        securityPatch: String = "2026-09-05",
        /** What the genuine library says when it sends a chain with the round; the tests mostly send none. */
        keyAttested: Boolean = false,
        verifiedBootState: String = "green"
    ): String = buildJsonObject {
        put("sdkVersion", "2.2.0")
        put("reportTime", now)
        put("app", buildJsonObject {
            put("packageName", packageName); put("versionCode", 412); put("versionName", "4.1.2")
            putJsonArray("signerSha256") { add(JsonPrimitive(signer)) }
            put("installer", "com.android.vending"); put("debuggable", false)
        })
        put("device", buildJsonObject {
            put("manufacturer", "Google"); put("model", "Pixel 8"); put("sdkInt", 35)
            put("securityPatch", securityPatch); put("verifiedBootState", verifiedBootState)
            put("keySecurityLevel", keySecurityLevel); put("keyAttested", keyAttested)
        })
        put("signals", buildJsonObject {
            for (flag in listOf("rooted", "emulator", "debugger", "debuggable", "hooking_framework", "app_integrity", "cloner",
                "unknown_installer", "adb_enabled", "software_key", "key_unattested", "old_patch_level")) {
                put(flag, buildJsonObject {
                    put("flag", flag in raised)
                    putJsonArray("evidence") { if (flag in raised) add(JsonPrimitive("test:$flag")) }
                })
            }
        })
        put("verdictProvider", buildJsonObject { put("name", "play-integrity"); put("token", "eyJ.test") })
    }.toString()

    private suspend fun ApplicationTestBuilder.challenge(): String {
        val response = client.get("/api/v1/attest/challenge")
        assertEquals(HttpStatusCode.OK, response.status, response.bodyAsText())
        val json = Json.parseToJsonElement(response.bodyAsText()).jsonObject
        assertEquals(120, json["expiresIn"]!!.jsonPrimitive.int)
        assertEquals(now, json["serverTime"]!!.jsonPrimitive.long)
        return json["nonce"]!!.jsonPrimitive.content
    }

    private fun body(
        nonce: String, deviceId: String, key: KeyPair, report: String,
        chain: List<String>? = null, currentConfigVersion: Int? = null, currentIssuedAt: Long? = null,
        hosts: List<String>? = null, v: Int = 1, signer: PrivateKey = key.private, publicKey: String = Base64.getEncoder().encodeToString(key.public.encoded),
        freshChain: List<String>? = null
    ): String = buildJsonObject {
        freshChain?.let { put("freshAttestationChain", buildJsonArray { it.forEach { c -> add(JsonPrimitive(c)) } }) }
        put("v", v)
        put("nonce", nonce)
        put("deviceId", deviceId)
        put("publicKey", publicKey)
        chain?.let { put("attestationChain", buildJsonArray { it.forEach { c -> add(JsonPrimitive(c)) } }) }
        put("report", report)
        put("signature", sign(signer, AttestationService.canonical(nonce, deviceId, report)))
        currentConfigVersion?.let { put("currentConfigVersion", it) }
        currentIssuedAt?.let { put("currentIssuedAt", it) }
        hosts?.let { put("hosts", buildJsonArray { it.forEach { h -> add(JsonPrimitive(h)) } }) }
    }.toString()

    private suspend fun ApplicationTestBuilder.attest(body: String): HttpResponse = client.post("/api/v1/attest") {
        contentType(ContentType.Application.Json)
        setBody(body)
    }

    private suspend fun ApplicationTestBuilder.attestJson(body: String): JsonObject {
        val response = attest(body)
        assertEquals(HttpStatusCode.OK, response.status, response.bodyAsText())
        return Json.parseToJsonElement(response.bodyAsText()).jsonObject
    }

    private suspend fun ApplicationTestBuilder.refused(body: String, status: HttpStatusCode, error: String): JsonObject {
        val response = attest(body)
        assertEquals(status, response.status, response.bodyAsText())
        val json = Json.parseToJsonElement(response.bodyAsText()).jsonObject
        assertEquals(error, json["error"]!!.jsonPrimitive.content, response.bodyAsText())
        return json
    }

    private fun JsonObject.strings(name: String): List<String> = (this[name] as? JsonArray)?.map { it.jsonPrimitive.content } ?: emptyList()

    // ── Tests ───────────────────────────────────────────────────────────

    @Test
    fun `challenge then attest - a clean device passes, gets a token that verifies and the config it lacks`() = testApplication {
        val service = service()
        app(service)
        val key = ecKey()
        val answer = attestJson(body(challenge(), "pixel-01", key, report()))

        assertEquals("pass", answer["result"]!!.jsonPrimitive.content)
        assertTrue(Regex("^[0-9a-f]{8}$").matches(answer["arc"]!!.jsonPrimitive.content), answer["arc"].toString())
        assertNull(answer["rejectionReasons"], "reasons are hidden by default")
        // WARN without a chain: the key is registered unattested, and the strict policy warns about it.
        assertEquals(setOf("key_unattested"), answer.strings("warnings").toSet())
        assertEquals(300, answer["tokenTtlSeconds"]!!.jsonPrimitive.int)
        assertEquals(300, answer["nextAttestIn"]!!.jsonPrimitive.int)
        assertEquals(0, answer["policyVersion"]!!.jsonPrimitive.int)
        assertEquals((now / 1000 + 300) * 1000, answer["tokenExpiresAt"]!!.jsonPrimitive.long, "exp in seconds, as the token's")

        val token = answer["token"]!!.jsonPrimitive.content
        val verified = assertIs<PinVaultToken.Result.Valid>(PinVaultToken.verify(token, secrets.verificationKeys(), setOf(scope), now / 1000))
        assertEquals("pixel-01", verified.claims.deviceId)
        assertEquals(answer["arc"]!!.jsonPrimitive.content, verified.claims.arc)
        assertEquals(0, verified.claims.policyVersion)
        assertEquals(secrets.active().kid, verified.claims.kid)

        val device = answer["device"]!!.jsonObject
        assertTrue(device["registered"]!!.jsonPrimitive.boolean)
        assertTrue(device["firstSeen"]!!.jsonPrimitive.boolean)
        assertFalse(device["keyAttestation"]!!.jsonObject["attested"]!!.jsonPrimitive.boolean)
        assertEquals("chain_missing", device["keyAttestation"]!!.jsonObject["reason"]!!.jsonPrimitive.content)

        // No current config named: the signed envelope is embedded, scoped like the config GET.
        assertTrue(answer["configChanged"]!!.jsonPrimitive.boolean)
        val config = answer["config"]!!.jsonObject
        val payload = Json.parseToJsonElement(config["payload"]!!.jsonPrimitive.content).jsonObject
        assertEquals(scope, payload["configApiId"]!!.jsonPrimitive.content)
        assertEquals(setOf("api.example.com", "cdn.example.com"), payload["pins"]!!.jsonArray.map { it.jsonObject["hostname"]!!.jsonPrimitive.content }.toSet())
        assertNotNull(config["signature"])
        val issuedAt = payload["issuedAt"]!!.jsonPrimitive.long
        val version = payload["version"]!!.jsonPrimitive.int

        // The device record and the audit trail.
        val stored = devices.get(scope, "pixel-01", withReport = true)!!
        assertEquals("pass", stored.lastResult)
        assertEquals(1, stored.attestCount)
        assertEquals("2.2.0", stored.lastSdkVersion)
        assertEquals("play-integrity", stored.verdictProvider)
        assertTrue(stored.lastReport!!.contains("\"signals\"") && !stored.lastReport!!.contains("eyJ.test"), "trimmed: no provider token")
        assertEquals(listOf("attestation_device_registered"), auditStore.page(10, 0).map { it.action })

        // Up to date: no config, not the first time any more.
        val again = attestJson(body(challenge(), "pixel-01", key, report(), currentConfigVersion = version, currentIssuedAt = issuedAt))
        assertEquals("pass", again["result"]!!.jsonPrimitive.content)
        assertFalse(again["configChanged"]!!.jsonPrimitive.boolean)
        assertNull(again["config"])
        assertFalse(again["device"]!!.jsonObject["firstSeen"]!!.jsonPrimitive.boolean)
        assertEquals(2, devices.get(scope, "pixel-01")!!.attestCount)

        // Behind by a version and scoped (`hosts`, as a wantPinsFor block sends): the
        // GET's rule — requested ∩ the device's ACL. No ACL: nothing, as on the GET.
        // (No currentIssuedAt: a lower one than the device reported before is config_rollback.)
        val unscoped = attestJson(body(challenge(), "pixel-01", key, report(), currentConfigVersion = version - 1, hosts = listOf("api.example.com")))
        assertTrue(unscoped["configChanged"]!!.jsonPrimitive.boolean)
        assertTrue(Json.parseToJsonElement(unscoped["config"]!!.jsonObject["payload"]!!.jsonPrimitive.content).jsonObject["pins"]!!.jsonArray.isEmpty())
        DeviceHostAclStore(db).grant(scope, "pixel-01", "api.example.com", Instant.ofEpochMilli(now).toString())
        val behind = attestJson(body(challenge(), "pixel-01", key, report(), currentConfigVersion = version - 1, hosts = listOf("api.example.com", "cdn.example.com")))
        assertTrue(behind["configChanged"]!!.jsonPrimitive.boolean)
        val scoped = Json.parseToJsonElement(behind["config"]!!.jsonObject["payload"]!!.jsonPrimitive.content).jsonObject
        assertEquals(listOf("api.example.com"), scoped["pins"]!!.jsonArray.map { it.jsonObject["hostname"]!!.jsonPrimitive.content })
        // M6: the embedded narrowed view names the request it answers — canonical hosts and the attested device id.
        assertEquals("""{"hosts":["api.example.com","cdn.example.com"],"deviceId":"pixel-01"}""", scoped["view"].toString())
        assertEquals("""{"hosts":["api.example.com"],"deviceId":"pixel-01"}""",
            Json.parseToJsonElement(unscoped["config"]!!.jsonObject["payload"]!!.jsonPrimitive.content).jsonObject["view"].toString())
        // Odd spellings of the same set: the same view and the same pins.
        val odd = attestJson(body(challenge(), "pixel-01", key, report(), currentConfigVersion = version - 1,
            hosts = listOf(" CDN.example.com", "api.EXAMPLE.com", "cdn.example.com")))
        val oddPayload = Json.parseToJsonElement(odd["config"]!!.jsonObject["payload"]!!.jsonPrimitive.content).jsonObject
        assertEquals(scoped["view"], oddPayload["view"])
        assertEquals(scoped["pins"], oddPayload["pins"])
        // Without `hosts` the device id alone does not switch scoping on (the legacy GET).
        val legacy = attestJson(body(challenge(), "pixel-01", key, report(), currentConfigVersion = version - 1))
        val legacyPayload = Json.parseToJsonElement(legacy["config"]!!.jsonObject["payload"]!!.jsonPrimitive.content).jsonObject
        assertEquals(2, legacyPayload["pins"]!!.jsonArray.size)
        assertNull(legacyPayload["view"], "the full config carries no view")
        assertNull(payload["view"], "the full config carries no view")

        // The stats counted it all.
        val stats = devices.windowStats(scope, 24, Instant.ofEpochMilli(now))
        assertEquals(6, stats.passes)
        assertEquals(0, stats.rejects)
        assertEquals(6, stats.byWarning["key_unattested"])
    }

    @Test
    fun `a probe that failed, a missing signal and a malformed one are not clean`() = testApplication {
        val service = service()
        app(service)
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        fun edited(edit: (MutableMap<String, JsonElement>) -> Unit): String {
            val json = Json.parseToJsonElement(report()).jsonObject
            val signals = json["signals"]!!.jsonObject.toMutableMap().also(edit)
            return JsonObject(json + ("signals" to JsonObject(signals))).toString()
        }

        // An older library sent a probe that threw as flag false with error: evidence.
        val failed = edited { it["rooted"] = buildJsonObject { put("flag", false); putJsonArray("evidence") { add(JsonPrimitive("error:rooted")) } } }
        val first = attestJson(body(challenge(), "probe-err-1", key, failed))
        assertEquals("reject", first["result"]!!.jsonPrimitive.content)
        assertEquals(listOf("rooted"), first.strings("rejectionReasons"))

        // A client-measured signal left out, or without a boolean flag, raises that flag.
        val missing = edited { it.remove("hooking_framework") }
        assertEquals(listOf("hooking_framework"), attestJson(body(challenge(), "probe-err-2", ecKey(), missing)).strings("rejectionReasons"))
        val malformed = edited { it["emulator"] = buildJsonObject { put("flag", "maybe") } }
        assertEquals(listOf("emulator"), attestJson(body(challenge(), "probe-err-3", ecKey(), malformed)).strings("rejectionReasons"))

        // An error inside a probe that otherwise read (properties not read) raises too.
        val partial = edited { it["hooking_framework"] = buildJsonObject { put("flag", false); putJsonArray("evidence") { add(JsonPrimitive("error:maps")) } } }
        assertEquals(listOf("hooking_framework"), attestJson(body(challenge(), "probe-err-4", ecKey(), partial)).strings("rejectionReasons"))

        // The clean report still passes.
        assertEquals("pass", attestJson(body(challenge(), "probe-ok", ecKey(), report()))["result"]!!.jsonPrimitive.content)
    }

    @Test
    fun `a raised reject flag rejects without a token or config, and the policy decides what is told`() = testApplication {
        val service = service()
        app(service)
        val key = ecKey()
        val rejected = attestJson(body(challenge(), "rooted-01", key, report("rooted", "adb_enabled", "unknown_installer")))
        assertEquals("reject", rejected["result"]!!.jsonPrimitive.content)
        assertNull(rejected["token"])
        assertNull(rejected["tokenExpiresAt"])
        assertNull(rejected["config"])
        assertFalse(rejected["configChanged"]!!.jsonPrimitive.boolean)
        assertNull(rejected["rejectionReasons"], "revealReasons is off")
        // adb_enabled is ignored by the strict policy; unknown_installer and the unattested key are warnings.
        assertEquals(setOf("unknown_installer", "key_unattested"), rejected.strings("warnings").toSet())
        val arc = rejected["arc"]!!.jsonPrimitive.content
        val stored = devices.get(scope, "rooted-01")!!
        assertEquals("reject", stored.lastResult)
        assertEquals(arc, stored.lastArc)
        assertEquals(listOf("rooted"), stored.lastReasons, "the dashboard resolves the ARC from here")
        assertEquals(1, auditStore.count("attestation_rejected"))

        // Reveal the reasons and warn on root: the same device passes with warnings.
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val revealed = attestJson(body(challenge(), "rooted-01", key, report("rooted", "hooking_framework")))
        assertEquals("reject", revealed["result"]!!.jsonPrimitive.content)
        assertEquals(setOf("rooted", "hooking_framework"), revealed.strings("rejectionReasons").toSet())
        assertEquals(1, revealed["policyVersion"]!!.jsonPrimitive.int)
        assertTrue(revealed["arc"]!!.jsonPrimitive.content != arc, "another set of reasons, another ARC")

        policies.put(scope, AttestationPolicy.lenient(), "test")
        val lenient = attestJson(body(challenge(), "rooted-01", key, report("rooted")))
        assertEquals("pass", lenient["result"]!!.jsonPrimitive.content)
        assertTrue("rooted" in lenient.strings("warnings"))
        assertNotNull(lenient["token"])
        assertEquals(2, lenient["policyVersion"]!!.jsonPrimitive.int)
        assertEquals(2, assertIs<PinVaultToken.Result.Valid>(PinVaultToken.verify(lenient["token"]!!.jsonPrimitive.content, secrets.verificationKeys(), setOf(scope), now / 1000)).claims.policyVersion)

        val stats = devices.windowStats(scope, 24, Instant.ofEpochMilli(now))
        assertEquals(2, stats.rejects)
        assertEquals(1, stats.passes)
        assertEquals(2, stats.byReason["rooted"])
        assertEquals(1, stats.byReason["hooking_framework"])
    }

    @Test
    fun `server-side signals - app integrity, software key, old patch level`() = testApplication {
        val service = service(verifier = pki.verifier(minPatchLevel = 202401))
        app(service)
        // Another package than ATTESTATION_PACKAGE_NAMES: app_integrity, whatever the client said.
        val foreign = attestJson(body(challenge(), "clone-01", ecKey(), report(packageName = "com.evil.clone")))
        assertEquals("reject", foreign["result"]!!.jsonPrimitive.content)
        assertEquals(listOf("app_integrity"), devices.get(scope, "clone-01")!!.lastReasons)
        // Another signer.
        val resigned = attestJson(body(challenge(), "resigned-01", ecKey(), report(signer = "00".repeat(32))))
        assertEquals(listOf("app_integrity"), devices.get(scope, "resigned-01")!!.lastReasons)
        assertEquals("reject", resigned["result"]!!.jsonPrimitive.content)
        // A software key and an old patch: warnings under strict.
        val soft = attestJson(body(challenge(), "soft-01", ecKey(), report(keySecurityLevel = "software", securityPatch = "2023-05-01")))
        assertEquals("pass", soft["result"]!!.jsonPrimitive.content)
        assertEquals(setOf("software_key", "key_unattested", "old_patch_level"), soft.strings("warnings").toSet())
    }

    @Test
    fun `nonces - invalid, expired, replayed`() = testApplication {
        app(service())
        val key = ecKey()
        refused(body("not-a-nonce", "dev-1", key, report()), HttpStatusCode.BadRequest, "nonce_invalid")
        // A nonce of another server (another key): a correct shape, a wrong MAC.
        refused(body(AttestationNonces(clock = { now }).issue(), "dev-1", key, report()), HttpStatusCode.BadRequest, "nonce_invalid")

        val stale = challenge()
        now += 121_000
        refused(body(stale, "dev-1", key, report()), HttpStatusCode.BadRequest, "nonce_expired")

        val nonce = challenge()
        val signed = body(nonce, "dev-1", key, report())
        assertEquals("pass", attestJson(signed)["result"]!!.jsonPrimitive.content)
        refused(signed, HttpStatusCode.BadRequest, "nonce_replayed")
        // A fresh signature over a used nonce is a replay too.
        refused(body(nonce, "dev-1", key, report("rooted")), HttpStatusCode.BadRequest, "nonce_replayed")
        assertNull(devices.get(scope, "dev-1")!!.lastReasons.firstOrNull(), "the replay changed nothing")
    }

    @Test
    fun `the signature must be the device key's over the canonical string`() = testApplication {
        app(service())
        val key = ecKey()
        val other = ecKey()
        // Signed by another key.
        refused(body(challenge(), "dev-1", key, report(), signer = other.private), HttpStatusCode.Unauthorized, "signature_invalid")
        // The report changed after signing.
        val nonce = challenge()
        val json = Json.parseToJsonElement(body(nonce, "dev-1", key, report())).jsonObject
        val tampered = JsonObject(json + ("report" to JsonPrimitive(report("rooted")))).toString()
        refused(tampered, HttpStatusCode.Unauthorized, "signature_invalid")
        // Not an EC P-256 key.
        val rsa = TestAttestationChains.rsa()
        refused(body(challenge(), "dev-1", key, report(), publicKey = Base64.getEncoder().encodeToString(rsa.public.encoded)), HttpStatusCode.Unauthorized, "signature_invalid")
        assertNull(devices.get(scope, "dev-1"), "nothing was registered")
    }

    @Test
    fun `shape refusals - version, device id, report size, body`() = testApplication {
        app(service())
        val key = ecKey()
        refused(body(challenge(), "dev-1", key, report(), v = 2), HttpStatusCode.BadRequest, "unsupported_version")
        refused(body(challenge(), "dev 1", key, report()), HttpStatusCode.BadRequest, "invalid_json")
        refused(body(challenge(), "x".repeat(65), key, report()), HttpStatusCode.BadRequest, "invalid_json")
        refused(body(challenge(), "dev-1", key, """{"sdkVersion":"2.2.0","pad":"${"p".repeat(17 * 1024)}"}"""), HttpStatusCode.BadRequest, "report_too_large")
        refused(body(challenge(), "dev-1", key, "not json"), HttpStatusCode.BadRequest, "invalid_json")
        val notJson = attest("[1,2]")
        assertEquals(HttpStatusCode.BadRequest, notJson.status)
        assertTrue(notJson.bodyAsText().contains("invalid_json"))
        val huge = attest("{\"v\":1,\"pad\":\"" + "x".repeat(70 * 1024) + "\"}")
        assertEquals(HttpStatusCode.PayloadTooLarge, huge.status)
    }

    @Test
    fun `a revoked device and a device with another key are refused`() = testApplication {
        app(service(revoked = setOf("revoked-1")))
        refused(body(challenge(), "revoked-1", ecKey(), report()), HttpStatusCode.Forbidden, "device_revoked")

        val first = ecKey()
        assertEquals("pass", attestJson(body(challenge(), "phone-1", first, report()))["result"]!!.jsonPrimitive.content)
        val reinstalled = ecKey()
        refused(body(challenge(), "phone-1", reinstalled, report()), HttpStatusCode.Forbidden, "key_mismatch")
        refused(body(challenge(), "phone-1", reinstalled, report()), HttpStatusCode.Forbidden, "key_mismatch")
        val stored = devices.get(scope, "phone-1")!!
        assertEquals(2, stored.keyMismatches)
        assertNotNull(stored.lastKeyMismatchAt)
        assertEquals(1, auditStore.count("attestation_key_mismatch"), "one entry a minute per device")
        assertEquals(1, stored.attestCount, "the mismatches were not verdicts")
        // The original key still works.
        assertEquals("pass", attestJson(body(challenge(), "phone-1", first, report()))["result"]!!.jsonPrimitive.content)

        // Forgotten by an operator: the new key registers.
        assertTrue(devices.forget(scope, "phone-1"))
        val fresh = attestJson(body(challenge(), "phone-1", reinstalled, report()))
        assertEquals("pass", fresh["result"]!!.jsonPrimitive.content)
        assertTrue(fresh["device"]!!.jsonObject["firstSeen"]!!.jsonPrimitive.boolean)
    }

    @Test
    fun `ATTESTATION_KEY_POLICY enforce - a chain is required for the first registration, then never looked at again`() = testApplication {
        app(service(keyPolicy = AttestationKeyPolicy.ENFORCE))
        val key = ecKey()
        refused(body(challenge(), "hw-1", key, report()), HttpStatusCode.Forbidden, "attestation_required")
        assertNull(devices.get(scope, "hw-1"))

        // A chain for another device id (the challenge binds the key to the id).
        val wrong = TestAttestationChains.chain(pki, key.public, TestAttestationChains.identityDescription("hw-2"))
        val invalid = refused(body(challenge(), "hw-1", key, report(), chain = wrong), HttpStatusCode.Forbidden, "attestation_invalid")
        assertEquals("challenge_mismatch", invalid["reason"]!!.jsonPrimitive.content)

        // A software-level chain.
        val software = TestAttestationChains.chain(pki, key.public, TestAttestationChains.identityDescription("hw-1").copy(attestationLevel = 0, keyMintLevel = 0))
        assertEquals("software_attestation", refused(body(challenge(), "hw-1", key, report(), chain = software), HttpStatusCode.Forbidden, "attestation_invalid")["reason"]!!.jsonPrimitive.content)

        val good = TestAttestationChains.chain(pki, key.public, TestAttestationChains.identityDescription("hw-1").copy(attestationLevel = 2, keyMintLevel = 2))
        val answer = attestJson(body(challenge(), "hw-1", key, report(), chain = good))
        assertEquals("pass", answer["result"]!!.jsonPrimitive.content)
        val ka = answer["device"]!!.jsonObject["keyAttestation"]!!.jsonObject
        assertTrue(ka["attested"]!!.jsonPrimitive.boolean)
        assertEquals("strongbox", ka["securityLevel"]!!.jsonPrimitive.content)
        assertEquals("ok", ka["reason"]!!.jsonPrimitive.content)
        assertTrue(answer.strings("warnings").isEmpty(), "an attested hardware key raises neither key_unattested nor software_key: ${answer["warnings"]}")
        val stored = devices.get(scope, "hw-1")!!
        assertEquals(true, stored.keyAttestation?.attested)
        assertEquals("strongbox", stored.keyAttestation?.securityLevel)

        // Registered: a later attestation without a chain (or with a bad one) is fine — a key cannot be re-attested.
        assertEquals("pass", attestJson(body(challenge(), "hw-1", key, report()))["result"]!!.jsonPrimitive.content)
        assertEquals("pass", attestJson(body(challenge(), "hw-1", key, report(), chain = wrong))["result"]!!.jsonPrimitive.content)
    }

    @Test
    fun `ATTESTATION_KEY_POLICY warn records the verdict, off checks nothing`() = testApplication {
        app(service(keyPolicy = AttestationKeyPolicy.WARN))
        val key = ecKey()
        val bad = TestAttestationChains.chain(pki, key.public, TestAttestationChains.identityDescription("warn-1").copy(deviceLocked = false))
        // Registered unattested, as before — and what the hardware said is kept: bootloader_unlocked (strict: reject).
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val answer = attestJson(body(challenge(), "warn-1", key, report(verifiedBootState = "orange"), chain = bad))
        assertEquals("reject", answer["result"]!!.jsonPrimitive.content)
        assertEquals(listOf("bootloader_unlocked"), answer.strings("rejectionReasons"))
        assertEquals("device_unlocked", answer["device"]!!.jsonObject["keyAttestation"]!!.jsonObject["reason"]!!.jsonPrimitive.content)
        assertTrue("key_unattested" in answer.strings("warnings"))
        val good = ecKey()
        val ok = attestJson(body(challenge(), "warn-2", good, report(), chain = TestAttestationChains.chain(pki, good.public, TestAttestationChains.identityDescription("warn-2"))))
        assertEquals("tee", ok["device"]!!.jsonObject["keyAttestation"]!!.jsonObject["securityLevel"]!!.jsonPrimitive.content)
        assertTrue(ok.strings("warnings").isEmpty(), ok["warnings"].toString())
    }

    @Test
    fun `off trusts on first use and does not read the chain`() = testApplication {
        app(service(keyPolicy = AttestationKeyPolicy.OFF, verifier = pki.verifier(packageNames = emptySet(), signerDigests = emptySet())))
        val key = ecKey()
        val answer = attestJson(body(challenge(), "off-1", key, report(packageName = "any.package"), chain = listOf("garbage")))
        assertEquals("pass", answer["result"]!!.jsonPrimitive.content)
        assertEquals("not_checked", answer["device"]!!.jsonObject["keyAttestation"]!!.jsonObject["reason"]!!.jsonPrimitive.content)
        assertEquals(setOf("key_unattested"), answer.strings("warnings").toSet(), "no app binding: app_integrity is not judged")
    }

    @Test
    fun `forceFail and forcePass override the policy`() = testApplication {
        app(service())
        val key = ecKey()
        devices.annotate(scope, "vip-1", forcePass = true, forceFail = false, annotations = listOf("staff", "canary"))
        val passed = attestJson(body(challenge(), "vip-1", key, report("rooted", "debugger")))
        assertEquals("pass", passed["result"]!!.jsonPrimitive.content)
        assertEquals(setOf("rooted", "debugger", "key_unattested"), passed.strings("warnings").toSet(), "every raised flag is demoted to a warning")
        val claims = assertIs<PinVaultToken.Result.Valid>(PinVaultToken.verify(passed["token"]!!.jsonPrimitive.content, secrets.verificationKeys(), setOf(scope), now / 1000)).claims
        assertEquals(listOf("staff", "canary"), claims.annotations)
        assertTrue(passed["device"]!!.jsonObject["firstSeen"]!!.jsonPrimitive.boolean, "annotated before it ever attested: the key registers now")
        assertTrue(devices.get(scope, "vip-1")!!.registered)

        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        devices.annotate(scope, "vip-1", forcePass = false, forceFail = true, annotations = emptyList())
        val failed = attestJson(body(challenge(), "vip-1", key, report()))
        assertEquals("reject", failed["result"]!!.jsonPrimitive.content)
        assertEquals(listOf("force_fail"), failed.strings("rejectionReasons"))
        assertNull(failed["token"])
    }

    @Test
    fun `rate limits per address and per device`() = testApplication {
        app(service(), limits = AttestationLimits.of(perAddress = 3, perDevice = 2))
        val key = ecKey()
        // The per-device quota first: the third attestation of one device is refused...
        val nonces = List(4) { challenge() }
        assertEquals("pass", attestJson(body(nonces[0], "busy-1", key, report()))["result"]!!.jsonPrimitive.content)
        assertEquals("pass", attestJson(body(nonces[1], "busy-1", key, report()))["result"]!!.jsonPrimitive.content)
        val device = attest(body(nonces[2], "busy-1", key, report()))
        assertEquals(HttpStatusCode.TooManyRequests, device.status)
        assertTrue(device.bodyAsText().contains("rate_limited"))
        // ...and that one used the address's third slot: a fourth request from the address is cut off too.
        assertEquals(HttpStatusCode.TooManyRequests, attest(body(nonces[3], "other-1", ecKey(), report())).status)
        assertNull(devices.get(scope, "other-1"))
        // The challenge has twice the address quota.
        repeat(2) { challenge() }
        assertEquals(HttpStatusCode.TooManyRequests, client.get("/api/v1/attest/challenge").status)
    }

    @Test
    fun `a stranger who knows a device id cannot spend its quota`() = testApplication {
        app(service(), limits = AttestationLimits.of(perAddress = 0, perDevice = 2))
        val key = ecKey()
        assertEquals("pass", attestJson(body(challenge(), "vip-1", key, report()))["result"]!!.jsonPrimitive.content)
        // Another key claiming the id, a bad signature and a malformed body: refused before the device is counted.
        repeat(3) { refused(body(challenge(), "vip-1", ecKey(), report()), HttpStatusCode.Forbidden, "key_mismatch") }
        repeat(3) { refused(body(challenge(), "vip-1", key, report(), signer = ecKey().private), HttpStatusCode.Unauthorized, "signature_invalid") }
        repeat(3) { refused(body("not-a-nonce", "vip-1", key, report()), HttpStatusCode.BadRequest, "nonce_invalid") }
        // The device itself still has its second slot; the third is its own.
        assertEquals("pass", attestJson(body(challenge(), "vip-1", key, report()))["result"]!!.jsonPrimitive.content)
        assertEquals(HttpStatusCode.TooManyRequests, attest(body(challenge(), "vip-1", key, report())).status)
        // A refused attestation registers nothing.
        refused(body(challenge(), "vip-2", ecKey(), report(), signer = ecKey().private), HttpStatusCode.Unauthorized, "signature_invalid")
        assertNull(devices.get(scope, "vip-2"))
    }

    @Test
    fun `a signer failure leaves the config out but keeps the verdict`() = testApplication {
        val away = object : com.example.pinvault.server.service.signing.ConfigSigner {
            override val name = "command:kms"
            override val type = "command"
            override val description = "a signer that is away"
            override val publicKeyBase64 = Base64.getEncoder().encodeToString(ecKey().public.encoded)
            override fun sign(data: ByteArray): ByteArray = error("HSM away")
        }
        val broken = SignedConfigService(ConfigSigningService(listOf(away)), cacheEnabled = true)
        val service = service()
        install(ContentNegotiation) { json(Json { encodeDefaults = true; ignoreUnknownKeys = true }) }
        routing { attestationRoutes(scope, service, pins, broken, clock = { now }) }
        val answer = attestJson(body(challenge(), "dev-1", ecKey(), report()))
        assertEquals("pass", answer["result"]!!.jsonPrimitive.content)
        assertNotNull(answer["token"])
        assertFalse(answer["configChanged"]!!.jsonPrimitive.boolean)
        assertNull(answer["config"])
    }

    // ── Facts from the registration's chain (bootloader, boot, revocation, patch, contradictions) ──

    /** Registers [deviceId] with a chain described by [description] and returns the answer. */
    private suspend fun ApplicationTestBuilder.register(
        deviceId: String, key: KeyPair, description: TestAttestationChains.Description, report: String = report()
    ): JsonObject = attestJson(body(challenge(), deviceId, key, report, chain = TestAttestationChains.chain(pki, key.public, description)))

    @Test
    fun `a TEE chain with an unlocked bootloader raises bootloader_unlocked under warn, on every round, a software one never`() = testApplication {
        app(service(keyPolicy = AttestationKeyPolicy.WARN))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        val unlocked = TestAttestationChains.identityDescription("magisk-1").copy(deviceLocked = false, verifiedBootState = 2)
        val first = register("magisk-1", key, unlocked, report(verifiedBootState = "orange"))
        assertEquals("reject", first["result"]!!.jsonPrimitive.content)
        assertEquals(setOf("bootloader_unlocked", "boot_not_verified"), first.strings("rejectionReasons").toSet())
        assertNull(first["token"])
        val facts = devices.get(scope, "magisk-1")!!.keyFacts!!
        assertEquals(false, facts.deviceLocked)
        assertEquals("unverified", facts.verifiedBootState)
        assertEquals("tee", facts.securityLevel)
        assertEquals(3, facts.chainSerials.size, "leaf, intermediate, root")
        // The chain went once; the record keeps judging. Root hidden from every client probe, the report clean: still rejected.
        val later = attestJson(body(challenge(), "magisk-1", key, report(verifiedBootState = "orange")))
        assertEquals(setOf("bootloader_unlocked", "boot_not_verified"), later.strings("rejectionReasons").toSet())
        // ... and a report that claims a green boot on such a phone contradicts the hardware.
        val lying = attestJson(body(challenge(), "magisk-1", key, report(verifiedBootState = "green")))
        assertEquals(setOf("bootloader_unlocked", "boot_not_verified", "report_mismatch"), lying.strings("rejectionReasons").toSet())

        // StrongBox: the same.
        val sb = ecKey()
        val strongbox = register("sb-1", sb, TestAttestationChains.identityDescription("sb-1").copy(deviceLocked = false, attestationLevel = 2, keyMintLevel = 2),
            report(verifiedBootState = "orange"))
        assertEquals(listOf("bootloader_unlocked"), strongbox.strings("rejectionReasons"))

        // A software-level chain (an emulator) says nothing about any device: no fact, no flag.
        val emu = ecKey()
        val software = register("emu-1", emu, TestAttestationChains.identityDescription("emu-1")
            .copy(deviceLocked = false, verifiedBootState = 2, attestationLevel = 0, keyMintLevel = 0))
        assertEquals("pass", software["result"]!!.jsonPrimitive.content, software.toString())
        assertEquals(setOf("key_unattested"), software.strings("warnings").toSet())
        assertNull(devices.get(scope, "emu-1")!!.keyFacts)

        // A stock locked phone: nothing.
        val stock = ecKey()
        val clean = register("pixel-1", stock, TestAttestationChains.identityDescription("pixel-1"))
        assertEquals("pass", clean["result"]!!.jsonPrimitive.content)
        assertTrue(clean.strings("warnings").isEmpty(), clean["warnings"].toString())
        assertEquals("verified", devices.get(scope, "pixel-1")!!.keyFacts!!.verifiedBootState)

        // lenient: warnings, as every other flag.
        policies.put(scope, AttestationPolicy.lenient(revealReasons = true), "test")
        val lenient = attestJson(body(challenge(), "magisk-1", key, report(verifiedBootState = "orange")))
        assertEquals("pass", lenient["result"]!!.jsonPrimitive.content)
        assertTrue(lenient.strings("warnings").containsAll(listOf("bootloader_unlocked", "boot_not_verified")))
    }

    @Test
    fun `ATTESTATION_TRUSTED_BOOT_KEYS accepts a SelfSigned boot of a trusted OS, at registration and every round`() = testApplication {
        // The test chains carry verifiedBootKey = 32 bytes of 0x01.
        val bootKey = "01".repeat(32)
        val trusting = AndroidKeyAttestation(listOf(pki.root), setOf(TestAttestationChains.PACKAGE), setOf(TestAttestationChains.SIGNER_HEX),
            trustedBootKeys = setOf(bootKey.uppercase().chunked(2).joinToString(":")))
        assertEquals(setOf(bootKey), trusting.trustedBootKeys, "colons and case ignored")
        app(service(keyPolicy = AttestationKeyPolicy.ENFORCE, verifier = trusting))
        val key = ecKey()
        val graphene = register("graphene-1", key, TestAttestationChains.identityDescription("graphene-1").copy(verifiedBootState = 1),
            report(verifiedBootState = "yellow"))
        assertEquals("pass", graphene["result"]!!.jsonPrimitive.content, graphene.toString())
        assertTrue(graphene.strings("warnings").isEmpty(), graphene["warnings"].toString())
        assertEquals("self_signed", devices.get(scope, "graphene-1")!!.keyFacts!!.verifiedBootState)

        // Not trusted: enforce refuses the chain, as before.
        val untrusting = AndroidKeyAttestation(listOf(pki.root), setOf(TestAttestationChains.PACKAGE), setOf(TestAttestationChains.SIGNER_HEX))
        val other = AttestationService(policies, devices, secrets, nonces = AttestationNonces(clock = { now }), defaults = AttestationPolicyDefaults(),
            keyPolicy = AttestationKeyPolicy.ENFORCE, verifier = { untrusting }, clock = { Instant.ofEpochMilli(now) })
        val k2 = ecKey()
        val nonce = other.nonces.issue()
        val refused = other.attest(scope, Json.parseToJsonElement(body(nonce, "graphene-2", k2, report(verifiedBootState = "yellow"),
            chain = TestAttestationChains.chain(pki, k2.public, TestAttestationChains.identityDescription("graphene-2").copy(verifiedBootState = 1)))).jsonObject, "test")
        assertEquals("boot_not_verified", assertIs<AttestationService.Outcome.Refused>(refused).reason)
        assertTrue(runCatching { AndroidKeyAttestation.parseTrustedBootKeys("abc") }.isFailure, "a typo is a start-up error")
    }

    @Test
    fun `a chain serial revoked after registration raises key_revoked on the next round`() = testApplication {
        val file = File(dir, "status.json").apply { writeText("""{"entries":{}}""") }
        val list = com.example.pinvault.server.service.RevocationList(file, checkInterval = java.time.Duration.ZERO)
        app(service(keyPolicy = AttestationKeyPolicy.WARN, verifier = pki.verifier(revocationList = list)))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        assertEquals("pass", register("leaked-1", key, TestAttestationChains.identityDescription("leaked-1"))["result"]!!.jsonPrimitive.content)
        // Google revokes the keybox the chain was made with (its intermediate).
        file.writeText("""{"entries":{"${pki.intermediate.serialNumber.toString(16)}":{"status":"REVOKED","reason":"KEY_COMPROMISE"}}}""")
        file.setLastModified(file.lastModified() + 5_000)
        val after = attestJson(body(challenge(), "leaked-1", key, report()))
        assertEquals("reject", after["result"]!!.jsonPrimitive.content)
        assertEquals(listOf("key_revoked"), after.strings("rejectionReasons"))
        // Revoked already at registration (warn: registered unattested): the same flag.
        val k2 = ecKey()
        val atRegistration = attestJson(body(challenge(), "leaked-2", k2, report(),
            chain = TestAttestationChains.chain(pki, k2.public, TestAttestationChains.identityDescription("leaked-2"))))
        assertEquals("certificate_revoked", devices.get(scope, "leaked-2")!!.keyAttestation!!.reason)
        assertTrue("key_revoked" in atRegistration.strings("rejectionReasons"))
    }

    @Test
    fun `old_patch_level reads the attested patch level, and a report older than it is a contradiction`() = testApplication {
        app(service(keyPolicy = AttestationKeyPolicy.WARN, verifier = pki.verifier(minPatchLevel = 202401)))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        // The hardware says 2023-01; the report claims a current patch.
        val old = ecKey()
        val answer = register("old-1", old, TestAttestationChains.identityDescription("old-1").copy(osPatchLevel = 202301), report(securityPatch = "2026-09-05"))
        // The chain itself fails ATTESTATION_MIN_PATCH_LEVEL (warn: registered unattested); its facts are kept.
        assertEquals(setOf("key_unattested", "old_patch_level"), answer.strings("warnings").toSet(), "the attested level, not the claim")
        assertEquals(202301, devices.get(scope, "old-1")!!.keyFacts!!.osPatchLevel)
        // Attested 2026-09, the report says 2026-01: a patch level does not go back.
        val current = ecKey()
        assertEquals("pass", register("cur-1", current, TestAttestationChains.identityDescription("cur-1").copy(osPatchLevel = 202609),
            report(securityPatch = "2026-09-05"))["result"]!!.jsonPrimitive.content)
        assertEquals("pass", attestJson(body(challenge(), "cur-1", current, report(securityPatch = "2026-08-01")))["result"]!!.jsonPrimitive.content,
            "a month behind is within the tolerance")
        val behind = attestJson(body(challenge(), "cur-1", current, report(securityPatch = "2026-01-05")))
        assertEquals(listOf("report_mismatch"), behind.strings("rejectionReasons"))
    }

    @Test
    fun `a report that claims a chain the registration did not send is asked for the chain`() = testApplication {
        app(service(keyPolicy = AttestationKeyPolicy.WARN))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        // The library sends the chain on the first round whenever its key has one; a report that
        // says "attested" without one (a device forgotten while the app ran, or a hook that dropped
        // the chain) is not registered chain-less: key_unknown makes the library send the chain.
        val dropped = client.post("/api/v1/attest") {
            contentType(ContentType.Application.Json); setBody(body(challenge(), "hooked-1", key, report(keyAttested = true)).toString())
        }
        assertEquals(HttpStatusCode.Conflict, dropped.status)
        assertEquals("key_unknown", Json.parseToJsonElement(dropped.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content)
        assertNull(devices.get(scope, "hooked-1"), "nothing registered")
        // A key without a chain says so: no contradiction.
        assertEquals("pass", attestJson(body(challenge(), "plain-1", ecKey(), report(keyAttested = false)))["result"]!!.jsonPrimitive.content)
    }

    // ── config_rollback ──

    @Test
    fun `a lower config watermark from the same key raises config_rollback, a newer signing-key set starts again`() = testApplication {
        var keySet = 1
        app(service(keySetVersion = { keySet }))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        suspend fun round(issuedAt: Long?) = body(challenge(), "phone-1", key, report(), currentConfigVersion = 1, currentIssuedAt = issuedAt)
        val t = now - 3_600_000
        assertEquals("pass", attestJson(round(t))["result"]!!.jsonPrimitive.content)
        assertEquals("pass", attestJson(round(t + 60_000))["result"]!!.jsonPrimitive.content)
        assertEquals(t + 60_000, devices.get(scope, "phone-1")!!.configWatermark)
        // The same envelope again, and none at all (0: a fresh store), are not rollbacks.
        assertEquals("pass", attestJson(round(t + 60_000))["result"]!!.jsonPrimitive.content)
        assertEquals("pass", attestJson(round(0))["result"]!!.jsonPrimitive.content)
        assertEquals("pass", attestJson(round(null))["result"]!!.jsonPrimitive.content)
        // A restored backup: an older config than the device reported before.
        val restored = attestJson(round(t))
        assertEquals("reject", restored["result"]!!.jsonPrimitive.content)
        assertEquals(listOf("config_rollback"), restored.strings("rejectionReasons"))
        assertEquals(t + 60_000, devices.get(scope, "phone-1")!!.configWatermark, "a lower report never lowers the record")
        // A value from the future is no config this server signed: not stored.
        assertEquals("pass", attestJson(round(now + 2 * 3_600_000))["result"]!!.jsonPrimitive.content)
        assertEquals(t + 60_000, devices.get(scope, "phone-1")!!.configWatermark)
        // A newer signing-key set resets the devices' watermarks: the comparison starts again.
        keySet = 2
        assertEquals("pass", attestJson(round(t - 60_000))["result"]!!.jsonPrimitive.content)
        assertEquals(2, devices.get(scope, "phone-1")!!.configWatermarkKeySet)
        assertEquals(t - 60_000, devices.get(scope, "phone-1")!!.configWatermark)
    }

    // ── cnf ──

    /**
     * Review 2026-12-12, F2: an identity that only CLAIMED a device id at
     * enrollment (an unbound token) attested over mTLS as that device and got
     * the forcePass and annotations an administrator had set for it.
     */
    @Test
    fun `over mTLS a device's overrides go only to a certificate that proves the device id`() = testApplication {
        val service = service()
        app(service)
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        devices.annotate(scope, "vip-2", forcePass = true, forceFail = false, annotations = listOf("Pre-registered VIP"))
        val key = ecKey()
        val cert = Base64.getDecoder().decode(TestAttestationChains.chain(pki, key.public, TestAttestationChains.identityDescription("x")).last())
        suspend fun round(proves: Boolean) = assertIs<AttestationService.Outcome.Decided>(service.attest(scope,
            Json.parseToJsonElement(body(challenge(), "vip-2", key, report("rooted"))).jsonObject, "test",
            clientCertificate = cert, certificateProvesDevice = proves))

        val claimed = round(proves = false)
        assertNull(claimed.token, "no forcePass for a claim: the rooted flag rejects")
        assertEquals(1, auditStore.count("attestation_override_unproven"))

        val token = round(proves = true).token!!
        val claims = assertIs<PinVaultToken.Result.Valid>(PinVaultToken.verify(token, secrets.verificationKeys(), setOf(scope), now / 1000)).claims
        assertEquals(listOf("Pre-registered VIP"), claims.annotations)

        // forceFail holds for anyone.
        devices.annotate(scope, "vip-2", forcePass = false, forceFail = true, annotations = emptyList())
        assertNull(round(proves = false).token)
    }

    @Test
    fun `the token names the key that signed the report and, over mTLS, the client certificate`() = testApplication {
        val service = service()
        app(service)
        val key = ecKey()
        val answer = attestJson(body(challenge(), "dev-1", key, report()))
        val claims = assertIs<PinVaultToken.Result.Valid>(PinVaultToken.verify(answer["token"]!!.jsonPrimitive.content, secrets.verificationKeys(), setOf(scope), now / 1000)).claims
        // RFC 7638 thumbprint, derived here from the SPKI's uncompressed point.
        val point = key.public.encoded.takeLast(65).toByteArray()
        val url = Base64.getUrlEncoder().withoutPadding()
        val jwk = """{"crv":"P-256","kty":"EC","x":"${url.encodeToString(point.copyOfRange(1, 33))}","y":"${url.encodeToString(point.copyOfRange(33, 65))}"}"""
        assertEquals(url.encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(jwk.toByteArray())), claims.keyThumbprint)
        assertNull(claims.certThumbprint, "plain TLS: no certificate to name")

        val cert = Base64.getDecoder().decode(TestAttestationChains.chain(pki, key.public, TestAttestationChains.identityDescription("x")).last())
        val overMtls = service.attest(scope, Json.parseToJsonElement(body(challenge(), "dev-1", key, report())).jsonObject, "test", clientCertificate = cert)
        val token = assertIs<AttestationService.Outcome.Decided>(overMtls).token!!
        val mtlsClaims = assertIs<PinVaultToken.Result.Valid>(PinVaultToken.verify(token, secrets.verificationKeys(), setOf(scope), now / 1000)).claims
        assertEquals(url.encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(cert)), mtlsClaims.certThumbprint)
    }

    // ── A device that enrolled again proves its new key over mTLS (2026-10-29 #7) ──

    @Test
    fun `a new identity key presented over mTLS replaces the attested key, without the certificate it stays refused`() = testApplication {
        val service = service()
        app(service)
        val first = ecKey()
        assertEquals("pass", attestJson(body(challenge(), "dev-1", first, report()))["result"]!!.jsonPrimitive.content)

        // Unenroll + enroll: a new identity key. Over plain TLS (no certificate) nothing proves it.
        val second = ecKey()
        refused(body(challenge(), "dev-1", second, report()), HttpStatusCode.Forbidden, "key_mismatch")

        // A certificate for another key does not help either.
        val stranger = Base64.getDecoder().decode(TestAttestationChains.chain(pki, ecKey().public, TestAttestationChains.identityDescription("x")).first())
        val strangerRound = service.attest(scope, Json.parseToJsonElement(body(challenge(), "dev-1", second, report())).jsonObject, "test", clientCertificate = stranger)
        assertEquals("key_mismatch", assertIs<AttestationService.Outcome.Refused>(strangerRound).error)

        // The device's current certificate carries the very key that signs: the old key is released.
        val cert = Base64.getDecoder().decode(TestAttestationChains.chain(pki, second.public, TestAttestationChains.identityDescription("x")).first())
        // …but not when that certificate only CLAIMS the device id (a token not bound to the
        // device, an id sent at enrollment): after "forget identity" the attestation row stays,
        // and whoever enrolled under the id would take it over (review 2026-11-14, S4).
        val unproven = service.attest(scope, Json.parseToJsonElement(body(challenge(), "dev-1", second, report())).jsonObject, "test",
            clientCertificate = cert, certificateProvesDevice = false)
        assertEquals("key_mismatch", assertIs<AttestationService.Outcome.Refused>(unproven).error)
        assertEquals(0, auditStore.count("attestation_key_rebound"))
        val rebound = service.attest(scope, Json.parseToJsonElement(body(challenge(), "dev-1", second, report())).jsonObject, "test", clientCertificate = cert)
        assertIs<AttestationService.Outcome.Decided>(rebound)
        assertEquals(AttestationService.sha256Hex(second.public.encoded), devices.get(scope, "dev-1")!!.spkiSha256)
        assertEquals(1, auditStore.count("attestation_key_rebound"))
        // And the old key is the stranger now.
        refused(body(challenge(), "dev-1", first, report()), HttpStatusCode.Forbidden, "key_mismatch")
    }

    // ── mTLS: the body's deviceId is the certificate's device (pre-production review, F-9) ──

    @Test
    fun `on an mTLS listener the body's deviceId must belong to the presented certificate`() = testApplication {
        // DeviceIdBinding holds the X-Device-Id header to the certificate; the attest
        // body carries its own deviceId, which nothing compared: an enrolled device
        // could attest — and be handed a token and a config — in another device's name.
        val certs = com.example.pinvault.server.store.ClientCertStore(db)
        certs.add("dev-1", "PinVault Client: dev-1", "fp", "2026-11-01T00:00:00Z", deviceUid = "dev-1")
        certs.add("tablet-7", "PinVault Client: tablet-7", "fp7", "2026-11-01T00:00:00Z", deviceUid = "android-77")
        var presented: String? = "dev-1"
        install(io.ktor.server.application.createApplicationPlugin("FakePeerCert") {
            onCall { call ->
                presented?.let {
                    call.attributes.put(io.ktor.util.AttributeKey<javax.security.auth.x500.X500Principal>("TLSPeerPrincipal"),
                        javax.security.auth.x500.X500Principal("CN=PinVault Client: $it, O=PinVault Client, C=TR"))
                }
            }
        })
        install(ContentNegotiation) { json(Json { encodeDefaults = true; ignoreUnknownKeys = true }) }
        routing {
            attestationRoutes(scope, service(), pins, envelopes, deviceHostAclStore = DeviceHostAclStore(db), clock = { now },
                isBound = { certClientId, deviceId -> com.example.pinvault.server.route.certificateBoundTo(certClientId, deviceId, certs) })
        }
        val key = ecKey()

        // dev-1's certificate, another device's id in the body: refused before anything is read of it.
        val foreign = attest(body(challenge(), "victim-9", key, report()))
        assertEquals(HttpStatusCode.Forbidden, foreign.status, foreign.bodyAsText())
        assertEquals("device_identity_mismatch", Json.parseToJsonElement(foreign.bodyAsText()).jsonObject["error"]!!.jsonPrimitive.content)
        assertNull(devices.get(scope, "victim-9"), "no key was registered in the victim's name")

        // Its own id passes, as before.
        assertEquals("pass", attestJson(body(challenge(), "dev-1", key, report()))["result"]!!.jsonPrimitive.content)
        // A token-enrolled certificate attests as the device recorded at enrollment, and only as that.
        presented = "tablet-7"
        assertEquals(HttpStatusCode.OK, attest(body(challenge(), "android-77", ecKey(), report())).status)
        assertEquals(HttpStatusCode.Forbidden, attest(body(challenge(), "dev-1", ecKey(), report())).status)
        // A TLS listener has no certificate: unchanged.
        presented = null
        assertEquals(HttpStatusCode.OK, attest(body(challenge(), "anyone-3", ecKey(), report())).status)
    }

    @Test
    fun `verdictProvider in the body must be an object`() = testApplication {
        app(service())
        val json = Json.parseToJsonElement(body(challenge(), "dev-1", ecKey(), report())).jsonObject
        refused(JsonObject(json + ("verdictProvider" to JsonPrimitive("x"))).toString(), HttpStatusCode.BadRequest, "invalid_json")
    }

    // ── Fresh key attestation (§3.1) ────────────────────────────────────

    private val day = 86_400L
    private val freshOn = FreshAttestationSettings(intervalSeconds = day, graceSeconds = 3 * day)

    /** The chain of a key made for this round, as the library makes it: the round's nonce, the device and its registered key. */
    private fun freshChain(nonce: String, deviceId: String, registered: KeyPair, description: TestAttestationChains.Description): List<String> {
        val spki = AttestationService.sha256Hex(registered.public.encoded)
        return TestAttestationChains.chain(pki, ecKey().public, description.copy(challenge = AndroidKeyAttestation.freshChallengeFor(nonce, deviceId, spki)))
    }

    private fun JsonObject.due() = this["freshAttestation"]?.jsonPrimitive?.content == "due"

    @Test
    fun `off by default - no device is asked and none is overdue`() = testApplication {
        app(service())
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        assertEquals("pass", register("old-1", key, TestAttestationChains.identityDescription("old-1"))["result"]!!.jsonPrimitive.content)
        now += 30 * day * 1000
        val later = attestJson(body(challenge(), "old-1", key, report()))
        assertEquals("pass", later["result"]!!.jsonPrimitive.content, later.toString())
        assertFalse(later.due())
    }

    @Test
    fun `after the interval the device is asked, and a fresh chain refreshes the record`() = testApplication {
        app(service(fresh = freshOn))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        val clean = TestAttestationChains.identityDescription("px-1")
        assertFalse(register("px-1", key, clean).due(), "just registered")
        now += day * 1000
        val asked = attestJson(body(challenge(), "px-1", key, report()))
        assertEquals("pass", asked["result"]!!.jsonPrimitive.content)
        assertTrue(asked.due(), asked.toString())

        val nonce = challenge()
        val answered = attestJson(body(nonce, "px-1", key, report(),
            freshChain = freshChain(nonce, "px-1", key, clean.copy(osPatchLevel = 202610))))
        assertEquals("pass", answered["result"]!!.jsonPrimitive.content, answered.toString())
        assertFalse(answered.due(), "the round counted")
        val record = devices.get(scope, "px-1")!!
        assertEquals("ok", record.freshResult)
        assertEquals(Instant.ofEpochMilli(now).toString(), record.freshAttestedAt)
        assertEquals(202610, record.freshFacts!!.osPatchLevel)
        assertEquals(3, record.freshFacts!!.chainSerials.size)
    }

    @Test
    fun `a fresh chain that shows an unlocked bootloader now is judged on this and every later round`() = testApplication {
        app(service(fresh = freshOn))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        val clean = TestAttestationChains.identityDescription("px-2")
        register("px-2", key, clean)
        now += day * 1000
        val nonce = challenge()
        val unlocked = attestJson(body(nonce, "px-2", key, report(verifiedBootState = "orange"),
            freshChain = freshChain(nonce, "px-2", key, clean.copy(deviceLocked = false, verifiedBootState = 2))))
        assertEquals("reject", unlocked["result"]!!.jsonPrimitive.content)
        assertEquals(setOf("bootloader_unlocked", "boot_not_verified"), unlocked.strings("rejectionReasons").toSet())
        val later = attestJson(body(challenge(), "px-2", key, report(verifiedBootState = "green")))
        assertEquals(setOf("bootloader_unlocked", "boot_not_verified", "report_mismatch"), later.strings("rejectionReasons").toSet(),
            "the record now says unlocked; a green report contradicts it")
    }

    @Test
    fun `a fresh chain that does not hold up raises fresh_attestation_failed and does not count`() = testApplication {
        app(service(fresh = freshOn))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        val clean = TestAttestationChains.identityDescription("px-3")
        register("px-3", key, clean)
        now += day * 1000

        // Software level (a hook that makes the key in software).
        var nonce = challenge()
        val software = attestJson(body(nonce, "px-3", key, report(),
            freshChain = freshChain(nonce, "px-3", key, clean.copy(attestationLevel = 0, keyMintLevel = 0))))
        assertEquals(listOf("fresh_attestation_failed"), software.strings("rejectionReasons"))
        assertTrue(software.due(), "still due")
        assertEquals("software_attestation", devices.get(scope, "px-3")!!.freshResult)

        // Another round's chain (made elsewhere, brought here).
        val elsewhere = challenge()
        nonce = challenge()
        val replayed = attestJson(body(nonce, "px-3", key, report(), freshChain = freshChain(elsewhere, "px-3", key, clean)))
        assertEquals(listOf("fresh_attestation_failed"), replayed.strings("rejectionReasons"))
        assertEquals("challenge_mismatch", devices.get(scope, "px-3")!!.freshResult)

        // Another app's key.
        nonce = challenge()
        val otherApp = attestJson(body(nonce, "px-3", key, report(),
            freshChain = freshChain(nonce, "px-3", key, clean.copy(packages = listOf("com.evil")))))
        assertEquals(listOf("app_integrity"), otherApp.strings("rejectionReasons"))

        // Another operating system than at registration.
        nonce = challenge()
        val otherOs = attestJson(body(nonce, "px-3", key, report(),
            freshChain = freshChain(nonce, "px-3", key, clean.copy(verifiedBootKey = ByteArray(32) { 9 }))))
        assertEquals(listOf("report_mismatch"), otherOs.strings("rejectionReasons"))
    }

    @Test
    fun `a fresh chain made for another round neither counts nor replaces what the record says`() = testApplication {
        // Security review 2026-12-03 (G-01): a hardware chain from elsewhere, with facts of its own, refused for its challenge.
        app(service(fresh = freshOn))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        val clean = TestAttestationChains.identityDescription("px-6")
        register("px-6", key, clean)
        now += day * 1000
        val elsewhere = challenge()
        val nonce = challenge()
        val replayed = attestJson(body(nonce, "px-6", key, report(),
            freshChain = freshChain(elsewhere, "px-6", key, clean.copy(osPatchLevel = 202610))))
        assertEquals(listOf("fresh_attestation_failed"), replayed.strings("rejectionReasons"))
        assertTrue(replayed.due(), "still due")
        val record = devices.get(scope, "px-6")!!
        assertEquals("challenge_mismatch", record.freshResult)
        assertNull(record.freshFacts, "the registration's facts stand")
        assertNull(record.freshAttestedAt, "the refused round did not reset the clock")
        // So past the grace the device is overdue, as if that round had not been.
        now += 3 * day * 1000
        val later = attestJson(body(challenge(), "px-6", key, report()))
        assertTrue("fresh_attestation_overdue" in later.strings("rejectionReasons"), later.toString())
    }

    @Test
    fun `a revoked certificate in the fresh chain raises key_revoked`() = testApplication {
        val serial = pki.intermediate.serialNumber.toString(16)
        var revoked = false
        val verifier = object : AndroidKeyAttestation(listOf(pki.root), setOf(TestAttestationChains.PACKAGE), setOf(TestAttestationChains.SIGNER_HEX)) {
            override fun verifyFreshKey(chainBase64: List<String>?, expectedChallenge: ByteArray) =
                if (revoked) Verdict(false, AttestationService.CERTIFICATE_REVOKED) else super.verifyFreshKey(chainBase64, expectedChallenge)
        }
        app(service(fresh = freshOn, verifier = verifier))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        val clean = TestAttestationChains.identityDescription("px-4")
        register("px-4", key, clean)
        now += day * 1000
        revoked = true
        val nonce = challenge()
        val answer = attestJson(body(nonce, "px-4", key, report(), freshChain = freshChain(nonce, "px-4", key, clean)))
        assertEquals(listOf("key_revoked"), answer.strings("rejectionReasons"), serial)
        assertTrue(answer.due())
    }

    @Test
    fun `a hardware device without a fresh chain past the grace is overdue, a software one only asked`() = testApplication {
        app(service(fresh = freshOn))
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        register("px-5", key, TestAttestationChains.identityDescription("px-5"))
        val emu = ecKey()
        register("emu-5", emu, TestAttestationChains.identityDescription("emu-5").copy(attestationLevel = 0, keyMintLevel = 0))

        now += (day + 3 * day - 1) * 1000
        val inGrace = attestJson(body(challenge(), "px-5", key, report()))
        assertEquals("pass", inGrace["result"]!!.jsonPrimitive.content)
        assertTrue(inGrace.due())
        now += 1000
        val overdue = attestJson(body(challenge(), "px-5", key, report()))
        assertEquals(listOf("fresh_attestation_overdue"), overdue.strings("rejectionReasons"))

        val software = attestJson(body(challenge(), "emu-5", emu, report()))
        assertEquals("pass", software["result"]!!.jsonPrimitive.content, software.toString())
        assertTrue(software.due())
        // Its software-level fresh chain says nothing either; the round counts and it is not asked again.
        val nonce = challenge()
        val answered = attestJson(body(nonce, "emu-5", emu, report(),
            freshChain = freshChain(nonce, "emu-5", emu, TestAttestationChains.identityDescription("emu-5").copy(attestationLevel = 0, keyMintLevel = 0))))
        assertEquals("pass", answered["result"]!!.jsonPrimitive.content)
        assertFalse(answered.due())
        assertNull(devices.get(scope, "emu-5")!!.freshFacts)
        assertEquals("software_attestation", devices.get(scope, "emu-5")!!.freshResult)
    }

    @Test
    fun `fresh settings parse and refuse what would not start`() {
        assertEquals(FreshAttestationSettings(0, 259_200), FreshAttestationSettings.fromEnv { null })
        assertEquals(FreshAttestationSettings(86_400, 3600), FreshAttestationSettings.fromEnv { mapOf("ATTESTATION_FRESH_INTERVAL_SECONDS" to "86400", "ATTESTATION_FRESH_GRACE_SECONDS" to "3600")[it] })
        assertFailsWith<IllegalStateException> { FreshAttestationSettings.fromEnv { if (it == "ATTESTATION_FRESH_INTERVAL_SECONDS") "30" else null } }
        assertFailsWith<IllegalStateException> { FreshAttestationSettings.fromEnv { if (it == "ATTESTATION_FRESH_GRACE_SECONDS") "-1" else null } }
    }

    // ── Token anomalies (§5.2) ──────────────────────────────────────────

    @Test
    fun `a reported token anomaly raises token_anomaly until it lapses or is cleared`() = testApplication {
        val service = service()
        install(ContentNegotiation) { json(Json { encodeDefaults = true; ignoreUnknownKeys = true }) }
        routing {
            attestationRoutes(scope, service, pins, envelopes, deviceHostAclStore = DeviceHostAclStore(db), clock = { now })
            attestationAdminRoutes(service, policies, devices, secrets, AuditLog(auditStore, null))
        }
        policies.put(scope, AttestationPolicy.strict(revealReasons = true), "test")
        val key = ecKey()
        assertEquals("pass", register("ph-1", key, TestAttestationChains.identityDescription("ph-1"))["result"]!!.jsonPrimitive.content)

        val reportUrl = "/api/v1/config-apis/$scope/attestation/devices/ph-1/anomaly"
        assertEquals(HttpStatusCode.BadRequest, client.post(reportUrl) { contentType(ContentType.Application.Json); setBody("{}") }.status)
        assertEquals(HttpStatusCode.NotFound, client.post("/api/v1/config-apis/$scope/attestation/devices/nobody/anomaly") {
            contentType(ContentType.Application.Json); setBody("""{"reason":"addresses: 9"}""") }.status)
        val reported = client.post(reportUrl) { contentType(ContentType.Application.Json); setBody("""{"reason":"addresses: 9 in 600 s","addresses":9}""") }
        assertEquals(HttpStatusCode.OK, reported.status, reported.bodyAsText())
        assertEquals("addresses: 9 in 600 s", devices.get(scope, "ph-1")!!.anomalyReason)
        assertEquals(1, auditStore.count(action = "attestation_token_anomaly"))

        val flagged = attestJson(body(challenge(), "ph-1", key, report()))
        assertEquals(listOf("token_anomaly"), flagged.strings("rejectionReasons"))
        assertNull(flagged["token"])

        // It lapses after ATTESTATION_ANOMALY_TTL_SECONDS (an hour by default).
        now += 3600 * 1000L
        assertEquals("pass", attestJson(body(challenge(), "ph-1", key, report()))["result"]!!.jsonPrimitive.content)

        // Reported again, then cleared by an administrator.
        client.post(reportUrl) { contentType(ContentType.Application.Json); setBody("""{"reason":"requests: 5000"}""") }
        assertEquals("reject", attestJson(body(challenge(), "ph-1", key, report()))["result"]!!.jsonPrimitive.content)
        assertEquals(HttpStatusCode.OK, client.delete(reportUrl).status)
        assertEquals(HttpStatusCode.NotFound, client.delete(reportUrl).status, "nothing left to clear")
        assertEquals("pass", attestJson(body(challenge(), "ph-1", key, report()))["result"]!!.jsonPrimitive.content)
    }
}
