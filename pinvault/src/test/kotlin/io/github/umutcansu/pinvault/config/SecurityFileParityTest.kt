package io.github.umutcansu.pinvault.config

import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import io.github.umutcansu.pinvault.internal.Fields
import io.github.umutcansu.pinvault.model.PinVaultConfig
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Starting from the security file: the decisions the Android library shares
 * with the iOS one, from ONE file,
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/security-file.json`
 * (its `_about` says how to read it). Every case is parsed and its `expect`
 * compared with a summary computed from the built [PinVaultConfig]; and the
 * keys the parser reads are compared with the fixture's `keys`, so the list
 * and the parser cannot drift apart.
 *
 * Gradle does not know the JSON as a test input: a change to it alone needs
 * `--rerun-tasks`.
 */
class SecurityFileParityTest {

    private val fixture: JsonObject by lazy {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/security-file.json")
        assertTrue("run from the pinvault module directory (${file.absolutePath})", file.isFile)
        JsonParser.parseString(file.readText(Charsets.UTF_8)).asJsonObject
    }

    private val gson = GsonBuilder().disableHtmlEscaping().serializeNulls().create()

    private fun options(case: JsonObject): SecurityFileOptions {
        val builder = SecurityFileOptions.Builder()
        case.getAsJsonObject("options")?.let { o ->
            o.keySet().forEach {
                require(it == "includeOptional" || it == "acceptFileRelaxationsInRelease") { "unknown option '$it' in the fixture" }
            }
            o.getAsJsonArray("includeOptional")?.let { ids -> builder.includeOptional(*ids.map { it.asString }.toTypedArray()) }
            o.getAsJsonArray("acceptFileRelaxationsInRelease")?.let { ids ->
                builder.acceptFileRelaxationsInRelease(*ids.map { it.asString }.toTypedArray())
            }
        }
        return builder.build()
    }

    private fun text(case: JsonObject): String =
        case["fileText"]?.asString ?: gson.toJson(case.getAsJsonObject("file"))

    private fun strings(list: List<String>) = JsonArray().apply { list.forEach { add(it) } }

    private fun nullable(value: String?): JsonElement = value?.let(::JsonPrimitive) ?: JsonNull.INSTANCE

    /** `api.example.com:443` for `https://api.example.com:443/`: the form the file writes. */
    private fun hostPort(url: String) = url.toHttpUrl().let { "${it.host}:${it.port}" }

    /** The fixture's summary of [config] (keys as `_about` names them; counts for key lists). */
    private fun summary(config: PinVaultConfig) = JsonObject().apply {
        add("blocks", JsonArray().apply {
            config.configApis.values.forEach { b ->
                add(JsonObject().apply {
                    addProperty("id", b.id)
                    addProperty("url", b.configUrl)
                    add("bootstrapHosts", strings(b.bootstrapPins.map { it.hostname }.sorted()))
                    addProperty("signatureKeys", b.signaturePublicKeys.size)
                    addProperty("requiredSignatures", b.requiredSignatures)
                    addProperty("recoveryKeys", b.recoveryPublicKeys.size)
                    addProperty("requiredRecoverySignatures", b.requiredRecoverySignatures)
                    add("serverScope", nullable(b.serverScope))
                    addProperty("clientCaPins", b.clientCaPins.size)
                    addProperty("attestation", b.attestationEnabled)
                    addProperty("proofOfPossession", b.tokenProof)
                    addProperty("allowUnsigned", b.allowUnsigned)
                    addProperty("allowUnpinnedConfigApi", b.allowUnpinnedConfigApi)
                    addProperty("allowServerGeneratedKey", b.allowServerGeneratedKey)
                    add("enrollmentUrl", nullable(b.enrollmentUrl))
                    add("renewalUrl", nullable(b.renewalUrl))
                    addProperty("healthEndpoint", b.healthEndpoint)
                    addProperty("configEndpoint", b.configEndpoint)
                    addProperty("enrollmentEndpoint", b.enrollmentEndpoint)
                    addProperty("clientCertEndpoint", b.clientCertEndpoint)
                    addProperty("vaultReportEndpoint", b.vaultReportEndpoint)
                    addProperty("clientCertLabel", b.clientCertLabel)
                    add("tokenHosts", strings(b.tokenHosts))
                    add("clientCertHosts", strings(b.clientCertHosts.map(::hostPort)))
                    addProperty("maxClientCertLifetimeDays", b.maxClientCertLifetimeDays)
                    add("wantPinsFor", strings(b.wantPinsFor))
                })
            }
        })
        add("staticPinHosts", strings(config.staticPins?.pins?.map { it.hostname }.orEmpty()))
        add("vaultFiles", strings(config.vaultFiles.keys.toList()))
        add("require", JsonObject().apply {
            addProperty("requireUnlockedDevice", config.requireUnlockedDevice)
            addProperty("requireUnlockedDeviceFallback", config.requireUnlockedDeviceFallback)
            addProperty("requireHardwareBackedKeys", config.requireHardwareBackedKeys)
            addProperty("managedTrustRoots", config.managedTrustRoots)
            addProperty("wipeVaultFilesOnRevocation", config.wipeVaultFilesOnRevocation)
            add("requireCaTrust", strings(config.caTrustHosts))
            add("expectedSignerSha256", strings(config.expectedSignerSha256))
            addProperty("expiredConfigGraceMs", config.expiredConfigGraceMs)
            addProperty("vaultFileMaxOfflineAgeMs", config.vaultFileMaxOfflineAgeMs)
        })
    }

    /** What differs between [expect] (only the keys it gives) and [actual]. */
    private fun differences(expect: JsonObject, actual: JsonObject): List<String> {
        val out = mutableListOf<String>()
        expect.entrySet().forEach { (key, value) ->
            if (key == "accepted" || key == "errorContains" || key == "releaseRefused" || key == "releaseErrorContains") return@forEach
            val got = actual[key]
            when {
                got == null -> out += "$key: no such summary key (add it to the test's summary)"
                key == "blocks" -> {
                    val want = value.asJsonArray
                    val have = got.asJsonArray
                    if (want.size() != have.size()) {
                        out += "blocks: expected ${want.size()} started, got ${have.map { it.asJsonObject["id"] }}"
                    } else want.forEachIndexed { i, w ->
                        w.asJsonObject.entrySet().forEach { (k, v) ->
                            val h = have[i].asJsonObject[k]
                            if (h == null) out += "blocks[$i].$k: no such summary key"
                            else if (h != v) out += "blocks[$i].$k: expected $v, got $h"
                        }
                    }
                }
                key == "require" -> value.asJsonObject.entrySet().forEach { (k, v) ->
                    val h = got.asJsonObject[k]
                    if (h == null) out += "require.$k: no such summary key"
                    else if (h != v) out += "require.$k: expected $v, got $h"
                }
                got != value -> out += "$key: expected $value, got $got"
            }
        }
        return out
    }

    /**
     * `release: true` → the release rule with "this is a release build"
     * forced ([SecurityFile.releaseRefusal], the pure part of
     * `PinVault.releaseRefusal`); without it the case is a debug build, where
     * nothing is refused.
     */
    private fun releaseDifferences(case: JsonObject, config: PinVaultConfig): List<String> {
        val expect = case.getAsJsonObject("expect")
        val refusal = if (case["release"]?.asBoolean == true) SecurityFile.releaseRefusal(config) else null
        val out = mutableListOf<String>()
        expect["releaseRefused"]?.asBoolean?.let { want ->
            if (want != (refusal != null)) out += "releaseRefused: expected $want, got ${refusal != null} (${refusal?.message})"
        }
        expect["releaseErrorContains"]?.asString?.let { part ->
            if (refusal == null || !refusal.message!!.contains(part)) out += "release refusal '${refusal?.message}' does not contain '$part'"
        }
        return out
    }

    @Test
    fun `every case is accepted or refused as the shared fixture says`() {
        val cases = fixture.getAsJsonArray("cases")
        assertTrue(cases.size() > 0)
        val mismatches = cases.mapNotNull { element ->
            val case = element.asJsonObject
            val name = case["name"].asString
            val expect = case.getAsJsonObject("expect")
            val accepted = expect["accepted"].asBoolean
            val result = runCatching { PinVaultConfig.fromSecurityFileText(text(case), options = options(case)) }
            val error = result.exceptionOrNull()
            when {
                error != null && error !is SecurityFileException ->
                    "$name: threw ${error.javaClass.simpleName} (${error.message}), not SecurityFileException"
                accepted && error != null -> "$name: refused (${error.message}), expected accepted"
                !accepted && error == null -> "$name: accepted, expected refused"
                !accepted -> expect["errorContains"]?.asString?.takeUnless { error!!.message!!.contains(it) }
                    ?.let { "$name: message '${error!!.message}' does not contain '$it'" }
                else -> (differences(expect, summary(result.getOrThrow())) + releaseDifferences(case, result.getOrThrow()))
                    .takeIf { it.isNotEmpty() }?.let { "$name: " + it.joinToString("; ") }
            }
        }
        assertTrue("differs from security-file.json:\n" + mismatches.joinToString("\n"), mismatches.isEmpty())
    }

    /** A value for every key the fixture lists, per object: the test fails on a key it has no value for. */
    private val values: Map<String, Map<String, Any>> = mapOf(
        "root" to emptyMap(), // built below
        "configApis[]" to mapOf(
            "id" to "default-tls",
            "url" to "https://config.example.com:8091/",
            "bootstrapPins" to listOf(mapOf("hostname" to "config.example.com", "sha256" to listOf(PIN_A, PIN_B))),
            "signaturePublicKeys" to listOf(KEY_A),
            "requiredSignatures" to 1,
            "recoveryPublicKeys" to listOf(KEY_B),
            "requiredRecoverySignatures" to 1,
            "serverScope" to "default-tls",
            "clientCaPins" to listOf(PIN_A),
            "attestation" to true,
            "tokenHosts" to listOf("api.example.com"),
            "proofOfPossession" to true,
            "clientCertHosts" to listOf("api.example.com:443"),
            "enrollmentUrl" to "https://config.example.com:8091/",
            "renewalUrl" to "https://config.example.com:8093/",
            "healthEndpoint" to "health",
            "configEndpoint" to "pinning/v2/config",
            "enrollmentEndpoint" to "pinning/v2/enroll",
            "clientCertEndpoint" to "pinning/v2/certs",
            "vaultReportEndpoint" to "pinning/v2/vault-report",
            "clientCertLabel" to "acme",
            "maxClientCertLifetimeDays" to 90,
            "wantPinsFor" to listOf("api.example.com"),
            "optional" to false,
            "allowUnsigned" to false,
            "allowUnpinnedConfigApi" to false,
            "allowServerGeneratedKey" to true
        ),
        "require" to mapOf(
            "requireUnlockedDevice" to true,
            "requireUnlockedDeviceAllowFallback" to true,
            "requireHardwareBackedKeys" to true,
            "requirePinnedReactNativeNetworking" to true,
            "allowUnpinnedReactNativeNetworking" to false,
            "managedTrustRoots" to true,
            "wipeVaultFilesOnRevocation" to true,
            "requireCaTrust" to listOf("api.example.com"),
            "expectedSignerSha256" to listOf("aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233"),
            "expectedBundleIds" to listOf("com.example.app"),
            "expectedTeamIds" to listOf("ABCDE12345"),
            "expiredConfigGraceSeconds" to 60,
            "vaultFileMaxOfflineAgeSeconds" to 3600,
            "userAuthStrength" to "BIOMETRIC_CURRENT_SET"
        ),
        "vaultFiles[]" to mapOf(
            "key" to "statement",
            "signaturePublicKey" to KEY_A,
            "encryption" to "USER_AUTH",
            "userAuth" to "REQUIRED",
            "maxOfflineAgeSeconds" to 86400,
            "wipeWhenStale" to true,
            "configApi" to "default-tls",
            "endpoint" to "api/v1/vault/statement",
            "accessPolicy" to "TOKEN"
        ),
        "ios" to mapOf("resolve" to mapOf("config.example.com" to "10.0.0.12"))
    )

    /** Which object a [Fields] path is, in the fixture's naming. */
    private fun objectOf(path: String): String? = when {
        path.isEmpty() -> "root"
        Regex("^configApis\\[\\d+]$").matches(path) -> "configApis[]"
        Regex("^vaultFiles\\[\\d+]$").matches(path) -> "vaultFiles[]"
        path == "require" || path == "ios" -> path
        else -> null
    }

    @Test
    fun `a file with every listed key parses, and the parser reads exactly those keys`() {
        val keys = fixture.getAsJsonObject("keys")
        val listed: Map<String, Set<String>> = keys.keySet().filter { it != "_about" }
            .associateWith { o -> keys.getAsJsonArray(o).map { it.asString }.toSet() }
        assertEquals("objects in the fixture's keys", listed.keys, values.keys)
        val objects = listed.mapValues { (o, names) ->
            if (o == "root") return@mapValues emptyMap<String, Any>()
            names.associateWith { values.getValue(o)[it] ?: throw AssertionError("$o.$it: listed in the fixture, the test has no value for it") }
        }
        val root = listed.getValue("root").associateWith { key ->
            when (key) {
                "configApis" -> listOf(objects.getValue("configApis[]"))
                "vaultFiles" -> listOf(objects.getValue("vaultFiles[]"))
                "staticPins" -> mapOf("version" to 1, "pins" to listOf(mapOf("hostname" to "api.example.com", "sha256" to listOf(PIN_A, PIN_B))))
                else -> objects[key] ?: throw AssertionError("root.$key: listed in the fixture, the test has no value for it")
            }
        }

        val read = mutableMapOf<String, MutableSet<String>>()
        Fields.readHook = { path, key -> objectOf(path)?.let { read.getOrPut(it) { mutableSetOf() } += key } }
        // staticPins and configApis are refused together (static pins start offline,
        // the blocks would never be used): two files, every listed key in one of them.
        val (config, offline) = try {
            PinVaultConfig.fromSecurityFileText(gson.toJson(root - "staticPins")) to
                PinVaultConfig.fromSecurityFileText(gson.toJson(root - "configApis" - "vaultFiles"))
        } finally {
            Fields.readHook = null
        }
        assertEquals(1, config.configApis.size)
        assertEquals(setOf("statement"), config.vaultFiles.keys)
        assertEquals(1, offline.staticPins!!.pins.size)
        listed.forEach { (o, names) -> assertEquals("keys read in $o", names, read[o].orEmpty()) }
    }

    @Test
    fun `an unlisted key is refused in every object`() {
        val base = """{"configApis":[{"id":"a","url":"https://config.example.com/","bootstrapPins":[{"hostname":"config.example.com","sha256":["$PIN_A","$PIN_B"]}],"signaturePublicKeys":["$KEY_A"]%s}]%s}"""
        listOf(
            base.format(",\"extra\":1", "") to "configApis[0]",
            base.format("", ",\"extra\":1") to "pinvault_security.json",
            base.format("", ",\"require\":{\"extra\":1}") to "require",
            base.format("", ",\"vaultFiles\":[{\"key\":\"k\",\"configApi\":\"a\",\"endpoint\":\"x\",\"extra\":1}]") to "vaultFiles[0]",
            base.format("", ",\"ios\":{\"extra\":1}") to "ios",
        ).forEach { (text, where) ->
            val e = runCatching { PinVaultConfig.fromSecurityFileText(text) }.exceptionOrNull()
            assertTrue("$where: ${e?.message}", e is SecurityFileException && e.message!!.contains("'extra'") && e.message!!.contains(where))
        }
    }

    private companion object {
        const val PIN_A = "6js491FVyjNMXgvTpgowb2wKqkcpeypJ9ZG3yenXSto="
        const val PIN_B = "DYlpWroRQVTPdfRJ/IED+iWC/BjHVRH3xU2QaYdaW+Q="
        const val KEY_A = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE04VXLFV69g8w89xqPOaHxxsyaVspZIAfSL8WRNMYy0wAvVkQmrZJvLHdx3O89Y8jdHNnn92lGy5QtW1//HXZVA=="
        const val KEY_B = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEw2xgv/fuD/z7DabXjJZOylNaWQKA/LDBbWzQUbeH1XJT7bLHvle8RJdrWYr2fD4XJph2QWzlsRJgP5t36ZZvbg=="
    }
}
