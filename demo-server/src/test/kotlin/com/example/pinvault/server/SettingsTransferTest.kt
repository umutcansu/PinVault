package com.example.pinvault.server

import com.example.pinvault.server.GovernanceHarness.Companion.ALICE
import com.example.pinvault.server.model.HostPin
import com.example.pinvault.server.service.attestation.AttestationPolicy
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Settings export / import (2026-11-30): the file carries no secret and the
 * export is audited; an import is previewed, waits for a second admin, only
 * adds and updates, publishes changed pins as NEW versions, creates a missing
 * Config API stopped, goes stale when what its card lists moves, and refuses
 * a file that is broken or of another format version.
 */
class SettingsTransferTest {

    private lateinit var dir: File

    private val pinsA = listOf("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=")
    private val pinsB = listOf("CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCA=", "DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDA=")
    private val pinsC = listOf("EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEA=", "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFA=")
    private val root = "RRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRRA="
    private val secretBytes = "TOP-SECRET-VAULT-CONTENT".toByteArray()

    @BeforeTest
    fun setUp() { dir = kotlin.io.path.createTempDirectory("pinvault-settings-transfer-").toFile() }

    @AfterTest
    fun tearDown() { dir.deleteRecursively() }

    private fun harness(name: String, required: Int = 2) = GovernanceHarness(File(dir, name).also { it.mkdirs() }, required = required)

    /** A source server with something in every section. */
    private fun GovernanceHarness.seedSource() {
        pins.save(scope, pins.load(scope).copy(
            pins = listOf(HostPin("api.example.com", pinsB, version = 3), HostPin("new.example.com", pinsC, version = 7, mtls = true)),
            trustRoots = listOf(root)
        ))
        settings.save(mapOf("CONFIG_TTL_SECONDS" to "3600", "PIN_LIVE_CHECK" to "warn"))
        hostAcl.addDefault(scope, "api.example.com")
        hostAcl.grant(scope, "phone-1", "new.example.com", "2026-11-30T00:00:00Z")
        vaultFiles.put(scope, "model.bin", secretBytes, accessPolicy = "api_key", encryption = "plain")
        vaultFiles.put(scope, "only-here.bin", secretBytes, accessPolicy = "token", encryption = "plain")
        attestationPolicies.put(scope, attestation.policyFor(scope).copy(tokenTtlSeconds = 900, flags = attestation.policyFor(scope).flags + ("adb_enabled" to "ignore")), "alice")
        registry.ensureRegistered("staging", 9191, "tls")
        pins.save("staging", pins.load("staging").copy(pins = listOf(HostPin("stage.example.com", pinsA, version = 1))))
    }

    private fun GovernanceHarness.exportFile(): ByteArray {
        val answer = call("GET", "/api/v1/settings/export", ALICE)
        assertEquals(200, answer.status, answer.body)
        return answer.bytes
    }

    @Test
    fun `the export holds every section, no secret, and is audited with who took it`() {
        harness("src").use { h ->
            h.seedSource()
            val answer = h.call("GET", "/api/v1/settings/export", ALICE)
            assertEquals(200, answer.status, answer.body)
            assertTrue(answer.headers.firstValue("Content-Disposition").orElse("").startsWith("attachment; filename=pinvault-settings-"),
                answer.headers.firstValue("Content-Disposition").toString())
            val file = answer.json
            assertEquals("pinvault-settings", file["format"]!!.jsonPrimitive.content)
            assertEquals(1, file["formatVersion"]!!.jsonPrimitive.content.toInt())
            assertEquals("alice", file["exportedBy"]!!.jsonPrimitive.content)
            assertEquals("3600", file["serverSettings"]!!.jsonObject["values"]!!.jsonObject["CONFIG_TTL_SECONDS"]!!.jsonPrimitive.content)
            val default = file["configApis"]!!.jsonArray.map { it.jsonObject }.first { it["id"]!!.jsonPrimitive.content == h.scope }
            assertEquals(2, default["pins"]!!.jsonArray.size)
            assertEquals(listOf(root), default["trustRoots"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertEquals(listOf("api.example.com"), default["defaultHostAcl"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertNotNull(default["deviceHostAcl"]!!.jsonObject["phone-1"])
            assertEquals("api_key", default["vaultFiles"]!!.jsonArray.map { it.jsonObject }.first { it["key"]!!.jsonPrimitive.content == "model.bin" }["accessPolicy"]!!.jsonPrimitive.content)
            assertEquals(900, default["attestationPolicy"]!!.jsonObject["tokenTtlSeconds"]!!.jsonPrimitive.content.toInt())
            assertTrue(file["configApis"]!!.jsonArray.any { it.jsonObject["id"]!!.jsonPrimitive.content == "staging" })

            // No secret: vault contents, API keys.
            val text = answer.body
            assertFalse(text.contains("TOP-SECRET"), "vault contents are never exported")
            assertFalse(text.contains(java.util.Base64.getEncoder().encodeToString(secretBytes)), "not even encoded")
            assertFalse(text.contains(GovernanceHarness.ALICE) || text.contains(GovernanceHarness.BOB) || text.contains(GovernanceHarness.SHARED))
            assertFalse(text.contains("BEGIN"), "no key or certificate material")

            val entry = h.auditStore.page(50, 0).first { it.action == "settings_exported" }
            assertEquals("alice", entry.actor)
        }
    }

    @Test
    fun `an import is previewed, waits for a second admin, adds and updates only, and pins go on from this server's version`() {
        val file = harness("src").use { h -> h.seedSource(); h.exportFile() }
        harness("dst").use { h ->
            // The target: api.example.com at v5 with other pins, a host and a list name of its own.
            h.pins.save(h.scope, h.pins.load(h.scope).copy(pins = listOf(
                HostPin("api.example.com", pinsA, version = 5), HostPin("keep.example.com", pinsC, version = 2))))
            h.hostAcl.addDefault(h.scope, "keep.example.com")
            h.vaultFiles.put(h.scope, "model.bin", "other".toByteArray(), accessPolicy = "token", encryption = "plain")

            val preview = h.call("POST", "/api/v1/settings/import/preview", ALICE, file)
            assertEquals(200, preview.status, preview.body)
            val items = preview.json["changes"]!!.jsonArray.map { it.jsonObject }
            fun has(section: String, item: String) = items.any { it["section"]!!.jsonPrimitive.content == section && it["item"]!!.jsonPrimitive.content.startsWith(item) }
            assertTrue(has("pins", "api.example.com") && has("pins", "new.example.com"), preview.body)
            assertTrue(has("Config APIs", "Config API"), "staging is created")
            assertTrue(has("vault files", "model.bin") && has("host lists", "default host list") && has("attestation", "tokenTtlSeconds"))
            assertTrue(preview.json["skipped"]!!.jsonArray.any { it.jsonObject["item"]!!.jsonPrimitive.content == "only-here.bin" }, "a file this server lacks is left out")
            assertEquals(5, h.pins.load(h.scope).pins.first { it.hostname == "api.example.com" }.version, "the preview writes nothing")

            val pending = h.call("POST", "/api/v1/settings/import", ALICE, file)
            assertEquals(202, pending.status, pending.body)
            val cr = h.changeRequest(pending.changeRequestId)
            assertTrue(cr.summary.startsWith("Import settings from the file of alice"), cr.summary)
            assertTrue(h.detail(pending.changeRequestId)["changes"]!!.jsonArray.isNotEmpty())
            assertEquals(pinsA, h.pinsOf("api.example.com"), "nothing written before the approval")

            val approved = h.approve(pending.changeRequestId)
            assertEquals(200, approved.status, approved.body)

            val after = h.pins.load(h.scope)
            val api = after.pins.first { it.hostname == "api.example.com" }
            assertEquals(pinsB, api.sha256)
            assertEquals(6, api.version, "a new version here, not the file's v3")
            assertEquals(1, after.pins.first { it.hostname == "new.example.com" }.version, "a new host starts here, not at the file's v7")
            assertTrue(after.pins.first { it.hostname == "new.example.com" }.mtls)
            assertEquals(pinsC, h.pinsOf("keep.example.com"), "a host the file does not mention stays")
            assertEquals(listOf(root), after.trustRoots)
            assertEquals(setOf("api.example.com", "keep.example.com"), h.hostAcl.listDefault(h.scope).toSet(), "names are added, none removed")
            assertEquals(listOf("new.example.com"), h.hostAcl.listForDevice(h.scope, "phone-1"))
            assertEquals("api_key", h.vaultFiles.meta(h.scope, "model.bin")!!.accessPolicy)
            assertEquals("other", h.vaultFiles.get(h.scope, "model.bin")!!.content.toString(Charsets.UTF_8), "contents never move")
            assertNull(h.vaultFiles.meta(h.scope, "only-here.bin"))
            assertEquals(900, h.attestation.policyFor(h.scope).tokenTtlSeconds)
            assertEquals(mapOf("CONFIG_TTL_SECONDS" to "3600", "PIN_LIVE_CHECK" to "warn"), h.settings.values())

            // staging: registered, not started.
            val staging = h.registry.rows().first { it.id == "staging" }
            assertFalse(staging.autoStart)
            assertEquals(9191, staging.port)
            assertTrue(h.stoppedApis.any { it.id == "staging" })
            assertEquals(listOf(pinsA), h.pins.load("staging").pins.map { it.sha256 })

            assertTrue(h.actions().contains("settings_imported"))
            assertTrue(h.history.getByHostname("api.example.com").any { it.event == "pins_updated" && it.version == 6 }, h.history.getByHostname("api.example.com").toString())

            // The same file again changes nothing, and no version moves.
            val again = h.call("POST", "/api/v1/settings/import/preview", ALICE, file)
            assertEquals(0, again.json["changes"]!!.jsonArray.size, again.body)
        }
    }

    @Test
    fun `an approval after a line of the card moved is stale and writes nothing`() {
        val file = harness("src").use { h -> h.seedSource(); h.exportFile() }
        harness("dst").use { h ->
            val pending = h.call("POST", "/api/v1/settings/import", ALICE, file)
            assertEquals(202, pending.status, pending.body)
            // Another admin publishes api.example.com in between: the card's "before" is no longer true.
            h.pins.save(h.scope, h.pins.load(h.scope).copy(pins = listOf(HostPin("api.example.com", pinsA, version = 1))))
            val late = h.approve(pending.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertEquals("stale", h.changeRequest(pending.changeRequestId).status)
            assertEquals(pinsA, h.pinsOf("api.example.com"))
            assertTrue(h.settings.values().isEmpty(), "nothing of the file was written")
            assertTrue(h.actions().contains("change_stale"))
        }
    }

    @Test
    fun `a broken file or one of another format version is refused with a clear error and leaves no request`() {
        harness("dst").use { h ->
            fun refused(body: String, error: String) {
                for (path in listOf("/api/v1/settings/import/preview", "/api/v1/settings/import")) {
                    val answer = h.call("POST", path, ALICE, body)
                    assertEquals(400, answer.status, "$path: ${answer.body}")
                    assertEquals(error, answer.json["error"]!!.jsonPrimitive.content, answer.body)
                    assertTrue(answer.json["message"]!!.jsonPrimitive.content.isNotBlank())
                }
            }
            refused("{not json", "invalid_file")
            refused("""{"pins":[]}""", "not_a_settings_file")
            refused("""{"format":"pinvault-settings","formatVersion":2}""", "unsupported_format_version")
            refused("""{"format":"pinvault-settings","formatVersion":"1"}""", "invalid_file")
            refused("""{"format":"pinvault-settings","formatVersion":1,"configApis":[{"id":"default-tls","port":8091,"pins":[{"hostname":"*.com","sha256":["x"]}]}]}""",
                "invalid_settings_file")
            refused("""{"format":"pinvault-settings","formatVersion":1,"serverSettings":{"values":{"API_KEY":"x"}}}""", "invalid_settings_file")
            refused("""{"format":"pinvault-settings","formatVersion":1,"configApis":[{"id":"a|b","port":1}]}""", "invalid_settings_file")
            val bad = h.call("POST", "/api/v1/settings/import/preview", ALICE, """{"format":"pinvault-settings","formatVersion":2}""")
            assertTrue(bad.json["message"]!!.jsonPrimitive.content.contains("version 1"), bad.body)
            assertTrue(h.changeRequests.list(null).isEmpty(), "a refused file leaves nothing to approve")
        }
    }

    @Test
    fun `an import that would stop the server from starting is refused before anyone is asked`() {
        harness("dst").use { h ->
            val body = """{"format":"pinvault-settings","formatVersion":1,"serverSettings":{"values":{"ENROLLMENT_ATTESTATION":"enforce"}}}"""
            val preview = h.call("POST", "/api/v1/settings/import/preview", ALICE, body)
            assertEquals(200, preview.status, preview.body)
            assertTrue(preview.json["problems"]!!.jsonArray.isNotEmpty(), preview.body)
            val answer = h.call("POST", "/api/v1/settings/import", ALICE, body)
            assertEquals(422, answer.status, answer.body)
            assertTrue(h.changeRequests.list(null).isEmpty())
        }
    }

    @Test
    fun `with approvals off the import runs at once and is audited`() {
        val file = harness("src").use { h -> h.seedSource(); h.exportFile() }
        harness("dst", required = 1).use { h ->
            val answer = h.call("POST", "/api/v1/settings/import", ALICE, file)
            assertEquals(200, answer.status, answer.body)
            assertEquals(JsonPrimitive(true), answer.json["applied"])
            assertEquals(pinsB, h.pinsOf("api.example.com"))
            assertTrue(h.actions().contains("settings_imported"))
        }
    }

    @Test
    fun `the card stays a difference from what is here, and an unchanged policy is no line`() {
        harness("dst").use { h ->
            val current = h.attestation.policyFor(h.scope)
            val body = Json.encodeToString(JsonObject.serializer(), Json.parseToJsonElement(
                """{"format":"pinvault-settings","formatVersion":1,"configApis":[{"id":"${h.scope}","port":8091,"mode":"tls",
                   "attestationPolicy":{"tokenTtlSeconds":${current.tokenTtlSeconds}}}]}"""
            ).jsonObject)
            val preview = h.call("POST", "/api/v1/settings/import/preview", ALICE, body)
            assertEquals(0, preview.json["changes"]!!.jsonArray.size, preview.body)
            assertTrue(preview.json["summary"]!!.jsonPrimitive.content.contains("nothing to change"))
            assertEquals(AttestationPolicy.DEFAULT_TOKEN_TTL_SECONDS, h.attestation.policyFor(h.scope).tokenTtlSeconds)
        }
    }

    // ── Rules each write keeps (2026-11-30, second pass) ───────────────

    @Test
    fun `a setting this server's environment fixes is left out, the others are written`() {
        harness("dst", required = 1).use { h ->
            // The harness's own planner reads the real environment; this one is told PIN_LIVE_CHECK is fixed there.
            val transfer = com.example.pinvault.server.service.SettingsTransfer(
                h.pins, h.history, h.settings, h.registry,
                configApis = { listOf(com.example.pinvault.server.service.SettingsTransfer.ApiInfo(h.scope, 8091, "tls", true)) },
                addStopped = { _, _, _ -> }, hostAcl = h.hostAcl, vaultFiles = h.vaultFiles,
                lockedByEnvironment = { it == "PIN_LIVE_CHECK" }
            )
            val body = """{"format":"pinvault-settings","formatVersion":1,
                "serverSettings":{"values":{"PIN_LIVE_CHECK":"enforce","CONFIG_TTL_SECONDS":"7200"}}}""".toByteArray()
            val plan = transfer.plan(body)
            assertEquals(listOf("CONFIG_TTL_SECONDS"), plan.changes.map { it.item })
            val skip = plan.skipped.single()
            assertEquals("PIN_LIVE_CHECK", skip.item)
            assertTrue(skip.reason.contains("environment"), skip.reason)
            transfer.apply(plan, approvedReplay = false)
            assertEquals(mapOf("CONFIG_TTL_SECONDS" to "7200"), h.settings.values(), "the fixed one is not saved")
        }
    }

    private fun lowersFloor(scope: String) =
        """{"format":"pinvault-settings","formatVersion":1,"configApis":[{"id":"$scope","port":8091,"mode":"tls",
           "attestationPolicy":{"flags":{"rooted":"warn"},"tokenTtlSeconds":600}}]}"""

    @Test
    fun `lowering the production attestation floor needs the second admin, and says so on the card`() {
        val production = com.example.pinvault.server.service.attestation.AttestationPolicyDefaults(profile = "production")
        // Approvals off: refused before anything is written.
        GovernanceHarness(File(dir, "alone").also { it.mkdirs() }, required = 1, attestationDefaults = production).use { h ->
            val preview = h.call("POST", "/api/v1/settings/import/preview", ALICE, lowersFloor(h.scope))
            assertEquals(listOf("rooted"), preview.json["floorLowered"]!!.jsonObject[h.scope]!!.jsonArray.map { it.jsonPrimitive.content }, preview.body)
            val refused = h.call("POST", "/api/v1/settings/import", ALICE, lowersFloor(h.scope))
            assertEquals(403, refused.status, refused.body)
            assertEquals("two_person_approval_required", refused.json["error"]!!.jsonPrimitive.content)
            assertEquals("reject", h.attestation.policyFor(h.scope).flags["rooted"])
            assertEquals(com.example.pinvault.server.service.attestation.AttestationPolicy.DEFAULT_TOKEN_TTL_SECONDS,
                h.attestation.policyFor(h.scope).tokenTtlSeconds, "nothing of the file was written")
            assertTrue(h.actions().contains("attestation_policy_floor_refused"))
        }
        // Approvals on: the card says it lowers the floor; the approved replay writes it.
        GovernanceHarness(File(dir, "two").also { it.mkdirs() }, required = 2, attestationDefaults = production).use { h ->
            val pending = h.call("POST", "/api/v1/settings/import", ALICE, lowersFloor(h.scope))
            assertEquals(202, pending.status, pending.body)
            val summary = h.changeRequest(pending.changeRequestId).summary
            assertTrue(summary.contains("LOWERS the attestation floor"), summary)
            assertNotNull(h.detail(pending.changeRequestId)["floorLowered"])
            assertEquals(200, h.approve(pending.changeRequestId).status)
            val policy = h.attestation.policyFor(h.scope)
            assertEquals("warn", policy.flags["rooted"])
            assertEquals(listOf("rooted"), policy.approvedRelaxations)
            assertEquals(600, policy.tokenTtlSeconds)
        }
    }

    @Test
    fun `pins the live host does not serve are refused at the request, an override or the served pin goes through`() {
        val ca = TestPki.ca("CN=Import CA")
        val served = TestPki.leaf(ca, "CN=api.example.com").second
        val servedPin = TestPki.pin(served)
        val gate = com.example.pinvault.server.service.LiveCertificateGate(
            com.example.pinvault.server.service.LiveCertificateGate.Mode.ENFORCE, probe = { _, _, _, _ -> listOf(served) })
        fun file(vararg pins: String) =
            """{"format":"pinvault-settings","formatVersion":1,"configApis":[{"id":"default-tls","port":8091,"mode":"tls",
               "pins":[{"hostname":"api.example.com","sha256":[${pins.joinToString(",") { "\"$it\"" }}]}]}]}"""
        GovernanceHarness(dir, liveGate = gate).use { h ->
            val preview = h.call("POST", "/api/v1/settings/import/preview", ALICE, file(pinsA[0], pinsA[1]))
            assertEquals(200, preview.status, preview.body)
            assertTrue(preview.json["problems"]!!.jsonArray.single().jsonPrimitive.content.contains("live certificate check failed"), preview.body)
            assertEquals("blocked", preview.json["liveCheck"]!!.jsonObject["default-tls"]!!.jsonObject["outcome"]!!.jsonPrimitive.content)

            val refused = h.call("POST", "/api/v1/settings/import", ALICE, file(pinsA[0], pinsA[1]))
            assertEquals(422, refused.status, refused.body)
            assertEquals("import_refused", refused.json["error"]!!.jsonPrimitive.content)
            assertTrue(h.changeRequests.list(null).isEmpty(), "nobody is asked to approve what the gate refuses")
            assertTrue(h.actions().contains("live_check_blocked"))
            assertNull(h.pinsOf("api.example.com"))

            // A reason lets it through to the approver; the served pin passes as it is.
            val overridden = h.call("POST", "/api/v1/settings/import?liveCheckOverride=planned%20switch", ALICE, file(pinsA[0], pinsA[1]))
            assertEquals(202, overridden.status, overridden.body)
            h.call("POST", "/api/v1/change-requests/${overridden.changeRequestId}/reject", ALICE)
            val good = h.call("POST", "/api/v1/settings/import", ALICE, file(servedPin, pinsA[0]))
            assertEquals(202, good.status, good.body)
            assertEquals(200, h.approve(good.changeRequestId).status)
            assertEquals(listOf(servedPin, pinsA[0]), h.pinsOf("api.example.com"))
        }
    }

    // ── Review 2026-12-03 ──────────────────────────────────────────────

    private fun pin(i: Int): String = java.util.Base64.getEncoder()
        .encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest("pin-$i".toByteArray()))

    @Test
    fun `the card and the audit entry show every value in full, however long`() {
        harness("dst").use { h ->
            val names = (1..12).map { "service-number-$it.internal.long-department-name.example.com" } + "zz-last.example.net"
            val pins = (1..20).map(::pin)
            val body = """{"format":"pinvault-settings","formatVersion":1,"configApis":[{"id":"${h.scope}","port":8091,"mode":"tls",
                "pins":[{"hostname":"api.example.com","sha256":[${pins.joinToString(",") { "\"$it\"" }}]}],
                "defaultHostAcl":[${names.joinToString(",") { "\"$it\"" }}],
                "deviceHostAcl":{"phone-1":[${names.joinToString(",") { "\"$it\"" }}]}}]}"""
            val pending = h.call("POST", "/api/v1/settings/import", ALICE, body)
            assertEquals(202, pending.status, pending.body)
            val card = h.detail(pending.changeRequestId)["changes"]!!.toString()
            assertTrue(card.contains("zz-last.example.net"), "the last name of a long list is on the card")
            pins.forEach { assertTrue(card.contains(it), "every pin in full: $it") }
            assertFalse(card.contains("…"), card)

            assertEquals(200, h.approve(pending.changeRequestId).status)
            val imported = h.auditStore.page(50, 0).first { it.action == "settings_imported" }
            assertTrue(imported.detail.toString().contains("zz-last.example.net"), "and in the audit entry")
            // Each write has the event its own route writes.
            val acl = h.auditStore.page(100, 0).filter { it.action == "host_acl_changed" }
            assertEquals(setOf("default", "phone-1"), acl.map { it.target }.toSet())
            assertTrue(acl.all { it.detail.toString().contains("zz-last.example.net") })
        }
    }

    @Test
    fun `a live check override is on the card and in the audit log`() {
        val ca = TestPki.ca("CN=Import CA")
        val served = TestPki.leaf(ca, "CN=api.example.com").second
        val gate = com.example.pinvault.server.service.LiveCertificateGate(
            com.example.pinvault.server.service.LiveCertificateGate.Mode.ENFORCE, probe = { _, _, _, _ -> listOf(served) })
        val body = """{"format":"pinvault-settings","formatVersion":1,"configApis":[{"id":"default-tls","port":8091,"mode":"tls",
               "pins":[{"hostname":"api.example.com","sha256":["${pinsA[0]}","${pinsA[1]}"]}]}]}"""
        GovernanceHarness(dir, liveGate = gate).use { h ->
            val pending = h.call("POST", "/api/v1/settings/import?liveCheckOverride=planned%20switch", ALICE, body)
            assertEquals(202, pending.status, pending.body)
            val live = h.detail(pending.changeRequestId)["liveChecks"]!!.jsonObject["default-tls"]!!.jsonObject
            assertEquals("false", live["passed"]!!.jsonPrimitive.content, live.toString())
            assertEquals(200, h.approve(pending.changeRequestId).status)
            assertEquals(pinsA, h.pinsOf("api.example.com"))
            val overridden = h.auditStore.page(50, 0).first { it.action == "live_check_overridden" }
            assertTrue(overridden.summary.contains("planned switch"), overridden.summary)
        }
    }

    private fun GovernanceHarness.directTransfer() = com.example.pinvault.server.service.SettingsTransfer(
        pins, history, settings, registry,
        configApis = { listOf(com.example.pinvault.server.service.SettingsTransfer.ApiInfo(scope, 8091, "tls", true)) },
        addStopped = { _, _, _ -> }, hostAcl = hostAcl, vaultFiles = vaultFiles,
        attestation = attestation, attestationPolicies = attestationPolicies, audit = audit,
        lockedByEnvironment = { false }
    )

    /**
     * Review 2026-12-17, F2: the import's vault lines compared policy and
     * encryption only, so a relaxation asked against a placeholder opened the
     * secret that was uploaded under the same strict policy before the approval
     * — what `vault_policy` refuses since 2026-12-12 (F3).
     */
    @Test
    fun `an import that relaxes a vault file is stale once the file was saved again`() {
        harness("dst").use { h ->
            h.vaultFiles.put(h.scope, "secret.json", "placeholder".toByteArray(), accessPolicy = "token", encryption = "plain")
            val body = """{"format":"pinvault-settings","formatVersion":1,"configApis":[{"id":"${h.scope}","port":8091,"mode":"tls",
                "vaultFiles":[{"key":"secret.json","version":1,"accessPolicy":"public","encryption":"plain"}]}]}"""
            val pending = h.call("POST", "/api/v1/settings/import", ALICE, body)
            assertEquals(202, pending.status, pending.body)
            assertTrue(h.changeRequest(pending.changeRequestId).detail.contains("v1: token, plain"), "the card names the version it opens")

            h.vaultFiles.put(h.scope, "secret.json", "TOP-SECRET-PROD-KEY-V2".toByteArray(), accessPolicy = "token", encryption = "plain")

            val late = h.approve(pending.changeRequestId)
            assertEquals(409, late.status, late.body)
            assertEquals("stale", h.changeRequest(pending.changeRequestId).status)
            assertEquals("token", h.vaultFiles.meta(h.scope, "secret.json")!!.accessPolicy, "v2 kept the policy it was uploaded under")
            assertTrue(h.actions().none { it == "settings_imported" || it == "vault_policy_changed" }, h.actions().toString())
        }
    }

    @Test
    fun `settings, an attestation policy or a vault file that moved after the plan stop the import before anything is written`() {
        harness("dst", required = 1).use { h ->
            h.vaultFiles.put(h.scope, "model.bin", secretBytes, accessPolicy = "token", encryption = "plain")
            val transfer = h.directTransfer()
            val body = """{"format":"pinvault-settings","formatVersion":1,
                "serverSettings":{"values":{"CONFIG_TTL_SECONDS":"7200"}},
                "configApis":[{"id":"${h.scope}","port":8091,"mode":"tls",
                  "pins":[{"hostname":"api.example.com","sha256":["${pinsA[0]}","${pinsA[1]}"]}],
                  "defaultHostAcl":["api.example.com"],
                  "vaultFiles":[{"key":"model.bin","accessPolicy":"api_key","encryption":"plain"}],
                  "attestationPolicy":{"tokenTtlSeconds":900}},
                 {"id":"staging","port":9191,"mode":"tls"}]}""".toByteArray()
            fun assertNothingWritten() {
                assertNull(h.pinsOf("api.example.com"))
                assertTrue(h.hostAcl.listDefault(h.scope).isEmpty())
                assertTrue(h.vaultFiles.meta(h.scope, "model.bin")?.accessPolicy != "api_key", "no vault policy written")
                assertTrue(h.registry.rows().none { it.id == "staging" }, "no Config API created")
            }
            fun stale(moved: () -> Unit) {
                val plan = transfer.plan(body)
                moved()
                val e = kotlin.test.assertFailsWith<com.example.pinvault.server.service.SettingsTransfer.Refused> { transfer.apply(plan, approvedReplay = false) }
                assertEquals(409, e.status.value, e.message)
                assertEquals("stale_import", e.error)
                assertNothingWritten()
            }
            // Another admin saves a setting the file does not even mention while the plan waits on the live probes.
            stale { h.settings.save(mapOf("PIN_LIVE_CHECK" to "enforce")) }
            assertEquals(mapOf("PIN_LIVE_CHECK" to "enforce"), h.settings.values(), "the other admin's setting is not reverted")
            stale { h.attestationPolicies.put(h.scope, h.attestation.policyFor(h.scope).copy(attestIntervalSeconds = 1800), "bob") }
            assertEquals(1800, h.attestation.policyFor(h.scope).attestIntervalSeconds)
            // The same policy, another content (review 2026-12-17, F2): the relaxation was planned for what was there.
            stale { h.vaultFiles.put(h.scope, "model.bin", "another content".toByteArray(), accessPolicy = "token", encryption = "plain") }
            stale { h.vaultFiles.updatePolicy(h.scope, "model.bin", "token", "plain"); h.vaultFiles.delete(h.scope, "model.bin") }
            assertTrue(h.actions().none { it == "settings_imported" })

            // Nothing moved: it is written, with each route's own event.
            h.vaultFiles.put(h.scope, "model.bin", secretBytes, accessPolicy = "token", encryption = "plain")
            transfer.apply(transfer.plan(body), approvedReplay = false)
            assertEquals(pinsA, h.pinsOf("api.example.com"))
            assertEquals("7200", h.settings.values()["CONFIG_TTL_SECONDS"])
            assertEquals("enforce", h.settings.values()["PIN_LIVE_CHECK"])
            assertEquals(900, h.attestation.policyFor(h.scope).tokenTtlSeconds)
            assertTrue(h.actions().containsAll(listOf("settings_imported", "vault_policy_changed", "attestation_policy_updated", "host_acl_changed")), h.actions().toString())
        }
    }

    @Test
    fun `a file larger than the device body cap is read up to the admin cap`() {
        harness("dst").use { h ->
            val hosts = (1..700).joinToString(",") { """{"hostname":"host-$it.example.com","sha256":["${pin(2 * it)}","${pin(2 * it + 1)}"]}""" }
            val body = """{"format":"pinvault-settings","formatVersion":1,"configApis":[{"id":"${h.scope}","port":8091,"mode":"tls","pins":[$hosts]}]}"""
            assertTrue(body.length > 64 * 1024, "${body.length}")
            val preview = h.call("POST", "/api/v1/settings/import/preview", ALICE, body)
            assertEquals(200, preview.status, preview.body.take(300))
            assertEquals(700, preview.json["changes"]!!.jsonArray.size)
        }
    }
}
