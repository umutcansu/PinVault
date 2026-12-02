package com.example.pinvault.server

import com.example.pinvault.server.model.HostPin
import com.example.pinvault.server.model.PinConfig
import com.example.pinvault.server.route.certificateConfigRoutes
import com.example.pinvault.server.route.hostRoutes
import com.example.pinvault.server.service.CertificateService
import com.example.pinvault.server.service.ConfigSigningService
import com.example.pinvault.server.service.MockServerManager
import com.example.pinvault.server.store.*
import io.ktor.client.request.*
import io.ktor.client.statement.*
import io.ktor.http.*
import io.ktor.serialization.kotlinx.json.*
import io.ktor.server.plugins.contentnegotiation.*
import io.ktor.server.routing.*
import io.ktor.server.testing.*
import kotlinx.serialization.json.*
import java.io.File
import kotlin.test.*

/**
 * C.16-24: Backend E2E testleri
 * Host CRUD, mTLS toggle, client cert upload/download, config API
 */
class BackendTest {

    private lateinit var db: DatabaseManager
    private lateinit var pinConfigStore: PinConfigStore
    private lateinit var historyStore: PinConfigHistoryStore
    private lateinit var connectionStore: ConnectionHistoryStore
    private lateinit var clientDeviceStore: ClientDeviceStore
    private lateinit var hostStore: HostStore
    private lateinit var certService: CertificateService
    private lateinit var mockServerManager: MockServerManager
    private lateinit var hostClientCertStore: HostClientCertStore
    private lateinit var signingService: ConfigSigningService

    private val configApiId = "test-tls"
    private val testPin1 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    private val testPin2 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="

    private lateinit var dbFile: File

    @BeforeTest
    fun setUp() {
        dbFile = File.createTempFile("pinvault-test-", ".db")
        dbFile.deleteOnExit()
        db = DatabaseManager(dbFile.absolutePath)
        pinConfigStore = PinConfigStore(db)
        historyStore = PinConfigHistoryStore(db)
        connectionStore = ConnectionHistoryStore(db)
        clientDeviceStore = ClientDeviceStore(db)
        hostStore = HostStore(db)
        hostClientCertStore = HostClientCertStore(db)
        mockServerManager = MockServerManager()

        clientCertStore = ClientCertStore(db)
        enrollmentTokenStore = EnrollmentTokenStore(db)

        val certsDir = File(System.getProperty("java.io.tmpdir"), "pinvault-test-certs-${System.nanoTime()}")
        certsDir.mkdirs()
        // The fetch tests talk to servers on 127.0.0.1: allowed here as FETCH_ALLOW_PRIVATE_TARGETS=true allows it.
        certService = CertificateService(certsDir, egress = com.example.pinvault.server.service.EgressFilter(allowPrivate = true))

        val signingKeyFile = File(System.getProperty("java.io.tmpdir"), "test-signing-key-${System.nanoTime()}.pem")
        signingService = ConfigSigningService(signingKeyFile)

        pinConfigStore.ensureConfigExists(configApiId)
    }

    @AfterTest
    fun tearDown() {
        dbFile.delete()
    }

    private lateinit var clientCertStore: ClientCertStore
    private lateinit var enrollmentTokenStore: EnrollmentTokenStore

    private fun ApplicationTestBuilder.configureApp(
        enrollmentMode: String = "token",
        configApiMode: String = "tls"
    ) {
        install(ContentNegotiation) { json(Json { encodeDefaults = true; ignoreUnknownKeys = true }) }
        routing {
            certificateConfigRoutes(
                configApiId, pinConfigStore, historyStore, connectionStore,
                signingService, clientDeviceStore, certService, enrollmentTokenStore,
                clientCertStore, mockServerManager, hostClientCertStore,
                enrollmentMode = enrollmentMode, configApiMode = configApiMode
            )
            hostRoutes(
                configApiId, pinConfigStore, hostStore, historyStore,
                certService, mockServerManager, hostClientCertStore
            )
        }
    }

    // ── C.16: Host CRUD ─────────────────────────────────

    @Test
    fun `C16 — host generate-cert creates host and pins`() = testApplication {
        configureApp()
        val response = client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"test.example.com"}""")
        }
        assertEquals(HttpStatusCode.OK, response.status)
        val body = Json.parseToJsonElement(response.bodyAsText()).jsonObject
        assertEquals("test.example.com", body["hostname"]?.jsonPrimitive?.content)
        assertTrue(body["sha256Pins"]?.jsonArray?.isNotEmpty() == true)
    }

    @Test
    fun `C16 — duplicate hostname rejected`() = testApplication {
        configureApp()
        // Create first
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"dup.test"}""")
        }
        // Duplicate
        val response = client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"dup.test"}""")
        }
        assertEquals(HttpStatusCode.Conflict, response.status)
    }

    // ── C.17: mTLS Toggle ───────────────────────────────

    @Test
    fun `C17 — toggle mtls on and off`() = testApplication {
        configureApp()

        // Create host first
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"mtls-toggle.test"}""")
        }

        // Toggle ON
        val onResp = client.post("/api/v1/hosts/mtls-toggle.test/toggle-mtls") {
            contentType(ContentType.Application.Json)
            setBody("""{"mtls":true}""")
        }
        assertEquals(HttpStatusCode.OK, onResp.status)
        val onBody = Json.parseToJsonElement(onResp.bodyAsText()).jsonObject
        assertTrue(onBody["mtls"]?.jsonPrimitive?.boolean == true)

        // Verify config
        val config = pinConfigStore.load(configApiId)
        val pin = config.pins.find { it.hostname == "mtls-toggle.test" }
        assertNotNull(pin)
        assertTrue(pin!!.mtls)

        // Toggle OFF
        val offResp = client.post("/api/v1/hosts/mtls-toggle.test/toggle-mtls") {
            contentType(ContentType.Application.Json)
            setBody("""{"mtls":false}""")
        }
        assertEquals(HttpStatusCode.OK, offResp.status)
        val updatedConfig = pinConfigStore.load(configApiId)
        assertFalse(updatedConfig.pins.find { it.hostname == "mtls-toggle.test" }!!.mtls)
    }

    // ── C.19: Client cert download ──────────────────────

    @Test
    fun `C19 — client cert download returns 404 when no cert`() = testApplication {
        configureApp(configApiMode = "mtls")
        val response = client.get("/api/v1/client-certs/nonexistent.host/download")
        assertEquals(HttpStatusCode.NotFound, response.status)
    }

    @Test
    fun `C19 — client cert download via hosts endpoint`() = testApplication {
        configureApp()
        // Create host
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"dl.test"}""")
        }

        // No cert yet
        val noResp = client.get("/api/v1/hosts/dl.test/client-cert/download")
        assertEquals(HttpStatusCode.NotFound, noResp.status)
    }

    // ── C.20: Config API ────────────────────────────────

    @Test
    fun `C20 — GET certificate-config returns signed config`() = testApplication {
        configureApp()
        // Add a host so config is not empty
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"config.test"}""")
        }

        val response = client.get("/api/v1/certificate-config")
        assertEquals(HttpStatusCode.OK, response.status)
        val body = Json.parseToJsonElement(response.bodyAsText()).jsonObject
        // Signed response has payload + signature
        assertNotNull(body["payload"])
        assertNotNull(body["signature"])
    }

    @Test
    fun `C20 — PUT certificate-config updates pins`() = testApplication {
        configureApp()
        val newConfig = PinConfig(
            version = 1,
            pins = listOf(HostPin("new.host", listOf(testPin1, testPin2), version = 1))
        )
        val response = client.put("/api/v1/certificate-config") {
            contentType(ContentType.Application.Json)
            setBody(Json.encodeToString(PinConfig.serializer(), newConfig))
        }
        assertEquals(HttpStatusCode.OK, response.status)

        val stored = pinConfigStore.load(configApiId)
        assertEquals(1, stored.pins.size)
        assertEquals("new.host", stored.pins[0].hostname)
    }

    @Test
    fun `C20 — PUT with duplicate hostname rejected`() = testApplication {
        configureApp()
        val badConfig = PinConfig(
            version = 1,
            pins = listOf(
                HostPin("same.host", listOf(testPin1, testPin2)),
                HostPin("same.host", listOf(testPin1, testPin2))
            )
        )
        val response = client.put("/api/v1/certificate-config") {
            contentType(ContentType.Application.Json)
            setBody(Json.encodeToString(PinConfig.serializer(), badConfig))
        }
        assertEquals(HttpStatusCode.Conflict, response.status)
    }

    @Test
    fun `C20 — PUT with less than 2 pins rejected`() = testApplication {
        configureApp()
        val badConfig = PinConfig(
            version = 1,
            pins = listOf(HostPin("bad.host", listOf(testPin1)))
        )
        val response = client.put("/api/v1/certificate-config") {
            contentType(ContentType.Application.Json)
            setBody(Json.encodeToString(PinConfig.serializer(), badConfig))
        }
        assertEquals(HttpStatusCode.BadRequest, response.status)
    }

    // ── C.22: Bağlantı Geçmişi ─────────────────────────

    @Test
    fun `C23 — connection history — client report saved`() = testApplication {
        configureApp()
        val reportJson = """
            {
                "hostname":"api.test",
                "status":"healthy",
                "responseTimeMs":42,
                "pinMatched":true,
                "pinVersion":3,
                "deviceManufacturer":"Google",
                "deviceModel":"Pixel 7"
            }
        """.trimIndent()
        val response = client.post("/api/v1/connection-history/client-report") {
            contentType(ContentType.Application.Json)
            setBody(reportJson)
        }
        assertEquals(HttpStatusCode.OK, response.status)

        val history = connectionStore.getAll()
        assertTrue(history.isNotEmpty())
        assertEquals("android", history[0].source)
        assertEquals("healthy", history[0].status)
    }

    // ── C.24: Cert rotation ─────────────────────────────

    @Test
    fun `C24 — regenerate cert changes pins and increments version`() = testApplication {
        configureApp()
        // Create host
        val createResp = client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"rotate.test"}""")
        }
        val v1 = Json.parseToJsonElement(createResp.bodyAsText()).jsonObject
        val v1Pins = v1["sha256Pins"]?.jsonArray?.map { it.jsonPrimitive.content }
        assertEquals(1, v1["version"]?.jsonPrimitive?.int)

        // Regenerate
        val regenResp = client.post("/api/v1/hosts/rotate.test/regenerate-cert") {
            contentType(ContentType.Application.Json)
        }
        val v2 = Json.parseToJsonElement(regenResp.bodyAsText()).jsonObject
        val v2Pins = v2["sha256Pins"]?.jsonArray?.map { it.jsonPrimitive.content }
        assertEquals(2, v2["version"]?.jsonPrimitive?.int)

        // Pins should be different (new key pair)
        assertNotEquals(v1Pins, v2Pins)
    }

    // Regression: mock host cert is physically shared across scopes. When one
    // scope triggers regenerate-cert, ALL scopes serving the same hostname must
    // receive the new pins — otherwise the un-updated scope's clients will hit
    // pin mismatch on the next request. Bug seen in mtlsConfig_to_tlsHost_returns_200.
    @Test
    fun `C24 — regenerate cert propagates new pins to every scope hosting the same hostname`() = testApplication {
        configureApp()
        // Create host in default scope (default-tls).
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"shared.test"}""")
        }
        val defaultV1 = pinConfigStore.load(configApiId).pins.find { it.hostname == "shared.test" }!!.sha256.toSet()

        // Seed the same hostname into a second scope as if another Config API
        // had registered it. Also seed a stale pin in that scope's pin_config
        // so we can prove it gets overwritten on rotation.
        val secondScope = "mtls-8092-test"
        pinConfigStore.ensureConfigExists(secondScope)
        hostStore.save(HostRecord(
            hostname = "shared.test",
            configApiId = secondScope,
            keystorePath = null,
            certValidUntil = "2099-01-01",
            mockServerPort = null,
            createdAt = "2026-01-01"
        ))
        val stalePins = listOf("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
        pinConfigStore.save(secondScope, pinConfigStore.load(secondScope).let {
            it.copy(pins = it.pins + HostPin("shared.test", stalePins, version = 1))
        })

        // Trigger rotation via the default scope.
        val regenResp = client.post("/api/v1/hosts/shared.test/regenerate-cert") {
            contentType(ContentType.Application.Json)
        }
        assertEquals(HttpStatusCode.OK, regenResp.status)

        // Both scopes must now hold the SAME freshly-generated pins, and the
        // second scope's stale pins must be gone.
        val defaultV2 = pinConfigStore.load(configApiId).pins.find { it.hostname == "shared.test" }!!.sha256.toSet()
        val secondV2 = pinConfigStore.load(secondScope).pins.find { it.hostname == "shared.test" }!!.sha256.toSet()

        assertEquals(defaultV2, secondV2, "Both scopes must carry identical pins after rotation")
        assertNotEquals(defaultV1, defaultV2, "Pins must have changed on rotation")
        assertTrue(stalePins.none { it in secondV2 }, "Second scope must NOT still hold the stale pins")
    }

    // Regression (demo-app Espresso, 2026-09-24): a scope can pin a host
    // without a host record of its own — pins written straight to the scope.
    // Rotation used to skip it, and its devices failed with a pin mismatch.
    @Test
    fun `C24 — regenerate cert reaches a scope that pins the host without a host record`() = testApplication {
        configureApp()
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"pinned-only.test"}""")
        }
        val secondScope = "mtls-pins-only-test"
        pinConfigStore.ensureConfigExists(secondScope)
        val stalePins = listOf("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
        pinConfigStore.save(secondScope, pinConfigStore.load(secondScope).let {
            it.copy(pins = it.pins + HostPin("pinned-only.test", stalePins, version = 1))
        })
        assertNull(hostStore.get("pinned-only.test", secondScope), "the second scope pins the host but has no record")

        val regenResp = client.post("/api/v1/hosts/pinned-only.test/regenerate-cert") {
            contentType(ContentType.Application.Json)
        }
        assertEquals(HttpStatusCode.OK, regenResp.status)

        val primary = pinConfigStore.load(configApiId).pins.single { it.hostname == "pinned-only.test" }
        val second = pinConfigStore.load(secondScope).pins.single { it.hostname == "pinned-only.test" }
        assertEquals(primary.sha256.toSet(), second.sha256.toSet(), "the pins-only scope must get the new pins")
        assertEquals(2, second.version, "and a new version, so its devices apply them")
        assertNull(hostStore.get("pinned-only.test", secondScope), "no host record is invented for it")
    }

    @Test
    fun `C24 — cert rotation keeps the host's mTLS flag, client-cert version and force flag`() = testApplication {
        configureApp()
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"mtls-rotate.test"}""")
        }
        pinConfigStore.save(configApiId, pinConfigStore.load(configApiId).let { config ->
            config.copy(pins = config.pins.map {
                if (it.hostname == "mtls-rotate.test") it.copy(mtls = true, clientCertVersion = 3, forceUpdate = true) else it
            })
        })
        val before = pinConfigStore.load(configApiId).pins.single { it.hostname == "mtls-rotate.test" }

        val regenResp = client.post("/api/v1/hosts/mtls-rotate.test/regenerate-cert") {
            contentType(ContentType.Application.Json)
        }
        assertEquals(HttpStatusCode.OK, regenResp.status)

        val after = pinConfigStore.load(configApiId).pins.single { it.hostname == "mtls-rotate.test" }
        assertNotEquals(before.sha256, after.sha256, "pins rotate")
        assertEquals(before.version + 1, after.version)
        // Rotation used to rebuild the entry from scratch: an mTLS host lost
        // its flag, and devices stopped presenting their client certificate.
        assertTrue(after.mtls, "mTLS flag kept")
        assertEquals(3, after.clientCertVersion, "client-cert version kept")
        assertTrue(after.forceUpdate, "force flag kept")
    }

    // Regression (2026-09-24): a generated certificate published a backup pin
    // but threw the backup key away, so that pin could never be served and
    // the "switch to the backup key" runbook step was impossible.
    @Test
    fun `C24 — a generated certificate keeps its backup key`() {
        val result = certService.generateCertificate("keep_backup_test", "keep-backup.test")
        assertNotEquals(result.sha256Pins[0], result.sha256Pins[1])
        assertEquals(result.sha256Pins[1], certService.backupPin("keep_backup_test"), "the published backup pin belongs to a stored key")
    }

    @Test
    fun `C24 — rotate-to-backup serves the published backup key and prepares a new one`() = testApplication {
        configureApp()
        val created = Json.parseToJsonElement(client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"rotate-backup.test"}""")
        }.bodyAsText()).jsonObject
        val (primary, backup) = created["sha256Pins"]!!.jsonArray.map { it.jsonPrimitive.content }
        pinConfigStore.save(configApiId, pinConfigStore.load(configApiId).let { config ->
            config.copy(pins = config.pins.map { if (it.hostname == "rotate-backup.test") it.copy(mtls = true, clientCertVersion = 2) else it })
        })

        val response = client.post("/api/v1/hosts/rotate-backup.test/rotate-to-backup")
        assertEquals(HttpStatusCode.OK, response.status, response.bodyAsText())
        val pins = Json.parseToJsonElement(response.bodyAsText()).jsonObject["sha256Pins"]!!.jsonArray.map { it.jsonPrimitive.content }

        assertEquals(backup, pins[0], "the certificate now serves the backup key devices already trust")
        assertTrue(pins[1] !in listOf(primary, backup), "a fresh backup is prepared")
        val keystore = hostStore.get("rotate-backup.test", configApiId)!!.keystorePath!!
        assertEquals(backup, certService.extractHashFromKeystore(keystore), "the keystore on disk serves the old backup key")
        assertEquals(pins[1], certService.backupPin("rotate-backup_test"), "the new backup key is stored")

        val stored = pinConfigStore.load(configApiId).pins.single { it.hostname == "rotate-backup.test" }
        assertEquals(pins, stored.sha256, "the old primary drops out of the published pins")
        assertEquals(2, stored.version)
        assertTrue(stored.mtls, "mTLS flag kept")
        assertEquals(2, stored.clientCertVersion)
    }

    @Test
    fun `C24 — rotate-to-backup is refused when the backup key is missing or unpublished`() = testApplication {
        configureApp()
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"no-backup.test"}""")
        }
        // The backup pin was taken out of the list: devices would reject its key.
        pinConfigStore.save(configApiId, pinConfigStore.load(configApiId).let { config ->
            config.copy(pins = config.pins.map {
                if (it.hostname == "no-backup.test") it.copy(sha256 = listOf(it.sha256[0], "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")) else it
            })
        })
        val unpublished = client.post("/api/v1/hosts/no-backup.test/rotate-to-backup")
        assertEquals(HttpStatusCode.Conflict, unpublished.status)
        assertEquals("backup_not_published", Json.parseToJsonElement(unpublished.bodyAsText()).jsonObject["reason"]?.jsonPrimitive?.content)

        // A certificate generated before backup keys were kept has none.
        val keystore = File(hostStore.get("no-backup.test", configApiId)!!.keystorePath!!)
        assertTrue(File(keystore.parentFile, "no-backup_test.backup.jks").delete())
        assertNull(certService.backupPin("no-backup_test"))
        val missing = client.post("/api/v1/hosts/no-backup.test/rotate-to-backup")
        assertEquals(HttpStatusCode.Conflict, missing.status)
        assertEquals("no_backup_key", Json.parseToJsonElement(missing.bodyAsText()).jsonObject["reason"]?.jsonPrimitive?.content)
        assertEquals(1, pinConfigStore.load(configApiId).pins.single { it.hostname == "no-backup.test" }.version, "nothing published")
    }

    // An uploaded certificate used to get its chain's issuer or, for a lone
    // certificate, its own pin a second time as the "backup".
    @Test
    fun `C24 — an uploaded certificate gets a stored backup key it can switch to`() {
        val source = certService.generateCertificate("upload_source_test", "uploaded.test")
        val uploaded = certService.importCertificate("uploaded_test", File(source.keystorePath).readBytes(), CertificateService.KEYSTORE_PASSWORD, "jks", "uploaded.test")
        val (primary, backup) = uploaded.sha256Pins
        assertEquals(source.sha256Pins[0], primary, "the uploaded key is the primary")
        assertTrue(backup !in source.sha256Pins, "the backup is a new key, not the source's pins")
        assertEquals(backup, certService.backupPin("uploaded_test"))
        assertEquals(backup, certService.rotateToBackup("uploaded_test", "uploaded.test").sha256Pins[0])
    }

    @Test
    fun `C24 — the same pin written twice is not a backup`() = testApplication {
        configureApp()
        val body = { pins: String -> """{"version":0,"forceUpdate":false,"pins":[{"hostname":"dup.test","sha256":$pins}]}""" }
        val twice = client.put("/api/v1/certificate-config") {
            contentType(ContentType.Application.Json)
            setBody(body("""["$testPin1","$testPin1"]"""))
        }
        assertEquals(HttpStatusCode.BadRequest, twice.status)
        assertTrue(twice.bodyAsText().contains("farkli"), twice.bodyAsText())
        assertEquals(HttpStatusCode.OK, client.put("/api/v1/certificate-config") {
            contentType(ContentType.Application.Json)
            setBody(body("""["$testPin1","$testPin2"]"""))
        }.status)
    }

    @Test
    fun `C24 — pins fetched from a site are its leaf and the issuer, never the leaf twice`() = testApplication {
        configureApp()
        val ca = Pki.ca("CN=Fetch Test CA")
        val leafKeys = Pki.keys()
        val leaf = Pki.issued("CN=localhost", leafKeys.public, ca, san = "127.0.0.1")
        Pki.tlsServer(leafKeys.private, arrayOf(leaf, ca.cert)).use { chained ->
            val result = certService.fetchFromUrl("https://127.0.0.1:${chained.localPort}")
            assertEquals(listOf(Pki.pin(leaf), Pki.pin(ca.cert)), result.sha256Pins)
        }
        val lone = Pki.ca("CN=Lone Site")
        Pki.tlsServer(lone.keys.private, arrayOf(lone.cert)).use { single ->
            val url = "https://127.0.0.1:${single.localPort}"
            assertFailsWith<com.example.pinvault.server.service.NoSecondCertificateException> { certService.fetchFromUrl(url) }
            val refused = client.post("/api/v1/hosts/fetch-from-url") {
                contentType(ContentType.Application.Json)
                setBody("""{"url":"$url"}""")
            }
            assertEquals(HttpStatusCode.UnprocessableEntity, refused.status)
            assertEquals("no_second_certificate", Json.parseToJsonElement(refused.bodyAsText()).jsonObject["reason"]?.jsonPrimitive?.content)
            assertTrue(pinConfigStore.load(configApiId).pins.none { it.hostname == "127.0.0.1" }, "no host was added")
        }
    }

    @Test
    fun `C24 — a second pin given with the request replaces the issuer's as the backup`() = testApplication {
        configureApp()
        val ca = Pki.ca("CN=Fetch Test CA")
        val leafKeys = Pki.keys()
        val leaf = Pki.issued("CN=localhost", leafKeys.public, ca, san = "127.0.0.1")
        val siteBackup = Pki.pin(Pki.ca("CN=Site Backup Key").cert)
        Pki.tlsServer(leafKeys.private, arrayOf(leaf, ca.cert)).use { chained ->
            val url = "https://127.0.0.1:${chained.localPort}"
            val withIssuer = certService.fetchFromUrl(url)
            assertTrue(withIssuer.backupFromIssuer, "without a second pin the issuer's is the backup")
            val withOwn = certService.fetchFromUrl(url, siteBackup)
            assertEquals(listOf(Pki.pin(leaf), siteBackup), withOwn.sha256Pins, "the CA is not pinned")
            assertFalse(withOwn.backupFromIssuer)

            val plan = certService.planFetched(url, backupPin = siteBackup).publicJson()
            assertEquals(false, plan["backupFromIssuer"]?.jsonPrimitive?.boolean, "the approver sees whose key the backup trusts")
            assertEquals(true, certService.planFetched(url).publicJson()["backupFromIssuer"]?.jsonPrimitive?.boolean)

            // The route takes it as `backupPin`; the shared pin rules still apply to it.
            val malformed = client.post("/api/v1/hosts/fetch-from-url") {
                contentType(ContentType.Application.Json)
                setBody("""{"url":"$url","backupPin":"not-a-pin"}""")
            }
            assertEquals(HttpStatusCode.BadRequest, malformed.status, malformed.bodyAsText())
            val sameAsLeaf = client.post("/api/v1/hosts/fetch-from-url") {
                contentType(ContentType.Application.Json)
                setBody("""{"url":"$url","backupPin":"${Pki.pin(leaf)}"}""")
            }
            // The leaf's pin twice is not two pins: refused by name before the shared pin rules (add-host phase 2).
            assertEquals(HttpStatusCode.UnprocessableEntity, sameAsLeaf.status, "the leaf's pin twice is not two pins")
            assertTrue(sameAsLeaf.bodyAsText().contains("backup_is_leaf"), sameAsLeaf.bodyAsText())
            val added = client.post("/api/v1/hosts/fetch-from-url") {
                contentType(ContentType.Application.Json)
                setBody("""{"url":"$url","backupPin":"sha256/$siteBackup"}""".replace("sha256/", ""))
            }
            assertEquals(HttpStatusCode.OK, added.status, added.bodyAsText())
            assertEquals(listOf(Pki.pin(leaf), siteBackup), pinConfigStore.load(configApiId).pins.single { it.hostname == "127.0.0.1" }.sha256)
        }
        // A site that serves its certificate alone is fine once the operator brings the second pin.
        val lone = Pki.ca("CN=Lone Site")
        Pki.tlsServer(lone.keys.private, arrayOf(lone.cert)).use { single ->
            val result = certService.fetchFromUrl("https://127.0.0.1:${single.localPort}", siteBackup)
            assertEquals(listOf(Pki.pin(lone.cert), siteBackup), result.sha256Pins)
            assertFalse(result.backupFromIssuer)
        }
    }

    /** Minimal PKI and a TLS listener serving a given chain, for the fetch tests. */
    private object Pki {
        class Ca(val keys: java.security.KeyPair, val cert: java.security.cert.X509Certificate)

        fun keys(): java.security.KeyPair = java.security.KeyPairGenerator.getInstance("EC").apply { initialize(256) }.generateKeyPair()

        fun ca(name: String): Ca = keys().let { k -> Ca(k, build(name, k.public, name, k.private, ca = true, san = null)) }

        fun issued(name: String, key: java.security.PublicKey, issuer: Ca, san: String) =
            build(name, key, issuer.cert.subjectX500Principal.name, issuer.keys.private, ca = false, san = san)

        fun pin(cert: java.security.cert.X509Certificate): String = java.util.Base64.getEncoder()
            .encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded))

        private fun build(subject: String, key: java.security.PublicKey, issuer: String, signer: java.security.PrivateKey, ca: Boolean, san: String?): java.security.cert.X509Certificate {
            val builder = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
                org.bouncycastle.asn1.x500.X500Name(issuer), java.math.BigInteger.valueOf(System.nanoTime()),
                java.util.Date(System.currentTimeMillis() - 60_000), java.util.Date(System.currentTimeMillis() + 86_400_000),
                org.bouncycastle.asn1.x500.X500Name(subject), key
            )
            builder.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, org.bouncycastle.asn1.x509.BasicConstraints(ca))
            if (san != null) builder.addExtension(org.bouncycastle.asn1.x509.Extension.subjectAlternativeName, false,
                org.bouncycastle.asn1.x509.GeneralNames(org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.iPAddress, san)))
            val holder = builder.build(org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withECDSA").build(signer))
            return org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(holder)
        }

        /** Accepts TLS handshakes on a loopback port until closed. */
        fun tlsServer(key: java.security.PrivateKey, chain: Array<java.security.cert.X509Certificate>): java.net.ServerSocket {
            val ks = java.security.KeyStore.getInstance("PKCS12").apply { load(null, null); setKeyEntry("s", key, "pw".toCharArray(), chain) }
            val kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, "pw".toCharArray()) }
            val context = javax.net.ssl.SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
            val server = context.serverSocketFactory.createServerSocket(0, 5, java.net.InetAddress.getByName("127.0.0.1"))
            Thread {
                while (!server.isClosed) {
                    try { (server.accept() as javax.net.ssl.SSLSocket).use { it.startHandshake() } } catch (_: Exception) { }
                }
            }.apply { isDaemon = true }.start()
            return server
        }
    }

    @Test
    fun `C24 — the config server certificate can switch to its backup key`() {
        val first = certService.generateCertificate("demo-server", "localhost")
        val rotated = certService.rotateToBackup("demo-server", "localhost")
        assertEquals(first.sha256Pins[1], rotated.sha256Pins[0], "apps holding the old bootstrap pins accept the new certificate")
        assertEquals(first.sha256Pins[1], certService.extractHashFromKeystore(rotated.keystorePath))
        assertEquals(rotated.sha256Pins[1], certService.backupPin("demo-server"))
    }

    // ── Force update ────────────────────────────────────

    @Test
    fun `force update per host`() = testApplication {
        configureApp()
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"force.test"}""")
        }

        val response = client.post("/api/v1/certificate-config/force-update/force.test")
        assertEquals(HttpStatusCode.OK, response.status)

        val config = pinConfigStore.load(configApiId)
        assertTrue(config.pins.find { it.hostname == "force.test" }!!.forceUpdate)
    }

    @Test
    fun `clear force update per host`() = testApplication {
        configureApp()
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"clearforce.test"}""")
        }
        client.post("/api/v1/certificate-config/force-update/clearforce.test")
        client.post("/api/v1/certificate-config/clear-force/clearforce.test")

        val config = pinConfigStore.load(configApiId)
        assertFalse(config.pins.find { it.hostname == "clearforce.test" }!!.forceUpdate)
    }

    // ── Store Tests ─────────────────────────────────────

    @Test
    fun `HostClientCertStore — save and retrieve P12`() {
        val p12 = byteArrayOf(1, 2, 3, 4, 5)
        hostClientCertStore.save("test.host", configApiId, p12, 1, "CN=test", "fingerprint123")

        val retrieved = hostClientCertStore.getP12("test.host", configApiId)
        assertNotNull(retrieved)
        assertContentEquals(p12, retrieved!!)
    }

    @Test
    fun `HostClientCertStore — get info`() {
        hostClientCertStore.save("info.host", configApiId, byteArrayOf(9, 8, 7), 3, "CN=info", "fp456")
        val record = hostClientCertStore.get("info.host", configApiId)
        assertNotNull(record)
        assertEquals(3, record!!.version)
        assertEquals("CN=info", record.commonName)
    }

    @Test
    fun `HostClientCertStore — not found returns null`() {
        assertNull(hostClientCertStore.getP12("ghost.host", configApiId))
        assertNull(hostClientCertStore.get("ghost.host", configApiId))
    }

    @Test
    fun `HostClientCertStore — delete removes cert`() {
        hostClientCertStore.save("del.host", configApiId, byteArrayOf(1), 1, null, null)
        assertNotNull(hostClientCertStore.getP12("del.host", configApiId))

        hostClientCertStore.delete("del.host", configApiId)
        assertNull(hostClientCertStore.getP12("del.host", configApiId))
    }

    @Test
    fun `PinConfigStore — mtls and clientCertVersion round-trip`() {
        val config = PinConfig(
            version = 1,
            pins = listOf(
                HostPin("mtls.host", listOf(testPin1, testPin2), version = 1, mtls = true, clientCertVersion = 5),
                HostPin("tls.host", listOf(testPin1, testPin2), version = 2, mtls = false)
            )
        )
        pinConfigStore.save(configApiId, config)
        val loaded = pinConfigStore.load(configApiId)

        val mtlsPin = loaded.pins.find { it.hostname == "mtls.host" }
        assertNotNull(mtlsPin)
        assertTrue(mtlsPin!!.mtls)
        assertEquals(5, mtlsPin.clientCertVersion)

        val tlsPin = loaded.pins.find { it.hostname == "tls.host" }
        assertNotNull(tlsPin)
        assertFalse(tlsPin!!.mtls)
        assertNull(tlsPin.clientCertVersion)
    }

    // ── History ─────────────────────────────────────────

    @Test
    fun `history records events`() = testApplication {
        configureApp()
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"history.test"}""")
        }

        val response = client.get("/api/v1/certificate-config/history/history.test")
        assertEquals(HttpStatusCode.OK, response.status)
        val entries = Json.parseToJsonElement(response.bodyAsText()).jsonArray
        assertTrue(entries.isNotEmpty())
        assertEquals("cert_generated", entries[0].jsonObject["event"]?.jsonPrimitive?.content)
    }

    // ── Health check ────────────────────────────────────

    @Test
    fun `signing key endpoint returns key`() = testApplication {
        configureApp()
        val response = client.get("/api/v1/signing-key")
        assertEquals(HttpStatusCode.OK, response.status)
        val body = Json.parseToJsonElement(response.bodyAsText()).jsonObject
        assertNotNull(body["publicKey"])
    }

    // ── C.18: Client cert upload E2E ────────────────────

    @Test
    fun `C18 — client cert upload via host endpoint increments version`() = testApplication {
        configureApp()
        // Create host
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"upload.test"}""")
        }

        // Verify initial state: no client cert
        val infoResp1 = client.get("/api/v1/hosts/upload.test/client-cert/info")
        assertEquals(HttpStatusCode.NotFound, infoResp1.status)

        // Upload a P12 (create a minimal one in-memory)
        val p12 = createTestP12()
        val boundary = "----TestBoundary${System.nanoTime()}"
        val body = buildMultipartBody(boundary, p12, "changeit")

        val uploadResp = client.post("/api/v1/hosts/upload.test/upload-client-cert") {
            header(HttpHeaders.ContentType, "multipart/form-data; boundary=$boundary")
            setBody(body)
        }
        assertEquals(HttpStatusCode.OK, uploadResp.status)
        val uploadBody = Json.parseToJsonElement(uploadResp.bodyAsText()).jsonObject
        assertEquals(1, uploadBody["clientCertVersion"]?.jsonPrimitive?.int)

        // Config should now have mtls:true and clientCertVersion:1
        val config = pinConfigStore.load(configApiId)
        val pin = config.pins.find { it.hostname == "upload.test" }
        assertNotNull(pin)
        assertTrue(pin!!.mtls)
        assertEquals(1, pin.clientCertVersion)

        // Download works
        val dlResp = client.get("/api/v1/hosts/upload.test/client-cert/download") { header("X-PinVault-Features", "p12password") }
        assertEquals(HttpStatusCode.OK, dlResp.status)

        // Upload again — version increments
        val uploadResp2 = client.post("/api/v1/hosts/upload.test/upload-client-cert") {
            header(HttpHeaders.ContentType, "multipart/form-data; boundary=$boundary")
            setBody(body)
        }
        val uploadBody2 = Json.parseToJsonElement(uploadResp2.bodyAsText()).jsonObject
        assertEquals(2, uploadBody2["clientCertVersion"]?.jsonPrimitive?.int)
    }

    // ── P12 transfer: the server's keystore password never leaves it ──
    //
    // Device P12s used to be wrapped with KEYSTORE_PASSWORD (and host client
    // certificates served as uploaded), so every app had to carry the password
    // that also protected the server's own TLS keys.

    private fun opens(p12: ByteArray, password: String) =
        runCatching { java.security.KeyStore.getInstance("PKCS12", "BC").load(p12.inputStream(), password.toCharArray()) }.isSuccess

    private fun sha256b64(bytes: ByteArray) =
        java.util.Base64.getEncoder().encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(bytes))

    @Test
    fun `P12 — a client that negotiates gets a one-off password, older clients the client password`() = testApplication {
        configureApp()
        val negotiated = client.post("/api/v1/client-certs/enroll") {
            header("X-PinVault-Features", "redelivery, p12password")
            contentType(ContentType.Application.Json)
            setBody("""{"token":"${enrollmentTokenStore.create("p12-device-1")}"}""")
        }
        assertEquals(HttpStatusCode.OK, negotiated.status)
        val password = assertNotNull(negotiated.headers["X-P12-Password"])
        val bytes = negotiated.readRawBytes()
        assertEquals(sha256b64(bytes), negotiated.headers["X-P12-SHA256"])
        assertEquals("no-store", negotiated.headers["Cache-Control"])
        assertTrue(opens(bytes, password))
        assertFalse(opens(bytes, CertificateService.KEYSTORE_PASSWORD), "never the server's keystore password")

        // No CLIENT_P12_PASSWORD (and no demo secrets): a client that does not negotiate is
        // refused before anything is issued, and its token is not spent.
        val token = enrollmentTokenStore.create("p12-device-2")
        val legacy = client.post("/api/v1/client-certs/enroll") {
            contentType(ContentType.Application.Json)
            setBody("""{"token":"$token"}""")
        }
        assertEquals(HttpStatusCode.BadRequest, legacy.status)
        assertTrue(legacy.bodyAsText().contains("p12_password_negotiation_required"), legacy.bodyAsText())
        assertNull(com.example.pinvault.server.service.P12Transfer.legacyPassword, "no default password")
        val retried = client.post("/api/v1/client-certs/enroll") {
            contentType(ContentType.Application.Json)
            header("X-PinVault-Features", "p12password")
            setBody("""{"token":"$token"}""")
        }
        assertEquals(HttpStatusCode.OK, retried.status, "the refused request did not spend the token")
    }

    @Test
    fun `P12 — an uploaded host client certificate is kept under the server password and re-wrapped per download`() = testApplication {
        configureApp(configApiMode = "mtls")
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"hcc.test"}""")
        }
        val uploaded = certService.generateClientCertificate("hcc-client", "upload-pass").p12Bytes
        val boundary = "----TestBoundary${System.nanoTime()}"
        assertEquals(HttpStatusCode.OK, client.post("/api/v1/hosts/hcc.test/upload-client-cert") {
            header(HttpHeaders.ContentType, "multipart/form-data; boundary=$boundary")
            setBody(buildMultipartBody(boundary, uploaded, "upload-pass"))
        }.status)

        val stored = hostClientCertStore.getP12("hcc.test", configApiId)!!
        assertTrue(opens(stored, CertificateService.KEYSTORE_PASSWORD))
        assertFalse(opens(stored, "upload-pass"), "the upload password is not needed after the upload")

        val download = client.get("/api/v1/client-certs/hcc.test/download") { header("X-PinVault-Features", "p12password") }
        assertEquals(HttpStatusCode.OK, download.status)
        val password = assertNotNull(download.headers["X-P12-Password"])
        val bytes = download.readRawBytes()
        assertTrue(opens(bytes, password))
        assertEquals(sha256b64(bytes), download.headers["X-P12-SHA256"])
        val legacy = client.get("/api/v1/hosts/hcc.test/client-cert/download")
        assertEquals(HttpStatusCode.BadRequest, legacy.status, "no default password for a client that does not negotiate")
    }

    @Test
    fun `P12 — setting KEYSTORE_PASSWORD re-encrypts keystores written under the old default`() {
        val generated = certService.generateCertificate("rekey_test", "rekey.test")
        val keystore = File(generated.keystorePath)
        val backup = File(keystore.parentFile, "rekey_test.backup.jks")
        val stranger = File(keystore.parentFile, "stranger.jks").also { file ->
            java.security.KeyStore.getInstance("JKS").apply { load(null, null) }.store(file.outputStream(), "other".toCharArray())
        }
        hostClientCertStore.save("hcc.rekey", configApiId, certService.generateClientCertificate("x", "changeit").p12Bytes, 1, "x", "fp")

        val rekey = com.example.pinvault.server.service.KeystoreRekey(certService, password = "a-real-secret", previous = null)
        val report = rekey.run(listOf(keystore, backup, stranger), hostClientCertStore)
        fun jksOpens(file: File, password: String) =
            runCatching { com.example.pinvault.server.service.ServerKeyStores.load(file, password.toCharArray()) }.isSuccess
        assertTrue(jksOpens(keystore, "a-real-secret") && !jksOpens(keystore, "changeit"))
        assertTrue(jksOpens(backup, "a-real-secret"))
        // Written back in the server's current form (PKCS12), whatever it was before.
        assertFalse(com.example.pinvault.server.service.ServerKeyStores.isLegacyJks(keystore.readBytes()))
        assertTrue(opens(hostClientCertStore.getP12("hcc.rekey", configApiId)!!, "a-real-secret"))
        assertEquals(listOf("stranger.jks"), report.unreadable, "a keystore it cannot open is left alone")
        assertTrue(jksOpens(stranger, "other"))
        assertTrue(com.example.pinvault.server.service.ServerKeyStores.isLegacyJks(stranger.readBytes()), "not converted either")
        val second = rekey.run(listOf(keystore, backup), hostClientCertStore)
        assertTrue(second.rekeyed.isEmpty() && second.converted.isEmpty(), "a second run changes nothing")
    }

    // ── C.21: Mock server ───────────────────────────────

    @Test
    fun `C21 — host status endpoint returns mock info`() = testApplication {
        configureApp()
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"mock.test"}""")
        }

        val statusResp = client.get("/api/v1/hosts/mock.test/status")
        assertEquals(HttpStatusCode.OK, statusResp.status)
        val status = Json.parseToJsonElement(statusResp.bodyAsText()).jsonObject
        assertEquals("mock.test", status["hostname"]?.jsonPrimitive?.content)
        assertFalse(status["mockServerRunning"]?.jsonPrimitive?.boolean ?: true)
        assertTrue(status["hasCertificate"]!!.jsonPrimitive.boolean, "a keystore was generated")
        assertNull(status["keystorePath"], "the server's file paths are not in the admin JSON")
    }

    // ── E.28: Aynı host'a iki cert yükle ────────────────

    @Test
    fun `E28 — double cert upload increments version`() {
        val p12a = byteArrayOf(1, 2, 3)
        val p12b = byteArrayOf(4, 5, 6)

        hostClientCertStore.save("dbl.host", configApiId, p12a, 1, "CN=v1", "fp1")
        hostClientCertStore.save("dbl.host", configApiId, p12b, 2, "CN=v2", "fp2")

        val record = hostClientCertStore.get("dbl.host", configApiId)
        assertNotNull(record)
        assertEquals(2, record!!.version)
        assertEquals("CN=v2", record.commonName)
        assertContentEquals(p12b, hostClientCertStore.getP12("dbl.host", configApiId)!!)
    }

    // ── E.29: Host sil → cert temizlenmeli ──────────────

    @Test
    fun `E29 — host delete cleans up client cert`() {
        hostClientCertStore.save("cleanup.host", configApiId, byteArrayOf(9), 1, "CN", "fp")
        assertNotNull(hostClientCertStore.getP12("cleanup.host", configApiId))

        hostClientCertStore.delete("cleanup.host", configApiId)
        assertNull(hostClientCertStore.getP12("cleanup.host", configApiId))
    }

    // ── History events for mTLS ─────────────────────────

    @Test
    fun `mTLS toggle records history event`() = testApplication {
        configureApp()
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"hist-mtls.test"}""")
        }

        client.post("/api/v1/hosts/hist-mtls.test/toggle-mtls") {
            contentType(ContentType.Application.Json)
            setBody("""{"mtls":true}""")
        }

        val histResp = client.get("/api/v1/certificate-config/history/hist-mtls.test")
        val entries = Json.parseToJsonElement(histResp.bodyAsText()).jsonArray
        val events = entries.map { it.jsonObject["event"]?.jsonPrimitive?.content }
        assertTrue(events.contains("mtls_enabled"), "mtls_enabled event should exist")
    }

    // ── Client cert download via config API path ────────

    @Test
    fun `config API client cert download path works on mTLS`() = testApplication {
        configureApp(configApiMode = "mtls")
        // Store a cert directly
        hostClientCertStore.save("dl-api.host", configApiId, byteArrayOf(11, 22, 33), 1, "CN=dl", "fp")

        val resp = client.get("/api/v1/client-certs/dl-api.host/download")
        assertEquals(HttpStatusCode.OK, resp.status)
    }

    // ── C.22: Enrollment tracking ─────────────────────

    @Test
    fun `C22 — ClientCertStore tracks enrolled certs`() {
        val clientCertStore = ClientCertStore(db)

        // Boş
        assertEquals(0, clientCertStore.getAll().size)

        // Cert ekle
        clientCertStore.add("device-1", "CN=device-1", "fp-abc", java.time.Instant.now().toString())
        clientCertStore.add("device-2", "CN=device-2", "fp-def", java.time.Instant.now().toString())

        val all = clientCertStore.getAll()
        assertEquals(2, all.size)
        assertEquals("device-2", all[0].id) // DESC sıralı
        assertEquals("device-1", all[1].id)
        assertFalse(all[0].revoked)

        // Revoke
        clientCertStore.revoke("device-1")
        val afterRevoke = clientCertStore.getAll()
        assertTrue(afterRevoke.find { it.id == "device-1" }!!.revoked)
        assertFalse(afterRevoke.find { it.id == "device-2" }!!.revoked)
    }

    @Test
    fun `C22 — EnrollmentTokenStore tracks tokens`() {
        val tokenStore = EnrollmentTokenStore(db)

        // Token üret
        val token = tokenStore.create("android-device")
        assertTrue(token.isNotEmpty())

        // Validate
        val clientId = tokenStore.validate(token)
        assertEquals("android-device", clientId)

        // Kullanılmamış token listede — audit N-8'den beri liste düz metin
        // değil maskeli önek taşır, satır clientId ile bulunur.
        val all = tokenStore.getAll()
        val listed = all.single { it.clientId == "android-device" }
        assertFalse(listed.used)
        assertTrue(listed.masked)
        assertNotEquals(token, listed.token)

        // Kullan
        tokenStore.markUsed(token)
        assertNull(tokenStore.validate(token)) // artık geçersiz

        val afterUse = tokenStore.getAll()
        assertTrue(afterUse.single { it.clientId == "android-device" }.used)
    }

    // ── Enrollment Security Modes ─────────────────────────

    @Test
    fun `enrollment — token mode rejects deviceId-only`() = testApplication {
        configureApp(enrollmentMode = "token")
        val response = client.post("/api/v1/client-certs/enroll") {
            contentType(ContentType.Application.Json)
            setBody("""{"deviceId":"test-device-123"}""")
        }
        assertEquals(HttpStatusCode.Forbidden, response.status)
        assertTrue(response.bodyAsText().contains("Token required"))
    }

    @Test
    fun `enrollment — token mode accepts valid token`() = testApplication {
        configureApp(enrollmentMode = "token")
        val token = enrollmentTokenStore.create("token-client")

        val response = client.post("/api/v1/client-certs/enroll") {
            contentType(ContentType.Application.Json)
            header("X-PinVault-Features", "p12password")
            setBody("""{"token":"$token"}""")
        }
        assertEquals(HttpStatusCode.OK, response.status)
        // Response is P12 bytes
        assertTrue(response.bodyAsText().isNotEmpty())
        // Token should be marked used
        assertNull(enrollmentTokenStore.validate(token))
    }

    @Test
    fun `enrollment — token mode rejects used token`() = testApplication {
        configureApp(enrollmentMode = "token")
        val token = enrollmentTokenStore.create("reuse-client")
        enrollmentTokenStore.markUsed(token)

        val response = client.post("/api/v1/client-certs/enroll") {
            contentType(ContentType.Application.Json)
            setBody("""{"token":"$token"}""")
        }
        assertEquals(HttpStatusCode.Unauthorized, response.status)
        assertTrue(response.bodyAsText().contains("Gecersiz token"))
    }

    @Test
    fun `enrollment — open mode takes a deviceId but issues no P12`() = testApplication {
        // Open mode issues only over a CSR (ClientCertLifecycleTest); a P12 would go to whoever asks.
        configureApp(enrollmentMode = "open")
        val response = client.post("/api/v1/client-certs/enroll") {
            contentType(ContentType.Application.Json)
            setBody("""{"deviceId":"open-device-456"}""")
        }
        assertEquals(HttpStatusCode.Forbidden, response.status)
        assertTrue(response.bodyAsText().contains("csr_required"))
        assertNull(clientCertStore.get("open-device-456"), "nothing issued")
    }

    @Test
    fun `enrollment — open mode also accepts token`() = testApplication {
        configureApp(enrollmentMode = "open")
        val token = enrollmentTokenStore.create("open-token-client")
        val response = client.post("/api/v1/client-certs/enroll") {
            contentType(ContentType.Application.Json)
            header("X-PinVault-Features", "p12password")
            setBody("""{"token":"$token"}""")
        }
        assertEquals(HttpStatusCode.OK, response.status)
    }

    @Test
    fun `enrollment — missing both token and deviceId returns 400`() = testApplication {
        configureApp(enrollmentMode = "token")
        val response = client.post("/api/v1/client-certs/enroll") {
            contentType(ContentType.Application.Json)
            setBody("""{}""")
        }
        assertEquals(HttpStatusCode.BadRequest, response.status)
    }

    @Test
    fun `enrollment — invalid token returns 401`() = testApplication {
        configureApp(enrollmentMode = "token")
        val response = client.post("/api/v1/client-certs/enroll") {
            contentType(ContentType.Application.Json)
            setBody("""{"token":"totally-invalid-token"}""")
        }
        assertEquals(HttpStatusCode.Unauthorized, response.status)
    }

    // ── Host Cert Download — TLS vs mTLS restriction ────

    @Test
    fun `host cert download — TLS mode returns 403`() = testApplication {
        configureApp(configApiMode = "tls")
        hostClientCertStore.save("restricted.host", configApiId, byteArrayOf(1, 2, 3), 1, "CN=test", "fp")

        val response = client.get("/api/v1/client-certs/restricted.host/download")
        assertEquals(HttpStatusCode.Forbidden, response.status)
        assertTrue(response.bodyAsText().contains("mTLS Config API"))
    }

    @Test
    fun `host cert download — mTLS mode returns cert`() = testApplication {
        configureApp(configApiMode = "mtls")
        val certBytes = byteArrayOf(11, 22, 33, 44)
        hostClientCertStore.save("mtls-dl.host", configApiId, certBytes, 1, "CN=mtls", "fp")

        val response = client.get("/api/v1/client-certs/mtls-dl.host/download")
        assertEquals(HttpStatusCode.OK, response.status)
    }

    @Test
    fun `host cert download — mTLS mode 404 when no cert`() = testApplication {
        configureApp(configApiMode = "mtls")
        val response = client.get("/api/v1/client-certs/ghost.host/download")
        assertEquals(HttpStatusCode.NotFound, response.status)
    }

    // ── Host Client Cert Info via API ───────────────────

    @Test
    fun `host client cert info — returns data after upload`() = testApplication {
        configureApp()
        // Create host + upload cert
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"info-api.test"}""")
        }

        val p12 = createTestP12()
        val boundary = "----TestBoundary${System.nanoTime()}"
        val body = buildMultipartBody(boundary, p12, "changeit")
        client.post("/api/v1/hosts/info-api.test/upload-client-cert") {
            header(HttpHeaders.ContentType, "multipart/form-data; boundary=$boundary")
            setBody(body)
        }

        // Now info endpoint should return data
        val infoResp = client.get("/api/v1/hosts/info-api.test/client-cert/info")
        assertEquals(HttpStatusCode.OK, infoResp.status)
        val info = Json.parseToJsonElement(infoResp.bodyAsText()).jsonObject
        assertNotNull(info["version"])
        assertNotNull(info["commonName"])
        assertNotNull(info["fingerprint"])
    }

    @Test
    fun `host client cert upload — sets mtls true and increments certVersion`() = testApplication {
        configureApp()
        client.post("/api/v1/hosts/generate-cert") {
            contentType(ContentType.Application.Json)
            setBody("""{"hostname":"auto-mtls.test"}""")
        }

        // Before upload: mtls should be false
        var config = pinConfigStore.load(configApiId)
        assertFalse(config.pins.find { it.hostname == "auto-mtls.test" }!!.mtls)

        val p12 = createTestP12()
        val boundary = "----TestBoundary${System.nanoTime()}"
        val body = buildMultipartBody(boundary, p12, "changeit")
        client.post("/api/v1/hosts/auto-mtls.test/upload-client-cert") {
            header(HttpHeaders.ContentType, "multipart/form-data; boundary=$boundary")
            setBody(body)
        }

        // After upload: mtls=true, clientCertVersion=1
        config = pinConfigStore.load(configApiId)
        val pin = config.pins.find { it.hostname == "auto-mtls.test" }!!
        assertTrue(pin.mtls)
        assertEquals(1, pin.clientCertVersion)

        // Second upload: clientCertVersion=2
        client.post("/api/v1/hosts/auto-mtls.test/upload-client-cert") {
            header(HttpHeaders.ContentType, "multipart/form-data; boundary=$boundary")
            setBody(body)
        }
        config = pinConfigStore.load(configApiId)
        assertEquals(2, config.pins.find { it.hostname == "auto-mtls.test" }!!.clientCertVersion)
    }

    // ── Helpers ─────────────────────────────────────────

    private fun createTestP12(): ByteArray {
        val ks = java.security.KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        val kpg = java.security.KeyPairGenerator.getInstance("RSA")
        kpg.initialize(2048)
        val kp = kpg.generateKeyPair()

        // Self-signed cert
        val provider = org.bouncycastle.jce.provider.BouncyCastleProvider()
        java.security.Security.addProvider(provider)
        val issuer = org.bouncycastle.asn1.x500.X500Name("CN=test-upload")
        val builder = org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(
            issuer, java.math.BigInteger.ONE,
            java.util.Date(), java.util.Date(System.currentTimeMillis() + 86400_000 * 365),
            issuer, kp.public
        )
        val signer = org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256WithRSA").build(kp.private)
        val cert = org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().getCertificate(builder.build(signer))

        ks.setKeyEntry("client", kp.private, "changeit".toCharArray(), arrayOf(cert))
        val baos = java.io.ByteArrayOutputStream()
        ks.store(baos, "changeit".toCharArray())
        return baos.toByteArray()
    }

    private fun buildMultipartBody(boundary: String, p12: ByteArray, password: String): ByteArray {
        val baos = java.io.ByteArrayOutputStream()
        fun line(s: String) { baos.write("$s\r\n".toByteArray()) }

        line("--$boundary")
        line("Content-Disposition: form-data; name=\"password\"")
        line("")
        line(password)
        line("--$boundary")
        line("Content-Disposition: form-data; name=\"file\"; filename=\"client.p12\"")
        line("Content-Type: application/octet-stream")
        line("")
        baos.write(p12)
        line("")
        line("--$boundary--")
        return baos.toByteArray()
    }
}
