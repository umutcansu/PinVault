package com.example.pinvault.server

import com.example.pinvault.server.model.HostPin
import com.example.pinvault.server.model.PinConfig
import com.example.pinvault.server.model.SignatureEntry
import com.example.pinvault.server.model.SignedKeySetWire
import com.example.pinvault.server.plugin.AdminAudit
import com.example.pinvault.server.plugin.AdminRegistry
import com.example.pinvault.server.plugin.ApiKeyAuth
import com.example.pinvault.server.plugin.ApprovalGate
import com.example.pinvault.server.plugin.DeviceIdBinding
import com.example.pinvault.server.plugin.RevocationGate
import com.example.pinvault.server.plugin.installAdminBodyLimit
import com.example.pinvault.server.route.ServerTlsPins
import com.example.pinvault.server.route.adminVaultRoutes
import com.example.pinvault.server.route.attestationAdminRoutes
import com.example.pinvault.server.route.attestationRoutes
import com.example.pinvault.server.route.certificateConfigRoutes
import com.example.pinvault.server.route.clientCertAdminRoutes
import com.example.pinvault.server.route.clientCertRevocationRoutes
import com.example.pinvault.server.route.enrollmentPolicyRoutes
import com.example.pinvault.server.route.governanceRoutes
import com.example.pinvault.server.route.hostRoutes
import com.example.pinvault.server.route.managementConfigRoutes
import com.example.pinvault.server.route.pinSnapshotRoutes
import com.example.pinvault.server.route.scopedVaultAdminRoutes
import com.example.pinvault.server.route.certificateBoundTo
import com.example.pinvault.server.route.certificateProvenFor
import com.example.pinvault.server.route.signingAdminRoutes
import com.example.pinvault.server.route.vaultRoutes
import com.example.pinvault.server.service.ApprovalService
import com.example.pinvault.server.service.AuditLog
import com.example.pinvault.server.service.CertChangePlanner
import com.example.pinvault.server.service.CertificateService
import com.example.pinvault.server.service.ChangeDescriber
import com.example.pinvault.server.service.CoalescedRestart
import com.example.pinvault.server.service.ConfigSigningService
import com.example.pinvault.server.service.EgressFilter
import com.example.pinvault.server.service.LiveCertificateGate
import com.example.pinvault.server.service.MockServerManager
import com.example.pinvault.server.service.PinDiff
import com.example.pinvault.server.service.ServerKeyStores
import com.example.pinvault.server.service.SignedConfigService
import com.example.pinvault.server.service.SigningKeySetService
import com.example.pinvault.server.service.VaultAccessTokenService
import com.example.pinvault.server.service.VaultAtRestCipher
import com.example.pinvault.server.service.VaultEncryptionRoundtripTestHelper
import com.example.pinvault.server.service.VaultEncryptionService
import com.example.pinvault.server.service.ViewSignLimits
import com.example.pinvault.server.service.attestation.AttestationKeyPolicy
import com.example.pinvault.server.service.attestation.AttestationNonces
import com.example.pinvault.server.service.attestation.AttestationPolicyDefaults
import com.example.pinvault.server.service.attestation.AttestationService
import com.example.pinvault.server.service.signing.LocalFileSigner
import com.example.pinvault.server.service.signing.SigningKeys
import com.example.pinvault.server.store.*
import io.ktor.serialization.kotlinx.json.json
import io.ktor.server.application.install
import io.ktor.server.engine.EmbeddedServer
import io.ktor.server.engine.applicationEnvironment
import io.ktor.server.engine.embeddedServer
import io.ktor.server.engine.sslConnector
import io.ktor.server.netty.Netty
import io.ktor.server.plugins.contentnegotiation.ContentNegotiation
import io.ktor.server.routing.routing
import kotlinx.serialization.json.*
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import java.io.ByteArrayInputStream
import java.io.File
import java.net.ServerSocket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Random
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.test.*

/**
 * Faz 2 — Stateful Cross-Impact & Invariant Test Suite.
 *
 * Exercises REAL Ktor listeners (Management HTTP with ApprovalGate + AdminAudit,
 * real Netty mTLS Config API with RevocationGate + DeviceIdBinding, and real
 * Netty TLS Config API) sharing ONE SQLite DB and ONE SignedConfigService cache.
 *
 * Covers the high-risk Web <-> Mobile cross-impact nodes:
 *  - W1/W2: Signature cache x ACL (`?hosts=` / `view`) x Two-person approval x Pin rollback x 429 ViewSignLimited
 *  - W3:    Keyset rotation/revocation x M-of-N (2 signers) x Vault v2 signatures
 *  - W4/M2/M3/L3: Live mTLS revocation cascade (keep-alive socket + TLS vault + attestation rebind `isProven`)
 *  - L4:    Dual-platform concurrent E2E vault (Android RSA-OAEP-SHA256 + iOS RSA-OAEP-SHA256-MGF1-SHA256)
 *  - M1:    Multi-device CoalescedRestart concurrency & non-overlap invariant
 *  - Stateful Sequence Test: 120 seeded randomized Web <-> Mobile operations across 3 devices checking
 *    all 4 hard invariants (Revocation/Fail-Closed, Monotonicity, Crypto/View Integrity, Convergence) after every step.
 */
class CrossImpactStatefulTest {

    private companion object {
        const val ALICE = "alice-cross-impact-key-12345"
        const val BOB = "bob-cross-impact-key-67890"
        val JSON = Json { ignoreUnknownKeys = true; encodeDefaults = true }

        fun sha256Hex(s: String): String =
            MessageDigest.getInstance("SHA-256").digest(s.toByteArray()).joinToString("") { "%02x".format(it) }

        fun sha256Hex(bytes: ByteArray): String =
            MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

        fun fakePin(seed: Int): String =
            Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest("pin-$seed".toByteArray()))

        fun ecKeyPair(): KeyPair =
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

        fun rsaKeyPair(): KeyPair =
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

        fun toPem(pub: PublicKey): String =
            "-----BEGIN PUBLIC KEY-----\n" + Base64.getEncoder().encodeToString(pub.encoded) + "\n-----END PUBLIC KEY-----"

        fun signEcdsaBase64(privateKey: PrivateKey, data: ByteArray): String {
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initSign(privateKey)
            sig.update(data)
            return Base64.getEncoder().encodeToString(sig.sign())
        }

        fun verifyEcdsaBase64(publicKey: PublicKey, data: ByteArray, sigBase64: String): Boolean {
            val sig = Signature.getInstance("SHA256withECDSA")
            sig.initVerify(publicKey)
            sig.update(data)
            return sig.verify(Base64.getDecoder().decode(sigBase64))
        }

        fun buildCsrPem(key: KeyPair, cn: String): String {
            val csr = JcaPKCS10CertificationRequestBuilder(X500Name("CN=$cn"), key.public)
                .build(JcaContentSignerBuilder("SHA256withECDSA").build(key.private))
            return Base64.getEncoder().encodeToString(csr.encoded)
        }

        fun parsePemChain(pem: String): List<X509Certificate> {
            val cf = CertificateFactory.getInstance("X.509")
            return cf.generateCertificates(ByteArrayInputStream(pem.toByteArray())).map { it as X509Certificate }
        }
    }

    /**
     * Multi-listener harness mirroring Main.kt:
     * - Management HTTP (port `mgmtPort`): ApiKeyAuth + AdminAudit(onAdminWrite -> invalidate) + ApprovalGate
     * - mTLS Config API (port `mtlsPort`, scope `mtls-api`): real TLS+clientCA + RevocationGate + DeviceIdBinding
     * - TLS Config API (port `tlsPort`, scope `default-tls`): real TLS (no client cert)
     * All sharing ONE SQLite DB, ONE SignedConfigService, ONE ClientIdentityStore, ONE VaultFileStore.
     */
    private class CrossHarness(
        approvalsRequired: Int = 1,
        signersCount: Int = 1,
        cacheEnabled: Boolean = true,
        viewSignMax: Int = 0,
        withRecoveryKey: Boolean = false
    ) : AutoCloseable {
        val dir: File = File(System.getProperty("java.io.tmpdir"), "pinvault-cross-${System.nanoTime()}").also { it.mkdirs() }
        val tlsScope = "default-tls"
        val mtlsScope = "mtls-api"

        val clockNow = AtomicLong(System.currentTimeMillis())
        val db = DatabaseManager(File(dir, "cross.sqlite").absolutePath)
        val snapshots = PinSnapshotStore(db)
        val pins = PinConfigStore(db, snapshots, snapshotActor = { com.example.pinvault.server.service.AuditContext.actor() })
        val history = PinConfigHistoryStore(db)
        val hosts = HostStore(db)
        val auditStore = AuditLogStore(db)
        val audit = AuditLog(auditStore, null)
        val certService = CertificateService(File(dir, "certs").also { it.mkdirs() }, egress = EgressFilter(allowPrivate = true))
        val clientCerts = ClientCertStore(db)
        val identities = ClientIdentityStore(db)
        val enrollmentTokens = EnrollmentTokenStore(db)
        val policies = EnrollmentPolicyStore(db)
        val vaultFiles = VaultFileStore(db, cipher = VaultAtRestCipher("cross-impact-test-pass"))
        val vaultDist = VaultDistributionStore(db)
        val vaultTokens = VaultFileTokenStore(db)
        val vaultTokenService = VaultAccessTokenService(vaultTokens)
        val vaultEncryption = VaultEncryptionService()
        val deviceKeys = DevicePublicKeyStore(db)
        val hostAcl = DeviceHostAclStore(db)
        val registry = ConfigApiRegistry(db)
        val changeRequests = ChangeRequestStore(db)
        val connectionHistory = ConnectionHistoryStore(db)
        val clientDevices = ClientDeviceStore(db)

        val recoveryKeyPair: KeyPair? = if (withRecoveryKey) ecKeyPair() else null
        val localSigners: List<LocalFileSigner> = (1..signersCount).map { idx ->
            LocalFileSigner(File(dir, "signing-$idx.pem"))
        }
        val signing = ConfigSigningService(localSigners)
        val keySetStore = SigningKeySetStore(db)
        val keySets: SigningKeySetService? = recoveryKeyPair?.let { kp ->
            SigningKeySetService(
                keySetStore,
                signing,
                listOf(Base64.getEncoder().encodeToString(kp.public.encoded))
            ).apply {
                configApiIds = { listOf(tlsScope, mtlsScope) }
            }
        }
        val viewLimits: ViewSignLimits? = if (viewSignMax > 0) ViewSignLimits.of(perSource = viewSignMax, perIdentity = viewSignMax, clock = clockNow::get) else null
        val signedConfig = SignedConfigService(
            signing = signing,
            keySets = keySets,
            ttlMs = 3600_000L,
            cacheEnabled = cacheEnabled,
            clock = clockNow::get,
            viewLimits = viewLimits
        )

        val attestationPolicies = AttestationPolicyStore(db)
        val attestedDevices = AttestedDeviceStore(db)
        val attestationSecrets = AttestationTokenSecretStore(db)
        val attestation = AttestationService(
            attestationPolicies, attestedDevices, attestationSecrets, AttestationNonces(),
            AttestationPolicyDefaults(), AttestationKeyPolicy.WARN,
            verifier = { com.example.pinvault.server.service.AndroidKeyAttestation.fromEnv() },
            audit = audit
        )

        val mgmtPort = ServerSocket(0).use { it.localPort }
        val tlsPort = ServerSocket(0).use { it.localPort }
        val mtlsPort = ServerSocket(0).use { it.localPort }

        @Volatile
        var tlsVaultEnabled: Boolean = true
        @Volatile
        var mtlsVaultEnabled: Boolean = true

        private val serverPins = ServerTlsPins(certService, File(dir, "server.pins"), "localhost", emptyList())
        private val liveGate = LiveCertificateGate(LiveCertificateGate.Mode.OFF)
        private val planner = CertChangePlanner(certService, pins, hosts, "localhost") { serverPins.pins }
        private fun stateOf(scope: String): String = PinDiff.stateHash(pins.load(scope))
        private val describer = ChangeDescriber(
            pins, planner, liveGate, ::stateOf, vaultFiles, vaultTokens, audit = audit, snapshots = snapshots,
            attestation = attestation, attestedDevices = attestedDevices, hostAcl = hostAcl,
            deviceKeyOf = { s, d, ua -> (if (ua) deviceKeys.userAuthKeys() else deviceKeys).get(d, s)?.publicKeyPem }
        )
        val approvals = ApprovalService(
            store = changeRequests, audit = audit, required = approvalsRequired, managementPort = mgmtPort,
            describe = describer::describe, stateHash = ::stateOf, stateOf = describer::stateOf
        )

        private val admins = AdminRegistry.fromEnv(
            mapOf("API_KEY" to "shared-cross-key-123456", "ADMIN_KEYS" to "alice:${sha256Hex(ALICE)},bob:${sha256Hex(BOB)}")
        )
        private val mgmtServer: EmbeddedServer<*, *>
        private val tlsServer: EmbeddedServer<*, *>
        private val mtlsServer: EmbeddedServer<*, *>

        val mgmtHttp: HttpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build()

        init {
            certService.ensureClientCa()
            val serverKsPath = certService.generateCertificate("cross-server", "localhost").keystorePath
            val serverKs = ServerKeyStores.load(File(serverKsPath), CertificateService.KEYSTORE_PASSWORD.toCharArray())

            // Register both Config APIs in registry and seed initial pins
            registry.ensureRegistered(tlsScope, tlsPort, "tls")
            registry.ensureRegistered(mtlsScope, mtlsPort, "mtls")

            // Mirror Main.kt onSaved invalidation + prewarm!
            pins.onSaved = { scope, before, after ->
                signedConfig.invalidate()
                signedConfig.prewarm(scope) { pins.load(scope).let { it.copy(forceUpdate = it.hasAnyForceUpdate()) } }
                audit.recordPinChange(scope, before, after)
            }

            mgmtServer = embeddedServer(Netty, port = mgmtPort, host = "127.0.0.1") {
                install(ContentNegotiation) { json(JSON) }
                install(ApiKeyAuth) { registry = admins; allowAnonymous = false }
                installAdminBodyLimit(2L * 1024 * 1024, 4L * 1024 * 1024)
                install(AdminAudit) {
                    this.audit = this@CrossHarness.audit
                    onAdminWrite = { signedConfig.invalidate() }
                }
                install(ApprovalGate) {
                    this.approvals = this@CrossHarness.approvals
                    managementListener = true
                }
                routing {
                    certificateConfigRoutes(
                        tlsScope, pins, history, connectionHistory, signing, clientDevices,
                        deviceHostAclStore = hostAcl, signedConfigService = signedConfig,
                        keySetService = keySets, liveGate = liveGate, audit = audit
                    )
                    governanceRoutes(admins, audit, auditStore, approvals, liveGate, signedConfig)
                    hostRoutes(tlsScope, pins, hosts, history, certService, MockServerManager(), HostClientCertStore(db),
                        liveGate = liveGate, audit = audit, planner = planner)
                    managementConfigRoutes(pins, history, hosts, certService, liveGate, audit, planner)
                    pinSnapshotRoutes(snapshots, pins, history, liveGate, audit)
                    clientCertAdminRoutes(certService, clientCerts, identities, enrollmentTokens, audit, {})
                    clientCertRevocationRoutes(clientCerts, identities, certService, audit) { _, _ -> }
                    enrollmentPolicyRoutes(policies, clientCerts, audit, approvalsRequired = approvals.required)
                    scopedVaultAdminRoutes(vaultFiles, vaultDist, vaultTokens, vaultTokenService,
                        publicKeyStore = deviceKeys, audit = audit)
                    adminVaultRoutes(db, hostAcl, registry, audit)
                    attestationAdminRoutes(attestation, attestationPolicies, attestedDevices, attestationSecrets, audit)
                    if (keySets != null) {
                        signingAdminRoutes(signing, signedConfig, keySets)
                    }
                }
            }.start(wait = false)

            fun isBound(certClientId: String, deviceId: String): Boolean =
                certificateBoundTo(certClientId, deviceId, clientCerts)

            fun isProven(certClientId: String, deviceId: String): Boolean =
                certificateProvenFor(certClientId, deviceId, clientCerts)

            fun isDeviceRevoked(deviceId: String): Boolean =
                identities.isDeviceRevoked(deviceId)

            // TLS Config API listener
            tlsServer = embeddedServer(Netty, applicationEnvironment {}, configure = {
                sslConnector(
                    keyStore = serverKs,
                    keyAlias = "server",
                    keyStorePassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() },
                    privateKeyPassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() }
                ) {
                    port = tlsPort
                    host = "127.0.0.1"
                }
            }) {
                install(ContentNegotiation) { json(JSON) }
                routing {
                    certificateConfigRoutes(
                        tlsScope, pins, history, connectionHistory, signing, clientDevices,
                        certService = certService, enrollmentTokenStore = enrollmentTokens,
                        clientCertStore = clientCerts, clientIdentityStore = identities,
                        enrollmentMode = "token", configApiMode = "tls",
                        deviceHostAclStore = hostAcl, signedConfigService = signedConfig,
                        keySetService = keySets, audit = audit
                    )
                    vaultRoutes(
                        tlsScope, vaultFiles, vaultDist, vaultTokens, deviceKeys, vaultTokenService, vaultEncryption,
                        signingService = signing, vaultEnabledProvider = { tlsVaultEnabled },
                        signedConfigService = signedConfig, audit = audit,
                        deviceRevoked = ::isDeviceRevoked
                    )
                    attestationRoutes(
                        tlsScope, attestation, pins, signedConfig, deviceHostAclStore = hostAcl, clock = clockNow::get
                    )
                }
            }.start(wait = false)

            // mTLS Config API listener
            mtlsServer = embeddedServer(Netty, applicationEnvironment {}, configure = {
                sslConnector(
                    keyStore = serverKs,
                    keyAlias = "server",
                    keyStorePassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() },
                    privateKeyPassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() }
                ) {
                    port = mtlsPort
                    host = "127.0.0.1"
                    trustStore = certService.getTrustStore()
                }
            }) {
                install(ContentNegotiation) { json(JSON) }
                install(RevocationGate) {
                    isRevoked = { id -> clientCerts.get(id)?.revoked == true || identities.get(id)?.revoked == true }
                    isRetiredKey = { cert -> identities.isRetired(certService.spkiSha256(cert.publicKey)) }
                }
                install(DeviceIdBinding) {
                    isBound = ::isBound
                }
                routing {
                    certificateConfigRoutes(
                        mtlsScope, pins, history, connectionHistory, signing, clientDevices,
                        certService = certService, enrollmentTokenStore = enrollmentTokens,
                        clientCertStore = clientCerts, clientIdentityStore = identities,
                        enrollmentMode = "token", configApiMode = "mtls",
                        deviceHostAclStore = hostAcl, signedConfigService = signedConfig,
                        keySetService = keySets, audit = audit
                    )
                    vaultRoutes(
                        mtlsScope, vaultFiles, vaultDist, vaultTokens, deviceKeys, vaultTokenService, vaultEncryption,
                        signingService = signing, clientCertStore = clientCerts,
                        vaultEnabledProvider = { mtlsVaultEnabled },
                        signedConfigService = signedConfig, audit = audit,
                        deviceRevoked = ::isDeviceRevoked
                    )
                    attestationRoutes(
                        mtlsScope, attestation, pins, signedConfig, deviceHostAclStore = hostAcl, clock = clockNow::get,
                        isBound = ::isBound, isProven = ::isProven
                    )
                }
            }.start(wait = false)
        }

        fun mgmtCall(
            method: String,
            path: String,
            key: String = ALICE,
            body: ByteArray? = null,
            contentType: String = "application/json"
        ): HttpResponse<ByteArray> {
            val req = HttpRequest.newBuilder(URI("http://127.0.0.1:$mgmtPort$path"))
                .header("X-API-Key", key)
                .apply { if (body != null) header("Content-Type", contentType) }
                .method(method, if (body == null) HttpRequest.BodyPublishers.noBody() else HttpRequest.BodyPublishers.ofByteArray(body))
                .timeout(Duration.ofSeconds(5))
                .build()
            return mgmtHttp.send(req, HttpResponse.BodyHandlers.ofByteArray())
        }

        fun buildHttpsClient(key: KeyPair? = null, chain: List<X509Certificate>? = null): HttpClient {
            val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
                override fun getAcceptedIssuers() = arrayOf<X509Certificate>()
            })
            val kms = if (key != null && chain != null) {
                val ks = KeyStore.getInstance("PKCS12").apply { load(null, null) }
                ks.setKeyEntry("device", key.private, "pw".toCharArray(), chain.toTypedArray())
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, "pw".toCharArray()) }.keyManagers
            } else null
            val ctx = SSLContext.getInstance("TLS").apply { init(kms, trustAll, null) }
            return HttpClient.newBuilder().sslContext(ctx).connectTimeout(Duration.ofSeconds(5)).build()
        }

        fun enrollCsr(clientId: String, deviceUid: String, key: KeyPair, keyForMint: String = ALICE): List<X509Certificate> {
            val tokenRes = mgmtCall(
                "POST", "/api/v1/enrollment-tokens/generate", key = keyForMint,
                body = """{"clientId":"$clientId","deviceUid":"$deviceUid"}""".toByteArray()
            )
            assertTrue(tokenRes.statusCode() in listOf(200, 201), "mint token failed (${tokenRes.statusCode()}): ${tokenRes.body().decodeToString()}")
            val token = JSON.parseToJsonElement(tokenRes.body().decodeToString()).jsonObject["token"]!!.jsonPrimitive.content

            val tlsClient = buildHttpsClient()
            val csrPem = buildCsrPem(key, clientId)
            val enrollBody = buildJsonObject {
                put("token", token)
                put("deviceUid", deviceUid)
                put("csr", csrPem)
            }.toString()
            val enrollReq = HttpRequest.newBuilder(URI("https://127.0.0.1:$tlsPort/api/v1/client-certs/enroll"))
                .header("Content-Type", "application/json")
                .header("X-PinVault-Features", "csr")
                .POST(HttpRequest.BodyPublishers.ofString(enrollBody))
                .timeout(Duration.ofSeconds(5))
                .build()
            val enrollRes = tlsClient.send(enrollReq, HttpResponse.BodyHandlers.ofString())
            assertEquals(200, enrollRes.statusCode(), "CSR enroll failed: ${enrollRes.body()}")
            val chainPem = JSON.parseToJsonElement(enrollRes.body()).jsonObject["chain"]!!.jsonArray
                .joinToString("\n") { it.jsonPrimitive.content }
            return parsePemChain(chainPem)
        }

        fun registerDeviceRsaKey(
            client: HttpClient,
            port: Int,
            deviceId: String,
            rsaPub: PublicKey,
            algorithm: String = VaultEncryptionService.RSA_OAEP_SHA256
        ): HttpResponse<String> {
            val body = buildJsonObject {
                put("publicKeyPem", toPem(rsaPub))
                put("algorithm", algorithm)
            }.toString()
            val req = HttpRequest.newBuilder(URI("https://127.0.0.1:$port/api/v1/vault/devices/$deviceId/public-key"))
                .header("Content-Type", "application/json")
                .header("X-Device-Id", deviceId)
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .timeout(Duration.ofSeconds(5))
                .build()
            return client.send(req, HttpResponse.BodyHandlers.ofString())
        }

        fun fetchConfig(
            client: HttpClient,
            port: Int,
            deviceId: String? = null,
            hostsQuery: String? = null
        ): HttpResponse<String> {
            val qs = if (hostsQuery != null) "?hosts=$hostsQuery" else ""
            val req = HttpRequest.newBuilder(URI("https://127.0.0.1:$port/api/v1/certificate-config$qs"))
                .header("X-PinVault-Features", "redelivery")
                .apply { if (deviceId != null) header("X-Device-Id", deviceId) }
                .GET()
                .timeout(Duration.ofSeconds(5))
                .build()
            return client.send(req, HttpResponse.BodyHandlers.ofString())
        }

        fun fetchVault(
            client: HttpClient,
            port: Int,
            key: String,
            deviceId: String? = null,
            vaultToken: String? = null
        ): HttpResponse<ByteArray> {
            val req = HttpRequest.newBuilder(URI("https://127.0.0.1:$port/api/v1/vault/$key"))
                .apply { if (deviceId != null) header("X-Device-Id", deviceId) }
                .apply { if (vaultToken != null) header("X-Vault-Token", vaultToken) }
                .GET()
                .timeout(Duration.ofSeconds(5))
                .build()
            return client.send(req, HttpResponse.BodyHandlers.ofByteArray())
        }

        fun attestDevice(
            client: HttpClient,
            port: Int,
            deviceId: String,
            attestKey: KeyPair
        ): HttpResponse<String> {
            val chRes = client.send(
                HttpRequest.newBuilder(URI("https://127.0.0.1:$port/api/v1/attest/challenge")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            )
            assertEquals(200, chRes.statusCode(), chRes.body())
            val nonce = JSON.parseToJsonElement(chRes.body()).jsonObject["nonce"]!!.jsonPrimitive.content
            val reportStr = buildJsonObject {
                put("sdkVersion", "2.11.0")
                put("reportTime", clockNow.get())
                put("app", buildJsonObject {
                    put("packageName", "com.example.cross")
                    put("versionCode", 1)
                    put("versionName", "1.0.0")
                    put("signerSha256", buildJsonArray { add("aa:bb:cc") })
                    put("installer", "com.android.vending")
                    put("debuggable", false)
                })
                put("device", buildJsonObject {
                    put("manufacturer", "Google")
                    put("model", "Pixel 8")
                    put("sdkInt", 35)
                    put("securityPatch", "2026-09-05")
                    put("verifiedBootState", "green")
                    put("keySecurityLevel", "strongbox")
                    put("keyAttested", false)
                })
                put("signals", buildJsonObject {
                    for (flag in listOf("rooted", "emulator", "debugger", "debuggable", "hooking_framework",
                        "app_integrity", "cloner", "unknown_installer", "adb_enabled", "software_key", "key_unattested", "old_patch_level")) {
                        put(flag, buildJsonObject {
                            put("flag", false)
                            put("evidence", buildJsonArray {})
                        })
                    }
                })
            }.toString()
            val canonical = AttestationService.canonical(nonce, deviceId, reportStr)
            val sig = signEcdsaBase64(attestKey.private, canonical.toByteArray())
            val body = buildJsonObject {
                put("v", 1)
                put("nonce", nonce)
                put("deviceId", deviceId)
                put("publicKey", Base64.getEncoder().encodeToString(attestKey.public.encoded))
                put("report", reportStr)
                put("signature", sig)
            }.toString()
            val req = HttpRequest.newBuilder(URI("https://127.0.0.1:$port/api/v1/attest"))
                .header("Content-Type", "application/json")
                .header("X-Device-Id", deviceId)
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .timeout(Duration.ofSeconds(5))
                .build()
            return client.send(req, HttpResponse.BodyHandlers.ofString())
        }

        override fun close() {
            mtlsServer.stop(50, 500)
            tlsServer.stop(50, 500)
            mgmtServer.stop(50, 500)
            dir.deleteRecursively()
        }
    }

    // ── W1 + W2: Signature Cache x ACL x Two-Person Approval x Rollback x 429 ────

    @Test
    fun `W1-W2 signature cache x ACL x two-person approval x rollback x narrowed budget isolation`() {
        CrossHarness(approvalsRequired = 2, cacheEnabled = true, viewSignMax = 6).use { h ->
            // Seed two hosts in default-tls
            h.pins.save(h.tlsScope, PinConfig(
                pins = listOf(
                    HostPin("api.example.com", listOf(fakePin(1), fakePin(2)), version = 1),
                    HostPin("cdn.example.com", listOf(fakePin(3), fakePin(4)), version = 1)
                )
            ))
            val nowIso = Instant.now().toString()
            h.hostAcl.grant(h.tlsScope, "dev-alpha", "api.example.com", nowIso)
            h.hostAcl.grant(h.tlsScope, "dev-beta", "cdn.example.com", nowIso)

            val tlsClient = h.buildHttpsClient()
            val pubKey = SigningKeys.decodePublicKey(h.signing.primary.publicKeyBase64)

            // Initial narrowed fetches for both devices
            val a1 = h.fetchConfig(tlsClient, h.tlsPort, deviceId = "dev-alpha")
            val b1 = h.fetchConfig(tlsClient, h.tlsPort, deviceId = "dev-beta")
            assertEquals(200, a1.statusCode())
            assertEquals(200, b1.statusCode())
            val a1Json = JSON.parseToJsonElement(a1.body()).jsonObject
            val b1Json = JSON.parseToJsonElement(b1.body()).jsonObject
            val a1Payload = JSON.parseToJsonElement(a1Json["payload"]!!.jsonPrimitive.content).jsonObject
            val b1Payload = JSON.parseToJsonElement(b1Json["payload"]!!.jsonPrimitive.content).jsonObject

            assertEquals(listOf("api.example.com"), a1Payload["pins"]!!.jsonArray.map { it.jsonObject["hostname"]!!.jsonPrimitive.content })
            assertEquals(listOf("cdn.example.com"), b1Payload["pins"]!!.jsonArray.map { it.jsonObject["hostname"]!!.jsonPrimitive.content })
            assertTrue(verifyEcdsaBase64(pubKey, a1Json["payload"]!!.jsonPrimitive.content.toByteArray(), a1Json["signature"]!!.jsonPrimitive.content))

            val a1IssuedAt = a1Payload["issuedAt"]!!.jsonPrimitive.long
            val sigsBeforePending = h.signedConfig.stats().signaturesProduced

            // Repeat fetch for dev-alpha hits cache (zero new signatures)
            val a1Repeat = h.fetchConfig(tlsClient, h.tlsPort, deviceId = "dev-alpha")
            assertEquals(a1.body(), a1Repeat.body())
            assertEquals(sigsBeforePending, h.signedConfig.stats().signaturesProduced)

            // Alice proposes rotating api.example.com pins under two-person approval -> 202 pending
            val newApiPins = listOf(fakePin(10), fakePin(11))
            val putBody = """{"pins":[{"hostname":"api.example.com","sha256":["${newApiPins[0]}","${newApiPins[1]}"]},{"hostname":"cdn.example.com","sha256":["${fakePin(3)}","${fakePin(4)}"]}],"forceUpdate":false}"""
            val pendingRes = h.mgmtCall("PUT", "/api/v1/certificate-config", key = ALICE, body = putBody.toByteArray())
            assertEquals(202, pendingRes.statusCode(), pendingRes.body().decodeToString())
            val reqId = JSON.parseToJsonElement(pendingRes.body().decodeToString()).jsonObject["changeRequestId"]!!.jsonPrimitive.long

            // While pending, dev-alpha MUST still get version 1 (unapproved write never leaks)
            val aWhilePending = JSON.parseToJsonElement(h.fetchConfig(tlsClient, h.tlsPort, deviceId = "dev-alpha").body()).jsonObject
            val aWhilePayload = JSON.parseToJsonElement(aWhilePending["payload"]!!.jsonPrimitive.content).jsonObject
            assertEquals(1, aWhilePayload["pins"]!!.jsonArray[0].jsonObject["version"]!!.jsonPrimitive.int)

            // Bob approves -> cache invalidated + prewarmed -> dev-alpha immediately sees v2 with strictly higher issuedAt
            h.clockNow.addAndGet(500)
            val approveRes = h.mgmtCall("POST", "/api/v1/change-requests/$reqId/approve", key = BOB)
            assertEquals(200, approveRes.statusCode(), approveRes.body().decodeToString())

            val a2Json = JSON.parseToJsonElement(h.fetchConfig(tlsClient, h.tlsPort, deviceId = "dev-alpha").body()).jsonObject
            val a2Payload = JSON.parseToJsonElement(a2Json["payload"]!!.jsonPrimitive.content).jsonObject
            assertEquals(2, a2Payload["pins"]!!.jsonArray[0].jsonObject["version"]!!.jsonPrimitive.int)
            val a2IssuedAt = a2Payload["issuedAt"]!!.jsonPrimitive.long
            assertTrue(a2IssuedAt > a1IssuedAt, "approved pin change must advance issuedAt ($a2IssuedAt <= $a1IssuedAt)")
            assertTrue(verifyEcdsaBase64(pubKey, a2Json["payload"]!!.jsonPrimitive.content.toByteArray(), a2Json["signature"]!!.jsonPrimitive.content))

            // dev-beta MUST remain isolated to cdn.example.com
            val b2Res = h.fetchConfig(tlsClient, h.tlsPort, deviceId = "dev-beta")
            assertEquals(200, b2Res.statusCode(), "b2 fetch failed: ${b2Res.body()}")
            val b2Payload = JSON.parseToJsonElement(
                JSON.parseToJsonElement(b2Res.body()).jsonObject["payload"]!!.jsonPrimitive.content
            ).jsonObject
            assertEquals(listOf("cdn.example.com"), b2Payload["pins"]!!.jsonArray.map { it.jsonObject["hostname"]!!.jsonPrimitive.content })

            // Single-host pin rollback via snapshot under two-person approval
            val snaps = h.snapshots.list(h.tlsScope, 10)
            val snapV1 = snaps.last() // oldest snapshot holds v1 pins
            val restoreReq = h.mgmtCall(
                "POST", "/api/v1/pin-snapshots/${snapV1.id}/restore", key = ALICE,
                body = """{"hostname":"api.example.com"}""".toByteArray()
            )
            assertEquals(202, restoreReq.statusCode(), restoreReq.body().decodeToString())
            val restoreId = JSON.parseToJsonElement(restoreReq.body().decodeToString()).jsonObject["changeRequestId"]!!.jsonPrimitive.long
            h.clockNow.addAndGet(500)
            assertEquals(200, h.mgmtCall("POST", "/api/v1/change-requests/$restoreId/approve", key = BOB).statusCode())

            // After rollback: old pins return under NEW version 3 and strictly higher issuedAt (anti-replay & anti-downgrade!)
            val a3Json = JSON.parseToJsonElement(h.fetchConfig(tlsClient, h.tlsPort, deviceId = "dev-alpha").body()).jsonObject
            val a3Payload = JSON.parseToJsonElement(a3Json["payload"]!!.jsonPrimitive.content).jsonObject
            val apiPin3 = a3Payload["pins"]!!.jsonArray[0].jsonObject
            assertEquals(3, apiPin3["version"]!!.jsonPrimitive.int, "rollback must bump version, never downgrade")
            assertEquals(listOf(fakePin(1), fakePin(2)), apiPin3["sha256"]!!.jsonArray.map { it.jsonPrimitive.content })
            assertTrue(a3Payload["issuedAt"]!!.jsonPrimitive.long > a2IssuedAt, "rollback must not serve stale cached issuedAt")

            // Exhaust narrowed-view signing budget with bogus host queries -> 429, yet FULL view and cached dev-alpha still succeed!
            var hit429 = false
            for (i in 1..10) {
                val r = h.fetchConfig(tlsClient, h.tlsPort, hostsQuery = "host-$i.example.com")
                if (r.statusCode() == 429) {
                    hit429 = true
                    break
                }
            }
            assertTrue(hit429, "narrowed view budget should trigger 429 on uncached miss flood")
            assertEquals(200, h.fetchConfig(tlsClient, h.tlsPort).statusCode(), "full view must NEVER be blocked by narrowed 429")
            assertEquals(200, h.fetchConfig(tlsClient, h.tlsPort, deviceId = "dev-alpha").statusCode(), "cached narrowed view must still be served on 429")
        }
    }

    // ── W3: Keyset Rotation / Revocation x M-of-N (2 Signers) x Vault v2 Signatures ──

    @Test
    fun `W3 keyset rotation and revocation with M-of-N signers and vault v2 signatures`() {
        CrossHarness(approvalsRequired = 1, signersCount = 2, cacheEnabled = true, withRecoveryKey = true).use { h ->
            h.pins.save(h.tlsScope, PinConfig(pins = listOf(HostPin("api.example.com", listOf(fakePin(1), fakePin(2)), version = 1))))

            val recKey = h.recoveryKeyPair!!
            val pub1 = h.localSigners[0].publicKeyBase64
            val pub2 = h.localSigners[1].publicKeyBase64

            fun uploadKeySet(version: Int, keys: List<String>, requiredSigs: Int): HttpResponse<ByteArray> {
                val payload = buildJsonObject {
                    put("type", "pinvault-signing-keys")
                    put("version", version)
                    put("requiredSignatures", requiredSigs)
                    put("configApiIds", buildJsonArray { add(h.tlsScope); add(h.mtlsScope) })
                    put("keys", buildJsonArray { keys.forEach { add(it) } })
                }.toString()
                val recSig = signEcdsaBase64(recKey.private, payload.toByteArray())
                val recKeyId = SigningKeys.keyIdOf(Base64.getEncoder().encodeToString(recKey.public.encoded))
                val wire = JSON.encodeToString(
                    SignedKeySetWire.serializer(),
                    SignedKeySetWire(payload, listOf(SignatureEntry(recKeyId, recSig)))
                )
                return h.mgmtCall("PUT", "/api/v1/signing-keyset", key = ALICE, body = wire.toByteArray())
            }

            // Upload keyset v1 trusting both active signers with requiredSignatures=2
            val ks1 = uploadKeySet(1, listOf(pub1, pub2), requiredSigs = 2)
            assertEquals(200, ks1.statusCode(), ks1.body().decodeToString())

            // Upload a public vault file
            val vaultPayload = "multi-signer-vault-content".toByteArray()
            val up = h.mgmtCall(
                "PUT", "/api/v1/config-apis/${h.tlsScope}/vault/cfg?policy=public&encryption=at_rest",
                key = ALICE, body = vaultPayload, contentType = "application/octet-stream"
            )
            assertEquals(200, up.statusCode(), up.body().decodeToString())

            val tlsClient = h.buildHttpsClient()

            // Config carries 2 valid signatures AND signingKeys v1
            val cfgRes = h.fetchConfig(tlsClient, h.tlsPort)
            assertEquals(200, cfgRes.statusCode())
            val cfgJson = JSON.parseToJsonElement(cfgRes.body()).jsonObject
            val sigEntries = cfgJson["signatures"]!!.jsonArray
            assertEquals(2, sigEntries.size, "M-of-N config must carry 2 signatures")
            val payloadBytes = cfgJson["payload"]!!.jsonPrimitive.content.toByteArray()
            assertTrue(verifyEcdsaBase64(SigningKeys.decodePublicKey(pub1), payloadBytes, sigEntries[0].jsonObject["signature"]!!.jsonPrimitive.content))
            assertTrue(verifyEcdsaBase64(SigningKeys.decodePublicKey(pub2), payloadBytes, sigEntries[1].jsonObject["signature"]!!.jsonPrimitive.content))
            val ksWire1 = JSON.parseToJsonElement(cfgJson["signingKeys"]!!.jsonObject["payload"]!!.jsonPrimitive.content).jsonObject
            assertEquals(1, ksWire1["version"]!!.jsonPrimitive.int)

            // Vault file carries BOTH v2 signatures matching canonical string
            val vRes = h.fetchVault(tlsClient, h.tlsPort, "cfg")
            assertEquals(200, vRes.statusCode())
            assertContentEquals(vaultPayload, vRes.body())
            val v2SigsHeader = vRes.headers().firstValue("X-Vault-Signatures-V2").orElse(null)
            assertNotNull(v2SigsHeader, "vault must include X-Vault-Signatures-V2 for M-of-N")
            val v2Entries = v2SigsHeader.split(",").map { it.split(":", limit = 2) }
            assertEquals(2, v2Entries.size, "vault must carry 2 v2 signatures: $v2SigsHeader")
            val canonicalV2 = "pinvault-vault-file:v2:${h.tlsScope}:cfg:1:${sha256Hex(vaultPayload)}".toByteArray()
            assertTrue(verifyEcdsaBase64(SigningKeys.decodePublicKey(pub1), canonicalV2, v2Entries[0][1]))
            assertTrue(verifyEcdsaBase64(SigningKeys.decodePublicKey(pub2), canonicalV2, v2Entries[1][1]))

            // Upload keyset v2 revoking signer #1 (keeping only signer #2, threshold=1)
            val ks2 = uploadKeySet(2, listOf(pub2), requiredSigs = 1)
            assertEquals(200, ks2.statusCode(), ks2.body().decodeToString())

            // Even with CONFIG_SIGNATURE_CACHE=true, devices immediately see keyset v2 attached!
            val cfgRes2 = h.fetchConfig(tlsClient, h.tlsPort)
            val cfgJson2 = JSON.parseToJsonElement(cfgRes2.body()).jsonObject
            val ksWire2 = JSON.parseToJsonElement(cfgJson2["signingKeys"]!!.jsonObject["payload"]!!.jsonPrimitive.content).jsonObject
            assertEquals(2, ksWire2["version"]!!.jsonPrimitive.int, "cached envelope must immediately carry keyset v2")
        }
    }

    // ── W4 + M2 + M3 + L3: Live mTLS Revocation Cascade (Keep-Alive + TLS Vault + Attestation Rebind) ──

    @Test
    fun `W4-M2-M3-L3 live revocation cuts open mTLS keep-alive and TLS vault immediately, forget allows clean re-enroll and attestation rebind`() {
        CrossHarness(approvalsRequired = 1, cacheEnabled = true).use { h ->
            h.pins.save(h.tlsScope, PinConfig(pins = listOf(HostPin("api.example.com", listOf(fakePin(1), fakePin(2)), version = 1))))
            h.pins.save(h.mtlsScope, PinConfig(pins = listOf(HostPin("secure.example.com", listOf(fakePin(5), fakePin(6)), version = 1))))

            // Upload token+E2E vault files on BOTH scopes
            assertEquals(200, h.mgmtCall("PUT", "/api/v1/config-apis/${h.tlsScope}/vault/tls-secret?policy=token&encryption=end_to_end", body = "tls-top-secret".toByteArray(), contentType = "application/octet-stream").statusCode())
            assertEquals(200, h.mgmtCall("PUT", "/api/v1/config-apis/${h.mtlsScope}/vault/mtls-secret?policy=token_mtls&encryption=end_to_end", body = "mtls-top-secret".toByteArray(), contentType = "application/octet-stream").statusCode())

            val devId = "dev-live-1"
            val idKey1 = ecKeyPair()
            val chain1 = h.enrollCsr(clientId = devId, deviceUid = devId, key = idKey1)

            // Reuse ONE HttpClient (keep-alive connection pool!) for mTLS + TLS
            val keepAliveMtls = h.buildHttpsClient(idKey1, chain1)
            val tlsClient = h.buildHttpsClient()

            // Register device RSA key on both scopes & mint vault tokens
            val rsa1 = rsaKeyPair()
            assertEquals(200, h.registerDeviceRsaKey(keepAliveMtls, h.mtlsPort, devId, rsa1.public).statusCode())
            assertEquals(200, h.registerDeviceRsaKey(tlsClient, h.tlsPort, devId, rsa1.public).statusCode())

            val mtlsTok = h.vaultTokenService.generate(h.mtlsScope, "mtls-secret", devId).plaintext
            val tlsTok = h.vaultTokenService.generate(h.tlsScope, "tls-secret", devId).plaintext

            // Establish warm keep-alive connections on mTLS (config + vault + attestation) and TLS (vault)
            assertEquals(200, h.fetchConfig(keepAliveMtls, h.mtlsPort, deviceId = devId).statusCode())
            val mtlsVaultBefore = h.fetchVault(keepAliveMtls, h.mtlsPort, "mtls-secret", devId, mtlsTok)
            assertEquals(200, mtlsVaultBefore.statusCode())
            assertEquals("mtls-top-secret", VaultEncryptionRoundtripTestHelper.decrypt(mtlsVaultBefore.body(), rsa1.private).decodeToString())

            val tlsVaultBefore = h.fetchVault(tlsClient, h.tlsPort, "tls-secret", devId, tlsTok)
            assertEquals(200, tlsVaultBefore.statusCode())
            assertEquals("tls-top-secret", VaultEncryptionRoundtripTestHelper.decrypt(tlsVaultBefore.body(), rsa1.private).decodeToString())

            // Attest over mTLS with key A1 -> gets PinVault-Token
            val attestKey1 = ecKeyPair()
            val att1 = h.attestDevice(keepAliveMtls, h.mtlsPort, devId, attestKey1)
            assertEquals(200, att1.statusCode(), att1.body())
            assertNotNull(JSON.parseToJsonElement(att1.body()).jsonObject["token"]?.jsonPrimitive?.content)

            // Web Admin REVOKES dev-live-1
            val revokeRes = h.mgmtCall("DELETE", "/api/v1/client-certs/$devId", key = ALICE)
            assertEquals(200, revokeRes.statusCode(), revokeRes.body().decodeToString())

            // IMMEDIATELY on the EXISTING keep-alive client: mTLS config, mTLS vault, mTLS attest MUST return 403 reenroll_required
            val cfgAfterRevoke = h.fetchConfig(keepAliveMtls, h.mtlsPort, deviceId = devId)
            assertEquals(403, cfgAfterRevoke.statusCode(), cfgAfterRevoke.body())
            assertTrue(cfgAfterRevoke.body().contains("reenroll_required"), cfgAfterRevoke.body())

            val mtlsVaultAfter = h.fetchVault(keepAliveMtls, h.mtlsPort, "mtls-secret", devId, mtlsTok)
            assertEquals(403, mtlsVaultAfter.statusCode())

            // AND on the TLS port (no mTLS cert presented!), revoked device's vault token & E2E key MUST ALREADY BE GONE!
            val tlsVaultAfter = h.fetchVault(tlsClient, h.tlsPort, "tls-secret", devId, tlsTok)
            assertTrue(tlsVaultAfter.statusCode() in listOf(401, 403, 412), "TLS vault must cut off revoked device; got ${tlsVaultAfter.statusCode()}")

            // Web Admin FORGETS dev-live-1
            val forgetRes = h.mgmtCall("POST", "/api/v1/client-certs/$devId/forget", key = ALICE)
            assertEquals(200, forgetRes.statusCode(), forgetRes.body().decodeToString())

            // Old certificate remains refused by isRetiredKey even after forget!
            assertEquals(403, h.fetchConfig(keepAliveMtls, h.mtlsPort, deviceId = devId).statusCode())

            // Clean rebirth: enroll with NEW EC keypair + new bound token
            val idKey2 = ecKeyPair()
            val chain2 = h.enrollCsr(clientId = devId, deviceUid = devId, key = idKey2)
            val freshMtls = h.buildHttpsClient(idKey2, chain2)

            assertEquals(200, h.fetchConfig(freshMtls, h.mtlsPort, deviceId = devId).statusCode())
            // An unrelated random key MUST still be refused (403 key_mismatch) even over the proven mTLS cert
            val unrelatedKey = ecKeyPair()
            val attUnrelated = h.attestDevice(freshMtls, h.mtlsPort, devId, unrelatedKey)
            assertEquals(403, attUnrelated.statusCode(), "unrelated attestation key must not rebind: ${attUnrelated.body()}")

            // Re-attesting with the NEW client certificate's own key (idKey2) over proven mTLS rebinds automatically!
            val att2 = h.attestDevice(freshMtls, h.mtlsPort, devId, idKey2)
            assertEquals(200, att2.statusCode(), "proven re-enrolled mTLS device must rebind with its cert key: ${att2.body()}")
            assertNotNull(JSON.parseToJsonElement(att2.body()).jsonObject["token"]?.jsonPrimitive?.content)
            assertTrue(h.auditStore.page(50, 0).any { it.action == "attestation_key_rebound" }, "audit log must record attestation_key_rebound")
        }
    }

    // ── L4: Dual-Platform (Android OAEP-SHA1 + iOS OAEP-MGF1-SHA256) Shared Server Isolation ──

    @Test
    fun `L4 Android and iOS devices share same E2E vault and Config API concurrently with distinct OAEP algorithms and independent revocation`() {
        CrossHarness(approvalsRequired = 1, cacheEnabled = true).use { h ->
            h.pins.save(h.mtlsScope, PinConfig(pins = listOf(HostPin("shared.example.com", listOf(fakePin(21), fakePin(22)), version = 1))))
            val secretBytes = "shared-cross-platform-secret-payload".toByteArray()
            assertEquals(200, h.mgmtCall("PUT", "/api/v1/config-apis/${h.mtlsScope}/vault/shared-key?policy=token_mtls&encryption=end_to_end", body = secretBytes, contentType = "application/octet-stream").statusCode())

            val androidEc = ecKeyPair()
            val iosEc = ecKeyPair()
            val androidChain = h.enrollCsr("android-dev", "android-dev", androidEc)
            val iosChain = h.enrollCsr("ios-dev", "ios-dev", iosEc)

            val androidClient = h.buildHttpsClient(androidEc, androidChain)
            val iosClient = h.buildHttpsClient(iosEc, iosChain)

            val androidRsa = rsaKeyPair()
            val iosRsa = rsaKeyPair()
            assertEquals(200, h.registerDeviceRsaKey(androidClient, h.mtlsPort, "android-dev", androidRsa.public, VaultEncryptionService.RSA_OAEP_SHA256).statusCode())
            assertEquals(200, h.registerDeviceRsaKey(iosClient, h.mtlsPort, "ios-dev", iosRsa.public, VaultEncryptionService.RSA_OAEP_SHA256_MGF1_SHA256).statusCode())

            val androidTok = h.vaultTokenService.generate(h.mtlsScope, "shared-key", "android-dev").plaintext
            val iosTok = h.vaultTokenService.generate(h.mtlsScope, "shared-key", "ios-dev").plaintext

            // Concurrent downloads from Android and iOS
            val pool = Executors.newFixedThreadPool(2)
            try {
                val fAndroid = pool.submit<HttpResponse<ByteArray>> { h.fetchVault(androidClient, h.mtlsPort, "shared-key", "android-dev", androidTok) }
                val fIos = pool.submit<HttpResponse<ByteArray>> { h.fetchVault(iosClient, h.mtlsPort, "shared-key", "ios-dev", iosTok) }
                val rAndroid = fAndroid.get(5, TimeUnit.SECONDS)
                val rIos = fIos.get(5, TimeUnit.SECONDS)

                assertEquals(200, rAndroid.statusCode())
                assertEquals(200, rIos.statusCode())

                val decAndroid = VaultEncryptionRoundtripTestHelper.decrypt(rAndroid.body(), androidRsa.private, VaultEncryptionService.RSA_OAEP_SHA256)
                val decIos = VaultEncryptionRoundtripTestHelper.decrypt(rIos.body(), iosRsa.private, VaultEncryptionService.RSA_OAEP_SHA256_MGF1_SHA256)
                assertContentEquals(secretBytes, decAndroid)
                assertContentEquals(secretBytes, decIos)

                // Cross-check: iOS ciphertext MUST NOT decrypt with Android MGF1-SHA1 spec
                assertFails { VaultEncryptionRoundtripTestHelper.decrypt(rIos.body(), iosRsa.private, VaultEncryptionService.RSA_OAEP_SHA256) }
            } finally {
                pool.shutdownNow()
            }

            // Revoke ONLY android-dev -> iOS device MUST continue working unaffected!
            assertEquals(200, h.mgmtCall("DELETE", "/api/v1/client-certs/android-dev", key = ALICE).statusCode())
            assertEquals(403, h.fetchVault(androidClient, h.mtlsPort, "shared-key", "android-dev", androidTok).statusCode())
            val iosAfter = h.fetchVault(iosClient, h.mtlsPort, "shared-key", "ios-dev", iosTok)
            assertEquals(200, iosAfter.statusCode(), "revoking android-dev must never affect ios-dev")
            assertContentEquals(secretBytes, VaultEncryptionRoundtripTestHelper.decrypt(iosAfter.body(), iosRsa.private, VaultEncryptionService.RSA_OAEP_SHA256_MGF1_SHA256))
        }
    }

    // ── M1: Multi-Device CoalescedRestart Concurrency Invariant ────────────────

    @Test
    fun `M1 CoalescedRestart under 12 concurrent multi-device bursts never overlaps and always covers final state`() {
        val active = AtomicInteger(0)
        val maxConcurrent = AtomicInteger(0)
        val totalRuns = AtomicInteger(0)
        val latestAppliedRevision = AtomicInteger(0)
        val publishedRevision = AtomicInteger(0)

        val coalesced = CoalescedRestart(minIntervalMs = 40L) {
            val nowActive = active.incrementAndGet()
            maxConcurrent.accumulateAndGet(nowActive, ::maxOf)
            try {
                val rev = publishedRevision.get()
                Thread.sleep(15)
                latestAppliedRevision.set(rev)
                totalRuns.incrementAndGet()
            } finally {
                active.decrementAndGet()
            }
        }

        val pool = Executors.newFixedThreadPool(6)
        val startGate = CountDownLatch(1)
        val doneGate = CountDownLatch(12)
        try {
            repeat(12) { i ->
                pool.submit {
                    startGate.await()
                    publishedRevision.accumulateAndGet(i + 1, ::maxOf)
                    coalesced.request("device-$i")
                    doneGate.countDown()
                }
            }
            startGate.countDown()
            assertTrue(doneGate.await(5, TimeUnit.SECONDS))
            // Wait for any deferred coalesced restart to flush
            Thread.sleep(200)
        } finally {
            pool.shutdownNow()
        }

        assertEquals(1, maxConcurrent.get(), "mTLS listeners must NEVER be restarted concurrently")
        assertTrue(totalRuns.get() in 1..4, "12 rapid requests must be coalesced into few restarts; got ${totalRuns.get()}")
        assertEquals(12, latestAppliedRevision.get(), "final truststore revision MUST be covered by the coalesced restart")
    }

    // ── Stateful Property / Sequence Test: 120 Randomized Web <-> Mobile Steps ──

    @Test
    fun `stateful property test - 120 seeded randomized Web-Mobile operations preserve all 4 hard invariants across 3 devices`() {
        CrossHarness(approvalsRequired = 1, cacheEnabled = true).use { h ->
            val rng = Random(20261119L)
            val allHosts = listOf("api.example.com", "cdn.example.com", "pay.example.com")
            var pinSeed = 100
            fun nextHostPins(hostname: String, version: Int = 1) =
                HostPin(hostname, listOf(fakePin(pinSeed++), fakePin(pinSeed++)), version = version)

            h.pins.save(h.mtlsScope, PinConfig(pins = allHosts.map { nextHostPins(it) }))
            assertEquals(200, h.mgmtCall(
                "PUT", "/api/v1/config-apis/${h.mtlsScope}/vault/doc?policy=public&encryption=at_rest",
                body = "v1-doc".toByteArray(), contentType = "application/octet-stream"
            ).statusCode())

            data class SimDevice(
                val id: String,
                var ecKey: KeyPair,
                var chain: List<X509Certificate>,
                var client: HttpClient,
                var revoked: Boolean = false,
                val allowedHosts: MutableSet<String> = allHosts.toMutableSet(),
                var vaultToken: String? = null,
                val seenHostVersions: MutableMap<String, Int> = mutableMapOf(),
                var seenIssuedAt: Long = 0L,
                var seenVaultVersion: Int = 0
            )

            val nowIso = Instant.now().toString()
            val devices = (0..2).map { idx ->
                val id = "sim-dev-$idx"
                val key = ecKeyPair()
                val chain = h.enrollCsr(id, id, key)
                allHosts.forEach { host -> h.hostAcl.grant(h.mtlsScope, id, host, nowIso) }
                SimDevice(id, key, chain, h.buildHttpsClient(key, chain))
            }

            var currentVaultPolicy = "public"
            var currentVaultBody = "v1-doc"
            val pubKey = SigningKeys.decodePublicKey(h.signing.primary.publicKeyBase64)

            fun verifyAllInvariants(step: Int, opName: String) {
                val truthConfig = h.pins.load(h.mtlsScope)
                val truthForce = truthConfig.hasAnyForceUpdate()
                val truthPinMap = truthConfig.pins.associateBy { it.hostname }

                for (d in devices) {
                    val cfgRes = h.fetchConfig(d.client, h.mtlsPort, deviceId = d.id)
                    if (d.revoked) {
                        // Invariant 1 (Fail-Closed / Revocation)
                        assertEquals(403, cfgRes.statusCode(), "step $step ($opName): revoked ${d.id} must get 403")
                        assertTrue(cfgRes.body().contains("reenroll_required"))
                        val vRes = h.fetchVault(d.client, h.mtlsPort, "doc", d.id, d.vaultToken)
                        assertEquals(403, vRes.statusCode(), "step $step ($opName): revoked ${d.id} must not read vault")
                        continue
                    }

                    // Invariant 4 (Convergence / No Lockout)
                    assertEquals(200, cfgRes.statusCode(), "step $step ($opName): active ${d.id} got ${cfgRes.statusCode()}: ${cfgRes.body()}")
                    val env = JSON.parseToJsonElement(cfgRes.body()).jsonObject
                    val payloadStr = env["payload"]!!.jsonPrimitive.content
                    val sig = env["signature"]!!.jsonPrimitive.content

                    // Invariant 3 (Cryptographic & View Integrity)
                    assertTrue(verifyEcdsaBase64(pubKey, payloadStr.toByteArray(), sig), "step $step ($opName): invalid ECDSA signature")
                    val payload = JSON.parseToJsonElement(payloadStr).jsonObject
                    assertEquals(h.mtlsScope, payload["configApiId"]!!.jsonPrimitive.content)
                    assertEquals(d.id, payload["view"]!!.jsonObject["deviceId"]!!.jsonPrimitive.content)
                    assertEquals(truthForce, payload["forceUpdate"]!!.jsonPrimitive.boolean, "step $step ($opName): forceUpdate drift")

                    // Invariant 2 (Monotonicity: issuedAt & per-host version NEVER decrease)
                    val issuedAt = payload["issuedAt"]!!.jsonPrimitive.long
                    assertTrue(issuedAt >= d.seenIssuedAt, "step $step ($opName): issuedAt went backwards for ${d.id}: $issuedAt < ${d.seenIssuedAt}")
                    d.seenIssuedAt = issuedAt

                    val receivedPins = payload["pins"]!!.jsonArray.map { it.jsonObject }
                    val receivedHosts = receivedPins.map { it["hostname"]!!.jsonPrimitive.content }.toSet()
                    val expectedHosts = d.allowedHosts.intersect(truthPinMap.keys)
                    assertEquals(expectedHosts, receivedHosts, "step $step ($opName): ACL leakage or drift for ${d.id}")

                    for (hp in receivedPins) {
                        val host = hp["hostname"]!!.jsonPrimitive.content
                        val ver = hp["version"]!!.jsonPrimitive.int
                        val prev = d.seenHostVersions[host] ?: 0
                        assertTrue(ver >= prev, "step $step ($opName): host $host version regressed for ${d.id}: $ver < $prev")
                        assertEquals(truthPinMap[host]!!.version, ver, "step $step ($opName): version not converged for $host")
                        assertEquals(truthPinMap[host]!!.sha256, hp["sha256"]!!.jsonArray.map { it.jsonPrimitive.content })
                        d.seenHostVersions[host] = ver
                    }

                    // Vault invariant check
                    val vRes = h.fetchVault(d.client, h.mtlsPort, "doc", d.id, d.vaultToken)
                    if (!h.mtlsVaultEnabled) {
                        assertEquals(403, vRes.statusCode(), "step $step ($opName): disabled vault must return 403")
                    } else if (currentVaultPolicy == "public" || d.vaultToken != null) {
                        assertEquals(200, vRes.statusCode(), "step $step ($opName): vault fetch failed for ${d.id}: ${vRes.statusCode()}")
                        assertEquals(currentVaultBody, vRes.body().decodeToString())
                        val vVer = vRes.headers().firstValue("X-Vault-Version").orElse("0").toInt()
                        assertTrue(vVer >= d.seenVaultVersion, "step $step ($opName): vault version regressed: $vVer < ${d.seenVaultVersion}")
                        d.seenVaultVersion = vVer
                    } else {
                        assertEquals(401, vRes.statusCode(), "step $step ($opName): token vault without token must return 401")
                    }
                }
            }

            // Execute 120 randomized Web <-> Mobile mutations and assert all invariants after EVERY step
            for (step in 1..120) {
                h.clockNow.addAndGet(100)
                val op = rng.nextInt(9)
                val opName = when (op) {
                    0 -> { // Rotate pins of one host
                        val target = allHosts[rng.nextInt(allHosts.size)]
                        val cur = h.pins.load(h.mtlsScope)
                        val updated = cur.copy(pins = cur.pins.map {
                            if (it.hostname == target) it.copy(sha256 = listOf(fakePin(pinSeed++), fakePin(pinSeed++))) else it
                        })
                        val body = JSON.encodeToString(PinConfig.serializer(), updated)
                        assertEquals(200, h.mgmtCall("PUT", "/api/v1/certificate-config?configApiId=${h.mtlsScope}", body = body.toByteArray()).statusCode())
                        "rotatePin($target)"
                    }
                    1 -> { // Rollback one host from snapshots
                        val snaps = h.snapshots.list(h.mtlsScope, 20)
                        if (snaps.size >= 2) {
                            val chosen = snaps[rng.nextInt(snaps.size)]
                            val target = allHosts[rng.nextInt(allHosts.size)]
                            val r = h.mgmtCall("POST", "/api/v1/pin-snapshots/${chosen.id}/restore", body = """{"hostname":"$target"}""".toByteArray())
                            assertTrue(r.statusCode() in listOf(200, 404), "restore got ${r.statusCode()}: ${r.body().decodeToString()}")
                            "rollbackPin(${chosen.id},$target)"
                        } else "rollbackPin(skip)"
                    }
                    2 -> { // Toggle global forceUpdate
                        val cur = h.pins.load(h.mtlsScope)
                        val nextForce = !cur.forceUpdate
                        val body = JSON.encodeToString(PinConfig.serializer(), cur.copy(forceUpdate = nextForce))
                        assertEquals(200, h.mgmtCall("PUT", "/api/v1/certificate-config?configApiId=${h.mtlsScope}", body = body.toByteArray()).statusCode())
                        "toggleForce($nextForce)"
                    }
                    3 -> { // Mutate ACL for a random device (always keep ≥ 1 host)
                        val d = devices[rng.nextInt(devices.size)]
                        val target = allHosts[rng.nextInt(allHosts.size)]
                        if (target in d.allowedHosts && d.allowedHosts.size > 1) {
                            h.hostAcl.revoke(h.mtlsScope, d.id, target)
                            d.allowedHosts.remove(target)
                            h.signedConfig.invalidate()
                            "aclRevoke(${d.id},$target)"
                        } else {
                            h.hostAcl.grant(h.mtlsScope, d.id, target, Instant.now().toString())
                            d.allowedHosts.add(target)
                            h.signedConfig.invalidate()
                            "aclGrant(${d.id},$target)"
                        }
                    }
                    4 -> { // Upload new vault version
                        currentVaultBody = "doc-step-$step"
                        val r = h.mgmtCall(
                            "PUT", "/api/v1/config-apis/${h.mtlsScope}/vault/doc?policy=$currentVaultPolicy&encryption=at_rest",
                            body = currentVaultBody.toByteArray(), contentType = "application/octet-stream"
                        )
                        assertEquals(200, r.statusCode(), r.body().decodeToString())
                        "uploadVault($step)"
                    }
                    5 -> { // Flip vault policy public <-> token
                        currentVaultPolicy = if (currentVaultPolicy == "public") "token" else "public"
                        val r = h.mgmtCall(
                            "PUT", "/api/v1/config-apis/${h.mtlsScope}/vault/doc/policy",
                            body = """{"access_policy":"$currentVaultPolicy","encryption":"at_rest"}""".toByteArray()
                        )
                        assertEquals(200, r.statusCode(), r.body().decodeToString())
                        "vaultPolicy($currentVaultPolicy)"
                    }
                    6 -> { // Mint vault token for an active device
                        val d = devices[rng.nextInt(devices.size)]
                        if (!d.revoked) {
                            d.vaultToken = h.vaultTokenService.generate(h.mtlsScope, "doc", d.id).plaintext
                            "mintVaultToken(${d.id})"
                        } else "mintVaultToken(skip)"
                    }
                    7 -> { // Toggle vault_enabled switch
                        h.mtlsVaultEnabled = !h.mtlsVaultEnabled
                        "toggleVaultEnabled(${h.mtlsVaultEnabled})"
                    }
                    else -> { // Revoke an active device OR forget+re-enroll a revoked device
                        val d = devices[rng.nextInt(devices.size)]
                        if (!d.revoked) {
                            assertEquals(200, h.mgmtCall("DELETE", "/api/v1/client-certs/${d.id}").statusCode())
                            d.revoked = true
                            d.vaultToken = null
                            "revoke(${d.id})"
                        } else {
                            assertEquals(200, h.mgmtCall("POST", "/api/v1/client-certs/${d.id}/forget").statusCode())
                            val newKey = ecKeyPair()
                            val newChain = h.enrollCsr(d.id, d.id, newKey)
                            d.ecKey = newKey
                            d.chain = newChain
                            d.client = h.buildHttpsClient(newKey, newChain)
                            d.revoked = false
                            "forgetAndReenroll(${d.id})"
                        }
                    }
                }
                verifyAllInvariants(step, opName)
            }
        }
    }
}
