package com.example.pinvault.server

import com.example.pinvault.server.service.CertificateService
import com.example.pinvault.server.service.EgressFilter
import com.example.pinvault.server.service.ServerCertKey
import com.example.pinvault.server.service.ServerKeyOptions
import com.example.pinvault.server.service.ServerKeyStores
import com.example.pinvault.server.service.signing.SigningCurve
import io.ktor.server.application.*
import io.ktor.server.engine.*
import io.ktor.server.netty.*
import io.ktor.server.response.*
import io.ktor.server.routing.*
import kotlinx.coroutines.runBlocking
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import java.io.File
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The kind of key the server GENERATES for itself (`CLIENT_CA_CURVE`,
 * `SERVER_CA_CURVE`, `SERVER_CERT_KEY`): applied when a key is made, never to
 * one that exists, with the certificate signature following the key that
 * signs. Nothing changes for a server that sets none of them.
 */
class ServerKeyOptionsTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-key-options-").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun service(options: ServerKeyOptions = ServerKeyOptions(), certs: File = File(dir, "certs")) =
        CertificateService(certs.also { it.mkdirs() }, egress = EgressFilter(allowPrivate = true), keyOptions = options)

    private fun ec(curve: String): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun rsa(bits: Int): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()

    private fun csr(key: KeyPair): ByteArray =
        JcaPKCS10CertificationRequestBuilder(X500Name("CN=x"), key.public)
            .build(JcaContentSignerBuilder("SHA256withECDSA").build(key.private)).encoded

    private fun keystoreOf(file: File): KeyStore = ServerKeyStores.load(file, CertificateService.KEYSTORE_PASSWORD.toCharArray())

    private fun primaryOf(service: CertificateService, id: String, certs: File = File(dir, "certs")): X509Certificate {
        assertEquals(service.primaryKeyKind(id), CertificateService.keyKind(keystoreOf(File(certs, "$id.jks")).getCertificate("server").publicKey))
        return keystoreOf(File(certs, "$id.jks")).getCertificate("server") as X509Certificate
    }

    // ── The signature follows the signing key ───────────────────────────

    @Test
    fun `a certificate is signed with the digest that goes with the signing key`() {
        assertEquals("SHA256withECDSA", CertificateService.signatureAlgorithm(ec("secp256r1").private))
        assertEquals("SHA384withECDSA", CertificateService.signatureAlgorithm(ec("secp384r1").private))
        assertEquals("SHA512withECDSA", CertificateService.signatureAlgorithm(ec("secp521r1").private))
        assertEquals("SHA256withRSA", CertificateService.signatureAlgorithm(rsa(2048).private))
        assertEquals("SHA384withRSA", CertificateService.signatureAlgorithm(rsa(3072).private))
        // The public half answers the same: the rule is about the key, not which half is at hand.
        assertEquals("SHA384withECDSA", CertificateService.signatureAlgorithm(ec("secp384r1").public))

        val ed = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
        val refused = assertFailsWith<IllegalArgumentException> { CertificateService.signatureAlgorithm(ed.private) }
        assertTrue(refused.message!!.contains("not one this server signs certificates with"), refused.message)
    }

    @Test
    fun `a key is named by its kind`() {
        assertEquals("RSA 2048", CertificateService.keyKind(rsa(2048).public))
        assertEquals("RSA 3072", CertificateService.keyKind(rsa(3072).public))
        assertEquals("EC P-256", CertificateService.keyKind(ec("secp256r1").public))
        assertEquals("EC P-384", CertificateService.keyKind(ec("secp384r1").public))
        assertEquals("EC P-521", CertificateService.keyKind(ec("secp521r1").public))
    }

    // ── The settings ────────────────────────────────────────────────────

    @Test
    fun `no setting means the keys the server has always made`() {
        assertEquals(ServerKeyOptions(SigningCurve.P256, SigningCurve.P256, ServerCertKey.RSA_2048), ServerKeyOptions.fromEnv(emptyMap()))
        val set = ServerKeyOptions.fromEnv(mapOf("CLIENT_CA_CURVE" to "p-384", "SERVER_CA_CURVE" to " P-384 ", "SERVER_CERT_KEY" to "RSA-3072"))
        assertEquals(ServerKeyOptions(SigningCurve.P384, SigningCurve.P384, ServerCertKey.RSA_3072), set)
    }

    @Test
    fun `a value that is none of the choices does not read`() {
        for ((name, value) in listOf(
            "CLIENT_CA_CURVE" to "P-521", "SERVER_CA_CURVE" to "secp384r1",
            // No EC key for a TLS certificate: Android 7.0 offers only P-256 in a handshake.
            "SERVER_CERT_KEY" to "ec-p384", "SERVER_CERT_KEY" to "rsa-4096", "SERVER_CERT_KEY" to "3072",
        )) {
            val error = assertFailsWith<IllegalArgumentException>("$name=$value") { ServerKeyOptions.fromEnv(mapOf(name to value)) }
            assertTrue(error.message!!.startsWith(name), error.message)
        }
    }

    // ── The client CA ───────────────────────────────────────────────────

    @Test
    fun `a P-384 client CA signs device certificates with SHA-384`() {
        val certs = service(ServerKeyOptions(clientCaCurve = SigningCurve.P384))
        val ca = certs.ensureClientCa()
        assertEquals("EC P-384", CertificateService.keyKind(ca.publicKey))
        assertEquals("SHA384withECDSA", ca.sigAlgName)

        val device = ec("secp256r1")
        val issued = certs.issueClientCertificate("tablet-1", certs.parseCsr(csr(device)), Duration.ofDays(1))
        assertEquals("SHA384withECDSA", issued.leaf.sigAlgName)
        issued.leaf.verify(ca.publicKey)
        assertContentEquals(device.public.encoded, issued.leaf.publicKey.encoded, "the device's own key, whatever curve the CA is on")

        // Default: nothing has changed.
        val plain = service(certs = File(dir, "plain"))
        val plainCa = plain.ensureClientCa()
        assertEquals("EC P-256", CertificateService.keyKind(plainCa.publicKey))
        assertEquals("SHA256withECDSA", plain.issueClientCertificate("t", plain.parseCsr(csr(device)), Duration.ofDays(1)).leaf.sigAlgName)
    }

    @Test
    fun `a client CA that exists is never replaced because of the setting`() {
        val first = service().ensureClientCa()
        val again = service(ServerKeyOptions(clientCaCurve = SigningCurve.P384)).ensureClientCa()
        assertContentEquals(first.encoded, again.encoded)
        assertEquals("EC P-256", CertificateService.keyKind(again.publicKey))
    }

    @Test
    fun `a CA file put in place by hand becomes the one the listeners trust`() {
        // The new CA is made ahead of time elsewhere, so that its pin can go into an app release first.
        val prepared = service(ServerKeyOptions(clientCaCurve = SigningCurve.P384), certs = File(dir, "prepared"))
        val newCa = prepared.ensureClientCa()

        val certs = service()
        val oldCa = certs.ensureClientCa()
        assertContentEquals(oldCa.encoded, certs.getTrustStore()!!.getCertificate(CertificateService.CLIENT_CA_ALIAS).encoded)

        // Switch day: the prepared file replaces the old one; no regeneration is asked for.
        prepared.clientCaFile().copyTo(certs.clientCaFile(), overwrite = true)
        val restarted = service()
        assertContentEquals(newCa.encoded, restarted.ensureClientCa().encoded)
        assertContentEquals(newCa.encoded, restarted.getTrustStore()!!.getCertificate(CertificateService.CLIENT_CA_ALIAS).encoded)
        val issued = restarted.issueClientCertificate("tablet-1", restarted.parseCsr(csr(ec("secp256r1"))), Duration.ofDays(1))
        issued.leaf.verify(newCa.publicKey)
    }

    @Test
    fun `no CA is made while the server runs`() {
        val certs = service()
        certs.ensureClientCa()
        certs.ensureServerCa()
        certs.sealCas()
        // Still there: nothing to make, everything works.
        certs.issueClientCertificate("ok", certs.parseCsr(csr(ec("secp256r1"))), Duration.ofDays(1))

        // The file goes missing under a running server (a volume, an operator's mistake).
        assertTrue(certs.clientCaFile().delete())
        val error = assertFailsWith<IllegalStateException> {
            certs.issueClientCertificate("late", certs.parseCsr(csr(ec("secp256r1"))), Duration.ofDays(1))
        }
        assertTrue(error.message!!.contains("ALLOW_KEY_REGENERATION=client-ca"), error.message)
        assertFalse(certs.clientCaFile().exists(), "an enrollment request must not make a new CA")
        assertFailsWith<IllegalStateException> { certs.clientCaCertificate() }

        assertTrue(certs.serverCaFile().delete())
        assertFailsWith<IllegalStateException> { certs.ensureRecoveryCertificate() }
        assertFalse(certs.serverCaFile().exists())
    }

    @Test
    fun `a CA file that holds no CA is left alone and stops what needs it`() {
        val certs = service()
        // A keystore of the right name and password with some other entry in it.
        val other = ServerKeyStores.empty()
        other.setCertificateEntry("something-else", service(certs = File(dir, "other")).ensureClientCa())
        ServerKeyStores.writeAtomically(certs.clientCaFile(), other, CertificateService.KEYSTORE_PASSWORD.toCharArray())
        val before = certs.clientCaFile().readBytes()

        val error = assertFailsWith<IllegalStateException> { certs.ensureClientCa() }
        assertTrue(error.message!!.contains("holds no CA"), error.message)
        assertContentEquals(before, certs.clientCaFile().readBytes(), "not overwritten")
    }

    // ── The server CA and the recovery door ─────────────────────────────

    @Test
    fun `a P-384 server CA signs a P-256 recovery leaf with SHA-384`() {
        val certs = service(ServerKeyOptions(serverCaCurve = SigningCurve.P384))
        val ca = certs.ensureServerCa()
        assertEquals("EC P-384", CertificateService.keyKind(ca.certificate.publicKey))
        assertEquals("EC P-384", CertificateService.keyKind(keystoreOf(certs.serverCaBackupFile()).getCertificate("server-ca").publicKey))
        assertEquals(2, ca.pins.distinct().size)

        val door = certs.ensureRecoveryCertificate()
        // Android 7.0 offers only P-256 in a TLS handshake: the leaf it must accept stays there.
        assertEquals("EC P-256", CertificateService.keyKind(door.leaf.publicKey))
        assertEquals("SHA384withECDSA", door.leaf.sigAlgName)
        door.leaf.verify(ca.certificate.publicKey)
    }

    @Test
    fun `a server CA made next to an existing one takes that one's curve`() {
        val first = service()
        first.ensureServerCa()
        assertTrue(first.serverCaBackupFile().delete())

        // The setting changed in between; the backup made now must not be of another kind than the active CA.
        val later = service(ServerKeyOptions(serverCaCurve = SigningCurve.P384))
        later.ensureServerCa()
        assertEquals("EC P-256", CertificateService.keyKind(keystoreOf(later.serverCaFile()).getCertificate("server-ca").publicKey))
        assertEquals("EC P-256", CertificateService.keyKind(keystoreOf(later.serverCaBackupFile()).getCertificate("server-ca").publicKey))
    }

    // ── The server's own TLS keys ───────────────────────────────────────

    @Test
    fun `SERVER_CERT_KEY decides the keys of a generated certificate and its backup`() {
        val certs = service(ServerKeyOptions(serverCertKey = ServerCertKey.RSA_3072))
        val plan = certs.planGenerated("localhost")
        assertEquals("RSA 3072", plan.keyKind)
        assertEquals("RSA 3072", plan.backupKeyKind)
        certs.generateCertificate("api", "localhost")
        val cert = primaryOf(certs, "api")
        assertEquals(3072, (cert.publicKey as RSAPublicKey).modulus.bitLength())
        assertEquals("SHA384withRSA", cert.sigAlgName)
        assertEquals("RSA 3072", certs.backupKeyKind("api"))

        val plain = service(certs = File(dir, "plain"))
        plain.generateCertificate("api", "localhost")
        val plainCert = primaryOf(plain, "api", File(dir, "plain"))
        assertEquals(2048, (plainCert.publicKey as RSAPublicKey).modulus.bitLength())
        assertEquals("SHA256withRSA", plainCert.sigAlgName)
        assertNull(plain.primaryKeyKind("no-such-id"))
    }

    @Test
    fun `two rotations move a certificate onto the new kind without touching a key that exists`() {
        // An installation as it is today.
        service().generateCertificate("api", "localhost")
        val oldBackupPin = service().backupPin("api")

        // The setting changes. Nothing happens until someone rotates.
        val certs = service(ServerKeyOptions(serverCertKey = ServerCertKey.RSA_3072))
        assertEquals("RSA 2048", certs.primaryKeyKind("api"))
        assertEquals("RSA 2048", certs.backupKeyKind("api"))

        // Rotation 1: the stored backup (2048) takes over; the NEW backup is 3072.
        val first = certs.planRotation("api", "localhost")
        assertEquals(oldBackupPin, first.pins.first(), "the key apps already pin as the backup")
        assertEquals("RSA 2048", first.keyKind)
        assertEquals("RSA 3072", first.backupKeyKind)
        certs.install("api", first)
        assertEquals("RSA 2048", certs.primaryKeyKind("api"))
        assertEquals("RSA 3072", certs.backupKeyKind("api"))

        // Rotation 2 (after the apps carry the new backup's pin): the 3072 key serves.
        val second = certs.planRotation("api", "localhost")
        assertEquals(first.pins[1], second.pins.first())
        certs.install("api", second)
        assertEquals("RSA 3072", certs.primaryKeyKind("api"))
        assertEquals("SHA384withRSA", primaryOf(certs, "api").sigAlgName)
    }

    @Test
    fun `renewing keeps the key and signs by its kind`() {
        val certs = service(ServerKeyOptions(serverCertKey = ServerCertKey.RSA_3072))
        val made = certs.generateCertificate("api", "localhost")
        val before = primaryOf(certs, "api")
        certs.install("api", certs.planRenewal("api", "localhost", made.sha256Pins))
        val after = primaryOf(certs, "api")
        assertContentEquals(before.publicKey.encoded, after.publicKey.encoded)
        assertEquals("SHA384withRSA", after.sigAlgName)
    }

    // ── On the wire ─────────────────────────────────────────────────────

    @Test
    fun `an RSA 3072 listener and a P-384 client CA complete an mTLS handshake`() {
        val certs = service(ServerKeyOptions(clientCaCurve = SigningCurve.P384, serverCertKey = ServerCertKey.RSA_3072))
        certs.ensureClientCa()
        val keystore = keystoreOf(File(certs.generateCertificate("sock", "localhost").keystorePath))
        val server = embeddedServer(Netty, applicationEnvironment {}, configure = {
            sslConnector(
                keyStore = keystore, keyAlias = "server",
                keyStorePassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() },
                privateKeyPassword = { CertificateService.KEYSTORE_PASSWORD.toCharArray() }
            ) {
                // Port 0: the system picks one that is free now (picking first and binding later races).
                port = 0
                host = "127.0.0.1"
                trustStore = certs.getTrustStore()
            }
        }) {
            routing { get("/health") { call.respondText("ok") } }
        }.also { it.start(wait = false) }
        try {
            val port = runBlocking { server.engine.resolvedConnectors().first().port }
            val device = ec("secp256r1")
            val issued = certs.issueClientCertificate("sock-dev", certs.parseCsr(csr(device)), Duration.ofDays(1))
            assertEquals("EC P-384", CertificateService.keyKind((issued.issuer.publicKey as ECPublicKey)))

            fun client(withIdentity: Boolean): HttpClient {
                val trustAll = arrayOf<TrustManager>(object : X509TrustManager {
                    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
                    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
                        assertEquals("RSA 3072", CertificateService.keyKind(chain[0].publicKey))
                    }
                    override fun getAcceptedIssuers() = arrayOf<X509Certificate>()
                })
                val keyManagers = if (withIdentity) {
                    val ks = KeyStore.getInstance("PKCS12").apply { load(null, null) }
                    ks.setKeyEntry("device", device.private, "pw".toCharArray(), arrayOf(issued.leaf, issued.issuer))
                    KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, "pw".toCharArray()) }.keyManagers
                } else null
                val ctx = SSLContext.getInstance("TLS").apply { init(keyManagers, trustAll, null) }
                return HttpClient.newBuilder().sslContext(ctx).connectTimeout(Duration.ofSeconds(5)).build()
            }
            fun health(client: HttpClient) = client.send(
                HttpRequest.newBuilder(URI("https://127.0.0.1:$port/health")).timeout(Duration.ofSeconds(5)).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            ).statusCode()

            assertEquals(200, health(client(withIdentity = true)))
            // Without a certificate the handshake does not complete: the listener still asks for one.
            assertFailsWith<java.io.IOException> { health(client(withIdentity = false)) }
        } finally {
            server.stop(100, 500)
        }
    }
}
