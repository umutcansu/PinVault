package com.example.pinvault.server

import com.example.pinvault.server.service.CertificateService
import java.io.File
import java.security.KeyPairGenerator
import java.security.spec.ECGenParameterSpec
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

/**
 * Review 2026-12-10: the client CA in use is the one the server started with;
 * key kinds are read by OID; the server never signs over a short RSA key.
 */
class CertificateReviewTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-cert-review-").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    @Test
    fun `a client CA put in place while the server runs is not used before the next start`() {
        val certs = File(dir, "certs")
        val service = CertificateService(certs)
        service.ensureClientCa()
        service.sealCas()
        // Works with the CA it started with.
        service.generateClientCertificate("device-a", "pw-0123456789")

        // A prepared CA copied over the file under the running server (the rotation runbook's step 3, done live).
        val other = File(dir, "other")
        CertificateService(other).ensureClientCa()
        File(other, "client-ca.jks").copyTo(File(certs, "client-ca.jks"), overwrite = true)

        val e = assertFailsWith<IllegalStateException> { service.generateClientCertificate("device-b", "pw-0123456789") }
        assertTrue(e.message!!.contains("next start"), e.message)

        // A new start takes the file as it is.
        val restarted = CertificateService(certs)
        restarted.ensureClientCa()
        restarted.sealCas()
        restarted.generateClientCertificate("device-c", "pw-0123456789")
    }

    @Test
    fun `another 256-bit curve never reads as P-256`() {
        val brainpool = KeyPairGenerator.getInstance("EC", org.bouncycastle.jce.provider.BouncyCastleProvider())
            .apply { initialize(ECGenParameterSpec("brainpoolP256r1")) }.generateKeyPair()
        val label = CertificateService.keyKind(brainpool.public)
        assertTrue(label != "EC P-256", label)
        assertEquals("EC P-256", CertificateService.keyKind(
            KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair().public
        ))
        assertFailsWith<IllegalArgumentException> { CertificateService.signatureAlgorithm(brainpool.private) }
    }

    @Test
    fun `the server never signs over an RSA key shorter than 2048 bits`() {
        val short = KeyPairGenerator.getInstance("RSA").apply { initialize(1024) }.generateKeyPair()
        val e = assertFailsWith<IllegalArgumentException> { CertificateService.signatureAlgorithm(short.private) }
        assertTrue(e.message!!.contains("2048"), e.message)
        val ok = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        assertEquals("SHA256withRSA", CertificateService.signatureAlgorithm(ok.private))
    }
}
