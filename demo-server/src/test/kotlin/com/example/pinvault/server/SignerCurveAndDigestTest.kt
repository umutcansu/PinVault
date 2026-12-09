package com.example.pinvault.server

import com.example.pinvault.server.service.ConfigSigningService
import com.example.pinvault.server.service.signing.CommandSigner
import com.example.pinvault.server.service.signing.DigestSetting
import com.example.pinvault.server.service.signing.KeyClass
import com.example.pinvault.server.service.signing.LocalFileSigner
import com.example.pinvault.server.service.signing.SignatureDigest
import com.example.pinvault.server.service.signing.SigningCurve
import com.example.pinvault.server.service.signing.SigningKeys
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Signing keys beyond P-256 on the server: the curve of a key generated here
 * (`SIGNING_KEY_CURVE`, `PKCS11_KEY_CURVE`), the digest a signer signs with
 * (`SIGNING_KEY_DIGEST`, `PKCS11_DIGEST`, `SIGNER_DIGEST`: sha256 or curve) and how an
 * external signer's output is read for each curve. Nothing changes for a
 * server that sets none of them.
 */
class SignerCurveAndDigestTest {

    private lateinit var dir: File

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-curves-").toFile()
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private val message = "pinvault".toByteArray()

    private class Curve(val jdk: String, val keyClass: KeyClass, val field: Int)

    private val curves = listOf(
        Curve("secp256r1", KeyClass.EC_P256, 32),
        Curve("secp384r1", KeyClass.EC_P384, 48),
        Curve("secp521r1", KeyClass.EC_P521, 66),
    )

    private fun keyPair(curve: String): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun sign(pair: KeyPair, algorithm: String, data: ByteArray = message): ByteArray =
        Signature.getInstance(algorithm).run {
            initSign(pair.private)
            update(data)
            sign()
        }

    private fun pemFile(pair: KeyPair, name: String): File = File(dir, name).apply {
        writeText(
            "-----BEGIN PRIVATE KEY-----\n" +
                Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(pair.private.encoded) +
                "\n-----END PRIVATE KEY-----\n"
        )
    }

    private fun keyClassOf(signer: com.example.pinvault.server.service.signing.ConfigSigner) = signer.keyClass

    // ── Reading what an external signer printed ─────────────────────────

    @Test
    fun `DER and raw r-s output is read on every curve, as bytes and as Base64`() {
        for (curve in curves) {
            val pair = keyPair(curve.jdk)
            val der = sign(pair, "SHA256withECDSA")
            val raw = sign(pair, "SHA256withECDSAinP1363Format")
            assertEquals(2 * curve.field, raw.size, curve.jdk)
            for (output in listOf(der, raw, Base64.getEncoder().encode(der), Base64.getEncoder().encode(raw) + '\n'.code.toByte())) {
                val candidates = SigningKeys.signatureCandidates(output, curve.keyClass)
                assertTrue(candidates.any { SigningKeys.verify(pair.public, message, it) }, "${curve.jdk}: ${output.size} bytes")
            }
        }
    }

    @Test
    fun `a raw signature that begins with 0x30 is still read as a signature`() {
        // One r||s signature in 256 starts with the DER SEQUENCE tag. The old
        // rule took any output that starts with 0x30 for DER and the signing
        // then failed: one request in 256 with a signer that prints r||s.
        val pair = keyPair("secp256r1")
        var raw: ByteArray
        var tries = 0
        do {
            raw = sign(pair, "SHA256withECDSAinP1363Format", "message ${tries++}".toByteArray())
        } while (raw[0] != 0x30.toByte() && tries < 20_000)
        assertEquals(0x30.toByte(), raw[0], "no such signature in $tries tries")
        val data = "message ${tries - 1}".toByteArray()
        assertTrue(SigningKeys.signatureCandidates(raw, KeyClass.EC_P256).any { SigningKeys.verify(pair.public, data, it) })
    }

    @Test
    fun `a P-521 signature is written with a long-form length the verifier accepts`() {
        val pair = keyPair("secp521r1")
        repeat(20) { round ->
            val data = "round $round".toByteArray()
            val raw = sign(pair, "SHA256withECDSAinP1363Format", data)
            val der = SigningKeys.p1363ToDer(raw, KeyClass.EC_P521)
            assertTrue(SigningKeys.verify(pair.public, data, der))
            // The JDK writes minimal DER too: the two must agree byte for byte.
            val again = SigningKeys.signatureCandidates(der, KeyClass.EC_P521).single()
            assertContentEquals(der, again)
            if (der.size > 130) assertEquals(0x81.toByte(), der[1], "body of ${der.size - 3} bytes")
        }
    }

    @Test
    fun `output of another curve's length is not a signature`() {
        val p256 = keyPair("secp256r1")
        val raw = sign(p256, "SHA256withECDSAinP1363Format")
        assertTrue(SigningKeys.signatureCandidates(raw, KeyClass.EC_P384).isEmpty(), "64 bytes with a P-384 key")
        assertTrue(SigningKeys.signatureCandidates(ByteArray(96) { 1 }, KeyClass.EC_P256).isEmpty(), "96 bytes with a P-256 key")
        assertTrue(SigningKeys.signatureCandidates(ByteArray(0), KeyClass.EC_P256).isEmpty())
        assertFailsWith<IllegalArgumentException> { SigningKeys.normalizeSignature("not a signature".toByteArray(), KeyClass.EC_P384) }
        assertFailsWith<IllegalArgumentException> { SigningKeys.signatureCandidates(raw, KeyClass.UNKNOWN) }
    }

    @Test
    fun `DER is read strictly`() {
        fun integer(vararg bytes: Int) = byteArrayOf(0x02, bytes.size.toByte()) + bytes.map { it.toByte() }.toByteArray()
        fun sequence(body: ByteArray) = byteArrayOf(0x30, body.size.toByte()) + body
        val good = sequence(integer(0x01) + integer(0x02))
        assertEquals(1, SigningKeys.signatureCandidates(good, KeyClass.EC_P256).size)

        val refused = mapOf(
            "a byte after the signature" to good + 0x00,
            "a padded integer" to sequence(integer(0x00, 0x01) + integer(0x02)),
            "a negative integer" to sequence(integer(0x80) + integer(0x02)),
            "zero" to sequence(integer(0x00) + integer(0x02)),
            "an empty integer" to sequence(byteArrayOf(0x02, 0x00) + integer(0x02)),
            "a long-form length where the short one fits" to byteArrayOf(0x30, 0x81.toByte(), 0x06) + integer(0x01) + integer(0x02),
            "a third element" to sequence(integer(0x01) + integer(0x02) + integer(0x03)),
            "one integer" to sequence(integer(0x01)),
            "a length past the end" to byteArrayOf(0x30, 0x10) + integer(0x01) + integer(0x02),
            "an integer longer than the field" to sequence(byteArrayOf(0x02, 33) + ByteArray(33) { 0x7F } + integer(0x02)),
            "another tag" to byteArrayOf(0x31, 0x06) + integer(0x01) + integer(0x02),
        )
        for ((what, bytes) in refused) {
            assertTrue(SigningKeys.signatureCandidates(bytes, KeyClass.EC_P256).isEmpty(), what)
        }
    }

    // ── The curve of a key generated here ───────────────────────────────

    @Test
    fun `a missing key file is generated on the curve the setting names`() {
        val p256 = ConfigSigningService.fromEnv(File(dir, "default.pem"), emptyMap())
        assertEquals(KeyClass.EC_P256, p256.primary.keyClass)
        assertEquals("P-256", p256.regenerateCurve)

        val p384 = ConfigSigningService.fromEnv(File(dir, "p384.pem"), mapOf("SIGNING_KEY_CURVE" to "p-384"))
        assertEquals(KeyClass.EC_P384, p384.primary.keyClass)
        assertEquals(SignatureDigest.SHA256, p384.primary.digest)
        assertEquals("P-384", p384.regenerateCurve)
        val key = SigningKeys.decodePublicKey(p384.publicKeyBase64)
        val signature = Base64.getDecoder().decode(p384.sign("payload"))
        assertTrue(SigningKeys.verify(key, "payload".toByteArray(), signature), "SHA-256, as every released library verifies")
    }

    @Test
    fun `a key that exists is never replaced because of the curve setting`() {
        val file = File(dir, "kept.pem")
        val first = ConfigSigningService.fromEnv(file, emptyMap()).publicKeyBase64
        val again = ConfigSigningService.fromEnv(file, mapOf("SIGNING_KEY_CURVE" to "P-384"))
        assertEquals(first, again.publicKeyBase64)
        assertEquals(KeyClass.EC_P256, again.primary.keyClass)

        // "Regenerate" is the one moment the setting acts on an existing server.
        again.regenerate()
        assertEquals(KeyClass.EC_P384, again.primary.keyClass)
        assertEquals(KeyClass.EC_P384, ConfigSigningService.fromEnv(file, emptyMap()).primary.keyClass, "the file holds the new key")
    }

    @Test
    fun `each named signer has its own curve`() {
        val service = ConfigSigningService.fromEnv(
            File(dir, "signing-key.pem"),
            mapOf("CONFIG_SIGNERS" to "local,local:next", "SIGNING_KEY_CURVE_NEXT" to "P-384")
        )
        assertEquals(listOf(KeyClass.EC_P256, KeyClass.EC_P384), service.signers.map(::keyClassOf))
        val entries = service.signAll("payload")
        assertEquals(2, entries.size)
        service.signers.zip(entries).forEach { (signer, entry) ->
            assertTrue(
                SigningKeys.verify(SigningKeys.decodePublicKey(signer.publicKeyBase64), "payload".toByteArray(), Base64.getDecoder().decode(entry.signature))
            )
        }
    }

    @Test
    fun `a curve or digest the server does not know stops the start`() {
        for (env in listOf(
            mapOf("SIGNING_KEY_CURVE" to "P-521"),
            mapOf("SIGNING_KEY_CURVE" to "secp384r1"),
            mapOf("SIGNING_KEY_DIGEST" to "sha1"),
            mapOf("SIGNING_KEY_DIGEST" to "sha384"),
        )) {
            val error = assertFailsWith<IllegalStateException>(env.toString()) { ConfigSigningService.fromEnv(File(dir, "bad-${env.hashCode()}.pem"), env) }
            assertTrue(error.message!!.contains(env.keys.single()), error.message)
            assertFalse(File(dir, "bad-${env.hashCode()}.pem").exists(), "no key is generated for a start that fails")
        }
    }

    // ── The digest ──────────────────────────────────────────────────────

    @Test
    fun `the digest setting curve gives each key the digest of its curve`() {
        val service = ConfigSigningService.fromEnv(
            File(dir, "p384.pem"), mapOf("SIGNING_KEY_CURVE" to "P-384", "SIGNING_KEY_DIGEST" to "curve")
        )
        assertEquals(SignatureDigest.SHA384, service.primary.digest)
        val key = SigningKeys.decodePublicKey(service.publicKeyBase64)
        val signature = Base64.getDecoder().decode(service.sign("payload"))
        assertTrue(SigningKeys.verify(key, "payload".toByteArray(), signature, SignatureDigest.SHA384))
        assertFalse(SigningKeys.verify(key, "payload".toByteArray(), signature), "not a SHA-256 signature")
        assertTrue(service.verify("payload", service.sign("payload")), "the service checks with the signer's digest")

        // With a P-256 key, the curve's own digest is SHA-256: nothing changes.
        val p256 = ConfigSigningService.fromEnv(File(dir, "p256.pem"), mapOf("SIGNING_KEY_DIGEST" to "curve"))
        assertEquals(SignatureDigest.SHA256, p256.primary.digest)
    }

    @Test
    fun `the digest follows the key when regenerate puts it on another curve`() {
        val file = File(dir, "follows.pem").also { ConfigSigningService.fromEnv(it, emptyMap()) }
        val service = ConfigSigningService.fromEnv(file, mapOf("SIGNING_KEY_CURVE" to "P-384", "SIGNING_KEY_DIGEST" to "curve"))
        assertEquals(KeyClass.EC_P256, service.primary.keyClass)
        assertEquals(SignatureDigest.SHA256, service.primary.digest, "the key in the file is P-256, whatever the next one will be")
        service.regenerate()
        assertEquals(KeyClass.EC_P384, service.primary.keyClass)
        assertEquals(SignatureDigest.SHA384, service.primary.digest)
        assertTrue(service.verify("payload", service.sign("payload")))
    }

    @Test
    fun `a digest setting has two values and each curve one digest of its own`() {
        assertEquals(SignatureDigest.SHA256, SignatureDigest.ofCurve(KeyClass.EC_P256))
        assertEquals(SignatureDigest.SHA384, SignatureDigest.ofCurve(KeyClass.EC_P384))
        assertEquals(SignatureDigest.SHA512, SignatureDigest.ofCurve(KeyClass.EC_P521))
        assertFailsWith<IllegalArgumentException> { SignatureDigest.ofCurve(KeyClass.UNKNOWN) }
        for (keyClass in listOf(KeyClass.EC_P256, KeyClass.EC_P384, KeyClass.EC_P521)) {
            assertEquals(SignatureDigest.SHA256, DigestSetting.SHA256.of(keyClass))
        }
        assertEquals(DigestSetting.SHA256, DigestSetting.parse(null, "X"))
        assertEquals(DigestSetting.SHA256, DigestSetting.parse("  ", "X"))
        assertEquals(DigestSetting.CURVE, DigestSetting.parse(" Curve ", "X"))
        assertFailsWith<IllegalArgumentException> { DigestSetting.parse("sha384", "X") }
        assertEquals(SigningCurve.P256, SigningCurve.parse("", "X"))
    }

    // ── The command signer ──────────────────────────────────────────────

    @Test
    fun `a command signer with a P-384 key signs with SHA-384 when told to`() {
        // What a cloud KMS does with a P-384 key: SHA-384 and nothing else.
        val pair = keyPair("secp384r1")
        val key = pemFile(pair, "kms384.pem")
        val signer = CommandSigner(
            "command:kms", "openssl dgst -sha384 -sign ${key.absolutePath}", pair.public, digestSetting = DigestSetting.CURVE
        )
        assertEquals(KeyClass.EC_P384, signer.keyClass)
        val signature = signer.sign(message)
        assertTrue(SigningKeys.verify(pair.public, message, signature, SignatureDigest.SHA384))

        // Told nothing, the server expects SHA-256 and refuses what came back
        // before a device could: the error names the setting.
        val untold = CommandSigner("command:kms", "openssl dgst -sha384 -sign ${key.absolutePath}", pair.public)
        val error = assertFailsWith<IllegalStateException> { untold.sign(message) }
        assertTrue(error.message!!.contains("SIGNER_DIGEST"), error.message)
    }

    @Test
    fun `digest input sends the signer's digest, not always SHA-256`() {
        val pair = keyPair("secp384r1")
        val seen = File(dir, "stdin.bin")
        // The command keeps what it was sent and prints a signature of its own
        // making over the message, so the result still verifies.
        val signature = Base64.getEncoder().encodeToString(sign(pair, "SHA384withECDSA"))
        val signer = CommandSigner(
            "command:kms", "cat > ${seen.absolutePath}; printf '%s' '$signature'", pair.public,
            input = "digest", digestSetting = DigestSetting.CURVE
        )
        signer.sign(message)
        assertContentEquals(java.security.MessageDigest.getInstance("SHA-384").digest(message), seen.readBytes())
        assertEquals(48, seen.length())
    }

    @Test
    fun `digest-padded gives a KMS that takes only its curve's digest length a SHA-256 signature`() {
        // The "KMS" signs whatever bytes it gets as a pre-computed digest
        // (openssl pkeyutl, as AWS KMS with MessageType=DIGEST and ECDSA_SHA_384).
        for ((curve, length) in listOf("secp384r1" to 48, "secp521r1" to 64)) {
            val pair = keyPair(curve)
            val key = pemFile(pair, "kms-$curve.pem")
            val seen = File(dir, "stdin-$curve.bin")
            val signer = CommandSigner(
                "command:kms", "cat > ${seen.absolutePath}; openssl pkeyutl -sign -inkey ${key.absolutePath} -in ${seen.absolutePath}",
                pair.public, input = "digest-padded"
            )
            assertEquals(SignatureDigest.SHA256, signer.digest)
            val signature = signer.sign(message)
            val sha256 = java.security.MessageDigest.getInstance("SHA-256").digest(message)
            assertEquals(length, seen.length().toInt(), curve)
            assertContentEquals(ByteArray(length - 32) + sha256, seen.readBytes(), curve)
            // What every released library checks: SHA256withECDSA over the payload.
            val verifier = Signature.getInstance("SHA256withECDSA").apply { initVerify(pair.public); update(message) }
            assertTrue(verifier.verify(signature), curve)
        }
    }

    @Test
    fun `digest-padded is refused where it would not give a SHA-256 signature`() {
        val p256 = keyPair("secp256r1")
        val p384 = keyPair("secp384r1")
        val onP256 = assertFailsWith<IllegalArgumentException> {
            CommandSigner("command:kms", "true", p256.public, input = "digest-padded")
        }
        assertTrue(onP256.message!!.contains("P-384 or P-521"), onP256.message)
        val withCurve = assertFailsWith<IllegalArgumentException> {
            CommandSigner("command:kms", "true", p384.public, input = "digest-padded", digestSetting = DigestSetting.CURVE)
        }
        assertTrue(withCurve.message!!.contains("SIGNER_DIGEST=curve"), withCurve.message)
        val unknown = assertFailsWith<IllegalArgumentException> {
            ConfigSigningService.fromEnv(
                File(dir, "signing-key.pem"),
                mapOf(
                    "CONFIG_SIGNERS" to "local,command",
                    "SIGNER_COMMAND" to "true",
                    "SIGNER_PUBLIC_KEY" to Base64.getEncoder().encodeToString(p384.public.encoded),
                    "SIGNER_INPUT" to "padded",
                )
            )
        }
        assertTrue(unknown.message!!.contains("digest-padded"), unknown.message)
    }

    @Test
    fun `a command signer's raw P-384 output is 96 bytes`() {
        val pair = keyPair("secp384r1")
        val raw = File(dir, "raw.sig").apply { writeBytes(sign(pair, "SHA256withECDSAinP1363Format")) }
        assertEquals(96, raw.length())
        val signer = CommandSigner("command:hsm", "cat ${raw.absolutePath}", pair.public)
        assertTrue(SigningKeys.verify(pair.public, message, signer.sign(message)))
    }

    @Test
    fun `SIGNER_DIGEST is read per signer, and a signer that answers with another digest stops the start`() {
        val pair = keyPair("secp384r1")
        val key = pemFile(pair, "kms.pem")
        val public = Base64.getEncoder().encodeToString(pair.public.encoded)
        val env = mapOf(
            "CONFIG_SIGNERS" to "local,command:kms",
            "SIGNER_COMMAND_KMS" to "openssl dgst -sha384 -sign ${key.absolutePath}",
            "SIGNER_PUBLIC_KEY_KMS" to public,
            "SIGNER_DIGEST_KMS" to "curve",
        )
        val service = ConfigSigningService.fromEnv(File(dir, "signing-key.pem"), env)
        assertEquals(listOf(SignatureDigest.SHA256, SignatureDigest.SHA384), service.signers.map { it.digest })
        assertEquals(2, service.signAll("payload").size)

        // The setting left out: the signer still signs SHA-384, the server
        // expects SHA-256. Found at start, not by the first device.
        val error = assertFailsWith<IllegalStateException> {
            ConfigSigningService.fromEnv(File(dir, "signing-key.pem"), env - "SIGNER_DIGEST_KMS")
        }
        assertTrue(error.message!!.contains("command:kms") && error.message!!.contains("SIGNER_DIGEST"), error.message)

        // A signer that cannot be reached is not a wrong setting: the server starts.
        val unreachable = env + ("SIGNER_COMMAND_KMS" to "exit 7")
        assertEquals(2, ConfigSigningService.fromEnv(File(dir, "signing-key.pem"), unreachable).signers.size)
    }

    @Test
    fun `a signer built in code keeps SHA-256 and P-256`() {
        val signer = LocalFileSigner(File(dir, "plain.pem"), password = null)
        assertEquals(SignatureDigest.SHA256, signer.digest)
        assertEquals(SigningCurve.P256, signer.curve)
        assertEquals(KeyClass.EC_P256, signer.keyClass)
    }
}
