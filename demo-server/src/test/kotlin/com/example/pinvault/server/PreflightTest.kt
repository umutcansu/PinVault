package com.example.pinvault.server

import com.example.pinvault.server.model.SignatureEntry
import com.example.pinvault.server.service.CertificateService
import com.example.pinvault.server.service.Preflight
import com.example.pinvault.server.service.ServerEnv
import com.example.pinvault.server.service.signing.SigningKeys
import com.example.pinvault.server.store.DatabaseManager
import com.example.pinvault.server.store.SigningKeySetStore
import com.example.pinvault.server.store.StoredKeySet
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * `--preflight`: this version's start-up on a COPY of an installation's data.
 * What it must do: say what a start would refuse (with the start's own words)
 * and what devices would refuse in the published signing-key set, and never
 * change a byte of the data it read.
 */
class PreflightTest {

    private lateinit var dir: File
    private lateinit var data: File
    private val db get() = File(data, "db/pinvault.db")
    private val certs get() = File(data, "certs")
    private val key get() = File(data, "keys/signing-key.pem")

    private val recovery: KeyPair = ec("secp256r1")
    private val recoveryPub: String = Base64.getEncoder().encodeToString(recovery.public.encoded)

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-preflight-test-").toFile()
        data = File(dir, "data").also { File(it, "db").mkdirs(); File(it, "keys").mkdirs() }
    }

    @AfterTest
    fun tearDown() {
        ServerEnv.overrides = emptyMap()
        ServerEnv.overlay = emptyMap()
        dir.deleteRecursively()
    }

    private fun env(extra: Map<String, String>) = mapOf(
        "API_KEY" to "preflight-test-admin-key-0123456789",
        "ALLOW_DEMO_SECRETS" to "true",
        "DB_PATH" to db.path,
        "CERTS_DIR" to certs.path,
        "SIGNING_KEY_PATH" to key.path
    ) + extra

    /** A server of this version started once on [data] (up to where it listens): an installation. */
    private fun install(extra: Map<String, String> = emptyMap()) {
        ServerEnv.overrides = env(extra)
        try {
            startServer(preflight = true)
        } finally {
            ServerEnv.overrides = emptyMap()
        }
    }

    private fun check(extra: Map<String, String> = emptyMap()): List<Preflight.Finding> {
        ServerEnv.overrides = env(extra)
        try {
            return Preflight.check { startServer(preflight = true) }
        } finally {
            ServerEnv.overrides = emptyMap()
        }
    }

    private fun List<Preflight.Finding>.fails() = filter { it.level == Preflight.Level.FAIL }
    private fun List<Preflight.Finding>.warns() = filter { it.level == Preflight.Level.WARN }

    /**
     * Every file under [data] with the SHA-256 of its bytes. SQLite's `-shm`
     * file is left out: it is the shared-memory index every reader of a WAL
     * database updates, not data (the database and its WAL are compared).
     */
    private fun snapshot(): Map<String, String> = data.walkTopDown().filter { it.isFile && !it.name.endsWith("-shm") }.associate { file ->
        file.relativeTo(data).path to Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(file.readBytes()))
    }

    private fun serverKey(): String = key.readLines().map { it.trim() }.filter { it.isNotEmpty() }[1]

    private fun publish(keys: List<String>, version: Int = 1) {
        val payload = buildString {
            append("{\"type\":\"pinvault-signing-keys\",\"version\":$version,\"keys\":[")
            append(keys.joinToString(",") { "\"$it\"" })
            append("],\"requiredSignatures\":1}")
        }
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(recovery.private); update(payload.toByteArray()); Base64.getEncoder().encodeToString(sign())
        }
        val store = SigningKeySetStore(DatabaseManager(db.path))
        assertTrue(store.add(StoredKeySet(version, payload, listOf(SignatureEntry(keyId = SigningKeys.keyIdOf(recoveryPub), signature = signature)), "test", "2026-12-10T00:00:00Z")))
    }

    @Test
    fun `a first start is reported and nothing is written where the data will live`() {
        val findings = check()
        assertEquals(emptyList(), findings.fails(), findings.joinToString("\n"))
        assertTrue(findings.any { it.text.contains("first start") })
        assertEquals(emptyMap(), snapshot(), "the check wrote into the data directory")
    }

    @Test
    fun `an installation passes and not one byte of its data changes`() {
        install()
        val before = snapshot()
        assertTrue(before.keys.any { it.startsWith("certs/") } && before.containsKey("keys/signing-key.pem"))
        val findings = check()
        assertEquals(emptyList(), findings.fails(), findings.joinToString("\n"))
        assertTrue(findings.any { it.text.startsWith("The start-up checks pass") })
        assertEquals(before, snapshot())
    }

    @Test
    fun `a recovery key written with a compressed point stops the start and its standard form is named`() {
        install()
        val compressed = compressedForm(recovery.public as ECPublicKey)
        val findings = check(mapOf("RECOVERY_PUBLIC_KEYS" to compressed))
        val fail = findings.fails().single()
        assertTrue(fail.text.startsWith("The server would not start"), fail.text)
        assertTrue(fail.text.contains(recoveryPub), "the message names the standard form: ${fail.text}")
    }

    @Test
    fun `a published set with an empty entry is refused by current apps`() {
        install(mapOf("RECOVERY_PUBLIC_KEYS" to recoveryPub))
        publish(listOf(serverKey(), ""))
        val findings = check(mapOf("RECOVERY_PUBLIC_KEYS" to recoveryPub))
        val fail = findings.fails().single()
        assertTrue(fail.text.contains("key 2 of 2, is empty"), fail.text)
        assertTrue(fail.text.contains("publish version 2"), fail.text)
    }

    @Test
    fun `a published set with a key in another form is refused and the same key's standard form is given`() {
        install(mapOf("RECOVERY_PUBLIC_KEYS" to recoveryPub))
        val other = ec("secp256r1")
        publish(listOf(serverKey(), compressedForm(other.public as ECPublicKey)))
        val findings = check(mapOf("RECOVERY_PUBLIC_KEYS" to recoveryPub))
        val fail = findings.fails().single()
        assertTrue(fail.text.contains("key 2 of 2"), fail.text)
        assertTrue(fail.text.contains(Base64.getEncoder().encodeToString(other.public.encoded)), fail.text)
    }

    @Test
    fun `a published set with a key of another kind only warns - current apps skip it`() {
        install(mapOf("RECOVERY_PUBLIC_KEYS" to recoveryPub))
        val rsa = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        publish(listOf(serverKey(), Base64.getEncoder().encodeToString(rsa.public.encoded)))
        val findings = check(mapOf("RECOVERY_PUBLIC_KEYS" to recoveryPub))
        assertEquals(emptyList(), findings.fails(), findings.joinToString("\n"))
        assertTrue(findings.warns().single().text.contains("2.17.1 or older"))
    }

    @Test
    fun `a signing key gone from an installation stops the start`() {
        install()
        key.delete()
        val fail = check().fails().single()
        assertTrue(fail.text.startsWith("The server would not start"), fail.text)
        assertTrue(!key.exists(), "the check must not make the key where it belongs")
    }

    @Test
    fun `a client CA replaced by hand is named - the old CA's certificates stop working`() {
        install()
        val elsewhere = File(dir, "other-certs")
        CertificateService(elsewhere).ensureClientCa()
        File(elsewhere, "client-ca.jks").copyTo(File(certs, "client-ca.jks"), overwrite = true)
        val findings = check()
        assertEquals(emptyList(), findings.fails(), findings.joinToString("\n"))
        assertTrue(findings.warns().any { it.text.contains("certificates the other CA issued would no longer be accepted") }, findings.joinToString("\n"))
    }

    @Test
    fun `a copy an interrupted check left behind is removed, a recent one is not, and no link is followed`() {
        val base = File(dir, "work").also { it.mkdirs() }
        val user = System.getProperty("user.name").filter { it.isLetterOrDigit() || it == '-' || it == '_' }
        val root = File(base, "pinvault-preflight-$user").also { it.mkdirs() }
        java.nio.file.Files.setPosixFilePermissions(root.toPath(), java.nio.file.attribute.PosixFilePermissions.fromString("rwx------"))
        val old = File(root, "run-123").also { File(it, "keys").mkdirs(); File(it, "keys/signing-key.pem").writeText("secret") }
        // A link inside a leftover copy: deleted as a link, never followed.
        val outside = File(dir, "outside").also { it.mkdirs(); File(it, "keep.txt").writeText("not the check's") }
        java.nio.file.Files.createSymbolicLink(File(old, "elsewhere").toPath(), outside.toPath())
        old.setLastModified(System.currentTimeMillis() - 2 * 60 * 60 * 1000)
        val young = File(root, "run-456").also { it.mkdirs() }
        val findings = check(mapOf("PREFLIGHT_WORK_DIR" to base.path))
        assertTrue(findings.warns().any { it.text.contains("Removed the copy an interrupted check left behind") }, findings.joinToString("\n"))
        assertTrue(!old.exists(), "the leftover copy is gone")
        assertTrue(File(outside, "keep.txt").exists(), "what a link pointed to is left alone")
        assertTrue(young.exists(), "a copy younger than an hour may belong to a check running now")
        assertEquals(listOf(young.name), root.list()!!.toList(), "this check's own copy is gone too")
    }

    @Test
    fun `a work directory open to others is not used`() {
        val base = File(dir, "shared").also { it.mkdirs() }
        val user = System.getProperty("user.name").filter { it.isLetterOrDigit() || it == '-' || it == '_' }
        val root = File(base, "pinvault-preflight-$user").also { it.mkdirs() }
        java.nio.file.Files.setPosixFilePermissions(root.toPath(), java.nio.file.attribute.PosixFilePermissions.fromString("rwxrwxrwx"))
        val fail = check(mapOf("PREFLIGHT_WORK_DIR" to base.path)).fails().single()
        assertTrue(fail.text.contains("open to others"), fail.text)
        assertEquals(emptyList(), root.list()!!.toList(), "nothing was copied there")
    }

    private fun ec(curve: String): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun compressedForm(key: ECPublicKey): String {
        val x = key.w.affineX.toByteArray().let { if (it.size > 32) it.copyOfRange(it.size - 32, it.size) else ByteArray(32 - it.size) + it }
        val prefix: Byte = if (key.w.affineY.testBit(0)) 0x03 else 0x02
        return Base64.getEncoder().encodeToString(
            SubjectPublicKeyInfo(AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, SECObjectIdentifiers.secp256r1), byteArrayOf(prefix) + x).encoded
        )
    }
}
