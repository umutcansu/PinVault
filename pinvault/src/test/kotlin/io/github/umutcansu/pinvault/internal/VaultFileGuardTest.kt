package io.github.umutcansu.pinvault.internal

import android.util.Base64
import io.github.umutcansu.pinvault.api.CertificateConfigApi
import io.github.umutcansu.pinvault.crypto.SignatureTrust
import io.github.umutcansu.pinvault.model.ConfigApiBlock
import io.github.umutcansu.pinvault.model.SignatureEntry
import io.github.umutcansu.pinvault.model.StoreUnreadableException
import io.github.umutcansu.pinvault.model.VaultFetchResponse
import io.github.umutcansu.pinvault.model.VaultFileConfig
import io.github.umutcansu.pinvault.model.VaultFileResult
import io.github.umutcansu.pinvault.model.VaultFileStatus
import io.github.umutcansu.pinvault.store.MemVaultStore
import io.github.umutcansu.pinvault.store.StoredSignatures
import io.github.umutcansu.pinvault.store.VaultFileMeta
import io.github.umutcansu.pinvault.store.VaultStorageProvider
import io.github.umutcansu.pinvault.store.VaultStorageWriteException
import io.mockk.coEvery
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.TimeUnit

/**
 * A stored vault file is checked every time it is read — its signature, the
 * Config API the signature names, how long ago the server confirmed it — and
 * not only when it was downloaded. Router and guard together, the way
 * `PinVault.fetchFile` / `loadFile` use them.
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class VaultFileGuardTest {

    private val keyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val pubB64 = Base64.encodeToString(keyPair.public.encoded, Base64.NO_WRAP)

    private val storage = MemVaultStore()
    /** True: the router's writes fail the way a full disk does (reads still work). */
    private var failWrites = false
    /** True: the router's reads find a copy that does not open, and the store deletes it (as the encrypted stores do). */
    private var dropOnLoad = false
    private val writable = object : VaultStorageProvider by storage {
        override fun save(key: String, bytes: ByteArray, version: Int) {
            if (failWrites) throw VaultStorageWriteException("Vault file '$key' v$version could not be written to disk (disk full)")
            storage.save(key, bytes, version)
        }
        override fun load(key: String): ByteArray? {
            if (dropOnLoad) {
                storage.clear(key)
                return null
            }
            return storage.load(key)
        }
    }
    private val meta = VaultFileMeta.InMemory()
    private var now = 1_800_000_000_000L
    private val removed = mutableListOf<Pair<String, String>>()
    private val asked = mutableListOf<Int>()
    private var response: VaultFetchResponse? = null

    private fun sha256Hex(bytes: ByteArray) =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    private fun signString(canonical: String): String = Signature.getInstance("SHA256withECDSA").run {
        initSign(keyPair.private)
        update(canonical.toByteArray(Charsets.UTF_8))
        Base64.encodeToString(sign(), Base64.NO_WRAP)
    }

    private fun v1(key: String, version: Int, content: ByteArray) =
        signString("pinvault-vault-file:v1:$key:$version:${sha256Hex(content)}")

    private fun v2(scope: String, key: String, version: Int, content: ByteArray) =
        signString("pinvault-vault-file:v2:$scope:$key:$version:${sha256Hex(content)}")

    private fun block(signed: Boolean = true, serverScope: String? = null) = ConfigApiBlock(
        id = "default", configUrl = "https://example.test/", bootstrapPins = emptyList(),
        signaturePublicKey = pubB64.takeIf { signed }, serverScope = serverScope
    )

    private inner class Fixture(
        val block: ConfigApiBlock,
        defaultMaxAgeMs: Long = 0L,
        meta: VaultFileMeta = this@VaultFileGuardTest.meta,
        trust: SignatureTrust? = SignatureTrust.forBlock(block, null)
    ) {
        val guard = VaultFileGuard(meta, { now }, defaultMaxAgeMs) { key, reason -> removed += key to reason }
        val router: VaultFileRouter

        init {
            val api = mockk<CertificateConfigApi>()
            coEvery { api.downloadVaultFileWithMeta(any(), any(), any(), any()) } answers {
                asked += secondArg<Int>()
                response!!
            }
            val client = mockk<ConfigApiClient>()
            every { client.api } returns api
            every { client.block } returns block
            every { client.signatureTrust } returns trust
            router = VaultFileRouter(
                clients = mapOf("default" to client), storageFor = { writable },
                deviceKeyProvider = null, deviceIdProvider = { "test-device" }, guard = guard
            )
        }

        suspend fun fetch(file: VaultFileConfig) = router.fetchFile(file)
        fun load(file: VaultFileConfig): ByteArray? =
            (guard.load(file, storage, router.storedVerifier(file)) as? VaultFileGuard.Read.Content)?.bytes
        fun status(file: VaultFileConfig) = guard.status(file, storage, router.storedVerifier(file))
    }

    private fun file(key: String = "flags", maxOfflineAgeMs: Long? = null, wipeWhenStale: Boolean = false) = VaultFileConfig(
        key = key, endpoint = "api/v1/vault/$key", configApiId = "default",
        maxOfflineAgeMs = maxOfflineAgeMs, wipeWhenStale = wipeWhenStale
    )

    private fun signedV1(key: String, version: Int, content: ByteArray) =
        VaultFetchResponse(content = content, version = version, signature = v1(key, version, content))

    // ── Signatures sent again with "not modified" (a signing-key rotation) ──

    private val nextKeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val nextPubB64 = Base64.encodeToString(nextKeyPair.public.encoded, Base64.NO_WRAP)

    private fun v1By(pair: java.security.KeyPair, key: String, version: Int, content: ByteArray): String =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(pair.private)
            update("pinvault-vault-file:v1:$key:$version:${sha256Hex(content)}".toByteArray(Charsets.UTF_8))
            Base64.encodeToString(sign(), Base64.NO_WRAP)
        }

    private fun blockTrusting(vararg keys: String) = ConfigApiBlock(
        id = "default", configUrl = "https://example.test/", bootstrapPins = emptyList(), signaturePublicKeys = keys.toList()
    )

    private fun notModified(version: Int, signature: String? = null) =
        VaultFetchResponse(content = ByteArray(0), version = version, notModified = true, signature = signature)

    @Test
    fun `a copy stored under the old signing key survives the rotation when "not modified" brings the new signature`() = runTest {
        val content = "truststore".toByteArray()
        // Both keys are trusted while the rotation is under way.
        val both = Fixture(blockTrusting(pubB64, nextPubB64))
        response = signedV1("ts", 3, content)
        assertTrue(both.fetch(file("ts")) is VaultFileResult.Updated)

        // The server signs with the new key now and answers the same version.
        response = notModified(3, signature = v1By(nextKeyPair, "ts", 3, content))
        assertTrue(both.fetch(file("ts")) is VaultFileResult.AlreadyCurrent)
        assertEquals(2, meta.signatures("ts")!!.entries.size)

        // The old key is retired: the copy still reads, by the new key's signature.
        val newOnly = Fixture(blockTrusting(nextPubB64))
        assertArrayEquals(content, newOnly.load(file("ts")))
        assertTrue(storage.exists("ts"))
    }

    @Test
    fun `without the new signature the copy is deleted once the old key is retired`() = runTest {
        val content = "truststore".toByteArray()
        val both = Fixture(blockTrusting(pubB64, nextPubB64))
        response = signedV1("ts", 3, content)
        assertTrue(both.fetch(file("ts")) is VaultFileResult.Updated)
        response = notModified(3)
        assertTrue(both.fetch(file("ts")) is VaultFileResult.AlreadyCurrent)
        assertEquals(1, meta.signatures("ts")!!.entries.size)

        assertNull(Fixture(blockTrusting(nextPubB64)).load(file("ts")))
        assertFalse(storage.exists("ts"))
    }

    @Test
    fun `signatures sent with "not modified" are taken only when they verify for the stored copy`() = runTest {
        val content = "truststore".toByteArray()
        val f = Fixture(blockTrusting(pubB64, nextPubB64))
        response = signedV1("ts", 3, content)
        assertTrue(f.fetch(file("ts")) is VaultFileResult.Updated)
        val recorded = meta.signatures("ts")!!

        val refused = mapOf(
            "other content" to v1By(nextKeyPair, "ts", 3, "other".toByteArray()),
            "another version" to v1By(nextKeyPair, "ts", 4, content),
            "another file" to v1By(nextKeyPair, "flags", 3, content),
            "a key that is not trusted" to v1By(
                KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair(), "ts", 3, content
            ),
            "not a signature" to "AAAA"
        )
        for ((name, signature) in refused) {
            response = notModified(3, signature = signature)
            assertTrue(name, f.fetch(file("ts")) is VaultFileResult.AlreadyCurrent)
            assertEquals("$name: the record is as it was", recorded, meta.signatures("ts"))
            assertArrayEquals("$name: the copy is still handed out", content, f.load(file("ts")))
        }
        assertTrue("nothing was deleted or marked", removed.isEmpty())
        assertEquals(VaultFileStatus.AVAILABLE, f.status(file("ts")))
    }

    @Test
    fun `the same signatures again change nothing, and the record never holds more than sixteen`() = runTest {
        val content = "truststore".toByteArray()
        val f = Fixture(blockTrusting(pubB64, nextPubB64))
        response = signedV1("ts", 3, content)
        assertTrue(f.fetch(file("ts")) is VaultFileResult.Updated)
        val first = meta.signatures("ts")!!

        response = notModified(3, signature = first.entries.single().signature)
        f.fetch(file("ts"))
        assertEquals(first, meta.signatures("ts"))

        // ECDSA signatures differ every time: twenty answers, each with a fresh valid one by
        // the new key. One entry per key stays — the newest by that key, and the original
        // key's (review 2026-12-12, F4: they used to fill the sixteen and push it out).
        var last = ""
        repeat(20) {
            last = v1By(nextKeyPair, "ts", 3, content)
            response = notModified(3, signature = last)
            f.fetch(file("ts"))
        }
        assertEquals(listOf(last, first.entries.single().signature), meta.signatures("ts")!!.entries.map { it.signature })
        assertArrayEquals(content, f.load(file("ts")))
        // The new key is revoked: the copy still reads by the original key's signature.
        assertArrayEquals(content, Fixture(blockTrusting(pubB64)).load(file("ts")))
        assertTrue(storage.exists("ts"))
    }

    @Test
    fun `a record filled by one key before the update gets its other keys' entries back to the front`() = runTest {
        val content = "truststore".toByteArray()
        val f = Fixture(blockTrusting(pubB64, nextPubB64))
        response = signedV1("ts", 3, content)
        assertTrue(f.fetch(file("ts")) is VaultFileResult.Updated)
        val original = meta.signatures("ts")!!.entries.single()
        // As an earlier library left it: fifteen entries by the new key ahead of the original one.
        val polluted = List(15) { SignatureEntry(signature = v1By(nextKeyPair, "ts", 3, content)) } + original
        meta.saveSignatures("ts", meta.signatures("ts")!!.copy(entries = polluted))

        val fresh = v1By(nextKeyPair, "ts", 3, content)
        response = notModified(3, signature = fresh)
        f.fetch(file("ts"))
        assertEquals(listOf(fresh, original.signature), meta.signatures("ts")!!.entries.map { it.signature })
        assertArrayEquals(content, Fixture(blockTrusting(pubB64)).load(file("ts")))
    }

    @Test
    fun `entries sent along with one good signature do not push a recorded signature out of the record`() = runTest {
        val content = "truststore".toByteArray()
        val f = Fixture(blockTrusting(pubB64, nextPubB64))
        response = signedV1("ts", 3, content)
        assertTrue(f.fetch(file("ts")) is VaultFileResult.Updated)
        val recorded = meta.signatures("ts")!!.entries.single()

        // One answer meets the threshold of one with the new key's signature, and fills the
        // rest of the sixteen with entries that verify for nothing: a stranger's signatures and junk.
        val stranger = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val good = SignatureEntry(signature = v1By(nextKeyPair, "ts", 3, content))
        val filler = List(10) { SignatureEntry(signature = v1By(stranger, "ts", 3, content)) } +
            List(5) { SignatureEntry(signature = "AAAA$it") }
        response = VaultFetchResponse(content = ByteArray(0), version = 3, notModified = true, signatures = listOf(good) + filler)
        assertTrue(f.fetch(file("ts")) is VaultFileResult.AlreadyCurrent)

        assertEquals("only the entry that verifies is taken, the recorded one stays behind it",
            listOf(good, recorded), meta.signatures("ts")!!.entries)
        // The new key goes again: the copy still reads by the signature on record.
        assertArrayEquals(content, Fixture(blockTrusting(pubB64)).load(file("ts")))
        assertTrue(storage.exists("ts"))
        assertTrue(removed.isEmpty())
    }

    @Test
    fun `one good signature sent sixteen times does not push a recorded signature out of the record`() = runTest {
        val content = "truststore".toByteArray()
        val f = Fixture(blockTrusting(pubB64, nextPubB64))
        response = signedV1("ts", 3, content)
        assertTrue(f.fetch(file("ts")) is VaultFileResult.Updated)
        val recorded = meta.signatures("ts")!!.entries.single()

        val good = SignatureEntry(signature = v1By(nextKeyPair, "ts", 3, content))
        response = VaultFetchResponse(content = ByteArray(0), version = 3, notModified = true, signatures = List(16) { good })
        assertTrue(f.fetch(file("ts")) is VaultFileResult.AlreadyCurrent)

        assertEquals(listOf(good, recorded), meta.signatures("ts")!!.entries)
        assertArrayEquals(content, Fixture(blockTrusting(pubB64)).load(file("ts")))
    }

    @Test
    fun `a copy the store deleted because it did not open is an integrity failure, also on "not modified"`() = runTest {
        val content = "truststore".toByteArray()
        val f = Fixture(blockTrusting(pubB64, nextPubB64))
        response = signedV1("ts", 3, content)
        assertTrue(f.fetch(file("ts")) is VaultFileResult.Updated)

        // The server sends the new key's signature with "not modified"; reading the copy
        // to check it finds one that does not open, and the store deletes it.
        dropOnLoad = true
        response = notModified(3, signature = v1By(nextKeyPair, "ts", 3, content))
        val result = f.fetch(file("ts"))
        dropOnLoad = false
        assertTrue("the fetch does not call a deleted copy current: $result", result is VaultFileResult.Failed)

        assertFalse(storage.exists("ts"))
        assertEquals("the app hears of it", listOf("ts"), removed.map { it.first })
        assertEquals(VaultFileStatus.INTEGRITY_FAILED, f.status(file("ts")))
        assertNull("no signatures are kept for a copy that is gone", meta.signatures("ts"))
    }

    // ── A copy the storage could not write (review 2026-11-11) ──

    @Test
    fun `a copy the storage could not write leaves the stored one and its signatures in place`() = runTest {
        val f = Fixture(block())
        val first = "flags-v1".toByteArray()
        response = signedV1("flags", 1, first)
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)

        failWrites = true
        val second = "flags-v2".toByteArray()
        response = signedV1("flags", 2, second)
        val failed = f.fetch(file()) as VaultFileResult.Failed

        assertEquals(VaultFileResult.Failed.CODE_STORAGE_FAILED, failed.code)
        assertEquals("the signatures on record are still those of the copy on disk", 1, meta.signatures("flags")!!.version)
        assertArrayEquals("the copy on disk still opens", first, f.load(file()))
        assertTrue("nothing was deleted: $removed", removed.isEmpty())

        failWrites = false
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
        assertArrayEquals(second, f.load(file()))
        assertEquals(2, meta.signatures("flags")!!.version)
    }

    @Test
    fun `the same content under a new version is not relabelled when the write fails`() = runTest {
        val f = Fixture(block())
        val content = "flags".toByteArray()
        response = signedV1("flags", 1, content)
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)

        failWrites = true
        response = signedV1("flags", 2, content)
        val failed = f.fetch(file()) as VaultFileResult.Failed
        assertEquals(VaultFileResult.Failed.CODE_STORAGE_FAILED, failed.code)
        assertEquals(1, storage.getVersion("flags"))
        assertEquals(1, meta.signatures("flags")!!.version)
        assertArrayEquals(content, f.load(file()))
    }

    // ── Signatures name the Config API (v2) ─────────────────────────────

    @Test
    fun `a block with a server scope takes a v2 signature for that scope`() = runTest {
        val content = "flags-v3".toByteArray()
        val f = Fixture(block(serverScope = "prod-tls"))
        response = VaultFetchResponse(
            content = content, version = 3,
            signature = v1("flags", 3, content),                 // the server sends both
            signatureV2 = v2("prod-tls", "flags", 3, content)
        )

        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
        assertEquals("the v2 signature is what is kept with the copy", 2, meta.signatures("flags")!!.scheme)
        assertArrayEquals(content, f.load(file()))
    }

    @Test
    fun `a file signed for another Config API with the same key is refused`() = runTest {
        val content = "staging-flags".toByteArray()
        val f = Fixture(block(serverScope = "prod-tls"))
        response = VaultFetchResponse(content = content, version = 3, signatureV2 = v2("staging-tls", "flags", 3, content))

        val result = f.fetch(file()) as VaultFileResult.Failed

        assertTrue(result.reason, result.reason.contains("signature verification FAILED"))
        assertFalse(storage.exists("flags"))
    }

    @Test
    fun `a block with a server scope refuses a file that has only a v1 signature`() = runTest {
        val content = "flags-v3".toByteArray()
        val f = Fixture(block(serverScope = "prod-tls"))

        response = signedV1("flags", 3, content)
        val missing = f.fetch(file()) as VaultFileResult.Failed
        assertTrue(missing.reason, missing.reason.contains("X-Vault-Signature-V2"))

        // A v1 signature moved into the v2 header is not a v2 signature either.
        response = VaultFetchResponse(content = content, version = 3, signatureV2 = v1("flags", 3, content))
        assertTrue(f.fetch(file()) is VaultFileResult.Failed)
        // Nor are several of them.
        response = VaultFetchResponse(
            content = content, version = 3, signatures = listOf(SignatureEntry("k", v1("flags", 3, content))),
            signaturesV2 = listOf(SignatureEntry("k", v1("flags", 3, content)))
        )
        assertTrue(f.fetch(file()) is VaultFileResult.Failed)
        assertFalse(storage.exists("flags"))
    }

    @Test
    fun `without a server scope v1 is checked as before, whatever v2 headers come along`() = runTest {
        val content = "flags-v3".toByteArray()
        val f = Fixture(block())
        response = VaultFetchResponse(
            content = content, version = 3, signature = v1("flags", 3, content), signatureV2 = "bm90LWEtc2lnbmF0dXJl"
        )
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
        assertEquals(1, meta.signatures("flags")!!.scheme)

        // A v2 signature alone does not pass for v1.
        storage.clear("flags")
        response = VaultFetchResponse(content = content, version = 3, signature = v2("default", "flags", 3, content))
        assertTrue(f.fetch(file()) is VaultFileResult.Failed)
    }

    @Test
    fun `the several-signer v2 header is used like the v1 one`() = runTest {
        val content = "flags-v3".toByteArray()
        val f = Fixture(block(serverScope = "prod-tls"))
        response = VaultFetchResponse(
            content = content, version = 3,
            signaturesV2 = listOf(SignatureEntry("unknown-key", "AAAA"), SignatureEntry(null, v2("prod-tls", "flags", 3, content)))
        )
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
        assertEquals(2, meta.signatures("flags")!!.entries.size)
    }

    @Test
    fun `setting a server scope later sends a v1 copy back to the server`() = runTest {
        val content = "flags-v3".toByteArray()
        response = signedV1("flags", 3, content)
        assertTrue(Fixture(block()).fetch(file()) is VaultFileResult.Updated)

        // The app is updated: the block now names its Config API.
        val scoped = Fixture(block(serverScope = "prod-tls"))
        assertNull("a v1 signature says nothing about the Config API", scoped.load(file()))
        assertEquals(VaultFileStatus.NEEDS_FETCH, scoped.status(file()))
        assertTrue("not deleted: the next fetch replaces it", storage.exists("flags"))

        response = VaultFetchResponse(content = content, version = 3, signatureV2 = v2("prod-tls", "flags", 3, content))
        asked.clear()
        assertTrue(scoped.fetch(file()) is VaultFileResult.AlreadyCurrent)
        assertEquals("asked for the whole file, not 'newer than v3'", listOf(0), asked)
        assertArrayEquals(content, scoped.load(file()))
    }

    // ── The stored copy is verified when it is read ─────────────────────

    @Test
    fun `a fetched file is read back only while its stored signature still verifies`() = runTest {
        val content = "truststore".toByteArray()
        val f = Fixture(block())
        response = signedV1("ts", 1, content)
        assertTrue(f.fetch(file("ts")) is VaultFileResult.Updated)
        assertEquals(VaultFileStatus.AVAILABLE, f.status(file("ts")))
        assertArrayEquals(content, f.load(file("ts")))

        // Someone with access to the app's storage rewrites the copy.
        storage.blobs["ts"] = "attacker-truststore".toByteArray()

        assertNull(f.load(file("ts")))
        assertFalse("the copy is deleted", storage.exists("ts"))
        assertEquals(VaultFileStatus.INTEGRITY_FAILED, f.status(file("ts")))
        assertEquals("ts", removed.single().first)
        assertTrue(removed.single().second, removed.single().second.contains("signature verification failed"))

        // The next fetch brings the real file back and clears the mark.
        assertTrue(f.fetch(file("ts")) is VaultFileResult.Updated)
        assertEquals(VaultFileStatus.AVAILABLE, f.status(file("ts")))
        assertArrayEquals(content, f.load(file("ts")))
    }

    @Test
    fun `another file's signed copy under this file's name is refused`() = runTest {
        val f = Fixture(block())
        response = signedV1("public-notes", 1, "public".toByteArray())
        f.fetch(file("public-notes"))
        response = signedV1("trusted-hosts", 1, "trusted".toByteArray())
        f.fetch(file("trusted-hosts"))

        // Both validly signed — for their own names.
        storage.blobs["trusted-hosts"] = storage.blobs.getValue("public-notes")
        meta.saveSignatures("trusted-hosts", meta.signatures("public-notes"))

        assertNull(f.load(file("trusted-hosts")))
        assertFalse(storage.exists("trusted-hosts"))
        assertArrayEquals("public".toByteArray(), f.load(file("public-notes")))
    }

    @Test
    fun `a copy relabelled with another version is refused`() = runTest {
        val content = "flags".toByteArray()
        val f = Fixture(block())
        response = signedV1("flags", 4, content)
        f.fetch(file())

        // A version nobody signed, planted so that the server's file looks older.
        storage.versions["flags"] = 900_000

        assertNull(f.load(file()))
        assertFalse(storage.exists("flags"))
        assertTrue(removed.single().second, removed.single().second.contains("signed as v4"))
    }

    @Test
    fun `an older signed copy put back with its own signature is the limit of what a device can check`() = runTest {
        // Documented, not hidden: storage rolled back as a whole — the floor
        // of that time included — verifies. The offline lifetime bounds it,
        // and the next fetch replaces it.
        val f = Fixture(block())
        response = signedV1("flags", 1, "old".toByteArray())
        f.fetch(file())
        val oldBlob = storage.blobs.getValue("flags")
        val oldSignatures = meta.signatures("flags")
        response = signedV1("flags", 2, "new".toByteArray())
        f.fetch(file())

        storage.blobs["flags"] = oldBlob
        storage.versions["flags"] = 1
        meta.saveSignatures("flags", oldSignatures)
        meta.wipeVersionFloors()
        meta.raiseVersionFloor("default", "flags", 1)

        assertArrayEquals("old".toByteArray(), f.load(file()))
        assertTrue("…until the server is asked again", f.fetch(file()) is VaultFileResult.Updated)
        assertArrayEquals("new".toByteArray(), f.load(file()))
    }

    @Test
    fun `an older signed copy put back on its own is refused below the version floor`() = runTest {
        // Review 2026-11-17: the entries are bound to their names only, so the
        // v3 copy and its own sig_ entry can come back without the floor.
        val f = Fixture(block())
        response = signedV1("flags", 3, "flags-v3".toByteArray())
        f.fetch(file())
        val oldBlob = storage.blobs.getValue("flags")
        val oldSignatures = meta.signatures("flags")
        response = signedV1("flags", 5, "flags-v5".toByteArray())
        f.fetch(file())
        assertEquals(5, meta.versionFloor("default", "flags"))

        storage.blobs["flags"] = oldBlob
        storage.versions["flags"] = 3
        meta.saveSignatures("flags", oldSignatures)

        val read = f.guard.load(file(), storage, f.router.storedVerifier(file()))
        assertEquals(VaultFileStatus.INTEGRITY_FAILED, (read as VaultFileGuard.Read.Refused).status)
        assertTrue(read.reason, read.reason.contains("v5"))
        assertFalse("the superseded copy is deleted", storage.exists("flags"))
        assertEquals(VaultFileStatus.INTEGRITY_FAILED, f.status(file()))
        assertEquals("the floor is kept", 5, meta.versionFloor("default", "flags"))
    }

    @Test
    fun `a copy stored by an earlier version is not handed out until it is fetched again`() = runTest {
        val content = "flags".toByteArray()
        storage.save("flags", content, 7)                       // 2.1.x: verified at download, no signature kept
        val f = Fixture(block())

        assertNull(f.load(file()))
        assertEquals(VaultFileStatus.NEEDS_FETCH, f.status(file()))
        assertTrue("kept: an upgrade while offline loses nothing", storage.exists("flags"))
        assertTrue(removed.isEmpty())

        response = signedV1("flags", 7, content)
        assertEquals(VaultFileResult.AlreadyCurrent("flags", 7), f.fetch(file()))
        assertEquals("the device asks for the whole file: 'not modified' would bring no signature", listOf(0), asked)
        assertArrayEquals(content, f.load(file()))

        // From then on it asks with its version again.
        response = VaultFetchResponse(content = ByteArray(0), version = 7, notModified = true)
        f.fetch(file())
        assertEquals(listOf(0, 7), asked)
    }

    @Test
    fun `removing the signature record does not make a copy trusted`() = runTest {
        val f = Fixture(block())
        response = signedV1("flags", 1, "real".toByteArray())
        f.fetch(file())

        storage.blobs["flags"] = "attacker".toByteArray()
        meta.saveSignatures("flags", null)

        assertNull(f.load(file()))
        assertEquals(VaultFileStatus.NEEDS_FETCH, f.status(file()))
    }

    @Test
    fun `the same content under a new version keeps the version its signature names`() = runTest {
        val content = "flags".toByteArray()
        val f = Fixture(block())
        response = signedV1("flags", 1, content)
        f.fetch(file())

        // The server bumps the version when a file's policy changes.
        response = signedV1("flags", 2, content)
        assertEquals(VaultFileResult.AlreadyCurrent("flags", 2), f.fetch(file()))
        assertEquals(2, storage.getVersion("flags"))
        assertArrayEquals(content, f.load(file()))
    }

    @Test
    fun `files of an unsigned block are stored and read as before`() = runTest {
        val f = Fixture(block(signed = false))
        response = VaultFetchResponse(content = "plain".toByteArray(), version = 1)
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
        assertNull(meta.signatures("flags"))

        storage.blobs["flags"] = "changed".toByteArray()
        assertArrayEquals("no signature to hold it to", "changed".toByteArray(), f.load(file()))
        assertEquals(VaultFileStatus.AVAILABLE, f.status(file()))
    }

    @Test
    fun `nothing stored is not a failure`() {
        val f = Fixture(block())
        assertNull(f.load(file()))
        assertEquals(VaultFileStatus.NOT_STORED, f.status(file()))
        assertTrue(removed.isEmpty())
    }

    // ── A version nobody could have signed yet ──────────────────────────

    @Test
    fun `a version header far above the stored one is refused`() = runTest {
        val f = Fixture(block(signed = false))
        response = VaultFetchResponse(content = "x".toByteArray(), version = Int.MAX_VALUE)
        val first = f.fetch(file()) as VaultFileResult.Failed
        assertTrue(first.reason, first.reason.contains("more than 1000000 above"))
        assertFalse(storage.exists("flags"))

        response = VaultFetchResponse(content = "x".toByteArray(), version = 1_000_000)
        assertTrue("a first version up to the bound is fine", f.fetch(file()) is VaultFileResult.Updated)
        response = VaultFetchResponse(content = "y".toByteArray(), version = 2_000_001)
        assertTrue(f.fetch(file()) is VaultFileResult.Failed)
        response = VaultFetchResponse(content = "y".toByteArray(), version = 2_000_000)
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
    }

    // ── Offline lifetime ────────────────────────────────────────────────

    private val sevenDays = TimeUnit.DAYS.toMillis(7)

    @Test
    fun `a file is readable for its offline lifetime after the server last confirmed it`() = runTest {
        val content = "secret".toByteArray()
        val f = Fixture(block())
        val secret = file("secret", maxOfflineAgeMs = sevenDays)
        response = signedV1("secret", 1, content)
        f.fetch(secret)

        now += sevenDays - 1
        assertArrayEquals(content, f.load(secret))

        now += 2
        assertNull("a device that never came back online stops reading the file", f.load(secret))
        assertEquals(VaultFileStatus.STALE, f.status(secret))
        assertTrue("kept unless the file asks for a wipe", storage.exists("secret"))
        assertEquals(VaultFileStatus.STALE, f.guard.beforeUnlock(secret, storage)!!.status)

        // The server says "you have the current version": readable again.
        response = VaultFetchResponse(content = ByteArray(0), version = 1, notModified = true)
        assertTrue(f.fetch(secret) is VaultFileResult.AlreadyCurrent)
        assertArrayEquals(content, f.load(secret))
        assertNull(f.guard.beforeUnlock(secret, storage))
    }

    @Test
    fun `a failed fetch confirms nothing`() = runTest {
        val f = Fixture(block())
        val secret = file("secret", maxOfflineAgeMs = sevenDays)
        response = signedV1("secret", 1, "secret".toByteArray())
        f.fetch(secret)
        now += sevenDays + 1

        // An answer that does not verify is not the server's confirmation.
        response = VaultFetchResponse(content = "forged".toByteArray(), version = 2, signature = v1("secret", 2, "other".toByteArray()))
        assertTrue(f.fetch(secret) is VaultFileResult.Failed)
        assertNull(f.load(secret))
        assertEquals(VaultFileStatus.STALE, f.status(secret))
    }

    @Test
    fun `wipeWhenStale deletes the copy, on read or on the periodic sweep`() = runTest {
        val f = Fixture(block())
        val secret = file("secret", maxOfflineAgeMs = sevenDays, wipeWhenStale = true)
        val kept = file("kept", maxOfflineAgeMs = sevenDays)
        response = signedV1("secret", 1, "secret".toByteArray())
        f.fetch(secret)
        response = signedV1("kept", 1, "kept".toByteArray())
        f.fetch(kept)

        f.guard.sweep(listOf(secret, kept)) { storage }
        assertTrue("not stale yet", storage.exists("secret"))

        now += sevenDays + 1
        f.guard.sweep(listOf(secret, kept)) { storage }

        assertFalse(storage.exists("secret"))
        assertTrue("only files that asked for it are deleted", storage.exists("kept"))
        assertEquals("the app can tell why it is gone", VaultFileStatus.STALE, f.status(secret))
        assertEquals("secret", removed.single().first)

        // …and on read, for a file the sweep has not seen.
        response = signedV1("secret", 1, "secret".toByteArray())
        f.fetch(secret)
        now += sevenDays + 1
        assertNull(f.load(secret))
        assertFalse(storage.exists("secret"))
    }

    @Test
    fun `a copy with no confirmation on record counts as stale once a limit is set`() = runTest {
        storage.save("secret", "secret".toByteArray(), 1)       // stored before the app set a limit
        val f = Fixture(block(signed = false))
        assertArrayEquals("no limit: unlimited, as before", "secret".toByteArray(), f.load(file("secret")))
        assertNull(f.load(file("secret", maxOfflineAgeMs = sevenDays)))
        assertEquals(VaultFileStatus.STALE, f.status(file("secret", maxOfflineAgeMs = sevenDays)))
    }

    @Test
    fun `the config's default applies unless the file sets its own`() = runTest {
        val f = Fixture(block(signed = false), defaultMaxAgeMs = sevenDays)
        response = VaultFetchResponse(content = "a".toByteArray(), version = 1)
        f.fetch(file("a"))
        f.fetch(file("b"))
        f.fetch(file("c"))
        now += sevenDays + 1

        assertNull("the default", f.load(file("a")))
        assertArrayEquals("its own, longer limit", "a".toByteArray(), f.load(file("b", maxOfflineAgeMs = 2 * sevenDays)))
        assertArrayEquals("0 = no limit for this file", "a".toByteArray(), f.load(file("c", maxOfflineAgeMs = 0)))
    }

    @Test
    fun `a confirmation that lies ahead of the clock needs a new one, and deletes nothing`() = runTest {
        val f = Fixture(block(signed = false))
        val secret = file("secret", maxOfflineAgeMs = sevenDays, wipeWhenStale = true)
        response = VaultFetchResponse(content = "s".toByteArray(), version = 1)
        f.fetch(secret)                       // confirmed while the clock ran 30 days ahead
        now -= TimeUnit.DAYS.toMillis(30)     // the trusted clock was corrected downwards

        // Counted from a time in the future the copy would stay "fresh" for 37 days.
        assertNull(f.load(secret))
        assertEquals(VaultFileStatus.STALE, f.status(secret))
        assertEquals(VaultFileStatus.STALE, f.guard.beforeUnlock(secret, storage)!!.status)
        f.guard.sweep(listOf(secret)) { storage }
        assertTrue("a time that cannot be trusted proves no staleness: not wiped", storage.exists("secret"))
        assertTrue(removed.isEmpty())

        // The server confirms it again: the record is the clock's time, readable again.
        response = VaultFetchResponse(content = ByteArray(0), version = 1, notModified = true)
        f.fetch(secret)
        assertEquals(now, meta.confirmedAt("secret"))
        assertArrayEquals("s".toByteArray(), f.load(secret))
    }

    @Test
    fun `a trusted clock that restarts a little behind is not a confirmation in the future`() = runTest {
        val f = Fixture(block(signed = false))
        val secret = file("secret", maxOfflineAgeMs = sevenDays)
        response = VaultFetchResponse(content = "s".toByteArray(), version = 1)
        f.fetch(secret)
        // After a reboot the trusted clock resumes from its persisted reference, up to one step behind.
        now -= io.github.umutcansu.pinvault.ssl.TrustedClock.PERSIST_STEP_MS
        assertArrayEquals("s".toByteArray(), f.load(secret))
    }

    // ── A Keystore that cannot be read is not a verdict ─────────────────

    private class UnreadableMeta(private val inner: VaultFileMeta) : VaultFileMeta by inner {
        var unreadable = false
        private fun check() { if (unreadable) throw StoreUnreadableException("locked", null) }
        override fun signatures(key: String): StoredSignatures? { check(); return inner.signatures(key) }
        override fun confirmedAt(key: String): Long { check(); return inner.confirmedAt(key) }
        override fun problem(key: String): VaultFileStatus? { check(); return inner.problem(key) }
        override fun versionFloor(configApiId: String, key: String): Int { check(); return inner.versionFloor(configApiId, key) }
    }

    @Test
    fun `while the storage is unreadable nothing is handed out and nothing is deleted`() = runTest {
        val locked = UnreadableMeta(meta)
        val f = Fixture(block(), meta = locked)
        val secret = file("secret", maxOfflineAgeMs = sevenDays, wipeWhenStale = true)
        response = signedV1("secret", 1, "secret".toByteArray())
        f.fetch(secret)

        locked.unreadable = true
        assertNull(f.load(secret))
        assertEquals(VaultFileStatus.STORAGE_UNAVAILABLE, f.status(secret))
        assertEquals(VaultFileStatus.STORAGE_UNAVAILABLE, f.guard.beforeUnlock(secret, storage)!!.status)
        f.guard.sweep(listOf(secret)) { storage }
        assertTrue("'cannot read when it was confirmed' is not 'never confirmed'", storage.exists("secret"))
        assertTrue(removed.isEmpty())

        locked.unreadable = false
        assertArrayEquals("secret".toByteArray(), f.load(secret))
    }

    // ── Version floor: what was verified once is not undercut (review 2026-11-14) ──

    /** What `PinVault.clearFile` does. */
    private fun Fixture.clear(file: VaultFileConfig) {
        storage.clear(file.key)
        guard.forget(file.key)
    }

    @Test
    fun `after a clear an older signed version is refused, the same and a newer one are taken`() = runTest {
        val f = Fixture(block())
        response = signedV1("flags", 5, "flags-v5".toByteArray())
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)

        // The copy is gone; whoever answers the download serves an old,
        // validly signed version of the file.
        f.clear(file())
        response = signedV1("flags", 3, "flags-v3".toByteArray())
        val refused = f.fetch(file()) as VaultFileResult.Failed
        assertEquals(VaultFileResult.Failed.CODE_VERSION_REJECTED, refused.code)
        assertTrue(refused.reason, refused.reason.contains("already seen v5"))
        assertFalse(storage.exists("flags"))

        // The same version again is the file coming back, not a downgrade.
        response = signedV1("flags", 5, "flags-v5".toByteArray())
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
        assertArrayEquals("flags-v5".toByteArray(), f.load(file()))

        f.clear(file())
        response = signedV1("flags", 6, "flags-v6".toByteArray())
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
        assertEquals(6, meta.versionFloor("default", "flags"))
    }

    @Test
    fun `the floor outlives a copy deleted for its offline lifetime`() = runTest {
        val f = Fixture(block())
        val secret = file("secret", maxOfflineAgeMs = sevenDays, wipeWhenStale = true)
        response = signedV1("secret", 5, "secret-v5".toByteArray())
        f.fetch(secret)

        now += sevenDays + 1
        f.guard.sweep(listOf(secret)) { storage }
        assertFalse("wipeWhenStale deleted the copy", storage.exists("secret"))

        response = signedV1("secret", 4, "secret-v4".toByteArray())
        assertEquals(VaultFileResult.Failed.CODE_VERSION_REJECTED, (f.fetch(secret) as VaultFileResult.Failed).code)
        response = signedV1("secret", 5, "secret-v5".toByteArray())
        assertTrue(f.fetch(secret) is VaultFileResult.Updated)
    }

    @Test
    fun `the floor outlives a copy deleted for failing its check`() = runTest {
        val f = Fixture(block())
        response = signedV1("flags", 5, "flags-v5".toByteArray())
        f.fetch(file())

        // Rewritten on disk: the read deletes it.
        storage.save("flags", "rewritten".toByteArray(), 5)
        assertNull(f.load(file()))
        assertFalse(storage.exists("flags"))

        response = signedV1("flags", 2, "flags-v2".toByteArray())
        assertEquals(VaultFileResult.Failed.CODE_VERSION_REJECTED, (f.fetch(file()) as VaultFileResult.Failed).code)
    }

    @Test
    fun `the floor outlives a revocation wipe`() = runTest {
        val f = Fixture(block())
        response = signedV1("flags", 5, "flags-v5".toByteArray())
        f.fetch(file())

        // What wipeVaultFilesOnRevocation() and unenroll(…, wipeVaultFiles = true) do.
        VaultFileWipe.wipe(setOf("default"), listOf(file()), { storage }, userAuthKeys = null)
        f.guard.forget("flags")
        assertFalse(storage.exists("flags"))

        response = signedV1("flags", 4, "flags-v4".toByteArray())
        assertEquals(VaultFileResult.Failed.CODE_VERSION_REJECTED, (f.fetch(file()) as VaultFileResult.Failed).code)
        response = signedV1("flags", 5, "flags-v5".toByteArray())
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
    }

    @Test
    fun `a file fetched without signature verification has no floor`() = runTest {
        val f = Fixture(block(signed = false))
        response = VaultFetchResponse(content = "flags-v5".toByteArray(), version = 5)
        f.fetch(file())
        assertEquals("nothing vouched for that version", 0, meta.versionFloor("default", "flags"))

        f.clear(file())
        response = VaultFetchResponse(content = "flags-v3".toByteArray(), version = 3)
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
    }

    @Test
    fun `a floor that cannot be read is not no floor`() = runTest {
        val locked = UnreadableMeta(meta)
        val f = Fixture(block(), meta = locked)
        response = signedV1("flags", 5, "flags-v5".toByteArray())
        f.fetch(file())
        f.clear(file())

        locked.unreadable = true
        response = signedV1("flags", 3, "flags-v3".toByteArray())
        assertTrue(f.fetch(file()) is VaultFileResult.Failed)
        assertFalse("the older version was not stored while the floor could not be read", storage.exists("flags"))
    }

    @Test
    fun `the stored record keeps a floor through clear and gives it up only to the wipe`() {
        val prefs = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
            .getSharedPreferences("vault-meta-floor-test", android.content.Context.MODE_PRIVATE)
        val record = VaultFileMeta.Persistent(prefs)
        // Names are free text: a space or a line break must not split an entry.
        val oddKey = "quarterly report\nv2"

        record.raiseVersionFloor("default", "flags", 5)
        record.raiseVersionFloor("prod tls", oddKey, 7)
        record.raiseVersionFloor("default", "flags", 3)
        record.saveSignatures("flags", StoredSignatures(5, 1, listOf(SignatureEntry(signature = "c2ln"))))
        record.clear("flags")

        val reopened = VaultFileMeta.Persistent(prefs)
        assertNull(reopened.signatures("flags"))
        assertEquals("never lowered, kept through clear", 5, reopened.versionFloor("default", "flags"))
        assertEquals(7, reopened.versionFloor("prod tls", oddKey))
        assertEquals("a floor belongs to one Config API's file", 0, reopened.versionFloor("other", "flags"))

        reopened.wipeVersionFloors()
        assertEquals(0, reopened.versionFloor("default", "flags"))
        assertEquals(0, reopened.versionFloor("prod tls", oddKey))
    }

    // ── A signing-key set that vanished is not "the compiled-in keys" (review 2026-11-14) ──

    private val recovery = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()

    /** The key-set version the block's config store remembers; null = none. */
    private var rememberedKeySet: Int? = null

    /** The block's trust with recovery keys, told where the remembered version is. No set applied: its entry is gone. */
    private fun rotatingTrust() = SignatureTrust(
        "default", listOf(pubB64), 1, listOf(Base64.encodeToString(recovery.public.encoded, Base64.NO_WRAP)), 1, store = null
    ).also { it.rememberKeySetVersion { rememberedKeySet } }

    private fun keySet(version: Int, keys: List<String>): io.github.umutcansu.pinvault.model.SignedKeySet {
        val payload = """{"type":"${SignatureTrust.KEY_SET_TYPE}","version":$version,"keys":[${keys.joinToString(",") { "\"$it\"" }}]}"""
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(recovery.private)
            update(payload.toByteArray(Charsets.UTF_8))
            Base64.encodeToString(sign(), Base64.NO_WRAP)
        }
        return io.github.umutcansu.pinvault.model.SignedKeySet(payload, listOf(SignatureEntry(signature = signature)))
    }

    @Test
    fun `while the signing-key set is missing a vault file is not fetched`() = runTest {
        val f = Fixture(block(), trust = rotatingTrust())
        rememberedKeySet = 2
        response = signedV1("flags", 1, "flags".toByteArray())

        val result = f.fetch(file()) as VaultFileResult.Failed

        assertTrue(result.reason, result.reason.contains("signing-key set v2"))
        assertEquals(VaultFileResult.Failed.CODE_SIGNATURE_INVALID, result.code)
        assertTrue("the server was not even asked", asked.isEmpty())
        assertFalse(storage.exists("flags"))
    }

    @Test
    fun `while the signing-key set is missing a stored copy is kept but not handed out`() = runTest {
        val trust = rotatingTrust()
        val f = Fixture(block(), trust = trust)
        val content = "flags".toByteArray()
        response = signedV1("flags", 1, content)
        assertTrue(f.fetch(file()) is VaultFileResult.Updated)
        assertArrayEquals(content, f.load(file()))

        // The set's entry is removed; the config store still remembers v2.
        rememberedKeySet = 2

        assertNull(f.load(file()))
        assertEquals(VaultFileStatus.STORAGE_UNAVAILABLE, f.status(file()))
        val beforeUnlock = f.guard.beforeUnlock(file(), storage, f.router.storedVerifier(file()))!!
        assertEquals(VaultFileStatus.STORAGE_UNAVAILABLE, beforeUnlock.status)
        assertTrue(beforeUnlock.reason, beforeUnlock.reason.contains("signing-key set v2"))
        assertTrue("it may be perfectly good: not deleted", storage.exists("flags"))
        assertTrue(removed.isEmpty())
        assertEquals("its signatures stay on record", 1, meta.signatures("flags")!!.version)

        // The next config update brings set v2 (the file's key is still in it): the copy reads again.
        assertTrue(trust.applyKeySetUpdate(keySet(2, listOf(pubB64))))
        assertArrayEquals(content, f.load(file()))
        assertEquals(VaultFileStatus.AVAILABLE, f.status(file()))
    }

    @Test
    fun `once the set is back a copy signed by a key it revoked goes`() = runTest {
        val trust = rotatingTrust()
        val f = Fixture(block(), trust = trust)
        response = signedV1("flags", 1, "flags".toByteArray())
        f.fetch(file())
        rememberedKeySet = 2
        assertNull(f.load(file()))
        assertTrue(storage.exists("flags"))

        // Set v2 lists another key only: the copy's signer was revoked.
        val other = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        assertTrue(trust.applyKeySetUpdate(keySet(2, listOf(Base64.encodeToString(other.public.encoded, Base64.NO_WRAP)))))

        assertNull(f.load(file()))
        assertFalse("now it is known to be signed by a revoked key", storage.exists("flags"))
        assertEquals(VaultFileStatus.INTEGRITY_FAILED, f.status(file()))
    }

    @Test
    fun `a file with a signature key of its own does not wait for the block's key set`() = runTest {
        val f = Fixture(block(), trust = rotatingTrust())
        rememberedKeySet = 2
        val own = VaultFileConfig(key = "flags", endpoint = "api/v1/vault/flags", configApiId = "default", signaturePublicKey = pubB64)
        val content = "flags".toByteArray()
        response = signedV1("flags", 1, content)

        assertTrue(f.fetch(own) is VaultFileResult.Updated)
        assertArrayEquals(content, f.load(own))
    }

    // ── The served encryption may not be weaker than the declared one ──

    @Test
    fun `an end_to_end file the server serves as plain is refused`() = runTest {
        val f = Fixture(block(signed = false))
        val e2e = VaultFileConfig(
            key = "e2e", endpoint = "api/v1/vault/e2e", configApiId = "default",
            encryption = io.github.umutcansu.pinvault.model.VaultFileEncryption.END_TO_END
        )
        for (served in listOf("plain", "at_rest", "PLAIN")) {
            response = VaultFetchResponse(content = "secret in the clear".toByteArray(), version = 1, encryption = served)
            val result = f.fetch(e2e) as VaultFileResult.Failed
            assertTrue(result.reason, result.reason.contains("for an end_to_end file; refused"))
            assertFalse(storage.exists("e2e"))
        }
    }
}
