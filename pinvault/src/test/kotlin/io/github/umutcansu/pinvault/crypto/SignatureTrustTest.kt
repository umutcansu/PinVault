package io.github.umutcansu.pinvault.crypto

import android.content.Context
import com.google.gson.Gson
import io.github.umutcansu.pinvault.model.SignatureEntry
import io.github.umutcansu.pinvault.model.SignedKeySet
import io.github.umutcansu.pinvault.store.SigningKeyStore
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/**
 * [SignatureTrust]: several trusted keys, m-of-n, and signing-key sets signed
 * by offline recovery keys (rotation and revocation without an app update).
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class SignatureTrustTest {

    private val gson = Gson()

    private fun ecKeyPair(): KeyPair = KeyPairGenerator.getInstance("EC")
        .apply { initialize(ECGenParameterSpec("secp256r1")) }
        .generateKeyPair()

    private val a = ecKeyPair()
    private val b = ecKeyPair()
    private val c = ecKeyPair()
    private val recovery = ecKeyPair()
    private val recovery2 = ecKeyPair()

    private fun KeyPair.pub(): String = Base64.getEncoder().encodeToString(public.encoded)
    private fun KeyPair.id(): String =
        Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(public.encoded))

    private fun KeyPair.sign(payload: String): String {
        val s = Signature.getInstance("SHA256withECDSA")
        s.initSign(private)
        s.update(payload.toByteArray(Charsets.UTF_8))
        return Base64.getEncoder().encodeToString(s.sign())
    }

    private fun KeyPair.entry(payload: String, keyId: String? = id()) = SignatureEntry(keyId, sign(payload))

    private fun keySet(
        version: Int,
        keys: List<String>,
        signers: List<KeyPair> = listOf(recovery),
        required: Int? = null,
        type: String = SignatureTrust.KEY_SET_TYPE
    ): SignedKeySet {
        val body = linkedMapOf<String, Any>("type" to type, "version" to version, "keys" to keys)
        if (required != null) body["requiredSignatures"] = required
        val payload = gson.toJson(body)
        return SignedKeySet(payload, signers.map { it.entry(payload) })
    }

    private fun newStore(name: String = "signing-keys-test"): SigningKeyStore {
        val prefs = RuntimeEnvironment.getApplication().getSharedPreferences(name, Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        return SigningKeyStore.createForTest(prefs)
    }

    private fun trust(
        keys: List<String> = listOf(a.pub()),
        required: Int = 1,
        recoveryKeys: List<String> = listOf(recovery.pub()),
        recoveryRequired: Int = 1,
        store: SigningKeyStore? = null
    ) = SignatureTrust("default", keys, required, recoveryKeys, recoveryRequired, store)

    private val payload = """{"version":3,"pins":[],"issuedAt":1,"expiresAt":2}"""

    // ── Several keys, m-of-n ────────────────────────────────────────────────

    @Test
    fun `a single trusted key accepts its own signature and nothing else`() {
        val t = trust(recoveryKeys = emptyList())
        assertTrue(t.verifyConfig(payload, listOf(a.entry(payload))).ok)
        assertFalse(t.verifyConfig(payload, listOf(b.entry(payload))).ok)
        assertFalse(t.verifyConfig(payload + " ", listOf(a.entry(payload))).ok)
    }

    @Test
    fun `any of several trusted keys may sign when one signature is required`() {
        val t = trust(keys = listOf(a.pub(), b.pub()), recoveryKeys = emptyList())
        val result = t.verifyConfig(payload, listOf(b.entry(payload)))
        assertTrue(result.ok)
        assertEquals(listOf(b.id()), result.signedBy)
        assertEquals(listOf(b.id()), t.status().lastConfigSignedBy)
    }

    @Test
    fun `a wrong or missing keyId hint does not turn a good signature bad`() {
        val t = trust(keys = listOf(a.pub(), b.pub()), recoveryKeys = emptyList())
        assertTrue(t.verifyConfig(payload, listOf(b.entry(payload, keyId = a.id()))).ok)
        assertTrue(t.verifyConfig(payload, listOf(b.entry(payload, keyId = null))).ok)
    }

    @Test
    fun `m-of-n counts distinct keys, not signatures`() {
        val t = trust(keys = listOf(a.pub(), b.pub(), c.pub()), required = 2, recoveryKeys = emptyList())
        val byA = a.entry(payload)

        val one = t.verifyConfig(payload, listOf(byA, byA))
        assertFalse("the same key twice is still one signer", one.ok)
        assertTrue(one.detail, one.detail.contains("1 of 2 required signatures valid"))

        val two = t.verifyConfig(payload, listOf(byA, c.entry(payload)))
        assertTrue(two.ok)
        assertEquals(setOf(a.id(), c.id()), two.signedBy.toSet())
    }

    // ── Signing-key sets ────────────────────────────────────────────────────

    @Test
    fun `a recovery-signed key set replaces the compiled-in keys and revokes the old one`() {
        val store = newStore()
        val t = trust(store = store)

        t.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub())))

        assertTrue("the new key is trusted", t.verifyConfig(payload, listOf(b.entry(payload))).ok)
        val old = t.verifyConfig(payload, listOf(a.entry(payload)))
        assertFalse("the key left out of the set is revoked", old.ok)
        assertTrue(old.detail, old.detail.contains("revoked by signing-key set v1"))

        val status = t.status()
        assertEquals(1, status.keySetVersion)
        assertEquals(listOf(b.id()), status.trustedKeyIds)
        assertEquals(listOf(recovery.id()), status.recoveryKeyIds)
    }

    @Test
    fun `nothing verifies while the key set this device remembers is gone`() {
        // Set v2 revoked key A. Its entry was then removed from storage: this
        // trust starts with no set, and the config store still says "v2".
        val t = trust(keys = listOf(a.pub(), b.pub()), store = newStore())
        t.rememberKeySetVersion { 2 }
        val payload = """{"version":1}"""

        assertEquals(2, t.missingKeySet())
        val byRevoked = t.verifyConfig(payload, listOf(a.entry(payload)))
        assertFalse("the compiled-in keys are not a fallback", byRevoked.ok)
        assertTrue(byRevoked.detail, byRevoked.detail.contains("signing-key set v2"))
        assertFalse("fail closed: a key that is still good waits for the set too", t.verifyConfig(payload, listOf(b.entry(payload))).ok)
        assertFalse(t.verifyVaultFile("flags", 1, "x".toByteArray(), listOf(b.entry(ConfigSignatureVerifier.vaultCanonical("flags", 1, "x".toByteArray())))).ok)

        // An older set put back does not do: v1 still trusted key A.
        assertTrue(t.applyKeySetUpdate(keySet(1, listOf(a.pub(), b.pub()))))
        assertEquals(2, t.missingKeySet())
        assertTrue(t.missingKeySetReason()!!.contains("only v1 is on record"))
        assertFalse(t.verifyConfig(payload, listOf(a.entry(payload))).ok)

        // The set comes back: its keys verify, the one it revoked does not.
        assertTrue(t.applyKeySetUpdate(keySet(2, listOf(b.pub()))))
        assertNull(t.missingKeySet())
        assertTrue(t.verifyConfig(payload, listOf(b.entry(payload))).ok)
        assertFalse(t.verifyConfig(payload, listOf(a.entry(payload))).ok)
    }

    @Test
    fun `a trust nobody told of a remembered key set misses none`() {
        // A fresh install, a per-file key, a block without recovery keys.
        val t = trust()
        val payload = """{"version":1}"""
        assertNull(t.missingKeySet())
        assertNull(t.missingKeySetReason())
        assertTrue(t.verifyConfig(payload, listOf(a.entry(payload))).ok)
        t.rememberKeySetVersion { 0 }
        assertNull("version 0 is the compiled-in keys", t.missingKeySet())
    }

    @Test
    fun `an applied key set survives a new process and is re-verified on load`() {
        val store = newStore()
        trust(store = store).applyKeySetUpdate(keySet(version = 2, keys = listOf(b.pub())))

        val reloaded = trust(store = store)
        assertEquals(2, reloaded.keySetVersion())
        assertEquals(listOf(b.pub()), reloaded.trustedKeys())

        // A build shipping different recovery keys no longer vouches for the
        // stored set → back to its own compiled-in keys.
        val otherBuild = trust(store = store, recoveryKeys = listOf(recovery2.pub()))
        assertEquals(0, otherBuild.keySetVersion())
        assertEquals(listOf(a.pub()), otherBuild.trustedKeys())
    }

    @Test
    fun `an older or equal key set is ignored`() {
        val t = trust(store = newStore())
        t.applyKeySetUpdate(keySet(version = 3, keys = listOf(b.pub())))
        t.applyKeySetUpdate(keySet(version = 2, keys = listOf(c.pub())))
        t.applyKeySetUpdate(keySet(version = 3, keys = listOf(c.pub())))
        assertEquals(3, t.keySetVersion())
        assertEquals(listOf(b.pub()), t.trustedKeys())
    }

    @Test
    fun `a key set signed by a signing key instead of a recovery key is rejected`() {
        val store = newStore()
        val t = trust(store = store)
        try {
            // Whoever stole signing key A tries to trust their own key C.
            t.applyKeySetUpdate(keySet(version = 9, keys = listOf(c.pub()), signers = listOf(a)))
            fail("expected SecurityException")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("0 of 1 required recovery signature"))
        }
        assertEquals(0, t.keySetVersion())
        assertNull("nothing may be persisted", store.load("default"))
    }

    @Test
    fun `malformed key sets are rejected`() {
        val cases = mapOf(
            "wrong type" to keySet(version = 1, keys = listOf(b.pub()), type = "something-else"),
            "no keys" to keySet(version = 1, keys = emptyList()),
            "recovery key as signing key" to keySet(version = 1, keys = listOf(b.pub(), recovery.pub())),
            "more signatures than keys" to keySet(version = 1, keys = listOf(b.pub()), required = 2),
            "zero version" to keySet(version = 0, keys = listOf(b.pub()))
        )
        for ((name, set) in cases) {
            val t = trust(store = newStore())
            try {
                t.applyKeySetUpdate(set)
                fail("$name: expected SecurityException")
            } catch (_: SecurityException) {
                assertEquals("$name: nothing applied", 0, t.keySetVersion())
            }
        }
    }

    @Test
    fun `a key set can raise the signature count but never lower it below the app's`() {
        val raised = trust(keys = listOf(a.pub()), store = newStore())
        raised.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub(), c.pub()), required = 2))
        assertEquals(2, raised.requiredSignatures())

        val floor = trust(keys = listOf(a.pub(), b.pub()), required = 2, store = newStore())
        floor.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub(), c.pub()), required = 1))
        assertEquals(2, floor.requiredSignatures())
    }

    @Test
    fun `a key set is ignored when the app configured no recovery keys`() {
        val t = trust(recoveryKeys = emptyList(), store = newStore())
        t.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub())))
        assertEquals(listOf(a.pub()), t.trustedKeys())
        assertEquals(0, t.keySetVersion())
    }

    @Test
    fun `two required recovery signatures need two distinct recovery keys`() {
        val t = trust(
            recoveryKeys = listOf(recovery.pub(), recovery2.pub()),
            recoveryRequired = 2,
            store = newStore()
        )
        try {
            t.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub())))
            fail("expected SecurityException")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("1 of 2 required recovery signature"))
        }
        t.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub()), signers = listOf(recovery, recovery2)))
        assertEquals(1, t.keySetVersion())
    }

    @Test
    fun `vault canonical signatures follow the same trust`() {
        val t = trust(keys = listOf(a.pub(), b.pub()), required = 2, recoveryKeys = emptyList())
        val content = "bytes".toByteArray()
        val canonical = ConfigSignatureVerifier.vaultCanonical("f", 4, content)
        assertFalse(t.verifyVaultFile("f", 4, content, listOf(a.entry(canonical))).ok)
        assertTrue(t.verifyVaultFile("f", 4, content, listOf(a.entry(canonical), b.entry(canonical))).ok)
    }

    // ── Canonical keys ──────────────────────────────────────────────────────

    private fun KeyPair.pem(): String =
        "-----BEGIN PUBLIC KEY-----\n" +
            Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(public.encoded) +
            "\n-----END PUBLIC KEY-----\n"

    @Test
    fun `two spellings of one key are one signer, so they cannot satisfy 2-of-n alone`() {
        // Same key as single-line Base64, with a trailing newline, and as PEM.
        val t = trust(keys = listOf(a.pub(), a.pub() + "\n", a.pem(), b.pub()), required = 2, recoveryKeys = emptyList())
        assertEquals(2, t.trustedKeys().size)

        // Two different signatures from the one private key.
        val result = t.verifyConfig(payload, listOf(a.entry(payload, keyId = null), a.entry(payload, keyId = null)))
        assertFalse("one private key must not count twice", result.ok)
        assertTrue(t.verifyConfig(payload, listOf(a.entry(payload), b.entry(payload))).ok)
    }

    @Test
    fun `a recovery key spelled differently is still refused as a signing key`() {
        val t = trust(store = newStore())
        try {
            t.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub(), recovery.pem())))
            fail("expected SecurityException")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("recovery key may not be a signing key"))
        }
    }

    @Test
    fun `malformed configured keys fail closed instead of looking unsigned`() {
        val t = SignatureTrust("default", listOf("not-a-key"), 1, emptyList(), 1, null as SigningKeyStore?)
        assertTrue("a configured block stays enabled", t.isEnabled)
        assertFalse(t.verifyConfig(payload, listOf(a.entry(payload))).ok)
    }

    @Test
    fun `the stored set round-trips as the model class and survives a config wipe`() {
        val prefs = RuntimeEnvironment.getApplication().getSharedPreferences("keyset-roundtrip", Context.MODE_PRIVATE)
        prefs.edit().clear().commit()
        val store = SigningKeyStore.createForTest(prefs)
        val set = keySet(version = 4, keys = listOf(b.pub()))
        store.save("default", set)
        assertEquals(set, store.load("default"))

        // Wiping the CONFIG store touches a different file. The key set, and
        // the revocation in it, stays.
        io.github.umutcansu.pinvault.store.CertificateConfigStore.createForTest(
            RuntimeEnvironment.getApplication().getSharedPreferences("ssl_cert_config_default", Context.MODE_PRIVATE)
        ).wipeAll()
        assertEquals(4, trust(store = store).keySetVersion())
    }

    // ── A key set may name the Config API it is for (C5) ────────────────

    private fun scopedKeySet(version: Int, keys: List<String>, configApiId: String?): SignedKeySet {
        val body = linkedMapOf<String, Any>("type" to SignatureTrust.KEY_SET_TYPE, "version" to version, "keys" to keys)
        if (configApiId != null) body["configApiId"] = configApiId
        val payload = gson.toJson(body)
        return SignedKeySet(payload, listOf(recovery.entry(payload)))
    }

    @Test
    fun `a key set made for another Config API is refused by a scoped block`() {
        val t = SignatureTrust("default", listOf(a.pub()), 1, listOf(recovery.pub()), 1, newStore(), serverScope = "prod-tls")
        try {
            t.applyKeySetUpdate(scopedKeySet(1, listOf(b.pub()), configApiId = "staging-tls"))
            fail("a set for staging must not replace prod's keys")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("made for Config API 'staging-tls'"))
        }
        assertEquals(0, t.keySetVersion())

        assertTrue(t.applyKeySetUpdate(scopedKeySet(1, listOf(b.pub()), configApiId = "prod-tls")))
        assertTrue("a set that names no Config API is accepted as before",
            t.applyKeySetUpdate(scopedKeySet(2, listOf(c.pub()), configApiId = null)))
        assertEquals(2, t.keySetVersion())
    }

    // A server relays ONE set to all of its Config APIs: a set that is bound at
    // all has to name each of them (configApiIds).
    @Test
    fun `a key set may list every Config API it is for`() {
        fun listed(version: Int, key: String, vararg ids: String, single: String? = null): SignedKeySet {
            val body = linkedMapOf<String, Any>("type" to SignatureTrust.KEY_SET_TYPE, "version" to version, "keys" to listOf(key), "configApiIds" to ids.toList())
            if (single != null) body["configApiId"] = single
            val payload = gson.toJson(body)
            return SignedKeySet(payload, listOf(recovery.entry(payload)))
        }
        val tls = SignatureTrust("default", listOf(a.pub()), 1, listOf(recovery.pub()), 1, newStore(), serverScope = "prod-tls")
        // Another block of the same app (its own id, so its own stored set).
        val mtls = SignatureTrust("mtls", listOf(a.pub()), 1, listOf(recovery.pub()), 1, newStore(), serverScope = "prod-mtls")
        val set = listed(1, b.pub(), "prod-tls", "prod-mtls")
        assertTrue(tls.applyKeySetUpdate(set))
        assertTrue("the same set serves the server's other Config API", mtls.applyKeySetUpdate(set))

        try {
            tls.applyKeySetUpdate(listed(2, c.pub(), "staging-tls", "staging-mtls"))
            fail("a set that lists only another deployment's Config APIs must be refused")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("made for Config API 'staging-tls', 'staging-mtls'"))
        }
        assertEquals(1, tls.keySetVersion())
        assertTrue("the single field still counts beside the list", tls.applyKeySetUpdate(listed(2, c.pub(), "other", single = "prod-tls")))
    }

    @Test
    fun `a block without serverScope ignores the field`() {
        val t = SignatureTrust("default", listOf(a.pub()), 1, listOf(recovery.pub()), 1, newStore())
        assertTrue(t.applyKeySetUpdate(scopedKeySet(1, listOf(b.pub()), configApiId = "anything")))
    }

    @Test
    fun `the trust anchors' fingerprint changes only with the compiled-in keys`() {
        val base = trust().anchorsFingerprint()
        assertEquals("the same anchors, whatever the block", base,
            SignatureTrust("x", listOf(a.pub()), 1, listOf(recovery.pub()), 1, null as SigningKeyStore?).anchorsFingerprint())
        assertEquals("order does not matter", trust(keys = listOf(a.pub(), b.pub())).anchorsFingerprint(),
            trust(keys = listOf(b.pub(), a.pub())).anchorsFingerprint())
        assertNotEquals(base, trust(keys = listOf(b.pub())).anchorsFingerprint())
        assertNotEquals(base, trust(keys = listOf(a.pub(), b.pub()), required = 2).anchorsFingerprint())
        assertNotEquals(base, trust(recoveryKeys = listOf(recovery2.pub())).anchorsFingerprint())
        // A key set applied over the air does not change it.
        val store = newStore()
        val t = trust(store = store)
        t.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub())))
        assertEquals(base, t.anchorsFingerprint())
    }

    // ── Keys of a kind this library does not know, and keys that are no keys (SpkiKeys) ──

    private val rsa: String = Base64.getEncoder().encodeToString(
        KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public.encoded
    )

    /** The key of [pair] with its point compressed: it names P-256 and is not a key this library (or any other) reads. */
    private fun compressed(pair: KeyPair): String {
        val spki = pair.public.encoded
        val point = spki.copyOfRange(spki.size - 65, spki.size)
        val short = byteArrayOf((0x02 + (point[64].toInt() and 1)).toByte()) + point.copyOfRange(1, 33)
        return Base64.getEncoder().encodeToString(
            byteArrayOf(0x30, 0x39) + spki.copyOfRange(2, 23) + byteArrayOf(0x03, 0x22, 0x00) + short
        )
    }

    private fun sha256Hex(text: String) =
        MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8)).joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    @Test
    fun `a key of an unknown kind in a key set is skipped, not a reason to refuse the set`() {
        val t = trust(store = newStore())
        assertTrue(t.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub(), rsa))))
        assertEquals(listOf(b.pub()), t.trustedKeys())
        assertEquals(1, t.requiredSignatures())
        assertTrue(t.verifyConfig(payload, listOf(b.entry(payload))).ok)
        assertFalse("the set replaced the compiled-in key", t.verifyConfig(payload, listOf(a.entry(payload))).ok)
    }

    @Test
    fun `a key set needs as many keys the library verifies with as it requires`() {
        val cases = mapOf(
            "two required, one usable" to keySet(version = 1, keys = listOf(b.pub(), rsa), required = 2),
            "only a key of an unknown kind" to keySet(version = 1, keys = listOf(rsa))
        )
        for ((name, set) in cases) {
            val t = trust(store = newStore())
            try {
                t.applyKeySetUpdate(set)
                fail("$name: expected SecurityException")
            } catch (_: SecurityException) {
                assertEquals("$name: nothing applied", 0, t.keySetVersion())
                assertEquals("$name: the compiled-in key stays", listOf(a.pub()), t.trustedKeys())
            }
        }
    }

    @Test
    fun `a key that is no key refuses the whole set`() {
        val cases = mapOf(
            "a compressed point" to compressed(b),
            "empty text" to "",
            "text that is not Base64" to "!!not-a-key!!",
            "a key with a byte after it" to Base64.getEncoder().encodeToString(c.public.encoded + byteArrayOf(0))
        )
        for ((name, key) in cases) {
            val t = trust(store = newStore())
            try {
                t.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub(), key)))
                fail("$name: expected SecurityException")
            } catch (_: SecurityException) {
                assertEquals("$name: nothing applied", 0, t.keySetVersion())
            }
        }
    }

    @Test
    fun `a recovery key of an unknown kind still may not be listed as a signing key`() {
        val t = trust(recoveryKeys = listOf(recovery.pub(), rsa), store = newStore())
        try {
            t.applyKeySetUpdate(keySet(version = 1, keys = listOf(b.pub(), rsa)))
            fail("expected SecurityException")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("recovery key"))
        }
    }

    @Test
    fun `a stored set whose key list this library refuses does not bring the compiled-in keys back`() {
        val store = newStore()
        // As an earlier library stored it: signed by the recovery key, listing a key that is no key today.
        store.save("default", keySet(version = 4, keys = listOf(compressed(b))))

        val t = trust(store = store)
        assertEquals(4, t.keySetVersion())
        assertTrue(t.trustedKeys().isEmpty())
        assertFalse("the compiled-in key does not come back", t.verifyConfig(payload, listOf(a.entry(payload))).ok)

        // The same set offered again is refused; a set with a higher version ends it.
        try {
            t.applyKeySetUpdate(keySet(version = 4, keys = listOf(compressed(b))))
            fail("expected SecurityException")
        } catch (_: SecurityException) {
        }
        assertTrue(t.applyKeySetUpdate(keySet(version = 5, keys = listOf(c.pub()))))
        assertTrue(t.verifyConfig(payload, listOf(c.entry(payload))).ok)
        assertEquals(listOf(c.pub()), trust(store = store).trustedKeys())
    }

    @Test
    fun `a stored set the recovery keys did not sign still falls back to the compiled-in keys`() {
        val store = newStore()
        store.save("default", keySet(version = 4, keys = listOf(compressed(b)), signers = listOf(recovery2)))
        val t = trust(store = store)
        assertEquals(0, t.keySetVersion())
        assertEquals(listOf(a.pub()), t.trustedKeys())
    }

    @Test
    fun `compiled-in keys of an unknown kind sign nothing and stay in the fingerprint`() {
        val t = trust(keys = listOf(a.pub(), rsa), recoveryKeys = emptyList())
        assertEquals(listOf(a.pub()), t.trustedKeys())
        assertTrue(t.verifyConfig(payload, listOf(a.entry(payload))).ok)
        assertEquals(
            sha256Hex("pinvault-trust-anchors:v1\nsigning:1\n" + listOf(a.pub(), rsa).sorted().joinToString("") { "$it\n" } + "recovery:1\n"),
            t.anchorsFingerprint()
        )
        // A key that is no key is not in it.
        assertEquals(
            trust(keys = listOf(a.pub()), recoveryKeys = emptyList()).anchorsFingerprint(),
            trust(keys = listOf(a.pub(), "not-a-key", compressed(b)), recoveryKeys = emptyList()).anchorsFingerprint()
        )
    }

    @Test
    fun `the fingerprint of standard keys is the one earlier releases computed`() {
        assertEquals(
            sha256Hex("pinvault-trust-anchors:v1\nsigning:1\n${a.pub()}\nrecovery:1\n${recovery.pub()}\n"),
            trust().anchorsFingerprint()
        )
        // A PEM spelling of the same key is the same anchor.
        val pem = "-----BEGIN PUBLIC KEY-----\n" + a.pub().chunked(64).joinToString("\n") + "\n-----END PUBLIC KEY-----\n"
        assertEquals(trust().anchorsFingerprint(), trust(keys = listOf(pem)).anchorsFingerprint())
    }

    @Test
    fun `the legacy fingerprint leaves keys of an unknown kind out, as releases up to 2_17_1 did`() {
        val rsaRecovery = Base64.getEncoder().encodeToString(
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public.encoded
        )
        val withRsa = trust(keys = listOf(a.pub(), rsa), recoveryKeys = listOf(recovery.pub(), rsaRecovery))
        assertEquals(
            sha256Hex("pinvault-trust-anchors:v1\nsigning:1\n${a.pub()}\nrecovery:1\n${recovery.pub()}\n"),
            withRsa.legacyAnchorsFingerprint()
        )
        assertNotEquals("today's fingerprint keeps the RSA key", withRsa.anchorsFingerprint(), withRsa.legacyAnchorsFingerprint())
        // Standard keys only: both formulas give the same value.
        assertEquals(trust().anchorsFingerprint(), trust().legacyAnchorsFingerprint())
    }

    // ── Limits on what a key set may ask for (review 2026-12-10) ──

    @Test
    fun `a key set that requires more signatures than are ever read is refused`() {
        val keys = List(17) { ecKeyPair().pub() }
        val t = trust(store = newStore())
        try {
            t.applyKeySetUpdate(keySet(version = 1, keys = keys, required = 17))
            fail("expected SecurityException")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("at most 16 are read"))
        }
        assertEquals(0, t.keySetVersion())
        assertEquals(listOf(a.pub()), t.trustedKeys())
        // Sixteen is still taken.
        assertTrue(t.applyKeySetUpdate(keySet(version = 2, keys = keys, required = 16)))
        assertEquals(16, t.requiredSignatures())
    }

    @Test
    fun `a stored set with more than 32 keys does not bring the compiled-in keys back`() {
        val store = newStore()
        // Signed by the recovery key, as an earlier library may have stored it.
        store.save("default", keySet(version = 4, keys = List(33) { ecKeyPair().pub() }))

        val t = trust(store = store)
        assertEquals(4, t.keySetVersion())
        assertTrue(t.trustedKeys().isEmpty())
        assertFalse("the compiled-in key does not come back", t.verifyConfig(payload, listOf(a.entry(payload))).ok)

        // A set with a higher version ends it.
        assertTrue(t.applyKeySetUpdate(keySet(version = 5, keys = listOf(c.pub()))))
        assertTrue(t.verifyConfig(payload, listOf(c.entry(payload))).ok)
    }

    @Test
    fun `a stored set that requires more than 16 signatures blocks verification until a newer set`() {
        val store = newStore()
        val keys = List(17) { ecKeyPair().pub() }
        store.save("default", keySet(version = 4, keys = keys, required = 17))

        val t = trust(store = store)
        assertEquals(4, t.keySetVersion())
        assertTrue(t.trustedKeys().isEmpty())
        assertFalse(t.verifyConfig(payload, listOf(a.entry(payload))).ok)
        assertTrue(t.applyKeySetUpdate(keySet(version = 5, keys = listOf(c.pub()))))
        assertTrue(t.verifyConfig(payload, listOf(c.entry(payload))).ok)
    }

    // ── Signatures kept from a vault "not modified" answer ──

    @Test
    fun `only the vault signatures that verify on their own are named, at most sixteen looked at`() {
        val t = trust(keys = listOf(a.pub(), b.pub()), recoveryKeys = emptyList())
        val content = "x".toByteArray()
        val canonical = ConfigSignatureVerifier.vaultCanonical("flags", 3, content)
        val byA = a.entry(canonical)
        val byB = b.entry(canonical)
        val stranger = c.entry(canonical)
        val otherVersion = a.entry(ConfigSignatureVerifier.vaultCanonical("flags", 4, content))
        val junk = SignatureEntry(null, "AAAA")

        assertEquals(listOf(byA, byB), t.vaultEntriesThatVerify("flags", 3, content, listOf(junk, byA, stranger, otherVersion, byB)))
        // An entry past the thirty-second is not looked at (a refresh passes 16 offered + 16 recorded).
        assertEquals(emptyList<SignatureEntry>(), t.vaultEntriesThatVerify("flags", 3, content, List(32) { junk } + byA))
        assertEquals(listOf(byA), t.vaultEntriesThatVerify("flags", 3, content, List(31) { junk } + byA))
        // v2 names the Config API.
        val v2 = a.entry(ConfigSignatureVerifier.vaultCanonicalV2("prod", "flags", 3, content))
        assertEquals(listOf(v2), t.vaultEntriesThatVerify("flags", 3, content, listOf(byA, v2), serverScope = "prod"))
    }

    @Test
    fun `one vault signature per key is named, however often a key signed`() {
        val t = trust(keys = listOf(a.pub(), b.pub()), recoveryKeys = emptyList())
        val content = "x".toByteArray()
        val canonical = ConfigSignatureVerifier.vaultCanonical("flags", 3, content)
        val byA = a.entry(canonical)

        assertEquals("the same signature sixteen times", listOf(byA), t.vaultEntriesThatVerify("flags", 3, content, List(16) { byA }))
        // ECDSA signatures differ every time: sixteen fresh ones by one key are still one key.
        val fresh = List(16) { a.entry(canonical) }
        assertEquals(listOf(fresh.first()), t.vaultEntriesThatVerify("flags", 3, content, fresh))
        // A second key behind them still counts.
        val byB = b.entry(canonical)
        assertEquals(listOf(byA, byB), t.vaultEntriesThatVerify("flags", 3, content, listOf(byA, byA, a.entry(canonical), byB)))
    }

    @Test
    fun `no vault signature is named while the remembered key set is missing`() {
        val t = trust(keys = listOf(a.pub()), store = newStore())
        val content = "x".toByteArray()
        val byA = a.entry(ConfigSignatureVerifier.vaultCanonical("flags", 3, content))
        assertEquals(listOf(byA), t.vaultEntriesThatVerify("flags", 3, content, listOf(byA)))
        t.rememberKeySetVersion { 2 }
        assertTrue(t.vaultEntriesThatVerify("flags", 3, content, listOf(byA)).isEmpty())
    }

    // ── Review 2026-12-12: one signed text, one reading; no stray versions ─

    private fun rawSet(payload: String) = SignedKeySet(payload, listOf(recovery.entry(payload)))

    @Test
    fun `a key set naming a field twice is refused, whichever value a parser would keep`() {
        val t = trust(store = newStore())
        // iOS kept the first keys (a rogue key), Android the last (the server's signers).
        val payload = """{"type":"${SignatureTrust.KEY_SET_TYPE}","version":2,"keys":["${c.pub()}"],"requiredSignatures":1,"keys":["${b.pub()}"]}"""
        try {
            t.applyKeySetUpdate(rawSet(payload))
            fail("expected SecurityException")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("given twice"))
        }
        assertEquals(0, t.keySetVersion())
        assertTrue("the compiled-in key stays", t.verifyConfig(payload, listOf(a.entry(payload))).ok)
        // Gson reads a quoted number; iOS does not: refused too.
        val quoted = """{"type":"${SignatureTrust.KEY_SET_TYPE}","version":"2","keys":["${b.pub()}"]}"""
        try {
            t.applyKeySetUpdate(rawSet(quoted))
            fail("expected SecurityException")
        } catch (_: SecurityException) {
        }
    }

    @Test
    fun `a stored key set naming a field twice blocks verification until a newer set`() {
        val store = newStore()
        val payload = """{"type":"${SignatureTrust.KEY_SET_TYPE}","version":4,"keys":["${c.pub()}"],"keys":["${b.pub()}"]}"""
        store.save("default", rawSet(payload))
        val t = trust(store = store)
        assertEquals(4, t.keySetVersion())
        assertTrue(t.trustedKeys().isEmpty())
        assertFalse("the compiled-in key does not come back", t.verifyConfig(this.payload, listOf(a.entry(this.payload))).ok)
        assertTrue(t.applyKeySetUpdate(keySet(version = 5, keys = listOf(b.pub()))))
        assertTrue(t.verifyConfig(this.payload, listOf(b.entry(this.payload))).ok)
    }

    @Test
    fun `a key set more than a million versions above the one in force is refused, the first one is not`() {
        val t = trust(store = newStore())
        assertTrue("a date-style first set", t.applyKeySetUpdate(keySet(version = 20261201, keys = listOf(b.pub()))))
        try {
            t.applyKeySetUpdate(keySet(version = 20261201 + 1_000_001, keys = listOf(c.pub())))
            fail("expected SecurityException")
        } catch (e: SecurityException) {
            assertTrue(e.message, e.message!!.contains("1000000"))
        }
        assertEquals(20261201, t.keySetVersion())
        assertTrue(t.applyKeySetUpdate(keySet(version = 20261202, keys = listOf(c.pub()))))
    }
}
