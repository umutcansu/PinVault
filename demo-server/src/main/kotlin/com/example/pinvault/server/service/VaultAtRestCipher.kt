package com.example.pinvault.server.service

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * At-rest encryption for vault file content (encryption = "at_rest",
 * "end_to_end" and "user_auth"). [com.example.pinvault.server.store.VaultFileStore] encrypts
 * on write and decrypts on read; the device never sees this layer.
 *
 * Encrypted blob layout: `[MAGIC(8)][salt(16)][iv(12)][AES-256-GCM ct+tag]`.
 * The key is PBKDF2-SHA256 derived from [password] (`VAULT_AT_REST_PASSWORD`).
 *
 * DEMO ONLY: with the env var unset the password is [DEMO_PASSWORD], which is
 * public (a warning is logged). The server starts that way only with
 * `ALLOW_DEMO_SECRETS=true` ([StartupSecrets]); the sample host's setup.sh
 * generates a real one.
 *
 * Changing the password: [previous] passwords (`VAULT_AT_REST_PASSWORD_PREVIOUS`,
 * and always the demo password) are tried only by the startup migration, which
 * re-encrypts every file under [password]. Reads use [password] alone and fail
 * loudly ([VaultKeyMismatchException]) instead of handing out ciphertext.
 *
 * The key derivation (200 000 PBKDF2 rounds, about 0.2 s of CPU) runs once per
 * process per salt, not once per read: keys derived from [password] are kept
 * in a small bounded map, and everything this instance writes shares one salt
 * (a fresh IV per blob), so a download costs one AES-GCM pass. Downloads used
 * to derive on every request — before the access check — which let anyone who
 * knew a file name keep every core busy. The blob format is unchanged; blobs
 * written earlier (a salt each) are derived once, on their first read.
 */
class VaultAtRestCipher(
    private val password: String,
    previous: List<String> = emptyList()
) {
    private val previous: List<String> = previous.filter { it.isNotBlank() && it != password }.distinct()

    /** The salt of every blob this instance writes; the IV is what differs between blobs. */
    private val writeSalt: ByteArray = ByteArray(SALT_LEN).also(rng::nextBytes)

    /** Keys derived from [password], by salt (hex); the least recently used goes beyond [MAX_CACHED_KEYS]. */
    private val derivedKeys = object : LinkedHashMap<String, SecretKeySpec>(16, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, SecretKeySpec>?) = size > MAX_CACHED_KEYS
    }
    private val derivationCounter = java.util.concurrent.atomic.AtomicLong()

    /** How many PBKDF2 derivations this instance has run (tests assert that a refused request costs none). */
    val derivations: Long get() = derivationCounter.get()

    val usesDemoPassword: Boolean get() = password == DEMO_PASSWORD

    /**
     * [aad] binds the blob to where it belongs (a vault file: its Config API and key,
     * review 2026-11-11 R-17): a blob copied into another row does not open there.
     * With it the blob is `VLT-ENC2`, without it `VLT-ENC1` (as before).
     */
    fun encrypt(plaintext: ByteArray, aad: ByteArray? = null): ByteArray {
        val iv = ByteArray(IV_LEN).also(rng::nextBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, currentKey(writeSalt), GCMParameterSpec(128, iv))
        if (aad != null) cipher.updateAAD(aad)
        return (if (aad != null) MAGIC_BOUND else MAGIC) + writeSalt + iv + cipher.doFinal(plaintext)
    }

    /**
     * Opens a blob written by [encrypt] with the current password.
     * With [boundOnly] a `VLT-ENC1` blob (no associated data) does not open at all.
     * @throws VaultKeyMismatchException when it does not open (other password, another place, or damaged).
     */
    fun decrypt(blob: ByteArray, aad: ByteArray? = null, boundOnly: Boolean = false): ByteArray =
        tryDecrypt(blob, password, aad, boundOnly) ?: throw VaultKeyMismatchException()

    /** How [blob] opens: with the current password, with a previous one (plaintext returned), or not at all. */
    fun open(blob: ByteArray, aad: ByteArray? = null): Opened {
        tryDecrypt(blob, password, aad)?.let { return if (aad != null && !isBound(blob)) Opened.Previous(it) else Opened.Current }
        for (candidate in previous) tryDecrypt(blob, candidate, aad)?.let { return Opened.Previous(it) }
        return Opened.Unreadable
    }

    sealed interface Opened {
        data object Current : Opened
        class Previous(val plaintext: ByteArray) : Opened
        data object Unreadable : Opened
    }

    /** A `VLT-ENC2` blob opens only with the [aad] it was written with; a `VLT-ENC1` one takes none. */
    private fun tryDecrypt(blob: ByteArray, candidate: String, aad: ByteArray? = null, boundOnly: Boolean = false): ByteArray? {
        if (!isEncrypted(blob) || blob.size < HEADER_LEN + TAG_LEN) return null
        val bound = isBound(blob)
        // A `VLT-ENC1` blob says nothing about where it belongs: where only a bound one may open, it does not.
        if (boundOnly && !bound) return null
        if (bound && aad == null) return null
        return try {
            val salt = blob.copyOfRange(MAGIC.size, MAGIC.size + SALT_LEN)
            val iv = blob.copyOfRange(MAGIC.size + SALT_LEN, HEADER_LEN)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            // A previous password is tried by the startup pass only: not kept.
            val key = if (candidate == password) currentKey(salt) else deriveKey(candidate, salt)
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            if (bound) cipher.updateAAD(aad!!)
            cipher.doFinal(blob, HEADER_LEN, blob.size - HEADER_LEN)
        } catch (_: java.security.GeneralSecurityException) {
            null
        }
    }

    /**
     * The key for [password] and [salt], derived at most once. Under one lock:
     * requests arriving together for the same salt wait for the one derivation
     * instead of each running their own.
     */
    private fun currentKey(salt: ByteArray): SecretKeySpec = synchronized(derivedKeys) {
        derivedKeys.getOrPut(salt.joinToString("") { "%02x".format(it) }) { deriveKey(password, salt) }
    }

    private fun deriveKey(password: String, salt: ByteArray): SecretKeySpec {
        derivationCounter.incrementAndGet()
        val spec = PBEKeySpec(password.toCharArray(), salt, PBKDF2_ITERATIONS, 256)
        val keyBytes = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        return SecretKeySpec(keyBytes, "AES")
    }

    companion object {
        /** 8-byte marker so reads can tell an at-rest blob from raw plaintext. */
        private val MAGIC = byteArrayOf(0x56, 0x4C, 0x54, 0x2D, 0x45, 0x4E, 0x43, 0x31) // "VLT-ENC1"
        /** A blob bound to its place with associated data (see [encrypt]). */
        private val MAGIC_BOUND = byteArrayOf(0x56, 0x4C, 0x54, 0x2D, 0x45, 0x4E, 0x43, 0x32) // "VLT-ENC2"
        private const val PBKDF2_ITERATIONS = 200_000
        private const val SALT_LEN = 16
        private const val IV_LEN = 12
        private const val TAG_LEN = 16
        /** Older blobs carry a salt each; this many derived keys (32 bytes apiece) stay in memory. */
        private const val MAX_CACHED_KEYS = 1024
        private val HEADER_LEN = MAGIC.size + SALT_LEN + IV_LEN
        private val rng = SecureRandom()

        /** Used when `VAULT_AT_REST_PASSWORD` is unset. It is in the source code: encryption with it is cosmetic. */
        const val DEMO_PASSWORD = "pinvault-demo-at-rest-key"

        fun fromEnv(env: Map<String, String> = com.example.pinvault.server.service.ServerEnv.all()): VaultAtRestCipher {
            val password = env["VAULT_AT_REST_PASSWORD"]?.takeIf { it.isNotBlank() } ?: run {
                println(
                    "VaultAtRestCipher: WARNING — VAULT_AT_REST_PASSWORD not set; using a demo key. " +
                    "Set it (or use a KMS) in production, otherwise at-rest encryption is cosmetic."
                )
                DEMO_PASSWORD
            }
            return VaultAtRestCipher(password, listOfNotNull(env["VAULT_AT_REST_PASSWORD_PREVIOUS"], DEMO_PASSWORD))
        }

        /** True if [blob] was produced by [encrypt] (starts with the marker). */
        fun isEncrypted(blob: ByteArray): Boolean = startsWith(blob, MAGIC) || startsWith(blob, MAGIC_BOUND)

        /** True for a `VLT-ENC2` blob (written with associated data). */
        fun isBound(blob: ByteArray): Boolean = startsWith(blob, MAGIC_BOUND)

        private fun startsWith(blob: ByteArray, magic: ByteArray): Boolean =
            blob.size >= magic.size && magic.indices.all { blob[it] == magic[it] }

        /** Size of the content inside [blob], without decrypting it (GCM adds a fixed tag). */
        fun plaintextSize(blob: ByteArray): Int = plaintextSize(blob, blob.size)

        /** The same from the blob's first bytes ([head], at least [MARKER_LEN]) and its stored length: nothing is loaded. */
        fun plaintextSize(head: ByteArray, storedLength: Int): Int =
            if (isEncrypted(head) && storedLength >= HEADER_LEN + TAG_LEN) storedLength - HEADER_LEN - TAG_LEN else storedLength

        /** Length of the marker a stored blob starts with. */
        const val MARKER_LEN = 8
    }
}

/** A stored vault file does not open with the current `VAULT_AT_REST_PASSWORD`. */
class VaultKeyMismatchException(message: String = "vault file does not open with VAULT_AT_REST_PASSWORD") :
    IllegalStateException(message)
