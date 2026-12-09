package com.example.pinvault.server.service.signing

import java.io.InputStream
import java.security.PublicKey
import java.util.concurrent.TimeUnit

/**
 * Signs by running an external command — the hook for a cloud KMS, HashiCorp
 * Vault transit, a YubiHSM/PKCS#11 tool, or a signing service on another
 * host that enforces its own approvals. The private key never touches this
 * server.
 *
 * Contract: [command] runs through `/bin/sh -c`; the bytes to sign arrive on
 * stdin; stdout carries the signature as Base64 or raw bytes, DER or r||s
 * (see [SigningKeys.signatureCandidates]: read by the key's curve); exit code
 * 0 means success. Every
 * signature is checked against [publicKey] with [digest] before use, so a misconfigured or
 * compromised signer can never make this server hand devices a signature
 * they will reject — or one from a different key.
 *
 * The command does NOT inherit this server's environment. It is given an
 * explicit allowlist: `PATH`, `HOME`, `LANG`, `TZ`, every `SIGNER_*`
 * variable, and whatever `SIGNER_PASS_ENV` names (say
 * `AWS_PROFILE,AWS_REGION`). Everything else — admin keys, key and keystore
 * passwords and their `_PREVIOUS` values, the client P12 password, the
 * webhook URL and secret, the PKCS#11 PIN — never reaches it, including
 * variables added to the server later. (It used to be a denylist, which
 * missed several of those.) A server secret is not passed even when
 * `SIGNER_PASS_ENV` names it.
 *
 * This keeps secrets out of the child's environment; it is NOT isolation.
 * The command runs as the server's own user: it can read every file the
 * server can (the database, the keystores, the signing-key file) and, on
 * Linux, the server's environment through `/proc/<pid>/environ`. A signer
 * that must not be able to read what the server holds has to run as another
 * user (`sudo -u signer …` in the command), in another container, or behind
 * a socket or HTTP call to another host — see SECURE_OPERATIONS.md.
 *
 * On timeout the whole process tree is killed.
 */
class CommandSigner(
    override val name: String,
    private val command: String,
    private val publicKey: PublicKey,
    private val timeoutMs: Long = 10_000,
    /**
     * `payload` (default): the signer receives the bytes to sign. `digest`:
     * it receives their [digest] as raw bytes (32 for SHA-256, 48 for SHA-384,
     * 64 for SHA-512) — for signers that sign a pre-computed digest, such as
     * AWS KMS with `--message-type DIGEST`. `digest-padded` (P-384 / P-521 key,
     * SHA-256 digest only): the SHA-256 digest with zero bytes in front, as long
     * as the curve's own digest (48 / 64 bytes) — for a KMS that takes only
     * that length. ECDSA reads the digest as a number, and leading zeros do not
     * change it: the signature is the SHA-256 signature every released library
     * verifies ([paddedDigest]).
     */
    private val input: String = "payload",
    /** More environment variables the command may see (`SIGNER_PASS_ENV`). */
    private val passEnv: Set<String> = emptySet(),
    /**
     * The digest the external signer signs with (`SIGNER_DIGEST`: SHA-256, or
     * the digest of the key's curve). The server cannot choose it for the
     * signer: it must be told, to check the result and, with
     * `SIGNER_INPUT=digest`, to send the right bytes.
     */
    digestSetting: DigestSetting = DigestSetting.SHA256
) : ConfigSigner {

    override val type: String = "command"

    override val publicKeyBase64: String = SigningKeys.base64Of(publicKey)
    override val keyClass: KeyClass = SigningKeys.keyClassOf(publicKeyBase64)
    override val digest: SignatureDigest = digestSetting.of(keyClass)

    init {
        require(input in INPUTS) { "SIGNER_INPUT must be one of ${INPUTS.joinToString()}" }
        if (input == "digest-padded") {
            require(keyClass == KeyClass.EC_P384 || keyClass == KeyClass.EC_P521) {
                "SIGNER_INPUT=digest-padded is for a P-384 or P-521 key; this key is ${keyClass.label} (use digest)"
            }
            require(digest == SignatureDigest.SHA256) {
                "SIGNER_INPUT=digest-padded sends a SHA-256 digest: it cannot go with SIGNER_DIGEST=curve"
            }
        }
    }

    // Only the program name: arguments may carry key ids or tokens.
    override val description: String =
        "External command ${command.trim().substringBefore(' ').substringAfterLast('/')}"

    override fun sign(data: ByteArray): ByteArray {
        val builder = ProcessBuilder("/bin/sh", "-c", command)
        builder.environment().keys.retainAll { passesToSigner(it, passEnv) }
        val process = builder.start()
        val toSign = when (input) {
            "digest" -> java.security.MessageDigest.getInstance(digest.hash).digest(data)
            "digest-padded" -> paddedDigest(data, keyClass)
            else -> data
        }

        // stdin, stdout and stderr each on their own thread: a signer that
        // ignores stdin, or writes more than a pipe buffer before exiting,
        // must not block us past the timeout.
        var stdout = ByteArray(0)
        var stderr = ByteArray(0)
        val writer = Thread {
            try { process.outputStream.use { it.write(toSign) } } catch (_: java.io.IOException) { /* signer closed stdin */ }
        }.apply { isDaemon = true; start() }
        val outReader = Thread { stdout = readBounded(process.inputStream) }.apply { isDaemon = true; start() }
        val errReader = Thread { stderr = readBounded(process.errorStream) }.apply { isDaemon = true; start() }

        if (!process.waitFor(timeoutMs, TimeUnit.MILLISECONDS)) {
            // Kill the children too: `sh -c` would otherwise leave them running
            // (and, in a container where the JVM is PID 1, unreaped).
            process.descendants().forEach { it.destroyForcibly() }
            process.destroyForcibly()
            error("Signer '$name' timed out after ${timeoutMs}ms")
        }
        writer.join(1_000)
        outReader.join(1_000)
        errReader.join(1_000)
        if (process.exitValue() != 0) {
            // Logged by the caller; never returned to HTTP clients.
            error("Signer '$name' exited with ${process.exitValue()}: ${String(stderr).trim().take(200)}")
        }
        val candidates = SigningKeys.signatureCandidates(stdout, keyClass)
        if (candidates.isEmpty()) {
            error(
                "Signer '$name' printed no usable signature: neither a DER nor a " +
                    "${2 * SigningKeys.fieldBytes(keyClass)}-byte r||s ECDSA signature (${keyClass.label})"
            )
        }
        return candidates.firstOrNull { SigningKeys.verify(publicKey, data, it, digest) }
            ?: throw SignatureMismatch(
                "Signer '$name' returned a signature that does not verify with its configured public key" +
                    " and ${digest.hash} (SIGNER_DIGEST says which digest the signer uses: sha256 or curve)"
            )
    }

    /** The signer answered, with a signature of another key or another digest: a setting is wrong, not the network. */
    class SignatureMismatch(message: String) : IllegalStateException(message)

    /** At most [MAX_OUTPUT] bytes; the rest is drained and dropped. */
    private fun readBounded(stream: InputStream): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buffer = ByteArray(4096)
        while (true) {
            val n = stream.read(buffer)
            if (n < 0) break
            if (out.size() < MAX_OUTPUT) out.write(buffer, 0, minOf(n, MAX_OUTPUT - out.size()))
        }
        return out.toByteArray()
    }

    companion object {
        private const val MAX_OUTPUT = 64 * 1024

        /** What `SIGNER_INPUT` may say. */
        val INPUTS = listOf("payload", "digest", "digest-padded")

        /**
         * SHA-256 of [data], zero bytes in front up to the length of the digest of
         * [keyClass]'s curve (48 bytes for P-384, 64 for P-521). ECDSA turns the
         * digest into a number taken from its leftmost bits, as many as the curve
         * order has (384 / 521): the whole padded value here, and the leading zeros
         * leave the number the SHA-256 digest is. A signer that believes it signs a
         * SHA-384 (SHA-512) digest therefore makes a SHA256withECDSA signature.
         */
        fun paddedDigest(data: ByteArray, keyClass: KeyClass): ByteArray {
            val sha256 = java.security.MessageDigest.getInstance("SHA-256").digest(data)
            val length = when (keyClass) {
                KeyClass.EC_P384 -> 48
                KeyClass.EC_P521 -> 64
                else -> error("digest-padded is for a P-384 or P-521 key, not ${keyClass.label}")
            }
            return ByteArray(length - sha256.size) + sha256
        }

        /** What every signer command is given besides `SIGNER_*`. */
        private val PASSED_ENV = setOf("PATH", "HOME", "LANG", "TZ")

        /**
         * This server's secrets: not passed even when `SIGNER_PASS_ENV` asks
         * for them. A second line behind the allowlist, not the list that
         * decides — a variable missing here is still not passed.
         */
        private val SERVER_SECRET = Regex(
            "^(API_KEY|ADMIN_KEYS.*|SIGNING_KEY_PASSWORD.*|PKCS11_PIN.*|NOTIFY_WEBHOOK_.*|" +
                "VAULT_AT_REST_PASSWORD.*|KEYSTORE_PASSWORD.*|CLIENT_P12_PASSWORD.*|RECOVERY_.*)$"
        )

        /** Whether [name] is one of this server's own secrets (never passed to an external command). */
        internal fun isServerSecret(name: String): Boolean = SERVER_SECRET.matches(name)

        /** Whether the environment variable [name] reaches a signer command. */
        internal fun passesToSigner(name: String, passEnv: Set<String> = emptySet()): Boolean =
            name in PASSED_ENV || name.startsWith("SIGNER_") || (name in passEnv && !isServerSecret(name))
    }
}
