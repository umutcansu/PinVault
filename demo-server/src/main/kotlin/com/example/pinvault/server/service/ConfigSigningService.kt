package com.example.pinvault.server.service

import com.example.pinvault.server.model.SignatureEntry
import com.example.pinvault.server.service.signing.CommandSigner
import com.example.pinvault.server.service.signing.ConfigSigner
import com.example.pinvault.server.service.signing.LocalFileSigner
import com.example.pinvault.server.service.signing.DigestSetting
import com.example.pinvault.server.service.signing.Pkcs11Signer
import com.example.pinvault.server.service.signing.SignatureDigest
import com.example.pinvault.server.service.signing.SigningCurve
import com.example.pinvault.server.service.signing.SigningKeys
import java.io.File
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.atomic.AtomicLong

/**
 * Signs everything a device verifies — config payloads and vault files —
 * with one or more [ConfigSigner]s.
 *
 * One signer (the default: a local key file) behaves exactly as this service
 * always has. Several signers produce one signature each; devices that set
 * `requiredSignatures(n)` accept a document only with n of them. The FIRST
 * signer is the primary: its signature goes into the legacy single-signature
 * fields, so older clients keep working.
 *
 * Signers are chosen with `CONFIG_SIGNERS` (see [fromEnv]).
 */
class ConfigSigningService(
    signers: List<ConfigSigner>,
    /** How many documents may be at an external signer at once (`SIGNER_MAX_CONCURRENT`); narrowed config views get all but one. */
    maxConcurrent: Int = 2,
    /** How many more may wait for a turn (`SIGNER_MAX_QUEUE`); beyond that a request is refused at once. */
    private val maxQueued: Int = 8,
    /** How long a queued request waits for its turn before it is refused. */
    private val queueWaitMs: Long = 15_000
) {

    /** Single local key file — the historical constructor. */
    constructor(keyFile: File) : this(listOf(LocalFileSigner(keyFile)))

    /**
     * True when a signer is not a local key file: a command, an HSM, a KMS.
     * Signing is then slow, may cost money per call and may be rate-limited
     * by its provider, so it is never done per request ([SignedConfigService]
     * caches) and never by more than [maxConcurrent] requests at once.
     */
    val external: Boolean = signers.any { it !is LocalFileSigner }

    private val permits = java.util.concurrent.Semaphore(maxConcurrent.coerceAtLeast(1), true)
    private val queued = java.util.concurrent.atomic.AtomicInteger()

    /**
     * The share of [permits] narrowed config views may hold: all but one (at
     * least one). Narrowed views are per device and per host set — a caller
     * can make up as many as it likes — so they never take the last permit
     * and never wait in the queue: the full view, its pre-signing at publish
     * time and vault signatures always find a permit or a place in the queue.
     * With `SIGNER_MAX_CONCURRENT=1` nothing is left to reserve: a narrowed
     * signing then takes the permit only while nothing waits for it, so the
     * full view waits for at most one narrowed signing.
     */
    private val narrowedShare = java.util.concurrent.Semaphore((maxConcurrent.coerceAtLeast(1) - 1).coerceAtLeast(1))

    /** External signers are busy and the short queue is full, or the wait ran out. Answered with 503. */
    class SignerBusyException : IllegalStateException("The signer is busy")

    private fun <T> throttled(narrowed: Boolean, block: () -> T): T {
        if (!external) return block()
        if (narrowed) {
            if (!narrowedShare.tryAcquire()) throw SignerBusyException()
            try {
                // The timed form honours the semaphore's fairness (the plain one
                // barges): refused while anything waits in the queue.
                if (!permits.tryAcquire(0, java.util.concurrent.TimeUnit.MILLISECONDS)) throw SignerBusyException()
                try {
                    return block()
                } finally {
                    permits.release()
                }
            } finally {
                narrowedShare.release()
            }
        }
        if (!permits.tryAcquire()) {
            if (queued.incrementAndGet() > maxQueued) {
                queued.decrementAndGet()
                throw SignerBusyException()
            }
            try {
                if (!permits.tryAcquire(queueWaitMs, java.util.concurrent.TimeUnit.MILLISECONDS)) throw SignerBusyException()
            } finally {
                queued.decrementAndGet()
            }
        }
        try {
            return block()
        } finally {
            permits.release()
        }
    }

    val signers: List<ConfigSigner> = signers.also { require(it.isNotEmpty()) { "at least one signer is required" } }

    val primary: ConfigSigner get() = signers.first()

    /** Public key of the primary signer (Base64, X.509) — what the app embeds. */
    val publicKeyBase64: String get() = primary.publicKeyBase64

    /** How many signatures this process has produced, across all signers. */
    val signaturesProduced = AtomicLong()

    /** True when the primary key can be replaced from the dashboard (local key file only). */
    val canRegenerate: Boolean get() = primary is LocalFileSigner

    /** The curve [regenerate] makes the new key on (`P-256` or `P-384`); null when the primary is not a key file. */
    val regenerateCurve: String? get() = (primary as? LocalFileSigner)?.curve?.setting

    /**
     * Replaces the primary key file with a fresh key, effective immediately.
     * Only for the local signer: an HSM or KMS key is rotated where it lives.
     */
    fun regenerate(): String {
        val local = primary as? LocalFileSigner
            ?: throw UnsupportedOperationException(
                "The primary signer (${primary.type}) is not a key file — rotate the key in the HSM/KMS " +
                    "and restart with the new key configured."
            )
        return local.regenerate()
    }

    /** Payload string'ini primary imzalayıcıyla ECDSA-SHA256 ile imzalar, Base64 döner. */
    fun sign(payload: String): String = signAll(payload, onlyPrimary = true, narrowed = false).first().signature

    /** One signature per signer, primary first. */
    fun signAll(payload: String): List<SignatureEntry> = signAll(payload, onlyPrimary = false, narrowed = false)

    /**
     * [signAll] for a NARROWED config view (`view` in the payload): with an
     * external signer it never waits and never takes the last permit (see
     * [narrowedShare]); [SignerBusyException] instead.
     */
    fun signAllNarrowed(payload: String): List<SignatureEntry> = signAll(payload, onlyPrimary = false, narrowed = true)

    private fun signAll(payload: String, onlyPrimary: Boolean, narrowed: Boolean): List<SignatureEntry> {
        val bytes = payload.toByteArray(Charsets.UTF_8)
        val chosen = if (onlyPrimary) listOf(primary) else signers
        return throttled(narrowed) {
            chosen.map { signer ->
                val signature = Base64.getEncoder().encodeToString(signer.sign(bytes))
                signaturesProduced.incrementAndGet()
                SignatureEntry(keyId = signer.keyId, signature = signature)
            }
        }
    }

    /** True when [signature] verifies with ANY configured signer's key (test/debug). */
    fun verify(payload: String, signature: String): Boolean {
        val der = try { Base64.getDecoder().decode(signature) } catch (_: IllegalArgumentException) { return false }
        val bytes = payload.toByteArray(Charsets.UTF_8)
        return signers.any { SigningKeys.verify(SigningKeys.decodePublicKey(it.publicKeyBase64), bytes, der, it.digest) }
    }

    /**
     * Signs vault file CONTENT so a device can verify integrity before trusting
     * it. The signature is over a canonical string binding key + version +
     * SHA-256(plaintext), NOT the wire bytes — so one signature works for
     * plain / at_rest / end_to_end (the device verifies the PLAINTEXT it ends up
     * with, after any per-device E2E decrypt) and is stable per version. Reuses
     * the same signing keys the client already trusts for config signing, so
     * no new key needs to be distributed.
     *
     * Canonical: `pinvault-vault-file:v1:<key>:<version>:<sha256HexLower(plaintext)>`
     * (must match ConfigSignatureVerifier.vaultCanonical on the client).
     */
    fun signVaultFile(key: String, version: Int, plaintext: ByteArray): String =
        sign(vaultCanonical(key, version, plaintext))

    /** [signVaultFile] with every signer, primary first. */
    fun signVaultFileAll(key: String, version: Int, plaintext: ByteArray): List<SignatureEntry> =
        signAll(vaultCanonical(key, version, plaintext))

    /**
     * v2 of [signVaultFileAll]: the canonical names the Config API too —
     * `pinvault-vault-file:v2:<configApiId>:<key>:<version>:<sha256HexLower(plaintext)>`
     * (ConfigSignatureVerifier.vaultCanonicalV2 on the client). One signing key
     * often serves several Config APIs; a block with `serverScope` accepts only
     * v2 signatures for its own id.
     */
    fun signVaultFileV2All(configApiId: String, key: String, version: Int, plaintext: ByteArray): List<SignatureEntry> =
        signAll(vaultCanonicalV2(configApiId, key, version, plaintext))

    private fun vaultCanonical(key: String, version: Int, plaintext: ByteArray): String =
        "pinvault-vault-file:v1:$key:$version:${sha256HexLower(plaintext)}"

    internal fun vaultCanonicalV2(configApiId: String, key: String, version: Int, plaintext: ByteArray): String =
        "pinvault-vault-file:v2:$configApiId:$key:$version:${sha256HexLower(plaintext)}"

    private fun sha256HexLower(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes)
            .joinToString("") { "%02x".format(it.toInt() and 0xFF) }

    companion object {

        /**
         * Builds the signers named in `CONFIG_SIGNERS` (comma-separated,
         * default `local`). Each entry is `type` or `type:name`; a name gives
         * that signer its own env vars with the suffix `_<NAME>`:
         *
         *  - `local` — `SIGNING_KEY_PATH[_NAME]` (default [defaultKeyFile], or
         *    `signing-key-<name>.pem` next to it), `SIGNING_KEY_PASSWORD[_NAME]`,
         *    `SIGNING_KEY_CURVE[_NAME]` (`P-256` or `P-384`: the curve of a key
         *    generated here), `SIGNING_KEY_DIGEST[_NAME]`.
         *  - `pkcs11` — `PKCS11_LIBRARY`, `PKCS11_PIN`, `PKCS11_SLOT_INDEX` (0),
         *    `PKCS11_KEY_LABEL` (pinvault-config-signing), `PKCS11_GENERATE_KEY` (false),
         *    `PKCS11_KEY_CURVE`, `PKCS11_DIGEST`.
         *  - `command` — `SIGNER_COMMAND`, `SIGNER_PUBLIC_KEY` or
         *    `SIGNER_PUBLIC_KEY_FILE`, `SIGNER_TIMEOUT_MS` (10000),
         *    `SIGNER_INPUT` (`payload`, `digest` or `digest-padded`), `SIGNER_DIGEST`,
         *    `SIGNER_PASS_ENV` (more variables the command may see; see
         *    [CommandSigner]).
         *
         * A digest setting is `sha256` (the default: every released library
         * verifies it, on every curve) or `curve`, the digest of the key's
         * curve (SHA-384 with P-384, SHA-512 with P-521). Apps built with a
         * library up to 2.17.1 refuse anything but SHA-256, so `curve` is for a
         * key whose holder signs with nothing else (a cloud KMS binds a P-384
         * key to SHA-384), once no such app is left. A curve setting never
         * touches a key that exists. A named signer's curve and digest do not
         * fall back to the unsuffixed variable.
         *
         * A `pkcs11` or `command` signer is asked for one signature here: an
         * answer that does not verify with its key and digest stops the start
         * (a wrong `SIGNER_DIGEST` or public key), a signer that cannot be
         * reached only logs a warning.
         *
         * With any `pkcs11` or `command` signer, at most
         * `SIGNER_MAX_CONCURRENT` (2) documents are being signed at once and
         * `SIGNER_MAX_QUEUE` (8) more wait; the rest are refused (503).
         * Narrowed config views hold at most all but one of those permits and
         * never queue ([signAllNarrowed]).
         *
         * Example, 2-of-2 with one key on this server and one in a KMS:
         * `CONFIG_SIGNERS=local,command:kms` + `SIGNER_COMMAND_KMS=…` +
         * `SIGNER_PUBLIC_KEY_KMS=…`.
         */
        fun fromEnv(defaultKeyFile: File, env: Map<String, String> = com.example.pinvault.server.service.ServerEnv.all()): ConfigSigningService {
            val specs = (env["CONFIG_SIGNERS"]?.takeIf { it.isNotBlank() } ?: "local")
                .split(',').map { it.trim() }.filter { it.isNotEmpty() }
            val signers = specs.map { spec -> buildSigner(spec, defaultKeyFile, env) }
            // A key file or a token may hold any EC key; only one the devices
            // verify with may sign (SigningKeys.decodePublicKey has the rule).
            signers.forEach { signer ->
                try {
                    SigningKeys.decodePublicKey(signer.publicKeyBase64)
                } catch (e: IllegalArgumentException) {
                    error("CONFIG_SIGNERS entry '${signer.name}': its key is ${e.message}. Devices would not verify its signatures.")
                }
            }
            signers.forEachIndexed { index, signer ->
                if (signer.digest != SignatureDigest.SHA256) {
                    println(
                        "ConfigSigningService: WARNING — signer '${signer.name}' signs with ${signer.digest.hash}. Apps built with a PinVault " +
                            "library up to 2.17.1 refuse these signatures" +
                            (if (index == 0) ", and it is the primary: the single-signature fields older clients read carry them" else "") +
                            ". Keep sha256 unless the key's holder cannot sign with it."
                    )
                }
                if (signer !is LocalFileSigner) trySigner(signer)
            }
            require(signers.map { it.keyId }.distinct().size == signers.size) {
                "CONFIG_SIGNERS lists the same key twice — every signer must hold a different key"
            }
            return ConfigSigningService(
                signers,
                maxConcurrent = (env["SIGNER_MAX_CONCURRENT"]?.toIntOrNull() ?: 2).coerceIn(1, 64),
                maxQueued = (env["SIGNER_MAX_QUEUE"]?.toIntOrNull() ?: 8).coerceIn(0, 1024)
            )
        }

        private fun buildSigner(spec: String, defaultKeyFile: File, env: Map<String, String>): ConfigSigner {
            val type = spec.substringBefore(':').lowercase()
            val name = spec.substringAfter(':', "").takeIf { it.isNotBlank() }
            val suffix = name?.let { "_" + it.uppercase().replace(Regex("[^A-Z0-9]"), "_") } ?: ""
            fun value(key: String): String? = env["$key$suffix"]?.takeIf { it.isNotBlank() }
            fun required(key: String): String = value(key)
                ?: error("CONFIG_SIGNERS entry '$spec' needs $key$suffix")

            /** A setting that names a curve or a digest; a value that is neither stops the start. */
            fun <T> setting(key: String, parse: (String?, String) -> T): T = try {
                parse(value(key), "$key$suffix")
            } catch (e: IllegalArgumentException) {
                error("CONFIG_SIGNERS entry '$spec': ${e.message}")
            }

            return when (type) {
                "local" -> {
                    val curve = setting("SIGNING_KEY_CURVE", SigningCurve::parse)
                    LocalFileSigner(
                        keyFile = value("SIGNING_KEY_PATH")?.let(::File)
                            ?: if (name == null) defaultKeyFile
                            else File(defaultKeyFile.absoluteFile.parentFile, "signing-key-$name.pem"),
                        password = value("SIGNING_KEY_PASSWORD") ?: env["SIGNING_KEY_PASSWORD"]?.takeIf { it.isNotBlank() },
                        name = spec,
                        curve = curve,
                        digestSetting = setting("SIGNING_KEY_DIGEST", DigestSetting::parse)
                    ).also { warnOfAnotherCurve(it, curve, "SIGNING_KEY_CURVE$suffix") }
                }
                "pkcs11" -> Pkcs11Signer(
                    name = spec,
                    library = required("PKCS11_LIBRARY"),
                    slotListIndex = value("PKCS11_SLOT_INDEX")?.toIntOrNull() ?: 0,
                    pin = required("PKCS11_PIN"),
                    keyLabel = value("PKCS11_KEY_LABEL") ?: "pinvault-config-signing",
                    generateIfMissing = value("PKCS11_GENERATE_KEY") == "true",
                    curve = setting("PKCS11_KEY_CURVE", SigningCurve::parse),
                    digestSetting = setting("PKCS11_DIGEST", DigestSetting::parse)
                ).also { warnOfAnotherCurve(it, setting("PKCS11_KEY_CURVE", SigningCurve::parse), "PKCS11_KEY_CURVE$suffix") }
                "command" -> CommandSigner(
                    name = spec,
                    command = required("SIGNER_COMMAND"),
                    publicKey = SigningKeys.decodePublicKey(
                        value("SIGNER_PUBLIC_KEY")
                            ?: value("SIGNER_PUBLIC_KEY_FILE")?.let { File(it).readText() }
                            ?: error("CONFIG_SIGNERS entry '$spec' needs SIGNER_PUBLIC_KEY$suffix or SIGNER_PUBLIC_KEY_FILE$suffix")
                    ),
                    timeoutMs = value("SIGNER_TIMEOUT_MS")?.toLongOrNull() ?: 10_000,
                    passEnv = value("SIGNER_PASS_ENV").orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }.toSet(),
                    digestSetting = setting("SIGNER_DIGEST", DigestSetting::parse),
                    input = (value("SIGNER_INPUT") ?: "payload").lowercase().also {
                        require(it in CommandSigner.INPUTS) { "SIGNER_INPUT$suffix must be payload, digest or digest-padded" }
                    }
                )
                else -> error("Unknown signer type '$type' in CONFIG_SIGNERS (use local, pkcs11 or command)")
            }
        }

        /**
         * One signature from an external signer, checked with its key and
         * digest: a signer that answers with something devices would refuse
         * must not be found out by the first request.
         */
        private fun trySigner(signer: ConfigSigner) {
            val probe = "pinvault-signer-check".toByteArray()
            val signature = try {
                signer.sign(probe)
            } catch (e: CommandSigner.SignatureMismatch) {
                error("CONFIG_SIGNERS entry '${signer.name}': ${e.message}")
            } catch (e: Exception) {
                println("ConfigSigningService: WARNING — signer '${signer.name}' could not be tried at start: ${e.message}")
                return
            }
            check(SigningKeys.verify(SigningKeys.decodePublicKey(signer.publicKeyBase64), probe, signature, signer.digest)) {
                "CONFIG_SIGNERS entry '${signer.name}': its signature does not verify with its own public key and ${signer.digest.hash}"
            }
        }

        /** The curve setting is for the next key made; say so when the key in use is on another curve. */
        private fun warnOfAnotherCurve(signer: ConfigSigner, curve: SigningCurve, variable: String) {
            if (signer.keyClass != curve.keyClass) {
                println(
                    "ConfigSigningService: signer '${signer.name}' holds an ${signer.keyClass.label} key; $variable=${curve.setting} " +
                        "applies to the next key generated here and leaves this one as it is."
                )
            }
        }
    }
}
