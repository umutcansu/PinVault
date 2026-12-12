package io.github.umutcansu.pinvault.crypto

import com.google.gson.Gson
import io.github.umutcansu.pinvault.model.ConfigApiBlock
import io.github.umutcansu.pinvault.model.SignatureEntry
import io.github.umutcansu.pinvault.model.SignedKeySet
import io.github.umutcansu.pinvault.model.SigningKeySetPayload
import io.github.umutcansu.pinvault.model.SigningStatus
import io.github.umutcansu.pinvault.model.StoreUnreadableException
import io.github.umutcansu.pinvault.store.SigningKeyStore
import timber.log.Timber
import java.util.concurrent.ConcurrentHashMap

/**
 * Which keys a Config API block trusts to sign its configs and vault files,
 * how many of them have to sign, and how that list changes over the air.
 *
 * Three layers, each optional and off unless the block configures it:
 *
 * 1. **Several trusted keys** (`signaturePublicKeys`). One valid signature is
 *    enough. Ship an offline backup key in the app and the backend can switch
 *    to it — after the primary is lost or stolen — without an app update.
 * 2. **m-of-n** (`requiredSignatures`). A config needs valid signatures from
 *    that many DISTINCT trusted keys. With the keys held by different people
 *    or systems, none of them can publish pins alone.
 * 3. **Signing-key sets** (`recoveryPublicKeys`). Offline recovery keys sign
 *    a versioned list of signing keys. A device applies a list newer than the
 *    one it holds and from then on trusts exactly that list, which is how a
 *    signing key is rotated or REVOKED without an app update. Recovery keys
 *    never sign configs, a set may not name one as a signing key, and a stolen
 *    signing key cannot produce a set.
 *
 * Keys are compared in canonical form (parsed and re-encoded), never as the
 * text they were configured with: two spellings of one key must not count as
 * two signers.
 *
 * With none of the layers configured this behaves exactly like the single
 * `signaturePublicKey` check it replaces.
 */
internal class SignatureTrust(
    val configApiId: String,
    builtInKeys: List<String>,
    builtInThreshold: Int,
    recoveryKeys: List<String>,
    recoveryThreshold: Int,
    /**
     * The block's `serverScope`. A signing-key set whose payload names a
     * `configApiId` is applied only when it names this one: one recovery key
     * set may serve several Config APIs, and a set made for another of them
     * must not replace this block's keys. A set that names none is accepted
     * as before (the field is optional; older sets do not carry it).
     */
    private val serverScope: String? = null,
    storeProvider: () -> SigningKeyStore?
) {
    /** Convenience for tests and callers that already hold the store. */
    constructor(
        configApiId: String,
        builtInKeys: List<String>,
        builtInThreshold: Int,
        recoveryKeys: List<String>,
        recoveryThreshold: Int,
        store: SigningKeyStore?,
        serverScope: String? = null
    ) : this(configApiId, builtInKeys, builtInThreshold, recoveryKeys, recoveryThreshold, serverScope, { store })

    // Compiled-in keys, as [SpkiKeys] reads them. `usable` are the keys this
    // library verifies with; `all` adds the well-formed keys of a kind it does
    // not know (a later library may), which sign nothing here but are still
    // part of what the build trusts: they stay in [anchorsFingerprint] and are
    // compared when a key set names a recovery key.
    private val builtIn: Anchors = anchors(builtInKeys, "signing")
    private val builtInKeys: List<String> = builtIn.usable
    private val builtInThreshold = builtInThreshold.coerceAtLeast(1)
    private val recoveryAll: List<String> = anchors(recoveryKeys, "recovery").all.filter { key ->
        (key !in builtIn.all).also { distinct ->
            if (!distinct) Timber.e("Config API '%s': a recovery key is also a signing key — ignoring it as a recovery key", configApiId)
        }
    }
    private val recoveryKeys: List<String> = recoveryAll.filter { SpkiKeys.read(it).keyClass.isSigningKey }
    private val recoveryThreshold = recoveryThreshold.coerceAtLeast(1)

    /**
     * SHA-256 (hex) over what this build trusts by itself: the compiled-in
     * signing keys and how many must sign, the recovery keys and their
     * threshold, in canonical form and order. It changes only with an app
     * update that rotates them; see `SSLCertificateUpdater.syncTrustAnchors`.
     *
     * Every compiled-in key that is a key at all is in it, whether or not
     * this library verifies with its kind: a library that later learns a kind
     * then computes the same value, and no update of the library alone resets
     * what the device remembers.
     */
    fun anchorsFingerprint(): String = fingerprintOf(builtIn.all, recoveryAll)

    /**
     * [anchorsFingerprint] as libraries up to 2.17.1 computed it: only the keys
     * they verified with (a compiled-in RSA or other non-EC key was left out).
     * A device whose stored fingerprint equals this one met the SAME build, read
     * by an older library: the fingerprint is recorded again without resetting
     * the replay watermarks — an upgrade of the library alone resets nothing.
     */
    fun legacyAnchorsFingerprint(): String = fingerprintOf(builtInKeys, recoveryKeys)

    private fun fingerprintOf(signing: List<String>, recovery: List<String>): String {
        val text = buildString {
            append("pinvault-trust-anchors:v1\n")
            append("signing:").append(builtInThreshold).append('\n')
            signing.sorted().forEach { append(it).append('\n') }
            append("recovery:").append(recoveryThreshold).append('\n')
            recovery.sorted().forEach { append(it).append('\n') }
        }
        return java.security.MessageDigest.getInstance("SHA-256").digest(text.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it.toInt() and 0xFF) }
    }

    /**
     * Opened on first use, off the init path. A store that fails to open is
     * NOT "no persisted set": the set may hold a revocation, and falling back
     * to the compiled-in keys would trust the revoked key again for the rest
     * of the process. The failure is thrown as [StoreUnreadableException] to
     * whoever asked (nothing verifies for that attempt) and opening is tried
     * again on the next use — `lazy` does not keep a failed result.
     */
    private val store: SigningKeyStore? by lazy {
        try {
            storeProvider()
        } catch (e: StoreUnreadableException) {
            throw e
        } catch (e: Exception) {
            Timber.e(e, "Config API '%s': signing-key store unavailable — nothing is verified until it opens", configApiId)
            throw StoreUnreadableException(
                "Config API '$configApiId': the signing-key store cannot be opened right now (${e.javaClass.simpleName})", e
            )
        }
    }

    private val gson = Gson()
    private val lock = Any()
    private val keyIds = ConcurrentHashMap<String, String>()

    /** Verified copy of the stored key set; `null` = the compiled-in keys apply. */
    @Volatile private var activeSet: KeySet? = null
    @Volatile private var activeSetLoaded = false
    @Volatile private var lastSignedBy: List<String> = emptyList()

    // From the keys as configured, not as parsed: a block whose keys are all
    // malformed must fail closed (nothing verifies), not look unsigned.
    private val configured = builtInKeys.any { it.isNotBlank() }

    /** False only when the block has no signing key configured at all (`allowUnsigned()`). */
    val isEnabled: Boolean get() = configured

    fun trustedKeys(): List<String> = currentSet()?.keys ?: builtInKeys

    fun requiredSignatures(): Int = currentSet()?.requiredSignatures ?: builtInThreshold

    fun keySetVersion(): Int = currentSet()?.version ?: 0

    /** Where the block's config store remembers the key-set version it last saw in force; see [missingKeySet]. */
    @Volatile private var rememberedKeySetVersion: () -> Int? = { null }

    /**
     * Tells this trust where the version of the signing-key set last seen in
     * force is remembered (the block's config store, a file other than the
     * one the set itself is in). Set by the block's updater, which keeps that
     * record.
     */
    fun rememberKeySetVersion(provider: () -> Int?) {
        rememberedKeySetVersion = provider
    }

    /**
     * The key-set version this device remembers having had in force when the
     * set in force now is OLDER than that — or there is none — else null.
     *
     * A set revokes signing keys. When its entry is removed from storage (by
     * whoever can write the app's files), "no set" used to mean "the
     * compiled-in keys": exactly the keys a set revokes, so a revoked key
     * verified configs and vault files again (review 2026-11-14). While this
     * returns a version, nothing verifies ([evaluate] refuses) and callers
     * that hold something stored treat it as "cannot be checked right now":
     * not used, not deleted. A set of at least that version — it rides along
     * with every config response — ends it.
     *
     * @throws StoreUnreadableException when either record cannot be read right now
     */
    fun missingKeySet(): Int? = rememberedKeySetVersion()?.takeIf { it > keySetVersion() }

    /** [missingKeySet] in words, for a result or a log; null when no set is missing. */
    fun missingKeySetReason(): String? = missingKeySet()?.let { remembered ->
        val inForce = keySetVersion()
        "this device applied signing-key set v$remembered before, but " +
            (if (inForce == 0) "none is on record now" else "only v$inForce is on record now") +
            " — the keys that set revoked could sign again. Nothing is verified until the server delivers " +
            "signing-key set v$remembered or newer (it rides along with the config response)."
    }

    fun status(): SigningStatus = SigningStatus(
        configApiId = configApiId,
        trustedKeyIds = trustedKeys().map(::keyId),
        requiredSignatures = requiredSignatures(),
        keySetVersion = keySetVersion(),
        recoveryKeyIds = recoveryKeys.map(::keyId),
        lastConfigSignedBy = lastSignedBy
    )

    /**
     * Applies a signing-key set delivered with a config, if it is newer than
     * the one this block holds.
     *
     * Throws [SecurityException] when the set is present but does not carry
     * enough valid recovery signatures or is malformed: a backend that sends a
     * set means it, and silently keeping the old keys would hide a forged or
     * broken rotation. A set that is merely older or equal is ignored — it is
     * what every response carries once the rotation has reached this device.
     *
     * @return true when [incoming] was newer and is now the set in force.
     * @throws StoreUnreadableException when the set applied so far cannot be
     *   read right now; nothing is applied then.
     */
    fun applyKeySetUpdate(incoming: SignedKeySet?): Boolean {
        if (incoming == null) return false
        if (recoveryKeys.isEmpty()) {
            Timber.w(
                "Config API '%s': the response carries a signing-key set but no recoveryPublicKeys " +
                    "are configured — ignoring it and keeping the compiled-in keys",
                configApiId
            )
            return false
        }
        val candidate = check(incoming)
        synchronized(lock) {
            val current = currentSet()
            val currentVersion = current?.version ?: 0
            if (io.github.umutcansu.pinvault.ssl.ConfigIntakeRules.keySetVersionProblem(currentVersion, candidate.version) ==
                io.github.umutcansu.pinvault.ssl.ConfigIntakeRules.KeySetVersionProblem.JUMP) {
                // Versions never go back down: a stray one would leave this device on
                // the set in force for good (review 2026-12-12, A3).
                throw SecurityException(
                    "Signing-key set rejected — v${candidate.version} is more than " +
                        "${io.github.umutcansu.pinvault.ssl.ConfigIntakeRules.MAX_VERSION_JUMP} above v$currentVersion."
                )
            }
            when {
                candidate.version > currentVersion -> {
                    store?.save(configApiId, incoming)
                    activeSet = candidate
                    activeSetLoaded = true
                    Timber.i(
                        "Config API '%s': signing-key set v%d applied — %d trusted key(s), %d signature(s) required",
                        configApiId, candidate.version, candidate.keys.size, candidate.requiredSignatures
                    )
                    return true
                }
                candidate.version == currentVersion && current != null &&
                    candidate.keys.toSet() != current.keys.toSet() ->
                    Timber.w(
                        "Config API '%s': a different signing-key set with the same version v%d was " +
                            "offered — keeping the one already applied",
                        configApiId, currentVersion
                    )
                else -> Timber.d(
                    "Config API '%s': signing-key set v%d is not newer than v%d — nothing to apply",
                    configApiId, candidate.version, currentVersion
                )
            }
        }
        return false
    }

    /**
     * Checks [payload] against the signatures in [entries]. The result is ok
     * when at least [requiredSignatures] distinct trusted keys produced one of
     * them; [Verification.detail] explains a failure in words fit for a log or
     * an `UpdateResult.Failed` reason.
     */
    fun verifyConfig(payload: String, entries: List<SignatureEntry>): Verification {
        val result = evaluate(payload, entries)
        if (result.ok) lastSignedBy = result.signedBy
        return result
    }

    /**
     * [verifyConfig] for a config envelope read back from storage: the same
     * check against the keys trusted now, without recording its signers as
     * "the last accepted config".
     */
    fun verifyStoredConfig(payload: String, entries: List<SignatureEntry>): Verification = evaluate(payload, entries)

    /**
     * Same as [verifyConfig] for a vault file's canonical content string:
     * v1 when [serverScope] is null, v2 (which names that Config API) when
     * the block set one. [entries] must be the signatures of that scheme.
     */
    fun verifyVaultFile(
        key: String,
        version: Int,
        plaintext: ByteArray,
        entries: List<SignatureEntry>,
        serverScope: String? = null
    ): Verification = evaluate(
        if (serverScope == null) ConfigSignatureVerifier.vaultCanonical(key, version, plaintext)
        else ConfigSignatureVerifier.vaultCanonicalV2(serverScope, key, version, plaintext),
        entries
    )

    /**
     * The entries of [entries] that are each a valid signature of the vault
     * file by a key trusted now (the threshold is not asked: a caller that
     * keeps signatures keeps only these, so an answer that met the threshold
     * with one good signature cannot slip unverified entries in with it).
     * Empty while the key set is missing.
     */
    fun vaultEntriesThatVerify(
        key: String,
        version: Int,
        plaintext: ByteArray,
        entries: List<SignatureEntry>,
        serverScope: String? = null
    ): List<SignatureEntry> {
        if (missingKeySetReason() != null) return emptyList()
        val payload = if (serverScope == null) ConfigSignatureVerifier.vaultCanonical(key, version, plaintext)
            else ConfigSignatureVerifier.vaultCanonicalV2(serverScope, key, version, plaintext)
        val keys = currentSet()?.keys ?: builtInKeys
        // One entry per key: the same good signature sent sixteen times, or sixteen
        // fresh ones by one key, must not fill the record either.
        val used = HashSet<String>()
        // Twice the entries a signature check reads: a refresh passes the offered AND the
        // recorded entries (16 each at most) to keep one per key across both (review 2026-12-12, F4).
        return entries.take(2 * MAX_ENTRIES).filter { entry ->
            val key = validSigners(payload, listOf(entry), keys.filter { it !in used }).firstOrNull()
            key != null && used.add(key)
        }
    }

    private fun evaluate(payload: String, entries: List<SignatureEntry>): Verification {
        // Callers ask missingKeySet first and keep what they hold; this is
        // the floor under them — no signature counts while the set is gone.
        missingKeySetReason()?.let { reason ->
            return Verification(ok = false, signedBy = emptyList(), required = requiredSignatures(), detail = " Not checked: $reason")
        }
        // One snapshot for the keys AND the count: a key-set update landing
        // between two separate reads could pair the old keys with a new count.
        val set = currentSet()
        val keys = set?.keys ?: builtInKeys
        val required = set?.requiredSignatures ?: builtInThreshold
        val signers = validSigners(payload, entries, keys)
        if (signers.size >= required) {
            return Verification(ok = true, signedBy = signers.map(::keyId), required = required, detail = "")
        }
        val detail = buildString {
            if (required > 1) append(" ${signers.size} of $required required signatures valid.")
            // Name the reason an operator will want first: the signature is
            // genuine, but from a key the applied set no longer trusts.
            if (set != null && signers.isEmpty()) {
                val revoked = validSigners(payload, entries, builtInKeys.filter { it !in set.keys })
                if (revoked.isNotEmpty()) {
                    append(
                        " Signed by a key revoked by signing-key set v${set.version} " +
                            "(${revoked.joinToString { keyId(it) }})."
                    )
                }
            }
        }
        return Verification(ok = false, signedBy = signers.map(::keyId), required = required, detail = detail)
    }

    /**
     * Distinct keys from [keys] (canonical) that produced a valid signature in
     * [entries]. An entry's `keyId` only decides which key is tried first — it
     * is not signed, so a missing or wrong hint must not turn a good signature
     * bad. At most [MAX_ENTRIES] entries are looked at: each one may cost a
     * verification per trusted key.
     */
    private fun validSigners(payload: String, entries: List<SignatureEntry>, keys: List<String>): List<String> {
        if (keys.isEmpty()) return emptyList()
        val verified = LinkedHashSet<String>()
        // Gson fills absent fields — and `null` array elements — with null
        // regardless of the Kotlin types, so both are treated as nullable here.
        @Suppress("USELESS_CAST")
        for (entry in (entries as List<SignatureEntry?>).take(MAX_ENTRIES)) {
            if (entry == null) continue
            @Suppress("USELESS_CAST")
            val signature = (entry.signature as String?)?.takeIf { it.isNotBlank() } ?: continue
            val hinted = entry.keyId?.let { id -> keys.filter { keyId(it) == id } }.orEmpty()
            for (key in hinted + keys.filter { it !in hinted }) {
                if (key in verified) continue
                if (ConfigSignatureVerifier.verifyQuietly(payload, signature, key)) {
                    verified += key
                    break
                }
            }
            if (verified.size == keys.size) break
        }
        return verified.toList()
    }

    /**
     * The applied key set, read from the store on first use. A read that
     * fails ([StoreUnreadableException]) leaves it unloaded — never "loaded,
     * none" — so the caller's check fails now and the read is tried again.
     */
    private fun currentSet(): KeySet? {
        if (recoveryKeys.isEmpty()) return null
        if (!activeSetLoaded) {
            synchronized(lock) {
                if (!activeSetLoaded) {
                    activeSet = store?.load(configApiId)?.let { stored ->
                        try {
                            check(stored)
                        } catch (e: KeyListRefused) {
                            // The recovery keys did sign this set, and an earlier
                            // build of the library applied it; this one does not
                            // take its key list. The set may have revoked a key,
                            // so the compiled-in keys must not come back: nothing
                            // verifies until a newer set is applied.
                            Timber.e(
                                "Config API '%s': the stored signing-key set v%d is signed by the recovery keys but " +
                                    "this version of the library refuses its key list (%s). Nothing is verified for " +
                                    "this Config API until a signing-key set with a higher version arrives.",
                                configApiId, e.version, e.message
                            )
                            KeySet(e.version, emptyList(), builtInThreshold)
                        } catch (e: SecurityException) {
                            // Only possible when this build ships different
                            // recovery keys than the one that stored the set.
                            Timber.w(
                                "Config API '%s': the stored signing-key set no longer verifies against " +
                                    "this build's recovery keys — using the compiled-in keys (%s)",
                                configApiId, e.message
                            )
                            null
                        }
                    }
                    activeSetLoaded = true
                }
            }
        }
        return activeSet
    }

    private fun check(keySet: SignedKeySet): KeySet {
        @Suppress("USELESS_CAST")
        val entries = (keySet.signatures as List<SignatureEntry>?).orEmpty()
        @Suppress("USELESS_CAST")
        val payload = (keySet.payload as String?)
            ?: throw SecurityException("Signing-key set rejected — it has no payload.")
        val signers = validSigners(payload, entries, recoveryKeys)
        if (signers.size < recoveryThreshold) {
            throw SecurityException(
                "Signing-key set rejected — ${signers.size} of $recoveryThreshold required recovery " +
                    "signature(s) valid. Keeping the current signing keys."
            )
        }
        val parsed = try {
            gson.fromJson(payload, SigningKeySetPayload::class.java)
        } catch (_: Exception) {
            null
        }
        // The rule every signed JSON is held to on every platform ([SignedJson]):
        // two `keys` members were the server's signers here and a rogue key on iOS
        // (review 2026-12-12, F1). After the recovery signatures verified, so a
        // stored set refused here blocks verification until a newer one, as any
        // key list this library refuses.
        SignedJson.problem(payload)?.let { problem ->
            throw KeyListRefused(parsed?.version ?: 0, "Signing-key set rejected — $problem")
        }
        if (parsed == null) throw SecurityException("Signing-key set rejected — the payload is not a key set.")
        if (parsed.type != KEY_SET_TYPE) {
            throw SecurityException("Signing-key set rejected — type '${parsed.type}' is not '$KEY_SET_TYPE'.")
        }
        if (parsed.version <= 0) {
            throw SecurityException("Signing-key set rejected — version must be positive.")
        }
        // Inside the recovery-signed payload, so it cannot be swapped: the Config
        // APIs the set was made for (`configApiIds`, or the single `configApiId`).
        @Suppress("USELESS_CAST")
        val scopedTo = (listOf(parsed.configApiId) + (parsed.configApiIds as List<String?>?).orEmpty())
            .filterNotNull().filter { it.isNotBlank() }.distinct()
        if (scopedTo.isNotEmpty() && serverScope != null && serverScope !in scopedTo) {
            throw SecurityException(
                "Signing-key set rejected — it was made for Config API " +
                    "${scopedTo.take(8).joinToString { "'${it.take(64)}'" }}, this block is '$serverScope' (serverScope)."
            )
        }
        if (scopedTo.isEmpty() && serverScope != null) {
            // Accepted (sets made before the field existed name nothing), but it is
            // what lets another deployment's set in when both share a recovery key.
            Timber.w(
                "Config API '%s': the signing-key set v%d names no Config API — any deployment that shares " +
                    "this app's recovery keys could have made it. Publish sets with configApiIds.",
                configApiId, parsed.version
            )
        }
        val raw = parsed.keys.orEmpty().filterNotNull()
        if (raw.size > MAX_SET_KEYS) {
            // After the recovery signatures verified: a stored set refused here blocks
            // verification until a newer one, never falls back to the compiled-in keys
            // (2.17.1 left blank entries out of the count, so such a set may be on record).
            throw KeyListRefused(parsed.version, "Signing-key set rejected — more than $MAX_SET_KEYS keys.")
        }
        // Every entry is read by one rule ([SpkiKeys]). A key that is no key
        // refuses the set. A well-formed key of a kind this library does not
        // know is skipped: it signs nothing here, and a library that knows the
        // kind will use it.
        val read = raw.map { key ->
            SpkiKeys.read(key).also {
                if (it.keyClass == KeyClass.MALFORMED) {
                    throw KeyListRefused(parsed.version, "Signing-key set rejected — not a public key: ${key.take(16)}…")
                }
            }
        }
        val all = read.mapNotNull { it.canonical }.distinct()
        if (all.any { it in recoveryAll }) {
            throw SecurityException("Signing-key set rejected — a recovery key may not be a signing key.")
        }
        val keys = read.filter { it.keyClass.isSigningKey }.mapNotNull { it.canonical }.distinct()
        if (keys.size < all.size) {
            Timber.w(
                "Config API '%s': signing-key set v%d lists %d key(s) of a kind this library does not verify with — skipped",
                configApiId, parsed.version, all.size - keys.size
            )
        }
        if (keys.isEmpty()) {
            throw KeyListRefused(parsed.version, "Signing-key set rejected — it lists no signing key this library verifies with.")
        }
        // A set can raise the number of signatures a config needs, never lower
        // it below what the app itself demands.
        val required = maxOf(builtInThreshold, parsed.requiredSignatures ?: 1)
        if (required > MAX_ENTRIES) {
            throw KeyListRefused(
                parsed.version,
                "Signing-key set rejected — it requires $required signatures, but at most $MAX_ENTRIES are read."
            )
        }
        if (required > keys.size) {
            throw KeyListRefused(
                parsed.version,
                "Signing-key set rejected — it requires $required signatures but lists only ${keys.size} key(s) " +
                    "this library verifies with."
            )
        }
        return KeySet(parsed.version, keys, required)
    }

    /**
     * A set the recovery keys signed, with a readable payload, whose key list
     * this library does not take: a key that is no key, no key it verifies
     * with, or more signatures required than such keys. For a set that
     * ARRIVES it is a refusal like any other. For the STORED set it is not
     * "no set": see [currentSet].
     */
    private class KeyListRefused(val version: Int, message: String) : SecurityException(message)

    /** Compiled-in keys in canonical form: those this library verifies with, and all that are keys at all. */
    private class Anchors(val usable: List<String>, val all: List<String>)

    private fun anchors(keys: List<String>, role: String): Anchors {
        val read = keys.map { key ->
            SpkiKeys.read(key).also {
                when {
                    it.keyClass == KeyClass.MALFORMED ->
                        Timber.e("Config API '%s': ignoring a %s key that is not a public key (%s…)", configApiId, role, key.take(16))
                    !it.keyClass.isSigningKey ->
                        Timber.e(
                            "Config API '%s': a %s key is of a kind this library does not verify with — it signs nothing here (%s…)",
                            configApiId, role, key.take(16)
                        )
                }
            }
        }
        return Anchors(
            usable = read.filter { it.keyClass.isSigningKey }.mapNotNull { it.canonical }.distinct(),
            all = read.mapNotNull { it.canonical }.distinct()
        )
    }

    private fun keyId(key: String): String =
        keyIds.getOrPut(key) { ConfigSignatureVerifier.keyIdOf(key) ?: "invalid-key" }

    /** Outcome of a signature check. */
    data class Verification(
        val ok: Boolean,
        /** Key ids whose signatures verified. */
        val signedBy: List<String>,
        val required: Int,
        /** Empty when [ok]; otherwise a sentence (with a leading space) explaining why. */
        val detail: String
    )

    private data class KeySet(val version: Int, val keys: List<String>, val requiredSignatures: Int)

    companion object {
        const val KEY_SET_TYPE = "pinvault-signing-keys"

        /** Signature entries looked at per document; the rest are ignored. */
        private const val MAX_ENTRIES = 16

        /** Keys a signing-key set may list. */
        private const val MAX_SET_KEYS = 32

        /** The trust a block's configuration asks for, or `null` when it runs unsigned. */
        fun forBlock(block: ConfigApiBlock, storeProvider: () -> SigningKeyStore?): SignatureTrust? {
            val keys = block.effectiveSignatureKeys()
            if (keys.isEmpty()) return null
            return SignatureTrust(
                configApiId = block.id,
                builtInKeys = keys,
                builtInThreshold = block.requiredSignatures,
                recoveryKeys = block.recoveryPublicKeys,
                recoveryThreshold = block.requiredRecoverySignatures,
                storeProvider = storeProvider,
                serverScope = block.serverScope
            )
        }

        fun forBlock(block: ConfigApiBlock, store: SigningKeyStore?): SignatureTrust? = forBlock(block) { store }

        /** A single fixed key: one signature from it is required, no rotation. */
        fun single(configApiId: String, key: String) =
            SignatureTrust(configApiId, listOf(key), 1, emptyList(), 1) { null }
    }
}
