package com.example.pinvault.server.service

import com.example.pinvault.server.model.SignatureEntry
import com.example.pinvault.server.model.SignedKeySetWire
import com.example.pinvault.server.service.signing.SigningKeys
import com.example.pinvault.server.store.SigningKeySetStore
import com.example.pinvault.server.store.StoredKeySet
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonPrimitive
import java.security.PublicKey
import java.time.Instant
import java.util.Base64

/**
 * Accepts signing-key sets from the operator and relays the latest one to
 * devices.
 *
 * The server holds no recovery key, so it can neither create nor alter a set;
 * it only checks an uploaded one the way a device will — recovery signatures
 * (`RECOVERY_PUBLIC_KEYS`, `RECOVERY_REQUIRED_SIGNATURES`), type, a version
 * above the current one, parseable keys, no recovery key doubling as a
 * signing key — so a broken set is refused here instead of failing every
 * config fetch on every device. Without recovery keys the feature is off and
 * uploads are refused.
 *
 * ## Generations
 *
 * "A device" is not one thing: an app release that carries other recovery
 * keys (new keys on another curve, say) checks a set with those, and with the
 * signature threshold compiled into it. Each such family of releases still in
 * the field is a [Generation] (`RECOVERY_GENERATIONS`); a set is relayed only
 * when EVERY generation would accept it, because one that would not refuses
 * the set and every config response that carries it. With no generations
 * named there is one, `default`, and the service behaves as it always has.
 */
class SigningKeySetService(
    private val store: SigningKeySetStore,
    private val signing: ConfigSigningService,
    recoveryKeys: List<String>,
    private val recoveryThreshold: Int = 1,
    /** The generations `RECOVERY_GENERATIONS` names, after `default` ([recoveryKeys], when it has any). */
    moreGenerations: List<Generation> = emptyList(),
    /** `requiredSignatures` compiled into the `default` generation's apps (`APP_REQUIRED_SIGNATURES`). */
    defaultSignatureThreshold: Int = 1
) {
    /**
     * The recovery keys and thresholds compiled into one family of app
     * releases. [keys] are canonical Base64 (X.509), without repeats.
     */
    class Generation(
        val name: String,
        keys: List<String>,
        /** How many of [keys] must sign a set (`requiredRecoverySignatures` in the app). */
        val recoveryThreshold: Int,
        /** `requiredSignatures` compiled into the app: a set cannot ask for fewer, and must list that many keys. */
        val signatureThreshold: Int = 1
    ) {
        val keys: List<Pair<String, PublicKey>> =
            keys.map { it.trim() }.filter { it.isNotEmpty() }
                .map { SigningKeys.canonical(it) }.distinct().map { it to SigningKeys.decodePublicKey(it) }

        init {
            require(this.keys.isNotEmpty()) { "recovery generation '$name' has no keys" }
            require(recoveryThreshold in 1..this.keys.size) {
                "recovery generation '$name': ${this.keys.size} key(s) cannot give $recoveryThreshold signature(s)"
            }
            // Devices read at most MAX_SIGNATURE_ENTRIES signatures: an app that asks for more verifies nothing.
            require(signatureThreshold in 1..MAX_SIGNATURE_ENTRIES) {
                "recovery generation '$name': a signature threshold of $signatureThreshold (devices read at most $MAX_SIGNATURE_ENTRIES signatures)"
            }
        }
    }

    /** `default` first when it has keys, then the named ones in the order given. */
    val generations: List<Generation> =
        (recoveryKeys.map { it.trim() }.filter { it.isNotEmpty() }.takeIf { it.isNotEmpty() }
            ?.let { listOf(Generation(DEFAULT_GENERATION, it, recoveryThreshold, defaultSignatureThreshold)) } ?: emptyList()) + moreGenerations

    init {
        val names = generations.map { it.name.lowercase() }
        require(names.distinct().size == names.size) { "two recovery generations share a name: ${names.joinToString()}" }
    }

    /** Every generation's recovery keys: none of them may also sign configs. */
    private val recoveryPublicKeys: List<Pair<String, PublicKey>> = generations.flatMap { it.keys }.distinctBy { it.first }

    init {
        // Devices ignore a recovery key that is also one of their signing keys
        // (SignatureTrust): a set this server counted as signed by it would reach
        // them with one signature too few, and they would refuse it and every
        // config that carries it.
        val signerKeys = signing.signers.map { runCatching { SigningKeys.canonical(it.publicKeyBase64) }.getOrDefault(it.publicKeyBase64) }
        recoveryPublicKeys.firstOrNull { it.first in signerKeys }?.let { (key, _) ->
            val signer = signing.signers.first { runCatching { SigningKeys.canonical(it.publicKeyBase64) }.getOrNull() == key }
            throw IllegalArgumentException(
                "Recovery key ${SigningKeys.keyIdOf(key).take(12)}… is also the key of signer '${signer.name}'. Devices ignore a " +
                    "recovery key that signs configs, so the sets it signs would not count there: keep recovery keys offline and apart."
            )
        }
    }

    /** The `default` generation, for the fields that have always described "the" recovery keys. */
    private val defaultGeneration: Generation? = generations.firstOrNull { it.name == DEFAULT_GENERATION }

    /** The recovery keys a build made today should carry: the last generation's (canonical Base64). */
    val newestRecoveryKeys: List<String> get() = generations.lastOrNull()?.keys?.map { it.first }.orEmpty()

    val enabled: Boolean get() = generations.isNotEmpty()

    init {
        // The set in force was published by an earlier version of the server, or
        // checked against the generations of its day: say at start what apps of
        // this release (or of a generation added since) would make of it.
        if (enabled) {
            val log = org.slf4j.LoggerFactory.getLogger(SigningKeySetService::class.java)
            runCatching { publishedSetProblems() }.getOrDefault(emptyList()).forEach { problem ->
                if (problem.kind == SetProblem.OLD_APPS) log.warn(problem.message) else log.error(problem.message)
            }
        }
    }

    /**
     * One thing devices would hold against the published set. [kind]:
     * [REFUSED_ENTRY] and [TOO_FEW_USABLE] — apps on this release refuse the
     * set and every config that carries it; [GENERATION] — the apps of one
     * recovery generation do; [OLD_APPS] — apps on PinVault 2.17.1 or older
     * may (current apps skip the key). [standardForm]: the same key in the
     * form devices read, when one exists.
     */
    @Serializable
    data class SetProblem(
        val kind: String,
        val message: String,
        val version: Int,
        /** Position of the key in the set's `keys` (0-based), for a problem with one key. */
        val entry: Int? = null,
        val standardForm: String? = null
    ) {
        val refusedByCurrentApps: Boolean get() = kind == REFUSED_ENTRY || kind == TOO_FEW_USABLE || kind == GENERATION || kind == VERSION_JUMP

        companion object {
            const val REFUSED_ENTRY = "refused_entry"
            const val TOO_FEW_USABLE = "too_few_usable"
            const val GENERATION = "generation"
            const val OLD_APPS = "old_apps"
            /** More than [MAX_KEY_SET_VERSION_JUMP] above the set before it: devices that held that one refuse it. */
            const val VERSION_JUMP = "version_jump"
        }
    }

    /**
     * What devices hold against the set in force, read with the devices' own
     * key rule ([com.example.pinvault.server.service.signing.SpkiKeys]): the
     * ONE answer for the start-up log, the signing status, the setup wizard
     * and the pre-upgrade check. Empty when no set is published (or key sets
     * are off).
     */
    fun publishedSetProblems(): List<SetProblem> {
        if (!enabled) return emptyList()
        val set = store.latest() ?: return emptyList()
        val next = set.version + 1
        shapeProblem(set.payload)?.let { problem ->
            return listOf(SetProblem(SetProblem.REFUSED_ENTRY, "The published signing-key set v${set.version} has a field devices read " +
                "differently: $problem Android and iOS may disagree on it: publish version $next with plain JSON types.", set.version))
        }
        val parsed = parse(set.payload)
            ?: return listOf(SetProblem(SetProblem.REFUSED_ENTRY, "The published signing-key set v${set.version} does not read as a set " +
                "(a key that is not a JSON string, broken JSON). Devices refuse it and every config that carries it: publish version $next.", set.version))
        val out = mutableListOf<SetProblem>()
        val usable = mutableSetOf<String>()
        parsed.entries.forEachIndexed { index, entry ->
            val read = com.example.pinvault.server.service.signing.SpkiKeys.read(entry)
            val where = "The published signing-key set v${set.version}, key ${index + 1} of ${parsed.entries.size}"
            when {
                entry.isBlank() -> out += SetProblem(SetProblem.REFUSED_ENTRY,
                    "$where, is empty. Apps on this release refuse a set with an empty entry, and every config that carries it: " +
                        "publish version $next without it before the app update reaches devices.", set.version, index)
                read.keyClass == com.example.pinvault.server.service.signing.KeyClass.MALFORMED -> {
                    val standard = com.example.pinvault.server.service.signing.KeyForms.standardFormOf(entry)
                    out += SetProblem(SetProblem.REFUSED_ENTRY,
                        "$where, is not in the form devices read (${entry.take(16)}…). Apps on this release refuse the set and every config " +
                            "that carries it: publish version $next before the app update reaches devices. " +
                            com.example.pinvault.server.service.signing.KeyForms.advice(entry), set.version, index, standard)
                }
                read.keyClass == com.example.pinvault.server.service.signing.KeyClass.UNKNOWN -> out += SetProblem(SetProblem.OLD_APPS,
                    "$where, is of a kind the devices do not verify with (${entry.take(16)}…). Current apps skip it; apps on PinVault " +
                        "2.17.1 or older may refuse the set and every config that carries it.", set.version, index)
                else -> usable += read.canonical!!
            }
        }
        if (usable.size < parsed.requiredSignatures) {
            out += SetProblem(SetProblem.TOO_FEW_USABLE,
                "The published signing-key set v${set.version} asks for ${parsed.requiredSignatures} signature(s) but lists ${usable.size} key(s) " +
                    "devices can use. Apps on this release refuse it and every config that carries it: publish version $next.", set.version)
        }
        store.all().getOrNull(1)?.let { previous ->
            keySetVersionProblem(previous.version, set.version)?.let { problem ->
                out += SetProblem(SetProblem.VERSION_JUMP,
                    "The published signing-key set v${set.version} follows v${previous.version}: $problem Publishing a higher version " +
                        "does not fix this — devices that hold v${previous.version} need an app update (or a reinstall) to take a set again.",
                    set.version)
            }
        }
        verdicts(set.payload, set.signatures).filter { it.problem != null }.forEach { verdict ->
            out += SetProblem(SetProblem.GENERATION,
                "The published signing-key set v${set.version} is not acceptable to recovery generation '${verdict.generation}': " +
                    "${verdict.problem} Apps of that generation refuse the set and every config that carries it. Publish version $next " +
                    "signed for every generation.", set.version)
        }
        return out
    }

    /** What one generation of apps makes of a set. [problem] null = accepted. */
    @Serializable
    data class Verdict(
        val generation: String,
        /** How many of this generation's recovery keys signed (among the entries a device reads). */
        val recoverySignatures: Int,
        val recoveryRequired: Int,
        /** The signatures a config needs once the set is applied: the larger of the app's own number and the set's. */
        val signaturesRequired: Int,
        val problem: String? = null
    )

    /**
     * Every generation's answer to the set in [payload] with [signatures] —
     * the ONE place this is decided, for an upload, for the approval card and
     * for the set already published. Empty when [payload] is not a set at all.
     */
    fun verdicts(payload: String, signatures: List<SignatureEntry>): List<Verdict> {
        val parsed = parse(payload) ?: return emptyList()
        val listed = parsed.keys.mapNotNull { runCatching { SigningKeys.keyIdOf(it) }.getOrNull() }.toSet()
        val activeListed = signing.signers.count { it.keyId in listed }
        return generations.map { generation ->
            val signed = validRecoverySigners(payload, signatures, generation.keys)
            val required = maxOf(generation.signatureThreshold, parsed.requiredSignatures, 1)
            val problem = when {
                signed < generation.recoveryThreshold ->
                    "$signed of ${generation.recoveryThreshold} required recovery signature(s) are valid" +
                        (if (digestHint(payload, signatures, generation.keys)) " (a signature made with another digest than SHA-256 does not count)" else "") + "."
                required > MAX_SIGNATURE_ENTRIES ->
                    "its apps would need $required signatures on every config, but devices read at most $MAX_SIGNATURE_ENTRIES."
                required > parsed.keys.size ->
                    "its apps need $required signature(s) on every config, but the set lists ${parsed.keys.size} key(s)."
                activeListed < required ->
                    "only $activeListed of this server's signers are in the set, but devices would need $required. Add the new key as a " +
                        "signer first (CONFIG_SIGNERS=local,local:next), publish the set, then retire the old signer."
                else -> null
            }
            Verdict(generation.name, signed, generation.recoveryThreshold, required, problem)
        }
    }

    /** True when an entry verifies with one of [keys] and its curve's own digest, but not with SHA-256. */
    private fun digestHint(payload: String, entries: List<SignatureEntry>, keys: List<Pair<String, PublicKey>>): Boolean {
        val bytes = payload.toByteArray(Charsets.UTF_8)
        return entries.take(MAX_SIGNATURE_ENTRIES).any { entry ->
            val der = try { Base64.getDecoder().decode(entry.signature) } catch (_: IllegalArgumentException) { return@any false }
            keys.any { (b64, key) ->
                val own = com.example.pinvault.server.service.signing.SignatureDigest.ofCurve(SigningKeys.keyClassOf(b64))
                own != com.example.pinvault.server.service.signing.SignatureDigest.SHA256 &&
                    !SigningKeys.verify(key, bytes, der) && SigningKeys.verify(key, bytes, der, own)
            }
        }
    }

    /**
     * The ids of this server's Config APIs (an app's `serverScope` is one of
     * them); Main sets it once they exist. One set is relayed to all of them,
     * so a set that names Config APIs (`configApiIds`) must name each.
     */
    @Volatile
    var configApiIds: () -> List<String> = { emptyList() }

    /** `ALLOW_UNSCOPED_KEY_SETS=true`: accept a set without `configApiIds` (the pre-2.10.0 behaviour, with a warning). */
    @Volatile
    var allowUnscoped: () -> Boolean = { ServerEnv.get("ALLOW_UNSCOPED_KEY_SETS") == "true" }

    fun latestWire(): SignedKeySetWire? = if (enabled) store.latest()?.toWire() else null

    /** The version of the set devices are sent (0 = none, or the feature is off): what resets their watermarks. */
    fun currentVersion(): Int = if (enabled) store.latest()?.version ?: 0 else 0

    /** A refused upload; [conflict] = valid on its own but unsafe against this server's current signers. */
    class Rejected(message: String, val conflict: Boolean = false) : Exception(message)

    @Serializable
    data class Status(
        val enabled: Boolean,
        val recoveryKeyIds: List<String>,
        val recoveryRequiredSignatures: Int,
        val version: Int,
        val keyIds: List<String>,
        val requiredSignatures: Int,
        /** Active signers whose key the current set does NOT list — devices that applied it reject their signatures. */
        val activeSignersMissing: List<String>,
        val uploadedBy: String? = null,
        val uploadedAt: String? = null,
        /** Every generation of apps this server answers to; [recoveryKeyIds] and [recoveryRequiredSignatures] are `default`'s. */
        val generations: List<GenerationStatus> = emptyList(),
        /** What devices hold against the set in force ([publishedSetProblems]). */
        val problems: List<SetProblem> = emptyList()
    )

    @Serializable
    data class GenerationStatus(
        val name: String,
        val recoveryKeyIds: List<String>,
        val recoveryRequiredSignatures: Int,
        /** `requiredSignatures` compiled into this generation's apps. */
        val requiredSignatures: Int,
        /** False when the set in force would be refused by this generation's apps; null when no set is published. */
        val satisfiedByCurrentSet: Boolean? = null,
        /** Why not, when [satisfiedByCurrentSet] is false. */
        val problem: String? = null
    )

    @Serializable
    data class UploadResult(val version: Int, val keyIds: List<String>, val requiredSignatures: Int, val warnings: List<String>)

    fun status(): Status {
        val latest = if (enabled) store.latest() else null
        val parsed = latest?.let { parse(it.payload) }
        val keyIds = parsed?.keys?.mapNotNull { runCatching { SigningKeys.keyIdOf(it) }.getOrNull() }.orEmpty()
        val current = latest?.let { set -> verdicts(set.payload, set.signatures).associateBy { it.generation } }
        return Status(
            enabled = enabled,
            recoveryKeyIds = defaultGeneration?.keys?.map { SigningKeys.keyIdOf(it.first) }.orEmpty(),
            recoveryRequiredSignatures = defaultGeneration?.recoveryThreshold ?: recoveryThreshold,
            version = latest?.version ?: 0,
            keyIds = keyIds,
            requiredSignatures = parsed?.requiredSignatures ?: 1,
            activeSignersMissing = if (latest == null) emptyList()
                else signing.signers.map { it.keyId }.filter { it !in keyIds },
            uploadedBy = latest?.uploadedBy,
            uploadedAt = latest?.uploadedAt,
            generations = generations.map { generation ->
                val verdict = current?.get(generation.name)
                GenerationStatus(
                    name = generation.name,
                    recoveryKeyIds = generation.keys.map { SigningKeys.keyIdOf(it.first) },
                    recoveryRequiredSignatures = generation.recoveryThreshold,
                    requiredSignatures = generation.signatureThreshold,
                    satisfiedByCurrentSet = verdict?.let { it.problem == null },
                    problem = verdict?.problem
                )
            },
            problems = runCatching { publishedSetProblems() }.getOrDefault(emptyList())
        )
    }

    /** Validates and stores [wire]; throws [Rejected] with a reason fit for the operator. */
    fun upload(wire: SignedKeySetWire, uploadedBy: String): UploadResult {
        if (!enabled) {
            throw Rejected(
                "Signing-key sets are disabled: set RECOVERY_PUBLIC_KEYS to the recovery public key(s) " +
                    "compiled into your app, so the server can check a set before relaying it."
            )
        }
        // Recovery signatures first, generation by generation: what follows reads a
        // payload nobody may have vouched for.
        recoveryProblem(wire.payload, wire.signatures)?.let { throw Rejected(it) }
        shapeProblem(wire.payload)?.let { throw Rejected(it) }
        val parsed = parse(wire.payload) ?: throw Rejected("The payload is not a signing-key set.")
        if (parsed.type != TYPE) throw Rejected("type must be \"$TYPE\".")
        if (parsed.version <= 0) throw Rejected("version must be positive.")
        val current = store.latest()?.version ?: 0
        if (parsed.version <= current) {
            throw Rejected("version ${parsed.version} is not above the current set's version $current.")
        }
        // The libraries' rule (ConfigIntakeRules.keySetVersionProblem, Fixtures/parity/config-intake.json
        // "keySets"): a device refuses a set more than 1,000,000 above the one it holds, and versions never
        // go back down — one stray version would leave every device on the old set for good
        // (review 2026-12-12, A3). The first set is exempt: date-style versions are in the field.
        keySetVersionProblem(current, parsed.version)?.let { throw Rejected(it) }
        if (parsed.keys.isEmpty()) throw Rejected("the set lists no signing keys.")
        // The same limit devices apply (SignatureTrust): a set they would
        // refuse must not be relayed to them.
        if (parsed.keys.size > MAX_SET_KEYS) throw Rejected("the set lists ${parsed.keys.size} keys; devices accept at most $MAX_SET_KEYS.")
        // Only keys the server can check itself are relayed: an EC key on
        // P-256, P-384 or P-521, read by the rule the devices use (SpkiKeys).
        parsed.keys.forEach { key ->
            try {
                SigningKeys.decodePublicKey(key)
            } catch (e: Exception) {
                throw Rejected("a listed key is ${e.message ?: "not a public key"}: ${key.take(16)}…")
            }
        }
        if (parsed.keys.any { key -> recoveryPublicKeys.any { it.first == key } }) {
            throw Rejected("a recovery key may not also be a signing key.")
        }
        // Zero would make devices accept a config with no signature at all (negative is nonsense).
        if (parsed.requiredSignatures < 1) throw Rejected("requiredSignatures must be at least 1 (got ${parsed.requiredSignatures}).")
        if (parsed.requiredSignatures > parsed.keys.size) {
            throw Rejected("requiredSignatures ${parsed.requiredSignatures} exceeds the ${parsed.keys.size} listed key(s).")
        }
        if (parsed.requiredSignatures > MAX_SIGNATURE_ENTRIES) {
            throw Rejected("requiredSignatures ${parsed.requiredSignatures}: devices read at most $MAX_SIGNATURE_ENTRIES signatures, so nothing would verify.")
        }
        // A set may say which Config APIs it is for; a block with `serverScope`
        // refuses one that does not list its own. Every Config API here relays
        // the same set, so each must be listed — else its devices would drop it.
        val mine = configApiIds()
        // 2.10.0: a set that names no Config API is refused unless the operator says
        // otherwise (ALLOW_UNSCOPED_KEY_SETS=true). Any deployment whose app carries the
        // same recovery key could relay such a set to these devices.
        if (parsed.scopes.isEmpty() && mine.isNotEmpty() && !allowUnscoped()) {
            throw Rejected(
                "the set names no Config API (configApiIds): any deployment whose app carries the same recovery key " +
                    "could relay it to these devices. Make it with configApiIds (signing-keys.sh keyset -a ${mine.joinToString(",")}), " +
                    "or set ALLOW_UNSCOPED_KEY_SETS=true to accept unscoped sets as before 2.10.0.",
                conflict = true
            )
        }
        if (parsed.scopes.isNotEmpty()) {
            parsed.scopes.firstOrNull { !SCOPE_ID.matches(it) }?.let {
                throw Rejected("configApiIds: '${it.take(64)}' is not a Config API id (letters, digits, '.', '_', ':' and '-', at most 64).")
            }
            val missing = mine.filter { it !in parsed.scopes }
            if (missing.isNotEmpty()) {
                throw Rejected(
                    "the set is made for Config API ${parsed.scopes.joinToString()}, but this server also serves " +
                        "${missing.joinToString()}: apps that set serverScope to one of those would refuse the set. " +
                        "List every Config API of this server in configApiIds (signing-keys.sh keyset -a).",
                    conflict = true
                )
            }
        }
        // Devices adopt a set the moment they see it. If this server could not
        // then produce enough signatures from keys the set lists, every device
        // would refuse every config from here on — so that is refused here. Each
        // generation of apps counts with its own compiled-in number of signatures.
        verdicts(wire.payload, wire.signatures).firstOrNull { it.problem != null }?.let { verdict ->
            throw Rejected(
                (if (generations.size > 1) "recovery generation '${verdict.generation}': " else "") + verdict.problem,
                conflict = true
            )
        }

        val stored = store.add(
            StoredKeySet(
                version = parsed.version,
                payload = wire.payload,
                signatures = wire.signatures,
                uploadedBy = uploadedBy,
                uploadedAt = Instant.now().toString()
            )
        )
        // INSERT OR IGNORE: another upload of the same version got there first.
        if (!stored) throw Rejected("version ${parsed.version} was stored by another upload just now; nothing was changed.", conflict = true)
        val keyIds = parsed.keys.map(SigningKeys::keyIdOf)
        val warnings = signing.signers.filter { it.keyId !in keyIds }.map {
            "Active signer '${it.name}' (${it.keyId.take(12)}…) is not in this set: devices that apply it " +
                "reject configs signed only by that key. Switch the server to a listed key."
        } + if (parsed.scopes.isEmpty() && mine.isNotEmpty()) {
            listOf(
                "This set names no Config API: any deployment whose app carries the same recovery key could relay it to " +
                    "these devices. Make the next set with configApiIds (signing-keys.sh keyset -a ${mine.joinToString(",")}), " +
                    "and never share a recovery key between deployments."
            )
        } else emptyList()
        return UploadResult(parsed.version, keyIds, parsed.requiredSignatures, warnings)
    }

    /**
     * Null when every generation's recovery keys signed [payload] often
     * enough; else the first generation that did not, in words for the
     * operator. With one generation the wording is the one it has always been.
     */
    private fun recoveryProblem(payload: String, signatures: List<SignatureEntry>): String? {
        for (generation in generations) {
            val signed = validRecoverySigners(payload, signatures, generation.keys)
            if (signed >= generation.recoveryThreshold) continue
            val hint = if (digestHint(payload, signatures, generation.keys)) {
                " A signature made with another digest than SHA-256 does not count: apps on a library up to 2.17.1 would not count it (signing-keys.sh signs with SHA-256)."
            } else ""
            return if (generations.size == 1) {
                "$signed of ${generation.recoveryThreshold} required recovery signature(s) are valid.$hint"
            } else {
                "recovery generation '${generation.name}': $signed of ${generation.recoveryThreshold} required recovery signature(s) are valid. " +
                    "Apps of that generation would refuse the set and every config that carries it; have its key holder(s) sign too " +
                    "(signing-keys.sh sign).$hint"
            }
        }
        return null
    }

    /** How many different keys of [keys] signed [payload], among the entries a device reads. SHA-256 only. */
    private fun validRecoverySigners(payload: String, entries: List<SignatureEntry>, keys: List<Pair<String, PublicKey>>): Int {
        val bytes = payload.toByteArray(Charsets.UTF_8)
        val verified = mutableSetOf<String>()
        // Devices look at the first MAX_SIGNATURE_ENTRIES only; count the same ones.
        for (entry in entries.take(MAX_SIGNATURE_ENTRIES)) {
            val der = try { Base64.getDecoder().decode(entry.signature) } catch (_: IllegalArgumentException) { continue }
            keys.firstOrNull { (b64, key) -> b64 !in verified && SigningKeys.verify(key, bytes, der) }
                ?.let { verified += it.first }
        }
        return verified.size
    }

    private data class Parsed(
        val type: String?, val version: Int, val keys: List<String>, val requiredSignatures: Int,
        /** The `keys` entries as written, in order (no canonical form, nothing merged): what [publishedSetProblems] reads. */
        val entries: List<String> = emptyList(),
        /** The Config APIs the payload names (`configApiId` and `configApiIds`); empty = none. */
        val scopes: List<String> = emptyList()
    )

    /**
     * The payload's fields as JSON types devices decode without guessing:
     * `version` and `requiredSignatures` unquoted whole numbers, `keys` and
     * `configApiIds` arrays of strings, `type` and `configApiId` strings.
     * Android (Gson) reads `2.0` as 2 and `"5"` as 5, iOS refuses both, and
     * [parse] used to read anything it could not as the default: one set,
     * three answers. Null when every field present has its type.
     */
    fun shapeProblem(payload: String): String? {
        // First the rule every signed JSON is held to on every platform: one key once
        // per object, plain types, bounded (review 2026-12-12, F1 — a payload with two
        // `keys` members put one list on the card and another in force on iPhones).
        com.example.pinvault.server.service.signing.SignedJson.problem(payload)?.let {
            return "$it — devices read such a payload differently on Android and iOS (one key at most once per object, plain JSON types)."
        }
        val obj = try {
            Json.parseToJsonElement(payload) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: return "The payload is not a JSON object."
        fun prim(name: String) = obj[name] as? kotlinx.serialization.json.JsonPrimitive
        fun wholeNumber(name: String, required: Boolean): String? {
            val element = obj[name] ?: return if (required) "$name is missing." else null
            val p = element as? kotlinx.serialization.json.JsonPrimitive
            return if (p == null || p.isString || !Regex("^-?[0-9]{1,9}$").matches(p.content)) {
                "$name must be a whole number written without quotes, decimal point or exponent (got ${element.toString().take(24)})."
            } else null
        }
        fun stringArray(name: String): String? {
            val element = obj[name] ?: return null
            val array = element as? kotlinx.serialization.json.JsonArray ?: return "$name must be an array of strings."
            return if (array.all { (it as? kotlinx.serialization.json.JsonPrimitive)?.isString == true }) null
            else "$name must be an array of strings."
        }
        fun string(name: String): String? {
            val element = obj[name] ?: return null
            return if (prim(name)?.isString == true) null else "$name must be a string."
        }
        return wholeNumber("version", required = true)
            ?: wholeNumber("requiredSignatures", required = false)
            ?: string("type")
            ?: string("configApiId")
            ?: (if (obj["keys"] == null) "keys is missing." else stringArray("keys"))
            ?: stringArray("configApiIds")
    }

    private fun parse(payload: String): Parsed? = try {
        val obj = Json.parseToJsonElement(payload) as JsonObject
        Parsed(
            type = obj["type"]?.jsonPrimitive?.content,
            version = obj["version"]?.jsonPrimitive?.intOrNull ?: 0,
            // Every entry is kept: a device refuses a set with an entry that is no key (an empty one too).
            keys = obj["keys"]?.jsonArray?.map { it.jsonPrimitive.content }
                ?.map { runCatching { SigningKeys.canonical(it) }.getOrDefault(it) }?.distinct().orEmpty(),
            entries = obj["keys"]?.jsonArray?.map { element ->
                (element as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { it.isString }?.content ?: error("not a string")
            }.orEmpty(),
            requiredSignatures = obj["requiredSignatures"]?.jsonPrimitive?.intOrNull ?: 1,
            scopes = (listOfNotNull((obj["configApiId"] as? kotlinx.serialization.json.JsonPrimitive)?.takeIf { it.isString }?.content) +
                (obj["configApiIds"] as? kotlinx.serialization.json.JsonArray)?.map { it.jsonPrimitive.content }.orEmpty())
                .filter { it.isNotBlank() }.distinct()
        )
    } catch (_: Exception) {
        null
    }

    companion object {
        /** The most a set's version may rise above the set in force (ConfigIntakeRules.MAX_VERSION_JUMP on the devices). */
        const val MAX_KEY_SET_VERSION_JUMP = 1_000_000L

        /**
         * Why devices holding the set [current] (0 = none applied yet) would not take
         * [version], or null: `not newer`, or a rise of more than [MAX_KEY_SET_VERSION_JUMP].
         */
        fun keySetVersionProblem(current: Int, version: Int): String? = when {
            version <= current -> "version $version is not above v$current."
            current > 0 && version.toLong() - current > MAX_KEY_SET_VERSION_JUMP ->
                "version $version is more than ${"%,d".format(MAX_KEY_SET_VERSION_JUMP)} above v$current, which devices refuse " +
                    "(versions never go back down)."
            else -> null
        }

        const val TYPE = "pinvault-signing-keys"

        /** Mirrors the library's SignatureTrust limits. */
        const val MAX_SET_KEYS = 32
        const val MAX_SIGNATURE_ENTRIES = 16

        private val SCOPE_ID = Regex("^[A-Za-z0-9._:-]{1,64}$")

        /** The generation `RECOVERY_PUBLIC_KEYS` / `RECOVERY_REQUIRED_SIGNATURES` describe. */
        const val DEFAULT_GENERATION = "default"

        private val GENERATION_NAME = Regex("^[A-Za-z0-9_-]{1,32}$")

        fun fromEnv(store: SigningKeySetStore, signing: ConfigSigningService, env: Map<String, String> = com.example.pinvault.server.service.ServerEnv.all()) =
            SigningKeySetService(
                store = store,
                signing = signing,
                recoveryKeys = env["RECOVERY_PUBLIC_KEYS"]?.split(',').orEmpty(),
                recoveryThreshold = recoveryThresholdFromEnv(env),
                moreGenerations = generationsFromEnv(env),
                defaultSignatureThreshold = appRequiredSignaturesFromEnv(env)
            )

        /**
         * `RECOVERY_GENERATIONS`: the families of app releases in the field
         * that carry OTHER recovery keys or thresholds than
         * `RECOVERY_PUBLIC_KEYS` / `RECOVERY_REQUIRED_SIGNATURES` (which stay
         * the generation `default`). One variable, because a compose file
         * passes variables by name:
         *
         * `<name>:<key>|<key>:<recovery threshold>[:<signature threshold>];<name>:…`
         *
         * The name is letters, digits, `_` and `-` (at most 32, not
         * `default`); a key is Base64 X.509; the recovery threshold is the
         * app's `requiredRecoverySignatures` and must be written; the
         * signature threshold is its `requiredSignatures` (1 when left out).
         * Anything that does not read stops the start: a generation that
         * silently went missing would let a set through that its apps refuse.
         */
        fun generationsFromEnv(env: Map<String, String> = com.example.pinvault.server.service.ServerEnv.all()): List<Generation> {
            val raw = env["RECOVERY_GENERATIONS"]?.trim().orEmpty()
            if (raw.isEmpty()) return emptyList()
            fun bad(what: String): Nothing = error(
                "RECOVERY_GENERATIONS: $what. Expected <name>:<key>|<key>:<recovery threshold>[:<signature threshold>], generations separated by ';'."
            )
            val generations = raw.split(';').map { it.trim() }.filter { it.isNotEmpty() }.map { entry ->
                val parts = entry.split(':').map { it.trim() }
                if (parts.size !in 3..4) bad("'${entry.take(24)}…' has ${parts.size} part(s)")
                val name = parts[0]
                if (!GENERATION_NAME.matches(name)) bad("'${name.take(32)}' is not a name (letters, digits, '_' and '-', at most 32)")
                if (name.equals(DEFAULT_GENERATION, ignoreCase = true)) bad("'default' is the generation RECOVERY_PUBLIC_KEYS describes")
                val keys = parts[1].split('|').map { it.trim() }.filter { it.isNotEmpty() }
                val recovery = parts[2].toIntOrNull() ?: bad("generation '$name': the recovery threshold '${parts[2].take(8)}' is not a number")
                val signatures = parts.getOrNull(3)?.let { it.toIntOrNull() ?: bad("generation '$name': the signature threshold '${it.take(8)}' is not a number") } ?: 1
                try {
                    Generation(name, keys, recovery, signatures)
                } catch (e: IllegalArgumentException) {
                    bad(e.message ?: "generation '$name' does not read")
                }
            }
            val names = generations.map { it.name.lowercase() }
            if (names.distinct().size != names.size) bad("a name is used twice")
            return generations
        }

        /**
         * `APP_REQUIRED_SIGNATURES`: the `requiredSignatures` compiled into the
         * apps of the `default` generation (unset = 1). A set cannot lower it,
         * so the server must not relay a set that lists fewer keys, or fewer of
         * its own signers, than those apps demand. A value that does not parse
         * stops the start.
         */
        fun appRequiredSignaturesFromEnv(env: Map<String, String> = com.example.pinvault.server.service.ServerEnv.all()): Int {
            val raw = env["APP_REQUIRED_SIGNATURES"]?.trim().orEmpty()
            if (raw.isEmpty()) return 1
            return raw.toIntOrNull()?.takeIf { it in 1..MAX_SIGNATURE_ENTRIES }
                ?: error("APP_REQUIRED_SIGNATURES must be a whole number from 1 to $MAX_SIGNATURE_ENTRIES — the requiredSignatures your app is built with (got '${raw.take(16)}')")
        }

        /**
         * `RECOVERY_REQUIRED_SIGNATURES`: how many recovery keys must sign a
         * key set (unset = 1). A value that does not parse used to count as 1 —
         * a 2-of-3 rule silently became 1-of-3 — so it stops the start, and so
         * does a number no set of the configured keys could ever reach.
         */
        fun recoveryThresholdFromEnv(env: Map<String, String> = com.example.pinvault.server.service.ServerEnv.all()): Int {
            val raw = env["RECOVERY_REQUIRED_SIGNATURES"]?.trim().orEmpty()
            if (raw.isEmpty()) return 1
            val keys = env["RECOVERY_PUBLIC_KEYS"]?.split(',').orEmpty().count { it.isNotBlank() }
            val most = if (keys > 0) minOf(keys, MAX_SET_KEYS) else MAX_SET_KEYS
            return raw.toIntOrNull()?.takeIf { it in 1..most }
                ?: error("RECOVERY_REQUIRED_SIGNATURES must be a whole number from 1 to $most" +
                    (if (keys > 0) " (RECOVERY_PUBLIC_KEYS has $keys key(s))" else "") + " (got '$raw')")
        }
    }
}
