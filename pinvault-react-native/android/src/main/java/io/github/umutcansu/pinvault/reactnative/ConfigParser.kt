package io.github.umutcansu.pinvault.reactnative

import io.github.umutcansu.pinvault.api.PinVaultConnectionListener
import io.github.umutcansu.pinvault.model.CertificateConfig
import io.github.umutcansu.pinvault.model.EnvironmentGuard
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.PinVaultConfig
import io.github.umutcansu.pinvault.model.StorageStrategy
import io.github.umutcansu.pinvault.model.UserAuth
import io.github.umutcansu.pinvault.model.VaultFileAccessPolicy
import io.github.umutcansu.pinvault.model.VaultFileConfig
import io.github.umutcansu.pinvault.model.VaultFileEncryption
import io.github.umutcansu.pinvault.model.VaultFileUnlockPrompt
import java.util.concurrent.TimeUnit

/** What `start(config)` needs besides the library's own config. */
internal class ParsedConfig(
    val config: PinVaultConfig,
    /** Non-null when JS registered an `environmentGuard`. */
    val guardTimeoutMs: Long?,
    /** `android.pinGlobalNetworking` (default true). */
    val pinGlobalNetworking: Boolean,
    /** RN's networking options of `android` and `requirePinnedReactNativeNetworking`. */
    val networking: NetworkingOptions = NetworkingOptions(),
    /** True when a native security file was applied. */
    val nativeSecurityApplied: Boolean = false,
    /** A debug build's one warning line: what a release build would refuse ([FileRelaxations]); null when nothing. */
    val relaxationWarning: String? = null,
)

/** How React Native's own networking is pinned (see [PinVaultNetworking]). */
internal data class NetworkingOptions(
    /** `requirePinnedReactNativeNetworking`: start fails when RN's hooks are not PinVault's. */
    val requirePinned: Boolean = false,
    /** `android.keepReactNativeHttpCache`: RN's 10 MiB disk HTTP cache for fetch / XHR (default off). */
    val keepHttpCache: Boolean = false,
    /** `android.keepReactNativeCookies`: RN's persistent cookie jar for fetch / XHR (default off). */
    val keepCookies: Boolean = false,
)

/**
 * JSON config from JS → [PinVaultConfig] through the library's own builders,
 * so every builder rule (`require`) still applies. The JSON keys are the
 * builder method names. Unknown keys, wrong types and out-of-range sizes are
 * refused with [BridgeInputException]; builder refusals surface as their
 * `IllegalArgumentException` (both are `E_INVALID_CONFIG` for JS).
 *
 * Not exposed on purpose: `clientKeystore(bytes, password)` (a P12 and its
 * password would cross the JS bridge — enroll instead), custom
 * `CertificateConfigApi` / storage providers / integrity providers (native
 * objects), `reportToPinVaultBackend`.
 */
internal object ConfigParser {

    const val MAX_CONFIG_APIS = 16
    const val MAX_VAULT_FILES = 64
    const val MAX_PINS = 256
    const val MAX_PINS_PER_HOST = 16
    const val KEY_LENGTH = 4096
    private val VAULT_KEY = Regex("^[A-Za-z0-9._-]{1,64}$")

    /**
     * @param native the app's native security file ([NativeSecurity]); null = none.
     * @param release a release build of the app: without a native file, a
     *   config with Config APIs or static pins is refused (unless
     *   [noFileAllowed]) and the relaxations (`allowUnsigned`, …) are refused
     *   from JS; `expiredConfigGrace` is capped.
     * @param noFileAllowed the app's manifest accepts a release start without
     *   a native security file ([NativeSecurity.NO_FILE_META_DATA]).
     * @param acknowledged the raw value of the app's native acknowledgement of
     *   the file's relaxations ([NativeSecurity.ACCEPT_RELAXATIONS_META_DATA]);
     *   judged with the file before the config is read ([FileRelaxations]).
     */
    fun parse(
        json: String,
        tokens: VaultTokenStore,
        guardFactory: (timeoutMs: Long) -> EnvironmentGuard,
        listener: PinVaultConnectionListener?,
        native: NativeSecurity? = null,
        release: Boolean = false,
        noFileAllowed: Boolean = false,
        acknowledged: Any? = null,
    ): ParsedConfig {
        // Sealed inputs only (the file and the manifest), judged before anything the config says.
        val relaxations = FileRelaxations.judge(native, acknowledged, release)
        relaxations.refusal?.let { throw BridgeInputException(it) }
        val root = StrictJson.parseObject(json, "config")
        val builder = PinVaultConfig.Builder()
        val nativeRequire = native?.require ?: NativeSecurity.Require()

        val configApis = root.objList("configApis", MAX_CONFIG_APIS)
        val vaultFiles = root.objList("vaultFiles", MAX_VAULT_FILES)
        val staticPins = root.obj("staticPins")?.let(::staticPins)
        if (release && native == null && !noFileAllowed && (!configApis.isNullOrEmpty() || staticPins != null)) {
            throw BridgeInputException(
                "config: a release build takes its trust anchors only from the app's native security file " +
                    "(assets/${NativeSecurity.ASSET_NAME}, README \"Native security file\"); none is shipped. " +
                    "An app that accepts JS-only anchors says so in its manifest: meta-data ${NativeSecurity.NO_FILE_META_DATA}=true"
            )
        }
        // Read every block first, register them after in the native file's order (review 2026-12-02,
        // B1): the first block registered is the library's default one — `applyTo`, RN's own
        // networking and `PinVault.fetch` use it — so a bundle sending `[B, A]` must not make B the
        // default. Blocks the file does not declare (none get past SecurityPolicy) follow in JS order.
        // What a release build would refuse among the values of [fromFile]'s kind: a debug build warns.
        val wouldRefuse = mutableListOf<String>()
        val sent = configApis?.map { addConfigApi(builder, it, native, release, wouldRefuse) }.orEmpty()
        val sentIds = sent.map { it.first }
        val fileOrder = native?.blocks?.keys?.withIndex()?.associate { (i, id) -> id to i }.orEmpty()
        sent.withIndex().sortedWith(compareBy({ fileOrder[it.value.first] ?: Int.MAX_VALUE }, { it.index }))
            .forEach { it.value.second() }
        vaultFiles?.forEach { addVaultFile(builder, it, tokens, native, release, wouldRefuse) }
        SecurityPolicy.staticPins("config.staticPins", staticPins, native)?.let { builder.staticPins(it) }
        // The rules above judge the blocks the config SENDS. A bundle that leaves a declared
        // block out drops that block's pins, attestation and token rules — and where the file
        // turns managed trust roots on, the hosts it pinned are then accepted through the
        // platform CAs and the remaining blocks' roots (review 2026-11-14, R-03). A release
        // build runs every Config API its native file declares; the file may mark one the app
        // starts without (used only after enrollment, say) `"optional": true` — never with
        // managed trust roots, where a missing block is a pin → root downgrade.
        if (release && native != null) {
            val roots = native.require.managedTrustRoots
            val missing = native.blocks.filter { (id, block) -> id !in sentIds && (roots || !block.optional) }.keys
            if (missing.isNotEmpty()) {
                val optionalToo = roots && missing.any { native.blocks.getValue(it).optional }
                throw BridgeInputException(
                    "config.configApis: the app's native security file (${native.source}) declares Config API " +
                        missing.joinToString { "'$it'" } + ", which the config leaves out; a release build runs every " +
                        "Config API its native file declares" +
                        if (optionalToo) " (with require.managedTrustRoots an \"optional\" block cannot be left out either: " +
                            "its hosts would be trusted through the roots instead of their pins)"
                        else " (a block the app may start without is marked \"optional\": true in that file)"
                )
            }
        }

        root.int("maxRetryCount", 0, 10)?.let { builder.maxRetryCount(it) }
        root.long("updateIntervalHours", 1, 24L * 30)?.let { builder.updateIntervalHours(it) }
        root.long("updateIntervalMinutes", 15, 60L * 24 * 30)?.let { builder.updateIntervalMinutes(it) }
        // A label the server shows: free text (StrictJson's ASCII rule does not apply).
        root.string("deviceAlias", 128, freeText = true)?.let { builder.deviceAlias(it) }
        root.obj("expiredConfigGrace")?.let { d ->
            val (amount, unit) = duration(d)
            val ms = unit.toMillis(amount)
            if (release && ms > NativeSecurity.MAX_RELEASE_GRACE_MS) {
                throw BridgeInputException("${d.path}: a release build takes at most 7 days")
            }
            // With a native file, a release build's grace is the file's (0 when it names none):
            // JS lengthening it keeps an expired pin set alive (review 2026-11-12).
            val max = nativeRequire.expiredConfigGraceMs ?: if (release && native != null) 0L else null
            max?.let {
                if (ms > it) throw BridgeInputException("${d.path}: longer than the app's native security file allows (${it / 1000} s)")
            }
            builder.expiredConfigGrace(amount, unit)
        } ?: nativeRequire.expiredConfigGraceMs?.let { builder.expiredConfigGrace(it, TimeUnit.MILLISECONDS) }
        // `require` hosts are added to JS's: JS can name more, never fewer.
        val caTrust = (root.stringList("requireCaTrust", 64, 255) ?: emptyList()) + (nativeRequire.requireCaTrust ?: emptyList())
        if (caTrust.isNotEmpty()) builder.requireCaTrust(*caTrust.distinct().toTypedArray())
        if (root.bool("wipeVaultFilesOnRevocation") == true || nativeRequire.wipeVaultFilesOnRevocation) builder.wipeVaultFilesOnRevocation()
        root.obj("vaultFileMaxOfflineAge")?.let { d ->
            val (amount, unit) = duration(d)
            nativeRequire.vaultFileMaxOfflineAgeMs?.let { max ->
                val ms = unit.toMillis(amount)
                // 0 = no limit: longer than any.
                if (ms == 0L || ms > max) throw BridgeInputException("${d.path}: longer than the app's native security file allows (${max / 1000} s)")
            }
            builder.vaultFileMaxOfflineAge(amount, unit)
        } ?: nativeRequire.vaultFileMaxOfflineAgeMs?.let { builder.vaultFileMaxOfflineAge(it, TimeUnit.MILLISECONDS) }
        val requireUnlocked = root.bool("requireUnlockedDevice") == true || nativeRequire.requireUnlockedDevice
        if (root.bool("requireHardwareBackedKeys") == true || nativeRequire.requireHardwareBackedKeys) builder.requireHardwareBackedKeys()
        // Managed trust roots WIDEN trust (hosts without a pin entry are accepted through the
        // signed config's roots): a relaxation, which a release build takes from the file only.
        val jsTrustRoots = root.bool("managedTrustRoots") == true
        if (release && jsTrustRoots && !nativeRequire.managedTrustRoots) {
            throw BridgeInputException("config.managedTrustRoots: refused from JS; a release build takes it only from the app's native " +
                "security file (require.managedTrustRoots): it widens trust to hosts without a pin entry")
        }
        if (jsTrustRoots || nativeRequire.managedTrustRoots) builder.managedTrustRoots()
        val signers = root.stringList("expectedSignerSha256", 16, 128)
        nativeRequire.expectedSignerSha256?.let { fixed ->
            if (signers != null && !NativeSecurity.sameHosts(signers, fixed)) {
                throw BridgeInputException("config.expectedSignerSha256: differs from the app's native security file (${native?.source}); the native value is fixed")
            }
        }
        (nativeRequire.expectedSignerSha256 ?: signers)?.let { builder.expectedSignerSha256(it) }

        var guardTimeout: Long? = null
        root.obj("environmentGuard")?.let { g ->
            guardTimeout = g.long("timeoutMs", JsEnvironmentGuard.MIN_TIMEOUT_MS, JsEnvironmentGuard.MAX_TIMEOUT_MS)
                ?: JsEnvironmentGuard.DEFAULT_TIMEOUT_MS
            g.finish()
            builder.environmentGuard(guardFactory(guardTimeout!!))
        }

        var allowFallback = false
        var pinGlobal = true
        var keepCache = false
        var keepCookies = false
        root.obj("android")?.let { a ->
            allowFallback = a.bool("requireUnlockedDeviceAllowFallback") == true
            pinGlobal = a.bool("pinGlobalNetworking") ?: true
            keepCache = a.bool("keepReactNativeHttpCache") == true
            keepCookies = a.bool("keepReactNativeCookies") == true
            a.finish()
        }
        // On by default in a release build: RN's https must go through PinVault there.
        // The native security file can pin this on (RN-3): JS may turn it on, never off.
        val jsRequirePinned = root.bool("requirePinnedReactNativeNetworking")
        // A release build leaves RN's own networking unpinned only where the file says so
        // (review 2026-11-12): an edited bundle must not take fetch / XHR / WebSocket out of pinning.
        if (release && !nativeRequire.allowUnpinnedReactNativeNetworking && (!pinGlobal || jsRequirePinned == false)) {
            throw BridgeInputException(
                "config.${if (!pinGlobal) "android.pinGlobalNetworking" else "requirePinnedReactNativeNetworking"}: refused from JS; " +
                    "a release build leaves React Native's networking unpinned only where the app's native security file says " +
                    "require.allowUnpinnedReactNativeNetworking: true"
            )
        }
        val requirePinned = (jsRequirePinned ?: (release && pinGlobal)) ||
            nativeRequire.requirePinnedReactNativeNetworking
        if (requirePinned && !pinGlobal) {
            throw BridgeInputException("config.requirePinnedReactNativeNetworking: contradicts android.pinGlobalNetworking: false")
        }
        if (allowFallback && !requireUnlocked) {
            throw BridgeInputException("config.android.requireUnlockedDeviceAllowFallback: needs requireUnlockedDevice: true")
        }
        // The file's requireUnlockedDevice is a protection: JS cannot trade it for a weaker key
        // on a ROM that refuses the flag unless the file allows that fallback (review 2026-11-12).
        if (allowFallback && nativeRequire.requireUnlockedDevice && !nativeRequire.requireUnlockedDeviceAllowFallback) {
            throw BridgeInputException("config.android.requireUnlockedDeviceAllowFallback: refused; the app's native security file " +
                "requires an unlocked device and does not allow the fallback (require.requireUnlockedDeviceAllowFallback)")
        }
        if (requireUnlocked) builder.requireUnlockedDevice(allowFallback)
        // iOS-only settings: the iOS side reads them; here only their shape is checked.
        root.obj("ios")

        root.finish()
        listener?.let { builder.onConnectionEvent(it) }
        return ParsedConfig(
            builder.build(), guardTimeout, pinGlobal,
            NetworkingOptions(requirePinned, keepCache, keepCookies),
            nativeSecurityApplied = native != null,
            relaxationWarning = debugWarning(relaxations.debugWarning, wouldRefuse),
        )
    }

    /**
     * The debug build's one warning line: the relaxations' ([FileRelaxations]) and, after
     * them, the values a release build would refuse from JS (a block value the file does
     * not give, a vault entry without `endpoint`). Null when there is nothing to say.
     */
    private fun debugWarning(relaxations: String?, wouldRefuse: List<String>): String? {
        if (wouldRefuse.isEmpty()) return relaxations
        val values = wouldRefuse.joinToString(" ")
        return if (relaxations != null) "$relaxations $values" else "PinVault: a release build of this app would refuse to start: $values"
    }

    private fun duration(d: Fields): Pair<Long, TimeUnit> {
        val amount = d.long("amount", 0, 10L * 365 * 24 * 3600 * 1000) ?: throw BridgeInputException("${d.path}.amount: required")
        val unit = when (val u = d.requireString("unit", 16)) {
            "MILLISECONDS" -> TimeUnit.MILLISECONDS
            "SECONDS" -> TimeUnit.SECONDS
            "MINUTES" -> TimeUnit.MINUTES
            "HOURS" -> TimeUnit.HOURS
            "DAYS" -> TimeUnit.DAYS
            else -> throw BridgeInputException("${d.path}.unit: '$u' is not one of MILLISECONDS, SECONDS, MINUTES, HOURS, DAYS")
        }
        d.finish()
        return amount to unit
    }

    private fun httpsUrl(f: Fields, key: String): String? {
        val url = f.string(key, 2048) ?: return null
        if (!url.startsWith("https://")) throw BridgeInputException("${f.path}.$key: must be an https:// URL")
        return url
    }

    /**
     * An endpoint path, resolved relative to the block's base URL. An absolute
     * value — a scheme (`://`) or a root (`/`, `\`) — would silently retarget the
     * request past the pinned host (`@Url`/`URL(string:relativeTo:)` honour it),
     * so it is refused (RN-2). A `..` segment (plain or `%2e`) is refused too, in
     * every build: the endpoint is resolved against the block's URL, and `..`
     * would climb out of the path the app declared for that Config API (same
     * host, another path — review 2026-11-14; only the vault endpoint was held
     * to it before). Returns null when the optional field is absent.
     */
    internal fun relEndpoint(f: Fields, key: String, max: Int): String? {
        val v = f.string(key, max) ?: return null
        // The URL parser skips leading whitespace and reads `\` as `/`: " //host/x"
        // and "https:\\host/x" passed a check that only looked at the first character.
        if (v != v.trim() || v.contains('\\') || v.contains("://") || v.startsWith("/") || SCHEME_PREFIX.containsMatchIn(v)) {
            throw BridgeInputException("${f.path}.$key: must be a relative path, not an absolute URL")
        }
        if (hasParentSegment(v)) {
            throw BridgeInputException("${f.path}.$key: must not contain a '..' path segment")
        }
        return v
    }

    /** `scheme:` at the start of a value: an absolute URL however its slashes are written. */
    private val SCHEME_PREFIX = Regex("^[A-Za-z][A-Za-z0-9+.-]*:")

    /** True when the path of [endpoint] has a `..` segment, written plainly or as `%2e` (URL parsers read both). */
    internal fun hasParentSegment(endpoint: String): Boolean =
        endpoint.substringBefore('?').substringBefore('#').split('/')
            .any { it.replace("%2e", ".", ignoreCase = true) == ".." }

    fun hostPin(p: Fields): HostPin {
        val hostname = p.requireString("hostname", 255)
        val pins = p.stringList("sha256", MAX_PINS_PER_HOST, 128) ?: throw BridgeInputException("${p.path}.sha256: required")
        val pin = HostPin(
            hostname = hostname,
            sha256 = pins,
            version = p.int("version", 0, Int.MAX_VALUE) ?: 0,
            forceUpdate = p.bool("forceUpdate") ?: false,
            mtls = p.bool("mtls") ?: false,
            clientCertVersion = p.int("clientCertVersion", 0, Int.MAX_VALUE),
        )
        p.finish()
        return pin
    }

    fun staticPins(s: Fields): CertificateConfig {
        val pins = s.objList("pins", MAX_PINS)?.map(::hostPin) ?: throw BridgeInputException("${s.path}.pins: required")
        val config = CertificateConfig(
            version = s.int("version", 0, Int.MAX_VALUE) ?: 0,
            pins = pins,
            forceUpdate = s.bool("forceUpdate") ?: false,
        )
        s.finish()
        return config
    }

    /**
     * Reads and checks one `configApis[]` entry; returns its id and what adds it
     * to [builder] — run by [parse] in the native file's order.
     */
    private fun addConfigApi(
        builder: PinVaultConfig.Builder, b: Fields, native: NativeSecurity?, release: Boolean, wouldRefuse: MutableList<String>,
    ): Pair<String, () -> Unit> {
        val jsId = b.requireString("id", 128)
        // The file's own id string when it declares the block (the lookup is exact on the characters).
        val id = native?.blocks?.keys?.firstOrNull { it == jsId } ?: jsId
        val url = httpsUrl(b, "url") ?: throw BridgeInputException("${b.path}.url: required")
        // Read everything before the builder runs, so a refusal names the JSON path.
        val bootstrapPins = b.objList("bootstrapPins", MAX_PINS)?.map(::hostPin)
        val configEndpoint = relEndpoint(b, "configEndpoint", 512)
        val healthEndpoint = relEndpoint(b, "healthEndpoint", 512)
        val oneKey = b.string("signaturePublicKey", KEY_LENGTH, multiline = true)
        val keys = b.stringList("signaturePublicKeys", 16, KEY_LENGTH, multiline = true)
        if (oneKey != null && keys != null) {
            throw BridgeInputException("${b.path}: give signaturePublicKey or signaturePublicKeys, not both")
        }
        val requiredSignatures = b.int("requiredSignatures", 1, 16)
        val recoveryKeys = b.stringList("recoveryPublicKeys", 16, KEY_LENGTH, multiline = true)
        val requiredRecovery = b.int("requiredRecoverySignatures", 1, 16)
        val allowUnsigned = b.bool("allowUnsigned") == true
        val serverScope = b.string("serverScope", 128)
        val allowUnpinned = b.bool("allowUnpinnedConfigApi") == true
        val allowServerKey = b.bool("allowServerGeneratedKey") == true
        val clientCaPins = b.stringList("clientCaPins", 16, 128)
        val maxLifetime = b.int("maxClientCertLifetimeDays", 1, 3650)
        val clientCertHosts = b.stringList("clientCertHosts", 64, 2048)
        val enrollmentEndpoint = relEndpoint(b, "enrollmentEndpoint", 512)
        val clientCertEndpoint = relEndpoint(b, "clientCertEndpoint", 512)
        val vaultReportEndpoint = relEndpoint(b, "vaultReportEndpoint", 512)
        val clientCertLabel = b.string("clientCertLabel", LabelPolicy.MAX_CHARS)
        // Never a host identity's entry (`host_<hostname>`), in any build: the library refuses
        // such a block at init too, this names the path.
        clientCertLabel?.let(LabelPolicy::shapeProblem)?.let { throw BridgeInputException("${b.path}.clientCertLabel: $it") }
        val wantPinsFor = b.stringList("wantPinsFor", 256, 255)
        val renewalUrl = httpsUrl(b, "renewalUrl")
        val enrollmentUrl = httpsUrl(b, "enrollmentUrl")
        val threshold = b.double("clientCertRenewalThreshold", 0.0, 1.0)
        val disableRenewal = b.bool("disableClientCertRenewal") == true
        val jsAttestation = b.bool("attestation")
        val attestationInterval = b.obj("attestationInterval")?.let(::duration)
        val jsTokenHosts = b.stringList("tokenHosts", 64, 255)
        val jsProof = b.bool("proofOfPossession")
        b.finish()

        // Where the block talks to and who gets its token and identity: fixed where the file says.
        val nativeBlock = native?.blocks?.get(id)
        fun fixed(key: String): Nothing =
            throw BridgeInputException("${b.path}.$key: differs from the app's native security file (${native?.source}); the native value is fixed")
        val blockUrl = nativeBlock?.url?.also { if (it != url) fixed("url") } ?: url
        val fixedEnrollmentUrl = nativeBlock?.enrollmentUrl?.also { if (enrollmentUrl != null && it != enrollmentUrl) fixed("enrollmentUrl") } ?: enrollmentUrl
        val fixedRenewalUrl = nativeBlock?.renewalUrl?.also { if (renewalUrl != null && it != renewalUrl) fixed("renewalUrl") } ?: renewalUrl
        // The device's identity goes to the enrollment and renewal addresses as well as to url:
        // in a release build JS may give them only where the file names them (url itself must be
        // in the file, SecurityPolicy.apply), like tokenHosts and clientCertHosts below.
        if (release && nativeBlock != null) {
            for ((key, given, declared) in listOf(
                Triple("enrollmentUrl", enrollmentUrl, nativeBlock.enrollmentUrl),
                Triple("renewalUrl", renewalUrl, nativeBlock.renewalUrl),
            )) {
                if (declared == null && given != null) {
                    throw BridgeInputException("${b.path}.$key: a release build takes it only from the app's native security file " +
                        "(${native?.source}); declare $key for Config API '$id' there")
                }
            }
        }
        /**
         * A block value the file decides (2.14.0; `healthEndpoint` since 2.10.0). The effective
         * value is the file's, else the library's [default]; JS may repeat it byte for byte.
         * A value the file gives is fixed in every build; where the file is silent a release
         * build refuses any other JS value, a debug build takes it (and warns). Returns what
         * goes to the builder: the file's own string, or null so the default applies — never
         * the JS copy unless a debug build took JS's own value.
         *
         * The health check decides whether a new config stays (an answer that is not "ok"
         * rolls it back); the endpoints decide where, on the block's own host, the config is
         * fetched and the enrollment token posted; the label which stored identity the block
         * presents, its key alias and its enrollment state.
         */
        fun fromFile(key: String, fileValue: String?, given: String?, default: String): String? {
            if (nativeBlock == null || given == null) return fileValue ?: given
            if (given == (fileValue ?: default)) return fileValue
            val copy = key == "clientCertLabel" && fileValue == null && given != default
            val refusal = "${b.path}.$key: Config API '$id' " + when {
                fileValue != null -> "takes $key only from the app's native security file (${native?.source}), which gives '$fileValue'; " +
                    "the native value is fixed in every build (leave $key out of the JS config, or repeat that value)"
                copy -> "uses the client certificate label '$given', and a release build takes $key only from the app's native " +
                    "security file (${native?.source}); copy \"$key\": \"$given\" into that block of the file (leaving it out " +
                    "would move the block to the '$default' label, and an enrolled device would look unenrolled)"
                else -> "gives $key '$given', and a release build takes it only from the app's native security file " +
                    "(${native?.source}); declare $key for Config API '$id' there (without it the library's default '$default' applies)"
            }
            if (fileValue != null || release) throw BridgeInputException(refusal)
            wouldRefuse += "$refusal."
            return given
        }
        val fixedHealthEndpoint = fromFile("healthEndpoint", nativeBlock?.healthEndpoint, healthEndpoint, PinVaultConfig.DEFAULT_HEALTH_ENDPOINT)
        val fixedConfigEndpoint = fromFile("configEndpoint", nativeBlock?.configEndpoint, configEndpoint, PinVaultConfig.DEFAULT_CONFIG_ENDPOINT)
        val fixedEnrollmentEndpoint = fromFile("enrollmentEndpoint", nativeBlock?.enrollmentEndpoint, enrollmentEndpoint, PinVaultConfig.DEFAULT_ENROLLMENT_ENDPOINT)
        val fixedClientCertEndpoint = fromFile("clientCertEndpoint", nativeBlock?.clientCertEndpoint, clientCertEndpoint, PinVaultConfig.DEFAULT_CLIENT_CERT_ENDPOINT)
        val fixedVaultReportEndpoint = fromFile("vaultReportEndpoint", nativeBlock?.vaultReportEndpoint, vaultReportEndpoint, PinVaultConfig.DEFAULT_VAULT_REPORT_ENDPOINT)
        val fixedClientCertLabel = fromFile("clientCertLabel", nativeBlock?.clientCertLabel, clientCertLabel, PinVaultConfig.DEFAULT_CERT_LABEL)
        // The longest identity the block accepts: JS may lower it, a release build never raises it
        // past the file's value (or the library's default, 825 days).
        val lifetimeCap = nativeBlock?.maxClientCertLifetimeDays ?: io.github.umutcansu.pinvault.model.ConfigApiBlock.DEFAULT_MAX_CLIENT_CERT_LIFETIME_DAYS
        if (release && nativeBlock != null && maxLifetime != null && maxLifetime > lifetimeCap) {
            throw BridgeInputException("${b.path}.maxClientCertLifetimeDays: a release build takes at most $lifetimeCap " +
                "(the app's native security file, ${native?.source}, may raise it)")
        }
        val lifetime = maxLifetime ?: nativeBlock?.maxClientCertLifetimeDays
        if (nativeBlock?.attestation == true && jsAttestation == false) {
            throw BridgeInputException("${b.path}.attestation: the app's native security file turns it on; JS cannot turn it off")
        }
        val attestation = jsAttestation == true || nativeBlock?.attestation == true
        if (nativeBlock?.proofOfPossession == true && jsProof == false) {
            throw BridgeInputException("${b.path}.proofOfPossession: the app's native security file turns it on; JS cannot turn it off")
        }
        val proof = jsProof == true || nativeBlock?.proofOfPossession == true
        // Who gets the device's token is the file's call in a release build, like the identity
        // below: the library's default is the block's own Config API only, so a tokenHosts from
        // JS would ADD hosts that receive the token.
        if (release && nativeBlock != null && nativeBlock.tokenHosts == null && jsTokenHosts != null) {
            throw BridgeInputException("${b.path}.tokenHosts: a release build takes it only from the app's native security file " +
                "(${native?.source}); declare tokenHosts for Config API '$id' there")
        }
        val tokenHosts = nativeBlock?.tokenHosts?.also { n ->
            if (jsTokenHosts != null && !NativeSecurity.sameHosts(jsTokenHosts, n)) fixed("tokenHosts")
        } ?: jsTokenHosts
        // Who gets the device's identity is the file's call in a release build: JS cannot
        // add a host the file does not name.
        if (release && nativeBlock != null && nativeBlock.clientCertHosts == null && clientCertHosts != null) {
            throw BridgeInputException("${b.path}.clientCertHosts: a release build takes it only from the app's native security file " +
                "(${native?.source}); declare clientCertHosts for Config API '$id' there")
        }
        val certHosts = nativeBlock?.clientCertHosts?.also { n ->
            if (clientCertHosts != null && !NativeSecurity.sameHosts(clientCertHosts, n)) fixed("clientCertHosts")
        } ?: clientCertHosts

        // With managed trust roots a host WITHOUT a pin entry is accepted through the platform CAs
        // and the signed config's roots. `wantPinsFor` decides which hosts' pins the signed view
        // carries, so a bundle that narrows it takes a pinned host's pins away and leaves it on
        // root trust (review 2026-11-14): where the file turns managed roots on, a release build
        // takes the list from the file's block only (none there = every host's pins).
        if (release && nativeBlock != null && native?.require?.managedTrustRoots == true && nativeBlock.wantPinsFor == null && wantPinsFor != null) {
            throw BridgeInputException("${b.path}.wantPinsFor: the app's native security file (${native.source}) turns managed trust roots on " +
                "and does not give wantPinsFor for Config API '$id'; a release build takes it only from there (a host left out of the " +
                "list would be trusted through the roots instead of its pins)")
        }
        val pinsFor = nativeBlock?.wantPinsFor?.also { n ->
            if (wantPinsFor != null && !NativeSecurity.sameHosts(wantPinsFor, n)) fixed("wantPinsFor")
        } ?: wantPinsFor

        // The trust anchors and relaxations: the native security file decides, JS only repeats.
        val sec = SecurityPolicy.apply(
            b.path, id,
            SecurityFields(
                bootstrapPins, oneKey, keys, requiredSignatures, recoveryKeys, requiredRecovery,
                serverScope, clientCaPins, allowUnsigned, allowUnpinned, allowServerKey,
            ),
            native, release,
        )

        return id to { builder.configApi(id, blockUrl) {
            sec.bootstrapPins?.let { this.bootstrapPins(it) }
            fixedConfigEndpoint?.let { this.configEndpoint(it) }
            fixedHealthEndpoint?.let { this.healthEndpoint(it) }
            sec.oneKey?.let { this.signaturePublicKey(it) }
            sec.keys?.let { this.signaturePublicKeys(it) }
            sec.requiredSignatures?.let { this.requiredSignatures(it) }
            sec.recoveryKeys?.let { this.recoveryPublicKeys(it) }
            sec.requiredRecovery?.let { this.requiredRecoverySignatures(it) }
            if (sec.allowUnsigned) this.allowUnsigned()
            sec.serverScope?.let { this.serverScope(it) }
            if (sec.allowUnpinned) this.allowUnpinnedConfigApi()
            // The native security file allowed them for this block and the app acknowledged that natively
            // (FileRelaxations, checked in parse): the library keeps them in a release build too.
            if (native != null && (sec.allowUnsigned || sec.allowUnpinned)) this.allowRelaxationsInRelease()
            if (sec.allowServerKey) this.allowServerGeneratedKey()
            sec.clientCaPins?.let { this.clientCaPins(it) }
            lifetime?.let { this.maxClientCertLifetimeDays(it) }
            certHosts?.let { this.clientCertHosts(it) }
            fixedEnrollmentEndpoint?.let { this.enrollmentEndpoint(it) }
            fixedClientCertEndpoint?.let { this.clientCertEndpoint(it) }
            fixedVaultReportEndpoint?.let { this.vaultReportEndpoint(it) }
            fixedClientCertLabel?.let { this.clientCertLabel(it) }
            pinsFor?.let { this.wantPinsFor(*it.toTypedArray()) }
            fixedRenewalUrl?.let { this.renewalUrl(it) }
            fixedEnrollmentUrl?.let { this.enrollmentUrl(it) }
            threshold?.let { this.clientCertRenewalThreshold(it) }
            if (disableRenewal) this.disableClientCertRenewal()
            if (attestation) this.attestation()
            attestationInterval?.let { this.attestationInterval(it.first, it.second) }
            tokenHosts?.let { this.tokenHosts(it) }
            if (proof) this.proofOfPossession()
        } }
    }

    private fun addVaultFile(
        builder: PinVaultConfig.Builder, f: Fields, tokens: VaultTokenStore, native: NativeSecurity?, release: Boolean,
        wouldRefuse: MutableList<String>,
    ) {
        val jsKey = f.requireString("key", 128)
        // The file's own key string when it declares the file (the lookup is exact on the characters).
        val key = native?.vaultFiles?.keys?.firstOrNull { it == jsKey } ?: jsKey
        // The same rule as the library's (the key names the stored copy's file).
        if (!VAULT_KEY.matches(key) || key.all { it == '.' }) {
            throw BridgeInputException("${f.path}.key: must match [A-Za-z0-9._-]{1,64} and not be only dots")
        }
        val jsEndpoint = relEndpoint(f, "endpoint", 512)
        val jsSignatureKey = f.string("signaturePublicKey", KEY_LENGTH, multiline = true)
        val updateWithPins = f.bool("updateWithPins")
        val storage = f.enum("storage", StorageStrategy.values())
        val jsConfigApi = f.string("configApi", 128)
        val jsPolicy = f.enum("accessPolicy", VaultFileAccessPolicy.values())
        val jsEncryption = f.enum("encryption", VaultFileEncryption.values())
        val jsUserAuth = f.enum("userAuth", UserAuth.values())
        val maxOfflineAge = f.obj("maxOfflineAge")?.let(::duration)
        val wipeWhenStale = f.bool("wipeWhenStale") == true
        f.finish()

        // A file the native security file names: what its entry gives is the value.
        val declared = native?.vaultFiles?.let { files ->
            files[key] ?: throw BridgeInputException("${f.path}: vault file '$key' is not declared in the app's native security file (${native.source})")
        } ?: if (release && native != null) {
            // A release build with a native file takes a vault file's signature key, encryption and
            // screen lock from it: without a vaultFiles section the bundle would choose them (review 2026-11-12).
            throw BridgeInputException("${f.path}: vault file '$key' is not declared in the app's native security file (${native.source}); " +
                "a release build takes vault files only from its vaultFiles section")
        } else null
        fun fixed(field: String): Nothing =
            throw BridgeInputException("${f.path}.$field: differs from the app's native security file (${native?.source}); the native value is fixed")
        // The signature key, the encryption and the screen lock decide whose signature the file is
        // checked with and whether its content needs the device's lock. In a release build with a
        // native file they are the entry's alone: one it leaves out is the library's default (the
        // block's signing keys, PLAIN, NONE), never the bundle's value — a bare `{"key": …}` entry
        // used to hand all three to the bundle (review 2026-11-14).
        val entryOnly = release && native != null
        fun <T : Any> fromEntry(field: String, entryValue: T?, jsValue: T?, same: (T, T) -> Boolean = { a, b -> a == b }): T? {
            if (entryValue != null) {
                if (jsValue != null && !same(jsValue, entryValue)) fixed(field)
                return entryValue
            }
            if (entryOnly && jsValue != null) {
                throw BridgeInputException("${f.path}.$field: the app's native security file (${native?.source}) does not give $field for " +
                    "vault file '$key', and a release build takes it only from there; declare it in that file's vaultFiles entry")
            }
            return jsValue
        }
        val signatureKey = fromEntry("signaturePublicKey", declared?.signaturePublicKey, jsSignatureKey) { a, b ->
            NativeSecurity.asciiTrim(a) == NativeSecurity.asciiTrim(b)
        }
        val encryption = fromEntry("encryption", declared?.encryption, jsEncryption)
        val userAuth = fromEntry("userAuth", declared?.userAuth, jsUserAuth)
        // Its path on the Config API and how the device shows it may download it: fixed where the
        // entry gives them, the config's otherwise.
        fun <T : Any> fixedByEntry(field: String, entryValue: T?, jsValue: T?): T? {
            if (entryValue != null && jsValue != null && jsValue != entryValue) fixed(field)
            return entryValue ?: jsValue
        }
        val endpoint = fixedByEntry("endpoint", declared?.endpoint, jsEndpoint) ?: throw BridgeInputException("${f.path}.endpoint: required")
        // Which Config API serves the file: fixed where the entry gives it. A file without its own
        // signaturePublicKey is checked with the signing keys of that block, so in a release build
        // with a native file JS may name it only where it cannot pick another block than an absent
        // value would (the library's ConfigApiBlock.DEFAULT_ID): the file declares at most one
        // block, or JS names the default one (review 2026-11-17).
        if (entryOnly && declared?.configApi == null && jsConfigApi != null &&
            native!!.blocks.size > 1 && jsConfigApi != io.github.umutcansu.pinvault.model.ConfigApiBlock.DEFAULT_ID
        ) {
            throw BridgeInputException("${f.path}.configApi: the app's native security file (${native.source}) declares more than one " +
                "Config API and does not give configApi for vault file '$key', and a release build takes it only from there " +
                "(the block named also vouches for the file); declare it in that file's vaultFiles entry")
        }
        val configApi = fixedByEntry("configApi", declared?.configApi, jsConfigApi)
        val policy = fixedByEntry("accessPolicy", declared?.accessPolicy, jsPolicy)
        // Which server file is stored under this entry's signature key, encryption and screen lock
        // (2.14.0): in a release build with a native file the entry must give the path too, or JS
        // would point those settings at another file of the same Config API.
        if (declared != null && declared.endpoint == null && jsEndpoint != null) {
            val refusal = "${f.path}.endpoint: the app's native security file (${native?.source}) does not give endpoint for vault file " +
                "'$key', and a release build takes it only from there; declare it in that file's vaultFiles entry"
            if (entryOnly) throw BridgeInputException(refusal)
            wouldRefuse += "$refusal."
        }
        // The tighter of the file's own cap and the config-wide one: a per-file value
        // overrides the config's, so it must not escape the config-wide cap either.
        val cap = listOfNotNull(declared?.maxOfflineAgeMs, native?.require?.vaultFileMaxOfflineAgeMs).minOrNull()
        cap?.let { max ->
            maxOfflineAge?.let { (amount, unit) ->
                val ms = unit.toMillis(amount)
                // 0 = no limit: longer than any.
                if (ms == 0L || ms > max) {
                    throw BridgeInputException("${f.path}.maxOfflineAge: longer than the app's native security file allows (${max / 1000} s)")
                }
            }
        }
        val offlineAge = maxOfflineAge ?: declared?.maxOfflineAgeMs?.let { it to TimeUnit.MILLISECONDS }

        builder.vaultFile(key) {
            this.endpoint(endpoint)
            signatureKey?.let { this.signaturePublicKey(it) }
            updateWithPins?.let { this.updateWithPins(it) }
            storage?.let { this.storage(it) }
            configApi?.let { this.configApi(it) }
            policy?.let { this.accessPolicy(it) }
            if (policy == VaultFileAccessPolicy.TOKEN || policy == VaultFileAccessPolicy.TOKEN_MTLS) {
                // Read on every download; the token never leaves native memory.
                this.accessToken { tokens.get(key) }
            }
            encryption?.let { this.encryption(it) }
            userAuth?.let { this.userAuth(it) }
            offlineAge?.let { this.maxOfflineAge(it.first, it.second) }
            if (wipeWhenStale || declared?.wipeWhenStale == true) this.wipeWhenStale()
        }
    }

    /** `unlockFile` prompt texts + the content encoding. */
    fun unlockPrompt(json: String): Pair<VaultFileUnlockPrompt, String> {
        val p = StrictJson.parseObject(json, "prompt", maxChars = 16 * 1024)
        // Texts shown to the person: free text (StrictJson's ASCII rule does not apply).
        val prompt = VaultFileUnlockPrompt(
            title = p.string("title", 256, freeText = true) ?: throw BridgeInputException("prompt.title: required"),
            subtitle = p.string("subtitle", 256, freeText = true),
            description = p.string("description", 1024, freeText = true),
            negativeButtonText = p.string("negativeButtonText", 64, freeText = true) ?: "Cancel",
        )
        val encoding = ResultMapper.checkEncoding(p.string("encoding", 16) ?: ResultMapper.UTF8)
        p.finish()
        return prompt to encoding
    }
}
