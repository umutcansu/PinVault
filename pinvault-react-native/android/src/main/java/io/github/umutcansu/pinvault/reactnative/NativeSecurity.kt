package io.github.umutcansu.pinvault.reactnative

import android.content.Context
import android.content.pm.ApplicationInfo
import io.github.umutcansu.pinvault.internal.BridgeSecurityFile
import io.github.umutcansu.pinvault.model.CertificateConfig
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.PinVaultConfig
import io.github.umutcansu.pinvault.model.UserAuth
import io.github.umutcansu.pinvault.model.VaultFileAccessPolicy
import io.github.umutcansu.pinvault.model.VaultFileEncryption
import java.io.FileNotFoundException
import java.io.IOException

/**
 * The app's native security file: the trust anchors and relaxations of
 * `start(config)` declared outside the JS bundle, which an OTA update
 * (CodePush, Expo Updates) or an edited bundle can change. The file ships in
 * the APK (`src/main/assets/pinvault_security.json`, or a build type's own
 * `src/release/assets/`), which the APK signature seals.
 *
 * ```json
 * {
 *   "configApis": [{
 *     "id": "default-tls",
 *     "bootstrapPins": [{ "hostname": "api.example.com", "sha256": ["…", "…"] }],
 *     "signaturePublicKeys": ["…", "…"], "requiredSignatures": 2,
 *     "recoveryPublicKeys": ["…"], "requiredRecoverySignatures": 1,
 *     "serverScope": "default-tls", "clientCaPins": ["…"],
 *     "url": "https://config.example.com/", "attestation": true,
 *     "tokenHosts": ["api.example.com"], "proofOfPossession": true, "clientCertHosts": ["api.example.com:443"],
 *     "enrollmentUrl": "https://enroll.example.com/", "renewalUrl": "https://renew.example.com/",
 *     "healthEndpoint": "health", "configEndpoint": "api/v1/certificate-config", "clientCertLabel": "default",
 *     "maxClientCertLifetimeDays": 90, "wantPinsFor": ["api.example.com"], "optional": false,
 *     "allowUnsigned": false, "allowUnpinnedConfigApi": false, "allowServerGeneratedKey": false
 *   }],
 *   "staticPins": { "pins": [ … ], "version": 1 },
 *   "require": {
 *     "requireUnlockedDevice": true, "requireUnlockedDeviceAllowFallback": false, "requireHardwareBackedKeys": true,
 *     "requirePinnedReactNativeNetworking": true, "allowUnpinnedReactNativeNetworking": false, "managedTrustRoots": true,
 *     "wipeVaultFilesOnRevocation": true, "requireCaTrust": ["api.example.com"],
 *     "expectedSignerSha256": ["…"], "expiredConfigGraceSeconds": 0, "vaultFileMaxOfflineAgeSeconds": 604800
 *   },
 *   "vaultFiles": [{ "key": "statement", "signaturePublicKey": "…", "encryption": "USER_AUTH", "userAuth": "REQUIRED",
 *                    "maxOfflineAgeSeconds": 86400, "wipeWhenStale": true,
 *                    "configApi": "default-tls", "endpoint": "api/v1/vault/statement", "accessPolicy": "TOKEN" }]
 * }
 * ```
 *
 * When the file is there ([apply]):
 * - every Config API of the JS config must be declared in it (an OTA update
 *   cannot add a block with keys of its own), and JS `staticPins` must be
 *   declared too;
 * - a field the file declares is the value: JS may leave it out or repeat it,
 *   a different value is refused (`E_INVALID_CONFIG`);
 * - `allowUnsigned`, `allowUnpinnedConfigApi`, `allowServerGeneratedKey` from
 *   JS are refused unless the file allows them for that block;
 * - `url`, `enrollmentUrl`, `renewalUrl`, `tokenHosts` and `clientCertHosts`
 *   of a block are fixed where the file gives them, and `attestation: true` /
 *   `proofOfPossession: true` there cannot be switched off; in a release build
 *   a declared block must name its `url`, and JS may give `enrollmentUrl`,
 *   `renewalUrl`, `tokenHosts` and `clientCertHosts` only where the file names
 *   them (where the device's token and identity go is the file's call);
 * - `ios.resolve` (top level) is the iOS side's; here it is read for the shape;
 * - `require` only tightens: a protection it turns on stays on whatever JS
 *   says, `requireCaTrust` hosts are added to JS's, `expectedSignerSha256` is
 *   fixed, and `expiredConfigGraceSeconds` is the most JS may ask for;
 * - `vaultFiles`: what an entry gives is fixed (`signaturePublicKey`,
 *   `encryption`, `userAuth`, `configApi`, `endpoint`, `accessPolicy`;
 *   `wipeWhenStale: true` stays on, `maxOfflineAgeSeconds` is the cap); a JS
 *   vault file it does not name is refused (in a release build also when the
 *   file has no `vaultFiles` section). In a release build an entry that leaves
 *   out `signaturePublicKey`, `encryption` or `userAuth` means the library's
 *   default for it (the block's signing keys, `PLAIN`, `NONE`) and a JS value
 *   for it is refused (review 2026-11-14: a bare `{"key": …}` entry handed all
 *   three to the bundle);
 * - a block's `wantPinsFor` is fixed where the file gives it; in a release
 *   build whose file says `require.managedTrustRoots: true` it comes from the
 *   file only (none there = every host's pins, a JS list is refused): a host
 *   the bundle left out would be trusted through the roots instead of its pins;
 * - in a release build every Config API the file declares must be in the JS
 *   config (review 2026-11-14): a bundle that left one out would drop its pins,
 *   attestation and token rules. A block marked `"optional": true` may be left
 *   out, except where the file turns managed trust roots on.
 * - a block's `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`,
 *   `vaultReportEndpoint` and `clientCertLabel` (2.14.0) are fixed where the
 *   file gives them; in a release build they are the file's or the library's
 *   default, and JS may only repeat that value. A vault entry must give
 *   `endpoint` in a release build. The `label` argument of the enrollment
 *   methods names a block the file declares ([LabelPolicy]);
 * - in a release build (2.10.0): a block's `healthEndpoint` is the file's (or
 *   the default; JS may repeat it), `maxClientCertLifetimeDays` from JS may only be lower than
 *   the file's (825 days when it names none), `expiredConfigGrace` is at most
 *   the file's `expiredConfigGraceSeconds` (0 when it names none),
 *   `managedTrustRoots` (it widens trust) comes from the file only, and React
 *   Native's own networking stays pinned unless `require.allowUnpinnedReactNativeNetworking`;
 *   in any build, `requireUnlockedDeviceAllowFallback` from JS needs the file's
 *   consent when the file requires an unlocked device. Every key JS may send is
 *   classified in [ConfigFieldPolicy].
 *
 * Without the file, release builds (the app is not debuggable) refuse to start
 * a config with Config APIs or static pins: the trust anchors would come from
 * JS alone. An app that accepts that says so natively, in its manifest
 * (`<meta-data android:name="io.github.umutcansu.pinvault.ALLOW_NO_NATIVE_SECURITY_FILE" android:value="true"/>`);
 * the three relaxations stay refused from JS then. Debug builds take
 * everything as before. Whatever the file says, a release build caps
 * `expiredConfigGrace` at [MAX_RELEASE_GRACE_MS].
 *
 * The file is judged by the library's own reader first
 * ([BridgeSecurityFile.fileProblem], review 2026-12-02): strict UTF-8 and
 * JSON, printable ASCII, the URL shape, host lists, pins, `ios.resolve`,
 * `staticPins` with `configApis` — one file, one verdict on every platform.
 * What a file must contain stays this bridge's rule ([SecurityPolicy]). Where
 * the file fixes a value, the value handed to the library is the file's own
 * string, never JS's copy of it, and JS values are compared with it exactly
 * (ASCII only: [Fields.string]). Blocks are registered in the file's order
 * ([ConfigParser.parse]), so the default block is the file's first.
 */
internal class NativeSecurity(
    /** Where the file came from, for messages. */
    val source: String,
    val blocks: Map<String, Block>,
    val staticPins: CertificateConfig?,
    val require: Require = Require(),
    /** Null when the file has no `vaultFiles` section. */
    val vaultFiles: Map<String, VaultFilePolicy>? = null,
    /** SHA-256 (hex) of the file's bytes, for the start log ([startLogLine]). */
    val sha256: String? = null,
) {

    /**
     * The one info line a start with this file logs: which file, by digest, so a build pipeline can pin it,
     * and the relaxations the app acknowledges natively ([FileRelaxations]; [acknowledged] is the raw
     * manifest value), so the same pipeline sees a development acknowledgement left in a release build.
     */
    fun startLogLine(acknowledged: Any? = null): String =
        "PinVault: native security file $source, SHA-256 $sha256, acknowledged relaxations: " +
            FileRelaxations.entries(acknowledged).joinToString().ifEmpty { if (acknowledged == null || acknowledged is String) "none" else "(not text)" }

    /** The `require` section: protections JS cannot switch off. */
    class Require(
        val requireUnlockedDevice: Boolean = false,
        val requireHardwareBackedKeys: Boolean = false,
        /** Pins `requirePinnedReactNativeNetworking`: JS cannot set it false (RN-3). */
        val requirePinnedReactNativeNetworking: Boolean = false,
        val managedTrustRoots: Boolean = false,
        val wipeVaultFilesOnRevocation: Boolean = false,
        val requireCaTrust: List<String>? = null,
        val expectedSignerSha256: List<String>? = null,
        /** The most `expiredConfigGrace` JS may set; null = only the release cap. */
        val expiredConfigGraceMs: Long? = null,
        /** The most `vaultFileMaxOfflineAge` JS may set (and the value when JS sets none); null = no rule. */
        val vaultFileMaxOfflineAgeMs: Long? = null,
        /**
         * With [requireUnlockedDevice]: a key without the unlocked-only flag is
         * accepted where the ROM refuses it. JS asks for that only where the
         * file allows it (review 2026-11-12) — it turns "fail" into a weaker key.
         */
        val requireUnlockedDeviceAllowFallback: Boolean = false,
        /**
         * A release build lets JS leave React Native's own networking unpinned
         * (`android.pinGlobalNetworking: false`, `requirePinnedReactNativeNetworking: false`)
         * only where the file says so (review 2026-11-12).
         */
        val allowUnpinnedReactNativeNetworking: Boolean = false,
    )

    /** One `vaultFiles` entry: what JS cannot change about that file. */
    class VaultFilePolicy(
        val signaturePublicKey: String?,
        val encryption: VaultFileEncryption?,
        val userAuth: UserAuth?,
        /** The most `maxOfflineAge` JS may give this file (and the value when JS gives none). */
        val maxOfflineAgeMs: Long? = null,
        /** On here: JS cannot leave a stale copy on the device. */
        val wipeWhenStale: Boolean = false,
        /** Which Config API serves the file, its path there and its access policy: fixed when given, JS's otherwise. */
        val configApi: String? = null,
        val endpoint: String? = null,
        val accessPolicy: VaultFileAccessPolicy? = null,
    )

    class Block(
        val bootstrapPins: List<HostPin>?,
        val signaturePublicKeys: List<String>?,
        val requiredSignatures: Int?,
        val recoveryPublicKeys: List<String>?,
        val requiredRecoverySignatures: Int?,
        val serverScope: String?,
        val clientCaPins: List<String>?,
        val allowUnsigned: Boolean,
        val allowUnpinnedConfigApi: Boolean,
        val allowServerGeneratedKey: Boolean,
        val url: String? = null,
        val attestation: Boolean = false,
        val tokenHosts: List<String>? = null,
        val proofOfPossession: Boolean = false,
        val clientCertHosts: List<String>? = null,
        val enrollmentUrl: String? = null,
        val renewalUrl: String? = null,
        /**
         * The post-update health check's path. An unhealthy answer rolls every
         * new config back, so in a release build JS may not point it elsewhere
         * (a pin removed for a leaked key would stay until the old config expires).
         */
        val healthEndpoint: String? = null,
        /**
         * 2.14.0: the block's paths under its URL and its client certificate label.
         * Where the enrollment token is posted, which config path is fetched and
         * which stored identity the block presents are the file's in a release
         * build ([ConfigParser.fromFile]): null = the library's default, and a JS
         * value is accepted only when it equals that.
         */
        val configEndpoint: String? = null,
        val enrollmentEndpoint: String? = null,
        val clientCertEndpoint: String? = null,
        val vaultReportEndpoint: String? = null,
        val clientCertLabel: String? = null,
        /** The longest issued client certificate the block accepts; a release build lets JS lower it only. */
        val maxClientCertLifetimeDays: Int? = null,
        /**
         * The hosts whose pins the block asks for. Fixed when given; with
         * [Require.managedTrustRoots] a release build takes it from here only
         * (null = every host), so JS cannot move a pinned host to root trust.
         */
        val wantPinsFor: List<String>? = null,
        /**
         * A release build runs every block the file declares: JS leaving one out is
         * refused. `"optional": true` lets the config start without this block (an
         * mTLS block used only once the device is enrolled) — not with
         * [Require.managedTrustRoots], where the missing block's hosts would be
         * trusted through the roots instead of their pins.
         */
        val optional: Boolean = false,
    )

    companion object {
        const val ASSET_NAME = "pinvault_security.json"
        const val NO_FILE_META_DATA = "io.github.umutcansu.pinvault.ALLOW_NO_NATIVE_SECURITY_FILE"
        /** The app's native acknowledgement of the relaxations its file states ([FileRelaxations]). */
        const val ACCEPT_RELAXATIONS_META_DATA = "io.github.umutcansu.pinvault.ACCEPT_FILE_RELAXATIONS"
        /** The longest `expiredConfigGrace` a release build takes: an expired pin set must not live on for months. */
        const val MAX_RELEASE_GRACE_MS = 7L * 24 * 3600 * 1000
        private const val MAX_OFFLINE_AGE_S = 10L * 365 * 24 * 3600

        private fun httpsOnly(b: Fields, key: String): String? = b.string(key, 2048)?.also {
            if (!it.startsWith("https://")) throw BridgeInputException("${b.path}.$key: must be an https:// URL")
        }
        private const val MAX_FILE_CHARS = 256 * 1024

        /** The file from the app's assets; null when the app ships none. A broken file throws [BridgeInputException]. */
        fun load(context: Context): NativeSecurity? {
            val source = "assets/$ASSET_NAME"
            val bytes = try {
                context.assets.open(ASSET_NAME).use { input ->
                    // Bounded: one byte past the limit is enough for the library to refuse it.
                    val out = java.io.ByteArrayOutputStream()
                    val buffer = ByteArray(8192)
                    while (out.size() <= MAX_FILE_CHARS) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        out.write(buffer, 0, n)
                    }
                    out.toByteArray()
                }
            } catch (_: FileNotFoundException) {
                return null
            } catch (e: IOException) {
                // There, but unreadable: fail closed.
                throw BridgeInputException("native security file $source: cannot be read (${e.javaClass.simpleName})")
            }
            return parse(bytes, source)
        }

        /** True when the app's manifest says it starts without a native security file in release. */
        fun noFileAllowed(context: Context): Boolean = try {
            @Suppress("DEPRECATION")
            context.packageManager.getApplicationInfo(context.packageName, android.content.pm.PackageManager.GET_META_DATA)
                .metaData?.getBoolean(NO_FILE_META_DATA, false) == true
        } catch (_: Exception) {
            false
        }

        /**
         * The raw value of the app's [ACCEPT_RELAXATIONS_META_DATA] meta-data; null when it has none.
         * Raw on purpose: the build tools type `android:value="1"` or `"true"` as a number or a boolean,
         * for which `getString` answers null — read that way, a mistyped value would silently
         * acknowledge nothing instead of being named ([FileRelaxations.problems]).
         */
        fun acceptedRelaxations(context: Context): Any? = try {
            @Suppress("DEPRECATION")
            context.packageManager.getApplicationInfo(context.packageName, android.content.pm.PackageManager.GET_META_DATA)
                .metaData?.get(ACCEPT_RELAXATIONS_META_DATA)
        } catch (_: Exception) {
            null
        }

        /** True for a release build of the app (not `android:debuggable`). */
        fun isReleaseBuild(context: Context): Boolean =
            (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) == 0

        /** [text] as the file's UTF-8 bytes ([parse]). */
        fun parse(text: String, source: String): NativeSecurity = parse(text.toByteArray(Charsets.UTF_8), source)

        /**
         * The file's [bytes]: refused when the library's reader refuses them
         * ([BridgeSecurityFile.fileProblem]: invalid UTF-8 included), only then
         * read by this bridge's own model, which adds what a file must contain.
         */
        fun parse(bytes: ByteArray, source: String): NativeSecurity {
            BridgeSecurityFile.fileProblem(bytes)?.let { throw BridgeInputException("native security file $source: $it") }
            // Valid UTF-8 by now. One byte order mark is allowed (the library's reader skips it); org.json does not skip it.
            val text = String(bytes, Charsets.UTF_8).removePrefix("\uFEFF")
            return parseText(text, source, BridgeSecurityFile.fileDigest(bytes))
        }

        private fun parseText(text: String, source: String, sha256: String): NativeSecurity {
            val root = try {
                StrictJson.parseObject(text, source, maxChars = MAX_FILE_CHARS)
            } catch (e: BridgeInputException) {
                throw BridgeInputException("native security file ${e.message}")
            }
            val blocks = LinkedHashMap<String, Block>()
            try {
                root.objList("configApis", ConfigParser.MAX_CONFIG_APIS)?.forEach { b ->
                    val id = b.requireString("id", 128)
                    if (id in blocks) throw BridgeInputException("${b.path}.id: '$id' is declared twice")
                    blocks[id] = Block(
                        bootstrapPins = b.objList("bootstrapPins", ConfigParser.MAX_PINS)?.map(ConfigParser::hostPin),
                        signaturePublicKeys = b.stringList("signaturePublicKeys", 16, ConfigParser.KEY_LENGTH, multiline = true),
                        requiredSignatures = b.int("requiredSignatures", 1, 16),
                        recoveryPublicKeys = b.stringList("recoveryPublicKeys", 16, ConfigParser.KEY_LENGTH, multiline = true),
                        requiredRecoverySignatures = b.int("requiredRecoverySignatures", 1, 16),
                        serverScope = b.string("serverScope", 128),
                        clientCaPins = b.stringList("clientCaPins", 16, 128),
                        allowUnsigned = b.bool("allowUnsigned") == true,
                        allowUnpinnedConfigApi = b.bool("allowUnpinnedConfigApi") == true,
                        allowServerGeneratedKey = b.bool("allowServerGeneratedKey") == true,
                        url = httpsOnly(b, "url"),
                        attestation = b.bool("attestation") == true,
                        tokenHosts = b.stringList("tokenHosts", 64, 255),
                        proofOfPossession = b.bool("proofOfPossession") == true,
                        clientCertHosts = b.stringList("clientCertHosts", 64, 2048),
                        enrollmentUrl = httpsOnly(b, "enrollmentUrl"),
                        renewalUrl = httpsOnly(b, "renewalUrl"),
                        healthEndpoint = ConfigParser.relEndpoint(b, "healthEndpoint", 512),
                        // Judged by the library's reader already (BridgeSecurityFile.fileProblem): paths, label rule.
                        configEndpoint = b.string("configEndpoint", 512),
                        enrollmentEndpoint = b.string("enrollmentEndpoint", 512),
                        clientCertEndpoint = b.string("clientCertEndpoint", 512),
                        vaultReportEndpoint = b.string("vaultReportEndpoint", 512),
                        clientCertLabel = b.string("clientCertLabel", LabelPolicy.MAX_CHARS),
                        // The library's cap (its reader refuses more already).
                        maxClientCertLifetimeDays = b.int("maxClientCertLifetimeDays", 1, 825),
                        wantPinsFor = b.stringList("wantPinsFor", 256, 255),
                        optional = b.bool("optional") == true,
                    )
                    b.finish()
                }
                // iOS-only (connection addresses, `ios.resolve`): read for the shape, used by the iOS side.
                root.obj("ios")?.let { ios ->
                    ios.stringMap("resolve", 64, 255, 255)
                    ios.finish()
                }
                val staticPins = root.obj("staticPins")?.let(ConfigParser::staticPins)
                val require = root.obj("require")?.let { r ->
                    Require(
                        requireUnlockedDevice = r.bool("requireUnlockedDevice") == true,
                        requireHardwareBackedKeys = r.bool("requireHardwareBackedKeys") == true,
                        requirePinnedReactNativeNetworking = r.bool("requirePinnedReactNativeNetworking") == true,
                        managedTrustRoots = r.bool("managedTrustRoots") == true,
                        wipeVaultFilesOnRevocation = r.bool("wipeVaultFilesOnRevocation") == true,
                        requireCaTrust = r.stringList("requireCaTrust", 64, 255),
                        expectedSignerSha256 = r.stringList("expectedSignerSha256", 16, 128),
                        expiredConfigGraceMs = r.long("expiredConfigGraceSeconds", 0, MAX_RELEASE_GRACE_MS / 1000)?.let { it * 1000 },
                        vaultFileMaxOfflineAgeMs = r.long("vaultFileMaxOfflineAgeSeconds", 1, MAX_OFFLINE_AGE_S)?.let { it * 1000 },
                        requireUnlockedDeviceAllowFallback = r.bool("requireUnlockedDeviceAllowFallback") == true,
                        allowUnpinnedReactNativeNetworking = r.bool("allowUnpinnedReactNativeNetworking") == true,
                    ).also {
                        // iOS-only (screen-lock strength): read for the shape, used by the iOS side.
                        r.string("userAuthStrength", 32)
                        // iOS-only (bundle and team ids): read for the shape, used by the iOS side.
                        r.stringList("expectedBundleIds", 16, 255)
                        r.stringList("expectedTeamIds", 16, 32)
                        r.finish()
                    }
                } ?: Require()
                val vaultFiles = root.objList("vaultFiles", ConfigParser.MAX_VAULT_FILES)?.let { list ->
                    val map = LinkedHashMap<String, VaultFilePolicy>()
                    list.forEach { f ->
                        val key = f.requireString("key", 128)
                        if (key in map) throw BridgeInputException("${f.path}.key: '$key' is declared twice")
                        map[key] = VaultFilePolicy(
                            signaturePublicKey = f.string("signaturePublicKey", ConfigParser.KEY_LENGTH, multiline = true),
                            encryption = f.enum("encryption", VaultFileEncryption.values()),
                            userAuth = f.enum("userAuth", UserAuth.values()),
                            maxOfflineAgeMs = f.long("maxOfflineAgeSeconds", 1, MAX_OFFLINE_AGE_S)?.let { it * 1000 },
                            wipeWhenStale = f.bool("wipeWhenStale") == true,
                            configApi = f.string("configApi", 128),
                            endpoint = ConfigParser.relEndpoint(f, "endpoint", 512),
                            accessPolicy = f.enum("accessPolicy", VaultFileAccessPolicy.values()),
                        )
                        f.finish()
                    }
                    map
                }
                root.finish()
                if (blocks.isEmpty() && staticPins == null) {
                    throw BridgeInputException("$source: declares neither configApis nor staticPins")
                }
                return NativeSecurity(source, blocks, staticPins, require, vaultFiles, sha256)
            } catch (e: BridgeInputException) {
                val message = e.message ?: ""
                throw BridgeInputException(if (message.startsWith("native security file")) message else "native security file $message")
            } catch (e: IllegalArgumentException) {
                // A builder / constructor rule (two pins per host, …).
                throw BridgeInputException("native security file $source: ${e.message}")
            }
        }

        // ── Comparison (order of lists does not matter) ─────────────────────
        // Exact on the characters: both sides are printable ASCII (the library's reader for the
        // file, Fields for JS), and only ASCII is trimmed or case-folded — Kotlin's own trim()
        // and lowercase() are Unicode-aware (U+212A KELVIN SIGN lower-cases to 'k').

        /** [s] without leading and trailing space, TAB, CR, LF (PEM keys may carry line breaks). */
        fun asciiTrim(s: String): String = s.trim { it == ' ' || it == '\t' || it == '\r' || it == '\n' }

        /** [s] with A-Z folded to a-z and nothing else changed. */
        fun asciiLower(s: String): String = buildString(s.length) { s.forEach { append(if (it in 'A'..'Z') it + 32 else it) } }

        fun sameKeys(a: List<String>, b: List<String>): Boolean = a.map(::asciiTrim).toSet() == b.map(::asciiTrim).toSet()

        /** [sameKeys] for host names and digests, which compare without case. */
        fun sameHosts(a: List<String>, b: List<String>): Boolean = sameKeys(a.map(::asciiLower), b.map(::asciiLower))

        private fun pinKey(p: HostPin) =
            listOf(asciiLower(p.hostname), p.sha256.sorted().joinToString(","), p.version, p.forceUpdate, p.mtls, p.clientCertVersion)
                .joinToString("|")

        fun samePins(a: List<HostPin>, b: List<HostPin>): Boolean = a.map(::pinKey).sorted() == b.map(::pinKey).sorted()

        fun sameStaticPins(a: CertificateConfig, b: CertificateConfig): Boolean =
            a.version == b.version && a.forceUpdate == b.forceUpdate && samePins(a.pins, b.pins)
    }
}

/** What JS asked for in one `configApis[i]` entry, before the native policy is applied. */
internal class SecurityFields(
    val bootstrapPins: List<HostPin>?,
    /** `signaturePublicKey` (one) or `signaturePublicKeys`; never both. */
    val oneKey: String?,
    val keys: List<String>?,
    val requiredSignatures: Int?,
    val recoveryKeys: List<String>?,
    val requiredRecovery: Int?,
    val serverScope: String?,
    val clientCaPins: List<String>?,
    val allowUnsigned: Boolean,
    val allowUnpinned: Boolean,
    val allowServerKey: Boolean,
)

/** The native policy applied to one block: the values that go to the builder, or a refusal. */
internal object SecurityPolicy {

    private const val RELAXATIONS_HINT =
        "a release build takes it only from the app's native security file (assets/${NativeSecurity.ASSET_NAME}, README \"Native security file\")"

    fun apply(path: String, id: String, js: SecurityFields, native: NativeSecurity?, release: Boolean): SecurityFields {
        if (native == null) {
            if (release) {
                if (js.allowUnsigned) throw BridgeInputException("$path.allowUnsigned: refused from JS; $RELAXATIONS_HINT")
                if (js.allowUnpinned) throw BridgeInputException("$path.allowUnpinnedConfigApi: refused from JS; $RELAXATIONS_HINT")
                if (js.allowServerKey) throw BridgeInputException("$path.allowServerGeneratedKey: refused from JS; $RELAXATIONS_HINT")
            }
            return js
        }
        val block = native.blocks[id]
            ?: throw BridgeInputException("$path: Config API '$id' is not declared in the app's native security file (${native.source})")

        fun fixed(key: String): Nothing =
            throw BridgeInputException("$path.$key: differs from the app's native security file (${native.source}); the native value is fixed")

        fun relaxation(key: String, js: Boolean, allowed: Boolean) {
            if (js && !allowed) throw BridgeInputException("$path.$key: refused; the app's native security file (${native.source}) does not allow it")
        }
        relaxation("allowUnsigned", js.allowUnsigned, block.allowUnsigned)
        relaxation("allowUnpinnedConfigApi", js.allowUnpinned, block.allowUnpinnedConfigApi)
        relaxation("allowServerGeneratedKey", js.allowServerKey, block.allowServerGeneratedKey)

        // A release build's trust anchors come from the file, so a declared block
        // must carry them: a bare `{"id": …}` would hand pins and keys to the bundle.
        if (release) {
            fun anchor(key: String, relaxation: String): Nothing = throw BridgeInputException(
                "$path.$key: a release build takes it only from the app's native security file (${native.source}); " +
                    "declare $key for Config API '$id' there (or $relaxation)")
            if (block.bootstrapPins == null && !block.allowUnpinnedConfigApi) anchor("bootstrapPins", "allowUnpinnedConfigApi")
            if (block.signaturePublicKeys == null && !block.allowUnsigned) anchor("signaturePublicKeys", "allowUnsigned")
            // Where the block talks to: the library hands it the device's token and identity.
            if (block.url == null) throw BridgeInputException(
                "$path.url: a release build takes it only from the app's native security file (${native.source}); " +
                    "declare url for Config API '$id' there")
        }

        val pins = block.bootstrapPins?.also { n ->
            if (js.bootstrapPins != null && !NativeSecurity.samePins(js.bootstrapPins, n)) fixed("bootstrapPins")
        } ?: js.bootstrapPins

        // The file's keys when it gives them, never JS's copy (review 2026-12-02, B2): a copy that
        // compares equal but is written differently would change the library's trust-anchor
        // fingerprint, and a changed fingerprint resets the replay watermarks.
        var oneKey = js.oneKey
        var keys = js.keys
        block.signaturePublicKeys?.let { n ->
            val jsKeys = js.oneKey?.let { listOf(it) } ?: js.keys
            if (jsKeys != null && !NativeSecurity.sameKeys(jsKeys, n)) {
                fixed(if (js.oneKey != null) "signaturePublicKey" else "signaturePublicKeys")
            }
            oneKey = null
            keys = n
        }

        fun <T> one(key: String, nativeValue: T?, jsValue: T?): T? {
            if (nativeValue == null) return jsValue
            if (jsValue != null && jsValue != nativeValue) fixed(key)
            return nativeValue
        }

        fun list(key: String, nativeValue: List<String>?, jsValue: List<String>?): List<String>? {
            if (nativeValue == null) return jsValue
            if (jsValue != null && !NativeSecurity.sameKeys(jsValue, nativeValue)) fixed(key)
            return nativeValue
        }

        // The signing keys' threshold, the recovery keys and theirs are part of the
        // library's trust-anchor fingerprint, and a changed fingerprint resets the
        // replay watermarks. In a release build they are the file's alone: a value
        // the bundle could add and drop again would reset them at will (a default — 1,
        // no recovery keys — changes nothing and is let through).
        // `serverScope` names the library's config store: another scope is another
        // namespace, which starts with no watermarks at all — a bundle that sets one
        // makes the device accept a replayed old config. `clientCaPins` decide which
        // CA may issue the device's identity. Both follow the same rule.
        fun <T : Any> anchorOnly(key: String, nativeValue: T?, jsValue: T?, isDefault: (T) -> Boolean): T? {
            if (release && nativeValue == null && jsValue != null && !isDefault(jsValue)) throw BridgeInputException(
                "$path.$key: a release build takes it only from the app's native security file (${native.source}); " +
                    "declare $key for Config API '$id' there")
            return jsValue
        }

        return SecurityFields(
            bootstrapPins = pins,
            oneKey = oneKey,
            keys = keys,
            requiredSignatures = one("requiredSignatures", block.requiredSignatures, anchorOnly("requiredSignatures", block.requiredSignatures, js.requiredSignatures) { it == 1 }),
            recoveryKeys = list("recoveryPublicKeys", block.recoveryPublicKeys, anchorOnly("recoveryPublicKeys", block.recoveryPublicKeys, js.recoveryKeys) { it.isEmpty() }),
            requiredRecovery = one("requiredRecoverySignatures", block.requiredRecoverySignatures, anchorOnly("requiredRecoverySignatures", block.requiredRecoverySignatures, js.requiredRecovery) { it == 1 }),
            serverScope = one("serverScope", block.serverScope, anchorOnly("serverScope", block.serverScope, js.serverScope) { false }),
            clientCaPins = list("clientCaPins", block.clientCaPins, anchorOnly("clientCaPins", block.clientCaPins, js.clientCaPins) { it.isEmpty() }),
            // The file is the source of truth for the relaxations too.
            allowUnsigned = block.allowUnsigned,
            allowUnpinned = block.allowUnpinnedConfigApi,
            allowServerKey = block.allowServerGeneratedKey,
        )
    }

    /** JS `staticPins` against the file: declared there or refused; the file's apply when JS has none. */
    fun staticPins(path: String, js: CertificateConfig?, native: NativeSecurity?): CertificateConfig? {
        if (native == null) return js
        val n = native.staticPins
        if (n == null) {
            if (js != null) throw BridgeInputException("$path: not declared in the app's native security file (${native.source})")
            return null
        }
        if (js != null && !NativeSecurity.sameStaticPins(js, n)) {
            throw BridgeInputException("$path: differs from the app's native security file (${native.source}); the native value is fixed")
        }
        return n
    }
}

/**
 * A relaxation the native security file states needs a native acknowledgement (2.14.0).
 *
 * A block's `allowUnsigned`, `allowUnpinnedConfigApi` or `allowServerGeneratedKey`
 * in the file used to count on its own: a development file shipped by mistake
 * started a release app unverified, unpinned or with a server-made key, silently.
 * The libraries' own file mode needs a code-side acknowledgement for that, but in
 * a bridge the code side is the host language, which can change after signing; so
 * the acknowledgement is native too, sealed by the same signature as the file: the
 * manifest meta-data [NativeSecurity.ACCEPT_RELAXATIONS_META_DATA], entries
 * `<blockId>:<relaxation>` separated by commas and/or ASCII whitespace (the id is
 * everything before the LAST colon). The relaxation is named, not only the block:
 * development and production files share block ids, so acknowledging a block for
 * one relaxation must not let another one through.
 *
 * The verdict depends only on the file and the acknowledgement, never on the
 * config: every relaxation of every block the file declares (started or not,
 * `optional` or not) needs its entry, an entry that matches nothing is refused
 * (stale: it would acknowledge whatever a later file turns on), and entries
 * without a file are refused (the file fell out of the build). A release build
 * refuses the start on any problem; a debug build only warns
 * ([ConfigParser.parse]). Shared cases: `parity/bridge-relaxations.json`.
 */
internal object FileRelaxations {

    val NAMES = listOf("allowUnsigned", "allowUnpinnedConfigApi", "allowServerGeneratedKey")

    private val SEPARATORS = Regex("[, \t\r\n]+")

    /** What [judge] decided: the release refusal, or the debug warning line; both null when nothing is wrong. */
    class Verdict(val problems: List<String>, val refusal: String?, val debugWarning: String?)

    /** The entries of a text value, in order, without repeats; none for an absent or non-text value. */
    fun entries(acknowledged: Any?): List<String> =
        (acknowledged as? String)?.split(SEPARATORS)?.filter { it.isNotEmpty() }?.distinct().orEmpty()

    private fun NativeSecurity.Block.relaxations(): List<String> = listOfNotNull(
        "allowUnsigned".takeIf { allowUnsigned },
        "allowUnpinnedConfigApi".takeIf { allowUnpinnedConfigApi },
        "allowServerGeneratedKey".takeIf { allowServerGeneratedKey },
    )

    /** Every problem of [native] (null = no file shipped) against [acknowledged] (the raw meta-data value), one sentence each. */
    fun problems(native: NativeSecurity?, acknowledged: Any?): List<String> {
        val key = NativeSecurity.ACCEPT_RELAXATIONS_META_DATA
        val problems = mutableListOf<String>()
        if (acknowledged != null && acknowledged !is String) {
            problems += "meta-data $key: the value must be text of the form id:relaxation (entries separated by commas), " +
                "not the ${acknowledged.javaClass.simpleName} $acknowledged (the build tools type a value such as \"1\" or \"true\" as a number or a boolean)."
        }
        val entries = entries(acknowledged)
        val accepted = LinkedHashSet<String>()
        for (entry in entries) {
            val colon = entry.lastIndexOf(':')
            val id = if (colon < 0) "" else entry.substring(0, colon)
            val name = entry.substring(colon + 1)
            val block = native?.blocks?.get(id)
            when {
                colon < 0 || id.isEmpty() -> problems += "meta-data $key: entry '$entry' is not of the form id:relaxation."
                name !in NAMES -> problems += "meta-data $key: entry '$entry' names '$name', which is not one of ${NAMES.joinToString()}."
                native == null -> {}
                block == null -> problems += "meta-data $key: entry '$entry' names Config API '$id', which the native security file (${native.source}) does not declare."
                name !in block.relaxations() -> problems += "meta-data $key: entry '$entry' acknowledges $name, which Config API '$id' of the native security file (${native.source}) does not turn on."
                else -> accepted += entry
            }
        }
        if (native == null) {
            if (entries.isNotEmpty()) {
                problems += "meta-data $key acknowledges relaxations of a native security file, but none is shipped " +
                    "(assets/${NativeSecurity.ASSET_NAME}): the file fell out of the build."
            }
            return problems
        }
        val needed = native.blocks.flatMap { (id, block) -> block.relaxations().map { "$id:$it" } }
        val missing = needed.filter { it !in accepted }
        if (missing.isNotEmpty()) {
            problems += "the native security file (${native.source}) turns on " +
                missing.joinToString { "${it.substringAfterLast(':')} for Config API '${it.substringBeforeLast(':')}'" } +
                ", which the app does not acknowledge natively; add to the <application> element of AndroidManifest.xml: " +
                "<meta-data android:name=\"$key\" android:value=\"${needed.joinToString()}\"/>"
        }
        return problems
    }

    /** [problems], turned into a release refusal or a debug warning line. */
    fun judge(native: NativeSecurity?, acknowledged: Any?, release: Boolean): Verdict {
        val problems = problems(native, acknowledged)
        if (problems.isEmpty()) return Verdict(problems, null, null)
        val text = problems.joinToString(" ")
        return if (release) {
            Verdict(problems, "config: the native security file's relaxations and the app's native acknowledgement " +
                "(meta-data ${NativeSecurity.ACCEPT_RELAXATIONS_META_DATA}) do not agree: $text", null)
        } else {
            Verdict(problems, null, "PinVault: a release build of this app would refuse to start: $text")
        }
    }
}

/**
 * The `label` argument of the enrollment methods (enroll, unenroll, isEnrolled,
 * isEnrollmentPending, the verification code, the enrolled CN / not-after, the
 * identity key's security level), 2.14.0. The label decides which stored
 * identity a call reads, enrolls or deletes: before this it went to the library
 * unchecked, so a changed bundle could unenroll another block's identity or
 * name a host identity's entry (`host_<hostname>`).
 *
 * In every build a label is 1-128 printable ASCII and does not start with
 * `host_`; in a release build with a native file it is absent (the default
 * block's) or the effective label of a block the file declares (its
 * `clientCertLabel`, else `default`) — JS cannot change a block's label there
 * ([ConfigParser]), so these are the only labels the app's identities live
 * under. Shared cases: `parity/bridge-file-values.json` (`labelArgument`).
 */
internal object LabelPolicy {

    const val MAX_CHARS = 128
    const val HOST_PREFIX = "host_"

    /**
     * Why [label] cannot name a client identity in any build, or null: 1-128 printable ASCII,
     * not starting with `host_`. The library holds every block to the same rule at init
     * (`ConfigApiBlock.clientCertLabelProblem`, internal to it); [ConfigParser] applies this
     * to a block's `clientCertLabel` as well, so the refusal names the config path.
     */
    fun shapeProblem(label: String): String? = when {
        label.isEmpty() || label.length > MAX_CHARS || label.any { it.code !in 0x20..0x7e } ->
            "must be 1 to $MAX_CHARS printable ASCII characters"
        label.startsWith(HOST_PREFIX) -> "must not start with '$HOST_PREFIX' (host identities are stored under that prefix)"
        else -> null
    }

    /** Throws [BridgeInputException] (the methods' invalid-argument error) when [label] is refused. */
    fun check(label: String?, native: NativeSecurity?, release: Boolean) {
        if (label == null) return
        shapeProblem(label)?.let { throw BridgeInputException("label: $it") }
        if (release && native != null) {
            val labels = native.blocks.values.map { it.clientCertLabel ?: PinVaultConfig.DEFAULT_CERT_LABEL }.distinct()
            if (label !in labels) {
                throw BridgeInputException("label: '$label' is not the client certificate label of a Config API the app's native " +
                    "security file (${native.source}) declares (${labels.joinToString { "'$it'" }}); a release build takes labels only from there")
            }
        }
    }
}
