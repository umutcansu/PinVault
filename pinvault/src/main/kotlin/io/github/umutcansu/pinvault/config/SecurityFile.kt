package io.github.umutcansu.pinvault.config

import android.content.Context
import io.github.umutcansu.pinvault.internal.Fields
import io.github.umutcansu.pinvault.internal.StrictJson
import io.github.umutcansu.pinvault.internal.StrictJsonException
import io.github.umutcansu.pinvault.model.CertificateConfig
import io.github.umutcansu.pinvault.model.ConfigApiBlock
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.InvalidPinFormatException
import io.github.umutcansu.pinvault.model.PinVaultConfig
import io.github.umutcansu.pinvault.model.UserAuth
import io.github.umutcansu.pinvault.model.VaultFileAccessPolicy
import io.github.umutcansu.pinvault.model.VaultFileEncryption
import io.github.umutcansu.pinvault.ssl.PinConfigValidator
import java.io.ByteArrayOutputStream
import java.io.FileNotFoundException
import java.io.IOException
import java.io.InputStream
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.util.concurrent.TimeUnit

/**
 * The app's security file → [PinVaultConfig], for `PinVault.init(context)`.
 *
 * The file is the one the React Native / Flutter bridges read as their native
 * security file (`pinvault-react-native` README "Native security file"): one
 * file that native apps and bridges alike can ship.
 * The schema and its limits are the bridges' (`NativeSecurity.parse`); the
 * mapping is the one a bridge release build applies to an app that sends
 * exactly what the file declares. Every value goes through the library's own
 * builders, so every builder rule still applies. Shared with the iOS library
 * through `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/security-file.json`.
 *
 * ```json
 * {
 *   "configApis": [{ "id": "default-tls", "url": "https://config.example.com/",
 *                    "bootstrapPins": [{ "hostname": "config.example.com", "sha256": ["…", "…"] }],
 *                    "signaturePublicKeys": ["…"], "serverScope": "default-tls" }],
 *   "staticPins": { "pins": [ … ], "version": 1 },
 *   "require": { "requireHardwareBackedKeys": true, "expiredConfigGraceSeconds": 0 },
 *   "vaultFiles": [{ "key": "statement", "configApi": "default-tls", "endpoint": "api/v1/vault/statement",
 *                    "accessPolicy": "TOKEN" }]
 * }
 * ```
 *
 * - `configApis[]`, in file order (the first is the default block): `url`
 *   (https, required — nothing else names where the block talks to),
 *   `bootstrapPins` (unless `allowUnpinnedConfigApi`), `signaturePublicKeys`
 *   (unless `allowUnsigned`). Bootstrap pins are held to the library's host
 *   and pin rules ([PinConfigValidator]) here, as fetched configs are. URLs
 *   have one shape, `https://host[:port][/path]` ([urlShapeProblem]). A
 *   relaxation the file allows (`allowUnsigned`, `allowUnpinnedConfigApi`,
 *   `allowServerGeneratedKey`) is a test relaxation: a release build refuses
 *   it at start ([releaseRefusal]) unless the app's code names the block in
 *   [SecurityFileOptions.Builder.acceptFileRelaxationsInRelease] — the
 *   acknowledgement code mode gives per block. A block marked
 *   `"optional": true` starts only when [SecurityFileOptions] includes it, or
 *   when `require.managedTrustRoots` is on.
 * - `staticPins` → offline pins, held to [PinConfigValidator.validate] at
 *   parse. Not together with `configApis`: with static pins the library
 *   starts offline and the blocks would never be used.
 * - `require` → the config's protections; React Native and iOS keys are read
 *   for their shape only, and refused when the platform that uses them would
 *   refuse them (`userAuthStrength`, `expectedBundleIds`, `expectedTeamIds`).
 * - `vaultFiles[]` → vault files; the Config API named (or the library's
 *   default id) must be one this file starts.
 * - Unknown keys anywhere, a key given twice, wrong types, out-of-range
 *   values and any text that is not printable ASCII ([StrictJson]) are refused.
 */
internal object SecurityFile {

    const val ASSET_NAME = "pinvault_security.json"
    const val SOURCE = "assets/$ASSET_NAME"
    const val MAX_FILE_BYTES = 256 * 1024

    // The bridges' limits (ConfigParser / NativeSecurity).
    private const val MAX_CONFIG_APIS = 16
    private const val MAX_VAULT_FILES = 64
    private const val MAX_PINS = 256
    private const val MAX_PINS_PER_HOST = 16
    private const val KEY_LENGTH = 4096
    /** The longest `expiredConfigGraceSeconds`: an expired pin set must not live on for months. */
    private const val MAX_GRACE_S = 7L * 24 * 3600
    private const val MAX_OFFLINE_AGE_S = 10L * 365 * 24 * 3600

    /**
     * Opens the app's asset. Tests swap it (Robolectric has no app assets to ship).
     *
     * Assets are merged at build time: when the app ships no
     * `pinvault_security.json`, one from an AAR dependency is packaged
     * instead, and the library cannot tell the two apart. That is why a
     * file-mode start logs the file's SHA-256 ([digestLine]): a build
     * pipeline can pin the digest of the file it meant to ship and check the
     * one the APK carries.
     */
    @androidx.annotation.VisibleForTesting
    internal var openAsset: (Context) -> InputStream = { it.assets.open(ASSET_NAME) }

    /** True when the app ships the file. Cheap: opens and closes the asset. */
    fun exists(context: Context): Boolean = try {
        openAsset(context).close()
        true
    } catch (_: IOException) {
        false
    }

    /** The file's text; [SecurityFileException] when it is missing, unreadable, too large or not UTF-8. */
    fun read(context: Context): String {
        val bytes = try {
            openAsset(context).use { readBounded(it) }
        } catch (e: FileNotFoundException) {
            throw SecurityFileException(
                "$SOURCE: not found. Ship pinvault_security.json (the bridges' native security file format) in src/main/assets/, " +
                    "or configure PinVault in code with PinVault.init(context, config)", e
            )
        } catch (e: SecurityFileException) {
            throw e
        } catch (e: IOException) {
            throw SecurityFileException("$SOURCE: cannot be read (${e.javaClass.simpleName})", e)
        }
        return decodeUtf8(bytes) ?: throw SecurityFileException("$SOURCE: not UTF-8")
    }

    /** [bytes] as strict UTF-8 (no replacement characters), or null when they are not UTF-8. */
    private fun decodeUtf8(bytes: ByteArray): String? = try {
        Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (_: CharacterCodingException) {
        null
    }

    /**
     * Why a bridge must refuse [bytes] as its native security file, or null
     * (`BridgeSecurityFile.fileProblem`): this reader in its partial mode
     * ([build] with `partial`), so the bridges are held to the same rules as
     * the library — strict JSON, ASCII, unknown keys, types and ranges, URL
     * shapes, host lists, `ios.resolve`, pins, duplicates, enum values,
     * endpoints, static pins with Config APIs — about every field the file
     * HAS. What a file must CONTAIN (a block's url, bootstrap pins and
     * signing keys, "neither configApis nor staticPins", a vault entry's
     * endpoint, the block a vault entry names) and the probe build of each
     * block stay the bridge's: there JS / Dart may still supply part of a
     * block, and only the bridge knows which blocks start. The message
     * carries the JSON path but no source: the bridge names its file.
     */
    internal fun bridgeProblem(bytes: ByteArray): String? {
        if (bytes.size > MAX_FILE_BYTES) return "larger than ${MAX_FILE_BYTES / 1024} KB"
        val text = decodeUtf8(bytes) ?: return "not UTF-8"
        return try {
            build(text, SecurityFileOptions.Builder().build(), partial = true)
            null
        } catch (e: StrictJsonException) {
            e.message
        } catch (e: IllegalArgumentException) {
            // A model constructor's rule (HostPin, …) that no path caught.
            e.message ?: e.javaClass.simpleName
        }
    }

    /** SHA-256 of [bytes], lower-case hex: the digest a file-mode start logs ([digestLine]). */
    internal fun sha256Hex(bytes: ByteArray): String = hex(sha256(bytes))

    private fun readBounded(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val n = input.read(buffer)
            if (n < 0) return out.toByteArray()
            out.write(buffer, 0, n)
            if (out.size() > MAX_FILE_BYTES) throw SecurityFileException("$SOURCE: larger than ${MAX_FILE_BYTES / 1024} KB")
        }
    }

    /** [text] (the file from [source]) → the config; [SecurityFileException] when it cannot be used. */
    fun parse(text: String, source: String, options: SecurityFileOptions): PinVaultConfig = try {
        val bytes = text.toByteArray(Charsets.UTF_8)
        build(text, options)!!.also {
            it.securityFileSource = source
            it.securityFileSha256 = hex(sha256(bytes))
            it.securityFileFingerprint = fingerprint(bytes, options)
        }
    } catch (e: StrictJsonException) {
        throw SecurityFileException(if (e.path.isEmpty()) "$source: ${e.detail}" else "${e.path}: ${e.detail} ($source)")
    }

    /**
     * What decides which configuration a file-mode start runs: the file's
     * bytes and the options that select blocks or keep relaxations
     * (`includeOptional`, `acceptFileRelaxationsInRelease`, each sorted).
     * Length-prefixed, so no two inputs share one encoding. Callbacks and
     * timing options are left out: they are not trust decisions.
     */
    internal fun fingerprint(fileBytes: ByteArray, options: SecurityFileOptions): String {
        val out = ByteArrayOutputStream()
        val data = java.io.DataOutputStream(out)
        data.writeInt(fileBytes.size)
        data.write(fileBytes)
        listOf(options.includeOptional, options.acceptFileRelaxationsInRelease).forEach { ids ->
            val sorted = ids.sorted()
            data.writeInt(sorted.size)
            sorted.forEach { id ->
                val b = id.toByteArray(Charsets.UTF_8)
                data.writeInt(b.size)
                data.write(b)
            }
        }
        data.flush()
        return hex(sha256(out.toByteArray()))
    }

    /** The one info line a file-mode start logs: which file, by digest, so a build pipeline can pin it. */
    internal fun digestLine(config: PinVaultConfig): String? {
        val source = config.securityFileSource ?: return null
        return "PinVault: starting from $source, SHA-256 ${config.securityFileSha256}"
    }

    /**
     * A file-mode start ([requested]) while PinVault already runs ([running]):
     * null when it may report Ready, else why not. Ready only when the
     * running configuration came from the security file with the same
     * [fingerprint]: anything else (a coded config, another file, other
     * block-selecting options) keeps running, and reporting Ready would tell
     * the app that the file is in force when it is not. A coded [requested]
     * (no fingerprint) is not judged here: code mode keeps its behaviour.
     */
    internal fun secondStartRefusal(running: PinVaultConfig?, requested: PinVaultConfig): String? {
        val wanted = requested.securityFileFingerprint ?: return null
        if (running?.securityFileFingerprint == wanted) return null
        return "PinVault already runs with another configuration " +
            "(${if (running?.securityFileSource != null) "another security file or other options" else "configured in code"}); " +
            "${requested.securityFileSource ?: SOURCE} is not in force. Start PinVault once per process"
    }

    /**
     * The release rule for [config] in a build that is not debuggable: the
     * refusal, or null. `allowUnsigned` / `allowUnpinnedConfigApi` are test
     * relaxations unless the block also has `allowRelaxationsInRelease()`. A
     * config from the security file adds `allowServerGeneratedKey` (the
     * server makes, and so sees, the device's client key) and gets the
     * acknowledgement only for the blocks the code names in
     * [SecurityFileOptions.Builder.acceptFileRelaxationsInRelease]; its
     * refusal names the file, each block and each relaxation by its file key.
     * Code mode is unchanged. A pure function: `PinVault.releaseRefusal`
     * decides whether the build is a release one.
     */
    internal fun releaseRefusal(config: PinVaultConfig): IllegalStateException? {
        val source = config.securityFileSource
        if (source == null) {
            val relaxed = config.configApis.values.filter { (it.allowUnsigned || it.allowUnpinnedConfigApi) && !it.relaxationsInRelease }
            if (relaxed.isEmpty()) return null
            val what = relaxed.joinToString("; ") { block ->
                "'${block.id}': " + listOfNotNull(
                    "allowUnsigned()".takeIf { block.allowUnsigned },
                    "allowUnpinnedConfigApi()".takeIf { block.allowUnpinnedConfigApi }
                ).joinToString(" and ")
            }
            return IllegalStateException(
                "Release build refused: Config API $what — test relaxations. Remove them for release, " +
                    "or call allowRelaxationsInRelease() on the block to keep them deliberately."
            )
        }
        val relaxed = config.configApis.values.filter {
            (it.allowUnsigned || it.allowUnpinnedConfigApi || it.allowServerGeneratedKey) && !it.relaxationsInRelease
        }
        if (relaxed.isEmpty()) return null
        val what = relaxed.joinToString("; ") { block ->
            "'${block.id}': " + listOfNotNull(
                "\"allowUnsigned\": true".takeIf { block.allowUnsigned },
                "\"allowUnpinnedConfigApi\": true".takeIf { block.allowUnpinnedConfigApi },
                "\"allowServerGeneratedKey\": true".takeIf { block.allowServerGeneratedKey }
            ).joinToString(" and ")
        }
        val ids = relaxed.joinToString(", ") { "\"${it.id}\"" }
        return IllegalStateException(
            "Release build refused: $source allows test relaxations for Config API $what. Remove them " +
                "from the file for release, or name the block in SecurityFileOptions.Builder.acceptFileRelaxationsInRelease($ids) " +
                "in the app's code to keep them deliberately."
        )
    }

    private fun sha256(bytes: ByteArray): ByteArray = java.security.MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(java.util.Locale.ROOT, it) }

    /** A builder rule broken at [path] is reported there. */
    private inline fun <T> at(path: String, block: () -> T): T = try {
        block()
    } catch (e: StrictJsonException) {
        throw e
    } catch (e: IllegalArgumentException) {
        throw StrictJsonException(path, e.message ?: e.javaClass.simpleName)
    }

    private class Block(
        val id: String,
        val path: String,
        /** Empty only in the partial mode, which builds nothing. */
        val url: String,
        val optional: Boolean,
        val setUp: ConfigApiBlock.Builder.() -> Unit
    )

    private class Require(
        val requireUnlockedDevice: Boolean,
        val allowFallback: Boolean,
        val requireHardwareBackedKeys: Boolean,
        val managedTrustRoots: Boolean,
        val wipeVaultFilesOnRevocation: Boolean,
        val requireCaTrust: List<String>?,
        val expectedSignerSha256: List<String>?,
        val expiredConfigGraceSeconds: Long?,
        val vaultFileMaxOfflineAgeSeconds: Long?
    )

    private class VaultFile(
        val key: String,
        val path: String,
        val endpoint: String,
        val configApi: String?,
        val signaturePublicKey: String?,
        val encryption: VaultFileEncryption?,
        val userAuth: UserAuth?,
        val accessPolicy: VaultFileAccessPolicy?,
        val maxOfflineAgeSeconds: Long?,
        val wipeWhenStale: Boolean
    )

    /**
     * The file → the config. With [partial] ([bridgeProblem]) every field
     * that is present is judged, the rules about what the file must contain
     * and the probe build are skipped, and nothing is built (null).
     */
    private fun build(text: String, options: SecurityFileOptions, partial: Boolean = false): PinVaultConfig? {
        val root = StrictJson.parseObject(text, maxChars = MAX_FILE_BYTES)
        val blocks = LinkedHashMap<String, Block>()
        root.objList("configApis", MAX_CONFIG_APIS)?.forEach { b ->
            val block = block(b, options, partial)
            if (block.id in blocks) throw StrictJsonException(StrictJson.child(b.path, "id"), "'${block.id}' is declared twice")
            blocks[block.id] = block
        }
        // iOS only (where a pinned host's connection goes): not used here, but
        // refused where iOS would refuse it — one file, one verdict.
        root.obj("ios")?.let { ios ->
            ios.stringMap("resolve", 64, 255, 255)?.forEach { (name, address) ->
                val at = StrictJson.child(StrictJson.child(ios.path, "resolve"), name)
                hostProblem(name, wildcard = false)?.let { throw StrictJsonException(at, "the key is not a host name: $it") }
                if (address.isEmpty() || address.any { it == '/' || it == '*' || it == ' ' || it == '\t' || it == '\n' || it == '\r' }) {
                    throw StrictJsonException(at, "'${address.take(64)}' is not an address (non-empty, no '/', '*' or whitespace)")
                }
            }
            ios.finish()
        }
        val staticPins = root.obj("staticPins")?.let(::staticPins)
        val require = root.obj("require")?.let(::require)
        val vaultFiles = LinkedHashMap<String, VaultFile>()
        root.objList("vaultFiles", MAX_VAULT_FILES)?.forEach { f ->
            val file = vaultFile(f, partial)
            if (file.key in vaultFiles) throw StrictJsonException(StrictJson.child(f.path, "key"), "'${file.key}' is declared twice")
            vaultFiles[file.key] = file
        }
        root.finish()
        if (!partial && blocks.isEmpty() && staticPins == null) {
            throw StrictJsonException("", "declares neither configApis nor staticPins")
        }
        if (blocks.isNotEmpty() && staticPins != null) {
            throw StrictJsonException(
                "staticPins",
                "cannot be used together with configApis: with static pins PinVault starts offline and the Config APIs " +
                    "would never be used (keep one of the two)"
            )
        }
        if (partial) return null

        options.includeOptional.firstOrNull { it !in blocks }?.let { id ->
            throw StrictJsonException(
                "SecurityFileOptions.includeOptional",
                "'$id' is not a Config API the file declares (declared: ${blocks.keys.joinToString { "'$it'" }})"
            )
        }
        options.acceptFileRelaxationsInRelease.firstOrNull { it !in blocks }?.let { id ->
            throw StrictJsonException(
                "SecurityFileOptions.acceptFileRelaxationsInRelease",
                "'$id' is not a Config API the file declares (declared: ${blocks.keys.joinToString { "'$it'" }})"
            )
        }
        (options.vaultFileStorage.keys + options.vaultFileAccessTokens.keys).firstOrNull { it !in vaultFiles }?.let { key ->
            val option = if (key in options.vaultFileStorage) "vaultFileStorage" else "vaultFileAccessToken"
            throw StrictJsonException("SecurityFileOptions.$option", "'$key' is not a vault file the file declares")
        }

        val builder = PinVaultConfig.Builder()
        // With managed trust roots a block left out would leave its hosts to the roots
        // instead of their pins: every block starts then (the bridges' rule).
        val everyBlock = require?.managedTrustRoots == true
        val started = blocks.values.filter { !it.optional || everyBlock || it.id in options.includeOptional }
        started.forEach { block -> at(block.path) { builder.configApi(block.id, block.url, block.setUp) } }
        val startedIds = started.map { it.id }.toSet()

        vaultFiles.values.forEach { file ->
            val configApiPath = StrictJson.child(file.path, "configApi")
            val apiId = file.configApi ?: ConfigApiBlock.DEFAULT_ID
            if (apiId !in startedIds) {
                throw StrictJsonException(configApiPath, when {
                    file.configApi == null -> "not given, and the library's default '${ConfigApiBlock.DEFAULT_ID}' is not a Config API this file starts"
                    apiId in blocks -> "'$apiId' is optional and not started (SecurityFileOptions.includeOptional)"
                    else -> "'$apiId' is not a Config API the file declares"
                })
            }
            at(file.path) {
                builder.vaultFile(file.key) {
                    endpoint(file.endpoint)
                    configApi(apiId)
                    file.signaturePublicKey?.let { signaturePublicKey(it) }
                    file.accessPolicy?.let { accessPolicy(it) }
                    val token = options.vaultFileAccessTokens[file.key]
                    if (token != null) {
                        accessToken(token)
                    } else if (file.accessPolicy == VaultFileAccessPolicy.TOKEN || file.accessPolicy == VaultFileAccessPolicy.TOKEN_MTLS) {
                        // No token yet: a blank answer drops the header (VaultFileRouter).
                        accessToken { "" }
                    }
                    file.encryption?.let { encryption(it) }
                    file.userAuth?.let { userAuth(it) }
                    file.maxOfflineAgeSeconds?.let { maxOfflineAge(it, TimeUnit.SECONDS) }
                    if (file.wipeWhenStale) wipeWhenStale()
                    options.vaultFileStorage[file.key]?.let { storage(it) }
                }
            }
        }

        staticPins?.let { builder.staticPins(it) }
        require?.let { r ->
            if (r.requireUnlockedDevice) builder.requireUnlockedDevice(r.allowFallback)
            if (r.requireHardwareBackedKeys) builder.requireHardwareBackedKeys()
            if (r.managedTrustRoots) builder.managedTrustRoots()
            if (r.wipeVaultFilesOnRevocation) builder.wipeVaultFilesOnRevocation()
            r.requireCaTrust?.let { at("require.requireCaTrust") { builder.requireCaTrust(*it.toTypedArray()) } }
            r.expectedSignerSha256?.let { at("require.expectedSignerSha256") { builder.expectedSignerSha256(it) } }
            r.expiredConfigGraceSeconds?.let { builder.expiredConfigGrace(it, TimeUnit.SECONDS) }
            r.vaultFileMaxOfflineAgeSeconds?.let { builder.vaultFileMaxOfflineAge(it, TimeUnit.SECONDS) }
        }

        // What the app's code adds: nothing here is a trust anchor.
        options.deviceAlias?.let { builder.deviceAlias(it) }
        options.connectionListener?.let { builder.onConnectionEvent(it) }
        options.environmentGuard?.let { builder.environmentGuard(it) }
        options.integrityTokenProvider?.let { builder.integrityTokenProvider(it) }
        options.integrityVerdictProvider?.let { builder.integrityVerdictProvider(it) }
        options.maxRetryCount?.let { builder.maxRetryCount(it) }
        options.updateIntervalHours?.let { builder.updateIntervalHours(it) }
        options.updateIntervalMinutes?.let { builder.updateIntervalMinutes(it) }

        return at("") { builder.build() }
    }

    private fun block(b: Fields, options: SecurityFileOptions, partial: Boolean = false): Block {
        val id = b.requireString("id", 128)
        val url = httpsUrl(b, "url")
        val pins = b.objList("bootstrapPins", MAX_PINS)?.map(::hostPin)
        if (!pins.isNullOrEmpty()) pinSet(StrictJson.child(b.path, "bootstrapPins"), CertificateConfig(pins = pins))
        val keys = b.stringList("signaturePublicKeys", 16, KEY_LENGTH, multiline = true)
        val signatureCount = b.int("requiredSignatures", 1, 16)
        val recoveryKeys = b.stringList("recoveryPublicKeys", 16, KEY_LENGTH, multiline = true)
        val recoveryCount = b.int("requiredRecoverySignatures", 1, 16)
        val scope = b.string("serverScope", 128)
        val caPins = b.stringList("clientCaPins", 16, 128)
        val fileAllowsUnsigned = b.bool("allowUnsigned") == true
        val fileAllowsUnpinned = b.bool("allowUnpinnedConfigApi") == true
        val fileAllowsServerKey = b.bool("allowServerGeneratedKey") == true
        val attestationOn = b.bool("attestation") == true
        val tokenHostList = b.stringList("tokenHosts", 64, 255)
        val proofOn = b.bool("proofOfPossession") == true
        val certHosts = b.stringList("clientCertHosts", 64, 2048)?.also { list ->
            val listPath = StrictJson.child(b.path, "clientCertHosts")
            notEmpty(listPath, list)
            list.forEachIndexed { i, entry ->
                val problem = if ("://" in entry) urlShapeProblem(entry) else hostPortProblem(entry)
                problem?.let { throw StrictJsonException("$listPath[$i]", "must be https://host[:port][/path] or host:port: $it") }
            }
        }
        val enrollment = httpsUrl(b, "enrollmentUrl")
        val renewal = httpsUrl(b, "renewalUrl")
        val health = relEndpoint(b, "healthEndpoint", 512)
        val configPath = pathEndpoint(b, "configEndpoint")
        val enrollmentPath = pathEndpoint(b, "enrollmentEndpoint")
        val clientCertPath = pathEndpoint(b, "clientCertEndpoint")
        val vaultReportPath = pathEndpoint(b, "vaultReportEndpoint")
        val label = certLabel(b, "clientCertLabel")
        // The library's own cap (ConfigApiBlock's default): a file cannot ask the device to accept longer-lived certificates.
        val lifetime = b.int("maxClientCertLifetimeDays", 1, 825)
        val pinsFor = b.stringList("wantPinsFor", 256, 255)?.also { hostList(StrictJson.child(b.path, "wantPinsFor"), it) }
        val optional = b.bool("optional") == true
        b.finish()
        // A bridge's JS / Dart may still give the rest of the block: requiredness and the probe build are its.
        if (partial) return Block(id, b.path, url.orEmpty(), optional) {}

        // The trust anchors: with no code around the file, nothing else can give them.
        if (url == null) throw StrictJsonException(StrictJson.child(b.path, "url"), "required (where Config API '$id' is)")
        if (pins.isNullOrEmpty() && !fileAllowsUnpinned) {
            throw StrictJsonException(StrictJson.child(b.path, "bootstrapPins"), "required for Config API '$id' (or allowUnpinnedConfigApi)")
        }
        if (keys.isNullOrEmpty() && !fileAllowsUnsigned) {
            throw StrictJsonException(StrictJson.child(b.path, "signaturePublicKeys"), "required for Config API '$id' (or allowUnsigned)")
        }

        val setUp: ConfigApiBlock.Builder.() -> Unit = {
            pins?.let { bootstrapPins(it) }
            health?.let { healthEndpoint(it) }
            configPath?.let { configEndpoint(it) }
            enrollmentPath?.let { enrollmentEndpoint(it) }
            clientCertPath?.let { clientCertEndpoint(it) }
            vaultReportPath?.let { vaultReportEndpoint(it) }
            label?.let { clientCertLabel(it) }
            keys?.let { signaturePublicKeys(it) }
            signatureCount?.let { requiredSignatures(it) }
            recoveryKeys?.let { recoveryPublicKeys(it) }
            recoveryCount?.let { requiredRecoverySignatures(it) }
            scope?.let { serverScope(it) }
            if (fileAllowsUnsigned) allowUnsigned()
            if (fileAllowsUnpinned) allowUnpinnedConfigApi()
            // Kept in a release build only when the app's code names this block,
            // as code mode needs allowRelaxationsInRelease() per block: a
            // development file shipped by mistake must not start unverified,
            // unpinned or with a server-made key (releaseRefusal).
            if ((fileAllowsUnsigned || fileAllowsUnpinned || fileAllowsServerKey) && id in options.acceptFileRelaxationsInRelease) {
                allowRelaxationsInRelease()
            }
            if (fileAllowsServerKey) allowServerGeneratedKey()
            caPins?.let { clientCaPins(it) }
            lifetime?.let { maxClientCertLifetimeDays(it) }
            certHosts?.let { clientCertHosts(it) }
            pinsFor?.let { wantPinsFor(*it.toTypedArray()) }
            renewal?.let { renewalUrl(it) }
            enrollment?.let { enrollmentUrl(it) }
            if (attestationOn) attestation()
            tokenHostList?.let { tokenHosts(it) }
            if (proofOn) proofOfPossession()
        }
        // Every block is checked, started or not: a broken file is refused whole.
        at(b.path) {
            ConfigApiBlock.Builder(id, url).apply(setUp).build().configurationError()?.let { throw IllegalArgumentException(it) }
        }
        return Block(id, b.path, url, optional, setUp)
    }

    private fun require(r: Fields): Require {
        val value = Require(
            requireUnlockedDevice = r.bool("requireUnlockedDevice") == true,
            // Only means something with requireUnlockedDevice (PinVaultConfig.Builder.requireUnlockedDevice).
            allowFallback = r.bool("requireUnlockedDeviceAllowFallback") == true,
            requireHardwareBackedKeys = r.bool("requireHardwareBackedKeys") == true,
            managedTrustRoots = r.bool("managedTrustRoots") == true,
            wipeVaultFilesOnRevocation = r.bool("wipeVaultFilesOnRevocation") == true,
            requireCaTrust = r.stringList("requireCaTrust", 64, 255)?.also { hostList(StrictJson.child(r.path, "requireCaTrust"), it) },
            // The builder's digest rule, here so the bridges' partial reading holds it too.
            expectedSignerSha256 = r.stringList("expectedSignerSha256", 16, 128)?.also {
                at(StrictJson.child(r.path, "expectedSignerSha256")) { PinVaultConfig.Builder().expectedSignerSha256(it) }
            },
            expiredConfigGraceSeconds = r.long("expiredConfigGraceSeconds", 0, MAX_GRACE_S),
            vaultFileMaxOfflineAgeSeconds = r.long("vaultFileMaxOfflineAgeSeconds", 1, MAX_OFFLINE_AGE_S)
        )
        // React Native's own networking: the bridge's. Read for the shape.
        r.bool("requirePinnedReactNativeNetworking")
        r.bool("allowUnpinnedReactNativeNetworking")
        // iOS only (screen-lock strength, bundle and team ids): not used here, but
        // refused where iOS would refuse them — one file, one verdict.
        r.string("userAuthStrength", 32)?.let { strength ->
            if (strength !in USER_AUTH_STRENGTHS) {
                throw StrictJsonException(
                    StrictJson.child(r.path, "userAuthStrength"),
                    "'${strength.take(32)}' is not one of ${USER_AUTH_STRENGTHS.joinToString()}"
                )
            }
        }
        r.stringList("expectedBundleIds", 16, 255)?.forEachIndexed { i, id ->
            // Same rule as the iOS library's file reader: as written (no trimming), letters, digits, '.' and '-'.
            val value = id
            if (value.isEmpty() || !value.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it == '.' || it == '-' }) {
                throw StrictJsonException(
                    "${StrictJson.child(r.path, "expectedBundleIds")}[$i]",
                    "'${id.take(64)}' is not a bundle identifier (letters, digits, '.' and '-')"
                )
            }
        }
        r.stringList("expectedTeamIds", 16, 32)?.forEachIndexed { i, id ->
            // Same rule as the iOS library's file reader: as written (no trimming), 10 ASCII letters and digits.
            val value = id.uppercase(java.util.Locale.ROOT)
            if (value.length != 10 || !value.all { it in 'A'..'Z' || it in '0'..'9' }) {
                throw StrictJsonException(
                    "${StrictJson.child(r.path, "expectedTeamIds")}[$i]",
                    "'${id.take(32)}' is not an Apple team id (10 letters and digits)"
                )
            }
        }
        r.finish()
        return value
    }

    private fun vaultFile(f: Fields, partial: Boolean = false): VaultFile {
        val key = f.requireString("key", 128)
        // The builder's key rule, here so the bridges' partial reading holds it too.
        if (!io.github.umutcansu.pinvault.model.isValidKey(key)) {
            throw StrictJsonException(StrictJson.child(f.path, "key"), "must match [A-Za-z0-9._-]{1,64} and not be only dots")
        }
        val file = VaultFile(
            key = key,
            path = f.path,
            // A bridge's JS / Dart may give the endpoint: requiredness is the bridge's in the partial mode.
            endpoint = relEndpoint(f, "endpoint", 512)
                ?: if (partial) "" else throw StrictJsonException(StrictJson.child(f.path, "endpoint"), "required"),
            configApi = f.string("configApi", 128),
            signaturePublicKey = f.string("signaturePublicKey", KEY_LENGTH, multiline = true),
            encryption = f.enum("encryption", VaultFileEncryption.values()),
            userAuth = f.enum("userAuth", UserAuth.values()),
            accessPolicy = f.enum("accessPolicy", VaultFileAccessPolicy.values()),
            maxOfflineAgeSeconds = f.long("maxOfflineAgeSeconds", 1, MAX_OFFLINE_AGE_S),
            wipeWhenStale = f.bool("wipeWhenStale") == true
        )
        f.finish()
        // The builder's pairing rule, here so the bridges' partial reading holds it too
        // (iOS checks it through its probe): the entry that asks for the user-auth
        // envelope names the screen-lock policy itself.
        if (file.encryption == VaultFileEncryption.USER_AUTH && (file.userAuth == null || file.userAuth == UserAuth.NONE)) {
            throw StrictJsonException(StrictJson.child(f.path, "encryption"), "USER_AUTH needs userAuth REQUIRED or IF_SCREEN_LOCK in the same entry")
        }
        return file
    }

    private fun hostPin(p: Fields): HostPin {
        val hostname = p.requireString("hostname", 255)
        val pins = p.stringList("sha256", MAX_PINS_PER_HOST, 128)
            ?: throw StrictJsonException(StrictJson.child(p.path, "sha256"), "required")
        val version = p.int("version", 0, Int.MAX_VALUE) ?: 0
        val forceUpdate = p.bool("forceUpdate") ?: false
        val mtls = p.bool("mtls") ?: false
        val clientCertVersion = p.int("clientCertVersion", 0, Int.MAX_VALUE)
        p.finish()
        // The rules a fetched config's entries are held to (PinConfigValidator), with the path.
        PinConfigValidator.hostPatternError(hostname)?.let { throw StrictJsonException(StrictJson.child(p.path, "hostname"), it) }
        pins.forEachIndexed { i, hash ->
            PinConfigValidator.pinError(hash)?.let {
                throw StrictJsonException("${StrictJson.child(p.path, "sha256")}[$i]", "is not a pin (Base64 of a SHA-256, 44 characters): $it")
            }
        }
        return at(p.path) { HostPin(hostname, pins, version, forceUpdate, mtls, clientCertVersion) }
    }

    /** [set] held to the rules of a fetched config as a whole (no host twice, two different pins per host), reported at [path]. */
    private fun pinSet(path: String, set: CertificateConfig) {
        try {
            PinConfigValidator.validate(set)
        } catch (e: InvalidPinFormatException) {
            throw StrictJsonException(path, e.message ?: "not a valid pin set")
        }
    }

    private fun staticPins(s: Fields): CertificateConfig {
        val pins = s.objList("pins", MAX_PINS)?.map(::hostPin)
            ?: throw StrictJsonException(StrictJson.child(s.path, "pins"), "required")
        val version = s.int("version", 0, Int.MAX_VALUE) ?: 0
        val forceUpdate = s.bool("forceUpdate") ?: false
        s.finish()
        return CertificateConfig(version = version, pins = pins, forceUpdate = forceUpdate).also { pinSet(s.path, it) }
    }

    private fun httpsUrl(f: Fields, key: String): String? = f.string(key, 2048)?.also {
        if (!it.startsWith("https://")) throw StrictJsonException(StrictJson.child(f.path, key), "must be an https:// URL")
        urlShapeProblem(it)?.let { problem ->
            throw StrictJsonException(StrictJson.child(f.path, key), "must be https://host[:port][/path]: $problem")
        }
    }

    /**
     * Null when [url] is exactly `https://host[:port][/path]`, else what is
     * wrong. Read by this scanner over the ASCII text, never by a URL parser:
     * OkHttp and Foundation read `https://a\@b/` or user info as two
     * different hosts, so the file's verdict must not depend on either.
     * Host: the pin host rules without a wildcard; port: decimal 1..65535
     * (no leading zero, as the host rules write one);
     * path: `/` then `A-Z a-z 0-9 . _ ~ - /`, no `.` or `..` segment. No user
     * info, query, fragment, backslash, whitespace or percent escape.
     */
    internal fun urlShapeProblem(url: String): String? {
        if (!url.startsWith("https://")) return "not an https:// URL"
        val rest = url.substring("https://".length)
        val slash = rest.indexOf('/')
        val authority = if (slash >= 0) rest.substring(0, slash) else rest
        val path = if (slash >= 0) rest.substring(slash) else ""
        if (authority.any { it == '@' }) return "user info ('@') is not allowed"
        hostPortProblem(authority, portRequired = false)?.let { return it }
        if (path.isEmpty()) return null
        val bad = path.firstOrNull { !(it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it in "._~-/") }
        if (bad != null) return "the path holds '${if (bad.code in 0x21..0x7e) bad.toString() else "U+%04X".format(java.util.Locale.ROOT, bad.code)}' (only A-Z a-z 0-9 . _ ~ - /; no query, fragment, backslash, whitespace or percent escape)"
        val segments = path.split('/')
        if (segments.any { it == "." || it == ".." }) return "the path has a '.' or '..' segment"
        // "/a//b": some URL parsers keep the empty segment, some fold it away.
        if (segments.subList(1, segments.size - 1).any { it.isEmpty() }) return "the path has an empty segment ('//')"
        return null
    }

    /** Null when [value] is `host[:port]` (port required unless [portRequired] is false) under the pin host rules without a wildcard. */
    private fun hostPortProblem(value: String, portRequired: Boolean = true): String? {
        val colon = value.indexOf(':')
        val host = if (colon >= 0) value.substring(0, colon) else value
        if (colon >= 0) {
            val port = value.substring(colon + 1)
            // As the pin host rules write a port: no sign, no leading zero.
            if (port.isEmpty() || port.length > 5 || port[0] == '0' || !port.all { it in '0'..'9' } || port.toInt() > 65535) {
                return "the port must be decimal 1..65535, without a leading zero"
            }
        } else if (portRequired) {
            return "the port is required"
        }
        return hostProblem(host, wildcard = false)
    }

    /** Null when [host] (a pattern, `:port` allowed) passes the pin host rules; a wildcard only where [wildcard] allows it. */
    private fun hostProblem(host: String, wildcard: Boolean): String? {
        if (!wildcard && host.contains('*')) return "'${host.take(64)}' is a wildcard, which is not allowed here"
        return PinConfigValidator.hostPatternError(host)
    }

    /** Every entry of [list] (at [path]) passes the pin host rules, wildcards and `:port` included; the list is not empty. */
    private fun hostList(path: String, list: List<String>) {
        notEmpty(path, list)
        list.forEachIndexed { i, host ->
            hostProblem(host, wildcard = true)?.let { throw StrictJsonException("$path[$i]", it) }
        }
    }

    /** An empty list would read as "not set" — usually the wider behaviour — so it is refused: leave the key out instead. */
    private fun notEmpty(path: String, list: List<String>) {
        if (list.isEmpty()) throw StrictJsonException(path, "must not be empty (leave the key out instead)")
    }

    /**
     * An endpoint path, resolved against the block's URL (the bridges'
     * `ConfigParser.relEndpoint`): an absolute value — a scheme, `//`, a root,
     * a backslash, surrounding whitespace — would retarget the request past
     * the pinned host, and a `..` segment (plain or `%2e`) would climb out of
     * the path the file declares. Null when absent.
     */
    private fun relEndpoint(f: Fields, key: String, max: Int): String? {
        val v = f.string(key, max) ?: return null
        if (v != v.trim() || v.contains('\\') || v.contains("://") || v.startsWith("/") || SCHEME_PREFIX.containsMatchIn(v)) {
            throw StrictJsonException(StrictJson.child(f.path, key), "must be a relative path, not an absolute URL")
        }
        if (hasParentSegment(v)) {
            throw StrictJsonException(StrictJson.child(f.path, key), "must not contain a '..' path segment")
        }
        return v
    }

    /**
     * `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`,
     * `vaultReportEndpoint` (2.14.0): a path under the block's URL. Stricter
     * than [relEndpoint] on purpose — these keys are new, so nothing written
     * before breaks: only `A-Z a-z 0-9 . _ ~ - /`, because `?`, `#` and `%`
     * resolve differently on Android and iOS and one file must mean one
     * request; not empty, no root, no `.` / `..` / empty segment (a single
     * trailing `/` is fine, except on `clientCertEndpoint`:
     * [clientCertEndpointProblem]). A bridge release build takes these from
     * the file alone, so a changed bundle cannot move where the token is posted.
     */
    private fun pathEndpoint(f: Fields, key: String): String? {
        val v = f.string(key, 512) ?: return null
        val problem = if (key == "clientCertEndpoint") clientCertEndpointProblem(v) else endpointPathProblem(v)
        problem?.let { throw StrictJsonException(StrictJson.child(f.path, key), it) }
        return v
    }

    /**
     * [endpointPathProblem], and no trailing `/`: the library appends `/renew`
     * and `/<host>/download` to `clientCertEndpoint`, so `certs/` would ask for
     * `certs//renew` — a backend that does not answer that path turns renewal
     * into "unsupported" and the certificate quietly runs out.
     */
    internal fun clientCertEndpointProblem(path: String): String? =
        endpointPathProblem(path) ?: if (path.endsWith("/")) {
            "must not end with '/' (the library appends '/renew' and '/<host>/download' to it)"
        } else {
            null
        }

    /** Null when [path] is a relative endpoint path by [pathEndpoint]'s rule, else what is wrong. */
    internal fun endpointPathProblem(path: String): String? {
        if (path.isEmpty()) return "must not be empty (leave the key out for the library's default)"
        if (path.startsWith("/")) return "must be a path relative to the block's url (no leading '/')"
        val bad = path.firstOrNull { !(it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it in "._~-/") }
        if (bad != null) {
            return "holds '${if (bad.code in 0x21..0x7e) bad.toString() else "U+%04X".format(java.util.Locale.ROOT, bad.code)}' " +
                "(only A-Z a-z 0-9 . _ ~ - /; no scheme, query, fragment, whitespace or percent escape)"
        }
        val segments = path.removeSuffix("/").split('/')
        if (segments.any { it.isEmpty() }) return "has an empty segment ('//')"
        if (segments.any { it == "." || it == ".." }) return "has a '.' or '..' segment"
        return null
    }

    /**
     * `clientCertLabel` (2.14.0): which stored identity the block presents
     * (key alias, enrollment state). 1–128 characters (printable ASCII is the
     * parser's rule) and never `host_…`, the prefix host identities are
     * stored under: a label must not name a host identity's entry. Two blocks
     * may share a label (one enrollment serves both).
     */
    private fun certLabel(f: Fields, key: String): String? {
        val v = f.string(key, 512) ?: return null
        labelProblem(v)?.let { throw StrictJsonException(StrictJson.child(f.path, key), it) }
        return v
    }

    /**
     * Null when [label] is a client certificate label, else what is wrong: the
     * block's own rule ([ConfigApiBlock.clientCertLabelProblem]), which every
     * builder and constructor-made block is held to at init as well.
     */
    internal fun labelProblem(label: String): String? = ConfigApiBlock.clientCertLabelProblem(label)

    const val MAX_LABEL_CHARS = ConfigApiBlock.MAX_CLIENT_CERT_LABEL_CHARS
    const val HOST_LABEL_PREFIX = ConfigApiBlock.HOST_IDENTITY_LABEL_PREFIX

    /** iOS `UserAuthStrength` raw values (`pinvault-ios/Sources/PinVault/Model/UserAuth.swift`). */
    private val USER_AUTH_STRENGTHS = listOf("DEVICE_OWNER", "BIOMETRIC_CURRENT_SET")

    /** `scheme:` at the start of a value: an absolute URL however its slashes are written. */
    private val SCHEME_PREFIX = Regex("^[A-Za-z][A-Za-z0-9+.-]*:")

    private fun hasParentSegment(endpoint: String): Boolean =
        endpoint.substringBefore('?').substringBefore('#').split('/')
            .any { it.replace("%2e", ".", ignoreCase = true) == ".." }
}
