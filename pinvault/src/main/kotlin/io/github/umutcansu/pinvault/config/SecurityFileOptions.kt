package io.github.umutcansu.pinvault.config

import io.github.umutcansu.pinvault.api.PinVaultConnectionListener
import io.github.umutcansu.pinvault.integrity.IntegrityVerdictProvider
import io.github.umutcansu.pinvault.model.EnvironmentGuard
import io.github.umutcansu.pinvault.model.IntegrityTokenProvider
import io.github.umutcansu.pinvault.model.StorageStrategy

/**
 * What the app's code adds when PinVault starts from the security file
 * (`PinVault.init(context, options)`, `PinVaultConfig.fromSecurityFile(context, options)`).
 *
 * Only settings that are not trust anchors, or that a JSON file cannot hold
 * (objects of the app's own): which optional Config APIs to start, the
 * device's alias, callbacks and providers, retry and update timing, how a
 * vault file is stored and where its access token comes from, and which
 * blocks a release build may start with the relaxations the file declares
 * for them ([Builder.acceptFileRelaxationsInRelease]). Pins, signing and recovery
 * keys, URLs, hosts, server scopes, the test relaxations themselves and the
 * `require` protections come from the file alone; there is no method here
 * that could add or change them. An app that needs to set those in code starts with
 * `PinVault.init(context, config)` instead, which never reads the file.
 *
 * ```kotlin
 * val options = SecurityFileOptions.Builder()
 *     .includeOptional("default-mtls")
 *     .deviceAlias("Front desk tablet")
 *     .vaultFileAccessToken("statement") { tokenStore.get("statement") ?: "" }
 *     .build()
 * PinVault.init(applicationContext, options)
 * ```
 */
class SecurityFileOptions private constructor(
    internal val includeOptional: Set<String>,
    internal val deviceAlias: String?,
    internal val connectionListener: PinVaultConnectionListener?,
    internal val environmentGuard: EnvironmentGuard?,
    internal val integrityTokenProvider: IntegrityTokenProvider?,
    internal val integrityVerdictProvider: IntegrityVerdictProvider?,
    internal val maxRetryCount: Int?,
    internal val updateIntervalHours: Long?,
    internal val updateIntervalMinutes: Long?,
    internal val vaultFileStorage: Map<String, StorageStrategy>,
    internal val vaultFileAccessTokens: Map<String, () -> String>,
    internal val acceptFileRelaxationsInRelease: Set<String>
) {

    class Builder {
        private val includeOptional = LinkedHashSet<String>()
        private var deviceAlias: String? = null
        private var connectionListener: PinVaultConnectionListener? = null
        private var environmentGuard: EnvironmentGuard? = null
        private var integrityTokenProvider: IntegrityTokenProvider? = null
        private var integrityVerdictProvider: IntegrityVerdictProvider? = null
        private var maxRetryCount: Int? = null
        private var updateIntervalHours: Long? = null
        private var updateIntervalMinutes: Long? = null
        private val vaultFileStorage = LinkedHashMap<String, StorageStrategy>()
        private val vaultFileAccessTokens = LinkedHashMap<String, () -> String>()
        private val acceptFileRelaxationsInRelease = LinkedHashSet<String>()

        /**
         * Also start these Config APIs, which the file marks `"optional": true`
         * (an mTLS block the app uses only once the device is enrolled, say).
         * Without it an optional block is not started. Each id must be a
         * Config API the file declares ([SecurityFileException] otherwise);
         * naming one that is not optional changes nothing, it starts anyway.
         * Where the file says `require.managedTrustRoots: true` every block
         * starts, optional or not: a block left out would leave its hosts to
         * the managed roots instead of their pins.
         */
        fun includeOptional(vararg ids: String) = apply { includeOptional += ids }

        /** Human-readable device name for server-side tracking ([io.github.umutcansu.pinvault.model.PinVaultConfig.Builder.deviceAlias]). */
        fun deviceAlias(alias: String) = apply { this.deviceAlias = alias }

        /** Connection and config-update events ([io.github.umutcansu.pinvault.model.PinVaultConfig.Builder.onConnectionEvent]). */
        fun onConnectionEvent(listener: PinVaultConnectionListener) = apply { this.connectionListener = listener }

        /**
         * The app's verdict on the device before every guarded operation
         * ([io.github.umutcansu.pinvault.model.PinVaultConfig.Builder.environmentGuard]).
         * It can only refuse operations, never relax a rule.
         */
        fun environmentGuard(guard: EnvironmentGuard) = apply { this.environmentGuard = guard }

        /** An integrity token sent with every enrollment request ([io.github.umutcansu.pinvault.model.PinVaultConfig.Builder.integrityTokenProvider]); the server judges it. */
        fun integrityTokenProvider(provider: IntegrityTokenProvider) = apply { this.integrityTokenProvider = provider }

        /** A second opinion forwarded in attestation reports ([io.github.umutcansu.pinvault.model.PinVaultConfig.Builder.integrityVerdictProvider]); the server judges it. */
        fun integrityVerdictProvider(provider: IntegrityVerdictProvider) = apply { this.integrityVerdictProvider = provider }

        /** Fetch attempts at init when the Config API cannot be reached, 1 to 10 (default 3). */
        fun maxRetryCount(count: Int) = apply {
            require(count in 1..10) { "maxRetryCount must be between 1 and 10" }
            this.maxRetryCount = count
        }

        /** How often the periodic update runs, in hours: 1 to 720 (default 12). */
        fun updateIntervalHours(hours: Long) = apply {
            require(hours in 1..MAX_INTERVAL_HOURS) { "updateIntervalHours must be between 1 and $MAX_INTERVAL_HOURS" }
            this.updateIntervalHours = hours
        }

        /** How often the periodic update runs, in minutes: 15 (WorkManager's least) to 43200. Takes precedence over hours. */
        fun updateIntervalMinutes(minutes: Long) = apply {
            require(minutes in 15..MAX_INTERVAL_HOURS * 60) { "updateIntervalMinutes must be between 15 and ${MAX_INTERVAL_HOURS * 60}" }
            this.updateIntervalMinutes = minutes
        }

        /**
         * Where the stored copy of vault file [key] is kept
         * ([io.github.umutcansu.pinvault.model.VaultFileConfig.Builder.storage]):
         * encrypted preferences (the default) or an encrypted file for large
         * content. Both are encrypted with Android Keystore keys; the choice
         * changes nothing about whose signature or which server the file
         * comes from. [key] must be a vault file the file declares.
         */
        fun vaultFileStorage(key: String, strategy: StorageStrategy) = apply { vaultFileStorage[key] = strategy }

        /**
         * The access token of vault file [key], asked on every fetch
         * ([io.github.umutcansu.pinvault.model.VaultFileConfig.Builder.accessToken]):
         * a per-device secret the app received at run time, which a file
         * shipped in the APK cannot hold. Used by files whose `accessPolicy` is
         * `TOKEN` or `TOKEN_MTLS`; without it such a file is fetched without a
         * token (a blank answer means the same), which the server refuses until
         * the app has one. [key] must be a vault file the file declares.
         */
        fun vaultFileAccessToken(key: String, provider: () -> String) = apply { vaultFileAccessTokens[key] = provider }

        /**
         * Keep the relaxations the file declares for the Config APIs
         * [configApiIds] in a release build: the code-side acknowledgement,
         * per block, the same as `allowRelaxationsInRelease()` on a block in
         * code mode.
         *
         * A file may say `"allowUnsigned": true` (configs are not verified),
         * `"allowUnpinnedConfigApi": true` (the Config API is reached without
         * bootstrap pins) or `"allowServerGeneratedKey": true` (the server may
         * make the device's client key) for a block. Those are for tests and
         * demos: a development file shipped by mistake in a release build
         * would start unverified, unpinned or with a key someone else saw,
         * without anyone deciding so. A release build (the app is not
         * debuggable) therefore refuses such a file at start
         * ([io.github.umutcansu.pinvault.model.InitResult.Failed]) unless the
         * app's code names every block that has one. Debug builds take the
         * relaxations without it.
         *
         * Named per block, not one switch for the whole file: an
         * acknowledgement given for a demo block must not cover a relaxation
         * that later appears on the production block. It relaxes nothing by
         * itself: a named block whose file entry has no relaxation is not
         * affected, and a relaxation the file does not declare cannot be added
         * from code. Each id must be a Config API the file declares
         * ([SecurityFileException] otherwise).
         */
        fun acceptFileRelaxationsInRelease(vararg configApiIds: String) = apply {
            require(configApiIds.isNotEmpty()) { "acceptFileRelaxationsInRelease: name at least one Config API id" }
            this.acceptFileRelaxationsInRelease += configApiIds
        }

        fun build() = SecurityFileOptions(
            includeOptional = includeOptional.toSet(),
            deviceAlias = deviceAlias,
            connectionListener = connectionListener,
            environmentGuard = environmentGuard,
            integrityTokenProvider = integrityTokenProvider,
            integrityVerdictProvider = integrityVerdictProvider,
            maxRetryCount = maxRetryCount,
            updateIntervalHours = updateIntervalHours,
            updateIntervalMinutes = updateIntervalMinutes,
            vaultFileStorage = vaultFileStorage.toMap(),
            vaultFileAccessTokens = vaultFileAccessTokens.toMap(),
            acceptFileRelaxationsInRelease = acceptFileRelaxationsInRelease.toSet()
        )
    }

    companion object {
        private const val MAX_INTERVAL_HOURS = 24L * 30

        /** No optional Config API started, nothing added: the file as it is. */
        @JvmField
        val DEFAULT: SecurityFileOptions = Builder().build()
    }
}
