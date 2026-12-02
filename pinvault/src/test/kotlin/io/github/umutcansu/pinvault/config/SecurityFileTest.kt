package io.github.umutcansu.pinvault.config

import android.content.Context
import android.util.Log
import androidx.test.core.app.ApplicationProvider
import io.github.umutcansu.pinvault.PinVault
import io.github.umutcansu.pinvault.api.PinVaultConnectionListener
import io.github.umutcansu.pinvault.integrity.IntegrityVerdictProvider
import io.github.umutcansu.pinvault.model.EnvironmentGuard
import io.github.umutcansu.pinvault.model.GuardedOperation
import io.github.umutcansu.pinvault.model.HostPin
import io.github.umutcansu.pinvault.model.InitResult
import io.github.umutcansu.pinvault.model.IntegrityTokenProvider
import io.github.umutcansu.pinvault.model.PinVaultConfig
import io.github.umutcansu.pinvault.model.StorageStrategy
import io.github.umutcansu.pinvault.model.UntrustedEnvironmentException
import io.mockk.mockk
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import timber.log.Timber
import java.io.ByteArrayInputStream
import java.io.FileNotFoundException
import java.io.IOException

/**
 * `PinVault.init(context)` / `PinVaultConfig.fromSecurityFile`: reading the
 * asset, what [SecurityFileOptions] may add (and that it cannot reach a trust
 * anchor), the failure without a file, and the one warning a debug build gets
 * when it ships the file but starts in code. The schema itself is held to the
 * shared fixture by [SecurityFileParityTest].
 */
@RunWith(RobolectricTestRunner::class)
@Config(manifest = Config.NONE)
class SecurityFileTest {

    private val context: Context = ApplicationProvider.getApplicationContext()
    private val openAsset = SecurityFile.openAsset
    private val debuggable = PinVault.isDebuggableApp
    private val warnings = mutableListOf<String>()
    private val infos = mutableListOf<String>()
    private val tree = object : Timber.Tree() {
        override fun log(priority: Int, tag: String?, message: String, t: Throwable?) {
            if (priority == Log.WARN) warnings += message
            if (priority == Log.INFO) infos += message
        }
    }

    @Before fun setUp() {
        Timber.plant(tree)
        PinVault.resetSecurityFileWarning()
    }

    @After fun tearDown() {
        Timber.uproot(tree)
        SecurityFile.openAsset = openAsset
        PinVault.isDebuggableApp = debuggable
        PinVault.resetSecurityFileWarning()
    }

    private fun ship(text: String) {
        SecurityFile.openAsset = { ByteArrayInputStream(text.toByteArray(Charsets.UTF_8)) }
    }

    private fun shipBytes(bytes: ByteArray) {
        SecurityFile.openAsset = { ByteArrayInputStream(bytes) }
    }

    private fun shipNothing() {
        SecurityFile.openAsset = { throw FileNotFoundException(SecurityFile.ASSET_NAME) }
    }

    @Test
    fun `without the asset fromSecurityFile throws SecurityFileException`() {
        // The real AssetManager: Robolectric's app ships no such asset.
        val e = runCatching { PinVaultConfig.fromSecurityFile(context) }.exceptionOrNull()
        assertTrue(e.toString(), e is SecurityFileException)
        assertTrue(e!!.message, e.message!!.startsWith("assets/pinvault_security.json: not found"))
    }

    @Test
    fun `an unreadable asset is refused, not taken as absent`() {
        SecurityFile.openAsset = { throw IOException("disk") }
        val e = runCatching { PinVaultConfig.fromSecurityFile(context) }.exceptionOrNull()
        assertTrue(e.toString(), e is SecurityFileException && e.message!!.contains("cannot be read"))
    }

    @Test
    fun `init without the asset fails with SecurityFileException before anything is set up`() = runTest {
        shipNothing()
        PinVault.isDebuggableApp = { true }
        val result = PinVault.init(context)
        assertTrue(result.toString(), result is InitResult.Failed)
        assertTrue((result as InitResult.Failed).exception is SecurityFileException)
        // The file route never warns about the file.
        assertTrue(warnings.toString(), warnings.none { "pinvault_security.json is present" in it })
    }

    @Test
    fun `the callback forms report the file problem too`() {
        ship("""{"configApis": [""")
        var reported: InitResult? = null
        PinVault.init(context) { reported = it }
        assertTrue(reported.toString(), (reported as? InitResult.Failed)?.exception is SecurityFileException)
        reported = null
        PinVault.init(context, SecurityFileOptions.Builder().includeOptional("nope").build()) { reported = it }
        assertTrue(reported.toString(), (reported as? InitResult.Failed)?.exception is SecurityFileException)
    }

    @Test
    fun `a file that is not UTF-8 or larger than 256 KB is refused`() {
        shipBytes(byteArrayOf('{'.code.toByte(), 0xC3.toByte(), 0x28, '}'.code.toByte()))
        val notUtf8 = runCatching { PinVaultConfig.fromSecurityFile(context) }.exceptionOrNull()
        assertTrue(notUtf8.toString(), notUtf8 is SecurityFileException && notUtf8.message!!.contains("not UTF-8"))

        ship(FILE.replace("\"configApis\"", " ".repeat(SecurityFile.MAX_FILE_BYTES) + "\"configApis\""))
        val large = runCatching { PinVaultConfig.fromSecurityFile(context) }.exceptionOrNull()
        assertTrue(large.toString(), large is SecurityFileException && large.message!!.contains("larger than 256 KB"))
    }

    @Test
    fun `a key given twice is refused`() {
        val twice = FILE.replace("\"url\": \"https://config.example.com:8091/\"",
            "\"url\": \"https://config.example.com:8091/\", \"url\": \"https://elsewhere.example.com/\"")
        val e = runCatching { PinVaultConfig.fromSecurityFileText(twice) }.exceptionOrNull()
        assertTrue(e.toString(), e is SecurityFileException && e.message!!.startsWith("configApis[0].url: given twice"))
    }

    @Test
    fun `a leading byte order mark is read past, trailing content is refused`() {
        assertEquals(setOf("default-tls"), PinVaultConfig.fromSecurityFileText("﻿" + FILE).configApis.keys)
        val e = runCatching { PinVaultConfig.fromSecurityFileText("$FILE {}") }.exceptionOrNull()
        assertTrue(e.toString(), e is SecurityFileException && e.message!!.contains("not valid JSON"))
    }

    @Test
    fun `a builder rule is reported at the block's path`() {
        val oneKeyTwoSignatures = FILE.replace("\"serverScope\"", "\"requiredSignatures\": 2, \"serverScope\"")
        val e = runCatching { PinVaultConfig.fromSecurityFileText(oneKeyTwoSignatures) }.exceptionOrNull()
        assertTrue(e.toString(), e is SecurityFileException && e.message!!.startsWith("configApis[0]: "))
        assertTrue(e!!.message, e.message!!.contains("requiredSignatures(2)"))
    }

    private val unsignedFile = FILE.replace("\"serverScope\"", "\"allowUnsigned\": true, \"serverScope\"")
    private val acknowledged = SecurityFileOptions.Builder().acceptFileRelaxationsInRelease("default-tls").build()

    @Test
    fun `a relaxation the file allows is refused in a release build, naming the file and the option`() {
        val config = PinVaultConfig.fromSecurityFileText(unsignedFile)
        val block = config.configApis.getValue("default-tls")
        assertTrue(block.allowUnsigned)
        assertFalse(block.relaxationsInRelease)
        PinVault.isDebuggableApp = { false }
        val refusal = PinVault.releaseRefusal(context, config)!!
        assertEquals(
            "Release build refused: assets/pinvault_security.json allows test relaxations for Config API " +
                "'default-tls': \"allowUnsigned\": true. Remove them from the file for release, or name the block in " +
                "SecurityFileOptions.Builder.acceptFileRelaxationsInRelease(\"default-tls\") in the app's code to keep them deliberately.",
            refusal.message
        )
        val both = PinVaultConfig.fromSecurityFileText(
            FILE.replace("\"serverScope\"", "\"allowUnsigned\": true, \"allowUnpinnedConfigApi\": true, \"serverScope\"")
        )
        assertTrue(PinVault.releaseRefusal(context, both)!!.message!!
            .contains("'default-tls': \"allowUnsigned\": true and \"allowUnpinnedConfigApi\": true."))
        // A debug build takes them.
        PinVault.isDebuggableApp = { true }
        assertNull(PinVault.releaseRefusal(context, config))
    }

    @Test
    fun `init from the file in a release build fails before anything is set up without the acknowledgement`() = runTest {
        ship(unsignedFile)
        PinVault.isDebuggableApp = { false }
        val result = PinVault.init(context)
        assertTrue(result.toString(), result is InitResult.Failed)
        val failed = result as InitResult.Failed
        assertTrue(failed.exception is IllegalStateException)
        assertTrue(failed.reason, failed.reason.startsWith("Release build refused: assets/pinvault_security.json allows test relaxations"))
        assertTrue(failed.reason, failed.reason.contains("acceptFileRelaxationsInRelease(\"default-tls\")"))
    }

    @Test
    fun `acceptFileRelaxationsInRelease keeps the file's relaxations, and only those`() {
        val config = PinVaultConfig.fromSecurityFileText(unsignedFile, options = acknowledged)
        val block = config.configApis.getValue("default-tls")
        assertTrue(block.allowUnsigned && block.relaxationsInRelease)
        PinVault.isDebuggableApp = { false }
        assertNull(PinVault.releaseRefusal(context, config))
        // A block without a relaxation gets nothing from it.
        val plain = PinVaultConfig.fromSecurityFileText(FILE, options = acknowledged).configApis.getValue("default-tls")
        assertFalse(plain.allowUnsigned || plain.allowUnpinnedConfigApi || plain.relaxationsInRelease)
    }

    @Test
    fun `a config built in code keeps the code-mode refusal message`() {
        PinVault.isDebuggableApp = { false }
        val config = PinVaultConfig.Builder()
            .configApi("api", "https://api.example.com/") { bootstrapPins(listOf(HostPin("api.example.com", listOf(PIN_A, PIN_B)))); allowUnsigned() }
            .build()
        val refusal = PinVault.releaseRefusal(context, config)!!
        assertTrue(refusal.message, refusal.message!!.startsWith("Release build refused: Config API 'api': allowUnsigned()"))
    }

    @Test
    fun `bootstrap and static pins are held to the host and pin rules at parse`() {
        fun refusal(text: String) = runCatching { PinVaultConfig.fromSecurityFileText(text) }.exceptionOrNull()
            .also { assertTrue(it.toString(), it is SecurityFileException) }!!.message!!
        assertTrue(
            refusal(FILE.replace("\"hostname\": \"config.example.com\"", "\"hostname\": \"*.com\""))
                .startsWith("configApis[0].bootstrapPins[0].hostname: ")
        )
        assertTrue(
            refusal(FILE.replace("\"hostname\": \"config.example.com\"", "\"hostname\": \"config.example.com:99999\""))
                .startsWith("configApis[0].bootstrapPins[0].hostname: ")
        )
        assertTrue(refusal(FILE.replace(PIN_B, "not-a-pin")).startsWith("configApis[0].bootstrapPins[0].sha256[1]: "))
        // The set as a whole: the same pin twice, the same host twice.
        assertTrue(refusal(FILE.replace(PIN_B, PIN_A)).startsWith("configApis[0].bootstrapPins: "))
        val twice = "{ \"hostname\": \"config.example.com\", \"sha256\": [\"$PIN_A\", \"$PIN_B\"] }"
        assertTrue(refusal(FILE.replace(twice, "$twice, $twice")).startsWith("configApis[0].bootstrapPins: "))
        // A port is the recovery door's entry and stays accepted.
        val withPort = FILE.replace(twice, "$twice, { \"hostname\": \"config.example.com:8093\", \"sha256\": [\"$PIN_A\", \"$PIN_B\"] }")
        assertEquals(2, PinVaultConfig.fromSecurityFileText(withPort).configApis.getValue("default-tls").bootstrapPins.size)

        val static = { pins: String -> "{\"staticPins\": {\"version\": 1, \"pins\": [$pins]}}" }
        assertTrue(refusal(static("{\"hostname\": \"api..example.com\", \"sha256\": [\"$PIN_A\", \"$PIN_B\"]}")).startsWith("staticPins.pins[0].hostname: "))
        assertTrue(refusal(static("{\"hostname\": \"api.example.com\", \"sha256\": [\"$PIN_A\", \"short\"]}")).startsWith("staticPins.pins[0].sha256[1]: "))
        assertTrue(refusal(static("")).startsWith("staticPins: "))
        assertEquals(1, PinVaultConfig.fromSecurityFileText(static("{\"hostname\": \"api.example.com\", \"sha256\": [\"$PIN_A\", \"$PIN_B\"]}"))
            .staticPins!!.pins.size)
    }

    @Test
    fun `iOS-only require values are refused where iOS would refuse them`() {
        fun withRequire(require: String) = FILE.replace(
            "\"require\": { \"requireCaTrust\"", "\"require\": { $require, \"requireCaTrust\""
        )
        fun refusal(require: String) = runCatching { PinVaultConfig.fromSecurityFileText(withRequire(require)) }.exceptionOrNull()
            .also { assertTrue(it.toString(), it is SecurityFileException) }!!.message!!
        fun accepted(require: String) = PinVaultConfig.fromSecurityFileText(withRequire(require))

        assertTrue(refusal("\"userAuthStrength\": \"WHATEVER\"").startsWith("require.userAuthStrength: "))
        assertTrue(refusal("\"userAuthStrength\": \"deviceOwner\"").startsWith("require.userAuthStrength: "))
        accepted("\"userAuthStrength\": \"DEVICE_OWNER\"")
        accepted("\"userAuthStrength\": \"BIOMETRIC_CURRENT_SET\"")

        assertTrue(refusal("\"expectedSignerSha256\": [\"not-hex\"]").startsWith("require.expectedSignerSha256: "))

        assertTrue(refusal("\"expectedBundleIds\": [\"com.example.app\", \"com.example/app\"]").startsWith("require.expectedBundleIds[1]: "))
        assertTrue(refusal("\"expectedBundleIds\": [\"com.exämple.app\"]").startsWith("require.expectedBundleIds[0]: "))
        assertTrue(refusal("\"expectedBundleIds\": [\"  \"]").startsWith("require.expectedBundleIds[0]: "))
        accepted("\"expectedBundleIds\": [\"com.example.app-2\", \"com.example.App\"]")
        // Read as written on both platforms: surrounding spaces are refused, not trimmed.
        assertTrue(refusal("\"expectedBundleIds\": [\" com.example.App \"]").startsWith("require.expectedBundleIds[0]: "))

        assertTrue(refusal("\"expectedTeamIds\": [\"not a team id!\"]").startsWith("require.expectedTeamIds[0]: "))
        assertTrue(refusal("\"expectedTeamIds\": [\"ABCDE1234\"]").startsWith("require.expectedTeamIds[0]: "))
        assertTrue(refusal("\"expectedTeamIds\": [\"ABCDE-1234\"]").startsWith("require.expectedTeamIds[0]: "))
        // Upper-cased, but read as written: surrounding spaces are refused (as on iOS).
        accepted("\"expectedTeamIds\": [\"abcde12345\", \"ABCDE12345\"]")
        assertTrue(refusal("\"expectedTeamIds\": [\" ABCDE12345 \"]").startsWith("require.expectedTeamIds[0]: "))
    }

    @Test
    fun `a unicode escape is exactly four hex digits and surrogates come in pairs`() {
        fun scoped(escape: String) = FILE.replace("\"serverScope\": \"default-tls\"", "\"serverScope\": \"default-$escape\"")
        fun refused(escape: String) {
            val e = runCatching { PinVaultConfig.fromSecurityFileText(scoped(escape)) }.exceptionOrNull()
            assertTrue("$escape: $e", e is SecurityFileException && e.message!!.contains("not valid JSON"))
        }
        listOf("\\u+041", "\\u-041", "\\u 041", "\\u004", "\\u00G1", "\\u０041",
            "\\uDC00", "\\uD800", "\\uD800x", "\\uD800\\u0041", "\\uD800\\uD800", "\\uDBFF\\n").forEach(::refused)
        assertEquals("default-tls",
            PinVaultConfig.fromSecurityFileText(scoped("\\u0074\\u006C\\u0073")).configApis.getValue("default-tls").serverScope)
        // A well-formed pair is valid JSON, but not ASCII: the file holds printable ASCII only (R1).
        val e = runCatching { PinVaultConfig.fromSecurityFileText(scoped("\\uD83D\\ude00")) }.exceptionOrNull()
        assertTrue(e.toString(), e is SecurityFileException && e.message!!.contains("ASCII"))
    }

    @Test
    fun `options land in the config`() {
        ship(FILE)
        val listener = PinVaultConnectionListener { }
        val guard = EnvironmentGuard { true }
        val tokens = IntegrityTokenProvider { null }
        val verdicts = mockk<IntegrityVerdictProvider>()
        val options = SecurityFileOptions.Builder()
            .deviceAlias("Front desk")
            .onConnectionEvent(listener)
            .environmentGuard(guard)
            .integrityTokenProvider(tokens)
            .integrityVerdictProvider(verdicts)
            .maxRetryCount(5)
            .updateIntervalHours(6)
            .updateIntervalMinutes(30)
            .vaultFileStorage("statement", StorageStrategy.ENCRYPTED_FILE)
            .vaultFileAccessToken("statement") { "secret-token" }
            .build()
        val config = PinVaultConfig.fromSecurityFile(context, options)
        assertEquals("Front desk", config.deviceAlias)
        assertSame(listener, config.connectionListener)
        assertSame(guard, config.environmentGuard)
        assertSame(tokens, config.integrityTokenProvider)
        assertSame(verdicts, config.integrityVerdictProvider)
        assertEquals(5, config.maxRetryCount)
        assertEquals(6L, config.updateIntervalHours)
        assertEquals(30L, config.updateIntervalMinutes)
        val file = config.vaultFiles.getValue("statement")
        assertEquals(StorageStrategy.ENCRYPTED_FILE, file.storageStrategy)
        assertEquals("secret-token", file.accessTokenProvider!!.invoke())
    }

    @Test
    fun `without options a TOKEN file asks for no token and the library's defaults apply`() {
        val config = PinVaultConfig.fromSecurityFileText(FILE)
        val file = config.vaultFiles.getValue("statement")
        assertEquals("", file.accessTokenProvider!!.invoke())
        assertEquals(StorageStrategy.ENCRYPTED_PREFS, file.storageStrategy)
        assertNull(config.deviceAlias)
        assertEquals(PinVaultConfig.DEFAULT_MAX_RETRY, config.maxRetryCount)
        assertEquals(PinVaultConfig.DEFAULT_UPDATE_INTERVAL_HOURS, config.updateIntervalHours)
    }

    @Test
    fun `options cannot reach a trust anchor - every anchor is the file's`() {
        val plain = PinVaultConfig.fromSecurityFileText(FILE)
        val everything = SecurityFileOptions.Builder()
            .includeOptional("default-tls")
            .deviceAlias("x").onConnectionEvent { }.environmentGuard { true }
            .integrityTokenProvider { null }.integrityVerdictProvider(mockk())
            .maxRetryCount(1).updateIntervalHours(1).updateIntervalMinutes(15)
            .vaultFileStorage("statement", StorageStrategy.ENCRYPTED_FILE)
            .vaultFileAccessToken("statement") { "t" }
            .build()
        val withOptions = PinVaultConfig.fromSecurityFileText(FILE, options = everything)
        assertEquals(plain.configApis, withOptions.configApis)
        assertEquals(plain.staticPins, withOptions.staticPins)
        assertEquals(plain.caTrustHosts, withOptions.caTrustHosts)
        assertEquals(plain.expectedSignerSha256, withOptions.expectedSignerSha256)
        assertEquals(plain.expiredConfigGraceMs, withOptions.expiredConfigGraceMs)
        assertEquals(plain.vaultFileMaxOfflineAgeMs, withOptions.vaultFileMaxOfflineAgeMs)
        assertEquals(plain.managedTrustRoots, withOptions.managedTrustRoots)
        assertEquals(plain.requireUnlockedDevice, withOptions.requireUnlockedDevice)
        assertEquals(plain.requireHardwareBackedKeys, withOptions.requireHardwareBackedKeys)
        assertEquals(plain.wipeVaultFilesOnRevocation, withOptions.wipeVaultFilesOnRevocation)
        val a = plain.vaultFiles.getValue("statement")
        val b = withOptions.vaultFiles.getValue("statement")
        assertEquals(
            a.copy(storageStrategy = b.storageStrategy, accessTokenProvider = b.accessTokenProvider),
            b
        )
        // The block's anchors are the file's values.
        val block = withOptions.configApis.getValue("default-tls")
        assertEquals("https://config.example.com:8091/", block.configUrl)
        assertEquals(listOf(HostPin("config.example.com", listOf(PIN_A, PIN_B))), block.bootstrapPins)
        assertEquals(listOf(KEY), block.signaturePublicKeys)
        assertEquals("default-tls", block.serverScope)
        assertEquals(listOf("api.example.com"), withOptions.caTrustHosts)
    }

    @Test
    fun `options naming a vault file the file does not declare are refused`() {
        listOf(
            SecurityFileOptions.Builder().vaultFileStorage("other", StorageStrategy.ENCRYPTED_FILE).build(),
            SecurityFileOptions.Builder().vaultFileAccessToken("other") { "t" }.build()
        ).forEach { options ->
            val e = runCatching { PinVaultConfig.fromSecurityFileText(FILE, options = options) }.exceptionOrNull()
            assertTrue(e.toString(), e is SecurityFileException && e.message!!.contains("'other'"))
        }
    }

    @Test
    fun `a vault file on an optional block that is not started is refused`() {
        val optional = FILE.replace("\"serverScope\"", "\"optional\": true, \"serverScope\"")
        val e = runCatching { PinVaultConfig.fromSecurityFileText(optional) }.exceptionOrNull()
        assertTrue(e.toString(), e is SecurityFileException && e.message!!.startsWith("vaultFiles[0].configApi: 'default-tls' is optional"))
        val started = PinVaultConfig.fromSecurityFileText(optional, options = SecurityFileOptions.Builder().includeOptional("default-tls").build())
        assertEquals(setOf("default-tls"), started.configApis.keys)
    }

    @Test
    fun `the code-mode warning fires once per process in a debug build that ships the file`() = runTest {
        ship(FILE)
        PinVault.isDebuggableApp = { true }
        val refused = PinVaultConfig.Builder()
            .configApi("api", "https://api.example.com/") {
                bootstrapPins(listOf(HostPin("api.example.com", listOf(PIN_A, PIN_B))))
                signaturePublicKey(KEY)
            }
            .environmentGuard { it != GuardedOperation.INIT } // init stops before anything is set up
            .build()
        repeat(2) {
            val result = PinVault.init(context, refused)
            assertTrue((result as InitResult.Failed).exception is UntrustedEnvironmentException)
        }
        PinVault.init(context, refused) { }
        assertEquals(warnings.toString(), 1, warnings.count { "assets/pinvault_security.json is present" in it })
        assertTrue(warnings.first { "is present" in it }.contains("PinVault.init(context) starts from it"))
    }

    @Test
    fun `no warning in a release build or without the file`() = runTest {
        val refused = PinVaultConfig.Builder()
            .configApi("api", "https://api.example.com/") {
                bootstrapPins(listOf(HostPin("api.example.com", listOf(PIN_A, PIN_B))))
                signaturePublicKey(KEY)
            }
            .environmentGuard { false }
            .build()
        ship(FILE)
        PinVault.isDebuggableApp = { false }
        PinVault.init(context, refused)
        PinVault.resetSecurityFileWarning()
        shipNothing()
        PinVault.isDebuggableApp = { true }
        PinVault.init(context, refused)
        assertTrue(warnings.toString(), warnings.none { "is present" in it })
    }

    @Test
    fun `the result works for enrollment before init`() = runTest {
        // The config overloads that work before init take it as they take a coded one.
        val config = PinVaultConfig.fromSecurityFileText(FILE)
        assertNotNull(config.defaultConfigApi)
        assertEquals("default-tls", config.defaultConfigApi!!.id)
    }

    // ── R7: a second start reports Ready only for the same file start ──

    private fun fileConfig(text: String = FILE, options: SecurityFileOptions = SecurityFileOptions.DEFAULT) =
        PinVaultConfig.fromSecurityFileText(text, options = options)

    @Test
    fun `a second file start is Ready only when the same file with the same options runs`() {
        val running = fileConfig()
        assertNull(SecurityFile.secondStartRefusal(running, fileConfig()))
        // Options that are not trust decisions do not change the fingerprint.
        assertNull(SecurityFile.secondStartRefusal(running, fileConfig(options = SecurityFileOptions.Builder().deviceAlias("x").build())))

        // Another file (one byte differs).
        val other = SecurityFile.secondStartRefusal(running, fileConfig(FILE.replace("\"expiredConfigGraceSeconds\": 60", "\"expiredConfigGraceSeconds\": 61")))
        assertNotNull(other)
        assertTrue(other!!, other.contains("already runs with another configuration") && other.contains("is not in force"))

        // A running config built in code.
        val coded = PinVaultConfig.Builder()
            .configApi("default-tls", "https://config.example.com:8091/") {
                bootstrapPins(listOf(HostPin("config.example.com", listOf(PIN_A, PIN_B))))
                signaturePublicKey(KEY)
            }.build()
        assertTrue(SecurityFile.secondStartRefusal(coded, fileConfig())!!.contains("configured in code"))
        assertNotNull(SecurityFile.secondStartRefusal(null, fileConfig()))

        // A requested start from code is not judged here (code mode keeps its behaviour).
        assertNull(SecurityFile.secondStartRefusal(running, coded))
    }

    @Test
    fun `the block-selecting options are part of the fingerprint, in any order`() {
        val twoBlocks = FILE.replace(
            "\"serverScope\": \"default-tls\"\n  }]",
            "\"serverScope\": \"default-tls\", \"allowServerGeneratedKey\": true\n  }, { \"id\": \"extra\", " +
                "\"url\": \"https://extra.example.com/\", \"optional\": true, \"allowUnsigned\": true, " +
                "\"bootstrapPins\": [{ \"hostname\": \"extra.example.com\", \"sha256\": [\"$PIN_A\", \"$PIN_B\"] }] }]"
        )
        val plain = fileConfig(twoBlocks)
        val withOptional = fileConfig(twoBlocks, SecurityFileOptions.Builder().includeOptional("extra").build())
        assertEquals(setOf("default-tls", "extra"), withOptional.configApis.keys)
        assertNotNull(SecurityFile.secondStartRefusal(plain, withOptional))
        assertNotNull(SecurityFile.secondStartRefusal(withOptional, plain))

        val ab = fileConfig(twoBlocks, SecurityFileOptions.Builder().acceptFileRelaxationsInRelease("default-tls", "extra").build())
        val ba = fileConfig(twoBlocks, SecurityFileOptions.Builder().acceptFileRelaxationsInRelease("extra").acceptFileRelaxationsInRelease("default-tls").build())
        assertNull(SecurityFile.secondStartRefusal(ab, ba))
        assertNotNull(SecurityFile.secondStartRefusal(plain, ab))
        // includeOptional("x") and acceptFileRelaxationsInRelease("x") are not the same input.
        val asOptional = SecurityFile.fingerprint(ByteArray(0), SecurityFileOptions.Builder().includeOptional("x").build())
        val asAck = SecurityFile.fingerprint(ByteArray(0), SecurityFileOptions.Builder().acceptFileRelaxationsInRelease("x").build())
        assertFalse(asOptional == asAck)
    }

    // ── R9: the file's digest is logged at a file-mode start ──

    @Test
    fun `a file start logs the file's SHA-256 and source once, at info level`() = runTest {
        ship(FILE)
        val expected = java.security.MessageDigest.getInstance("SHA-256").digest(FILE.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        // The guard refuses init, so nothing is set up after the file is read.
        val options = SecurityFileOptions.Builder().environmentGuard { it != GuardedOperation.INIT }.build()
        val result = PinVault.init(context, options)
        assertTrue((result as InitResult.Failed).exception is UntrustedEnvironmentException)
        val lines = infos.filter { "SHA-256" in it }
        assertEquals(infos.toString(), listOf("PinVault: starting from assets/pinvault_security.json, SHA-256 $expected"), lines)
        assertEquals(expected, PinVaultConfig.fromSecurityFile(context).securityFileSha256)
        // Code mode logs no digest.
        assertNull(SecurityFile.digestLine(PinVaultConfig.static(HostPin("api.example.com", listOf(PIN_A, PIN_B)))))
    }

    // ── R5: the acknowledgement names blocks ──

    @Test
    fun `acceptFileRelaxationsInRelease needs at least one block id`() {
        val e = runCatching { SecurityFileOptions.Builder().acceptFileRelaxationsInRelease() }.exceptionOrNull()
        assertTrue(e.toString(), e is IllegalArgumentException)
    }

    @Test
    fun `allowServerGeneratedKey is a release relaxation only in a config from the file`() {
        PinVault.isDebuggableApp = { false }
        val fromFile = fileConfig(FILE.replace("\"serverScope\"", "\"allowServerGeneratedKey\": true, \"serverScope\""))
        val refusal = PinVault.releaseRefusal(context, fromFile)!!.message!!
        assertTrue(refusal, refusal.contains("'default-tls': \"allowServerGeneratedKey\": true"))
        // Code mode is unchanged: the builder's allowServerGeneratedKey() is the code's own decision.
        val coded = PinVaultConfig.Builder()
            .configApi("api", "https://api.example.com/") {
                bootstrapPins(listOf(HostPin("api.example.com", listOf(PIN_A, PIN_B))))
                signaturePublicKey(KEY)
                allowServerGeneratedKey()
            }.build()
        assertNull(PinVault.releaseRefusal(context, coded))
    }

    // ── R2: one URL shape ──

    @Test
    fun `the URL scanner takes https host port path and nothing else`() {
        listOf(
            "https://config.example.com", "https://config.example.com/", "https://10.0.0.12:8091/a/b_c~d-e.f/",
            "https://config.example.com:65535/x"
        ).forEach { assertNull(it, SecurityFile.urlShapeProblem(it)) }
        listOf(
            "http://config.example.com/", "https://*.example.com/", "https://config.example.com:65536/",
            "https://config.example.com:08091/", "https://config.example.com:/", "https://config.example.com/./x",
            "https://config.example.com/a/..", "https://config.example.com/a%2Fb", "https://config.example.com/a\\b",
            "https://u@config.example.com/", "https://config.example.com/\t", "https://[::1]/", "https:///x",
            "https://config.example.com/a?b", "https://config.example.com/a#b"
        ).forEach { assertNotNull(it, SecurityFile.urlShapeProblem(it)) }
        // clientCertHosts without a scheme: host:port, the port required.
        val noPort = runCatching { fileConfig(FILE.replace("\"serverScope\"", "\"clientCertHosts\": [\"api.example.com\"], \"serverScope\"")) }
        assertTrue(noPort.toString(), noPort.exceptionOrNull()?.message?.startsWith("configApis[0].clientCertHosts[0]: ") == true)
    }

    private companion object {
        const val PIN_A = "6js491FVyjNMXgvTpgowb2wKqkcpeypJ9ZG3yenXSto="
        const val PIN_B = "DYlpWroRQVTPdfRJ/IED+iWC/BjHVRH3xU2QaYdaW+Q="
        const val KEY = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE04VXLFV69g8w89xqPOaHxxsyaVspZIAfSL8WRNMYy0wAvVkQmrZJvLHdx3O89Y8jdHNnn92lGy5QtW1//HXZVA=="

        val FILE = """
            {
              "configApis": [{
                "id": "default-tls",
                "url": "https://config.example.com:8091/",
                "bootstrapPins": [{ "hostname": "config.example.com", "sha256": ["$PIN_A", "$PIN_B"] }],
                "signaturePublicKeys": ["$KEY"],
                "serverScope": "default-tls"
              }],
              "require": { "requireCaTrust": ["api.example.com"], "expiredConfigGraceSeconds": 60 },
              "vaultFiles": [{ "key": "statement", "configApi": "default-tls", "endpoint": "api/v1/vault/statement", "accessPolicy": "TOKEN" }]
            }
        """.trimIndent()
    }
}
