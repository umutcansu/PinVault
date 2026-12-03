package io.github.umutcansu.pinvault.flutter

import io.github.umutcansu.pinvault.internal.BridgeSecurityFile
import io.github.umutcansu.pinvault.model.EnvironmentGuard
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

/**
 * Review 2026-12-02 (bridges): the library judges the native file and the Dart
 * text first, Dart strings are ASCII unless free text, blocks follow the file's
 * order, and a fixed value is the file's own string.
 */
class ReviewFixesTest {

    private val key = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEktplZyI6Mtuhuih3wbgVRAWKarJhn8pm3YaUa4QxaBHfwEbuSrXOpoMG6PjwYcwjpfmArLr1fk1Rsn9H6lh6EQ=="
    private val pinA = "x4qg2Ca8dUOIfMYEGlR50p4ygjFpJb7emumz/ppRMSI="
    private val pinB = "609TJ66QBh0UWFLa4K85gbE/n8A3FGbboV5YlwWP3G8="
    private val tokens = VaultTokenStore()
    private val noGuard: (Long) -> EnvironmentGuard = { EnvironmentGuard { true } }
    private val source = "assets/pinvault_security.json"

    private fun block(id: String, port: Int) =
        """{"id":"$id","url":"https://h.example:$port/","bootstrapPins":[{"hostname":"h.example","sha256":["$pinA","$pinB"]}],"signaturePublicKeys":["$key"]}"""

    private val twoBlocks = """{"configApis":[${block("a", 8091)},${block("b", 8092)}],"vaultFiles":[{"key":"statement","configApi":"a","endpoint":"api/v1/vault/statement"}]}"""

    private fun parse(js: String, native: NativeSecurity? = NativeSecurity.parse(twoBlocks, source), release: Boolean = true) =
        ConfigParser.parse(js, tokens, noGuard, null, native, release, noFileAllowed = native == null)

    private fun refused(fragment: String, call: () -> Unit) {
        try {
            call()
            fail("accepted")
        } catch (e: IllegalArgumentException) {
            assertTrue("'${e.message}' lacks '$fragment'", e.message!!.contains(fragment))
        }
    }

    // ── B-1: the native file is judged by the library first ─────────────────

    @Test fun `the library's reader refuses the native file before the bridge reads it`() {
        listOf(
            """{"configApis":[{"id":"a","url":"https://good\\@evil/"}]}""" to "configApis[0].url",
            """{"configApis":[{"id":"ä"}]}""" to "ASCII",
            """{"configApis":[{"id":"a"}],"staticPins":{"pins":[{"hostname":"h.example","sha256":["$pinA","$pinB"]}]}}""" to "staticPins",
            """{"require":{"requireCaTrust":[]},"configApis":[{"id":"a"}]}""" to "require.requireCaTrust",
            """{"ios":{"resolve":{"h.example":""}},"configApis":[{"id":"a"}]}""" to "ios.resolve",
            """{"configApis":[{"id":"a","bootstrapPins":[{"hostname":"h_x.example","sha256":["$pinA","$pinB"]}]}]}""" to "bootstrapPins",
        ).forEach { (text, part) ->
            refused(part) { NativeSecurity.parse(text, source) }
            refused(source) { NativeSecurity.parse(text, source) }
        }
    }

    @Test fun `a native file that is not UTF-8 is refused, not repaired`() {
        val bytes = """{"configApis":[{"id":"a""".toByteArray() + byteArrayOf(0xC3.toByte()) + """"}]}""".toByteArray()
        refused("not UTF-8") { NativeSecurity.parse(bytes, source) }
    }

    @Test fun `one byte order mark in front of the native file is accepted, as by the library`() {
        val n = NativeSecurity.parse("﻿" + twoBlocks, source)
        assertEquals(listOf("a", "b"), n.blocks.keys.toList())
    }

    // ── B-2: Dart text is strict JSON on the device too ────────────────────────

    /**
     * These tests run on the Maven `org.json`, devices on Android's lenient one
     * (the last of two equal keys wins, comments, single quotes). The verdict
     * comes from the library's parser before any `org.json` sees the text: the
     * message is the library's ("given twice"), not `org.json`'s.
     */
    @Test fun `a key given twice is refused before org-json sees the text`() {
        refused("configApis[0].url: given twice") {
            parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/","url":"https://evil.example/"}]}""")
        }
    }

    @Test fun `comments, trailing commas and trailing content in Dart input are refused`() {
        listOf(
            """{"configApis":[{"id":"a","url":"https://h.example:8091/"}] /* c */}""",
            """{"configApis":[{"id":"a","url":"https://h.example:8091/"},]}""",
            """{"configApis":[{"id":"a","url":"https://h.example:8091/"}]} {}""",
            """{'configApis':[]}""",
        ).forEach { js -> refused("not valid JSON") { parse(js) } }
        refused("not valid JSON") { ConfigParser.unlockPrompt("""{"title":"x",}""") }
        refused("given twice") { PinnedFetch.parse("""{"url":"https://h.example/","url":"https://evil.example/"}""") }
    }

    // ── B-3: Dart strings are ASCII unless they are free text ──────────────────

    @Test fun `a Dart signing key or id spelled with U+212A is refused`() {
        val kelvin = key.replaceFirst('k', 'K')
        refused("printable ASCII") { parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/","signaturePublicKey":"$kelvin"}]}""") }
        refused("printable ASCII") { parse("""{"configApis":[{"id":"K","url":"https://h.example:8091/"}]}""", native = null, release = false) }
        refused("printable ASCII") { parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/","tokenHosts":["K.example"]}]}""") }
        refused("printable ASCII") { parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/","configEndpoint":"x/́../y"}]}""") }
        refused("printable ASCII") {
            parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/"},{"id":"b","url":"https://h.example:8092/"}],
                "vaultFiles":[{"key":"statement","encryption":"PLAINK"}]}""")
        }
    }

    @Test fun `free text keeps any character`() {
        val p = parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/"},{"id":"b","url":"https://h.example:8092/"}],"deviceAlias":"Ayşe'nin telefonu"}""")
        assertEquals("Ayşe'nin telefonu", p.config.deviceAlias)
        assertEquals("Kilidi aç", ConfigParser.unlockPrompt("""{"title":"Kilidi aç","subtitle":"Ü","description":"İ","negativeButtonText":"Vazgeç"}""").first.title)
        // A request body is free text; the URL and header values are not.
        assertEquals("çay", String(PinnedFetch.parse("""{"url":"https://h.example/ara","method":"POST","body":"çay"}""").body!!, Charsets.UTF_8))
        refused("request.url: must be printable ASCII") { PinnedFetch.parse("""{"url":"https://h.example/ara?q=çay"}""") }
        refused("printable ASCII") { PinnedFetch.parse("""{"url":"https://h.example/","headers":{"X-A":"ç"}}""") }
        refused("printable ASCII") {
            parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/","clientCertLabel":"kimlik-ç"},{"id":"b","url":"https://h.example:8092/"}]}""")
        }
        // Multi-line fields take LF and CR, not TAB.
        refused("control characters") { parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/","signaturePublicKey":"\t$key"},{"id":"b","url":"https://h.example:8092/"}]}""") }
        // Control characters stay refused in free text too.
        refused("control characters") { parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/"},{"id":"b","url":"https://h.example:8092/"}],"deviceAlias":"a\u0007b"}""") }
    }

    // ── B-4: blocks are registered in the file's order ───────────────────────

    @Test fun `Dart sending the blocks as B, A registers them as the file's A, B`() {
        val p = parse("""{"configApis":[{"id":"b","url":"https://h.example:8092/"},{"id":"a","url":"https://h.example:8091/"}],
            "vaultFiles":[{"key":"statement"}]}""")
        assertEquals(listOf("a", "b"), p.config.configApis.keys.toList())
        assertEquals("a", p.config.defaultConfigApi!!.id)
        // Debug builds follow the same order.
        val debug = parse("""{"configApis":[{"id":"b","url":"https://h.example:8092/"},{"id":"a","url":"https://h.example:8091/"}]}""", release = false)
        assertEquals(listOf("a", "b"), debug.config.configApis.keys.toList())
        // Without a native file the order is Dart's.
        val noFile = parse("""{"configApis":[{"id":"b","url":"https://h.example:8092/","allowUnsigned":true,"allowUnpinnedConfigApi":true},
            {"id":"a","url":"https://h.example:8091/","allowUnsigned":true,"allowUnpinnedConfigApi":true}]}""", native = null, release = false)
        assertEquals(listOf("b", "a"), noFile.config.configApis.keys.toList())
    }

    // ── B-5: a fixed value is the file's own value ───────────────────────────

    @Test fun `an equal Dart signing key yields the file's string`() {
        val native = NativeSecurity.parse(twoBlocks, source)
        val fileKey = native.blocks.getValue("a").signaturePublicKeys!!.single()
        val written = "\n$key\n" // equal after trimming, written differently
        val p = parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/","signaturePublicKey":"${written.replace("\n", "\\n")}"},
            {"id":"b","url":"https://h.example:8092/","signaturePublicKeys":["$key"]}],"vaultFiles":[{"key":"statement"}]}""", native)
        assertEquals(listOf(fileKey), p.config.configApis.getValue("a").signaturePublicKeys)
        // The builder normalises key text into new strings, so identity is checked where the policy decides.
        val js = SecurityFields(null, written, null, null, null, null, null, null, false, false, false)
        val out = SecurityPolicy.apply("config.configApis[0]", "a", js, native, release = true)
        assertEquals(null, out.oneKey)
        assertSame(fileKey, out.keys!!.single())
    }

    @Test fun `the block id and the vault key handed to the library are the file's strings`() {
        val native = NativeSecurity.parse(twoBlocks, source)
        val p = parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/"},{"id":"b","url":"https://h.example:8092/"}],"vaultFiles":[{"key":"statement"}]}""", native)
        assertSame(native.blocks.keys.first(), p.config.configApis.keys.first())
        assertSame(native.blocks.keys.first(), p.config.configApis.values.first().id)
        assertSame(native.vaultFiles!!.keys.single(), p.config.vaultFiles.keys.single())
    }

    @Test fun `host lists are compared with ASCII case folding only`() {
        val native = NativeSecurity.parse("""{"configApis":[${block("a", 8091).dropLast(1)},"tokenHosts":["api.example.com"]}]}""", source)
        // Upper case ASCII is the same host; the result is the file's list.
        val p = parse("""{"configApis":[{"id":"a","url":"https://h.example:8091/","tokenHosts":["API.example.com"]}]}""", native)
        assertSame(native.blocks.getValue("a").tokenHosts!!.single(), p.config.configApis.getValue("a").tokenHosts.single())
        assertEquals("api.example.com", NativeSecurity.asciiLower("API.example.com"))
        assertEquals("K", NativeSecurity.asciiLower("K"))
        assertEquals(" k ", NativeSecurity.asciiTrim("\n k  "))
    }

    // ── B-8: React Native's networking keys are read for the shape ──────────

    @Test fun `a file with React Native's networking keys is accepted, as by every other reader`() {
        val text = """{"require":{"requirePinnedReactNativeNetworking":true,"allowUnpinnedReactNativeNetworking":false},"configApis":[${block("a", 8091)}]}"""
        assertEquals(listOf("a"), NativeSecurity.parse(text, source).blocks.keys.toList())
        refused("requirePinnedReactNativeNetworking") {
            NativeSecurity.parse("""{"require":{"requirePinnedReactNativeNetworking":"yes"},"configApis":[${block("a", 8091)}]}""", source)
        }
    }

    // ── B-7: the start log names the file by digest ──────────────────────────

    @Test fun `the start log line carries the source and the SHA-256 of the file's bytes`() {
        val n = NativeSecurity.parse(twoBlocks, source)
        assertEquals(BridgeSecurityFile.fileDigest(twoBlocks.toByteArray()), n.sha256)
        assertEquals("PinVault: native security file $source, SHA-256 ${n.sha256}, acknowledged relaxations: none", n.startLogLine())
    }
}
