package com.example.pinvault.server

import com.example.pinvault.server.service.signing.SignedJson
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The server holds a signing-key set to the same structural rule as the
 * libraries ([SignedJson]; review 2026-12-12, F1): the cases are ONE file,
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/strict-signed-json.json`,
 * and the server's [SignedJson] is the Android file with its package changed.
 */
class StrictSignedJsonParityTest {

    @Test
    fun `the server's SignedJson is the Android library's file with its package changed`() {
        val android = File("../pinvault/src/main/kotlin/io/github/umutcansu/pinvault/crypto/SignedJson.kt")
        val server = File("src/main/kotlin/com/example/pinvault/server/service/signing/SignedJson.kt")
        assertTrue(android.isFile && server.isFile, "run from demo-server/")
        fun body(f: File) = f.readLines().dropWhile { !it.startsWith("package ") }.drop(1)
        assertEquals(body(android), body(server), "copy the Android file again (only the package line differs)")
    }

    @Test
    fun `signed JSON is accepted and refused as the shared cases say`() {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/strict-signed-json.json")
        assertTrue(file.isFile, "run from demo-server/ (${file.absolutePath})")
        val cases = Json.parseToJsonElement(file.readText()).jsonObject["cases"]!!.jsonArray
        assertTrue(cases.size >= 50)
        val mismatches = cases.mapNotNull { v ->
            val o = v.jsonObject
            val bytes = when {
                o["base64"] != null -> Base64.getDecoder().decode(o["base64"]!!.jsonPrimitive.content)
                o["padTo"] != null -> {
                    val total = o["padTo"]!!.jsonPrimitive.int
                    val pad = o["padChar"]!!.jsonPrimitive.content
                    val frame = "{\"a\":\"\"}".toByteArray().size
                    ("{\"a\":\"" + pad.repeat((total - frame) / pad.toByteArray().size) + "\"}").toByteArray()
                }
                else -> o["text"]!!.jsonPrimitive.content.toByteArray()
            }
            val problem = SignedJson.problem(bytes)
            val ok = o["ok"]!!.jsonPrimitive.boolean
            if ((problem == null) == ok) null else "${o["name"]!!.jsonPrimitive.content}: expected ${if (ok) "accepted" else "refused"}, got ${problem ?: "accepted"}"
        }
        assertTrue(mismatches.isEmpty(), "differs from strict-signed-json.json:\n" + mismatches.joinToString("\n"))
    }
}
