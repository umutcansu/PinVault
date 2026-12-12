package com.example.pinvault.server

import com.example.pinvault.server.service.SigningKeySetService
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * Review 2026-12-12, A3: a key set could jump to any version, and versions never
 * go back down — one stray `2147483647` left every device on its old set for
 * good. The server refuses what the devices refuse, from the cases the libraries
 * read too (`Fixtures/parity/config-intake.json`, "keySets").
 */
class KeySetVersionJumpTest {

    @Test
    fun `a set's version is accepted and refused as the shared cases say`() {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/config-intake.json")
        assertTrue(file.isFile, "run from demo-server/")
        val cases = Json.parseToJsonElement(file.readText()).jsonObject["keySets"]!!.jsonArray
        assertTrue(cases.size >= 10)
        val mismatches = cases.mapNotNull { v ->
            val o = v.jsonObject
            val current = o["current"]!!.jsonPrimitive.int
            val version = o["version"]!!.jsonPrimitive.int
            val expected = o["problem"].takeUnless { it == null || it is JsonNull }?.jsonPrimitive?.content
            val problem = SigningKeySetService.keySetVersionProblem(current, version)
            val actual = when {
                problem == null -> null
                version <= current -> "not_newer"
                else -> "jump"
            }
            if (actual == expected) null else "${o["name"]!!.jsonPrimitive.content}: expected $expected, got $actual ($problem)"
        }
        assertTrue(mismatches.isEmpty(), "differs from config-intake.json keySets:\n" + mismatches.joinToString("\n"))
    }
}
