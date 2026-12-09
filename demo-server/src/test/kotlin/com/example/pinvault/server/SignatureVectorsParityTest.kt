package com.example.pinvault.server

import com.example.pinvault.server.service.signing.SigningKeys
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertTrue

/**
 * The server's signature check against the vectors the Android and iOS
 * libraries are held to
 * (`pinvault-ios/Tests/PinVaultTests/Fixtures/parity/signature-vectors.json`):
 * a signature the server calls valid and a device refuses is a config that
 * takes pin updates away from that device.
 */
class SignatureVectorsParityTest {

    private val vectors by lazy {
        val file = File("../pinvault-ios/Tests/PinVaultTests/Fixtures/parity/signature-vectors.json")
        assertTrue(file.isFile, "run from the demo-server directory (${file.absolutePath})")
        Json.parseToJsonElement(file.readText(Charsets.UTF_8)).jsonObject
    }

    private val message by lazy { vectors["message"]!!.jsonPrimitive.content.toByteArray(Charsets.UTF_8) }
    private val keys by lazy { vectors["keys"]!!.jsonArray.map { it.jsonObject } }

    private fun JsonObject.text(name: String) = this[name]!!.jsonPrimitive.content

    private fun accepted(spki: String) = runCatching { SigningKeys.decodePublicKey(spki) }.isSuccess

    private fun verifies(spki: String, signature: String): Boolean = runCatching {
        SigningKeys.verify(SigningKeys.decodePublicKey(spki), message, Base64.getDecoder().decode(signature))
    }.getOrDefault(false)

    @Test
    fun `a key is a signing key exactly when the shared vectors say so`() {
        assertTrue(keys.size >= 10)
        val mismatches = keys.mapNotNull { k ->
            val expected = k["signingKey"]!!.jsonPrimitive.boolean
            val actual = accepted(k.text("spki"))
            if (actual == expected) null else "${k.text("id")}: expected signingKey=$expected, got $actual"
        }
        assertTrue(mismatches.isEmpty(), "differs from signature-vectors.json:\n" + mismatches.joinToString("\n"))
    }

    @Test
    fun `nothing verifies under a key that is not a signing key`() {
        val verified = keys.filterNot { it["signingKey"]!!.jsonPrimitive.boolean }
            .filter { k -> k["signature"]?.jsonPrimitive?.takeIf { it.isString }?.let { verifies(k.text("spki"), it.content) } == true }
            .map { it.text("id") }
        assertTrue(verified.isEmpty(), "keys that are not signing keys and still verify: $verified")
    }

    /** `serverVerifies` where the server's answer differs: its default check is SHA-256. */
    @Test
    fun `signatures verify and fail as the shared vectors say`() {
        val byId = keys.associate { it.text("id") to it.text("spki") }
        val cases = vectors["signatures"]!!.jsonArray.map { it.jsonObject }
        assertTrue(cases.size >= 25)
        val mismatches = cases.mapNotNull { v ->
            val expected = (v["serverVerifies"] ?: v["verifies"]!!).jsonPrimitive.boolean
            val actual = verifies(byId.getValue(v.text("key")), v.text("signature"))
            if (actual == expected) null else "${v.text("name")}: expected verifies=$expected, got $actual"
        }
        assertTrue(mismatches.isEmpty(), "differs from signature-vectors.json:\n" + mismatches.joinToString("\n"))
    }

    /**
     * A signer whose digest setting is `curve` signs with the digest of its
     * key's curve, and the server checks its output with that one: exactly the
     * signatures the vectors mark as "the libraries verify it, the server's
     * SHA-256 check does not" — and none made with SHA-256 on those curves.
     */
    @Test
    fun `with a curve's own digest the server verifies what the libraries verify with it`() {
        val byId = keys.associateBy { it.text("id") }
        val cases = vectors["signatures"]!!.jsonArray.map { it.jsonObject }
        val ownDigest = cases.filter { it["serverVerifies"]?.jsonPrimitive?.boolean == false && it["verifies"]!!.jsonPrimitive.boolean }
        assertTrue(ownDigest.size >= 4, "SHA-384 and SHA-512 signatures in the vectors")
        fun check(v: JsonObject): Boolean {
            val spki = byId.getValue(v.text("key")).text("spki")
            val digest = com.example.pinvault.server.service.signing.SignatureDigest.ofCurve(SigningKeys.keyClassOf(spki))
            return SigningKeys.verify(SigningKeys.decodePublicKey(spki), message, Base64.getDecoder().decode(v.text("signature")), digest)
        }
        assertTrue(ownDigest.all(::check), "not verified with the curve's own digest: " + ownDigest.filterNot(::check).map { it.text("name") })

        val sha256OnBiggerCurves = cases.filter { v ->
            v["serverVerifies"] == null && v["verifies"]!!.jsonPrimitive.boolean &&
                SigningKeys.keyClassOf(byId.getValue(v.text("key")).text("spki")).label != "ec-p256"
        }
        assertTrue(sha256OnBiggerCurves.isNotEmpty())
        assertTrue(sha256OnBiggerCurves.none(::check), "a SHA-256 signature must not pass as one made with the curve's own digest")
    }
}
