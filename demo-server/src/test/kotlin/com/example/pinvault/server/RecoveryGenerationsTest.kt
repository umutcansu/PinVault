package com.example.pinvault.server

import com.example.pinvault.server.model.SignatureEntry
import com.example.pinvault.server.model.SignedKeySetWire
import com.example.pinvault.server.service.ApprovalService
import com.example.pinvault.server.service.CertChangePlanner
import com.example.pinvault.server.service.CertificateService
import com.example.pinvault.server.service.ChangeDescriber
import com.example.pinvault.server.service.ConfigSigningService
import com.example.pinvault.server.service.EgressFilter
import com.example.pinvault.server.service.LiveCertificateGate
import com.example.pinvault.server.service.SigningKeySetService
import com.example.pinvault.server.service.SigningKeySetService.Generation
import com.example.pinvault.server.store.DatabaseManager
import com.example.pinvault.server.store.HostStore
import com.example.pinvault.server.store.PinConfigStore
import com.example.pinvault.server.store.SigningKeySetStore
import kotlinx.serialization.json.add
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Recovery-key generations (`RECOVERY_GENERATIONS`): an app release that
 * carries other recovery keys, or another compiled-in number of signatures,
 * checks a signing-key set with those. The server relays a set only when
 * every generation in the field would accept it — one that would not refuses
 * the set and every config response that carries it.
 */
class RecoveryGenerationsTest {

    private lateinit var dir: File
    private lateinit var db: DatabaseManager

    @BeforeTest
    fun setUp() {
        dir = kotlin.io.path.createTempDirectory("pinvault-generations-").toFile()
        db = DatabaseManager(File(dir, "db.sqlite").absolutePath)
    }

    @AfterTest
    fun tearDown() {
        dir.deleteRecursively()
    }

    private fun keyPair(curve: String = "secp256r1"): KeyPair =
        KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun KeyPair.pub() = Base64.getEncoder().encodeToString(public.encoded)

    private fun KeyPair.sign(text: String, algorithm: String = "SHA256withECDSA"): String = Signature.getInstance(algorithm).run {
        initSign(private)
        update(text.toByteArray())
        Base64.getEncoder().encodeToString(sign())
    }

    /** Two local signers: the key in use and the next one, on P-384. */
    private fun signing() = ConfigSigningService.fromEnv(
        File(dir, "signing-key.pem"),
        mapOf("CONFIG_SIGNERS" to "local,local:next", "SIGNING_KEY_CURVE_NEXT" to "P-384")
    )

    private fun payload(version: Int, keys: List<String>, required: Int? = null) = buildJsonObject {
        put("type", "pinvault-signing-keys")
        put("version", version)
        putJsonArray("keys") { keys.forEach { add(it) } }
        required?.let { put("requiredSignatures", it) }
    }.toString()

    private fun set(payload: String, vararg signers: KeyPair) =
        SignedKeySetWire(payload, signers.map { SignatureEntry(signature = it.sign(payload)) })

    @Test
    fun `a set must be signed for every generation in the field`() {
        val signing = signing()
        val old = keyPair()
        val new = keyPair("secp384r1")
        val service = SigningKeySetService(
            SigningKeySetStore(db), signing, recoveryKeys = listOf(old.pub()),
            moreGenerations = listOf(Generation("p384", listOf(new.pub()), recoveryThreshold = 1))
        )
        val keys = signing.signers.map { it.publicKeyBase64 }

        // Signed with the old recovery key alone: old apps take it, apps that
        // carry the new recovery key refuse it and every config with it.
        val onlyOld = assertFailsWith<SigningKeySetService.Rejected> { service.upload(set(payload(1, keys), old), "alice") }
        assertTrue(onlyOld.message!!.contains("recovery generation 'p384'") && onlyOld.message!!.contains("0 of 1"), onlyOld.message)
        val onlyNew = assertFailsWith<SigningKeySetService.Rejected> { service.upload(set(payload(1, keys), new), "alice") }
        assertTrue(onlyNew.message!!.contains("recovery generation 'default'"), onlyNew.message)
        assertEquals(0, service.currentVersion())

        // Both: accepted, and the status says each generation is satisfied.
        assertEquals(1, service.upload(set(payload(1, keys), old, new), "alice").version)
        val status = service.status()
        assertEquals(listOf("default", "p384"), status.generations.map { it.name })
        assertTrue(status.generations.all { it.satisfiedByCurrentSet == true })
        assertEquals(1, status.recoveryKeyIds.size, "the old fields still describe the default generation")
    }

    @Test
    fun `a P-384 recovery key signs with SHA-256, and a SHA-384 signature is not counted`() {
        val signing = signing()
        val recovery = keyPair("secp384r1")
        val service = SigningKeySetService(SigningKeySetStore(db), signing, recoveryKeys = listOf(recovery.pub()))
        val text = payload(1, signing.signers.map { it.publicKeyBase64 })

        val sha384 = SignedKeySetWire(text, listOf(SignatureEntry(signature = recovery.sign(text, "SHA384withECDSA"))))
        val refused = assertFailsWith<SigningKeySetService.Rejected> { service.upload(sha384, "alice") }
        assertTrue(refused.message!!.contains("0 of 1") && refused.message!!.contains("SHA-256"), refused.message)

        assertEquals(1, service.upload(set(text, recovery), "alice").version)
    }

    @Test
    fun `a generation's own number of signatures counts, not only the set's`() {
        val signing = signing()
        val recovery = keyPair()
        // This generation's apps were built with requiredSignatures(2).
        val service = SigningKeySetService(
            SigningKeySetStore(db), signing, recoveryKeys = emptyList(),
            moreGenerations = listOf(Generation("two", listOf(recovery.pub()), recoveryThreshold = 1, signatureThreshold = 2))
        )
        val primary = signing.signers[0].publicKeyBase64
        val next = signing.signers[1].publicKeyBase64
        val stranger = keyPair().pub()

        // One key listed: the set asks for 1, the apps for 2, and refuse a set that cannot give them.
        val oneKey = assertFailsWith<SigningKeySetService.Rejected> { service.upload(set(payload(1, listOf(primary)), recovery), "alice") }
        assertTrue(oneKey.message!!.contains("need 2 signature(s)") && oneKey.message!!.contains("lists 1 key"), oneKey.message)
        // Two keys listed, one of them not a signer here: only one signature would ever come.
        val oneSigner = assertFailsWith<SigningKeySetService.Rejected> { service.upload(set(payload(1, listOf(primary, stranger)), recovery), "alice") }
        assertTrue(oneSigner.message!!.contains("only 1 of this server's signers"), oneSigner.message)
        assertTrue(oneSigner.conflict)

        assertEquals(1, service.upload(set(payload(1, listOf(primary, next)), recovery), "alice").version)
        assertEquals(2, service.status().generations.single().requiredSignatures)
    }

    @Test
    fun `one key in two generations counts for both with one signature`() {
        val signing = signing()
        val shared = keyPair()
        val service = SigningKeySetService(
            SigningKeySetStore(db), signing, recoveryKeys = listOf(shared.pub()),
            moreGenerations = listOf(Generation("next", listOf(shared.pub(), keyPair("secp384r1").pub()), recoveryThreshold = 1))
        )
        assertEquals(1, service.upload(set(payload(1, signing.signers.map { it.publicKeyBase64 }), shared), "alice").version)
    }

    @Test
    fun `a recovery key of any generation may not be a signing key`() {
        val signing = signing()
        val old = keyPair()
        val new = keyPair("secp384r1")
        val service = SigningKeySetService(
            SigningKeySetStore(db), signing, recoveryKeys = listOf(old.pub()),
            moreGenerations = listOf(Generation("p384", listOf(new.pub()), recoveryThreshold = 1))
        )
        val keys = signing.signers.map { it.publicKeyBase64 } + new.pub()
        val refused = assertFailsWith<SigningKeySetService.Rejected> { service.upload(set(payload(1, keys), old, new), "alice") }
        assertTrue(refused.message!!.contains("recovery key may not also be a signing key"), refused.message)
    }

    @Test
    fun `the set already published is judged against a generation added later`() {
        val signing = signing()
        val old = keyPair()
        val store = SigningKeySetStore(db)
        val keys = signing.signers.map { it.publicKeyBase64 }
        SigningKeySetService(store, signing, recoveryKeys = listOf(old.pub())).upload(set(payload(1, keys), old), "alice")

        // The next start names a new generation: the set in force was never signed for it.
        val new = keyPair("secp384r1")
        val service = SigningKeySetService(
            store, signing, recoveryKeys = listOf(old.pub()),
            moreGenerations = listOf(Generation("p384", listOf(new.pub()), recoveryThreshold = 1))
        )
        val status = service.status()
        assertEquals(true, status.generations.first { it.name == "default" }.satisfiedByCurrentSet)
        val added = status.generations.first { it.name == "p384" }
        assertEquals(false, added.satisfiedByCurrentSet)
        assertTrue(added.problem!!.contains("0 of 1"), added.problem)
        // Still relayed: the old generation's apps depend on it.
        assertEquals(1, service.latestWire()?.let { 1 })

        // Version 2, signed by both, puts it right.
        service.upload(set(payload(2, keys), old, new), "alice")
        assertTrue(service.status().generations.all { it.satisfiedByCurrentSet == true })
    }

    @Test
    fun `with no set published a generation has nothing to be judged against`() {
        val service = SigningKeySetService(SigningKeySetStore(db), signing(), recoveryKeys = listOf(keyPair().pub()))
        assertNull(service.status().generations.single().satisfiedByCurrentSet)
        assertEquals(1, service.newestRecoveryKeys.size)
    }

    @Test
    fun `generations alone turn the feature on, and a new build gets the last one's keys`() {
        val first = keyPair()
        val last = keyPair("secp384r1")
        val env = mapOf("RECOVERY_GENERATIONS" to " v1:${first.pub()}:1 ; v2 : ${last.pub()} | ${first.pub()} : 2 : 2 ")
        val service = SigningKeySetService.fromEnv(SigningKeySetStore(db), signing(), env)
        assertTrue(service.enabled)
        assertEquals(listOf("v1", "v2"), service.generations.map { it.name })
        assertEquals(2, service.generations[1].recoveryThreshold)
        assertEquals(2, service.generations[1].signatureThreshold)
        assertEquals(1, service.generations[0].signatureThreshold, "left out = 1")
        assertEquals(2, service.newestRecoveryKeys.size)
        assertTrue(service.status().recoveryKeyIds.isEmpty(), "there is no default generation")

        val off = SigningKeySetService.fromEnv(SigningKeySetStore(db), signing(), emptyMap())
        assertFalse(off.enabled)
        assertTrue(off.generations.isEmpty())
    }

    @Test
    fun `RECOVERY_PUBLIC_KEYS stays the default generation next to the named ones`() {
        val old = keyPair()
        val new = keyPair("secp384r1")
        val env = mapOf(
            "RECOVERY_PUBLIC_KEYS" to old.pub(),
            "RECOVERY_GENERATIONS" to "p384:${new.pub()}:1",
        )
        val service = SigningKeySetService.fromEnv(SigningKeySetStore(db), signing(), env)
        assertEquals(listOf("default", "p384"), service.generations.map { it.name })
        assertEquals(listOf(new.pub()), service.newestRecoveryKeys)
    }

    @Test
    fun `a RECOVERY_GENERATIONS value that does not read stops the start`() {
        val key = keyPair().pub()
        val rsa = Base64.getEncoder().encodeToString(
            KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair().public.encoded
        )
        val bad = mapOf(
            "no threshold" to "v1:$key",
            "a threshold that is not a number" to "v1:$key:two",
            "a threshold above the keys" to "v1:$key:2",
            "a threshold of zero" to "v1:$key:0",
            "the same key twice counted as two" to "v1:$key|$key:2",
            "no keys" to "v1::1",
            "a key that is no key" to "v1:AAAA:1",
            "a key the devices do not verify with" to "v1:$rsa:1",
            "a name that is not one" to "v 1:$key:1",
            "the name default" to "Default:$key:1",
            "a name twice" to "v1:$key:1;V1:$key:1",
            "five parts" to "v1:$key:1:1:1",
            "a signature threshold of zero" to "v1:$key:1:0",
        )
        for ((what, value) in bad) {
            val error = assertFailsWith<IllegalStateException>(what) {
                SigningKeySetService.fromEnv(SigningKeySetStore(db), signing(), mapOf("RECOVERY_GENERATIONS" to value))
            }
            assertTrue(error.message!!.startsWith("RECOVERY_GENERATIONS"), "$what: ${error.message}")
        }
    }

    @Test
    fun `every generation reads the same first sixteen entries`() {
        val signing = signing()
        val old = keyPair()
        val new = keyPair("secp384r1")
        val service = SigningKeySetService(
            SigningKeySetStore(db), signing, recoveryKeys = listOf(old.pub()),
            moreGenerations = listOf(Generation("p384", listOf(new.pub()), recoveryThreshold = 1))
        )
        val text = payload(1, signing.signers.map { it.publicKeyBase64 })
        val filler = (1..16).map { SignatureEntry(signature = old.sign(text)) }
        // The new generation's signature is the seventeenth entry: a device never reads it.
        val late = SignedKeySetWire(text, filler + SignatureEntry(signature = new.sign(text)))
        val refused = assertFailsWith<SigningKeySetService.Rejected> { service.upload(late, "alice") }
        assertTrue(refused.message!!.contains("p384"), refused.message)
    }

    // ── What an approver is shown ───────────────────────────────────────

    private fun describer(service: SigningKeySetService?, signing: ConfigSigningService): ChangeDescriber {
        val pins = PinConfigStore(db)
        val certs = CertificateService(File(dir, "certs").also { it.mkdirs() }, egress = EgressFilter(allowPrivate = true))
        return ChangeDescriber(
            pins, CertChangePlanner(certs, pins, HostStore(db)), LiveCertificateGate(LiveCertificateGate.Mode.OFF), { "" },
            keySetVerdicts = service?.let { it::verdicts }, regenerateCurve = { signing.regenerateCurve }
        )
    }

    private fun card(describer: ChangeDescriber, wire: SignedKeySetWire) = describer.describe(
        ApprovalService.ChangeInput(
            "signing_keyset", "/api/v1/signing-keyset", "", "application/json",
            buildJsonObject {
                put("payload", wire.payload)
                putJsonArray("signatures") { wire.signatures.forEach { add(buildJsonObject { put("signature", it.signature) }) } }
            }.toString().toByteArray()
        )
    )

    @Test
    fun `the key-set card names each key's kind and what every generation would make of the set`() {
        val signing = signing()
        val old = keyPair()
        val new = keyPair("secp384r1")
        val service = SigningKeySetService(
            SigningKeySetStore(db), signing, recoveryKeys = listOf(old.pub()),
            moreGenerations = listOf(Generation("p384", listOf(new.pub()), recoveryThreshold = 1))
        )
        val describer = describer(service, signing)
        val text = payload(3, signing.signers.map { it.publicKeyBase64 })

        val half = card(describer, set(text, old))
        assertTrue(half.summary.contains("2 signing key(s) (1 ec-p256, 1 ec-p384)"), half.summary)
        assertTrue(half.summary.contains("WOULD BE REFUSED by the apps of generation p384"), half.summary)
        val keySet = half.detail["keySet"]!!.jsonObject
        assertEquals(listOf("ec-p256", "ec-p384"), keySet["keyClasses"]!!.jsonArray.map { it.jsonPrimitive.content })
        val generations = keySet["generations"]!!.jsonArray.map { it.jsonObject }
        assertEquals(listOf("default" to "true", "p384" to "false"), generations.map { it["name"]!!.jsonPrimitive.content to it["accepted"]!!.jsonPrimitive.content })
        assertTrue(generations[1]["problem"]!!.jsonPrimitive.content.contains("0 of 1"))

        val whole = card(describer, set(text, old, new))
        assertFalse(whole.summary.contains("REFUSED"), whole.summary)
        assertTrue(whole.detail["keySet"]!!.jsonObject["generations"]!!.jsonArray.all { it.jsonObject["accepted"]!!.jsonPrimitive.content == "true" })
    }

    @Test
    fun `the regenerate card names the curve of the key that would be made`() {
        val signing = ConfigSigningService.fromEnv(File(dir, "regen.pem"), mapOf("SIGNING_KEY_CURVE" to "P-384"))
        val described = describer(null, signing).describe(
            ApprovalService.ChangeInput("signing_key", "/api/v1/signing-key/regenerate", "", "", ByteArray(0))
        )
        assertEquals("Replace the primary config-signing key with a new P-384 key", described.summary)
        assertEquals("P-384", described.detail["curve"]!!.jsonPrimitive.content)
    }

    // ── Review 2026-12-10 ────────────────────────────────────────────────

    private fun rawSet(payload: String, recovery: KeyPair) = SignedKeySetWire(payload, listOf(SignatureEntry(signature = recovery.sign(payload))))

    @Test
    fun `a set whose numbers are not plain JSON integers is refused - devices would read it differently`() {
        val signing = signing()
        val recovery = keyPair()
        val service = SigningKeySetService(SigningKeySetStore(db), signing, recoveryKeys = listOf(recovery.pub()))
        val keys = signing.signers.joinToString(",") { "\"${it.publicKeyBase64}\"" }
        fun body(extra: String) = """{"type":"pinvault-signing-keys",$extra,"keys":[$keys]}"""
        listOf(
            body(""""version":1,"requiredSignatures":2.0""") to "requiredSignatures",   // server read 1, Gson 2
            body(""""version":1,"requiredSignatures":true""") to "requiredSignatures",  // server read 1, devices throw
            body(""""version":"1"""") to "version",                                       // iOS throws
            body(""""version":1,"configApiIds":"x"""") to "configApiIds"
        ).forEach { (payload, field) ->
            val e = assertFailsWith<SigningKeySetService.Rejected> { service.upload(rawSet(payload, recovery), "alice") }
            assertTrue(e.message!!.startsWith(field), "$payload → ${e.message}")
        }
        assertEquals(0, service.currentVersion())
        assertEquals(1, service.upload(rawSet(body(""""version":1,"requiredSignatures":2"""), recovery), "alice").version)
    }

    @Test
    fun `a set that asks for more signatures than devices read is refused`() {
        val signing = signing()
        val recovery = keyPair()
        val service = SigningKeySetService(SigningKeySetStore(db), signing, recoveryKeys = listOf(recovery.pub()))
        val keys = signing.signers.map { it.publicKeyBase64 } + (1..15).map { keyPair().pub() }
        val e = assertFailsWith<SigningKeySetService.Rejected> { service.upload(set(payload(1, keys, required = 17), recovery), "alice") }
        assertTrue(e.message!!.contains("at most 16"), e.message)
        assertFailsWith<IllegalArgumentException> { Generation("many", listOf(recovery.pub()), recoveryThreshold = 1, signatureThreshold = 17) }
    }

    @Test
    fun `the default generation's app threshold counts - APP_REQUIRED_SIGNATURES`() {
        val signing = signing()
        val recovery = keyPair()
        // Apps built with requiredSignatures(2); the set asks for nothing more and lists one of the server's signers.
        val service = SigningKeySetService(SigningKeySetStore(db), signing, recoveryKeys = listOf(recovery.pub()), defaultSignatureThreshold = 2)
        val oneSigner = listOf(signing.signers[0].publicKeyBase64, keyPair().pub())
        val e = assertFailsWith<SigningKeySetService.Rejected> { service.upload(set(payload(1, oneSigner), recovery), "alice") }
        assertTrue(e.message!!.contains("only 1 of this server's signers"), e.message)
        assertEquals(1, service.upload(set(payload(1, signing.signers.map { it.publicKeyBase64 }), recovery), "alice").version)

        assertEquals(1, SigningKeySetService.appRequiredSignaturesFromEnv(emptyMap()))
        assertEquals(2, SigningKeySetService.appRequiredSignaturesFromEnv(mapOf("APP_REQUIRED_SIGNATURES" to "2")))
        listOf("0", "17", "two").forEach { bad ->
            assertFailsWith<IllegalStateException>(bad) { SigningKeySetService.appRequiredSignaturesFromEnv(mapOf("APP_REQUIRED_SIGNATURES" to bad)) }
        }
    }

    @Test
    fun `a recovery key that is also a signer's key stops the start`() {
        val signing = signing()
        val e = assertFailsWith<IllegalArgumentException> {
            SigningKeySetService(SigningKeySetStore(db), signing, recoveryKeys = listOf(signing.signers[1].publicKeyBase64))
        }
        assertTrue(e.message!!.contains("local:next"), e.message)
    }

    @Test
    fun `a published set with a field devices read differently is named as a problem`() {
        val signing = signing()
        val recovery = keyPair()
        val store = SigningKeySetStore(db)
        val keys = signing.signers.joinToString(",") { "\"${it.publicKeyBase64}\"" }
        val payload = """{"type":"pinvault-signing-keys","version":1,"requiredSignatures":1.0,"keys":[$keys]}"""
        // As an older server could have stored it.
        store.add(com.example.pinvault.server.store.StoredKeySet(1, payload, listOf(SignatureEntry(signature = recovery.sign(payload))), "old", "2026-11-01T00:00:00Z"))
        val service = SigningKeySetService(store, signing, recoveryKeys = listOf(recovery.pub()))
        val problem = service.publishedSetProblems().single()
        assertEquals(SigningKeySetService.SetProblem.REFUSED_ENTRY, problem.kind)
        assertTrue(problem.message.contains("requiredSignatures"), problem.message)
    }

    // ── Review 2026-12-12, F1: one signed text, two readings ─────────────

    @Test
    fun `a set that names a field twice is refused at upload, on the card and when published`() {
        val signing = signing()
        val recovery = keyPair()
        val rogue = keyPair().pub()
        val store = SigningKeySetStore(db)
        val service = SigningKeySetService(store, signing, recoveryKeys = listOf(recovery.pub()))
        val keys = signing.signers.joinToString(",") { "\"${it.publicKeyBase64}\"" }
        // iOS reads the first keys / requiredSignatures, Android and this server the last.
        val payload = """{"type":"pinvault-signing-keys","version":2,"keys":["$rogue"],"requiredSignatures":1,"keys":[$keys],"requiredSignatures":2}"""
        val upload = assertFailsWith<SigningKeySetService.Rejected> { service.upload(rawSet(payload, recovery), "alice") }
        assertTrue(upload.message!!.startsWith("keys: given twice"), upload.message)
        // The same key once plain, once escaped, is the same key.
        val escaped = """{"type":"pinvault-signing-keys","version":2,"keys":["$rogue"],"k\u0065ys":[$keys]}"""
        assertFailsWith<SigningKeySetService.Rejected> { service.upload(rawSet(escaped, recovery), "alice") }
        assertEquals(0, service.currentVersion())

        // No card shows the approver one list while devices apply another.
        val described = assertFailsWith<IllegalArgumentException> { card(describer(service, signing), rawSet(payload, recovery)) }
        assertTrue(described.message!!.contains("given twice"), described.message)

        // Stored by an older server: named as a problem (start-up log, status, preflight).
        store.add(com.example.pinvault.server.store.StoredKeySet(2, payload, listOf(SignatureEntry(signature = recovery.sign(payload))), "old", "2026-11-01T00:00:00Z"))
        val problem = service.publishedSetProblems().single()
        assertEquals(SigningKeySetService.SetProblem.REFUSED_ENTRY, problem.kind)
        assertTrue(problem.message.contains("given twice"), problem.message)
    }

    // ── Review 2026-12-12, A3: a stray version leaves devices behind ─────

    @Test
    fun `a set more than a million versions above the current one is refused, the first one is not`() {
        val signing = signing()
        val recovery = keyPair()
        val store = SigningKeySetStore(db)
        val service = SigningKeySetService(store, signing, recoveryKeys = listOf(recovery.pub()))
        val keys = signing.signers.map { it.publicKeyBase64 }
        assertEquals(20261201, service.upload(set(payload(20261201, keys), recovery), "alice").version, "a date-style first set")
        val e = assertFailsWith<SigningKeySetService.Rejected> { service.upload(set(payload(20261201 + 1_000_001, keys), recovery), "alice") }
        assertTrue(e.message!!.contains("more than 1,000,000"), e.message)
        assertEquals(20261202, service.upload(set(payload(20261202, keys), recovery), "alice").version)

        // Published by an older server: named, with what it means.
        val stray = payload(999999999, keys)
        store.add(com.example.pinvault.server.store.StoredKeySet(999999999, stray, listOf(SignatureEntry(signature = recovery.sign(stray))), "old", "2026-11-01T00:00:00Z"))
        val problem = service.publishedSetProblems().single { it.kind == SigningKeySetService.SetProblem.VERSION_JUMP }
        assertTrue(problem.refusedByCurrentApps)
        assertTrue(problem.message.contains("does not fix this"), problem.message)
    }
}
