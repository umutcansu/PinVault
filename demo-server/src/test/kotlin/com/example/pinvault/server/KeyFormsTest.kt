package com.example.pinvault.server

import com.example.pinvault.server.service.SetupReport
import com.example.pinvault.server.service.SigningKeySetService
import com.example.pinvault.server.service.signing.KeyClass
import com.example.pinvault.server.service.signing.KeyForms
import com.example.pinvault.server.service.signing.SigningKeys
import com.example.pinvault.server.service.signing.SpkiKeys
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X962Parameters
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.ec.CustomNamedCurves
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Help for a key the devices do not read: the same key in the standard form
 * when one exists. Only messages use it — [SpkiKeys] alone decides.
 */
class KeyFormsTest {

    private fun ec(curve: String) = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    private fun b64(bytes: ByteArray) = Base64.getEncoder().encodeToString(bytes)

    private fun point(key: ECPublicKey, size: Int, compressed: Boolean): ByteArray {
        fun fixed(n: java.math.BigInteger) = n.toByteArray().let { if (it.size > size) it.copyOfRange(it.size - size, it.size) else ByteArray(size - it.size) + it }
        return if (compressed) byteArrayOf(if (key.w.affineY.testBit(0)) 3 else 2) + fixed(key.w.affineX)
        else byteArrayOf(4) + fixed(key.w.affineX) + fixed(key.w.affineY)
    }

    @Test
    fun `a compressed point on each curve gets its standard form`() {
        listOf(Triple("secp256r1", SECObjectIdentifiers.secp256r1, 32), Triple("secp384r1", SECObjectIdentifiers.secp384r1, 48),
            Triple("secp521r1", SECObjectIdentifiers.secp521r1, 66)).forEach { (curve, oid, size) ->
            val pair = ec(curve)
            val compressed = b64(SubjectPublicKeyInfo(AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, oid), point(pair.public as ECPublicKey, size, true)).encoded)
            assertEquals(KeyClass.MALFORMED, SpkiKeys.read(compressed).keyClass)
            assertEquals(b64(pair.public.encoded), KeyForms.standardFormOf(compressed), curve)
        }
    }

    @Test
    fun `a curve written as explicit parameters gets the named form`() {
        val pair = ec("secp256r1")
        val explicit = b64(SubjectPublicKeyInfo(
            AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, X962Parameters(CustomNamedCurves.getByName("secp256r1"))),
            point(pair.public as ECPublicKey, 32, false)
        ).encoded)
        assertEquals(KeyClass.MALFORMED, SpkiKeys.read(explicit).keyClass)
        assertEquals(b64(pair.public.encoded), KeyForms.standardFormOf(explicit))
        // And the error devices' rule gives names it, so the operator can copy it.
        val e = assertFailsWith<IllegalArgumentException> { SigningKeys.decodePublicKey(explicit) }
        assertTrue(e.message!!.contains(b64(pair.public.encoded)), e.message)
    }

    @Test
    fun `no standard form for a standard key, another curve or no key at all`() {
        assertNull(KeyForms.standardFormOf(b64(ec("secp256r1").public.encoded)))
        // The JDK no longer makes P-224 keys; BouncyCastle does.
        val p224 = b64(KeyPairGenerator.getInstance("EC", org.bouncycastle.jce.provider.BouncyCastleProvider())
            .apply { initialize(ECGenParameterSpec("secp224r1")) }.generateKeyPair().public.encoded)
        assertNull(KeyForms.standardFormOf(p224))
        assertTrue(KeyForms.advice(p224).contains("a new key is needed"))
        assertNull(KeyForms.standardFormOf("not a key"))
        assertEquals("The entry is empty.", KeyForms.advice(""))
    }

    @Test
    fun `a signer's Base64 output broken into lines is read`() {
        val pair = ec("secp256r1")
        val data = "payload".toByteArray()
        val der = Signature.getInstance("SHA256withECDSA").run { initSign(pair.private); update(data); sign() }
        val wrapped = b64(der).chunked(64).joinToString("\n", postfix = "\n")
        val candidates = SigningKeys.signatureCandidates(wrapped.toByteArray(), KeyClass.EC_P256)
        assertTrue(candidates.any { SigningKeys.verify(pair.public, data, it) })
    }

    @Test
    fun `the setup wizard fails a set current apps refuse and only warns for older apps`() {
        val refused = SigningKeySetService.SetProblem(SigningKeySetService.SetProblem.REFUSED_ENTRY, "set v3, key 2 of 2, is empty.", 3, 1)
        val old = SigningKeySetService.SetProblem(SigningKeySetService.SetProblem.OLD_APPS, "set v3, key 1 of 2, is RSA.", 3, 0)
        assertNull(SetupReport.publishedKeySet(emptyList()))
        val fail = SetupReport.publishedKeySet(listOf(refused, old))!!
        assertEquals(SetupReport.Level.FAIL, fail.level)
        assertTrue(fail.fix!!.contains("keyset -v 4"))
        assertEquals(SetupReport.Level.WARN, SetupReport.publishedKeySet(listOf(old))!!.level)
    }
}
