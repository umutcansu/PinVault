package com.example.pinvault.server.service.signing

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.sec.SECObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.util.PublicKeyFactory
import java.util.Base64

/**
 * Help for a key the devices do not read ([SpkiKeys]): what it is, and its
 * standard form when the same key can be written in one.
 *
 * Only for messages. Nothing here decides whether a key is accepted: that is
 * [SpkiKeys] alone, the same rule on the server and in both libraries. A key
 * on P-256, P-384 or P-521 that was written with a compressed point or with
 * the curve spelled out as parameters is the same key in the standard form,
 * and the operator can put that text in its place; a key on another curve
 * (P-224, secp256k1) or of another kind has no such form.
 */
object KeyForms {

    private val CURVES: List<Pair<ASN1ObjectIdentifier, String>> = listOf(
        SECObjectIdentifiers.secp256r1 to "secp256r1",
        SECObjectIdentifiers.secp384r1 to "secp384r1",
        SECObjectIdentifiers.secp521r1 to "secp521r1"
    )

    /**
     * The standard text (Base64 X.509, named curve, uncompressed point) of
     * the key in [text], when it is an EC key on P-256, P-384 or P-521 that
     * is not already written that way; null when it already is, or when no
     * standard form exists.
     */
    fun standardFormOf(text: String): String? {
        if (SpkiKeys.read(text).keyClass.isSigningKey) return null
        val der = try {
            Base64.getMimeDecoder().decode(SpkiKeys.textBody(text))
        } catch (_: IllegalArgumentException) {
            return null
        }
        val key = try {
            PublicKeyFactory.createKey(der) as? ECPublicKeyParameters
        } catch (_: Exception) {
            null
        } ?: return null
        val oid = CURVES.firstOrNull { (_, name) ->
            val named = CustomNamedCurves.getByName(name)
            named.curve.equals(key.parameters.curve) && named.g.equals(key.parameters.g) && named.n == key.parameters.n
        }?.first ?: return null
        val standard = SubjectPublicKeyInfo(
            AlgorithmIdentifier(X9ObjectIdentifiers.id_ecPublicKey, oid),
            key.q.normalize().getEncoded(false)
        ).encoded
        val out = Base64.getEncoder().encodeToString(standard)
        return out.takeIf { SpkiKeys.read(it).keyClass.isSigningKey }
    }

    /**
     * One sentence for a message about a key that is not a signing key:
     * the standard form to use instead, or why there is none.
     */
    fun advice(text: String): String {
        if (text.isBlank()) return "The entry is empty."
        standardFormOf(text)?.let {
            return "It is the same key as the standard form $it — put that text in its place."
        }
        return when (SpkiKeys.read(text).keyClass) {
            KeyClass.UNKNOWN -> "It is a key of a kind or on a curve the devices do not verify with (they use EC P-256, P-384 or P-521): a new key is needed."
            KeyClass.MALFORMED -> "It does not read as a public key at all (Base64 X.509 SubjectPublicKeyInfo, or a PEM PUBLIC KEY block)."
            else -> ""
        }
    }
}
