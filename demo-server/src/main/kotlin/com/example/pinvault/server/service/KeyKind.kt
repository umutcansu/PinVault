package com.example.pinvault.server.service

import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import java.security.cert.X509Certificate

/**
 * The kind of a certificate's public key, read from its SubjectPublicKeyInfo
 * by OID. Never by field size: secp256k1 and brainpoolP256r1 are 256-bit
 * too, and a key with explicit curve parameters names no curve at all. A key
 * that cannot be read is `unknown`, which is never "not P-256": nothing is
 * claimed about it.
 */
data class KeyKind(
    /** `RSA`, `EC`, `Ed25519`, `Ed448` or `unknown`. */
    val algorithm: String,
    /** `P-256`, `P-384`, `P-521`, `secp256k1`, another named curve's OID, `explicit`, or null (not EC). */
    val curve: String?,
    /** Modulus size for RSA, curve size for a known named curve; null when not known. */
    val bits: Int?
) {
    val isP256: Boolean get() = curve == P256

    /** What an operator is shown: `EC P-256`, `RSA 2048`, `Ed25519`. */
    val label: String
        get() = when {
            curve != null -> "EC $curve"
            algorithm == "RSA" && bits != null -> "RSA $bits"
            else -> algorithm
        }

    companion object {
        const val P256 = "P-256"
        private val UNKNOWN = KeyKind("unknown", null, null)

        private const val RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
        private const val EC_PUBLIC_KEY = "1.2.840.10045.2.1"
        private const val ED25519 = "1.3.101.112"
        private const val ED448 = "1.3.101.113"

        /** Named curves by OID: name and size. Any other curve is reported by its OID. */
        private val NAMED_CURVES = mapOf(
            "1.2.840.10045.3.1.7" to (P256 to 256),
            "1.3.132.0.34" to ("P-384" to 384),
            "1.3.132.0.35" to ("P-521" to 521),
            "1.3.132.0.10" to ("secp256k1" to 256)
        )

        fun of(cert: X509Certificate): KeyKind = try {
            of(cert.publicKey.encoded)
        } catch (e: Exception) {
            UNKNOWN
        }

        /** [spki]: DER SubjectPublicKeyInfo. Never throws. */
        fun of(spki: ByteArray): KeyKind = try {
            val info = SubjectPublicKeyInfo.getInstance(spki)
            val algorithm = info.algorithm
            when (algorithm.algorithm.id) {
                RSA_ENCRYPTION -> KeyKind("RSA", null, RSAPublicKey.getInstance(info.parsePublicKey()).modulus.bitLength())
                EC_PUBLIC_KEY -> {
                    val curveOid = algorithm.parameters as? ASN1ObjectIdentifier
                    if (curveOid == null) {
                        KeyKind("EC", "explicit", null)
                    } else {
                        val named = NAMED_CURVES[curveOid.id]
                        KeyKind("EC", named?.first ?: curveOid.id, named?.second)
                    }
                }
                ED25519 -> KeyKind("Ed25519", null, 256)
                ED448 -> KeyKind("Ed448", null, 448)
                else -> UNKNOWN
            }
        } catch (e: Exception) {
            UNKNOWN
        }
    }
}

/**
 * Warnings about a chain read from a URL, as codes the panel translates.
 * Information for the operator, never a refusal: phones do not follow
 * Chrome's root program, but a site that serves browsers will replace its
 * chain anyway.
 *
 * Chrome announced (3 December 2026) that from [CHROME_P256_CA_DISTRUST] it
 * stops trusting certification authority keys that use ECDSA P-256. A dated
 * warning is given only for a chain that validates against the server's
 * public trust store: Chrome's decision says nothing about private CAs.
 */
object KeyWarnings {
    /** The day Chrome stops trusting P-256 CA keys. A CA may replace its chain before it: not a last day. */
    const val CHROME_P256_CA_DISTRUST = "2027-03-15"

    /** A served CA certificate of a publicly trusted chain has a P-256 key. */
    const val P256_CA = "p256_ca_distrusted_2027"

    /** The backup pin chosen is the issuer's, and the issuer is a publicly trusted P-256 CA. */
    const val ISSUER_BACKUP_P256 = "issuer_backup_is_p256"

    /** The same for the Config API's own (bootstrap) pins: apps carry them compiled in, no config can fix them. */
    const val BOOTSTRAP_ISSUER_BACKUP_P256 = "bootstrap_issuer_backup_is_p256"

    /**
     * Indexes of the served certificates above the leaf that are CAs with a
     * P-256 key. Only what was served: a root that is not sent can never be
     * a pin devices match (the library's `ChainPinMatcher`, [PinChain]).
     */
    fun p256CaIndexes(chain: List<X509Certificate>, kinds: List<KeyKind>): List<Int> =
        (1 until chain.size).filter { chain[it].basicConstraints >= 0 && kinds[it].isP256 }

    /**
     * The warnings for [read] when its backup pin is the issuer's
     * ([backupFromIssuer]) or the operator's own.
     */
    fun of(read: ServedChain, backupFromIssuer: Boolean): List<String> {
        if (!read.publiclyTrusted) return emptyList()
        return buildList {
            if (read.p256CaIndexes.isNotEmpty()) add(P256_CA)
            if (backupFromIssuer && 1 in read.p256CaIndexes) add(ISSUER_BACKUP_P256)
        }
    }

    /** [warnings] as they read for the Config API's own pins. */
    fun forBootstrap(warnings: List<String>?): List<String>? =
        warnings?.map { if (it == ISSUER_BACKUP_P256) BOOTSTRAP_ISSUER_BACKUP_P256 else it }
}
