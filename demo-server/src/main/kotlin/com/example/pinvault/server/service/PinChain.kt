package com.example.pinvault.server.service

import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Base64

/**
 * The library's pin rule, for checks the server makes on a device's behalf:
 * a chain satisfies a pin set when the leaf's pin is in it, or when an issuer
 * certificate's pin is and the leaf really chains to that issuer (the path is
 * validated with the pinned certificate as the only trust anchor), that
 * issuer is a CA and the leaf may be used as a TLS server certificate.
 * Mirrors `ChainPinMatcher` in the library; this is the server's one copy of
 * the rule (the live check and the pins read from a URL both use it).
 */
object PinChain {

    fun spkiPin(cert: X509Certificate): String =
        Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(cert.publicKey.encoded))

    fun satisfies(chain: List<X509Certificate>, pins: Collection<String>): Boolean {
        if (chain.isEmpty()) return false
        if (spkiPin(chain[0]) in pins) return true
        return (1 until chain.size).any { anchor -> spkiPin(chain[anchor]) in pins && issuerProblem(chain, anchor) == null }
    }

    /**
     * Why devices would not honour a pin of `chain[anchor]` (an issuer above
     * the leaf), in words for the operator, or null when they would.
     */
    fun issuerProblem(chain: List<X509Certificate>, anchor: Int): String? {
        val leaf = chain[0]
        // PKIX takes a trust anchor as given, so that it is a CA is checked here.
        if (chain[anchor].basicConstraints < 0) return "it is not a CA certificate"
        val serverCertificate = try {
            leaf.extendedKeyUsage.let { it == null || SERVER_AUTH in it || ANY_EXTENDED_KEY_USAGE in it }
        } catch (e: java.security.cert.CertificateParsingException) {
            false
        }
        if (!serverCertificate) return "the site's certificate is not a TLS server certificate"
        try {
            leaf.checkValidity()
        } catch (e: GeneralSecurityException) {
            return "the site's certificate has expired or is not valid yet"
        }
        return try {
            chain[anchor].checkValidity()
            val path = CertificateFactory.getInstance("X.509").generateCertPath(chain.take(anchor))
            val params = PKIXParameters(setOf(TrustAnchor(chain[anchor], null))).apply { isRevocationEnabled = false }
            CertPathValidator.getInstance("PKIX").validate(path, params)
            null
        } catch (e: GeneralSecurityException) {
            "the site's certificate does not chain to it"
        } catch (e: IllegalArgumentException) {
            "the site's certificate does not chain to it"
        }
    }

    private const val SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
    private const val ANY_EXTENDED_KEY_USAGE = "2.5.29.37.0"
}
