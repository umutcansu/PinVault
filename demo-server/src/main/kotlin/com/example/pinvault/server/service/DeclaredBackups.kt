package com.example.pinvault.server.service

import java.security.cert.X509Certificate

/**
 * The rules for a backup pin a requester GIVES (their word, no certificate):
 * a second key of the site, never the key it serves, never a CA's.
 */
object DeclaredBackups {

    /**
     * Every pin of [pins] against the chain [hostname] serves ([chain], leaf
     * first): the leaf's pin is refused (`backup_is_leaf`), so is the pin of
     * any certificate above it (`backup_is_ca`, [FetchChoiceRefused.extra]
     * `caSubject`). Both 422: the request is well formed, the pin is not a
     * second key of the site.
     */
    fun checkNotInChain(pins: List<String>, chain: List<X509Certificate>, hostname: String) {
        if (chain.isEmpty()) return
        val chainPins = chain.map { PinChain.spkiPin(it) }
        for (pin in pins) {
            if (pin == chainPins[0]) {
                throw FetchChoiceRefused(422, "backup_is_leaf",
                    "The backup pin is the pin of the certificate $hostname serves now; the backup must be another key.",
                    mapOf("pin" to pin))
            }
            chainPins.drop(1).indexOf(pin).takeIf { it >= 0 }?.let { i ->
                val ca = chain[i + 1].subjectX500Principal.name
                throw FetchChoiceRefused(422, "backup_is_ca",
                    "The backup pin is not the site's: it is the pin of $ca, a CA in the chain $hostname serves. " +
                        "Choose the CA option to trust it, or give a second key of the site.",
                    mapOf("caSubject" to ca, "pin" to pin))
            }
        }
    }

    /**
     * Every pin of [pins] against the certificate authorities this server
     * trusts ([caPins]: SPKI pin → subject): a site usually leaves its root
     * out of the chain it serves, so [checkNotInChain] alone would take a
     * root's pin as "the site's second key" and devices would then accept
     * anything that root signs. `backup_is_ca`, as there.
     *
     * A limit that stays: a pin is a hash, so a CA that is neither served nor
     * in the trust store (a private root, another intermediate of the same
     * root) cannot be told from a site key. The approval card shows the pin as
     * the requester's word for that reason.
     */
    fun checkNotAKnownCa(pins: List<String>, caPins: Map<String, String>, hostname: String) {
        for (pin in pins) {
            val ca = caPins[pin] ?: continue
            throw FetchChoiceRefused(422, "backup_is_ca",
                "The backup pin is not the site's: it is the pin of $ca, a certificate authority this server trusts. " +
                    "A CA's pin as the backup of $hostname would accept everything that CA signs. Give a second key of the site.",
                mapOf("caSubject" to ca, "pin" to pin))
        }
    }
}
