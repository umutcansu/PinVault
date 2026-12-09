package com.example.pinvault.server.service

import com.example.pinvault.server.service.signing.SigningCurve

/**
 * The kind of key this server GENERATES for itself. Read when a key is made
 * and at no other time: a keystore that exists is never changed because a
 * setting here changed, and no default differs from what the server has
 * always made.
 *
 *  - `CLIENT_CA_CURVE` (`P-256` | `P-384`): the client CA, when the server
 *    starts without one.
 *  - `SERVER_CA_CURVE` (`P-256` | `P-384`): the server CA and its backup
 *    (the recovery door), when the server starts with neither.
 *  - `SERVER_CERT_KEY` (`rsa-2048` | `rsa-3072`): the keys of the server's own
 *    TLS certificates — the Config API certificate and its backup key, a new
 *    backup made by a rotation, generated host certificates.
 *
 * A TLS certificate's key is never EC here: Android 7.0 offers only P-256 in
 * a TLS handshake, so a P-384 leaf would lock those phones out, and a P-256
 * leaf is no step away from P-256. For the same reason the recovery door's
 * leaf stays on P-256 under a P-384 CA.
 *
 * These are deliberately not in [ServerSettingsCatalog]: a settings import
 * must not change what the next rotation generates.
 */
data class ServerKeyOptions(
    val clientCaCurve: SigningCurve = SigningCurve.P256,
    val serverCaCurve: SigningCurve = SigningCurve.P256,
    val serverCertKey: ServerCertKey = ServerCertKey.RSA_2048
) {
    companion object {
        /**
         * @throws IllegalArgumentException for a value that is not one of the
         *         choices — at every start, not only when a key is made: a
         *         typo found the day a key is generated is found too late.
         */
        fun fromEnv(env: Map<String, String> = ServerEnv.all()): ServerKeyOptions = ServerKeyOptions(
            clientCaCurve = SigningCurve.parse(env["CLIENT_CA_CURVE"], "CLIENT_CA_CURVE"),
            serverCaCurve = SigningCurve.parse(env["SERVER_CA_CURVE"], "SERVER_CA_CURVE"),
            serverCertKey = ServerCertKey.parse(env["SERVER_CERT_KEY"], "SERVER_CERT_KEY")
        )
    }
}

/** The key of a TLS certificate this server generates (`SERVER_CERT_KEY`). */
enum class ServerCertKey(val setting: String, val bits: Int) {
    RSA_2048("rsa-2048", 2048),
    RSA_3072("rsa-3072", 3072);

    companion object {
        /** [text] as a key kind (unset or blank = rsa-2048); [variable] names the setting in the error. */
        fun parse(text: String?, variable: String): ServerCertKey {
            val value = text?.trim()?.lowercase().orEmpty()
            if (value.isEmpty()) return RSA_2048
            return entries.firstOrNull { it.setting == value }
                ?: throw IllegalArgumentException("$variable must be rsa-2048 or rsa-3072 (got '${text!!.trim().take(32)}')")
        }
    }
}
