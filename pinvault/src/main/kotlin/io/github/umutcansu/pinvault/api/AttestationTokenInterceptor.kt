package io.github.umutcansu.pinvault.api

import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.Response
import timber.log.Timber

/**
 * Where the token interceptor gets its tokens: one per attesting Config API
 * block (`AttestationManager`). Kept as an interface so the interceptor can
 * be tested without a manager.
 */
internal interface AttestationTokenSource {
    /** True when requests to [host]:[port] carry this source's token. */
    fun handlesHost(host: String, port: Int): Boolean

    /**
     * The token for [host]:[port], or null when none can be had right now.
     * Without [forceRefresh] a held token with enough life left is returned
     * as it is; otherwise the source attests once (synchronously, bounded by
     * its single flight and its backoff) and returns what that brought.
     */
    fun token(host: String, port: Int, forceRefresh: Boolean): String?

    /**
     * The `PinVault-Proof` for [method] [url] carrying [token] (`ATTESTATION.md`
     * §5.1), or null when this source sends none (no `proofOfPossession()`,
     * or the device key cannot sign right now).
     */
    fun proof(method: String, url: okhttp3.HttpUrl, token: String): String? = null
}

/**
 * Application interceptor that adds `PinVault-Token` to requests whose host
 * is a token host of an attesting block (`ATTESTATION.md` §8), on every
 * client the library builds or configures — over HTTPS only, as on iOS.
 *
 * With `proofOfPossession()` each such request also carries a
 * `PinVault-Proof` (`ATTESTATION.md` §5.1), made by [networkSide] — install
 * it with `addNetworkInterceptor` next to this one — for every request that
 * goes on the wire: the first, each redirect OkHttp follows and each retry
 * after a failed connection, so a proof is never sent twice or for another URL.
 * A redirect to another host, port or scheme loses the token (OkHttp keeps
 * custom headers across hosts; only `Authorization` is dropped).
 *
 * Without a valid token it attests once, synchronously, and sends the
 * request without the header when that fails — the backend refuses it the
 * way it refuses any request without a token. A `401` that names the token
 * (`WWW-Authenticate` containing `PinVault-Token`, or a body naming
 * `invalid_token`) forces one re-attestation and one retry, tagged
 * [AttestationRetry] so the retry never retries again. Requests whose body
 * can be sent once only are not retried.
 */
internal class AttestationTokenInterceptor(
    private val sources: () -> List<AttestationTokenSource>
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        if (request.tag(AttestationRetry::class.java) != null) return chain.proceed(request)

        // The token is a bearer credential: never over cleartext.
        if (!request.isHttps) return chain.proceed(request)
        val host = request.url.host
        val port = request.url.port
        val source = sources().firstOrNull { it.handlesHost(host, port) } ?: return chain.proceed(request)

        val token = source.token(host, port, forceRefresh = false)
        // Only the library's own token goes to a token host, and only it gets a proof:
        // a caller's PinVault-Token was left on the request when the library had none,
        // and the network side signed a hardware-key proof over it (review 2026-12-12, F6).
        val first = withOwnToken(request, token)
        val response = chain.proceed(first)
        if (response.code != 401 || !namesToken(response)) return response

        if (request.body?.isOneShot() == true) {
            Timber.w("%s refused the token for %s, but the request body can be sent once only — not retried", HEADER, host)
            return response
        }
        val fresh = source.token(host, port, forceRefresh = true)
        if (fresh == null || fresh == token) {
            Timber.w("%s refused for %s and no new token could be had — returning the 401", HEADER, host)
            return response
        }
        response.close()
        Timber.d("%s refused for %s — re-attested, retrying once", HEADER, host)
        val retry = withOwnToken(request, fresh).newBuilder()
            .tag(AttestationRetry::class.java, AttestationRetry)
            .build()
        return chain.proceed(retry)
    }

    /** [request] without the caller's token and proof, carrying [token] (if any), marked as the library's. */
    private fun withOwnToken(request: Request, token: String?): Request {
        val builder = request.newBuilder().removeHeader(HEADER).removeHeader(PROOF_HEADER)
        if (token != null) builder.header(HEADER, token).tag(OwnToken::class.java, OwnToken(token))
        return builder.build()
    }

    /** The token this interceptor attached: the only one [networkSide] makes a proof for. */
    private class OwnToken(val value: String)

    /**
     * The network interceptor: every request on the wire that carries the
     * token gets a proof made for it, and a redirect to another endpoint than
     * the call's own loses token and proof.
     */
    val networkSide: Interceptor = Interceptor { chain -> onWire(chain) }

    private fun onWire(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val token = request.header(HEADER) ?: return chain.proceed(request)
        val origin = chain.call().request().url
        val url = request.url
        if (url.scheme != origin.scheme || !url.host.equals(origin.host, ignoreCase = true) || url.port != origin.port) {
            Timber.d("%s dropped from a redirect to %s:%d", HEADER, url.host, url.port)
            return chain.proceed(request.newBuilder().removeHeader(HEADER).removeHeader(PROOF_HEADER).build())
        }
        // A token this interceptor did not attach (set by the caller on a client that
        // has only the network side, or changed after) gets no proof.
        val own = request.tag(OwnToken::class.java)?.value == token
        val source = if (request.isHttps && own) sources().firstOrNull { it.handlesHost(url.host, url.port) } else null
        val proof = try {
            source?.proof(request.method, url, token)
        } catch (e: Exception) {
            Timber.w(e, "%s could not be made for %s — sent without", PROOF_HEADER, url.host)
            null
        }
        if (proof == null && request.header(PROOF_HEADER) == null) return chain.proceed(request)
        val builder = request.newBuilder().removeHeader(PROOF_HEADER)
        if (proof != null) builder.header(PROOF_HEADER, proof)
        return chain.proceed(builder.build())
    }

    /** True when a 401 is about the token: the challenge header names it, or the body says `invalid_token`. */
    private fun namesToken(response: Response): Boolean {
        if (response.headers(WWW_AUTHENTICATE).any { it.contains(HEADER, ignoreCase = true) }) return true
        return try {
            response.peekBody(MAX_PEEK_BYTES).string().contains(INVALID_TOKEN)
        } catch (_: Exception) {
            false
        }
    }

    companion object {
        /** The request header the token travels in. */
        const val HEADER = "PinVault-Token"
        /** The request header the proof travels in. */
        const val PROOF_HEADER = io.github.umutcansu.pinvault.internal.TokenProof.HEADER
        private const val WWW_AUTHENTICATE = "WWW-Authenticate"
        private const val INVALID_TOKEN = "invalid_token"
        private const val MAX_PEEK_BYTES = 8L * 1024
    }
}

/** Marks the one retry after a forced re-attestation, so it does not start another. */
internal object AttestationRetry
