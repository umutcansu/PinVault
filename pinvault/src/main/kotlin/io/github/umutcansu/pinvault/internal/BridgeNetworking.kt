package io.github.umutcansu.pinvault.internal

import io.github.umutcansu.pinvault.ssl.hardenHops
import okhttp3.Interceptor
import okhttp3.OkHttpClient

/**
 * **Not public API.** For PinVault's own bridges (the React Native plugin);
 * it may change or go in any release, and apps have no use for it — an app
 * hands its builder to `PinVault.applyTo`, which does all of this.
 *
 * React Native builds its OkHttp clients itself, some of them before
 * `PinVault.init` and one per request, so the plugin cannot pass them to
 * `applyTo` (which needs an initialised library and makes a socket factory
 * per call). It copies the pinned socket factory and the interceptors of one
 * `applyTo` client onto React Native's builders instead. Two parts of
 * `applyTo` cannot be copied that way — the connection specs and the cookie
 * jar wrapper are not interceptors — and they are exactly what keeps a
 * client off plain HTTP and stops a redirected WebSocket upgrade. This hands
 * them over as the one implementation `applyTo` itself uses.
 */
object BridgeNetworking {

    /**
     * Gives [builder] the parts of `PinVault.applyTo` that need neither an
     * initialised library nor a pin config:
     *
     *  - the redirect guard (a redirect to another origin takes neither the
     *    request's own headers nor its body along) and the WebSocket upgrade
     *    guard (an upgrade redirected to another origin fails), each added
     *    once however often this is called;
     *  - with [httpsOnly], no cleartext connection spec — the builder's TLS
     *    specs are kept — so `http://` and `ws://` fail before anything is
     *    sent;
     *  - with [wrapCookieJar], the wrapper around the builder's cookie jar
     *    through which a redirected upgrade is stopped BEFORE it is sent
     *    (without it the upgrade is only failed afterwards). The builder's
     *    own jar keeps working behind it. Pass false for a client whose
     *    `cookieJar` something else reads back by type (React Native's base
     *    client: `CookieJarContainer`), and set the builder's cookie jar
     *    before this call, not after.
     *
     * Set the builder's `sslSocketFactory` first: with [httpsOnly] or
     * [wrapCookieJar] a client is built from the builder to read what it
     * holds.
     */
    @JvmStatic
    fun hardenBuilder(builder: OkHttpClient.Builder, httpsOnly: Boolean, wrapCookieJar: Boolean) {
        builder.hardenHops(httpsOnly, wrapCookieJar)
        // First of the application interceptors: it must see what the JS code set,
        // before the attestation interceptor puts the library's token on.
        if (CallerHeaderGuard !in builder.interceptors()) builder.interceptors().add(0, CallerHeaderGuard)
    }

    /**
     * The headers JS / Dart may not set on a pinned request through the
     * platform's networking — what `PinVault.fetch` refuses too (review
     * 2026-12-12, F6): a `Host` names another site on the pinned connection
     * (with the device's client certificate and token on it), and
     * `PinVault-Token` / `PinVault-Proof` are the library's own. Only these
     * three: `Upgrade` / `Connection` are OkHttp's own on a WebSocket call, and
     * the network side always sees OkHttp's `Host`, so this is an application
     * interceptor.
     */
    val CALLER_REFUSED_HEADERS = listOf("Host", "PinVault-Token", "PinVault-Proof")

    private object CallerHeaderGuard : Interceptor {
        override fun intercept(chain: Interceptor.Chain): okhttp3.Response {
            val request = chain.request()
            callerRequestProblem(request)?.let { problem ->
                throw java.io.IOException("PinVault: a request through React Native's networking may not $problem")
            }
            return chain.proceed(request)
        }
    }

    private const val TOKEN_CHARS = "!#$%&'*+-.^_`|~"

    /** An RFC 9110 token: what a method and a header name are made of. */
    private fun isToken(text: String): Boolean =
        text.isNotEmpty() && text.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it in TOKEN_CHARS }

    /**
     * What is wrong with the method or the headers the JS code set, as the end
     * of the sentence "… may not …", or null (scan 2026-12-17).
     *
     * A check on three header names is not enough, because the text around
     * them reaches the wire as it is on an HTTP/1.1 connection:
     *  - React Native adds JS headers with `Headers.Builder.addUnsafeNonAscii`,
     *    which checks the name and takes the value unchanged; a value
     *    `"b\r\nHost: other"` wrote a `Host:` line of its own, ahead of
     *    OkHttp's, and no `Host` header was there to refuse;
     *  - `Request.Builder.method` takes any non-empty string, and the method
     *    opens the request line: `"GET /x HTTP/1.1\r\nHost: other\r\nX:"` wrote
     *    the request line and a `Host` of its own.
     * So the method and every name must be a token and no value may hold a
     * control character (a tab aside), before the names are judged. Text shown
     * in the message is cut down to its token characters.
     */
    internal fun callerRequestProblem(request: okhttp3.Request): String? {
        if (!isToken(request.method)) {
            return "use a method that is not an HTTP method ('${request.method.filter { isToken(it.toString()) }.take(16)}…'): " +
                "it would write text of its own into the request"
        }
        val headers = request.headers
        for (i in 0 until headers.size) {
            val name = headers.name(i)
            if (!isToken(name)) {
                return "set a header whose name is not a header name ('${name.filter { isToken(it.toString()) }.take(40)}…'): " +
                    "it would write text of its own into the request"
            }
            if (headers.value(i).any { (it < ' ' && it != '\t') || it == '\u007f' }) {
                return "set the $name header with a line break or another control character in its value"
            }
        }
        return CALLER_REFUSED_HEADERS.firstOrNull { request.header(it) != null }?.let { name ->
            "set the $name header (the library sets it, or it would name another site on the pinned connection)"
        }
    }

    /**
     * The config check `PinVault.applyTo` gives a WebSocket upgrade, for a
     * builder that copies only the network interceptors of an `applyTo`
     * client ([pinned]) — React Native's WebSocket client. OkHttp runs an
     * upgrade without network interceptors, so without this a `wss://`
     * socket opened after the config had expired, or after `reset()`.
     *
     * Throws [javax.net.ssl.SSLHandshakeException] when [request] is a
     * `wss://` upgrade [pinned]'s live config does not allow (none, expired,
     * host not covered); does nothing for any other request.
     */
    @JvmStatic
    fun checkWebSocketUpgrade(pinned: OkHttpClient, request: okhttp3.Request) {
        pinned.interceptors.filterIsInstance<io.github.umutcansu.pinvault.ssl.WebSocketConfigCheck>().forEach { it.check(request) }
    }
}
