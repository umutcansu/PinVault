package io.github.umutcansu.pinvault.ssl

import io.github.umutcansu.pinvault.model.CertificateConfig
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.Response
import timber.log.Timber
import java.security.cert.CertificateException
import javax.net.ssl.SSLHandshakeException

/**
 * OkHttp APPLICATION interceptor: the config check of [PinnedConnectionInterceptor]
 * for a WebSocket upgrade, which OkHttp runs without network interceptors
 * (`RealCall`: `if (!forWebSocket) interceptors += client.networkInterceptors`).
 *
 * Without it an upgrade went out over a pooled connection — or a new one
 * that resumed a cached TLS session — with no check at all: after the config
 * had expired, or after `reset()`, a `wss://` socket still opened. Before the
 * upgrade is sent this asks the live config what a request would be asked:
 * is there one, is it within `expiresAt` (plus grace), does it pin the host
 * (or name managed trust roots for it). A refusal fails the upgrade the way a
 * failed handshake fails a request: an [SSLHandshakeException] whose cause is
 * the [CertificateException]; a WebSocket listener gets it in `onFailure`.
 *
 * An application interceptor never sees the connection, so it cannot compare
 * the connection's certificates with the pins as [PinnedConnectionInterceptor]
 * does. Instead the upgrade never rides a connection made under other pins:
 * those are closed first ([beforeUpgrade]; OkHttp shares pooled connections
 * with an upgrade only on an HTTP/1.1-only client), and a new one is a full
 * handshake — a pin change gives the socket factory a fresh SSLContext, so
 * no TLS session made under the old pins is resumed.
 *
 * One per pinning setup (`DynamicSSLManager.applyTo`), over that setup's config.
 */
internal class WebSocketConfigCheck(
    private val configProvider: () -> CertificateConfig?,
    /** The config when it may be used now (present, not expired), else a [CertificateException]. */
    private val requireUsable: (config: CertificateConfig?, hostname: String) -> CertificateConfig,
    /** Nothing when [CertificateConfig] covers the host (pins or managed roots), else a [CertificateException]. */
    private val requireCovered: (config: CertificateConfig, hostname: String, port: Int) -> Unit,
    /**
     * Before an upgrade goes out: closes the idle connections of the call's
     * pool made under pins (or an identity) changed since — the upgrade must
     * not take one of them ([DynamicSSLManager.retireStaleConnections]).
     */
    private val beforeUpgrade: (okhttp3.Call) -> Unit = { }
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        check(request)
        if (request.isHttps && isUpgrade(request)) beforeUpgrade(chain.call())
        return chain.proceed(request)
    }

    /** Throws [SSLHandshakeException] when [request] is a `wss://` upgrade the live config does not allow. */
    fun check(request: Request) {
        if (!request.isHttps || !isUpgrade(request)) return
        val host = request.url.host
        try {
            requireCovered(requireUsable(configProvider(), host), host, request.url.port)
        } catch (e: CertificateException) {
            Timber.w("WebSocket upgrade to %s refused: %s", host, e.message)
            throw SSLHandshakeException(e.message).apply { initCause(e) }
        }
    }

    private fun isUpgrade(request: Request): Boolean =
        request.headers("Upgrade").any { it.trim().equals("websocket", ignoreCase = true) }
}
