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
 * What it does not do: compare the connection's certificates with the pins.
 * An application interceptor never sees the connection; a fresh handshake
 * is checked by the pinning trust manager, a reused connection or a resumed
 * TLS session is not re-checked (known gap, see CHANGELOG).
 *
 * One per pinning setup (`DynamicSSLManager.applyTo`), over that setup's config.
 */
internal class WebSocketConfigCheck(
    private val configProvider: () -> CertificateConfig?,
    /** The config when it may be used now (present, not expired), else a [CertificateException]. */
    private val requireUsable: (config: CertificateConfig?, hostname: String) -> CertificateConfig,
    /** Nothing when [CertificateConfig] covers the host (pins or managed roots), else a [CertificateException]. */
    private val requireCovered: (config: CertificateConfig, hostname: String, port: Int) -> Unit
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        check(chain.request())
        return chain.proceed(chain.request())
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
