package com.example.pinvault.server.plugin

import io.ktor.server.netty.NettyApplicationEngine

/**
 * HTTP/1.1 only, for the listener browsers use: the management API and its
 * dashboard (`MANAGEMENT_HTTPS_PORT`).
 *
 * Ktor 3.1.3's Netty HTTP/2 handler ends a request body only on a DATA frame
 * that carries END_STREAM; END_STREAM on the HEADERS frame is not looked at.
 * A browser sends a request without a body as that one HEADERS frame — the
 * dashboard's "Renew (same key)", "Rotate to backup", every DELETE — so a
 * handler (or the approval gate) reading the body waits until the browser
 * gives up, and the cancelled stream was logged as a 500. OkHttp sends an
 * empty DATA frame after the headers, so the device listeners do not meet it.
 *
 * `Http2BodylessRequestTest` shows the behaviour on a real socket; once a
 * Ktor version answers it, HTTP/2 can come back here.
 */
internal fun NettyApplicationEngine.Configuration.http1Only() {
    enableHttp2 = false
}
