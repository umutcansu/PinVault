package com.example.pinvault.demo.networklibraries

import com.android.volley.AuthFailureError
import com.android.volley.Header
import com.android.volley.Request
import com.android.volley.toolbox.BaseHttpStack
import com.android.volley.toolbox.HttpResponse
import io.github.umutcansu.pinvault.PinVault
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import java.util.concurrent.TimeUnit

/**
 * Volley over PinVault's pinned OkHttp client: pin check on every request,
 * attestation token, and pin-mismatch recovery (a request that meets a
 * changed certificate is retried once the new config is in). Copy this file
 * into your app; it is the code the README shows.
 *
 * ```
 * // after PinVault.init(...) returned InitResult.Ready
 * val queue = Volley.newRequestQueue(context, PinVaultStack())
 * ```
 *
 * Volley's default stack (`HurlStack`, `HttpsURLConnection`) is NOT pinned.
 */
class PinVaultStack(
    private val client: OkHttpClient = PinVault.getClient(),
) : BaseHttpStack() {

    @Throws(java.io.IOException::class, AuthFailureError::class)
    override fun executeRequest(request: Request<*>, additionalHeaders: Map<String, String>): HttpResponse {
        val builder = okhttp3.Request.Builder().url(request.url)
        (request.headers + additionalHeaders).forEach { (name, value) -> builder.header(name, value) }
        val body: RequestBody? = request.body?.toRequestBody(request.bodyContentType.toMediaTypeOrNull())
        when (request.method) {
            Request.Method.DEPRECATED_GET_OR_POST -> if (body != null) builder.post(body) else builder.get()
            Request.Method.GET -> builder.get()
            Request.Method.HEAD -> builder.head()
            Request.Method.DELETE -> builder.delete(body)
            Request.Method.POST -> builder.post(body ?: EMPTY)
            Request.Method.PUT -> builder.put(body ?: EMPTY)
            Request.Method.PATCH -> builder.patch(body ?: EMPTY)
            Request.Method.OPTIONS -> builder.method("OPTIONS", null)
            Request.Method.TRACE -> builder.method("TRACE", null)
            else -> throw IllegalStateException("Unknown Volley method ${request.method}")
        }

        // newBuilder() keeps the pinned socket factory, the per-request re-check
        // and the recovery interceptor; only the timeouts are Volley's.
        val timeoutMs = request.timeoutMs.toLong()
        val call = client.newBuilder()
            .connectTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .readTimeout(timeoutMs, TimeUnit.MILLISECONDS)
            .build()
            .newCall(builder.build())
        val response = call.execute() // IOException (pin mismatch included) → Volley's NoConnectionError

        val headers = response.headers.map { (name, value) -> Header(name, value) }
        val responseBody = response.body
        if (responseBody == null || request.method == Request.Method.HEAD) {
            response.close()
            return HttpResponse(response.code, headers)
        }
        // Volley reads the stream and closes it.
        return HttpResponse(response.code, headers, responseBody.contentLength().toInt(), responseBody.byteStream())
    }

    private companion object {
        val EMPTY = ByteArray(0).toRequestBody(null)
    }
}
