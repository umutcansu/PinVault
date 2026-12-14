package io.github.umutcansu.pinvault.api

import okhttp3.Interceptor
import okhttp3.Response
import timber.log.Timber

/**
 * Spots the server's "this identity is revoked" answer on any request of a
 * Config API — config, scoped config, vault files, device key registration,
 * reports — not only on renewal.
 *
 * An mTLS listener answers a revoked identity `403 {"error":"reenroll_required"}`
 * on every request. Only the renewal endpoint used to read it, so a revoked
 * device kept running on its stored config until its renewal came due.
 *
 * The listener also gets the client certificate the connection presented
 * (from the TLS handshake of the response), or null when it presented none.
 * The answer itself is not signed: what may follow from it depends on
 * whether the server was looking at this device's identity when it gave it
 * (see `ConfigApiClient`: vault files are wiped only then).
 *
 * It also spots `403 {"error":"device_identity_mismatch"}`: the server knows
 * the certificate, but not as the certificate of the device id the request
 * named (another enrollment proved that id, `DEVICE_ID_BINDING=proven` with
 * an unbound enrollment, or a device id that changed under the certificate).
 * Only the connection's presented certificate is passed on; the client
 * decides what it means ([ClientCertRenewalStatus.DEVICE_ID_NOT_BOUND]).
 *
 * The response goes on untouched: the body is peeked, not consumed.
 */
internal class ReenrollRequiredInterceptor(
    // First, so a trailing lambda is still the re-enroll listener.
    private val onDeviceIdNotBound: ((presented: java.security.cert.X509Certificate?) -> Unit)? = null,
    private val onReenrollRequired: (reason: String, presented: java.security.cert.X509Certificate?) -> Unit
) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        val response = chain.proceed(chain.request())
        if (response.code != 403) return response
        val json = body(response) ?: return response
        val presented = { response.handshake?.localCertificates?.firstOrNull() as? java.security.cert.X509Certificate }
        when (json.optString("error")) {
            REENROLL_REQUIRED -> try {
                onReenrollRequired(json.optString("message").ifBlank { REENROLL_REQUIRED }, presented())
            } catch (e: Exception) {
                Timber.w(e, "reenroll_required listener threw — ignoring")
            }
            DEVICE_IDENTITY_MISMATCH -> try {
                onDeviceIdNotBound?.invoke(presented())
            } catch (e: Exception) {
                Timber.w(e, "device_identity_mismatch listener threw — ignoring")
            }
        }
        return response
    }

    /** The first 8 KiB of the body as a JSON object; null when it is not one. */
    private fun body(response: Response): org.json.JSONObject? = try {
        org.json.JSONObject(response.peekBody(MAX_PEEK_BYTES).string())
    } catch (_: Exception) {
        null
    }

    internal companion object {
        const val MAX_PEEK_BYTES = 8L * 1024
        const val DEVICE_IDENTITY_MISMATCH = "device_identity_mismatch"
    }
}
