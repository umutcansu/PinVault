package io.github.umutcansu.pinvault.config

/**
 * What a scanned QR code or an opened link hands the app for enrollment: the
 * enrollment token, or an enrollment policy code, and nothing else.
 *
 * ```kotlin
 * val link = EnrollmentLink.parse(scannedText) ?: return showError()
 * val result = PinVault.enrollForResult(context, link.value)
 * ```
 *
 * Accepted: the bare value (the panel's QR shows a policy code as it is),
 * `pinvault-enroll:<value>` and `pinvault://enroll?token=<value>`. The value is
 * 8–128 characters of `A–Z a–z 0–9 - _` (tokens are base64url, codes Crockford base32). Everything else is refused (null): a
 * link that also carries an address, a pin or a second token, a fragment,
 * another scheme, percent-escapes. Where the device connects to comes from the
 * app's security file or code, never from a QR code — a planted QR may at most
 * hand over a token, and the verification code the app shows
 * ([io.github.umutcansu.pinvault.PinVault.enrollmentVerificationCode]) is what
 * the administrator compares before approving.
 *
 * A link can be opened by any app or web page: ask the user before enrolling
 * with a value that arrived by a link. Shared rules: parity fixture
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/enrollment-link.json`.
 */
class EnrollmentLink private constructor(
    /** The token or code, to pass to `enrollForResult`. A secret: do not log it. */
    val value: String,
) {
    override fun toString(): String = "EnrollmentLink(value=****)"
    override fun equals(other: Any?): Boolean = other is EnrollmentLink && other.value == value
    override fun hashCode(): Int = value.hashCode()

    companion object {
        private const val SCHEME_PREFIX = "pinvault-enroll:"
        private const val LINK_PREFIX = "pinvault://enroll?token="
        private val VALUE = Regex("[A-Za-z0-9_-]{8,128}")

        /** The token or code in [text], or null when [text] is anything else. */
        @JvmStatic
        fun parse(text: String): EnrollmentLink? {
            val trimmed = text.trim()
            val value = when {
                trimmed.startsWith(SCHEME_PREFIX, ignoreCase = true) -> trimmed.substring(SCHEME_PREFIX.length)
                trimmed.startsWith(LINK_PREFIX, ignoreCase = true) -> trimmed.substring(LINK_PREFIX.length)
                else -> trimmed
            }
            return if (VALUE.matches(value)) EnrollmentLink(value) else null
        }
    }
}
