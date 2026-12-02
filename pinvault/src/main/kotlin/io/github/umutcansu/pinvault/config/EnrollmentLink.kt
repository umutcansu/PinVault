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
 * `pinvault-enroll:<value>` and `pinvault://enroll?token=<value>` (prefixes and the
 * parameter name in any ASCII case). The value is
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

        /**
         * The token or code in [text], or null when [text] is anything else.
         *
         * Only space, TAB, CR and LF around it are dropped, and the prefixes
         * are compared with ASCII-only case folding: Kotlin's `trim()` and
         * `ignoreCase` follow Unicode (U+001C counts as whitespace, `İ` and
         * U+212A KELVIN SIGN fold to `i` and `k`) and Swift's differ, so the
         * same scanned text would be a link on one platform and not on the
         * other.
         */
        @JvmStatic
        fun parse(text: String): EnrollmentLink? {
            val trimmed = text.trim { it == ' ' || it == '\t' || it == '\r' || it == '\n' }
            val value = when {
                startsWithAsciiIgnoringCase(trimmed, SCHEME_PREFIX) -> trimmed.substring(SCHEME_PREFIX.length)
                startsWithAsciiIgnoringCase(trimmed, LINK_PREFIX) -> trimmed.substring(LINK_PREFIX.length)
                else -> trimmed
            }
            return if (VALUE.matches(value)) EnrollmentLink(value) else null
        }

        /** [text] starts with the ASCII [prefix], letters compared without case and only A-Z against a-z. */
        private fun startsWithAsciiIgnoringCase(text: String, prefix: String): Boolean {
            if (text.length < prefix.length) return false
            for (i in prefix.indices) {
                if (asciiLower(text[i]) != asciiLower(prefix[i])) return false
            }
            return true
        }

        private fun asciiLower(c: Char): Char = if (c in 'A'..'Z') c + ('a' - 'A') else c
    }
}
