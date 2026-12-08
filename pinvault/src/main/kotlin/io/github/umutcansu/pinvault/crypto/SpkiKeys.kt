package io.github.umutcansu.pinvault.crypto

import java.io.ByteArrayOutputStream
import java.math.BigInteger

/**
 * What a public key (X.509 SubjectPublicKeyInfo) is to the signature check.
 *
 * The answer is decided here, from the bytes, before any provider sees the
 * key: providers disagree about what they read (a compressed point, a curve
 * written as explicit parameters, P-224 — and Android versions disagree with
 * each other), and the iOS library and the server have to give the same
 * answer for the same key. The shared cases are
 * `pinvault-ios/Tests/PinVaultTests/Fixtures/parity/spki-classes.json`.
 *
 * This rule is frozen in released apps:
 *  - [MALFORMED] is exactly what [SpkiKeys] calls so today. Nothing is ever
 *    added to it or taken from it.
 *  - A later library may only give a key that is [UNKNOWN] here a class of
 *    its own. A key that names a kind learned later and is not valid for it
 *    stays [UNKNOWN].
 *  - A kind is added so that each public key has one recognized encoding.
 */
internal enum class KeyClass(val label: String) {
    EC_P256("ec-p256"),
    EC_P384("ec-p384"),
    EC_P521("ec-p521"),

    /** A well-formed key of a kind this library does not verify with. Skipped in a signing-key set. */
    UNKNOWN("unknown"),

    /** Not a usable key of any kind. A signing-key set that holds one is refused. */
    MALFORMED("malformed");

    /** A key this library verifies signatures with. */
    val isSigningKey: Boolean get() = this == EC_P256 || this == EC_P384 || this == EC_P521
}

internal object SpkiKeys {

    /** A key as configured or received: its class and, unless [KeyClass.MALFORMED], its one text form. */
    class Read(val keyClass: KeyClass, val canonical: String?)

    private val MALFORMED = Read(KeyClass.MALFORMED, null)

    /**
     * Reads a key given as text: Base64, where line breaks and PEM armour
     * are allowed. The canonical text is the Base64 of the DER bytes on one
     * line; strict DER has one encoding per key, so two spellings of a key
     * give one string.
     *
     * Text to bytes, the same on every platform and with no Unicode rules:
     * the UTF-8 bytes are split at CR and LF; SP and TAB are stripped from
     * both ends of each line; empty lines and lines that start with `-----`
     * are dropped; the rest is joined and decoded by [decodeBase64].
     */
    fun read(text: String): Read {
        val der = decodeBase64(textBody(text).toByteArray(Charsets.UTF_8)) ?: return MALFORMED
        val keyClass = classify(der)
        return if (keyClass == KeyClass.MALFORMED) MALFORMED else Read(keyClass, encodeBase64(der))
    }

    /**
     * `SEQUENCE { SEQUENCE { OID, parameters? }, BIT STRING }` in strict DER,
     * nothing after it:
     *  - id-ecPublicKey with the curve named prime256v1 / secp384r1 /
     *    secp521r1 is that curve's class when the key is an uncompressed
     *    point on the curve, and [KeyClass.MALFORMED] when it is not;
     *  - id-ecPublicKey with anything but a curve name as its parameters
     *    (none, NULL, the curve written out) is [KeyClass.MALFORMED]: RFC 5480
     *    allows a named curve only, and no library will ever read the rest;
     *  - id-ecPublicKey with another curve's name, and every other algorithm,
     *    is [KeyClass.UNKNOWN];
     *  - anything that is not that structure is [KeyClass.MALFORMED].
     *
     * Object identifiers are compared as bytes and never decoded; the
     * parameters of an algorithm other than id-ecPublicKey are one element
     * whose content is not read.
     */
    fun classify(der: ByteArray): KeyClass {
        val outer = element(der, 0, der.size) ?: return KeyClass.MALFORMED
        if (outer.tag != SEQUENCE || outer.end != der.size) return KeyClass.MALFORMED

        val algorithm = element(der, outer.start, outer.end) ?: return KeyClass.MALFORMED
        if (algorithm.tag != SEQUENCE) return KeyClass.MALFORMED
        val key = element(der, algorithm.end, outer.end) ?: return KeyClass.MALFORMED
        if (key.tag != BIT_STRING || key.end != outer.end) return KeyClass.MALFORMED
        // First content byte = unused bits (must be none), then the key itself.
        if (key.end - key.start < 2 || der[key.start] != 0.toByte()) return KeyClass.MALFORMED

        val oid = element(der, algorithm.start, algorithm.end) ?: return KeyClass.MALFORMED
        if (oid.tag != OBJECT_IDENTIFIER || oid.end == oid.start) return KeyClass.MALFORMED
        val parameters = if (oid.end == algorithm.end) null else {
            element(der, oid.end, algorithm.end)?.takeIf { it.end == algorithm.end } ?: return KeyClass.MALFORMED
        }

        if (!contentEquals(der, oid, EC_PUBLIC_KEY)) return KeyClass.UNKNOWN
        if (parameters == null || parameters.tag != OBJECT_IDENTIFIER) return KeyClass.MALFORMED
        val curve = CURVES.firstOrNull { contentEquals(der, parameters, it.oid) } ?: return KeyClass.UNKNOWN
        return if (curve.holds(der, key.start + 1, key.end)) curve.keyClass else KeyClass.MALFORMED
    }

    // ── Text ─────────────────────────────────────────────────────────────

    /**
     * The lines of [text] that are not PEM armour, each without SP / TAB at
     * its ends, joined, and without the SP / TAB inside them: what is left is
     * Base64. Only CR and LF end a line and only SP and TAB are removed — the
     * same bytes on every platform, where "whitespace" and "line break" are
     * not the same sets.
     */
    fun textBody(text: String): String =
        text.split('\r', '\n')
            .map { it.trim(' ', '\t') }
            .filter { it.isNotEmpty() && !it.startsWith("-----") }
            .joinToString("")
            .filterNot { it == ' ' || it == '\t' }

    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    private const val PAD = '='.code.toByte()

    /**
     * Base64 as `android.util.Base64.decode` reads it, spelled out so the
     * server and the iOS library read the same bytes: the alphabet is
     * `A–Z a–z 0–9 + /`; every other byte except `=` is skipped; padding is
     * optional. Null (not Base64) when a data character follows padding, when
     * `=` comes before two characters of a group of four or a second `=`
     * is missing, or when one character is left over.
     */
    private fun decodeBase64(text: ByteArray): ByteArray? {
        val out = ByteArrayOutputStream(text.size * 3 / 4)
        var group = 0
        var count = 0          // data characters in the current group of four
        var padding = 0        // 0 none seen, 1 one "=" of two seen, 2 complete
        for (b in text) {
            val value = if (b == PAD) -2 else ALPHABET.indexOf(b.toInt().toChar()).takeIf { b >= 0 } ?: -1
            when {
                value == -1 -> continue
                padding == 2 -> return null
                padding == 1 -> if (value == -2) padding = 2 else return null
                value == -2 -> when (count) {
                    2 -> { out.write(group shr 4); count = 0; group = 0; padding = 1 }
                    3 -> { out.write(group shr 10); out.write(group shr 2); count = 0; group = 0; padding = 2 }
                    else -> return null
                }
                else -> {
                    group = (group shl 6) or value
                    if (++count == 4) {
                        out.write(group shr 16); out.write(group shr 8); out.write(group)
                        count = 0
                        group = 0
                    }
                }
            }
        }
        if (padding == 1) return null
        when (count) {
            1 -> return null
            2 -> out.write(group shr 4)
            3 -> { out.write(group shr 10); out.write(group shr 2) }
        }
        return out.toByteArray()
    }

    /** Standard Base64 with `=` padding, on one line. */
    private fun encodeBase64(bytes: ByteArray): String {
        val out = StringBuilder((bytes.size + 2) / 3 * 4)
        var i = 0
        while (i + 3 <= bytes.size) {
            val group = ((bytes[i].toInt() and 0xFF) shl 16) or ((bytes[i + 1].toInt() and 0xFF) shl 8) or (bytes[i + 2].toInt() and 0xFF)
            out.append(ALPHABET[group shr 18]).append(ALPHABET[(group shr 12) and 0x3F])
                .append(ALPHABET[(group shr 6) and 0x3F]).append(ALPHABET[group and 0x3F])
            i += 3
        }
        when (bytes.size - i) {
            1 -> {
                val group = (bytes[i].toInt() and 0xFF) shl 4
                out.append(ALPHABET[group shr 6]).append(ALPHABET[group and 0x3F]).append("==")
            }
            2 -> {
                val group = (((bytes[i].toInt() and 0xFF) shl 8) or (bytes[i + 1].toInt() and 0xFF)) shl 2
                out.append(ALPHABET[group shr 12]).append(ALPHABET[(group shr 6) and 0x3F]).append(ALPHABET[group and 0x3F]).append('=')
            }
        }
        return out.toString()
    }

    // ── DER ──────────────────────────────────────────────────────────────

    private const val SEQUENCE = 0x30
    private const val BIT_STRING = 0x03
    private const val OBJECT_IDENTIFIER = 0x06

    /** One element: its tag and where its content starts and ends. */
    private class Element(val tag: Int, val start: Int, val end: Int)

    /**
     * The element that starts at [at] and lies within [limit], or null: a
     * one-byte tag, and a definite length in the shortest form (at most three
     * length bytes).
     */
    private fun element(der: ByteArray, at: Int, limit: Int): Element? {
        if (at + 2 > limit) return null
        val tag = der[at].toInt() and 0xFF
        if (tag and 0x1F == 0x1F) return null
        val first = der[at + 1].toInt() and 0xFF
        var start = at + 2
        val length = when {
            first < 0x80 -> first
            first == 0x81 -> {
                if (start + 1 > limit) return null
                val value = der[start].toInt() and 0xFF
                start += 1
                if (value < 0x80) return null
                value
            }
            first == 0x82 -> {
                if (start + 2 > limit) return null
                val value = ((der[start].toInt() and 0xFF) shl 8) or (der[start + 1].toInt() and 0xFF)
                start += 2
                if (value < 0x100) return null
                value
            }
            first == 0x83 -> {
                if (start + 3 > limit) return null
                val value = ((der[start].toInt() and 0xFF) shl 16) or
                    ((der[start + 1].toInt() and 0xFF) shl 8) or (der[start + 2].toInt() and 0xFF)
                start += 3
                if (value < 0x10000) return null
                value
            }
            else -> return null
        }
        if (length > limit - start) return null
        return Element(tag, start, start + length)
    }

    private fun contentEquals(der: ByteArray, element: Element, expected: ByteArray): Boolean {
        if (element.end - element.start != expected.size) return false
        for (i in expected.indices) if (der[element.start + i] != expected[i]) return false
        return true
    }

    // ── Curves ───────────────────────────────────────────────────────────

    /** A curve y² = x³ − 3x + b over the prime field [p], named by [oid]. */
    internal class Curve(val keyClass: KeyClass, val oid: ByteArray, val p: BigInteger, val b: BigInteger) {
        private val coordinateBytes = (p.bitLength() + 7) / 8

        /** Whether the bytes are `04 || X || Y` of the full width, with X and Y below [p] and the point on the curve. */
        fun holds(der: ByteArray, from: Int, to: Int): Boolean {
            if (to - from != 1 + 2 * coordinateBytes || der[from] != 0x04.toByte()) return false
            val x = BigInteger(1, der.copyOfRange(from + 1, from + 1 + coordinateBytes))
            val y = BigInteger(1, der.copyOfRange(from + 1 + coordinateBytes, to))
            if (x >= p || y >= p) return false
            val right = x.multiply(x).multiply(x).subtract(x.multiply(THREE)).add(b).mod(p)
            return y.multiply(y).mod(p) == right
        }
    }

    private val THREE = BigInteger.valueOf(3)

    private fun bytes(hex: String) = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

    /** 1.2.840.10045.2.1 */
    private val EC_PUBLIC_KEY = bytes("2A8648CE3D0201")

    internal val CURVES = listOf(
        // prime256v1, 1.2.840.10045.3.1.7
        Curve(
            KeyClass.EC_P256, bytes("2A8648CE3D030107"),
            BigInteger("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16),
            BigInteger("5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16),
        ),
        // secp384r1, 1.3.132.0.34
        Curve(
            KeyClass.EC_P384, bytes("2B81040022"),
            BigInteger("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF", 16),
            BigInteger("B3312FA7E23EE7E4988E056BE3F82D19181D9C6EFE8141120314088F5013875AC656398D8A2ED19D2A85C8EDD3EC2AEF", 16),
        ),
        // secp521r1, 1.3.132.0.35
        Curve(
            KeyClass.EC_P521, bytes("2B81040023"),
            BigInteger.ONE.shiftLeft(521).subtract(BigInteger.ONE),
            BigInteger(
                "0051953EB9618E1C9A1F929A21A0B68540EEA2DA725B99B315F3B8B489918EF109E156193951EC7E937B1652C0BD3BB1BF" +
                    "073573DF883D2C34F1EF451FD46B503F00",
                16
            ),
        ),
    )
}
