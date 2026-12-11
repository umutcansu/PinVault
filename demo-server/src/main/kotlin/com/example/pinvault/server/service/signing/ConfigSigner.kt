package com.example.pinvault.server.service.signing

import java.security.KeyFactory
import java.security.MessageDigest
import java.security.PublicKey
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * Produces ECDSA signatures for config payloads, vault files and anything
 * else a device verifies: a P-256 key and SHA-256 unless the operator chose
 * otherwise ([keyClass], [digest]).
 *
 * The server never needs more than this from a key: devices only ever hold
 * the public half, so where the private half lives is the operator's choice.
 * Three implementations ship with the reference server, selected with
 * `CONFIG_SIGNERS`:
 *
 *  - [LocalFileSigner] (`local`, the default): a key file in the data
 *    directory, optionally encrypted at rest with `SIGNING_KEY_PASSWORD`.
 *  - [Pkcs11Signer] (`pkcs11`): a key inside an HSM (or SoftHSM for testing)
 *    that is generated there and can never be read out.
 *  - [CommandSigner] (`command`): any external signer — a cloud KMS CLI, a
 *    Vault transit call, a signing service on another host — reached through
 *    a command that reads the bytes to sign on stdin.
 *
 * Several signers at once give every document several signatures, which is
 * what a device configured with `requiredSignatures(n)` needs.
 */
interface ConfigSigner {
    /** The `CONFIG_SIGNERS` entry this signer came from, e.g. `local` or `command:kms`. */
    val name: String

    /** `local`, `pkcs11` or `command`. */
    val type: String

    /** One line for the dashboard and logs. Never contains secrets. */
    val description: String

    /** Base64 X.509 SubjectPublicKeyInfo — the value devices embed. */
    val publicKeyBase64: String

    /** Base64 SHA-256 over the SubjectPublicKeyInfo (same shape as a TLS SPKI pin). */
    val keyId: String get() = SigningKeys.keyIdOf(publicKeyBase64)

    /** What the devices' key reader makes of [publicKeyBase64]: `ec-p256`, `ec-p384` or `ec-p521` for a key that may sign. */
    val keyClass: KeyClass get() = SigningKeys.keyClassOf(publicKeyBase64)

    /** The digest [sign] uses: SHA-256, or the curve's own when the signer's digest setting is `curve`. */
    val digest: SignatureDigest get() = SignatureDigest.SHA256

    /** A DER-encoded ECDSA signature over [data], made with [digest]. */
    fun sign(data: ByteArray): ByteArray
}

/**
 * The curve of a key this server generates (`SIGNING_KEY_CURVE`,
 * `PKCS11_KEY_CURVE`). Read only when a key is made: a key that exists is
 * used as it is, whatever curve it is on.
 */
enum class SigningCurve(val setting: String, val jdkName: String, val keyClass: KeyClass) {
    P256("P-256", "secp256r1", KeyClass.EC_P256),
    P384("P-384", "secp384r1", KeyClass.EC_P384);

    companion object {
        /** [text] as a curve (unset or blank = P-256); [variable] names the setting in the error. */
        fun parse(text: String?, variable: String): SigningCurve {
            val value = text?.trim().orEmpty()
            if (value.isEmpty()) return P256
            return entries.firstOrNull { it.setting.equals(value, ignoreCase = true) }
                ?: throw IllegalArgumentException("$variable must be P-256 or P-384 (got '${value.take(32)}')")
        }
    }
}

/** Helpers shared by the signers and the routes that talk about keys. */
object SigningKeys {

    fun keyIdOf(publicKeyBase64: String): String =
        Base64.getEncoder().encodeToString(
            MessageDigest.getInstance("SHA-256").digest(Base64.getDecoder().decode(publicKeyBase64))
        )

    /**
     * Parses a Base64 X.509 key, or a PEM `PUBLIC KEY` block. Only a key the
     * Android and iOS libraries verify with is read ([SpkiKeys]: EC P-256,
     * P-384 or P-521, the curve named, the point uncompressed and on the
     * curve): a signing or recovery key the devices would skip or refuse must
     * not be configured here.
     */
    fun decodePublicKey(text: String): PublicKey {
        val key = SpkiKeys.read(text)
        require(key.keyClass.isSigningKey) {
            "not an EC P-256, P-384 or P-521 public key with a named curve and an uncompressed point (${key.keyClass.label}). " +
                KeyForms.advice(text)
        }
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(Base64.getDecoder().decode(key.canonical)))
    }

    fun base64Of(publicKey: PublicKey): String = Base64.getEncoder().encodeToString(publicKey.encoded)

    /** One text form per key (PEM or Base64 in, single-line Base64 X.509 out), so keys can be compared. */
    fun canonical(text: String): String = base64Of(decodePublicKey(text))

    /** True when [derSignature] over [data] verifies with [publicKey] and [digest] (SHA-256 unless said otherwise). */
    fun verify(
        publicKey: PublicKey, data: ByteArray, derSignature: ByteArray, digest: SignatureDigest = SignatureDigest.SHA256
    ): Boolean = try {
        Signature.getInstance(digest.jca).run {
            initVerify(publicKey)
            update(data)
            verify(derSignature)
        }
    } catch (_: Exception) {
        false
    }

    /** The key class of [publicKeyBase64] as the devices read it ([SpkiKeys]). */
    fun keyClassOf(publicKeyBase64: String): KeyClass = SpkiKeys.read(publicKeyBase64).keyClass

    /** Bytes of one coordinate, and of r and of s in the fixed-width signature form. */
    fun fieldBytes(keyClass: KeyClass): Int = when (keyClass) {
        KeyClass.EC_P256 -> 32
        KeyClass.EC_P384 -> 48
        KeyClass.EC_P521 -> 66
        else -> throw IllegalArgumentException("not a signing key (${keyClass.label})")
    }

    /**
     * What an external signer printed, as the signatures it may mean: Base64
     * (on one line or several) or raw bytes, in DER or in the fixed-width r||s form (IEEE P1363) some
     * KMS and PKCS#11 tools emit. Every candidate comes back as minimal DER,
     * the only form devices verify.
     *
     * The curve decides what is read: r||s must be exactly twice the field
     * size ([fieldBytes]: 64, 96 or 132 bytes), and DER is read strictly — a
     * SEQUENCE of two positive, minimally written INTEGERs no longer than the
     * field, nothing after it. An output can pass as both (one r||s signature
     * in 256 begins with 0x30, and the old rule then took it for DER and the
     * signing failed), so both come back, DER first: the caller keeps the one
     * that verifies with the signer's key. Empty when the output is neither.
     */
    fun signatureCandidates(output: ByteArray, keyClass: KeyClass): List<ByteArray> {
        val field = fieldBytes(keyClass)
        // Base64 may come in lines (`openssl base64` breaks at 64 characters, `base64` on Linux at 76).
        val text = String(output, Charsets.ISO_8859_1).filterNot { it == '\n' || it == '\r' || it == ' ' || it == '\t' }
        val decoded = try {
            if (text.isNotEmpty() && text.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/' || it == '=' }) {
                Base64.getDecoder().decode(text)
            } else null
        } catch (_: IllegalArgumentException) {
            null
        }
        // A raw signature can be made of Base64 characters only; the text reading comes first, as it always has.
        return listOfNotNull(decoded, output).distinctBy { it.toList() }.flatMap { bytes ->
            listOfNotNull(
                derIntegers(bytes, field)?.let { (r, s) -> derOf(r, s) },
                bytes.takeIf { it.size == 2 * field }?.let { derOf(it.copyOfRange(0, field), it.copyOfRange(field, 2 * field)) }
            )
        }.distinctBy { it.toList() }
    }

    /** The first reading of [output] ([signatureCandidates]); for a caller that cannot verify. */
    fun normalizeSignature(output: ByteArray, keyClass: KeyClass = KeyClass.EC_P256): ByteArray =
        signatureCandidates(output, keyClass).firstOrNull()
            ?: throw IllegalArgumentException(
                "signer output is neither a DER nor a ${2 * fieldBytes(keyClass)}-byte r||s ECDSA signature (${keyClass.label})"
            )

    /** IEEE P1363 (r||s, each [fieldBytes] long) → ASN.1 DER SEQUENCE { r, s }. */
    fun p1363ToDer(raw: ByteArray, keyClass: KeyClass = KeyClass.EC_P256): ByteArray {
        val field = fieldBytes(keyClass)
        require(raw.size == 2 * field) { "expected ${2 * field} bytes, got ${raw.size}" }
        return derOf(raw.copyOfRange(0, field), raw.copyOfRange(field, 2 * field))
    }

    /** SEQUENCE { INTEGER r, INTEGER s } with both written minimally; [r] and [s] are unsigned big-endian. */
    private fun derOf(r: ByteArray, s: ByteArray): ByteArray {
        fun integer(part: ByteArray): ByteArray {
            var start = 0
            while (start < part.size - 1 && part[start] == 0.toByte()) start++
            var value = part.copyOfRange(start, part.size)
            if (value[0].toInt() and 0x80 != 0) value = byteArrayOf(0) + value
            return byteArrayOf(0x02) + derLength(value.size) + value
        }
        val body = integer(r) + integer(s)
        return byteArrayOf(0x30) + derLength(body.size) + body
    }

    /** DER length octets: short form below 128, else the shortest long form (P-521 needs 0x81). */
    private fun derLength(length: Int): ByteArray = when {
        length < 0x80 -> byteArrayOf(length.toByte())
        length < 0x100 -> byteArrayOf(0x81.toByte(), length.toByte())
        else -> byteArrayOf(0x82.toByte(), (length shr 8).toByte(), length.toByte())
    }

    /**
     * r and s (unsigned, without the sign octet) when [der] is exactly one
     * strict DER ECDSA signature for a curve whose field is [field] bytes;
     * null otherwise. Zero and negative values are not signatures.
     */
    private fun derIntegers(der: ByteArray, field: Int): Pair<ByteArray, ByteArray>? {
        var at = 0
        fun length(): Int? {
            if (at >= der.size) return null
            val first = der[at++].toInt() and 0xFF
            if (first < 0x80) return first
            // DER: the shortest form only.
            if (first != 0x81 || at >= der.size) return null
            val value = der[at++].toInt() and 0xFF
            return value.takeIf { it >= 0x80 }
        }
        fun integer(): ByteArray? {
            if (at >= der.size || der[at++] != 0x02.toByte()) return null
            val size = length() ?: return null
            if (size == 0 || at + size > der.size) return null
            val value = der.copyOfRange(at, at + size)
            at += size
            if (value[0].toInt() and 0x80 != 0) return null                                        // negative
            if (size > 1 && value[0] == 0.toByte() && value[1].toInt() and 0x80 == 0) return null  // not minimal
            val unsigned = if (value[0] == 0.toByte() && size > 1) value.copyOfRange(1, size) else value
            if (unsigned.size > field || unsigned.all { it == 0.toByte() }) return null
            return unsigned
        }
        if (der.isEmpty() || der[at++] != 0x30.toByte()) return null
        val body = length() ?: return null
        if (at + body != der.size) return null
        val r = integer() ?: return null
        val s = integer() ?: return null
        return if (at == der.size) r to s else null
    }
}

/**
 * The digest of a signature. SHA-256 is what every released library verifies,
 * on every curve; the curve's own digest (SHA-384 with P-384, SHA-512 with
 * P-521) is verified by libraries from 2.18.0 on only.
 */
enum class SignatureDigest(val setting: String, val jca: String, val hash: String) {
    SHA256("sha256", "SHA256withECDSA", "SHA-256"),
    SHA384("sha384", "SHA384withECDSA", "SHA-384"),
    SHA512("sha512", "SHA512withECDSA", "SHA-512");

    companion object {
        /** The digest that belongs to the curve of [keyClass]: SHA-256, SHA-384 or SHA-512. */
        fun ofCurve(keyClass: KeyClass): SignatureDigest = when (keyClass) {
            KeyClass.EC_P256 -> SHA256
            KeyClass.EC_P384 -> SHA384
            KeyClass.EC_P521 -> SHA512
            else -> throw IllegalArgumentException("not a signing key (${keyClass.label})")
        }
    }
}

/**
 * What a signer's digest setting says (`SIGNING_KEY_DIGEST`, `PKCS11_DIGEST`,
 * `SIGNER_DIGEST`): `sha256` (the default) or `curve`, the digest that
 * belongs to the key's curve. Two values and no pair that cannot be: the
 * digest follows the key, also when "regenerate" puts it on another curve.
 * `curve` is for a key whose holder signs with nothing else (a cloud KMS
 * binds a P-384 key to SHA-384); apps built with a library up to 2.17.1
 * refuse those signatures.
 */
enum class DigestSetting(val setting: String) {
    SHA256("sha256"),
    CURVE("curve");

    fun of(keyClass: KeyClass): SignatureDigest = when (this) {
        SHA256 -> SignatureDigest.SHA256
        CURVE -> SignatureDigest.ofCurve(keyClass)
    }

    companion object {
        /** [text] as a setting (unset or blank = sha256); [variable] names the setting in the error. */
        fun parse(text: String?, variable: String): DigestSetting {
            val value = text?.trim()?.lowercase().orEmpty()
            if (value.isEmpty()) return SHA256
            return entries.firstOrNull { it.setting == value }
                ?: throw IllegalArgumentException("$variable must be sha256 or curve (got '${text!!.trim().take(32)}')")
        }
    }
}
