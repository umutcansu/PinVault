import CryptoKit
import Foundation

/// Verifies ECDSA signatures on config payloads, signing-key sets and vault
/// files.
///
/// A signing key is an EC key on P-256, P-384 or P-521 (`SpkiKeys` says what a
/// key is, from its bytes). The signature is DER; the digest is SHA-256 or the
/// curve's own (SHA-384 for P-384, SHA-512 for P-521), so a signer that holds
/// a P-384 key where only SHA-384 can be asked for is verified as well as one
/// that signs everything with SHA-256.
///
/// The public key is compiled into the app (`signaturePublicKey`); the
/// private key lives on the config backend.
enum ConfigSignatureVerifier {

    private static let log = PinVaultLog.tag("ConfigSignatureVerifier")

    /// True when `signature` (Base64 DER) is a valid ECDSA signature of the
    /// UTF-8 bytes of `payload` by `publicKeyBase64` (Base64 SPKI).
    static func verify(payload: String, signature: String, publicKeyBase64: String) -> Bool {
        do {
            let valid = try verifyOrThrow(payload: payload, signature: signature, publicKeyBase64: publicKeyBase64)
            if valid {
                log.d("Config signature verified ✓")
            } else {
                log.e("Config signature verification FAILED")
            }
            return valid
        } catch {
            log.e("Config signature verification error", error)
            return false
        }
    }

    /// ``verify(payload:signature:publicKeyBase64:)`` without logging. Used
    /// when several keys are tried in turn (multi-key trust, m-of-n): a key
    /// that does not match is the expected case there.
    static func verifyQuietly(payload: String, signature: String, publicKeyBase64: String) -> Bool {
        (try? verifyOrThrow(payload: payload, signature: signature, publicKeyBase64: publicKeyBase64)) ?? false
    }

    private static func verifyOrThrow(payload: String, signature: String, publicKeyBase64: String) throws -> Bool {
        let key = try ECPublicKey(SpkiKeys.read(publicKeyBase64))
        guard let signatureBytes = AndroidBase64.decode(signature) else {
            throw SignatureError.malformed("signature is not Base64")
        }
        return try key.isValid(derSignature: signatureBytes, over: Data(payload.utf8))
    }

    /// One canonical text form per signing key: accepts Base64 (line breaks
    /// and PEM armour allowed) and gives the key's bytes as single-line Base64
    /// SPKI. Two spellings of the same key map to the same string, so key
    /// lists can be de-duplicated and compared safely. nil when it is not a
    /// key this library verifies with (`SpkiKeys`: an EC key on P-256, P-384
    /// or P-521, the curve named and the point uncompressed).
    static func canonicalKey(_ key: String) -> String? {
        let read = SpkiKeys.read(key)
        return read.keyClass.isSigningKey ? read.canonical : nil
    }

    /// Key id of a Base64 SPKI public key: Base64 of SHA-256 over the SPKI
    /// bytes — the shape of a TLS SPKI pin. nil when `publicKeyBase64` is not Base64.
    static func keyIdOf(_ publicKeyBase64: String) -> String? {
        AndroidBase64.decode(publicKeyBase64).map(Hashing.sha256Base64)
    }

    /// Verifies a vault file's content signature: the signed canonical binds
    /// key + version + SHA-256(plaintext), as the server's `signVaultFile`.
    /// The device verifies the plaintext it ends up with (after any E2E
    /// decrypt), so one signature covers every encryption mode.
    static func verifyVaultFile(key: String, version: Int, plaintext: Data, signature: String, publicKeyBase64: String) -> Bool {
        verify(payload: vaultCanonical(key: key, version: version, plaintext: plaintext), signature: signature, publicKeyBase64: publicKeyBase64)
    }

    /// The string a v1 vault file signature covers. It does not say which Config API the file belongs to.
    static func vaultCanonical(key: String, version: Int, plaintext: Data) -> String {
        "pinvault-vault-file:v1:\(key):\(version):\(Hashing.sha256Hex(plaintext))"
    }

    /// The string a v2 vault file signature covers: v1 plus the server-side
    /// Config API id, so a file signed for one Config API does not verify for
    /// another that shares the signing key.
    static func vaultCanonicalV2(configApiId: String, key: String, version: Int, plaintext: Data) -> String {
        "pinvault-vault-file:v2:\(configApiId):\(key):\(version):\(Hashing.sha256Hex(plaintext))"
    }

    enum SignatureError: Error, CustomStringConvertible {
        case malformed(String)

        var description: String {
            switch self {
            case .malformed(let reason): return "InvalidKeyException: \(reason)"
            }
        }
    }

    /// A signing key, verifying ECDSA signatures in DER form.
    private struct ECPublicKey {
        private enum Key {
            case p256(P256.Signing.PublicKey)
            case p384(P384.Signing.PublicKey)
            case p521(P521.Signing.PublicKey)
        }

        private let key: Key

        init(_ read: SpkiKeys.Read) throws {
            guard let point = read.point else { throw SignatureError.malformed("not a signing key (\(read.keyClass.rawValue))") }
            switch read.keyClass {
            case .ecP256: key = .p256(try P256.Signing.PublicKey(x963Representation: point))
            case .ecP384: key = .p384(try P384.Signing.PublicKey(x963Representation: point))
            case .ecP521: key = .p521(try P521.Signing.PublicKey(x963Representation: point))
            case .unknown, .malformed: throw SignatureError.malformed("not a signing key (\(read.keyClass.rawValue))")
            }
        }

        /// SHA-256 on every curve, or the curve's own digest (SHA-384 for
        /// P-384, SHA-512 for P-521). SHA-256 first: it is what servers sign
        /// with today.
        func isValid(derSignature: Data, over message: Data) throws -> Bool {
            switch key {
            case .p256(let key):
                let signature = try P256.Signing.ECDSASignature(derRepresentation: derSignature)
                return key.isValidSignature(signature, for: SHA256.hash(data: message))
            case .p384(let key):
                let signature = try P384.Signing.ECDSASignature(derRepresentation: derSignature)
                return key.isValidSignature(signature, for: SHA256.hash(data: message))
                    || key.isValidSignature(signature, for: SHA384.hash(data: message))
            case .p521(let key):
                let signature = try P521.Signing.ECDSASignature(derRepresentation: derSignature)
                return key.isValidSignature(signature, for: SHA256.hash(data: message))
                    || key.isValidSignature(signature, for: SHA512.hash(data: message))
            }
        }
    }
}

/// `android.util.Base64.decode(text, NO_WRAP)`, which the Kotlin verifier
/// uses for keys and signatures: the standard alphabet, characters outside it
/// skipped, padding optional; nil where Android throws "bad base-64".
enum AndroidBase64 {
    static func decode(_ text: String) -> Data? {
        var out = Data()
        var state = 0
        var value: UInt32 = 0
        for byte in text.utf8 {
            let digit = Self.digit(byte)
            switch state {
            case 0, 1:
                if let digit {
                    value = (value << 6) | digit
                    state += 1
                } else if byte == UInt8(ascii: "=") {
                    return nil
                }
            case 2:
                if let digit {
                    value = (value << 6) | digit
                    state = 3
                } else if byte == UInt8(ascii: "=") {
                    out.append(UInt8((value >> 4) & 0xFF))
                    state = 4
                }
            case 3:
                if let digit {
                    value = (value << 6) | digit
                    out.append(UInt8((value >> 16) & 0xFF))
                    out.append(UInt8((value >> 8) & 0xFF))
                    out.append(UInt8(value & 0xFF))
                    value = 0
                    state = 0
                } else if byte == UInt8(ascii: "=") {
                    out.append(UInt8((value >> 10) & 0xFF))
                    out.append(UInt8((value >> 2) & 0xFF))
                    state = 5
                }
            case 4:
                if byte == UInt8(ascii: "=") {
                    state = 5
                } else if digit != nil {
                    return nil
                }
            default:
                // After the padding only skipped characters may follow.
                if digit != nil || byte == UInt8(ascii: "=") { return nil }
            }
        }
        switch state {
        case 1, 4: return nil
        case 2: out.append(UInt8((value >> 4) & 0xFF))
        case 3:
            out.append(UInt8((value >> 10) & 0xFF))
            out.append(UInt8((value >> 2) & 0xFF))
        default: break
        }
        return out
    }

    private static func digit(_ c: UInt8) -> UInt32? {
        switch c {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"): return UInt32(c - UInt8(ascii: "A"))
        case UInt8(ascii: "a")...UInt8(ascii: "z"): return UInt32(c - UInt8(ascii: "a")) + 26
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return UInt32(c - UInt8(ascii: "0")) + 52
        case UInt8(ascii: "+"): return 62
        case UInt8(ascii: "/"): return 63
        default: return nil
        }
    }
}
