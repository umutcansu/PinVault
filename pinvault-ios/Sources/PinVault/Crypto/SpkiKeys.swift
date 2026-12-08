import CryptoKit
import Foundation

/// What a public key (X.509 SubjectPublicKeyInfo) is to the signature check.
///
/// The answer is decided here, from the bytes: the Android library and the
/// server have to give the same answer for the same key, and their providers
/// do not agree about what they read (a compressed point, a curve written as
/// explicit parameters, P-224). The shared cases are
/// `Fixtures/parity/spki-classes.json`.
///
/// This rule is frozen in released apps:
///  - `malformed` is exactly what `SpkiKeys` calls so today. Nothing is ever
///    added to it or taken from it.
///  - A later library may only give a key that is `unknown` here a class of
///    its own. A key that names a kind learned later and is not valid for it
///    stays `unknown`.
///  - A kind is added so that each public key has one recognized encoding.
enum KeyClass: String, Equatable {
    case ecP256 = "ec-p256"
    case ecP384 = "ec-p384"
    case ecP521 = "ec-p521"
    /// A well-formed key of a kind this library does not verify with. Skipped in a signing-key set.
    case unknown
    /// Not a usable key of any kind. A signing-key set that holds one is refused.
    case malformed

    /// A key this library verifies signatures with.
    var isSigningKey: Bool { self == .ecP256 || self == .ecP384 || self == .ecP521 }
}

enum SpkiKeys {

    /// A key as configured or received: its class and, unless `.malformed`, its one text form.
    struct Read: Equatable {
        let keyClass: KeyClass
        let canonical: String?
        /// The bytes of a signing key's point (`04 || X || Y`); nil for every other class.
        let point: Data?

        static let malformed = Read(keyClass: .malformed, canonical: nil, point: nil)
    }

    /// Reads a key given as text: Base64, where line breaks and PEM armour are
    /// allowed. The canonical text is the Base64 of the DER bytes on one line;
    /// strict DER has one encoding per key, so two spellings of a key give one
    /// string.
    ///
    /// Text to bytes, the same on every platform and with no Unicode rules:
    /// the UTF-8 bytes are split at CR and LF; SP and TAB are stripped from
    /// both ends of each line; empty lines and lines that start with `-----`
    /// are dropped; the rest is joined and decoded by `decodeBase64`.
    static func read(_ text: String) -> Read {
        guard let der = decodeBase64(body(Array(text.utf8))) else { return .malformed }
        let (keyClass, point) = classify(der)
        if keyClass == .malformed { return .malformed }
        return Read(keyClass: keyClass, canonical: Data(der).base64EncodedString(), point: point.map { Data(der[$0]) })
    }

    /// `SEQUENCE { SEQUENCE { OID, parameters? }, BIT STRING }` in strict DER,
    /// nothing after it:
    ///  - id-ecPublicKey with the curve named prime256v1 / secp384r1 /
    ///    secp521r1 is that curve's class when the key is an uncompressed
    ///    point on the curve, and `.malformed` when it is not;
    ///  - id-ecPublicKey with anything but a curve name as its parameters
    ///    (none, NULL, the curve written out) is `.malformed`: RFC 5480 allows
    ///    a named curve only, and no library will ever read the rest;
    ///  - id-ecPublicKey with another curve's name, and every other algorithm,
    ///    is `.unknown`;
    ///  - anything that is not that structure is `.malformed`.
    ///
    /// Object identifiers are compared as bytes and never decoded; the
    /// parameters of an algorithm other than id-ecPublicKey are one element
    /// whose content is not read.
    static func classify(_ der: Data) -> KeyClass { classify([UInt8](der)).0 }

    // MARK: - Text

    /// The lines of `text` that are not PEM armour, each without SP / TAB at
    /// its ends, joined, and without the SP / TAB inside them: what is left is
    /// Base64. Only CR and LF end a line and only SP and TAB are removed — the
    /// same bytes on every platform, where "whitespace" and "line break" are
    /// not the same sets.
    static func textBody(_ text: String) -> String {
        String(decoding: body(Array(text.utf8)), as: UTF8.self)
    }

    /// The lines of `text` that are not PEM armour, each without SP / TAB at its ends, joined.
    private static func body(_ text: [UInt8]) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(text.count)
        var lineStart = 0
        for i in 0...text.count {
            if i < text.count, text[i] != 0x0D, text[i] != 0x0A { continue }
            var from = lineStart
            var to = i
            while from < to, text[from] == 0x20 || text[from] == 0x09 { from += 1 }
            while to > from, text[to - 1] == 0x20 || text[to - 1] == 0x09 { to -= 1 }
            let armour = to - from >= 5 && text[from..<(from + 5)].allSatisfy { $0 == 0x2D }
            if !armour { out.append(contentsOf: text[from..<to].filter { $0 != 0x20 && $0 != 0x09 }) }
            lineStart = i + 1
        }
        return out
    }

    private static let alphabet = [UInt8]("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8)
    /// Value of each byte: 0...63 a Base64 character, -2 the padding `=`, -1 anything else (skipped).
    private static let values: [Int] = {
        var table = [Int](repeating: -1, count: 256)
        for (value, byte) in alphabet.enumerated() { table[Int(byte)] = value }
        table[0x3D] = -2
        return table
    }()

    /// Base64 as `android.util.Base64.decode` reads it, spelled out so the
    /// server and the Android library read the same bytes: the alphabet is
    /// `A–Z a–z 0–9 + /`; every other byte except `=` is skipped; padding is
    /// optional. nil (not Base64) when a data character follows padding, when
    /// `=` comes before two characters of a group of four or a second `=` is
    /// missing, or when one character is left over.
    private static func decodeBase64(_ text: [UInt8]) -> [UInt8]? {
        var out: [UInt8] = []
        out.reserveCapacity(text.count * 3 / 4)
        var group = 0
        var count = 0          // data characters in the current group of four
        var padding = 0        // 0 none seen, 1 one "=" of two seen, 2 complete
        for byte in text {
            let value = values[Int(byte)]
            if value == -1 { continue }
            if padding == 2 { return nil }
            if padding == 1 {
                if value == -2 { padding = 2 } else { return nil }
                continue
            }
            if value == -2 {
                switch count {
                case 2:
                    out.append(UInt8(truncatingIfNeeded: group >> 4))
                    padding = 1
                case 3:
                    out.append(UInt8(truncatingIfNeeded: group >> 10))
                    out.append(UInt8(truncatingIfNeeded: group >> 2))
                    padding = 2
                default:
                    return nil
                }
                count = 0
                group = 0
                continue
            }
            group = (group << 6) | value
            count += 1
            if count == 4 {
                out.append(UInt8(truncatingIfNeeded: group >> 16))
                out.append(UInt8(truncatingIfNeeded: group >> 8))
                out.append(UInt8(truncatingIfNeeded: group))
                count = 0
                group = 0
            }
        }
        if padding == 1 { return nil }
        switch count {
        case 1:
            return nil
        case 2:
            out.append(UInt8(truncatingIfNeeded: group >> 4))
        case 3:
            out.append(UInt8(truncatingIfNeeded: group >> 10))
            out.append(UInt8(truncatingIfNeeded: group >> 2))
        default:
            break
        }
        return out
    }

    // MARK: - Structure

    private static func classify(_ der: [UInt8]) -> (KeyClass, Range<Int>?) {
        guard let outer = element(der, at: 0, limit: der.count), outer.tag == sequence, outer.end == der.count else {
            return (.malformed, nil)
        }
        guard let algorithm = element(der, at: outer.start, limit: outer.end), algorithm.tag == sequence,
              let key = element(der, at: algorithm.end, limit: outer.end), key.tag == bitString, key.end == outer.end,
              // First content byte = unused bits (must be none), then the key itself.
              key.end - key.start >= 2, der[key.start] == 0 else {
            return (.malformed, nil)
        }
        guard let oid = element(der, at: algorithm.start, limit: algorithm.end), oid.tag == objectIdentifier, oid.end > oid.start else {
            return (.malformed, nil)
        }
        var parameters: Element?
        if oid.end != algorithm.end {
            guard let found = element(der, at: oid.end, limit: algorithm.end), found.end == algorithm.end else { return (.malformed, nil) }
            parameters = found
        }

        guard contentEquals(der, oid, ecPublicKey) else { return (.unknown, nil) }
        guard let named = parameters, named.tag == objectIdentifier else { return (.malformed, nil) }
        guard let curve = curves.first(where: { contentEquals(der, named, $0.oid) }) else { return (.unknown, nil) }
        let point = (key.start + 1)..<key.end
        return curve.holds(der[point]) ? (curve.keyClass, point) : (.malformed, nil)
    }

    // MARK: - DER

    private static let sequence: UInt8 = 0x30
    private static let bitString: UInt8 = 0x03
    private static let objectIdentifier: UInt8 = 0x06

    /// One element: its tag and where its content starts and ends.
    private struct Element {
        let tag: UInt8
        let start: Int
        let end: Int
    }

    /// The element that starts at `at` and lies within `limit`, or nil: a
    /// one-byte tag, and a definite length in the shortest form (at most
    /// three length bytes).
    private static func element(_ der: [UInt8], at: Int, limit: Int) -> Element? {
        guard at + 2 <= limit else { return nil }
        let tag = der[at]
        if tag & 0x1F == 0x1F { return nil }
        let first = Int(der[at + 1])
        var start = at + 2
        let length: Int
        switch first {
        case 0..<0x80:
            length = first
        case 0x81:
            guard start + 1 <= limit else { return nil }
            length = Int(der[start])
            start += 1
            if length < 0x80 { return nil }
        case 0x82:
            guard start + 2 <= limit else { return nil }
            length = Int(der[start]) << 8 | Int(der[start + 1])
            start += 2
            if length < 0x100 { return nil }
        case 0x83:
            guard start + 3 <= limit else { return nil }
            length = Int(der[start]) << 16 | Int(der[start + 1]) << 8 | Int(der[start + 2])
            start += 3
            if length < 0x10000 { return nil }
        default:
            return nil
        }
        if length > limit - start { return nil }
        return Element(tag: tag, start: start, end: start + length)
    }

    private static func contentEquals(_ der: [UInt8], _ element: Element, _ expected: [UInt8]) -> Bool {
        element.end - element.start == expected.count && der[element.start..<element.end].elementsEqual(expected)
    }

    // MARK: - Curves

    /// A named curve: its object identifier and its field prime (big-endian, the width of a coordinate).
    private struct Curve: Sendable {
        let keyClass: KeyClass
        let oid: [UInt8]
        let prime: [UInt8]
        var coordinateBytes: Int { prime.count }

        /// Big-endian comparison of a coordinate with the field prime.
        private func belowPrime(_ coordinate: ArraySlice<UInt8>) -> Bool {
            for (byte, limit) in zip(coordinate, prime) where byte != limit { return byte < limit }
            return false
        }

        /// Whether the bytes are `04 || X || Y` of the full width, with X and Y
        /// below the field prime, and a point on the curve. The width, the
        /// prefix and the range are checked here; only the curve equation is
        /// left to CryptoKit (the Kotlin reader computes it with big integers).
        func holds(_ point: ArraySlice<UInt8>) -> Bool {
            guard point.count == 1 + 2 * coordinateBytes, point.first == 0x04 else { return false }
            let x = point.dropFirst().prefix(coordinateBytes)
            let y = point.dropFirst(1 + coordinateBytes)
            guard belowPrime(x), belowPrime(y) else { return false }
            let bytes = Data(point)
            switch keyClass {
            case .ecP256: return (try? P256.Signing.PublicKey(x963Representation: bytes)) != nil
            case .ecP384: return (try? P384.Signing.PublicKey(x963Representation: bytes)) != nil
            case .ecP521: return (try? P521.Signing.PublicKey(x963Representation: bytes)) != nil
            case .unknown, .malformed: return false
            }
        }
    }

    /// 1.2.840.10045.2.1
    private static let ecPublicKey: [UInt8] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]

    private static func bytes(_ hex: String) -> [UInt8] {
        let digits = Array(hex.utf8)
        return stride(from: 0, to: digits.count, by: 2).map { UInt8(String(decoding: digits[$0..<($0 + 2)], as: UTF8.self), radix: 16)! }
    }

    /// The field prime of each signing-key class, by the class's name (for the test that ties them to the shared file).
    static var fieldPrimes: [String: [UInt8]] {
        Dictionary(uniqueKeysWithValues: curves.map { ($0.keyClass.rawValue, $0.prime) })
    }

    private static let curves: [Curve] = [
        // prime256v1, 1.2.840.10045.3.1.7
        Curve(keyClass: .ecP256, oid: [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07],
              prime: bytes("FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF")),
        // secp384r1, 1.3.132.0.34
        Curve(keyClass: .ecP384, oid: [0x2B, 0x81, 0x04, 0x00, 0x22],
              prime: bytes("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFF0000000000000000FFFFFFFF")),
        // secp521r1, 1.3.132.0.35: 2^521 - 1 in 66 bytes
        Curve(keyClass: .ecP521, oid: [0x2B, 0x81, 0x04, 0x00, 0x23], prime: [0x01] + [UInt8](repeating: 0xFF, count: 65)),
    ]
}
