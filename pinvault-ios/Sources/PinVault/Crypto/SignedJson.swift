import Foundation

/// The one structural rule for every signed JSON text (a signing-key set, a
/// signed config, a signed view), checked right after its signature verified
/// and before any field of it is read — the same rule as the Android library
/// and the server (`SignedJson.kt`), held to
/// `Fixtures/parity/strict-signed-json.json`.
///
/// Why: one signed string was read by four parsers. `JSONDecoder` and
/// `JSONSerialization` keep the FIRST of two equal keys, Gson and kotlinx the
/// LAST, so a set with two `keys` members put one list in force on every
/// iPhone and another on Android and on the approval card; Gson also read
/// `"5"` as 5 where `JSONDecoder` refuses it (review 2026-12-12, F1). The rule:
///  - at most ``maxBytes`` bytes of well-formed UTF-8 (no byte order mark);
///  - RFC 8259 JSON whose top level is an object, nothing after it;
///  - no object holds a key twice — compared after unescaping, case kept;
///  - objects and arrays nested at most ``maxDepth`` deep;
///  - every key printable ASCII, at most ``maxKeyLength`` characters;
///  - members named in ``integerFields`` are integer literals, those in
///    ``nullableIntegerFields`` may also be null; ``booleanFields`` are
///    `true` / `false`; ``stringFields`` are strings; ``stringListFields``
///    are arrays of strings — wherever they appear.
enum SignedJson {

    static let maxBytes = 1 << 20
    static let maxDepth = 8
    static let maxKeyLength = 128

    static let integerFields: Set<String> = ["version", "issuedAt", "expiresAt"]
    static let nullableIntegerFields: Set<String> = ["requiredSignatures", "clientCertVersion"]
    static let booleanFields: Set<String> = ["forceUpdate", "mtls"]
    static let stringFields: Set<String> = ["type", "hostname", "configApiId"]
    static let stringListFields: Set<String> = ["keys", "sha256", "trustRoots", "configApiIds"]

    /// Nil when `text` meets the rule, else why not.
    static func problem(_ text: String) -> String? { problem(bytes: Array(text.utf8)) }

    /// Nil when `bytes` meet the rule, else why not.
    static func problem(bytes: [UInt8]) -> String? {
        if bytes.count > maxBytes { return "larger than \(maxBytes) bytes" }
        if bytes.count >= 3, bytes[0] == 0xEF, bytes[1] == 0xBB, bytes[2] == 0xBF {
            return "not valid JSON (a byte order mark)"
        }
        guard let scalars = decodeUTF8(bytes) else { return "not valid UTF-8" }
        var reader = Reader(scalars)
        do {
            try reader.document()
            return nil
        } catch let refused as Refused {
            return refused.message
        } catch {
            return "not valid JSON"
        }
    }

    /// Strict UTF-8 → scalars: overlong forms, surrogates and values above U+10FFFF are refused.
    private static func decodeUTF8(_ bytes: [UInt8]) -> [Unicode.Scalar]? {
        var out: [Unicode.Scalar] = []
        out.reserveCapacity(bytes.count)
        var decoder = UTF8()
        var iterator = bytes.makeIterator()
        while true {
            switch decoder.decode(&iterator) {
            case .scalarValue(let s): out.append(s)
            case .emptyInput: return out
            case .error: return nil
            }
        }
    }

    private struct Refused: Error { let message: String }

    private enum Kind { case object, array, string, integer, number, boolean, null }

    private struct Reader {
        private let s: [Unicode.Scalar]
        private var i = 0
        /// Whether the array read last held strings only (read right after it).
        private var lastArrayAllStrings = false

        init(_ s: [Unicode.Scalar]) { self.s = s }

        mutating func document() throws {
            skipWhitespace()
            guard i < s.count, s[i] == "{" else { throw fail("", "the top level must be a JSON object") }
            _ = try value("", depth: 0)
            skipWhitespace()
            if i != s.count { throw fail("", "not valid JSON (content after the value)") }
        }

        private func fail(_ path: String, _ detail: String) -> Refused {
            Refused(message: path.isEmpty ? detail : "\(path): \(detail)")
        }

        private func notJson() -> Refused { fail("", "not valid JSON (at character \(i + 1))") }

        private mutating func skipWhitespace() {
            while i < s.count, s[i] == " " || s[i] == "\t" || s[i] == "\n" || s[i] == "\r" { i += 1 }
        }

        private mutating func value(_ path: String, depth: Int) throws -> Kind {
            guard i < s.count else { throw notJson() }
            switch s[i] {
            case "{": try object(path, depth: depth + 1); return .object
            case "[": try array(path, depth: depth + 1); return .array
            case "\"": _ = try string(); return .string
            case "t": try literal("true"); return .boolean
            case "f": try literal("false"); return .boolean
            case "n": try literal("null"); return .null
            case "-", "0"..."9": return try number()
            default: throw notJson()
            }
        }

        private mutating func literal(_ word: String) throws {
            for c in word.unicodeScalars {
                guard i < s.count, s[i] == c else { throw notJson() }
                i += 1
            }
        }

        private mutating func object(_ path: String, depth: Int) throws {
            if depth > SignedJson.maxDepth { throw fail(path, "nested more than \(SignedJson.maxDepth) deep") }
            i += 1 // {
            var seen = Set<String>()
            skipWhitespace()
            if i < s.count, s[i] == "}" { i += 1; return }
            while true {
                skipWhitespace()
                guard i < s.count, s[i] == "\"" else { throw notJson() }
                let key = try string()
                if key.utf16.count > SignedJson.maxKeyLength { throw fail(path, "a key is longer than \(SignedJson.maxKeyLength) characters") }
                if key.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value > 0x7E }) { throw fail(path, "a key is not printable ASCII") }
                let keyPath = path.isEmpty ? key : "\(path).\(key)"
                if !seen.insert(key).inserted { throw fail(keyPath, "given twice") }
                skipWhitespace()
                guard i < s.count, s[i] == ":" else { throw notJson() }
                i += 1
                skipWhitespace()
                let kind = try value(keyPath, depth: depth)
                try checkType(keyPath, key, kind)
                skipWhitespace()
                guard i < s.count else { throw notJson() }
                switch s[i] {
                case ",": i += 1
                case "}": i += 1; return
                default: throw notJson()
                }
            }
        }

        private func checkType(_ path: String, _ key: String, _ kind: Kind) throws {
            if SignedJson.integerFields.contains(key) {
                if kind != .integer { throw fail(path, "must be a whole number (no quotes, decimal point or exponent)") }
            } else if SignedJson.nullableIntegerFields.contains(key) {
                if kind != .integer && kind != .null { throw fail(path, "must be a whole number or null") }
            } else if SignedJson.booleanFields.contains(key) {
                if kind != .boolean { throw fail(path, "must be true or false") }
            } else if SignedJson.stringFields.contains(key) {
                if kind != .string { throw fail(path, "must be a string") }
            } else if SignedJson.stringListFields.contains(key) {
                if kind != .array || !lastArrayAllStrings { throw fail(path, "must be an array of strings") }
            }
        }

        private mutating func array(_ path: String, depth: Int) throws {
            if depth > SignedJson.maxDepth { throw fail(path, "nested more than \(SignedJson.maxDepth) deep") }
            i += 1 // [
            var allStrings = true
            var n = 0
            skipWhitespace()
            if i < s.count, s[i] == "]" { i += 1; lastArrayAllStrings = true; return }
            while true {
                skipWhitespace()
                if try value("\(path)[\(n)]", depth: depth) != .string { allStrings = false }
                n += 1
                skipWhitespace()
                guard i < s.count else { throw notJson() }
                switch s[i] {
                case ",": i += 1
                case "]": i += 1; lastArrayAllStrings = allStrings; return
                default: throw notJson()
                }
            }
        }

        /// A string, unescaped. Raw control characters and unpaired surrogate escapes are refused.
        private mutating func string() throws -> String {
            i += 1 // opening quote
            var out = String.UnicodeScalarView()
            while true {
                guard i < s.count else { throw notJson() }
                let c = s[i]
                i += 1
                switch c {
                case "\"": return String(out)
                case "\\":
                    guard i < s.count else { throw notJson() }
                    let e = s[i]
                    i += 1
                    switch e {
                    case "\"": out.append("\"")
                    case "\\": out.append("\\")
                    case "/": out.append("/")
                    case "b": out.append(Unicode.Scalar(0x08))
                    case "f": out.append(Unicode.Scalar(0x0C))
                    case "n": out.append("\n")
                    case "r": out.append("\r")
                    case "t": out.append("\t")
                    case "u":
                        let code = try hex4()
                        if (0xD800...0xDBFF).contains(code) {
                            guard i + 2 <= s.count, s[i] == "\\", s[i + 1] == "u" else { throw fail("", "not valid JSON (an unpaired surrogate escape)") }
                            i += 2
                            let low = try hex4()
                            guard (0xDC00...0xDFFF).contains(low) else { throw fail("", "not valid JSON (an unpaired surrogate escape)") }
                            out.append(Unicode.Scalar(0x10000 + ((code - 0xD800) << 10) + (low - 0xDC00))!)
                        } else if (0xDC00...0xDFFF).contains(code) {
                            throw fail("", "not valid JSON (an unpaired surrogate escape)")
                        } else {
                            out.append(Unicode.Scalar(code)!)
                        }
                    default:
                        i -= 1
                        throw notJson()
                    }
                default:
                    if c.value < 0x20 { i -= 1; throw notJson() }
                    out.append(c)
                }
            }
        }

        private mutating func hex4() throws -> UInt32 {
            guard i + 4 <= s.count else { throw notJson() }
            var code: UInt32 = 0
            for _ in 0..<4 {
                let v = s[i].value
                let digit: UInt32
                switch v {
                case 0x30...0x39: digit = v - 0x30
                case 0x61...0x66: digit = v - 0x61 + 10
                case 0x41...0x46: digit = v - 0x41 + 10
                default: throw notJson()
                }
                code = code * 16 + digit
                i += 1
            }
            return code
        }

        private mutating func number() throws -> Kind {
            if s[i] == "-" { i += 1 }
            guard i < s.count else { throw notJson() }
            if s[i] == "0" {
                i += 1
            } else if ("1"..."9").contains(s[i]) {
                while i < s.count, ("0"..."9").contains(s[i]) { i += 1 }
            } else { throw notJson() }
            var integral = true
            if i < s.count, s[i] == "." {
                integral = false
                i += 1
                guard i < s.count, ("0"..."9").contains(s[i]) else { throw notJson() }
                while i < s.count, ("0"..."9").contains(s[i]) { i += 1 }
            }
            if i < s.count, s[i] == "e" || s[i] == "E" {
                integral = false
                i += 1
                if i < s.count, s[i] == "+" || s[i] == "-" { i += 1 }
                guard i < s.count, ("0"..."9").contains(s[i]) else { throw notJson() }
                while i < s.count, ("0"..."9").contains(s[i]) { i += 1 }
            }
            return integral ? .integer : .number
        }
    }
}
