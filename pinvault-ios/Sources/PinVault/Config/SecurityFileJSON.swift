import Foundation

// The strict JSON reader behind ``SecurityFile``: a port of the Android
// library's `internal/StrictJson.kt` (its own recursive-descent parser, not
// JSONSerialization, which keeps the first of two equal keys and lets a
// trailing comma through — a file one platform reads and the other refuses, or
// reads differently, splits the fleet). The text becomes plain values
// (``SecurityFileJSON/Value``): a key given twice in one object, a trailing
// comma, content after the value, a `\u` escape that is not four hex digits,
// an unpaired surrogate, a raw control character in a string, nesting deeper
// than ``SecurityFileJSON/maxDepth`` and oversized input are refused.
// Every string, key or value, is printable ASCII after unescaping (values may
// also hold tab, LF and CR), checked here once so no field can forget it: the
// two platforms compare, trim and count text differently beyond ASCII (Swift
// compares by canonical equivalence, U+212A KELVIN SIGN == "K", and counts
// `"\r\n"` as one Character), so one file could mean two things. Keys are at
// most ``SecurityFileJSON/maxKeyLength`` bytes.
// `SecurityFileFields` then reads an object key by key and `finish()` refuses
// every key nobody read. Nothing is coerced: a "1" is not a number, a 1 is not
// a boolean. Paths are relative to the file's root (`configApis[0].url`); the
// root itself has the empty path.

enum SecurityFileJSON {
    static let maxDepth = 8
    /// The longest object key, in bytes (= characters: keys are ASCII).
    static let maxKeyLength = 128

    /// One parsed JSON value. Numbers keep whether they were written as integers.
    indirect enum Value {
        case object([String: Value])
        case array([Value])
        case string(String)
        case bool(Bool)
        case integer(Int64)
        case double(Double)
        case null
    }

    static func parseObject(_ json: String, maxChars: Int) throws -> SecurityFileFields {
        try parseObject(bytes: Array(json.utf8), maxBytes: maxChars)
    }

    /// The file's bytes as they are on disk: a leading byte order mark is
    /// stripped here, once (Foundation's `String(data:encoding:)` strips one
    /// silently, so a second one would have passed as the first).
    ///
    /// `asciiOnly: false` is for the bridges' JS / Dart input
    /// (``BridgeSecurityFile/jsonProblem(_:asciiOnly:maxBytes:)``): string
    /// VALUES may then hold any Unicode scalar (free text such as a device
    /// alias; the bridge's field reader decides per field), keys stay
    /// printable ASCII. Every other rule is the same.
    static func parseObject(bytes: [UInt8], maxBytes: Int, asciiOnly: Bool = true) throws -> SecurityFileFields {
        if bytes.count > maxBytes { throw SecurityFileError.at("", "larger than \(maxBytes) bytes") }
        var parser = Parser(bytes, asciiOnly: asciiOnly)
        guard case .object(let object) = try parser.document() else { throw SecurityFileError.at("", "must be a JSON object") }
        return SecurityFileFields(path: "", map: object)
    }

    /// RFC 8259 JSON over UTF-8 bytes, bounded in depth.
    private struct Parser {
        private let s: [UInt8]
        private let asciiOnly: Bool
        private var i = 0

        init(_ bytes: [UInt8], asciiOnly: Bool = true) {
            s = bytes
            self.asciiOnly = asciiOnly
        }

        mutating func document() throws -> Value {
            // A UTF-8 byte order mark some editors write; one only (a second is not JSON).
            if s.count >= 3, s[0] == 0xEF, s[1] == 0xBB, s[2] == 0xBF { i = 3 }
            skipWhitespace()
            let v = try value("", depth: 0)
            skipWhitespace()
            if i != s.count { throw SecurityFileError.at("", "not valid JSON (unexpected content after the value)") }
            return v
        }

        private func notJson() -> SecurityFileError {
            SecurityFileError.at("", "not valid JSON (at byte \(i + 1))")
        }

        private func at(_ c: Character) -> Bool { i < s.count && s[i] == c.asciiValue! }

        private mutating func skipWhitespace() {
            while i < s.count, s[i] == 0x20 || s[i] == 0x09 || s[i] == 0x0A || s[i] == 0x0D { i += 1 }
        }

        private mutating func value(_ path: String, depth: Int) throws -> Value {
            guard i < s.count else { throw notJson() }
            switch s[i] {
            case UInt8(ascii: "{"): return try object(path, depth: depth + 1)
            case UInt8(ascii: "["): return try array(path, depth: depth + 1)
            case UInt8(ascii: "\""): return .string(try string(path, key: false))
            case UInt8(ascii: "t"): return try literal("true", .bool(true))
            case UInt8(ascii: "f"): return try literal("false", .bool(false))
            case UInt8(ascii: "n"): return try literal("null", .null)
            case UInt8(ascii: "-"), UInt8(ascii: "0")...UInt8(ascii: "9"): return try number(path)
            default: throw notJson()
            }
        }

        private mutating func literal(_ word: String, _ v: Value) throws -> Value {
            let bytes = Array(word.utf8)
            guard i + bytes.count <= s.count, Array(s[i..<(i + bytes.count)]) == bytes else { throw notJson() }
            i += bytes.count
            return v
        }

        private mutating func object(_ path: String, depth: Int) throws -> Value {
            if depth > maxDepth + 1 { throw SecurityFileError.at(path, "nested too deeply") }
            i += 1 // {
            var out: [String: Value] = [:]
            skipWhitespace()
            if at("}") { i += 1; return .object(out) }
            while true {
                skipWhitespace()
                guard at("\"") else { throw notJson() }
                let key = try string(path, key: true)
                if key.utf8.count > maxKeyLength {
                    throw SecurityFileError.at(path, "key '\(key.prefix(40))…' is longer than \(maxKeyLength) characters")
                }
                let keyPath = SecurityFileFields.join(path, key)
                if out[key] != nil { throw SecurityFileError.at(keyPath, "given twice") }
                skipWhitespace()
                guard at(":") else { throw notJson() }
                i += 1
                skipWhitespace()
                out[key] = try value(keyPath, depth: depth)
                skipWhitespace()
                guard i < s.count else { throw notJson() }
                switch s[i] {
                case UInt8(ascii: ","): i += 1
                case UInt8(ascii: "}"): i += 1; return .object(out)
                default: throw notJson()
                }
            }
        }

        private mutating func array(_ path: String, depth: Int) throws -> Value {
            if depth > maxDepth + 1 { throw SecurityFileError.at(path, "nested too deeply") }
            i += 1 // [
            var out: [Value] = []
            skipWhitespace()
            if at("]") { i += 1; return .array(out) }
            while true {
                skipWhitespace()
                out.append(try value("\(path)[\(out.count)]", depth: depth))
                skipWhitespace()
                guard i < s.count else { throw notJson() }
                switch s[i] {
                case UInt8(ascii: ","): i += 1
                case UInt8(ascii: "]"): i += 1; return .array(out)
                default: throw notJson()
                }
            }
        }

        /// A refusal of a character outside printable ASCII in the string at `path`
        /// (for a key: in a key of the object at `path`).
        private func notAscii(_ path: String, key: Bool, at byte: Int) -> SecurityFileError {
            key
                ? SecurityFileError.at(path, "a key holds a character outside printable ASCII (at byte \(byte + 1)); keys are ASCII")
                : SecurityFileError.at(path, "only printable ASCII is allowed (a character outside it at byte \(byte + 1)); " +
                    "write tab, LF and CR as \\t, \\n and \\r where a field takes them")
        }

        /// Whether `c`, unescaped, may stand in a key (U+0020…U+007E) or a value (also tab, LF, CR).
        private static func allowed(_ c: UInt32, key: Bool) -> Bool {
            (0x20...0x7E).contains(c) || (!key && (c == 0x09 || c == 0x0A || c == 0x0D))
        }

        private mutating func string(_ path: String, key: Bool) throws -> String {
            i += 1 // opening quote
            var bytes: [UInt8] = []
            while true {
                guard i < s.count else { throw notJson() }
                let c = s[i]
                i += 1
                switch c {
                case UInt8(ascii: "\""):
                    if asciiOnly { return String(decoding: bytes, as: UTF8.self) }
                    // Beyond ASCII the bytes must be UTF-8 as they stand: never
                    // a replacement character in place of a broken sequence.
                    guard let text = String(bytes: bytes, encoding: .utf8) else {
                        throw SecurityFileError.at(path, "not valid UTF-8")
                    }
                    return text
                case UInt8(ascii: "\\"):
                    guard i < s.count else { throw notJson() }
                    let e = s[i]
                    i += 1
                    let escapeAt = i - 2
                    let unescaped: UInt32
                    switch e {
                    case UInt8(ascii: "\""), UInt8(ascii: "\\"), UInt8(ascii: "/"): unescaped = UInt32(e)
                    case UInt8(ascii: "b"): unescaped = 0x08
                    case UInt8(ascii: "f"): unescaped = 0x0C
                    case UInt8(ascii: "n"): unescaped = 0x0A
                    case UInt8(ascii: "r"): unescaped = 0x0D
                    case UInt8(ascii: "t"): unescaped = 0x09
                    case UInt8(ascii: "u"): unescaped = try unicodeEscape().value
                    default:
                        i -= 1
                        throw notJson()
                    }
                    if !key && !asciiOnly, let scalar = Unicode.Scalar(unescaped) {
                        // Free text: any scalar (an unpaired surrogate never gets here).
                        bytes.append(contentsOf: Array(String(Character(scalar)).utf8))
                        continue
                    }
                    guard Self.allowed(unescaped, key: key), let byte = UInt8(exactly: unescaped) else {
                        throw notAscii(path, key: key, at: escapeAt)
                    }
                    bytes.append(byte)
                default:
                    // RFC 8259: control characters must be escaped inside a
                    // string; and nothing beyond ASCII, raw or escaped (in a
                    // value of the bridges' input, raw UTF-8 is taken).
                    if !key && !asciiOnly && c >= 0x80 {
                        bytes.append(c)
                        continue
                    }
                    if !Self.allowed(UInt32(c), key: true) { throw notAscii(path, key: key, at: i - 1) }
                    bytes.append(c)
                }
            }
        }

        /// The scalar of a `\u` escape (the `\u` already read): exactly four hex
        /// digits, and a high surrogate only with the `\u` low surrogate after it.
        private mutating func unicodeEscape() throws -> Unicode.Scalar {
            let first = try fourHex()
            switch first {
            case 0xD800...0xDBFF:
                guard i + 1 < s.count, s[i] == UInt8(ascii: "\\"), s[i + 1] == UInt8(ascii: "u") else {
                    throw SecurityFileError.at("", "not valid JSON (unpaired surrogate at byte \(i + 1))")
                }
                i += 2
                let second = try fourHex()
                guard (0xDC00...0xDFFF).contains(second) else {
                    throw SecurityFileError.at("", "not valid JSON (unpaired surrogate at byte \(i - 5))")
                }
                let code = 0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                guard let scalar = Unicode.Scalar(code) else { throw notJson() }
                return scalar
            case 0xDC00...0xDFFF:
                throw SecurityFileError.at("", "not valid JSON (unpaired surrogate at byte \(i - 5))")
            default:
                guard let scalar = Unicode.Scalar(first) else { throw notJson() }
                return scalar
            }
        }

        private mutating func fourHex() throws -> UInt32 {
            guard i + 4 <= s.count else { throw notJson() }
            var code: UInt32 = 0
            for _ in 0..<4 {
                let c = s[i]
                let digit: UInt32
                switch c {
                case UInt8(ascii: "0")...UInt8(ascii: "9"): digit = UInt32(c - UInt8(ascii: "0"))
                case UInt8(ascii: "a")...UInt8(ascii: "f"): digit = UInt32(c - UInt8(ascii: "a")) + 10
                case UInt8(ascii: "A")...UInt8(ascii: "F"): digit = UInt32(c - UInt8(ascii: "A")) + 10
                default: throw notJson()
                }
                code = code << 4 | digit
                i += 1
            }
            return code
        }

        private func isDigit(_ index: Int) -> Bool {
            index < s.count && s[index] >= UInt8(ascii: "0") && s[index] <= UInt8(ascii: "9")
        }

        private mutating func number(_ path: String) throws -> Value {
            let start = i
            if s[i] == UInt8(ascii: "-") { i += 1 }
            guard i < s.count else { throw notJson() }
            if s[i] == UInt8(ascii: "0") {
                i += 1
            } else if isDigit(i) {
                while isDigit(i) { i += 1 }
            } else {
                throw notJson()
            }
            var integral = true
            if at(".") {
                integral = false
                i += 1
                guard isDigit(i) else { throw notJson() }
                while isDigit(i) { i += 1 }
            }
            if at("e") || at("E") {
                integral = false
                i += 1
                if at("+") || at("-") { i += 1 }
                guard isDigit(i) else { throw notJson() }
                while isDigit(i) { i += 1 }
            }
            let text = String(decoding: s[start..<i], as: UTF8.self)
            if integral, let n = Int64(text) { return .integer(n) }
            guard let d = Double(text), d.isFinite else { throw SecurityFileError.at(path, "not a finite number") }
            return .double(d)
        }
    }
}

/// One JSON object of the security file; every accessor marks its key as known. JSON `null` counts as absent.
final class SecurityFileFields {
    typealias Value = SecurityFileJSON.Value

    let path: String
    private let map: [String: Value]
    private var known = Set<String>()

    init(path: String, map: [String: Value]) {
        self.path = path
        self.map = map
    }

    static func join(_ path: String, _ key: String) -> String {
        path.isEmpty ? key : "\(path).\(key)"
    }

    /// The path of `key` in this object.
    func path(_ key: String) -> String { Self.join(path, key) }

    private func fail(_ key: String, _ text: String) -> SecurityFileError {
        SecurityFileError.at(path(key), text)
    }

    private func raw(_ key: String) -> Value? {
        known.insert(key)
        guard let v = map[key] else { return nil }
        if case .null = v { return nil }
        return v
    }

    /// Refuses every key no accessor asked for.
    func finish() throws {
        let unknown = map.keys.filter { !known.contains($0) }.sorted()
        if !unknown.isEmpty {
            throw SecurityFileError.at(
                path, "unknown key\(unknown.count > 1 ? "s" : "") \(unknown.map { "'\($0.prefix(64))'" }.joined(separator: ", "))"
            )
        }
    }

    private static func badChar(_ c: Unicode.Scalar, multiline: Bool) -> Bool {
        (c.value < 0x20 || c.value == 0x7f) && !(multiline && (c == "\n" || c == "\r"))
    }

    func string(_ key: String, maxLength: Int = 2048, multiline: Bool = false) throws -> String? {
        guard let v = raw(key) else { return nil }
        guard case .string(let s) = v else { throw fail(key, "must be a string") }
        if s.utf8.count > maxLength { throw fail(key, "longer than \(maxLength) characters") }
        if s.isEmpty { throw fail(key, "must not be empty") }
        if s.unicodeScalars.contains(where: { Self.badChar($0, multiline: multiline) }) {
            throw fail(key, "control characters are not allowed")
        }
        return s
    }

    func requireString(_ key: String, maxLength: Int = 2048) throws -> String {
        guard let s = try string(key, maxLength: maxLength) else { throw fail(key, "required") }
        return s
    }

    func bool(_ key: String) throws -> Bool? {
        guard let v = raw(key) else { return nil }
        guard case .bool(let b) = v else { throw fail(key, "must be a boolean") }
        return b
    }

    func int64(_ key: String, min: Int64, max: Int64) throws -> Int64? {
        guard let v = raw(key) else { return nil }
        let n: Int64
        switch v {
        case .integer(let i):
            n = i
        case .double(let d):
            if d != d.rounded(.down) { throw fail(key, "must be a whole number") }
            guard d >= Double(min), d <= Double(max), let exact = Int64(exactly: d) else {
                throw fail(key, "must be between \(min) and \(max)")
            }
            n = exact
        default:
            throw fail(key, "must be a number")
        }
        if n < min || n > max { throw fail(key, "must be between \(min) and \(max)") }
        return n
    }

    func int(_ key: String, min: Int, max: Int) throws -> Int? {
        try int64(key, min: Int64(min), max: Int64(max)).map { Int($0) }
    }

    func stringList(_ key: String, maxItems: Int = 64, maxLength: Int = 2048, multiline: Bool = false) throws -> [String]? {
        guard let v = raw(key) else { return nil }
        guard case .array(let list) = v else { throw fail(key, "must be a list of strings") }
        if list.count > maxItems { throw fail(key, "more than \(maxItems) items") }
        return try list.enumerated().map { i, item in
            guard case .string(let s) = item else { throw fail("\(key)[\(i)]", "must be a string") }
            if s.isEmpty || s.utf8.count > maxLength { throw fail("\(key)[\(i)]", "must be 1 to \(maxLength) characters") }
            if s.unicodeScalars.contains(where: { Self.badChar($0, multiline: multiline) }) {
                throw fail("\(key)[\(i)]", "control characters are not allowed")
            }
            return s
        }
    }

    func object(_ key: String) throws -> SecurityFileFields? {
        guard let v = raw(key) else { return nil }
        guard case .object(let o) = v else { throw fail(key, "must be an object") }
        return SecurityFileFields(path: path(key), map: o)
    }

    func objectList(_ key: String, maxItems: Int) throws -> [SecurityFileFields]? {
        guard let v = raw(key) else { return nil }
        guard case .array(let list) = v else { throw fail(key, "must be a list of objects") }
        if list.count > maxItems { throw fail(key, "more than \(maxItems) items") }
        return try list.enumerated().map { i, item in
            guard case .object(let o) = item else { throw fail("\(key)[\(i)]", "must be an object") }
            return SecurityFileFields(path: "\(path(key))[\(i)]", map: o)
        }
    }

    /// A string → string map (`ios.resolve`).
    func stringMap(_ key: String, maxItems: Int, maxKeyLength: Int, maxValueLength: Int) throws -> [String: String]? {
        guard let v = raw(key) else { return nil }
        guard case .object(let o) = v else { throw fail(key, "must be an object") }
        if o.count > maxItems { throw fail(key, "more than \(maxItems) entries") }
        var out: [String: String] = [:]
        for (name, value) in o {
            if name.isEmpty || name.utf8.count > maxKeyLength { throw fail(key, "key '\(name.prefix(40))' has a bad length") }
            guard case .string(let s) = value else { throw fail("\(key).\(name)", "must be a string") }
            if s.utf8.count > maxValueLength { throw fail("\(key).\(name)", "longer than \(maxValueLength) characters") }
            out[name] = s
        }
        return out
    }

    /// An enum by its raw value (= the Kotlin constant name).
    func enumValue<E: RawRepresentable & CaseIterable>(_ key: String, _ type: E.Type) throws -> E? where E.RawValue == String {
        guard let s = try string(key, maxLength: 64) else { return nil }
        guard let e = E(rawValue: s) else {
            throw fail(key, "'\(s.prefix(64))' is not one of \(E.allCases.map(\.rawValue).joined(separator: ", "))")
        }
        return e
    }
}
