// Strict JSON for bridge input (the Swift twin of StrictJson.kt).
//
// JSON from Dart → Foundation values; `Fields` reads an object key by key and
// `finish()` refuses every key nobody read. Nothing is coerced: a "1" is not a
// number, a 1 is not a boolean (JSONSerialization hands both out as NSNumber;
// the CFBoolean type id tells them apart).
//
// Review 2026-12-02: JSONSerialization is not strict (it keeps the first of two
// equal keys, takes a trailing comma), so the library's own parser judges the
// text first (`BridgeSecurityFile.jsonProblem`), on the device as in the tests.
// String fields are printable ASCII unless the caller marks one as free text
// (`freeText:`, text shown to a person: a device alias, prompt texts): Swift
// compares, trims and counts text beyond ASCII differently from the other
// platform (U+212A KELVIN SIGN == "K", a "/" with a combining mark is one
// Character), so one value could mean two things. Lengths are UTF-16 units, as
// on the other platform; comparisons, trims and scans run on the bytes
// (`BridgeText`).
import Foundation
import PinVault

/// A refusal of bridge input; the message names the path (`config.configApis[0].url`).
public struct BridgeInputError: Error, CustomStringConvertible, Equatable {
    public let message: String
    public init(_ message: String) { self.message = message }
    public var description: String { message }
}

public enum StrictJSON {
    public static let maxInputChars = 256 * 1024
    static let maxDepth = 8

    public static func parseObject(_ json: String, path: String, maxChars: Int = maxInputChars) throws -> Fields {
        if json.utf16.count > maxChars { throw BridgeInputError("\(path): larger than \(maxChars) characters") }
        // Before any parser, as on Android: refuse deep nesting without letting a parser recurse into it.
        if nestingDepth(json) > maxDepth + 1 { throw BridgeInputError("\(path): nested too deeply") }
        // Then the library's strict parser: duplicate keys, trailing commas, comments, bad
        // escapes, content after the value; keys ASCII (≤ 128). A UTF-16 unit is at most 3 UTF-8 bytes.
        let maxBytes = maxChars.multipliedReportingOverflow(by: 3).overflow ? Int.max : maxChars * 3
        if let problem = BridgeSecurityFile.jsonProblem(json, asciiOnly: false, maxBytes: maxBytes) {
            throw BridgeInputError("\(path): \(problem)")
        }
        let value: Any
        do {
            value = try JSONSerialization.jsonObject(with: Data(json.utf8), options: [])
        } catch {
            throw BridgeInputError("\(path): not valid JSON")
        }
        guard let object = value as? [String: Any] else { throw BridgeInputError("\(path): must be an object") }
        try checkDepth(object, path: path, depth: 0)
        return Fields(path: path, map: object)
    }

    /// The deepest `[` / `{` nesting of `json`, strings skipped; stops counting past the limit.
    static func nestingDepth(_ json: String, stopAt: Int = maxDepth + 2) -> Int {
        var depth = 0, deepest = 0
        var inString = false, escaped = false
        for c in json.utf8 {
            if inString {
                if escaped { escaped = false } else if c == UInt8(ascii: "\\") { escaped = true } else if c == UInt8(ascii: "\"") { inString = false }
                continue
            }
            switch c {
            case UInt8(ascii: "\""): inString = true
            case UInt8(ascii: "["), UInt8(ascii: "{"):
                depth += 1
                if depth > deepest {
                    deepest = depth
                    if deepest >= stopAt { return deepest }
                }
            case UInt8(ascii: "]"), UInt8(ascii: "}"):
                if depth > 0 { depth -= 1 }
            default: break
            }
        }
        return deepest
    }

    private static func checkDepth(_ value: Any, path: String, depth: Int) throws {
        if depth > maxDepth { throw BridgeInputError("\(path): nested too deeply") }
        if let object = value as? [String: Any] {
            for (k, v) in object { try checkDepth(v, path: "\(path).\(k)", depth: depth + 1) }
        } else if let array = value as? [Any] {
            for (i, v) in array.enumerated() { try checkDepth(v, path: "\(path)[\(i)]", depth: depth + 1) }
        }
    }

    static func isBool(_ value: Any) -> Bool {
        guard let n = value as? NSNumber else { return false }
        return CFGetTypeID(n) == CFBooleanGetTypeID()
    }
}

/// One JSON object; every accessor marks its key as known. JSON `null` counts as absent.
public final class Fields {
    public let path: String
    private let map: [String: Any]
    private var known = Set<String>()

    init(path: String, map: [String: Any]) {
        self.path = path
        self.map = map
    }

    /// Tests only: told of every key a parser asks for (see `ConfigFieldPolicyTests`).
    static var readHook: ((_ path: String, _ key: String) -> Void)?

    private func raw(_ key: String) -> Any? {
        known.insert(key)
        Fields.readHook?(path, key)
        guard let v = map[key], !(v is NSNull) else { return nil }
        return v
    }

    /// Refuses every key no accessor asked for.
    public func finish() throws {
        let unknown = map.keys.filter { !known.contains($0) }.sorted()
        if !unknown.isEmpty {
            throw BridgeInputError(
                "\(path): unknown key\(unknown.count > 1 ? "s" : "") \(unknown.map { "'\($0)'" }.joined(separator: ", "))"
            )
        }
    }

    private static func badChar(_ c: Unicode.Scalar, multiline: Bool) -> Bool {
        (c.value < 0x20 || c.value == 0x7f) && !(multiline && (c == "\n" || c == "\r"))
    }

    /// Why `s` is refused as a field value, nil when it is not: printable ASCII
    /// (LF / CR too where `multiline`), or with `freeText` anything but control characters.
    private static func problem(_ s: String, multiline: Bool, freeText: Bool) -> String? {
        if !freeText && s.unicodeScalars.contains(where: { $0.value > 0x7e }) {
            return "only printable ASCII is allowed"
        }
        if s.unicodeScalars.contains(where: { badChar($0, multiline: multiline) }) {
            return "control characters are not allowed"
        }
        return nil
    }

    /// `freeText`: text shown to a person (a device alias, prompt texts), the only
    /// strings that may hold characters beyond printable ASCII.
    public func string(_ key: String, maxLength: Int = 2048, allowEmpty: Bool = false, multiline: Bool = false,
                       freeText: Bool = false) throws -> String? {
        guard let v = raw(key) else { return nil }
        guard let s = v as? String else { throw BridgeInputError("\(path).\(key): must be a string") }
        if s.utf16.count > maxLength { throw BridgeInputError("\(path).\(key): longer than \(maxLength) characters") }
        if !allowEmpty && s.isEmpty { throw BridgeInputError("\(path).\(key): must not be empty") }
        if let problem = Fields.problem(s, multiline: multiline, freeText: freeText) {
            throw BridgeInputError("\(path).\(key): \(problem)")
        }
        return s
    }

    public func requireString(_ key: String, maxLength: Int = 2048, freeText: Bool = false) throws -> String {
        guard let s = try string(key, maxLength: maxLength, freeText: freeText) else { throw BridgeInputError("\(path).\(key): required") }
        return s
    }

    /// Free text (a request body): any characters, bounded length (the content of
    /// a request, never compared with anything).
    public func text(_ key: String, maxLength: Int) throws -> String? {
        guard let v = raw(key) else { return nil }
        guard let s = v as? String else { throw BridgeInputError("\(path).\(key): must be a string") }
        if s.utf16.count > maxLength { throw BridgeInputError("\(path).\(key): longer than \(maxLength) characters") }
        return s
    }

    public func bool(_ key: String) throws -> Bool? {
        guard let v = raw(key) else { return nil }
        guard StrictJSON.isBool(v), let n = v as? NSNumber else { throw BridgeInputError("\(path).\(key): must be a boolean") }
        return n.boolValue
    }

    public func int64(_ key: String, min: Int64, max: Int64) throws -> Int64? {
        guard let v = raw(key) else { return nil }
        guard !StrictJSON.isBool(v), let n = v as? NSNumber else { throw BridgeInputError("\(path).\(key): must be a number") }
        let d = n.doubleValue
        if d != d.rounded() { throw BridgeInputError("\(path).\(key): must be a whole number") }
        // Exact, for any `max`: `Int64(d)` traps at 2^63, which `Double(Int64.max)` rounds up to.
        guard let exact = Int64(exactly: d), exact >= min, exact <= max else {
            throw BridgeInputError("\(path).\(key): must be between \(min) and \(max)")
        }
        return exact
    }

    public func int(_ key: String, min: Int, max: Int) throws -> Int? {
        try int64(key, min: Int64(min), max: Int64(max)).map { Int($0) }
    }

    public func double(_ key: String, min: Double, max: Double) throws -> Double? {
        guard let v = raw(key) else { return nil }
        guard !StrictJSON.isBool(v), let n = v as? NSNumber else { throw BridgeInputError("\(path).\(key): must be a number") }
        let d = n.doubleValue
        if d < min || d > max { throw BridgeInputError("\(path).\(key): must be between \(min) and \(max)") }
        return d
    }

    public func stringList(_ key: String, maxItems: Int = 64, maxLength: Int = 2048, multiline: Bool = false) throws -> [String]? {
        guard let v = raw(key) else { return nil }
        guard let list = v as? [Any] else { throw BridgeInputError("\(path).\(key): must be a list of strings") }
        if list.count > maxItems { throw BridgeInputError("\(path).\(key): more than \(maxItems) items") }
        return try list.enumerated().map { i, item in
            guard let s = item as? String else { throw BridgeInputError("\(path).\(key)[\(i)]: must be a string") }
            if s.isEmpty || s.utf16.count > maxLength {
                throw BridgeInputError("\(path).\(key)[\(i)]: must be 1 to \(maxLength) characters")
            }
            if let problem = Fields.problem(s, multiline: multiline, freeText: false) {
                throw BridgeInputError("\(path).\(key)[\(i)]: \(problem)")
            }
            return s
        }
    }

    public func object(_ key: String) throws -> Fields? {
        guard let v = raw(key) else { return nil }
        guard let o = v as? [String: Any] else { throw BridgeInputError("\(path).\(key): must be an object") }
        return Fields(path: "\(path).\(key)", map: o)
    }

    public func objectList(_ key: String, maxItems: Int) throws -> [Fields]? {
        guard let v = raw(key) else { return nil }
        guard let list = v as? [Any] else { throw BridgeInputError("\(path).\(key): must be a list of objects") }
        if list.count > maxItems { throw BridgeInputError("\(path).\(key): more than \(maxItems) items") }
        return try list.enumerated().map { i, item in
            guard let o = item as? [String: Any] else { throw BridgeInputError("\(path).\(key)[\(i)]: must be an object") }
            return Fields(path: "\(path).\(key)[\(i)]", map: o)
        }
    }

    /// A string → string map (`ios.resolve`, request headers).
    public func stringMap(_ key: String, maxItems: Int, maxKeyLength: Int, maxValueLength: Int) throws -> [String: String]? {
        guard let v = raw(key) else { return nil }
        guard let o = v as? [String: Any] else { throw BridgeInputError("\(path).\(key): must be an object") }
        if o.count > maxItems { throw BridgeInputError("\(path).\(key): more than \(maxItems) entries") }
        var out: [String: String] = [:]
        for (name, value) in o {
            if name.isEmpty || name.utf16.count > maxKeyLength {
                throw BridgeInputError("\(path).\(key): key '\(name.prefix(40))' has a bad length")
            }
            guard let s = value as? String else { throw BridgeInputError("\(path).\(key).\(name): must be a string") }
            if s.utf16.count > maxValueLength { throw BridgeInputError("\(path).\(key).\(name): longer than \(maxValueLength) characters") }
            // Keys are ASCII by the strict parser; values are not free text either.
            if let problem = Fields.problem(s, multiline: false, freeText: false) {
                throw BridgeInputError("\(path).\(key).\(name): \(problem)")
            }
            out[name] = s
        }
        return out
    }

    /// An enum by its raw value (= the Kotlin constant name).
    public func enumValue<E: RawRepresentable & CaseIterable>(_ key: String, _ type: E.Type) throws -> E? where E.RawValue == String {
        guard let s = try string(key, maxLength: 64) else { return nil }
        guard let e = E(rawValue: s) else {
            throw BridgeInputError("\(path).\(key): '\(s)' is not one of \(E.allCases.map(\.rawValue).joined(separator: ", "))")
        }
        return e
    }
}

/// Comparisons, trims and case folding on the bytes of ASCII text: never
/// Swift's Unicode-aware `==`, `trimmingCharacters` or `lowercased()`, which
/// make U+212A KELVIN SIGN equal to "K" (review 2026-12-02).
public enum BridgeText {
    /// The same bytes.
    public static func same(_ a: String, _ b: String) -> Bool { a.utf8.elementsEqual(b.utf8) }

    /// The same bytes, or both nil.
    public static func same(_ a: String?, _ b: String?) -> Bool {
        switch (a, b) {
        case (nil, nil): return true
        case (let a?, let b?): return same(a, b)
        default: return false
        }
    }

    /// A-Z folded to a-z, every other byte as it is.
    public static func lower(_ s: String) -> String {
        String(decoding: s.utf8.map { $0 >= 0x41 && $0 <= 0x5A ? $0 + 0x20 : $0 }, as: UTF8.self)
    }

    /// `s` without leading and trailing space, tab, LF and CR.
    public static func trim(_ s: String) -> String {
        let bytes = Array(s.utf8)
        let isSpace: (UInt8) -> Bool = { $0 == 0x20 || $0 == 0x09 || $0 == 0x0A || $0 == 0x0D }
        guard let first = bytes.firstIndex(where: { !isSpace($0) }), let last = bytes.lastIndex(where: { !isSpace($0) }) else { return "" }
        return String(decoding: bytes[first...last], as: UTF8.self)
    }

    /// Whether `s` contains `part`, byte for byte.
    public static func contains(_ s: String, _ part: String) -> Bool {
        let h = Array(s.utf8), n = Array(part.utf8)
        if n.isEmpty { return true }
        if n.count > h.count { return false }
        for i in 0...(h.count - n.count) where h[i..<(i + n.count)].elementsEqual(n) { return true }
        return false
    }

    /// Whether `s` starts with `prefix`, byte for byte.
    public static func hasPrefix(_ s: String, _ prefix: String) -> Bool { s.utf8.starts(with: prefix.utf8) }
}
