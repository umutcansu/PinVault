import Foundation

/// What a scanned QR code or an opened link hands the app for enrollment: the
/// enrollment token, or an enrollment policy code, and nothing else.
///
/// ```swift
/// guard let link = EnrollmentLink.parse(scannedText) else { return showError() }
/// let result = await PinVault.shared.enrollForResult(token: link.value)
/// ```
///
/// Accepted: the bare value (the panel's QR shows a policy code as it is),
/// `pinvault-enroll:<value>` and `pinvault://enroll?token=<value>`. The value is
/// 8–128 characters of `A–Z a–z 0–9 - _` (tokens are base64url, codes Crockford base32). Everything else is refused (nil): a
/// link that also carries an address, a pin or a second token, a fragment,
/// another scheme, percent-escapes. Where the device connects to comes from the
/// app's security file or code, never from a QR code — a planted QR may at most
/// hand over a token, and the verification code the app shows
/// (`enrollmentVerificationCode`) is what the administrator compares before
/// approving.
///
/// A link can be opened by any app or web page: ask the user before enrolling
/// with a value that arrived by a link. Shared rules: parity fixture
/// `Fixtures/parity/enrollment-link.json` (Android: `config/EnrollmentLink.kt`).
public struct EnrollmentLink: Sendable, Equatable, CustomStringConvertible {
    /// The token or code, to pass to `enrollForResult(token:)`. A secret: do not log it.
    public let value: String

    public var description: String { "EnrollmentLink(value=****)" }

    private static let schemePrefix = "pinvault-enroll:"
    private static let linkPrefix = "pinvault://enroll?token="

    /// The token or code in `text`, or nil when `text` is anything else.
    ///
    /// Works on the UTF-8 bytes: only space, tab, CR and LF around the text
    /// are dropped (Foundation's whitespace set also takes U+0085 and more,
    /// which the Android library keeps), and the prefixes are compared with
    /// ASCII-only case folding (Unicode case mapping lower-cases `İ` to `i̇`
    /// and Swift compares U+212A KELVIN SIGN equal to `K`): one QR code must
    /// read the same on both platforms.
    public static func parse(_ text: String) -> EnrollmentLink? {
        let bytes = Array(text.utf8)
        var start = 0
        var end = bytes.count
        while start < end, isTrimmed(bytes[start]) { start += 1 }
        while end > start, isTrimmed(bytes[end - 1]) { end -= 1 }
        var value = bytes[start..<end]
        if let rest = dropPrefix(schemePrefix, of: value) {
            value = rest
        } else if let rest = dropPrefix(linkPrefix, of: value) {
            value = rest
        }
        guard (8...128).contains(value.count), value.allSatisfy({ isValueByte($0) }) else { return nil }
        return EnrollmentLink(value: String(decoding: value, as: UTF8.self))
    }

    private static func isTrimmed(_ b: UInt8) -> Bool {
        b == UInt8(ascii: " ") || b == 0x09 || b == 0x0D || b == 0x0A
    }

    /// `text` after `prefix` (lower-case ASCII), compared byte by byte with
    /// only `A`–`Z` folded to `a`–`z`; nil when it does not start so.
    private static func dropPrefix(_ prefix: String, of text: ArraySlice<UInt8>) -> ArraySlice<UInt8>? {
        let wanted = Array(prefix.utf8)
        guard text.count >= wanted.count else { return nil }
        for (offset, w) in wanted.enumerated() {
            var b = text[text.startIndex + offset]
            if b >= UInt8(ascii: "A"), b <= UInt8(ascii: "Z") { b += 0x20 }
            if b != w { return nil }
        }
        return text.dropFirst(wanted.count)
    }

    private static func isValueByte(_ b: UInt8) -> Bool {
        switch b {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"),
             UInt8(ascii: "a")...UInt8(ascii: "z"),
             UInt8(ascii: "0")...UInt8(ascii: "9"),
             UInt8(ascii: "-"), UInt8(ascii: "_"):
            return true
        default:
            return false
        }
    }
}
