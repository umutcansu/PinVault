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
    public static func parse(_ text: String) -> EnrollmentLink? {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let value: Substring
        if let rest = dropPrefix(schemePrefix, of: trimmed) {
            value = rest
        } else if let rest = dropPrefix(linkPrefix, of: trimmed) {
            value = rest
        } else {
            value = Substring(trimmed)
        }
        guard (8...128).contains(value.utf8.count),
              value.utf8.allSatisfy({ isValueByte($0) }) else { return nil }
        return EnrollmentLink(value: String(value))
    }

    private static func dropPrefix(_ prefix: String, of text: String) -> Substring? {
        guard text.utf8.count >= prefix.utf8.count,
              text.prefix(prefix.count).lowercased() == prefix else { return nil }
        return text.dropFirst(prefix.count)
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
