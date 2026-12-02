import Foundation

/// For the React Native and Flutter bridges, not app API: the library's own
/// judgement of the app's native security file and of JSON text the bridges
/// receive from JS / Dart (the twin of Android's
/// `internal/BridgeSecurityFile`).
///
/// The bridges keep their own model of the file, but they call these first,
/// so the strict parser and the file rules of ``PinVaultConfig/fromSecurityFile(options:)``
/// judge the input before any bridge code reads it: one file means the same
/// thing to a native app and to a bridge app, on every platform.
public enum BridgeSecurityFile {
    /// Nil, or why `text` is not one strict JSON object by the library's own
    /// parser: a key given twice, a trailing comma, content after the value,
    /// a comment, a bad escape or unpaired surrogate, nesting deeper than 9
    /// levels, more than `maxBytes` UTF-8 bytes. Keys are printable ASCII of at
    /// most 128 characters either way; with `asciiOnly` string values are too
    /// (tab, LF and CR allowed), without it values may hold any Unicode scalar
    /// (JS / Dart config carries free text such as a device alias: the
    /// bridge's field reader decides per field).
    public static func jsonProblem(_ text: String, asciiOnly: Bool, maxBytes: Int = 256 * 1024) -> String? {
        do {
            _ = try SecurityFileJSON.parseObject(bytes: Array(text.utf8), maxBytes: maxBytes, asciiOnly: asciiOnly)
            return nil
        } catch let e as SecurityFileError {
            return e.message
        } catch {
            return ErrorMessage.of(error) ?? "\(error)"
        }
    }

    /// Nil, or why the native security file (its bytes as read) is refused:
    /// the library's reader in partial mode, every rule about the values the
    /// file holds (strict JSON, printable ASCII, unknown keys, types and
    /// ranges, URL shape, host lists, `ios.resolve`, pins, duplicate ids /
    /// hosts / vault keys, enum values, endpoints, `staticPins` with
    /// `configApis`). What the file must contain (a block's `url`, bootstrap
    /// pins and signing keys, the probe build of a block, "neither configApis
    /// nor staticPins", a vault entry's `endpoint` and the block its
    /// `configApi` names) stays the bridge's rule. Bytes in: invalid UTF-8 is
    /// refused, never read with replacement characters.
    public static func fileProblem(_ bytes: [UInt8]) -> String? {
        do {
            try SecurityFile.checkPartial(bytes)
            return nil
        } catch let e as SecurityFileError {
            return e.message
        } catch {
            return (error as? PinVaultError)?.message ?? ErrorMessage.of(error) ?? "\(error)"
        }
    }

    /// SHA-256 of the file's bytes, lower-case hex: what the start log names so
    /// a build pipeline can pin the file.
    public static func fileDigest(_ bytes: [UInt8]) -> String {
        Hashing.sha256Hex(Data(bytes))
    }

    /// The native security file as read.
    public struct File: Sendable {
        /// The bytes as they are in the bundle (a byte order mark included).
        public let bytes: [UInt8]
        /// Where it came from, for messages: `pinvault_security.json (app bundle)`.
        public let source: String
        /// Its path on disk, for the start log.
        public let path: String
    }

    /// `pinvault_security.json` from the app's main bundle under the library's
    /// rules: at the top of the bundle's resources (a `.lproj` copy is
    /// refused: the trust would follow the device's language) and read with a
    /// bound (256 KB; a larger file is refused without being loaded whole).
    /// Nil when the app ships no such file.
    ///
    /// - Throws: ``SecurityFileError`` when the file is there but cannot be taken.
    public static func read() throws -> File? {
        try read(bundle: .main)
    }

    /// ``read()`` from another bundle: tests only (a bundle outside the app's
    /// code signature must not become the source of trust).
    static func read(bundle: Bundle) throws -> File? {
        guard bundle.url(forResource: "pinvault_security", withExtension: "json") != nil else { return nil }
        let file = try SecurityFile.read(bundle: bundle)
        return File(bytes: file.bytes, source: file.source, path: file.path)
    }

    /// The library's release decision: compiled without `DEBUG` (see
    /// ``SecurityFileOptions/acceptFileRelaxationsInRelease``). A bridge
    /// combines it with its own target's: release when either says so.
    public static var coreReleaseBuild: Bool {
        PinVault.shared.releaseBuild.get()
    }
}
