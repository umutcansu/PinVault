import Foundation

// Starting from the app's security file (`pinvault_security.json`), the second
// way to configure the library next to the code builders.
//
// The file is in the format the React Native /
// Flutter bridges read as their "native security file" (README "Native
// security file"): same keys, same limits, same strictness. It is a resource
// of the app bundle, so the code signature seals it. In this mode the file is
// the only source of trust: pins, signing keys, URLs, hosts, scopes,
// relaxations, `require` and `ios.resolve` come from it and from nowhere else;
// the app's code adds only what JSON cannot hold or what anchors no trust
// (``SecurityFileOptions``). A config made with the builders never reads the
// file, and the two are not mixed.
//
// The mapping is the bridges' release build with a native file and an app that
// sends exactly what the file declares: every non-optional block starts, a
// block names its https `url`, carries bootstrap pins unless it allows an
// unpinned Config API and signing keys unless it allows unsigned configs (a
// relaxation the file grants runs in a release build only when the app's code
// names the block in `SecurityFileOptions.acceptFileRelaxationsInRelease`,
// as code mode needs `allowRelaxationsInRelease()`), every declared block is
// held to the builder rules (optional ones too), `require` and
// `ios.resolve` are applied, a vault file gets from its entry what it gives
// and the library's defaults for the rest. The cases both libraries share are
// `Tests/PinVaultTests/Fixtures/parity/security-file.json`.

/// A problem with the app's security file: missing, unreadable, not the
/// expected JSON, or a value the library refuses. `PinVault.start()` returns it
/// inside ``InitResult/failed(reason:exception:)``.
public struct SecurityFileError: Error, Sendable, Equatable, CustomStringConvertible, LocalizedError {
    /// Where the file came from, e.g. `pinvault_security.json (app bundle)`.
    public let source: String
    /// What is wrong, starting with the JSON path of the value when there is
    /// one (`configApis[0].url: must be an https:// URL`).
    public let message: String

    public init(source: String, message: String) {
        self.source = source
        self.message = message
    }

    public var description: String { "\(source): \(message)" }
    public var errorDescription: String? { description }

    /// A problem at `path` (empty = the file itself); the source is filled in by the caller.
    static func at(_ path: String, _ text: String) -> SecurityFileError {
        SecurityFileError(source: "", message: path.isEmpty ? text : "\(path): \(text)")
    }

    func from(_ source: String) -> SecurityFileError {
        SecurityFileError(source: source, message: message)
    }
}

/// What the app's code may add to a config started from the security file.
///
/// Only settings that anchor no trust, or that JSON cannot hold: nothing here
/// changes pins, signing keys, URLs, hosts, scopes, relaxations, `require` or
/// `ios.resolve` — those are the file's alone.
public struct SecurityFileOptions: Sendable {
    /// Ids of blocks the file marks `"optional": true` that this start should
    /// run too (an mTLS block used once the device is enrolled, say). Each id
    /// must be declared in the file; naming a non-optional block changes
    /// nothing. With `require.managedTrustRoots` every block starts anyway.
    public var includeOptional: [String]
    /// A human-readable name of the device for the server's tracking.
    public var deviceAlias: String?
    /// Receives every ``PinVaultConnectionEvent`` (``PinVaultConfig/Builder/onConnectionEvent(_:)``).
    public var connectionListener: PinVaultConnectionListener?
    /// The app's verdict on the device, asked before sensitive operations
    /// (``PinVaultConfig/Builder/environmentGuard(_:)-(EnvironmentGuard)``). It can only refuse.
    public var environmentGuard: (any EnvironmentGuard)?
    /// An integrity token sent with every enrollment request
    /// (``PinVaultConfig/Builder/integrityTokenProvider(_:)-(IntegrityTokenProvider)``).
    public var integrityTokenProvider: (any IntegrityTokenProvider)?
    /// A second opinion forwarded inside attestation reports
    /// (``PinVaultConfig/Builder/integrityVerdictProvider(_:)``); the server verifies it.
    public var integrityVerdictProvider: (any IntegrityVerdictProvider)?
    /// Retries when the backend is unreachable during start, 1…10.
    public var maxRetryCount: Int
    /// The periodic update interval in hours, 1…720 (30 days).
    public var updateIntervalHours: Int64
    /// The periodic update interval in minutes, 15…43200 (30 days); wins over hours when set.
    public var updateIntervalMinutes: Int64?
    /// Where a vault file's stored copy lives, by file key (encrypted either
    /// way); a file not named keeps the default. Each key must be a vault file
    /// the security file declares.
    public var vaultFileStorage: [String: StorageStrategy]
    /// The access token of a `TOKEN` / `TOKEN_MTLS` vault file, asked on every
    /// download with the file's key (a secret the app obtains at run time, so
    /// it is never in the file). Nil, or nil / blank for a key: that file is
    /// requested without a token.
    public var vaultFileAccessToken: (@Sendable (_ key: String) -> String?)?
    /// The code-side acknowledgement of the file's relaxations in a release
    /// build, per block: the ids of the blocks that keep them, the same as
    /// `allowRelaxationsInRelease()` on a block in code mode. A file block with
    /// `"allowUnsigned": true`, `"allowUnpinnedConfigApi": true` or
    /// `"allowServerGeneratedKey": true` starts in a debug build either way; in
    /// a release build `start` refuses it unless its id is named here, so a
    /// development file shipped by mistake does not run unsigned, unpinned or
    /// with server-made keys unnoticed, and acknowledging one block does not
    /// cover another the file may gain later. Each id must be a block the file
    /// declares. Default: none.
    ///
    /// "Release build" means the library compiled without the `DEBUG`
    /// condition: a distribution configuration that defines `DEBUG` (in
    /// `SWIFT_ACTIVE_COMPILATION_CONDITIONS`) is treated as a debug build and
    /// this rule does not run there.
    public var acceptFileRelaxationsInRelease: [String]

    public init(
        includeOptional: [String] = [],
        deviceAlias: String? = nil,
        connectionListener: PinVaultConnectionListener? = nil,
        environmentGuard: (any EnvironmentGuard)? = nil,
        integrityTokenProvider: (any IntegrityTokenProvider)? = nil,
        integrityVerdictProvider: (any IntegrityVerdictProvider)? = nil,
        maxRetryCount: Int = PinVaultConfig.defaultMaxRetry,
        updateIntervalHours: Int64 = PinVaultConfig.defaultUpdateIntervalHours,
        updateIntervalMinutes: Int64? = nil,
        vaultFileStorage: [String: StorageStrategy] = [:],
        vaultFileAccessToken: (@Sendable (_ key: String) -> String?)? = nil,
        acceptFileRelaxationsInRelease: [String] = []
    ) {
        self.includeOptional = includeOptional
        self.deviceAlias = deviceAlias
        self.connectionListener = connectionListener
        self.environmentGuard = environmentGuard
        self.integrityTokenProvider = integrityTokenProvider
        self.integrityVerdictProvider = integrityVerdictProvider
        self.maxRetryCount = maxRetryCount
        self.updateIntervalHours = updateIntervalHours
        self.updateIntervalMinutes = updateIntervalMinutes
        self.vaultFileStorage = vaultFileStorage
        self.vaultFileAccessToken = vaultFileAccessToken
        self.acceptFileRelaxationsInRelease = acceptFileRelaxationsInRelease
    }
}

extension PinVaultConfig {
    /// The resource name of the security file in the app bundle.
    public static let securityFileName = "pinvault_security.json"

    /// The config the app's security file (`pinvault_security.json` in the
    /// app's main bundle) declares, with `options` added. The file is the only
    /// source of trust: see ``SecurityFileOptions`` for what code may add.
    ///
    /// Only `Bundle.main` is read: an iOS app bundle's resources are sealed by
    /// the app's code signature, a bundle opened from a directory (a download,
    /// say) is not. An unbundled macOS executable (a command-line tool) has no
    /// such seal: there `Bundle.main` is the executable's directory and the
    /// file next to the binary is read. The file must sit at the top of the
    /// bundle's resources: a copy in `Base.lproj` / `<lang>.lproj` is refused,
    /// as it would give the device a trust that depends on its language.
    ///
    /// The result is what `PinVault.shared.start()` starts with; pass it to
    /// ``PinVault/enrollForResult(config:token:)`` to enroll before start.
    ///
    /// - Throws: ``SecurityFileError`` when the file is missing, not at the top
    ///   of the bundle's resources, larger than 256 KB, not the expected JSON
    ///   (printable ASCII only), or declares something the library refuses.
    public static func fromSecurityFile(options: SecurityFileOptions = SecurityFileOptions()) throws -> PinVaultConfig {
        try fromSecurityFile(bundle: .main, options: options)
    }

    /// ``fromSecurityFile(options:)`` from another bundle: tests only, never public
    /// (a bundle outside the app's code signature would become the source of trust).
    static func fromSecurityFile(bundle: Bundle, options: SecurityFileOptions = SecurityFileOptions()) throws -> PinVaultConfig {
        let file = try SecurityFile.read(bundle: bundle)
        return try fromSecurityFileBytes(file.bytes, source: file.source, options: options)
    }

    /// ``fromSecurityFile(options:)`` for the file's text (tests).
    static func fromSecurityFileText(_ text: String, source: String, options: SecurityFileOptions = SecurityFileOptions()) throws -> PinVaultConfig {
        try fromSecurityFileBytes(Array(text.utf8), source: source, options: options)
    }

    /// ``fromSecurityFile(options:)`` for the file's bytes as read.
    static func fromSecurityFileBytes(_ bytes: [UInt8], source: String, options: SecurityFileOptions = SecurityFileOptions()) throws -> PinVaultConfig {
        do {
            var config = try SecurityFile.build(bytes, options: options)
            config.securityFileOrigin = SecurityFileOrigin(bytes: bytes, source: source, options: options)
            return config
        } catch let e as SecurityFileError {
            throw e.from(source)
        }
    }
}

/// Where a config started from the security file came from: the file's
/// SHA-256 (logged at start so a build pipeline can pin it) and a fingerprint
/// of everything that decides what runs — the file's bytes and the
/// block-selecting options. A second start from the file is Ready only for
/// the same fingerprint (``PinVault/sameSecurityFileStart(running:requested:)``).
struct SecurityFileOrigin: Sendable, Equatable {
    /// SHA-256 of the file's bytes, lower-case hex.
    let sha256Hex: String
    /// Where the file was read, e.g. `pinvault_security.json (app bundle)`.
    let source: String
    /// SHA-256 over the file's digest and the sorted `includeOptional` and
    /// `acceptFileRelaxationsInRelease` ids.
    let fingerprint: String

    init(bytes: [UInt8], source: String, options: SecurityFileOptions) {
        sha256Hex = Hashing.sha256Hex(Data(bytes))
        self.source = source
        // Ids are single-line ASCII (they must be ids the file declares), so a
        // newline cannot occur inside one.
        let selecting = [
            "file=" + sha256Hex,
            "includeOptional=" + Set(options.includeOptional).sorted().joined(separator: "\n"),
            "acceptFileRelaxationsInRelease=" + Set(options.acceptFileRelaxationsInRelease).sorted().joined(separator: "\n"),
        ].joined(separator: "\n")
        fingerprint = Hashing.sha256Hex(Data(selecting.utf8))
    }

    /// The line logged once at a file-mode start (R9).
    static func readLine(sha256Hex: String, source: String, path: String) -> String {
        "Starting from the security file \(source) at \(path), SHA-256 \(sha256Hex)"
    }
}

/// The security file → ``PinVaultConfig`` mapping.
enum SecurityFile {
    static let maxFileBytes = 256 * 1024
    static let maxConfigApis = 16
    static let maxVaultFiles = 64
    static let maxPins = 256
    static let maxPinsPerHost = 16
    static let keyLength = 4096
    /// The longest `require.expiredConfigGraceSeconds` (7 days), as the bridges' release builds.
    static let maxGraceSeconds: Int64 = 7 * 24 * 3600
    static let maxOfflineAgeSeconds: Int64 = 10 * 365 * 24 * 3600
    /// The longest client certificate lifetime a file may allow (the library default).
    static let maxClientCertLifetimeDays = 825

    /// The file as read from `bundle`: its bytes, where it came from, its path.
    struct Read {
        let bytes: [UInt8]
        let source: String
        let path: String
    }

    /// Reads `pinvault_security.json` from the top of `bundle`'s resources,
    /// at most ``maxFileBytes`` (a larger file is refused without being
    /// loaded whole). The bytes are kept as they are: the byte order mark is
    /// the parser's business.
    static func read(bundle: Bundle) throws -> Read {
        let source = "\(PinVaultConfig.securityFileName) (app bundle)"
        guard let url = bundle.url(forResource: "pinvault_security", withExtension: "json") else {
            throw SecurityFileError(
                source: source,
                message: "not in the app bundle; add pinvault_security.json (the bridges' native security file format) to the app target, or configure " +
                    "PinVault in code and call start(config:)"
            )
        }
        // A localized copy (Base.lproj, <lang>.lproj) wins the lookup over the
        // top-level one: the trust would then follow the device's language.
        let directory = url.deletingLastPathComponent().resolvingSymlinksInPath().standardizedFileURL.path
        let resources = (bundle.resourceURL ?? bundle.bundleURL).resolvingSymlinksInPath().standardizedFileURL.path
        guard directory == resources else {
            throw SecurityFileError(
                source: source,
                message: "found at \(url.path), not at the top of the bundle's resources; a copy in a .lproj folder would " +
                    "make the trust depend on the device's language: put the file in the app target's resources, not localized"
            )
        }
        let bytes: [UInt8]
        do {
            let handle = try FileHandle(forReadingFrom: url)
            defer { try? handle.close() }
            bytes = Array(try handle.read(upToCount: maxFileBytes + 1) ?? Data())
        } catch {
            throw SecurityFileError(source: source, message: "cannot be read (\(ErrorMessage.of(error) ?? "\(error)"))")
        }
        if bytes.count > maxFileBytes {
            throw SecurityFileError(source: source, message: "larger than \(maxFileBytes) bytes")
        }
        return Read(bytes: bytes, source: source, path: url.path)
    }

    /// One `configApis[]` entry, read.
    private struct Block {
        let path: String
        let id: String
        let optional: Bool
        let configure: (ConfigApiBlock.Builder) -> Void
        let url: String
    }

    /// The bounds of the options code may set (Android `SecurityFileOptions.Builder`).
    static let maxRetryRange = 1...10
    static let updateIntervalHoursRange: ClosedRange<Int64> = 1...720
    static let updateIntervalMinutesRange: ClosedRange<Int64> = 15...(720 * 60)

    static func build(_ bytes: [UInt8], options: SecurityFileOptions) throws -> PinVaultConfig {
        guard let config = try evaluate(bytes, options: options, partial: false) else {
            throw SecurityFileError.at("", "no configuration") // unreachable: a full evaluation builds or throws
        }
        return config
    }

    /// The file's judgement in PARTIAL mode, for the React Native / Flutter
    /// bridges (``BridgeSecurityFile/fileProblem(_:)``): every rule about the
    /// values that ARE in the file (strict JSON, ASCII, unknown keys, types and
    /// ranges, URL shape, host lists, `ios.resolve`, pins, duplicates, enum
    /// values, endpoints, `staticPins` with `configApis`), none of the rules
    /// about what the file must contain, which the bridges keep: a block's
    /// `url`, `bootstrapPins` and `signaturePublicKeys`, the probe build of a
    /// block, "neither configApis nor staticPins", a vault entry's `endpoint`
    /// and the block its `configApi` names. Throws ``SecurityFileError``.
    static func checkPartial(_ bytes: [UInt8]) throws {
        _ = try evaluate(bytes, options: SecurityFileOptions(), partial: true)
    }

    /// One reader for both modes; nil only in partial mode (nothing is built there).
    private static func evaluate(_ bytes: [UInt8], options: SecurityFileOptions, partial: Bool) throws -> PinVaultConfig? {
        try checkBounds(options)
        let root = try SecurityFileJSON.parseObject(bytes: bytes, maxBytes: maxFileBytes)

        // configApis[]
        var blocks: [Block] = []
        for b in try root.objectList("configApis", maxItems: maxConfigApis) ?? [] {
            let block = try readBlock(b, options: options, partial: partial)
            if blocks.contains(where: { $0.id == block.id }) {
                throw SecurityFileError.at(b.path("id"), "'\(block.id)' is declared twice")
            }
            blocks.append(block)
        }

        // ios
        var resolve: [String: String]?
        if let ios = try root.object("ios") {
            resolve = try ios.stringMap("resolve", maxItems: 64, maxKeyLength: 255, maxValueLength: 255)
            try ios.finish()
            // The names under the pin host rules without a wildcard (the
            // Android library checks the same, although it does not use the map).
            for (host, address) in (resolve ?? [:]).sorted(by: { $0.key < $1.key }) {
                let path = ios.path("resolve") + ".\(host)"
                if let problem = PinConfigValidator.hostPatternError(host) { throw SecurityFileError.at(path, problem) }
                if host.contains("*") { throw SecurityFileError.at(path, "'\(host)' must be a host name, not a wildcard") }
                if address.isEmpty || address.utf8.contains(where: { $0 == UInt8(ascii: "/") || $0 == UInt8(ascii: "*") || isAsciiSpace($0) }) {
                    throw SecurityFileError.at(path, "'\(address)' is not an address (an IP or a host name, no '/', '*' or whitespace)")
                }
            }
        }

        // staticPins
        var staticPins: CertificateConfig?
        if let s = try root.object("staticPins") {
            guard let pins = try s.objectList("pins", maxItems: maxPins)?.map(hostPin) else {
                throw SecurityFileError.at(s.path("pins"), "required")
            }
            let config = CertificateConfig(
                version: try s.int("version", min: 0, max: Int(Int32.max)) ?? 0,
                pins: pins,
                forceUpdate: try s.bool("forceUpdate") ?? false
            )
            try s.finish()
            // The rule start(config:) holds embedded pins to, here with the path.
            do { try PinConfigValidator.validate(config) } catch { throw SecurityFileError.at(s.path, describe(error)) }
            staticPins = config
        }

        // require
        let builder = PinVaultConfig.Builder()
        var managedTrustRoots = false
        if let r = try root.object("require") {
            let unlocked = try r.bool("requireUnlockedDevice") == true
            let fallback = try r.bool("requireUnlockedDeviceAllowFallback") == true
            if unlocked { builder.requireUnlockedDevice(allowFallback: fallback) }
            if try r.bool("requireHardwareBackedKeys") == true { builder.requireHardwareBackedKeys() }
            managedTrustRoots = try r.bool("managedTrustRoots") == true
            if managedTrustRoots { builder.managedTrustRoots() }
            if try r.bool("wipeVaultFilesOnRevocation") == true { builder.wipeVaultFilesOnRevocation() }
            if let hosts = try r.stringList("requireCaTrust", maxItems: 64, maxLength: 255) {
                try checkHostList(r.path("requireCaTrust"), hosts)
                try apply(r.path("requireCaTrust"), to: builder) { $0.requireCaTrust(hosts) }
            }
            if let ids = try r.stringList("expectedBundleIds", maxItems: 16, maxLength: 255) {
                try checkEach(r.path("expectedBundleIds"), ids, isBundleId, "is not a bundle identifier (letters A–Z a–z, digits, '.' and '-')")
                try apply(r.path("expectedBundleIds"), to: builder) { $0.expectedBundleId(ids) }
            }
            if let ids = try r.stringList("expectedTeamIds", maxItems: 16, maxLength: 32) {
                try checkEach(r.path("expectedTeamIds"), ids, isTeamId, "is not an Apple team id (10 letters A–Z a–z and digits)")
                try apply(r.path("expectedTeamIds"), to: builder) { $0.expectedTeamId(ids) }
            }
            if let s = try r.int64("expiredConfigGraceSeconds", min: 0, max: maxGraceSeconds) {
                builder.expiredConfigGrace(s, .seconds)
            }
            if let s = try r.int64("vaultFileMaxOfflineAgeSeconds", min: 1, max: maxOfflineAgeSeconds) {
                builder.vaultFileMaxOfflineAge(s, .seconds)
            }
            if let strength = try r.enumValue("userAuthStrength", UserAuthStrength.self) { builder.userAuthStrength(strength) }
            // Another platform's keys: read and held to that platform's format
            // (the file is shared, a value Android refuses is refused here too), applied there.
            if let digests = try r.stringList("expectedSignerSha256", maxItems: 16, maxLength: 128) {
                try checkEach(r.path("expectedSignerSha256"), digests, { normalizeSha256Hex($0) != nil },
                              "is not a SHA-256 in hex (64 hex characters, colons allowed)")
            }
            _ = try r.bool("requirePinnedReactNativeNetworking")
            _ = try r.bool("allowUnpinnedReactNativeNetworking")
            try r.finish()
        }

        // vaultFiles[] (read now, checked against the started blocks below)
        let vaultEntries = try root.objectList("vaultFiles", maxItems: maxVaultFiles) ?? []
        try root.finish()

        if blocks.isEmpty && staticPins == nil && !partial {
            throw SecurityFileError.at("", "declares neither configApis nor staticPins")
        }
        // Static pins start the library offline: the blocks would never be used.
        if !blocks.isEmpty && staticPins != nil {
            throw SecurityFileError.at(
                "staticPins", "cannot be given together with configApis: static pins start the library offline and no " +
                    "Config API would ever be used; keep one of the two"
            )
        }

        // Which blocks start: every one the file does not mark optional, the
        // optional ones the app names — all of them with managed trust roots,
        // where a block left out would put its hosts on root trust instead of their pins.
        for id in options.includeOptional where !blocks.contains(where: { $0.id == id }) {
            throw SecurityFileError.at(
                "", "options.includeOptional names Config API '\(id)', which the file does not declare " +
                    "(declared: \(blocks.map { "'\($0.id)'" }.joined(separator: ", ")))"
            )
        }
        for id in options.acceptFileRelaxationsInRelease where !blocks.contains(where: { $0.id == id }) {
            throw SecurityFileError.at(
                "", "options.acceptFileRelaxationsInRelease names Config API '\(id)', which the file does not declare " +
                    "(declared: \(blocks.map { "'\($0.id)'" }.joined(separator: ", ")))"
            )
        }
        let started = blocks.filter { !$0.optional || managedTrustRoots || options.includeOptional.contains($0.id) }
        if partial {
            // The vault entries' own values (key, enums, endpoint shape,
            // duplicates); which block serves each is the bridge's call.
            var vaultKeys: [String] = []
            for f in vaultEntries {
                let key = try readVaultFile(f, started: started, declared: blocks, options: options, into: nil)
                if vaultKeys.contains(key) { throw SecurityFileError.at(f.path("key"), "'\(key)' is declared twice") }
                vaultKeys.append(key)
            }
            return nil
        }
        if started.isEmpty && staticPins == nil {
            throw SecurityFileError.at(
                "", "every Config API the file declares is optional and none is named in options.includeOptional, " +
                    "and the file has no staticPins: nothing to start"
            )
        }
        for block in started { builder.configApi(block.id, url: block.url, block.configure) }

        var vaultKeys: [String] = []
        for f in vaultEntries {
            let key = try readVaultFile(f, started: started, declared: blocks, options: options, into: builder)
            if vaultKeys.contains(key) { throw SecurityFileError.at(f.path("key"), "'\(key)' is declared twice") }
            vaultKeys.append(key)
        }
        for key in options.vaultFileStorage.keys.sorted() where !vaultKeys.contains(key) {
            throw SecurityFileError.at("", "options.vaultFileStorage names vault file '\(key)', which the file does not declare")
        }

        if let staticPins { builder.staticPins(staticPins) }
        if let resolve {
            try apply("ios.resolve", to: builder) { b in
                for (host, address) in resolve.sorted(by: { $0.key < $1.key }) { b.resolve(host: host, to: address) }
            }
        }

        // What code adds: nothing that anchors trust.
        builder.maxRetryCount(options.maxRetryCount)
        builder.updateIntervalHours(options.updateIntervalHours)
        if let v = options.updateIntervalMinutes { builder.updateIntervalMinutes(v) }
        if let v = options.deviceAlias { builder.deviceAlias(v) }
        if let v = options.connectionListener { builder.onConnectionEvent(v) }
        if let v = options.environmentGuard { builder.environmentGuard(v) }
        if let v = options.integrityTokenProvider { builder.integrityTokenProvider(v) }
        if let v = options.integrityVerdictProvider { builder.integrityVerdictProvider(v) }

        do {
            return try builder.build()
        } catch {
            throw SecurityFileError.at("", describe(error))
        }
    }

    private static func readBlock(_ b: SecurityFileFields, options: SecurityFileOptions, partial: Bool = false) throws -> Block {
        let id = try b.requireString("id", maxLength: 128)
        let url = try httpsUrl(b, "url")
        let bootstrapPins = try b.objectList("bootstrapPins", maxItems: maxPins)?.map(hostPin)
        if let bootstrapPins, !bootstrapPins.isEmpty {
            // Across the entries (a host named twice), with the same rules as a fetched config.
            do { try PinConfigValidator.validate(CertificateConfig(pins: bootstrapPins)) } catch {
                throw SecurityFileError.at(b.path("bootstrapPins"), describe(error))
            }
        }
        let keys = try b.stringList("signaturePublicKeys", maxItems: 16, maxLength: keyLength, multiline: true)
        let requiredSignatures = try b.int("requiredSignatures", min: 1, max: 16)
        let recoveryKeys = try b.stringList("recoveryPublicKeys", maxItems: 16, maxLength: keyLength, multiline: true)
        let requiredRecovery = try b.int("requiredRecoverySignatures", min: 1, max: 16)
        let serverScope = try b.string("serverScope", maxLength: 128)
        let clientCaPins = try b.stringList("clientCaPins", maxItems: 16, maxLength: 128)
        let allowUnsigned = try b.bool("allowUnsigned") == true
        let allowUnpinned = try b.bool("allowUnpinnedConfigApi") == true
        let allowServerKey = try b.bool("allowServerGeneratedKey") == true
        let attestation = try b.bool("attestation") == true
        let tokenHosts = try b.stringList("tokenHosts", maxItems: 64, maxLength: 255)
        let proof = try b.bool("proofOfPossession") == true
        let clientCertHosts = try b.stringList("clientCertHosts", maxItems: 64, maxLength: 2048)
        if let clientCertHosts { try checkClientCertHosts(b.path("clientCertHosts"), clientCertHosts) }
        let enrollmentUrl = try httpsUrl(b, "enrollmentUrl")
        let renewalUrl = try httpsUrl(b, "renewalUrl")
        let healthEndpoint = try relativeEndpoint(b, "healthEndpoint")
        // 2.14.0: the block's own paths and identity label. A bridge release
        // build takes them from here and from nowhere else (JS / Dart could
        // retarget where the enrollment token goes, or present another
        // block's identity), so the file must be able to say them.
        let configEndpoint = try pathEndpoint(b, "configEndpoint")
        let enrollmentEndpoint = try pathEndpoint(b, "enrollmentEndpoint")
        let clientCertEndpoint = try pathEndpoint(b, "clientCertEndpoint")
        let vaultReportEndpoint = try pathEndpoint(b, "vaultReportEndpoint")
        let clientCertLabel = try b.string("clientCertLabel", maxLength: maxClientCertLabelLength)
        if let clientCertLabel, let problem = clientCertLabelProblem(clientCertLabel) {
            throw SecurityFileError.at(b.path("clientCertLabel"), problem)
        }
        let maxLifetime = try b.int("maxClientCertLifetimeDays", min: 1, max: maxClientCertLifetimeDays)
        let wantPinsFor = try b.stringList("wantPinsFor", maxItems: 256, maxLength: 255)
        if let wantPinsFor { try checkHostList(b.path("wantPinsFor"), wantPinsFor) }
        let optional = try b.bool("optional") == true
        try b.finish()

        // Partial mode (the bridges): what a block must contain, and its probe
        // build, are the bridge's rules.
        if partial {
            return Block(path: b.path, id: id, optional: optional, configure: { _ in }, url: url ?? "")
        }

        // Nothing but the file names where the block talks to, which pins its
        // first connection trusts and whose signature its configs carry.
        guard let url else {
            throw SecurityFileError.at(b.path("url"), "required: the file is the only place that names the Config API '\(id)' talks to")
        }
        if (bootstrapPins ?? []).isEmpty && !allowUnpinned {
            throw SecurityFileError.at(
                b.path("bootstrapPins"), "required for Config API '\(id)' (or \"allowUnpinnedConfigApi\": true, which trusts " +
                    "every certificate authority on the device for the first connection)"
            )
        }
        if (keys ?? []).isEmpty && !allowUnsigned {
            throw SecurityFileError.at(
                b.path("signaturePublicKeys"), "required for Config API '\(id)' (or \"allowUnsigned\": true, which accepts " +
                    "configs nobody signed)"
            )
        }

        // Only a block the app's code names keeps its relaxations in a release build.
        let acknowledged = options.acceptFileRelaxationsInRelease.contains(id)
        let configure: (ConfigApiBlock.Builder) -> Void = { api in
            if let bootstrapPins { api.bootstrapPins(bootstrapPins) }
            if let healthEndpoint { api.healthEndpoint(healthEndpoint) }
            if let configEndpoint { api.configEndpoint(configEndpoint) }
            if let enrollmentEndpoint { api.enrollmentEndpoint(enrollmentEndpoint) }
            if let clientCertEndpoint { api.clientCertEndpoint(clientCertEndpoint) }
            if let vaultReportEndpoint { api.vaultReportEndpoint(vaultReportEndpoint) }
            if let clientCertLabel { api.clientCertLabel(clientCertLabel) }
            if let keys { api.signaturePublicKeys(keys) }
            if let requiredSignatures { api.requiredSignatures(requiredSignatures) }
            if let recoveryKeys { api.recoveryPublicKeys(recoveryKeys) }
            if let requiredRecovery { api.requiredRecoverySignatures(requiredRecovery) }
            if allowUnsigned { api.allowUnsigned() }
            if let serverScope { api.serverScope(serverScope) }
            if allowUnpinned { api.allowUnpinnedConfigApi() }
            // A release build keeps them only when the app's code named the
            // block; otherwise start refuses it (PinVault.releaseRefusal).
            if acknowledged { api.allowRelaxationsInRelease() }
            if allowServerKey { api.allowServerGeneratedKey() }
            if let clientCaPins { api.clientCaPins(clientCaPins) }
            if let maxLifetime { api.maxClientCertLifetimeDays(maxLifetime) }
            if let clientCertHosts { api.clientCertHosts(clientCertHosts) }
            if let wantPinsFor { api.wantPinsFor(wantPinsFor) }
            if let renewalUrl { api.renewalUrl(renewalUrl) }
            if let enrollmentUrl { api.enrollmentUrl(enrollmentUrl) }
            if attestation { api.attestation() }
            if let tokenHosts { api.tokenHosts(tokenHosts) }
            if proof { api.proofOfPossession() }
        }
        // The block's builder rules, checked for every declared block (optional
        // or not, started or not) so a broken block is refused with its path.
        let probe = ConfigApiBlock.Builder(id, url: url)
        configure(probe)
        do {
            let built = try probe.build()
            if let problem = built.configurationError() { throw PinVaultError.invalidConfiguration(problem) }
        } catch {
            throw SecurityFileError.at(b.path, describe(error))
        }
        return Block(path: b.path, id: id, optional: optional, configure: configure, url: url)
    }

    /// Reads one `vaultFiles[]` entry and registers it on `builder`; returns its
    /// key. A nil `builder` is partial mode (the bridges): the entry's values
    /// are checked, its `endpoint` is not required and its `configApi` is not
    /// matched against the blocks.
    private static func readVaultFile(
        _ f: SecurityFileFields, started: [Block], declared: [Block], options: SecurityFileOptions,
        into builder: PinVaultConfig.Builder?
    ) throws -> String {
        let key = try f.requireString("key", maxLength: 128)
        let signatureKey = try f.string("signaturePublicKey", maxLength: keyLength, multiline: true)
        let encryption = try f.enumValue("encryption", VaultFileEncryption.self)
        let userAuth = try f.enumValue("userAuth", UserAuth.self)
        let maxOfflineAge = try f.int64("maxOfflineAgeSeconds", min: 1, max: maxOfflineAgeSeconds)
        let wipeWhenStale = try f.bool("wipeWhenStale") == true
        let configApi = try f.string("configApi", maxLength: 128)
        let endpoint = try relativeEndpoint(f, "endpoint")
        let policy = try f.enumValue("accessPolicy", VaultFileAccessPolicy.self)
        try f.finish()

        let partial = builder == nil
        // Partial mode: a stand-in so the probe below still checks the entry's other values.
        guard let endpoint = endpoint ?? (partial ? "partial-mode" : nil) else {
            throw SecurityFileError.at(f.path("endpoint"), "required")
        }
        // The block that serves the file also vouches for it (its signing keys
        // check a file without its own signaturePublicKey): it must be one this start runs.
        let apiId = configApi ?? ConfigApiBlock.defaultId
        if !partial && !started.contains(where: { $0.id == apiId }) {
            let given = configApi == nil ? "not given, and the library's default '\(apiId)'" : "'\(apiId)'"
            let why = declared.contains(where: { $0.id == apiId })
                ? "is optional and not started (name it in options.includeOptional)"
                : "is not a Config API the file declares"
            throw SecurityFileError.at(f.path("configApi"), "\(given) \(why)")
        }
        let storage = options.vaultFileStorage[key]
        let tokenSource = options.vaultFileAccessToken
        let configure: (VaultFileConfig.Builder) -> Void = { file in
            file.endpoint(endpoint)
            file.configApi(apiId)
            if let signatureKey { file.signaturePublicKey(signatureKey) }
            if let encryption { file.encryption(encryption) }
            if let userAuth { file.userAuth(userAuth) }
            if let maxOfflineAge { file.maxOfflineAge(maxOfflineAge, .seconds) }
            if wipeWhenStale { file.wipeWhenStale() }
            if let storage { file.storage(storage) }
            if let policy {
                file.accessPolicy(policy)
                if policy == .token || policy == .tokenMtls {
                    // Asked on every download; blank = no token.
                    file.accessToken { tokenSource?(key) ?? "" }
                }
            }
        }
        // The file's builder rules, checked here so the refusal names the entry.
        let probe = VaultFileConfig.Builder(key)
        configure(probe)
        do { _ = try probe.build() } catch { throw SecurityFileError.at(f.path, describe(error)) }
        builder?.vaultFile(key, configure)
        return key
    }

    /// Applies `change` to `builder`, first on a scratch builder so a value
    /// the builder refuses is reported with its path.
    private static func apply(_ path: String, to builder: PinVaultConfig.Builder, _ change: (PinVaultConfig.Builder) -> Void) throws {
        let scratch = PinVaultConfig.Builder().staticPins(CertificateConfig(pins: []))
        change(scratch)
        do { _ = try scratch.build() } catch { throw SecurityFileError.at(path, describe(error)) }
        change(builder)
    }

    private static func hostPin(_ p: SecurityFileFields) throws -> HostPin {
        let hostname = try p.requireString("hostname", maxLength: 255)
        guard let pins = try p.stringList("sha256", maxItems: maxPinsPerHost, maxLength: 128) else {
            throw SecurityFileError.at(p.path("sha256"), "required")
        }
        let pin = HostPin(
            hostname: hostname,
            sha256: pins,
            version: try p.int("version", min: 0, max: Int(Int32.max)) ?? 0,
            forceUpdate: try p.bool("forceUpdate") ?? false,
            mtls: try p.bool("mtls") ?? false,
            clientCertVersion: try p.int("clientCertVersion", min: 0, max: Int(Int32.max))
        )
        try p.finish()
        // The rules a fetched config's entry is held to: host pattern (LDH
        // labels, one leading `*.`, optional `:port`, no wildcard over a public
        // suffix), 2–32 different pins, each the Base64 of a SHA-256 (44 characters).
        do { try PinConfigValidator.validate(CertificateConfig(pins: [pin])) } catch {
            throw SecurityFileError.at(p.path, describe(error))
        }
        return pin
    }

    /// Refuses `options` outside the bounds Android's options builder holds.
    private static func checkBounds(_ options: SecurityFileOptions) throws {
        if !maxRetryRange.contains(options.maxRetryCount) {
            throw SecurityFileError.at("options.maxRetryCount", "must be between \(maxRetryRange.lowerBound) and \(maxRetryRange.upperBound)")
        }
        if !updateIntervalHoursRange.contains(options.updateIntervalHours) {
            throw SecurityFileError.at(
                "options.updateIntervalHours",
                "must be between \(updateIntervalHoursRange.lowerBound) and \(updateIntervalHoursRange.upperBound)"
            )
        }
        if let minutes = options.updateIntervalMinutes, !updateIntervalMinutesRange.contains(minutes) {
            throw SecurityFileError.at(
                "options.updateIntervalMinutes",
                "must be between \(updateIntervalMinutesRange.lowerBound) and \(updateIntervalMinutesRange.upperBound)"
            )
        }
    }

    /// Refuses the first of `values` that fails `valid`, with its path (`path[i]`).
    private static func checkEach(_ path: String, _ values: [String], _ valid: (String) -> Bool, _ problem: String) throws {
        for (i, v) in values.enumerated() where !valid(v) {
            throw SecurityFileError.at("\(path)[\(i)]", "'\(v.prefix(64))' \(problem)")
        }
    }

    /// `^[A-Za-z0-9.-]{1,255}$`: no whitespace (the code builder trims it; the file does not).
    static func isBundleId(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 255 && value.utf8.allSatisfy { c in
            isAsciiAlnum(c) || c == UInt8(ascii: ".") || c == UInt8(ascii: "-")
        }
    }

    /// `^[A-Za-z0-9]{10}$` (any case; kept upper case, as Apple writes it).
    static func isTeamId(_ value: String) -> Bool {
        value.utf8.count == 10 && value.utf8.allSatisfy(isAsciiAlnum)
    }

    private static func isAsciiAlnum(_ c: UInt8) -> Bool {
        (c >= UInt8(ascii: "a") && c <= UInt8(ascii: "z")) || (c >= UInt8(ascii: "A") && c <= UInt8(ascii: "Z"))
            || (c >= UInt8(ascii: "0") && c <= UInt8(ascii: "9"))
    }

    private static func httpsUrl(_ f: SecurityFileFields, _ key: String) throws -> String? {
        guard let url = try f.string(key, maxLength: 2048) else { return nil }
        guard url.hasPrefix("https://") else { throw SecurityFileError.at(f.path(key), "must be an https:// URL") }
        if let problem = httpsUrlShapeError(url) { throw SecurityFileError.at(f.path(key), problem) }
        return url
    }

    /// Nil when `url` (ASCII, starting `https://`) is exactly
    /// `https://host[:port][/path]`, else what is wrong. Scanned here, not by
    /// asking a URL parser: Foundation and OkHttp read the same string with a
    /// `\` or an `@` in it as two different hosts, so the file allows only the
    /// shape every parser reads the same way. The host is a pin host without a
    /// wildcard; the port 1–65535 without a leading zero; the path `/` followed by
    /// `A-Z a-z 0-9 . _ ~ - /` with no `.`, `..` or empty segment; nothing else (no
    /// user info, query, fragment, backslash, whitespace, percent escape).
    static func httpsUrlShapeError(_ url: String, portRequired: Bool = false) -> String? {
        let shape = "must be https://host[:port][/path]"
        let bytes = Array(url.utf8)
        let scheme = Array("https://".utf8)
        guard bytes.count > scheme.count, Array(bytes[0..<scheme.count]) == scheme else { return "\(shape)" }
        let rest = bytes[scheme.count...]
        let slash = rest.firstIndex(of: UInt8(ascii: "/")) ?? rest.endIndex
        let authority = String(decoding: rest[rest.startIndex..<slash], as: UTF8.self)
        let path = rest[slash...]
        if authority.isEmpty { return "\(shape): no host" }
        if let bad = authority.utf8.first(where: { !isHostByte($0) }) {
            return "\(shape): '\(Character(Unicode.Scalar(bad)))' is not allowed before the path (no user info, query, fragment, " +
                "backslash, whitespace or percent escape)"
        }
        if authority.contains("*") { return "\(shape): the host must not be a wildcard" }
        if portRequired, !authority.contains(":") { return "\(shape) with a port" }
        if let problem = PinConfigValidator.hostPatternError(authority) { return "\(shape): \(problem)" }
        if path.isEmpty { return nil }
        if let bad = path.first(where: { !isPathByte($0) }) {
            return "\(shape): '\(Character(Unicode.Scalar(bad)))' is not allowed in the path (only A-Z a-z 0-9 . _ ~ - /; no query, " +
                "fragment, backslash, whitespace or percent escape)"
        }
        let segments = path.split(separator: UInt8(ascii: "/"), omittingEmptySubsequences: false)
        if segments.contains(where: { $0.elementsEqual([UInt8(ascii: ".")]) || $0.elementsEqual([UInt8(ascii: "."), UInt8(ascii: ".")]) }) {
            return "\(shape): the path must not have a '.' or '..' segment"
        }
        // `//` inside the path: an empty segment (a single trailing `/` is fine).
        if segments.count > 2, segments.dropFirst().dropLast().contains(where: { $0.isEmpty }) {
            return "\(shape): the path must not have an empty segment ('//')"
        }
        return nil
    }

    /// What the pin host rules may see in a host[:port]: letters, digits, `-`,
    /// `.`, `:`, `*` (the rules decide); anything else ends the scan.
    private static func isHostByte(_ c: UInt8) -> Bool {
        isAsciiAlnum(c) || c == UInt8(ascii: "-") || c == UInt8(ascii: ".") || c == UInt8(ascii: ":") || c == UInt8(ascii: "*")
    }

    private static func isPathByte(_ c: UInt8) -> Bool {
        isAsciiAlnum(c) || c == UInt8(ascii: ".") || c == UInt8(ascii: "_") || c == UInt8(ascii: "~") || c == UInt8(ascii: "-")
            || c == UInt8(ascii: "/")
    }

    private static func isAsciiSpace(_ c: UInt8) -> Bool {
        c == UInt8(ascii: " ") || c == 0x09 || c == 0x0A || c == 0x0D
    }

    /// Every entry under the pin host rules (wildcard and `:port` where they
    /// allow them); an empty list is refused (it reads as "not set").
    private static func checkHostList(_ path: String, _ hosts: [String]) throws {
        if hosts.isEmpty { throw SecurityFileError.at(path, "must not be empty (leave the key out instead)") }
        for (i, host) in hosts.enumerated() {
            if let problem = PinConfigValidator.hostPatternError(host) { throw SecurityFileError.at("\(path)[\(i)]", problem) }
        }
    }

    /// `clientCertHosts`: an entry with `://` is a URL of the one shape with a
    /// port; one without is `host:port` under the pin host rules, no wildcard.
    private static func checkClientCertHosts(_ path: String, _ hosts: [String]) throws {
        if hosts.isEmpty { throw SecurityFileError.at(path, "must not be empty (leave the key out instead)") }
        for (i, host) in hosts.enumerated() {
            let at = "\(path)[\(i)]"
            if host.contains("://") {
                guard host.hasPrefix("https://") else { throw SecurityFileError.at(at, "must be an https:// URL or host:port") }
                if let problem = httpsUrlShapeError(host, portRequired: true) { throw SecurityFileError.at(at, problem) }
            } else {
                guard host.utf8.contains(UInt8(ascii: ":")) else { throw SecurityFileError.at(at, "'\(host)' must be host:port (the port is required)") }
                if host.contains("*") { throw SecurityFileError.at(at, "'\(host)' must be a host name, not a wildcard") }
                if let problem = PinConfigValidator.hostPatternError(host) { throw SecurityFileError.at(at, problem) }
            }
        }
    }

    /// A path resolved against the block's URL: never absolute (a scheme or a
    /// root would retarget the request past the pinned host) and never with a
    /// `..` segment, plain or `%2e` (it would climb out of the declared path).
    private static func relativeEndpoint(_ f: SecurityFileFields, _ key: String) throws -> String? {
        guard let v = try f.string(key, maxLength: 512) else { return nil }
        if v != v.trimmingCharacters(in: .whitespacesAndNewlines) || v.contains("\\") || v.contains("://") || v.hasPrefix("/")
            || v.range(of: "^[A-Za-z][A-Za-z0-9+.-]*:", options: .regularExpression) != nil {
            throw SecurityFileError.at(f.path(key), "must be a relative path, not an absolute URL")
        }
        let path = v.prefix { $0 != "?" && $0 != "#" }
        if path.split(separator: "/", omittingEmptySubsequences: false)
            .contains(where: { $0.replacingOccurrences(of: "%2e", with: ".", options: .caseInsensitive) == ".." }) {
            throw SecurityFileError.at(f.path(key), "must not contain a '..' path segment")
        }
        return v
    }

    /// The longest `clientCertLabel` the file accepts (the bridges' label rule uses the same bound).
    static let maxClientCertLabelLength = ConfigApiBlock.maxClientCertLabelLength

    /// Nil, or why `label` cannot be a block's `clientCertLabel`: the block's
    /// own rule (``ConfigApiBlock/clientCertLabelProblem(_:)``), which every
    /// builder and initializer-made block is held to at start as well.
    static func clientCertLabelProblem(_ label: String) -> String? {
        ConfigApiBlock.clientCertLabelProblem(label)
    }

    /// One of the four request paths a block may give (`configEndpoint`,
    /// `enrollmentEndpoint`, `clientCertEndpoint`, `vaultReportEndpoint`): a
    /// path under the block's URL. Stricter than ``relativeEndpoint(_:_:)`` on
    /// purpose (new keys, so nothing existing breaks): only `A-Z a-z 0-9 . _ ~ - /`,
    /// because `?`, `#` and `%` resolve differently on the two platforms; no
    /// leading `/` (it would drop the URL's path), no `.`, `..` or empty
    /// segment; a single trailing `/` is fine, except on `clientCertEndpoint`
    /// (``clientCertEndpointProblem(_:)``).
    private static func pathEndpoint(_ f: SecurityFileFields, _ key: String) throws -> String? {
        guard let v = try f.string(key, maxLength: 512) else { return nil }
        let problem = key == "clientCertEndpoint" ? clientCertEndpointProblem(v) : endpointPathProblem(v)
        if let problem { throw SecurityFileError.at(f.path(key), problem) }
        return v
    }

    /// ``endpointPathProblem(_:)``, and no trailing `/`: the library appends
    /// `/renew` and `/<host>/download` to `clientCertEndpoint`, so `certs/`
    /// would ask for `certs//renew` — a backend that does not answer that path
    /// turns renewal into "unsupported" and the certificate quietly runs out.
    static func clientCertEndpointProblem(_ path: String) -> String? {
        if let problem = endpointPathProblem(path) { return problem }
        if path.utf8.last == UInt8(ascii: "/") {
            return "must not end with '/' (the library appends '/renew' and '/<host>/download' to it)"
        }
        return nil
    }

    /// Nil when `path` is a relative path of the shape ``pathEndpoint(_:_:)`` describes, else what is wrong.
    static func endpointPathProblem(_ path: String) -> String? {
        let bytes = Array(path.utf8)
        if bytes.isEmpty { return "must not be empty" }
        if bytes.first == UInt8(ascii: "/") { return "must be a relative path under the block's url (no leading '/')" }
        if let bad = bytes.first(where: { !isPathByte($0) }) {
            return "'\(Character(Unicode.Scalar(bad)))' is not allowed (only A-Z a-z 0-9 . _ ~ - /: a relative path, " +
                "no scheme, query, fragment, percent escape or whitespace)"
        }
        let segments = bytes.split(separator: UInt8(ascii: "/"), omittingEmptySubsequences: false)
        if segments.contains(where: { $0.elementsEqual([UInt8(ascii: ".")]) || $0.elementsEqual([UInt8(ascii: "."), UInt8(ascii: ".")]) }) {
            return "must not have a '.' or '..' segment"
        }
        // Every segment but a trailing one must be non-empty (`a/` is fine, `a//b` and `a//` are not).
        if segments.dropLast().contains(where: { $0.isEmpty }) {
            return "must not have an empty segment ('//')"
        }
        return nil
    }

    private static func describe(_ error: any Error) -> String {
        (error as? PinVaultError)?.message ?? ErrorMessage.of(error) ?? "\(error)"
    }
}
