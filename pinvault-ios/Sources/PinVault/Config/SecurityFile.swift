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
// acknowledges it with `SecurityFileOptions.acceptFileRelaxationsInRelease`,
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
    /// build, the same as `allowRelaxationsInRelease()` on a block in code mode.
    /// A file block with `"allowUnsigned": true` or `"allowUnpinnedConfigApi":
    /// true` (hand-written test relaxations; the panel never writes them) starts
    /// in a debug build either way; in a release build `start` refuses it unless
    /// this is true, so a development file shipped by mistake does not run
    /// unsigned or unpinned unnoticed. Default false.
    public var acceptFileRelaxationsInRelease: Bool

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
        acceptFileRelaxationsInRelease: Bool = false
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
    /// Only `Bundle.main` is read: its resources are sealed by the app's code
    /// signature, a bundle opened from a directory (a download, say) is not.
    ///
    /// The result is what `PinVault.shared.start()` starts with; pass it to
    /// ``PinVault/enrollForResult(config:token:)`` to enroll before start.
    ///
    /// - Throws: ``SecurityFileError`` when the file is missing, larger than
    ///   256 KB, not UTF-8, not the expected JSON, or declares something the
    ///   library refuses.
    public static func fromSecurityFile(options: SecurityFileOptions = SecurityFileOptions()) throws -> PinVaultConfig {
        try fromSecurityFile(bundle: .main, options: options)
    }

    /// ``fromSecurityFile(options:)`` from another bundle: tests only, never public
    /// (a bundle outside the app's code signature would become the source of trust).
    static func fromSecurityFile(bundle: Bundle, options: SecurityFileOptions = SecurityFileOptions()) throws -> PinVaultConfig {
        let source = "\(securityFileName) (app bundle)"
        guard let url = bundle.url(forResource: "pinvault_security", withExtension: "json") else {
            throw SecurityFileError(
                source: source,
                message: "not in the app bundle; add pinvault_security.json (the bridges' native security file format) to the app target, or configure " +
                    "PinVault in code and call start(config:)"
            )
        }
        let data: Data
        do {
            data = try Data(contentsOf: url)
        } catch {
            throw SecurityFileError(source: source, message: "cannot be read (\(ErrorMessage.of(error) ?? "\(error)"))")
        }
        if data.count > SecurityFile.maxFileBytes {
            throw SecurityFileError(source: source, message: "larger than \(SecurityFile.maxFileBytes) bytes")
        }
        guard let text = String(data: data, encoding: .utf8) else {
            throw SecurityFileError(source: source, message: "not UTF-8")
        }
        return try fromSecurityFileText(text, source: source, options: options)
    }

    /// ``fromSecurityFile(options:)`` for the file's text (tests).
    static func fromSecurityFileText(_ text: String, source: String, options: SecurityFileOptions = SecurityFileOptions()) throws -> PinVaultConfig {
        do {
            return try SecurityFile.build(text, options: options)
        } catch let e as SecurityFileError {
            throw e.from(source)
        }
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

    static func build(_ text: String, options: SecurityFileOptions) throws -> PinVaultConfig {
        try checkBounds(options)
        let root = try SecurityFileJSON.parseObject(text, maxChars: maxFileBytes)

        // configApis[]
        var blocks: [Block] = []
        for b in try root.objectList("configApis", maxItems: maxConfigApis) ?? [] {
            let block = try readBlock(b, options: options)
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

        if blocks.isEmpty && staticPins == nil {
            throw SecurityFileError.at("", "declares neither configApis nor staticPins")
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
        let started = blocks.filter { !$0.optional || managedTrustRoots || options.includeOptional.contains($0.id) }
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

    private static func readBlock(_ b: SecurityFileFields, options: SecurityFileOptions) throws -> Block {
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
        let enrollmentUrl = try httpsUrl(b, "enrollmentUrl")
        let renewalUrl = try httpsUrl(b, "renewalUrl")
        let healthEndpoint = try relativeEndpoint(b, "healthEndpoint")
        let maxLifetime = try b.int("maxClientCertLifetimeDays", min: 1, max: 3650)
        let wantPinsFor = try b.stringList("wantPinsFor", maxItems: 256, maxLength: 255)
        let optional = try b.bool("optional") == true
        try b.finish()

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

        let acknowledged = options.acceptFileRelaxationsInRelease
        let configure: (ConfigApiBlock.Builder) -> Void = { api in
            if let bootstrapPins { api.bootstrapPins(bootstrapPins) }
            if let healthEndpoint { api.healthEndpoint(healthEndpoint) }
            if let keys { api.signaturePublicKeys(keys) }
            if let requiredSignatures { api.requiredSignatures(requiredSignatures) }
            if let recoveryKeys { api.recoveryPublicKeys(recoveryKeys) }
            if let requiredRecovery { api.requiredRecoverySignatures(requiredRecovery) }
            if allowUnsigned { api.allowUnsigned() }
            if let serverScope { api.serverScope(serverScope) }
            if allowUnpinned { api.allowUnpinnedConfigApi() }
            // A release build keeps them only when the app's code acknowledged
            // them; otherwise start refuses the block (PinVault.releaseRefusal).
            if (allowUnsigned || allowUnpinned) && acknowledged { api.allowRelaxationsInRelease() }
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

    /// Reads one `vaultFiles[]` entry and registers it on `builder`; returns its key.
    private static func readVaultFile(
        _ f: SecurityFileFields, started: [Block], declared: [Block], options: SecurityFileOptions,
        into builder: PinVaultConfig.Builder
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

        guard let endpoint else { throw SecurityFileError.at(f.path("endpoint"), "required") }
        // The block that serves the file also vouches for it (its signing keys
        // check a file without its own signaturePublicKey): it must be one this start runs.
        let apiId = configApi ?? ConfigApiBlock.defaultId
        if !started.contains(where: { $0.id == apiId }) {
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
        builder.vaultFile(key, configure)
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
        return url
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

    private static func describe(_ error: any Error) -> String {
        (error as? PinVaultError)?.message ?? ErrorMessage.of(error) ?? "\(error)"
    }
}
