// The app's native security file (the Swift twin of NativeSecurity.kt): the
// trust anchors and relaxations of `start(config)` declared outside the JS
// bundle, which an OTA update (CodePush, Expo Updates) or an edited bundle can
// change. The file is a resource of the app bundle (`pinvault_security.json`),
// which the code signature seals. Same JSON shape as a JS config subset:
//
//   { "configApis": [{ "id", "bootstrapPins", "signaturePublicKeys", "requiredSignatures",
//                      "recoveryPublicKeys", "requiredRecoverySignatures", "serverScope",
//                      "clientCaPins", "allowUnsigned", "allowUnpinnedConfigApi",
//                      "allowServerGeneratedKey", "url", "attestation", "tokenHosts", "proofOfPossession",
//                      "clientCertHosts",
//                      "enrollmentUrl", "renewalUrl", "healthEndpoint", "maxClientCertLifetimeDays",
//                      "wantPinsFor", "optional", "configEndpoint", "enrollmentEndpoint",
//                      "clientCertEndpoint", "vaultReportEndpoint", "clientCertLabel" }],
//     "staticPins": { "pins": [...], "version": 1 },
//     "ios": { "resolve": { "<host>": "<address>" } },
//     "require": { "requireUnlockedDevice", "requireUnlockedDeviceAllowFallback", "requireHardwareBackedKeys",
//                  "requirePinnedReactNativeNetworking", "allowUnpinnedReactNativeNetworking", "managedTrustRoots",
//                  "wipeVaultFilesOnRevocation", "requireCaTrust", "expectedBundleIds",
//                  "expectedTeamIds", "userAuthStrength", "expiredConfigGraceSeconds",
//                  "vaultFileMaxOfflineAgeSeconds", "expectedSignerSha256" (Android's, read for the shape) },
//     "vaultFiles": [{ "key", "signaturePublicKey", "encryption", "userAuth", "maxOfflineAgeSeconds",
//                      "wipeWhenStale", "configApi", "endpoint", "accessPolicy" }] }
//
// When the file is there: every JS Config API (and JS `staticPins`) must be
// declared in it; a declared field is the value (JS may omit or repeat it, a
// different value is refused); the three relaxations need the file's consent;
// `attestation: true` and `proofOfPossession: true` cannot be switched off; in a
// release build a declared block names its `url`, and JS may give `enrollmentUrl`,
// `renewalUrl`, `tokenHosts`, `clientCertHosts`, `healthEndpoint` and `ios.resolve`
// only where the file names them (where the device's token, identity and
// connections go, and which health answer rolls a new config back, is the file's
// call); a release build never takes a `maxClientCertLifetimeDays` above the
// block's (default 825 days); `require` only tightens (its
// protections stay on, its `requireCaTrust` hosts are added to JS's, its
// expected ids are fixed, its grace is the most JS may ask for — none in a
// release build when it names none); `ios.requireUnlockedDeviceAllowFallback` is
// refused in any build while the file requires an unlocked device without
// `requireUnlockedDeviceAllowFallback`; `vaultFiles` fixes those files' signature
// key, encryption and lock (`wipeWhenStale: true` forces it on), and a JS vault
// file it does not name is refused — in a release build also when the file has
// no `vaultFiles` section.
//
// In a release build `managedTrustRoots: true` (it widens trust to hosts without
// a pin entry) comes only from the file's `require.managedTrustRoots`, with or
// without a file, and `requirePinnedReactNativeNetworking: false` from JS is refused
// unless the file says `require.allowUnpinnedReactNativeNetworking: true` (or the
// Info.plist opted out natively with `PinVaultPinReactNativeNetworking` = NO).
// What each JS key may decide is listed in ``ConfigFieldPolicy``.
//
// Review 2026-11-14: what a `vaultFiles` entry gives is fixed (`configApi`,
// `endpoint` and `accessPolicy` too), and in a release build an entry that
// leaves out `signaturePublicKey`, `encryption` or `userAuth` means the library's
// default for it (the block's signing keys, `PLAIN`, `NONE`) — a JS value for
// it is refused (a bare `{"key": …}` entry handed all three to the bundle). A
// block's `wantPinsFor` is fixed where the file gives it; in a release build
// whose file says `require.managedTrustRoots: true` it comes from the file only
// (none there = every host's pins, a JS list is refused): a host the bundle
// left out would be trusted through the roots instead of its pins. In a release
// build every Config API the file declares must be in the JS config: a bundle
// that left one out would drop its pins, attestation and token rules. A block
// marked `"optional": true` may be left out, except where the file turns
// managed trust roots on.
//
// Review 2026-12-02: the library judges the file first
// (`BridgeSecurityFile.fileProblem`, its own strict parser and file rules on the
// values the file holds: printable ASCII, URL shape, host lists, pins, ranges),
// so a file means the same here as to a native app and on the other platform;
// this reader then keeps the bridge's rules (what a block must contain, how JS
// may repeat a value). Every value the file fixes is handed to the library as
// the FILE's string, never JS's copy, and JS values are compared with it byte
// for byte (`BridgeText`). Config API blocks are registered in the file's order.
//
// 2.14.0: a block's `configEndpoint`, `enrollmentEndpoint`, `clientCertEndpoint`,
// `vaultReportEndpoint`, `clientCertLabel` (and `healthEndpoint`, which already worked
// this way) are the file's: the effective value is the file's, else the library's
// default; JS may repeat it byte for byte, any other value is refused — in every
// build where the file gives it, in a release build also where the file is silent.
// A changed bundle could otherwise retarget where the enrollment token is posted, or
// make one block present another block's identity. In a release build a vault entry
// must give its `endpoint` (JS would otherwise choose which server file is stored
// under the entry's settings), and the `label` argument of the enrollment methods
// must be the effective label of a declared block (``LabelPolicy``).
//
// Without it, a release build refuses a config with Config APIs or static
// pins — the trust anchors would come from JS alone — unless the app's
// Info.plist says `PinVaultAllowNoNativeSecurityFile` = YES; the three
// relaxations stay refused from JS then. A release build caps
// `expiredConfigGrace` at 7 days whatever the file says.
import Foundation
import PinVault

public struct NativeSecurity {
    public static let resourceName = "pinvault_security"
    static let maxFileChars = 256 * 1024

    public struct Block {
        let bootstrapPins: [HostPin]?
        let signaturePublicKeys: [String]?
        let requiredSignatures: Int?
        let recoveryPublicKeys: [String]?
        let requiredRecoverySignatures: Int?
        let serverScope: String?
        let clientCaPins: [String]?
        let allowUnsigned: Bool
        let allowUnpinnedConfigApi: Bool
        let allowServerGeneratedKey: Bool
        var url: String? = nil
        var attestation = false
        var tokenHosts: [String]? = nil
        var proofOfPossession = false
        var clientCertHosts: [String]? = nil
        var enrollmentUrl: String? = nil
        var renewalUrl: String? = nil
        /// The post-update health check's path. An unhealthy answer rolls every
        /// new config back, so in a release build JS may not point it elsewhere
        /// (a pin removed for a leaked key would stay until the old config expires).
        var healthEndpoint: String? = nil
        /// The longest issued client certificate the block accepts; a release build lets JS lower it only.
        var maxClientCertLifetimeDays: Int? = nil
        /// The hosts whose pins the block asks for. Fixed when given; with
        /// `require.managedTrustRoots` a release build takes it from here only
        /// (nil = every host), so JS cannot move a pinned host to root trust.
        var wantPinsFor: [String]? = nil
        /// A release build runs every block the file declares: JS leaving one out is
        /// refused. `"optional": true` lets the config start without this block (an
        /// mTLS block used only once the device is enrolled) — not with
        /// `require.managedTrustRoots`, where the missing block's hosts would be
        /// trusted through the roots instead of their pins.
        var optional = false
        /// 2.14.0: the block's request paths and identity label, the file's in every build where
        /// it gives them (``ConfigParser`` holds JS to them; nil = the library's default).
        var configEndpoint: String? = nil
        var enrollmentEndpoint: String? = nil
        var clientCertEndpoint: String? = nil
        var vaultReportEndpoint: String? = nil
        var clientCertLabel: String? = nil

        /// The label the block's identity is stored under: the file's, else the library's default.
        var effectiveClientCertLabel: String { clientCertLabel ?? PinVaultConfig.defaultCertLabel }
    }

    /// The `require` section: protections JS cannot switch off.
    public struct Require {
        var requireUnlockedDevice = false
        var requireHardwareBackedKeys = false
        /// Pins `requirePinnedReactNativeNetworking`: JS cannot set it false (RN-3).
        var requirePinnedReactNativeNetworking = false
        var managedTrustRoots = false
        var wipeVaultFilesOnRevocation = false
        var requireCaTrust: [String]? = nil
        var expectedBundleIds: [String]? = nil
        var expectedTeamIds: [String]? = nil
        /// The most `expiredConfigGrace` JS may set; nil = only the release cap.
        var expiredConfigGraceMs: Int64? = nil
        /// The most `vaultFileMaxOfflineAge` JS may set (and the value when JS sets none).
        var vaultFileMaxOfflineAgeMs: Int64? = nil
        /// `ios.userAuthStrength`, fixed.
        var userAuthStrength: UserAuthStrength? = nil
        /// With `requireUnlockedDevice`: a key without the unlocked-only protection is
        /// accepted where the device refuses it. JS asks for that (`ios.requireUnlockedDeviceAllowFallback`)
        /// only where the file allows it (review 2026-11-12) — it turns "fail" into a weaker key.
        var requireUnlockedDeviceAllowFallback = false
        /// A release build lets JS say `requirePinnedReactNativeNetworking: false` (start goes on
        /// although React Native's own https / wss is not pinned) only where the file says so.
        var allowUnpinnedReactNativeNetworking = false
    }

    /// One `vaultFiles` entry: what JS cannot change about that file.
    struct VaultFilePolicy {
        let signaturePublicKey: String?
        let encryption: VaultFileEncryption?
        let userAuth: UserAuth?
        /// The most `maxOfflineAge` JS may give this file (and the value when JS gives none).
        var maxOfflineAgeMs: Int64? = nil
        /// On here: JS cannot leave a stale copy on the device.
        var wipeWhenStale = false
        /// Which Config API serves the file, its path there and its access policy: fixed when given, JS's otherwise.
        var configApi: String? = nil
        var endpoint: String? = nil
        var accessPolicy: VaultFileAccessPolicy? = nil
    }

    /// The Info.plist key with which an app accepts a release start without the file.
    public static let noFileInfoKey = "PinVaultAllowNoNativeSecurityFile"
    /// The longest `expiredConfigGrace` a release build takes.
    public static let maxReleaseGraceMs: Int64 = 7 * 24 * 3600 * 1000
    static let maxOfflineAgeS: Int64 = 10 * 365 * 24 * 3600

    /// Where the file came from, for messages.
    public let source: String
    /// SHA-256 of the file's bytes (hex), for the start log.
    public var sha256Hex = ""
    /// The file's path on disk, for the start log (empty when parsed from text).
    public var path = ""
    let blocks: [String: Block]
    /// The ids of ``blocks`` in the order the file declares them (for messages).
    var blockIds: [String] = []
    let staticPins: CertificateConfig?
    var require = Require()
    /// Nil when the file has no `vaultFiles` section.
    var vaultFiles: [String: VaultFilePolicy]? = nil
    /// `ios.resolve` (logical host → connection address); nil when the file has none.
    var resolve: [String: String]? = nil

    /// True when the app's Info.plist accepts a release start without the file. Read from the
    /// unlocalized Info.plist (`infoDictionary`): `object(forInfoDictionaryKey:)` prefers an
    /// `InfoPlist.strings` value, so the verdict could depend on the device's language.
    public static func noFileAllowed(_ bundle: Bundle = .main) -> Bool {
        (bundle.infoDictionary?[noFileInfoKey] as? Bool) == true
    }

    /// The file from the app's main bundle; nil when the app ships none. A broken file throws
    /// `BridgeInputError`. Read by the library (`BridgeSecurityFile.read`): only the copy at the
    /// top of the bundle's resources (never a `.lproj` one), with a size bound.
    public static func load() throws -> NativeSecurity? {
        let file: BridgeSecurityFile.File?
        do {
            file = try BridgeSecurityFile.read()
        } catch let e as SecurityFileError {
            throw BridgeInputError("native security file \(e.source): \(e.message)")
        }
        guard let file else { return nil }
        var native = try parse(bytes: file.bytes, source: file.source)
        native.path = file.path
        return native
    }

    /// The line logged once when a start uses the file: its source and SHA-256, so a build
    /// pipeline can pin the file the app shipped.
    public var startLogLine: String {
        "native security file \(source)\(path.isEmpty ? "" : " at \(path)"), SHA-256 \(sha256Hex)"
    }

    /// ``startLogLine`` plus the relaxations the app acknowledges (``FileRelaxations``), so the
    /// log shows which relaxed blocks this build accepts: `none`, or `(not text)` for a value of
    /// the wrong type.
    public func startLogLine(acknowledged raw: Any?) -> String {
        let entries = FileRelaxations.entries(raw)
        let listed = entries.map { $0.isEmpty ? "none" : $0.joined(separator: ", ") } ?? "(not text)"
        return startLogLine + ", acknowledged relaxations: " + listed
    }

    /// The bridge target's build kind and the library's: a release build when either says so
    /// (the stricter of the two; a target compiled without DEBUG over a debug library, or the
    /// other way round, still runs the release rules).
    public static func releaseBuild(bridgeRelease: Bool, coreRelease: Bool = BridgeSecurityFile.coreReleaseBuild) -> Bool {
        bridgeRelease || coreRelease
    }

    public static func parse(_ text: String, source: String) throws -> NativeSecurity {
        try parse(bytes: Array(text.utf8), source: source)
    }

    /// The file's bytes as read: judged by the library first, then read here.
    public static func parse(bytes: [UInt8], source: String) throws -> NativeSecurity {
        if let problem = BridgeSecurityFile.fileProblem(bytes) {
            throw BridgeInputError("native security file \(source): \(problem)")
        }
        // The library took it: printable ASCII after one optional byte order mark.
        let body = bytes.starts(with: [0xEF, 0xBB, 0xBF]) ? Array(bytes.dropFirst(3)) : bytes
        var native = try parseChecked(String(decoding: body, as: UTF8.self), source: source)
        native.sha256Hex = BridgeSecurityFile.fileDigest(bytes)
        return native
    }

    private static func parseChecked(_ text: String, source: String) throws -> NativeSecurity {
        do {
            let root = try StrictJSON.parseObject(text, path: source, maxChars: maxFileChars)
            var blocks: [String: Block] = [:]
            var blockIds: [String] = []
            for b in try root.objectList("configApis", maxItems: ConfigParser.maxConfigApis) ?? [] {
                let id = try b.requireString("id", maxLength: 128)
                if blockIds.contains(where: { BridgeText.same($0, id) }) { throw BridgeInputError("\(b.path).id: '\(id)' is declared twice") }
                blockIds.append(id)
                blocks[id] = Block(
                    bootstrapPins: try b.objectList("bootstrapPins", maxItems: ConfigParser.maxPins)?.map(ConfigParser.hostPin),
                    signaturePublicKeys: try b.stringList("signaturePublicKeys", maxItems: 16, maxLength: ConfigParser.keyLength, multiline: true),
                    requiredSignatures: try b.int("requiredSignatures", min: 1, max: 16),
                    recoveryPublicKeys: try b.stringList("recoveryPublicKeys", maxItems: 16, maxLength: ConfigParser.keyLength, multiline: true),
                    requiredRecoverySignatures: try b.int("requiredRecoverySignatures", min: 1, max: 16),
                    serverScope: try b.string("serverScope", maxLength: 128),
                    clientCaPins: try b.stringList("clientCaPins", maxItems: 16, maxLength: 128),
                    allowUnsigned: try b.bool("allowUnsigned") == true,
                    allowUnpinnedConfigApi: try b.bool("allowUnpinnedConfigApi") == true,
                    allowServerGeneratedKey: try b.bool("allowServerGeneratedKey") == true,
                    url: try ConfigParser.httpsUrl(b, "url"),
                    attestation: try b.bool("attestation") == true,
                    tokenHosts: try b.stringList("tokenHosts", maxItems: 64, maxLength: 255),
                    proofOfPossession: try b.bool("proofOfPossession") == true,
                    clientCertHosts: try b.stringList("clientCertHosts", maxItems: 64, maxLength: 2048),
                    enrollmentUrl: try ConfigParser.httpsUrl(b, "enrollmentUrl"),
                    renewalUrl: try ConfigParser.httpsUrl(b, "renewalUrl"),
                    healthEndpoint: try ConfigParser.relEndpoint(b, "healthEndpoint", maxLength: 512),
                    maxClientCertLifetimeDays: try b.int("maxClientCertLifetimeDays", min: 1, max: ConfigApiBlock.defaultMaxClientCertLifetimeDays),
                    wantPinsFor: try b.stringList("wantPinsFor", maxItems: 256, maxLength: 255),
                    optional: try b.bool("optional") == true,
                    // The library already held these to the file's stricter path and label rules.
                    configEndpoint: try ConfigParser.relEndpoint(b, "configEndpoint", maxLength: 512),
                    enrollmentEndpoint: try ConfigParser.relEndpoint(b, "enrollmentEndpoint", maxLength: 512),
                    clientCertEndpoint: try ConfigParser.relEndpoint(b, "clientCertEndpoint", maxLength: 512),
                    vaultReportEndpoint: try ConfigParser.relEndpoint(b, "vaultReportEndpoint", maxLength: 512),
                    clientCertLabel: try b.string("clientCertLabel", maxLength: LabelPolicy.maxLength)
                )
                try b.finish()
            }
            // Where a pinned host's connection goes (`ios.resolve`): fixed where the file gives it.
            var resolve: [String: String]? = nil
            if let ios = try root.object("ios") {
                resolve = try ios.stringMap("resolve", maxItems: 64, maxKeyLength: 255, maxValueLength: 255)
                try ios.finish()
            }
            let staticPins = try root.object("staticPins").map(ConfigParser.staticPins)
            var require = Require()
            if let r = try root.object("require") {
                require.requireUnlockedDevice = try r.bool("requireUnlockedDevice") == true
                require.requireHardwareBackedKeys = try r.bool("requireHardwareBackedKeys") == true
                require.requirePinnedReactNativeNetworking = try r.bool("requirePinnedReactNativeNetworking") == true
                require.managedTrustRoots = try r.bool("managedTrustRoots") == true
                require.wipeVaultFilesOnRevocation = try r.bool("wipeVaultFilesOnRevocation") == true
                require.requireCaTrust = try r.stringList("requireCaTrust", maxItems: 64, maxLength: 255)
                require.expectedBundleIds = try r.stringList("expectedBundleIds", maxItems: 16, maxLength: 255)
                require.expectedTeamIds = try r.stringList("expectedTeamIds", maxItems: 16, maxLength: 32)
                require.expiredConfigGraceMs = try r.int64("expiredConfigGraceSeconds", min: 0, max: maxReleaseGraceMs / 1000).map { $0 * 1000 }
                require.vaultFileMaxOfflineAgeMs = try r.int64("vaultFileMaxOfflineAgeSeconds", min: 1, max: maxOfflineAgeS).map { $0 * 1000 }
                require.userAuthStrength = try r.enumValue("userAuthStrength", UserAuthStrength.self)
                require.requireUnlockedDeviceAllowFallback = try r.bool("requireUnlockedDeviceAllowFallback") == true
                require.allowUnpinnedReactNativeNetworking = try r.bool("allowUnpinnedReactNativeNetworking") == true
                // Android-only (signer digests): read for the shape, used by the Android side.
                _ = try r.stringList("expectedSignerSha256", maxItems: 16, maxLength: 128)
                try r.finish()
            }
            var vaultFiles: [String: VaultFilePolicy]?
            if let list = try root.objectList("vaultFiles", maxItems: ConfigParser.maxVaultFiles) {
                var map: [String: VaultFilePolicy] = [:]
                for f in list {
                    let key = try f.requireString("key", maxLength: 128)
                    if map.keys.contains(where: { BridgeText.same($0, key) }) { throw BridgeInputError("\(f.path).key: '\(key)' is declared twice") }
                    map[key] = VaultFilePolicy(
                        signaturePublicKey: try f.string("signaturePublicKey", maxLength: ConfigParser.keyLength, multiline: true),
                        encryption: try f.enumValue("encryption", VaultFileEncryption.self),
                        userAuth: try f.enumValue("userAuth", UserAuth.self),
                        maxOfflineAgeMs: try f.int64("maxOfflineAgeSeconds", min: 1, max: maxOfflineAgeS).map { $0 * 1000 },
                        wipeWhenStale: try f.bool("wipeWhenStale") == true,
                        configApi: try f.string("configApi", maxLength: 128),
                        endpoint: try ConfigParser.relEndpoint(f, "endpoint", maxLength: 512),
                        accessPolicy: try f.enumValue("accessPolicy", VaultFileAccessPolicy.self)
                    )
                    try f.finish()
                }
                vaultFiles = map
            }
            try root.finish()
            if blocks.isEmpty && staticPins == nil {
                throw BridgeInputError("\(source): declares neither configApis nor staticPins")
            }
            var native = NativeSecurity(source: source, blocks: blocks, staticPins: staticPins)
            native.blockIds = blockIds
            native.require = require
            native.vaultFiles = vaultFiles
            native.resolve = resolve
            return native
        } catch let e as BridgeInputError {
            throw e.message.hasPrefix("native security file") ? e : BridgeInputError("native security file \(e.message)")
        } catch {
            throw BridgeInputError("native security file \(source): \((error as? PinVaultError)?.message ?? "\(error)")")
        }
    }

    // MARK: lookup by bytes (a JS id spelled with U+212A is not the file's "K" id)

    /// The block the file declares under `id` (byte for byte), with the FILE's id string.
    func declared(_ id: String) -> (id: String, block: Block)? {
        guard let fileId = blockIds.first(where: { BridgeText.same($0, id) }), let block = blocks[fileId] else { return nil }
        return (fileId, block)
    }

    /// The `vaultFiles` entry for `key` (byte for byte), with the FILE's key string.
    func vaultEntry(_ key: String) -> (key: String, policy: VaultFilePolicy)? {
        guard let files = vaultFiles, let fileKey = files.keys.first(where: { BridgeText.same($0, key) }),
              let policy = files[fileKey] else { return nil }
        return (fileKey, policy)
    }

    // MARK: comparison (the order of lists does not matter; bytes, never Unicode equality)

    static func sameKeys(_ a: [String], _ b: [String]) -> Bool {
        Set(a.map { Array(BridgeText.trim($0).utf8) }) == Set(b.map { Array(BridgeText.trim($0).utf8) })
    }

    private static func pinKey(_ p: HostPin) -> [UInt8] {
        Array(([BridgeText.lower(p.hostname)] + p.sha256.sorted { $0.utf8.lexicographicallyPrecedes($1.utf8) } + [
            "\(p.version)", "\(p.forceUpdate)", "\(p.mtls)", p.clientCertVersion.map { "\($0)" } ?? "nil",
        ]).joined(separator: "|").utf8)
    }

    static func samePins(_ a: [HostPin], _ b: [HostPin]) -> Bool {
        a.map(pinKey).sorted { $0.lexicographicallyPrecedes($1) } == b.map(pinKey).sorted { $0.lexicographicallyPrecedes($1) }
    }

    static func sameStaticPins(_ a: CertificateConfig, _ b: CertificateConfig) -> Bool {
        a.version == b.version && a.forceUpdate == b.forceUpdate && samePins(a.pins, b.pins)
    }
}

/// What JS asked for in one `configApis[i]` entry, before the native policy.
struct SecurityFields {
    var bootstrapPins: [HostPin]?
    var oneKey: String?
    var keys: [String]?
    var requiredSignatures: Int?
    var recoveryKeys: [String]?
    var requiredRecovery: Int?
    var serverScope: String?
    var clientCaPins: [String]?
    var allowUnsigned: Bool
    var allowUnpinned: Bool
    var allowServerKey: Bool
}

enum SecurityPolicy {
    static let relaxationsHint =
        "a release build takes it only from the app's native security file (\(NativeSecurity.resourceName).json, README \"Native security file\")"

    static func apply(path: String, id: String, js: SecurityFields, native: NativeSecurity?, release: Bool) throws -> SecurityFields {
        guard let native else {
            if release {
                if js.allowUnsigned { throw BridgeInputError("\(path).allowUnsigned: refused from JS; \(relaxationsHint)") }
                if js.allowUnpinned { throw BridgeInputError("\(path).allowUnpinnedConfigApi: refused from JS; \(relaxationsHint)") }
                if js.allowServerKey { throw BridgeInputError("\(path).allowServerGeneratedKey: refused from JS; \(relaxationsHint)") }
            }
            return js
        }
        guard let block = native.declared(id)?.block else {
            throw BridgeInputError("\(path): Config API '\(id)' is not declared in the app's native security file (\(native.source))")
        }
        func fixed(_ key: String) -> BridgeInputError {
            BridgeInputError("\(path).\(key): differs from the app's native security file (\(native.source)); the native value is fixed")
        }
        func relaxation(_ key: String, _ asked: Bool, _ allowed: Bool) throws {
            if asked && !allowed {
                throw BridgeInputError("\(path).\(key): refused; the app's native security file (\(native.source)) does not allow it")
            }
        }
        try relaxation("allowUnsigned", js.allowUnsigned, block.allowUnsigned)
        try relaxation("allowUnpinnedConfigApi", js.allowUnpinned, block.allowUnpinnedConfigApi)
        try relaxation("allowServerGeneratedKey", js.allowServerKey, block.allowServerGeneratedKey)

        // A release build's trust anchors come from the file, so a declared block
        // must carry them: a bare `{"id": …}` would hand pins and keys to the bundle.
        if release {
            func anchor(_ key: String, _ relaxation: String) -> BridgeInputError {
                BridgeInputError("\(path).\(key): a release build takes it only from the app's native security file (\(native.source)); "
                    + "declare \(key) for Config API '\(id)' there (or \(relaxation))")
            }
            if block.bootstrapPins == nil && !block.allowUnpinnedConfigApi { throw anchor("bootstrapPins", "allowUnpinnedConfigApi") }
            if block.signaturePublicKeys == nil && !block.allowUnsigned { throw anchor("signaturePublicKeys", "allowUnsigned") }
            // Where the block talks to: the library hands it the device's token and identity.
            if block.url == nil {
                throw BridgeInputError("\(path).url: a release build takes it only from the app's native security file (\(native.source)); "
                    + "declare url for Config API '\(id)' there")
            }
        }

        var out = js
        if let n = block.bootstrapPins {
            if let j = js.bootstrapPins, !NativeSecurity.samePins(j, n) { throw fixed("bootstrapPins") }
            out.bootstrapPins = n
        }
        if let n = block.signaturePublicKeys {
            if let j = js.oneKey.map({ [$0] }) ?? js.keys {
                if !NativeSecurity.sameKeys(j, n) { throw fixed(js.oneKey != nil ? "signaturePublicKey" : "signaturePublicKeys") }
            }
            // The file's strings, never JS's copy (review 2026-12-02): a key JS repeats
            // with another spelling would change the library's trust-anchor fingerprint.
            out.oneKey = nil
            out.keys = n
        }
        func one<T: Equatable>(_ key: String, _ n: T?, _ j: T?) throws -> T? {
            guard let n else { return j }
            if let j, j != n { throw fixed(key) }
            return n
        }
        func oneText(_ key: String, _ n: String?, _ j: String?) throws -> String? {
            guard let n else { return j }
            if let j, !BridgeText.same(j, n) { throw fixed(key) }
            return n
        }
        func list(_ key: String, _ n: [String]?, _ j: [String]?) throws -> [String]? {
            guard let n else { return j }
            if let j, !NativeSecurity.sameKeys(j, n) { throw fixed(key) }
            return n
        }
        // The signing keys' threshold, the recovery keys and theirs are part of the
        // library's trust-anchor fingerprint, and a changed fingerprint resets the
        // replay watermarks. In a release build they are the file's alone: a value
        // the bundle could add and drop again would reset them at will (a default — 1,
        // no recovery keys — changes nothing and is let through).
        // `serverScope` names the library's config store: another scope is another
        // namespace, which starts with no watermarks at all — a bundle that sets one
        // makes the device accept a replayed old config. `clientCaPins` decide which
        // CA may issue the device's identity. Both follow the same rule.
        func anchorOnly<T>(_ key: String, _ n: T?, _ j: T?, isDefault: (T) -> Bool) throws -> T? {
            if release, n == nil, let j, !isDefault(j) {
                throw BridgeInputError("\(path).\(key): a release build takes it only from the app's native security file (\(native.source)); "
                    + "declare \(key) for Config API '\(id)' there")
            }
            return j
        }
        out.requiredSignatures = try one("requiredSignatures", block.requiredSignatures,
            try anchorOnly("requiredSignatures", block.requiredSignatures, js.requiredSignatures) { $0 == 1 })
        out.recoveryKeys = try list("recoveryPublicKeys", block.recoveryPublicKeys,
            try anchorOnly("recoveryPublicKeys", block.recoveryPublicKeys, js.recoveryKeys) { $0.isEmpty })
        out.requiredRecovery = try one("requiredRecoverySignatures", block.requiredRecoverySignatures,
            try anchorOnly("requiredRecoverySignatures", block.requiredRecoverySignatures, js.requiredRecovery) { $0 == 1 })
        out.serverScope = try oneText("serverScope", block.serverScope,
            try anchorOnly("serverScope", block.serverScope, js.serverScope) { _ in false })
        out.clientCaPins = try list("clientCaPins", block.clientCaPins,
            try anchorOnly("clientCaPins", block.clientCaPins, js.clientCaPins) { $0.isEmpty })
        // The file is the source of truth for the relaxations too.
        out.allowUnsigned = block.allowUnsigned
        out.allowUnpinned = block.allowUnpinnedConfigApi
        out.allowServerKey = block.allowServerGeneratedKey
        return out
    }

    static func staticPins(path: String, js: CertificateConfig?, native: NativeSecurity?) throws -> CertificateConfig? {
        guard let native else { return js }
        guard let n = native.staticPins else {
            if js != nil { throw BridgeInputError("\(path): not declared in the app's native security file (\(native.source))") }
            return nil
        }
        if let js, !NativeSecurity.sameStaticPins(js, n) {
            throw BridgeInputError("\(path): differs from the app's native security file (\(native.source)); the native value is fixed")
        }
        return n
    }
}

// MARK: the `label` argument of the enrollment methods (2.14.0)

/// The `label` argument of enroll / unenroll / isEnrolled / isEnrollmentPending / the
/// verification code / the enrolled CN and not-after / the identity key's level used to reach the
/// library unchecked: a bundle could name a host identity's store entry (`host_<name>`) or, in a
/// release build, enroll or wipe under a label no declared block uses. A pure rule, called by every
/// label-taking method of the entry point (the Swift twin of `LabelPolicy` in NativeSecurity.kt).
public enum LabelPolicy {
    /// The longest label, the same bound as the file's `clientCertLabel`.
    public static let maxLength = 128

    /// Why `label` cannot name a client identity in any build, or nil: 1–128 printable ASCII
    /// bytes, not starting with `host_`. The library holds every block to the same rule at start
    /// (`ConfigApiBlock.clientCertLabelProblem`, internal to it); ``ConfigParser`` applies this to
    /// a block's `clientCertLabel` as well, so the refusal names the config path.
    public static func shapeProblem(_ label: String) -> String? {
        let bytes = Array(label.utf8)
        if bytes.isEmpty || bytes.count > maxLength || !bytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7E }) {
            return "must be 1 to \(maxLength) printable ASCII characters"
        }
        if BridgeText.hasPrefix(label, "host_") {
            return "must not start with 'host_' (host identities are stored under that prefix)"
        }
        return nil
    }

    /// Nil when `label` may go to the library, else why not (the method rejects with its usual
    /// invalid-argument error). Absent is always fine (the library's default block). In every
    /// build: 1–128 printable ASCII bytes, not starting with `host_`. In a release build with a
    /// native file: the effective label (the file's `clientCertLabel`, else `default`) of a block
    /// the file declares. Scanned and compared on the bytes: JS text is not the file.
    public static func problem(_ label: String?, native: NativeSecurity?, release: Bool) -> String? {
        guard let label else { return nil }
        if let problem = shapeProblem(label) { return "label: \(problem)" }
        guard release, let native else { return nil }
        let labels = native.blockIds.compactMap { native.declared($0)?.block.effectiveClientCertLabel }
        if labels.contains(where: { BridgeText.same($0, label) }) { return nil }
        let known = labels.reduce(into: [String]()) { list, l in if !list.contains(where: { BridgeText.same($0, l) }) { list.append(l) } }
        return "label: '\(label)' is not the clientCertLabel of a Config API the app's native security file (\(native.source)) "
            + "declares (\(known.map { "'\($0)'" }.joined(separator: ", "))); a release build takes labels only from there"
    }
}

// MARK: relaxations the file states need a native acknowledgement (2.14.0)

/// A development file shipped by mistake (`allowUnsigned`, `allowUnpinnedConfigApi`,
/// `allowServerGeneratedKey` on a block) used to start a release app unverified, unpinned or
/// with a server-made key, silently. The native libraries' file mode wants a code-side
/// acknowledgement; here the code side is JS, which can change after signing, so the
/// acknowledgement is an Info.plist value (``infoKey``), sealed like the file. Each entry names
/// the block AND the relaxation (`<blockId>:<relaxation>`): development and production files
/// share block ids, and an entry for one relaxation must not let another one through.
/// The Swift twin of `FileRelaxations` in NativeSecurity.kt.
public enum FileRelaxations {
    /// The Info.plist key with which the app acknowledges the relaxations its native security file states.
    public static let infoKey = "PinVaultAcceptFileRelaxations"
    /// The relaxations a file block can state, spelled exactly as in the file.
    static let names = ["allowUnsigned", "allowUnpinnedConfigApi", "allowServerGeneratedKey"]
    /// Every release refusal starts with this (the entry point also writes it to the native log:
    /// apps often swallow the rejected start).
    public static let refusalPrefix = "config: the native security file's relaxations and the app's native acknowledgement "
        + "(Info.plist \(infoKey)) do not agree: "

    /// The raw Info.plist value (nil = not declared), from the unlocalized Info.plist
    /// (`infoDictionary`): `object(forInfoDictionaryKey:)` prefers an `InfoPlist.strings` value,
    /// so the verdict could depend on the device's language.
    public static func raw(_ bundle: Bundle = .main) -> Any? {
        bundle.infoDictionary?[infoKey]
    }

    /// The entries of the raw value, in order; nil when it is not text. An array of strings, or one
    /// string (a build setting such as `$(PINVAULT_ACCEPT_FILE_RELAXATIONS)` arrives as one); absent
    /// or empty (an unset build setting) = none. Split by bytes on ',', space, TAB, CR and LF:
    /// Swift's whitespace sets are wider than ASCII.
    public static func entries(_ raw: Any?) -> [String]? {
        guard let raw else { return [] }
        if let text = raw as? String { return split(text) }
        guard let list = raw as? [Any] else { return nil }
        var entries: [String] = []
        for item in list {
            guard let text = item as? String else { return nil }
            entries += split(text)
        }
        return entries
    }

    static func split(_ text: String) -> [String] {
        let separators: Set<UInt8> = [0x2C, 0x20, 0x09, 0x0D, 0x0A]
        return Array(text.utf8).split(whereSeparator: { separators.contains($0) }).map { String(decoding: $0, as: UTF8.self) }
    }

    /// Every problem between the file's relaxations and the acknowledgement, one sentence each;
    /// empty = none. A pure function of sealed inputs (the file and the Info.plist value), never of
    /// what JS sends, and not of the no-file opt-out (entries without a file are a problem either
    /// way): every block the file declares counts, started or not, optional or not. Ids and
    /// relaxation names are compared byte for byte; an entry's id is everything before its LAST colon.
    public static func problems(native: NativeSecurity?, raw: Any?) -> [String] {
        var problems: [String] = []
        guard let entries = entries(raw) else {
            return ["Info.plist \(infoKey) must be text of the form id:relaxation (an array of strings, or one string)."]
        }
        guard let native else {
            if !entries.isEmpty {
                problems.append("Info.plist \(infoKey) acknowledges relaxations of a native security file, but none is shipped "
                    + "(\(NativeSecurity.resourceName).json fell out of the build?).")
            }
            return problems
        }
        // What the file states, in its order.
        var needed: [(id: String, relaxation: String)] = []
        for id in native.blockIds {
            guard let block = native.declared(id)?.block else { continue }
            let on = [block.allowUnsigned, block.allowUnpinnedConfigApi, block.allowServerGeneratedKey]
            for (name, isOn) in zip(names, on) where isOn { needed.append((id, name)) }
        }
        var covered: [(id: String, relaxation: String)] = []
        for entry in entries {
            let bytes = Array(entry.utf8)
            guard let colon = bytes.lastIndex(of: 0x3A) else {
                problems.append("Info.plist \(infoKey): '\(entry)' is not of the form id:relaxation.")
                continue
            }
            let id = String(decoding: bytes[..<colon], as: UTF8.self)
            let relaxation = String(decoding: bytes[bytes.index(after: colon)...], as: UTF8.self)
            if id.utf8.isEmpty {
                problems.append("Info.plist \(infoKey): '\(entry)' names no Config API before the colon.")
            } else if !names.contains(where: { BridgeText.same($0, relaxation) }) {
                problems.append("Info.plist \(infoKey): '\(entry)' names an unknown relaxation '\(relaxation)' "
                    + "(allowUnsigned, allowUnpinnedConfigApi or allowServerGeneratedKey).")
            } else if native.declared(id) == nil {
                problems.append("Info.plist \(infoKey): '\(entry)' names Config API '\(id)', which the native security file does not declare.")
            } else if !needed.contains(where: { BridgeText.same($0.id, id) && BridgeText.same($0.relaxation, relaxation) }) {
                problems.append("Info.plist \(infoKey): '\(entry)' acknowledges \(relaxation) for Config API '\(id)', "
                    + "which the native security file does not set for it.")
            } else {
                covered.append((id, relaxation))
            }
        }
        let missing = needed.filter { n in !covered.contains(where: { BridgeText.same($0.id, n.id) && BridgeText.same($0.relaxation, n.relaxation) }) }
        for m in missing {
            problems.append("The native security file sets \(m.relaxation) on Config API '\(m.id)', and the app does not acknowledge it.")
        }
        if !missing.isEmpty {
            // Every entry the file needs, not only the missing ones: the snippet replaces the value.
            let strings = needed.map { "<string>\($0.id):\($0.relaxation)</string>" }.joined()
            problems.append("Add to Info.plist: <key>\(infoKey)</key><array>\(strings)</array>")
        }
        return problems
    }

    /// The verdict of one start: a release build is refused (``refusal``), a debug build goes on
    /// with one warning line (``debugWarning``) saying what a release build would refuse.
    public struct Verdict {
        public let problems: [String]
        public let refusal: String?
        public let debugWarning: String?
    }

    public static func judge(native: NativeSecurity?, raw: Any?, release: Bool) -> Verdict {
        let problems = problems(native: native, raw: raw)
        return Verdict(
            problems: problems,
            refusal: release && !problems.isEmpty ? refusalPrefix + problems.joined(separator: " ") : nil,
            debugWarning: release ? nil : debugWarning(problems)
        )
    }

    /// The debug build's one warning line for `problems` (the relaxations', and from 2.14.0 the JS
    /// values a release build takes only from the file); nil when there are none.
    public static func debugWarning(_ problems: [String]) -> String? {
        problems.isEmpty ? nil : "PinVault: a release build of this app would refuse to start: " + problems.joined(separator: " ")
    }
}
