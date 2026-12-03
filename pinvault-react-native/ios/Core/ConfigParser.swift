// JSON config from JS → PinVaultConfig through the library's own builders (the
// Swift twin of ConfigParser.kt; same keys, same limits). Unknown keys, wrong
// types and out-of-range sizes are refused with BridgeInputError; builder
// refusals surface from `build()` as PinVaultError.invalidConfiguration.
//
// Not exposed on purpose: `clientKeystore(_:password:)` (a P12 and its password
// would cross the JS bridge — enroll instead), custom CertificateConfigApi /
// storage / integrity providers (native objects), `reportToPinVaultBackend`.
import Foundation
import PinVault

public struct ParsedConfig {
    public let config: PinVaultConfig
    /// Non-nil when JS registered an `environmentGuard`.
    public let guardTimeoutMs: Int64?
    /// `requirePinnedReactNativeNetworking`: start fails when RN's https does not go through PinVault.
    public var requirePinnedReactNativeNetworking = false
    /// `ios.reactNativeMaxResponseBytes`: the bound of a React Native https answer (default 50 MiB).
    public var reactNativeMaxResponseBytes = ReactNetworking.defaultMaxResponseBytes
    /// True when a native security file was applied.
    public var nativeSecurityApplied = false
    /// Debug build only: what a release build of this app would refuse about the relaxations the
    /// native security file states (``FileRelaxations/judge(native:raw:release:)``) and, from 2.14.0,
    /// the JS values a release build takes only from the file (``ReleaseNotes``); nil = nothing.
    public var relaxationWarning: String? = nil
}

/// Debug build with a native file: the JS values this parse let through that a release build
/// would refuse (a custom endpoint or label the file does not give, a vault file whose entry lacks
/// `endpoint`), told at parse time so the debug warning can list them.
final class ReleaseNotes {
    var items: [String] = []
}

public enum ConfigParser {
    public static let maxConfigApis = 16
    public static let maxVaultFiles = 64
    public static let maxPins = 256
    public static let maxPinsPerHost = 16
    static let keyLength = 4096

    /// - Parameters:
    ///   - native: the app's native security file (``NativeSecurity``); nil = none.
    ///   - release: a release build: without a native file, a config with Config APIs or static
    ///     pins is refused (unless `noFileAllowed`) and the relaxations (`allowUnsigned`, …) are
    ///     refused from JS; `expiredConfigGrace` is capped. The release rules of every key are
    ///     listed in ``ConfigFieldPolicy`` (the header of NativeSecurity.swift describes them).
    ///   - acceptedRelaxations: the raw Info.plist value acknowledging the native file's relaxations
    ///     (``FileRelaxations/infoKey``; nil = not declared); a release build refuses any mismatch, before reading the config.
    ///   - noFileAllowed: the app's Info.plist accepts a release start without the file (``NativeSecurity/noFileInfoKey``).
    public static func parse(
        _ json: String,
        tokens: VaultTokenStore,
        guardFactory: (Int64) -> any EnvironmentGuard,
        listener: PinVaultConnectionListener?,
        native: NativeSecurity? = nil,
        release: Bool = false,
        acceptedRelaxations: Any? = nil,
        noFileAllowed: Bool = false,
        reactNetworkingEnabled: Bool = true
    ) throws -> ParsedConfig {
        // Judged on sealed inputs only (the file, the Info.plist), so first: nothing the config
        // says can change the verdict.
        let relaxations = FileRelaxations.judge(native: native, raw: acceptedRelaxations, release: release)
        if let refusal = relaxations.refusal { throw BridgeInputError(refusal) }
        let root = try StrictJSON.parseObject(json, path: "config")
        let builder = PinVaultConfig.Builder()
        let require = native?.require ?? NativeSecurity.Require()

        let configApis = try root.objectList("configApis", maxItems: maxConfigApis)
        let vaultFiles = try root.objectList("vaultFiles", maxItems: maxVaultFiles)
        let jsStaticPins = try root.object("staticPins").map(staticPins)
        if release && native == nil && !noFileAllowed && (!(configApis ?? []).isEmpty || jsStaticPins != nil) {
            throw BridgeInputError(
                "config: a release build takes its trust anchors only from the app's native security file " +
                    "(\(NativeSecurity.resourceName).json, README \"Native security file\"); none is shipped. " +
                    "An app that accepts JS-only anchors says so in its Info.plist: \(NativeSecurity.noFileInfoKey) = YES"
            )
        }
        var sentIds = Set<String>()
        var pending: [PendingConfigApi] = []
        let notes = ReleaseNotes()
        for api in configApis ?? [] {
            let block = try readConfigApi(api, native: native, release: release, notes: notes)
            sentIds.insert(block.id)
            pending.append(block)
        }
        // The library's default block is the first one registered (applyTo, PinVault.fetch and
        // React Native's networking use it). With a native file the blocks go in the FILE's order,
        // so JS cannot choose it by sending [B, A] (review 2026-12-02); blocks the file does not
        // declare (a debug build only) follow in JS's order.
        for block in orderedByFile(pending, native: native) { block.register(builder) }
        for file in vaultFiles ?? [] { try addVaultFile(builder, file, tokens, native: native, release: release, notes: notes) }
        if let pins = try SecurityPolicy.staticPins(path: "config.staticPins", js: jsStaticPins, native: native) {
            builder.staticPins(pins)
        }
        // The rules above judge the blocks the config SENDS. A bundle that leaves a declared
        // block out drops that block's pins, attestation and token rules — and where the file
        // turns managed trust roots on, the hosts it pinned are then accepted through the
        // platform CAs and the remaining blocks' roots (review 2026-11-14, R-03). A release
        // build runs every Config API its native file declares; the file may mark one the app
        // starts without (used only after enrollment, say) `"optional": true` — never with
        // managed trust roots, where a missing block is a pin → root downgrade.
        if release, let native {
            let roots = native.require.managedTrustRoots
            let missing = native.blockIds.filter { id in
                !sentIds.contains(id) && (roots || native.blocks[id]?.optional != true)
            }
            if !missing.isEmpty {
                let optionalToo = roots && missing.contains { native.blocks[$0]?.optional == true }
                throw BridgeInputError(
                    "config.configApis: the app's native security file (\(native.source)) declares Config API "
                        + missing.map { "'\($0)'" }.joined(separator: ", ") + ", which the config leaves out; a release build runs every "
                        + "Config API its native file declares"
                        + (optionalToo
                            ? " (with require.managedTrustRoots an \"optional\" block cannot be left out either: "
                                + "its hosts would be trusted through the roots instead of their pins)"
                            : " (a block the app may start without is marked \"optional\": true in that file)")
                )
            }
        }

        if let v = try root.int("maxRetryCount", min: 0, max: 10) { builder.maxRetryCount(v) }
        if let v = try root.int64("updateIntervalHours", min: 1, max: 24 * 30) { builder.updateIntervalHours(v) }
        if let v = try root.int64("updateIntervalMinutes", min: 15, max: 60 * 24 * 30) { builder.updateIntervalMinutes(v) }
        // Free text: a name a person gave the device, shown on the server's panel.
        if let v = try root.string("deviceAlias", maxLength: 128, freeText: true) { builder.deviceAlias(v) }
        if let d = try root.object("expiredConfigGrace") {
            let (a, u) = try duration(d)
            let ms = millis(a, u)
            if release && ms > NativeSecurity.maxReleaseGraceMs { throw BridgeInputError("\(d.path): a release build takes at most 7 days") }
            // With a native file, a release build's grace is the file's (0 when it names none):
            // JS lengthening it keeps an expired pin set alive (review 2026-11-12).
            if let max = require.expiredConfigGraceMs ?? (release && native != nil ? 0 : nil), ms > max {
                throw BridgeInputError("\(d.path): longer than the app's native security file allows (\(max / 1000) s)")
            }
            builder.expiredConfigGrace(a, u)
        } else if let max = require.expiredConfigGraceMs {
            builder.expiredConfigGrace(max, .milliseconds)
        }
        // `require` hosts are added to JS's: JS can name more, never fewer.
        let caTrust = (try root.stringList("requireCaTrust", maxItems: 64, maxLength: 255) ?? []) + (require.requireCaTrust ?? [])
        if !caTrust.isEmpty {
            var seen = Set<String>()
            builder.requireCaTrust(caTrust.filter { seen.insert($0).inserted })
        }
        if try root.bool("wipeVaultFilesOnRevocation") == true || require.wipeVaultFilesOnRevocation { builder.wipeVaultFilesOnRevocation() }
        if let d = try root.object("vaultFileMaxOfflineAge") {
            let (a, u) = try duration(d)
            if let max = require.vaultFileMaxOfflineAgeMs {
                let ms = millis(a, u)
                // 0 = no limit: longer than any.
                if ms == 0 || ms > max { throw BridgeInputError("\(d.path): longer than the app's native security file allows (\(max / 1000) s)") }
            }
            builder.vaultFileMaxOfflineAge(a, u)
        } else if let max = require.vaultFileMaxOfflineAgeMs {
            builder.vaultFileMaxOfflineAge(max, .milliseconds)
        }
        let requireUnlocked = try root.bool("requireUnlockedDevice") == true || require.requireUnlockedDevice
        if try root.bool("requireHardwareBackedKeys") == true || require.requireHardwareBackedKeys { builder.requireHardwareBackedKeys() }
        // Managed trust roots WIDEN trust (hosts without a pin entry are accepted through the
        // signed config's roots): a relaxation, which a release build takes from the file only.
        let jsTrustRoots = try root.bool("managedTrustRoots") == true
        if release && jsTrustRoots && !require.managedTrustRoots {
            throw BridgeInputError("config.managedTrustRoots: refused from JS; a release build takes it only from the app's native "
                + "security file (require.managedTrustRoots): it widens trust to hosts without a pin entry")
        }
        if jsTrustRoots || require.managedTrustRoots { builder.managedTrustRoots() }
        if let v = try root.stringList("expectedSignerSha256", maxItems: 16, maxLength: 128) { builder.expectedSignerSha256(v) }

        var guardTimeout: Int64?
        if let g = try root.object("environmentGuard") {
            let timeout = try g.int64("timeoutMs", min: JSEnvironmentGuard.minTimeoutMs, max: JSEnvironmentGuard.maxTimeoutMs)
                ?? JSEnvironmentGuard.defaultTimeoutMs
            try g.finish()
            guardTimeout = timeout
            builder.environmentGuard(guardFactory(timeout))
        }

        // On by default in a release build — unless the app opted out of pinning RN's
        // networking natively (Info.plist PinVaultPinReactNativeNetworking = NO).
        // The native security file can pin this on (RN-3): JS may turn it on, never off.
        // Whether RN's https / wss is pinned is native here (the handler and the Info.plist
        // switch); JS's `false` only lets start go on when the check finds it unpinned (another
        // RCTURLRequestHandler took https, SocketRocket is not PinVault's). A release build
        // accepts that only where the file says so (review 2026-11-12) — or where the Info.plist
        // already opted out natively, which makes false the default anyway.
        let jsRequirePinned = try root.bool("requirePinnedReactNativeNetworking")
        if release && jsRequirePinned == false && reactNetworkingEnabled && !require.allowUnpinnedReactNativeNetworking {
            throw BridgeInputError(
                "config.requirePinnedReactNativeNetworking: refused from JS; a release build leaves React Native's networking "
                    + "unpinned only where the app's native security file says require.allowUnpinnedReactNativeNetworking: true"
            )
        }
        let requirePinned = (jsRequirePinned ?? (release && reactNetworkingEnabled))
            || require.requirePinnedReactNativeNetworking
        // Android-only settings: the Android side reads them; here only their shape is checked.
        _ = try root.object("android")
        var maxRN = ReactNetworking.defaultMaxResponseBytes
        // `requireUnlockedDevice(allowFallback: true)`: off unless the app asks for it here
        // (the Android twin is `android.requireUnlockedDeviceAllowFallback`).
        var allowFallback = false
        if let ios = try root.object("ios") {
            allowFallback = try ios.bool("requireUnlockedDeviceAllowFallback") == true
            if let v = try ios.int64("reactNativeMaxResponseBytes", min: 1, max: ReactNetworking.maxResponseBytesLimit) { maxRN = v }
            try applyResolve(try ios.stringMap("resolve", maxItems: 64, maxKeyLength: 255, maxValueLength: 255),
                             native: native, release: release, to: builder)
            if let v = try fixedList("config.ios.expectedBundleIds", require.expectedBundleIds,
                                     try ios.stringList("expectedBundleIds", maxItems: 16, maxLength: 255), native) {
                builder.expectedBundleId(v)
            }
            if let v = try fixedList("config.ios.expectedTeamIds", require.expectedTeamIds,
                                     try ios.stringList("expectedTeamIds", maxItems: 16, maxLength: 32), native) {
                builder.expectedTeamId(v)
            }
            let jsStrength = try ios.enumValue("userAuthStrength", UserAuthStrength.self)
            if let fixed = require.userAuthStrength, let jsStrength, jsStrength != fixed {
                throw BridgeInputError("config.ios.userAuthStrength: differs from the app's native security file (\(native?.source ?? "")); the native value is fixed")
            }
            if let v = require.userAuthStrength ?? jsStrength { builder.userAuthStrength(v) }
            try ios.finish()
        }

        else {
            try applyResolve(nil, native: native, release: release, to: builder)
            if let v = require.expectedBundleIds { builder.expectedBundleId(v) }
            if let v = require.expectedTeamIds { builder.expectedTeamId(v) }
            if let v = require.userAuthStrength { builder.userAuthStrength(v) }
        }
        if allowFallback && !requireUnlocked {
            throw BridgeInputError("config.ios.requireUnlockedDeviceAllowFallback: needs requireUnlockedDevice: true")
        }
        // The file's requireUnlockedDevice is a protection: JS cannot trade it for a weaker key
        // where the device refuses the flag unless the file allows that fallback (review 2026-11-12).
        if allowFallback && require.requireUnlockedDevice && !require.requireUnlockedDeviceAllowFallback {
            throw BridgeInputError("config.ios.requireUnlockedDeviceAllowFallback: refused; the app's native security file "
                + "requires an unlocked device and does not allow the fallback (require.requireUnlockedDeviceAllowFallback)")
        }
        if requireUnlocked { builder.requireUnlockedDevice(allowFallback: allowFallback) }

        try root.finish()
        if let listener { builder.onConnectionEvent(listener) }
        var parsed = ParsedConfig(config: try builder.build(), guardTimeoutMs: guardTimeout)
        parsed.requirePinnedReactNativeNetworking = requirePinned
        parsed.reactNativeMaxResponseBytes = maxRN
        parsed.nativeSecurityApplied = native != nil
        parsed.relaxationWarning = release ? nil : FileRelaxations.debugWarning(relaxations.problems + notes.items)
        return parsed
    }

    /// `config.ios.resolve` decides where a pinned host's TCP connection goes. The native
    /// security file's map is the value (JS may leave it out or repeat it); a release build
    /// takes it only from the file, so an OTA bundle cannot send the app's connections elsewhere.
    static func applyResolve(_ given: [String: String]?, native: NativeSecurity?, release: Bool,
                             to builder: PinVaultConfig.Builder) throws {
        // Byte for byte, host names folded A-Z only (never a Unicode-aware comparison).
        let lowered: ([String: String]) -> [[UInt8]] = { map in
            map.map { Array("\(BridgeText.lower($0.key))\u{0}\($0.value)".utf8) }.sorted { $0.lexicographicallyPrecedes($1) }
        }
        var map = given
        if let native {
            if let fixed = native.resolve {
                if let given, lowered(given) != lowered(fixed) {
                    throw BridgeInputError("config.ios.resolve: differs from the app's native security file (\(native.source)); the native value is fixed")
                }
                map = fixed
            } else if release, given != nil {
                throw BridgeInputError("config.ios.resolve: a release build takes it only from the app's native security file "
                    + "(\(native.source)); declare ios.resolve there")
            }
        }
        for (host, address) in (map ?? [:]).sorted(by: { $0.key < $1.key }) { builder.resolve(host: host, to: address) }
    }

    /// A JS list against the native file's: fixed where the file gives it.
    static func fixedList(_ path: String, _ native: [String]?, _ js: [String]?, _ file: NativeSecurity?) throws -> [String]? {
        guard let native else { return js }
        if let js, !NativeSecurity.sameKeys(js, native) {
            throw BridgeInputError("\(path): differs from the app's native security file (\(file?.source ?? "")); the native value is fixed")
        }
        return native
    }

    static func millis(_ amount: Int64, _ unit: TimeUnit) -> Int64 {
        switch unit {
        case .milliseconds: return amount
        case .seconds: return amount.multipliedReportingOverflow(by: 1000).overflow ? .max : amount * 1000
        case .minutes: return amount.multipliedReportingOverflow(by: 60_000).overflow ? .max : amount * 60_000
        case .hours: return amount.multipliedReportingOverflow(by: 3_600_000).overflow ? .max : amount * 3_600_000
        case .days: return amount.multipliedReportingOverflow(by: 86_400_000).overflow ? .max : amount * 86_400_000
        default: return .max
        }
    }

    static func duration(_ d: Fields) throws -> (Int64, TimeUnit) {
        guard let amount = try d.int64("amount", min: 0, max: 10 * 365 * 24 * 3600 * 1000) else {
            throw BridgeInputError("\(d.path).amount: required")
        }
        let raw = try d.requireString("unit", maxLength: 16)
        let allowed: [TimeUnit] = [.milliseconds, .seconds, .minutes, .hours, .days]
        guard let unit = TimeUnit(rawValue: raw), allowed.contains(unit) else {
            throw BridgeInputError("\(d.path).unit: '\(raw)' is not one of MILLISECONDS, SECONDS, MINUTES, HOURS, DAYS")
        }
        try d.finish()
        return (amount, unit)
    }

    static func httpsUrl(_ f: Fields, _ key: String) throws -> String? {
        guard let url = try f.string(key, maxLength: 2048) else { return nil }
        guard BridgeText.hasPrefix(url, "https://") else { throw BridgeInputError("\(f.path).\(key): must be an https:// URL") }
        return url
    }

    /// An endpoint path resolved relative to the block's base URL. An absolute
    /// value — a scheme (`://`) or a root (`/`, `\`) — would silently retarget the
    /// request past the pinned host (`URL(string:relativeTo:)` honours it), so it
    /// is refused (RN-2). A `..` segment (plain
    /// or `%2e`) is refused too, in every build: the endpoint is resolved against the
    /// block's URL, and `..` would climb out of the path the app declared for that
    /// Config API (same host, another path — review 2026-11-14; only the vault
    /// endpoint was held to it before). Returns nil when the optional field is absent.
    static func relEndpoint(_ f: Fields, _ key: String, maxLength: Int) throws -> String? {
        guard let v = try f.string(key, maxLength: maxLength) else { return nil }
        // Whitespace around it, a backslash anywhere (parsers read it as `/`) or a
        // `scheme:` prefix: an absolute URL however its slashes are written. On the
        // bytes (the value is ASCII): a `/` followed by a combining mark is one Swift
        // Character, which `contains` / `split` would not see (review 2026-12-02).
        if !BridgeText.same(v, BridgeText.trim(v)) || BridgeText.contains(v, "\\") || BridgeText.contains(v, "://")
            || BridgeText.hasPrefix(v, "/") || hasSchemePrefix(v) {
            throw BridgeInputError("\(f.path).\(key): must be a relative path, not an absolute URL")
        }
        if hasParentSegment(v) {
            throw BridgeInputError("\(f.path).\(key): must not contain a '..' path segment")
        }
        return v
    }

    /// `^[A-Za-z][A-Za-z0-9+.-]*:` on the bytes.
    static func hasSchemePrefix(_ v: String) -> Bool {
        let bytes = Array(v.utf8)
        let alpha: (UInt8) -> Bool = { ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A) }
        guard let first = bytes.first, alpha(first) else { return false }
        for c in bytes.dropFirst() {
            if c == UInt8(ascii: ":") { return true }
            if !(alpha(c) || (c >= 0x30 && c <= 0x39) || c == UInt8(ascii: "+") || c == UInt8(ascii: ".") || c == UInt8(ascii: "-")) { return false }
        }
        return false
    }

    /// True when the path of `endpoint` has a `..` segment, written plainly or as `%2e` (URL parsers read both).
    /// Scanned on the bytes, never on Swift Characters.
    static func hasParentSegment(_ endpoint: String) -> Bool {
        let path = endpoint.utf8.prefix { $0 != UInt8(ascii: "?") && $0 != UInt8(ascii: "#") }
        return path.split(separator: UInt8(ascii: "/"), omittingEmptySubsequences: false).contains { segment in
            // `.` or `%2e` (any case), twice.
            var bytes = Array(segment)
            var dots = 0
            while !bytes.isEmpty {
                if bytes[0] == UInt8(ascii: ".") {
                    bytes.removeFirst()
                } else if bytes.count >= 3, bytes[0] == UInt8(ascii: "%"), bytes[1] == UInt8(ascii: "2"),
                          bytes[2] == UInt8(ascii: "e") || bytes[2] == UInt8(ascii: "E") {
                    bytes.removeFirst(3)
                } else {
                    return false
                }
                dots += 1
            }
            return dots == 2
        }
    }

    public static func hostPin(_ p: Fields) throws -> HostPin {
        let hostname = try p.requireString("hostname", maxLength: 255)
        guard let pins = try p.stringList("sha256", maxItems: maxPinsPerHost, maxLength: 128) else {
            throw BridgeInputError("\(p.path).sha256: required")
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
        // The Kotlin constructor's rule (≥ 2 pins), applied here so the refusal names the path.
        do { try pin.validate() } catch { throw BridgeInputError("\(p.path): \((error as? PinVaultError)?.message ?? "\(error)")") }
        return pin
    }

    public static func staticPins(_ s: Fields) throws -> CertificateConfig {
        guard let pins = try s.objectList("pins", maxItems: maxPins)?.map(hostPin) else {
            throw BridgeInputError("\(s.path).pins: required")
        }
        let config = CertificateConfig(
            version: try s.int("version", min: 0, max: Int(Int32.max)) ?? 0,
            pins: pins,
            forceUpdate: try s.bool("forceUpdate") ?? false
        )
        try s.finish()
        return config
    }

    /// One `configApis[]` entry, read and checked; registered later (``orderedByFile(_:native:)``).
    struct PendingConfigApi {
        /// The block's id: the native file's own string where the file declares it.
        let id: String
        let register: (PinVaultConfig.Builder) -> Void
    }

    /// `blocks` in the native file's order (undeclared ones after, in the order given).
    static func orderedByFile(_ blocks: [PendingConfigApi], native: NativeSecurity?) -> [PendingConfigApi] {
        guard let native else { return blocks }
        let rank: (PendingConfigApi) -> Int = { block in
            native.blockIds.firstIndex(where: { BridgeText.same($0, block.id) }) ?? native.blockIds.count
        }
        // Stable: equal ranks (undeclared blocks) keep their order.
        return blocks.enumerated().sorted { (rank($0.element), $0.offset) < (rank($1.element), $1.offset) }.map(\.element)
    }

    /// Adds one `configApis[]` entry to `builder`; returns its id.
    @discardableResult
    static func addConfigApi(_ builder: PinVaultConfig.Builder, _ b: Fields, native: NativeSecurity?, release: Bool) throws -> String {
        let block = try readConfigApi(b, native: native, release: release)
        block.register(builder)
        return block.id
    }

    static func readConfigApi(_ b: Fields, native: NativeSecurity?, release: Bool, notes: ReleaseNotes? = nil) throws -> PendingConfigApi {
        let jsId = try b.requireString("id", maxLength: 128)
        guard let url = try httpsUrl(b, "url") else { throw BridgeInputError("\(b.path).url: required") }
        let bootstrapPins = try b.objectList("bootstrapPins", maxItems: maxPins)?.map(hostPin)
        let configEndpoint = try relEndpoint(b, "configEndpoint", maxLength: 512)
        let healthEndpoint = try relEndpoint(b, "healthEndpoint", maxLength: 512)
        let oneKey = try b.string("signaturePublicKey", maxLength: keyLength, multiline: true)
        let keys = try b.stringList("signaturePublicKeys", maxItems: 16, maxLength: keyLength, multiline: true)
        if oneKey != nil && keys != nil {
            throw BridgeInputError("\(b.path): give signaturePublicKey or signaturePublicKeys, not both")
        }
        let requiredSignatures = try b.int("requiredSignatures", min: 1, max: 16)
        let recoveryKeys = try b.stringList("recoveryPublicKeys", maxItems: 16, maxLength: keyLength, multiline: true)
        let requiredRecovery = try b.int("requiredRecoverySignatures", min: 1, max: 16)
        let allowUnsigned = try b.bool("allowUnsigned") == true
        let serverScope = try b.string("serverScope", maxLength: 128)
        let allowUnpinned = try b.bool("allowUnpinnedConfigApi") == true
        let allowServerKey = try b.bool("allowServerGeneratedKey") == true
        let clientCaPins = try b.stringList("clientCaPins", maxItems: 16, maxLength: 128)
        let maxLifetime = try b.int("maxClientCertLifetimeDays", min: 1, max: 3650)
        let clientCertHosts = try b.stringList("clientCertHosts", maxItems: 64, maxLength: 2048)
        let enrollmentEndpoint = try relEndpoint(b, "enrollmentEndpoint", maxLength: 512)
        let clientCertEndpoint = try relEndpoint(b, "clientCertEndpoint", maxLength: 512)
        let vaultReportEndpoint = try relEndpoint(b, "vaultReportEndpoint", maxLength: 512)
        let clientCertLabel = try b.string("clientCertLabel", maxLength: LabelPolicy.maxLength)
        // Never a host identity's entry (`host_<hostname>`), in any build: the library refuses
        // such a block at start too, this names the path.
        if let clientCertLabel, let problem = LabelPolicy.shapeProblem(clientCertLabel) {
            throw BridgeInputError("\(b.path).clientCertLabel: \(problem)")
        }
        let wantPinsFor = try b.stringList("wantPinsFor", maxItems: 256, maxLength: 255)
        let renewalUrl = try httpsUrl(b, "renewalUrl")
        let enrollmentUrl = try httpsUrl(b, "enrollmentUrl")
        let threshold = try b.double("clientCertRenewalThreshold", min: 0, max: 1)
        let disableRenewal = try b.bool("disableClientCertRenewal") == true
        let jsAttestation = try b.bool("attestation")
        let attestationInterval = try b.object("attestationInterval").map(duration)
        let jsTokenHosts = try b.stringList("tokenHosts", maxItems: 64, maxLength: 255)
        let jsProof = try b.bool("proofOfPossession")
        try b.finish()

        // Where the block talks to and who gets its token and identity: fixed where the file says.
        // A declared block goes to the library under the FILE's id string.
        let declared = native?.declared(jsId)
        let id = declared?.id ?? jsId
        let nativeBlock = declared?.block
        func fixed(_ key: String) -> BridgeInputError {
            BridgeInputError("\(b.path).\(key): differs from the app's native security file (\(native?.source ?? "")); the native value is fixed")
        }
        var blockUrl = url
        if let n = nativeBlock?.url {
            if !BridgeText.same(n, url) { throw fixed("url") }
            blockUrl = n
        }
        // A value the file decides (2.14.0, `healthEndpoint` before): the effective value is the
        // file's, else the library's default; JS may repeat it byte for byte. Another JS value is
        // refused where the file gives one (every build) and, where the file is silent, in a
        // release build (a debug build takes it and notes it for the warning). What reaches the
        // library is the file's string, or nothing so the default applies — JS's copy only in a
        // debug build where the file is silent.
        func fromFile(_ key: String, _ fileValue: String?, _ jsValue: String?, default def: String) throws -> String? {
            guard nativeBlock != nil else { return jsValue }
            guard let jsValue, !BridgeText.same(jsValue, fileValue ?? def) else { return fileValue ?? (release ? nil : jsValue) }
            let source = native?.source ?? ""
            // A custom label is where the device's identity is stored: dropping it from JS would move
            // the block to the default label and an enrolled device would look unenrolled.
            let copy = key == "clientCertLabel"
                ? "copy this exact value into that block (\"clientCertLabel\": \"\(jsValue)\"); do not just delete it from JS: the block "
                    + "would move to the '\(def)' label and an enrolled device would look unenrolled"
                : "declare \(key) for Config API '\(id)' there"
            if let fileValue {
                throw BridgeInputError("\(b.path).\(key): differs from the app's native security file (\(source)), which gives "
                    + "'\(fileValue)' for Config API '\(id)'; the native value is fixed")
            }
            if release {
                throw BridgeInputError("\(b.path).\(key): a release build takes it only from the app's native security file "
                    + "(\(source)) for Config API '\(id)'; " + copy)
            }
            notes?.items.append("\(b.path).\(key) '\(jsValue)' comes from JS; a release build takes it only from the app's native "
                + "security file (\(source)): " + copy + ".")
            return jsValue
        }
        // The health check decides whether a new config stays: an answer that is not "ok" rolls it back.
        let fixedHealthEndpoint = try fromFile("healthEndpoint", nativeBlock?.healthEndpoint, healthEndpoint,
                                               default: PinVaultConfig.defaultHealthEndpoint)
        // Which config path is fetched, where the enrollment token and renewal go, where vault
        // reports go, and which stored identity the block presents.
        let fixedConfigEndpoint = try fromFile("configEndpoint", nativeBlock?.configEndpoint, configEndpoint,
                                               default: PinVaultConfig.defaultConfigEndpoint)
        let fixedEnrollmentEndpoint = try fromFile("enrollmentEndpoint", nativeBlock?.enrollmentEndpoint, enrollmentEndpoint,
                                                   default: PinVaultConfig.defaultEnrollmentEndpoint)
        let fixedClientCertEndpoint = try fromFile("clientCertEndpoint", nativeBlock?.clientCertEndpoint, clientCertEndpoint,
                                                   default: PinVaultConfig.defaultClientCertEndpoint)
        let fixedVaultReportEndpoint = try fromFile("vaultReportEndpoint", nativeBlock?.vaultReportEndpoint, vaultReportEndpoint,
                                                    default: PinVaultConfig.defaultVaultReportEndpoint)
        let fixedClientCertLabel = try fromFile("clientCertLabel", nativeBlock?.clientCertLabel, clientCertLabel,
                                                default: PinVaultConfig.defaultCertLabel)
        // The longest identity the block accepts: JS may lower it, a release build never raises it
        // past the file's value (or the library's default, 825 days).
        let lifetimeCap = nativeBlock?.maxClientCertLifetimeDays ?? ConfigApiBlock.defaultMaxClientCertLifetimeDays
        if release, nativeBlock != nil, let maxLifetime, maxLifetime > lifetimeCap {
            throw BridgeInputError("\(b.path).maxClientCertLifetimeDays: a release build takes at most \(lifetimeCap) "
                + "(the app's native security file, \(native?.source ?? ""), may raise it)")
        }
        let lifetime = maxLifetime ?? nativeBlock?.maxClientCertLifetimeDays
        if nativeBlock?.attestation == true && jsAttestation == false {
            throw BridgeInputError("\(b.path).attestation: the app's native security file turns it on; JS cannot turn it off")
        }
        let attestation = jsAttestation == true || nativeBlock?.attestation == true
        if nativeBlock?.proofOfPossession == true && jsProof == false {
            throw BridgeInputError("\(b.path).proofOfPossession: the app's native security file turns it on; JS cannot turn it off")
        }
        let proof = jsProof == true || nativeBlock?.proofOfPossession == true
        let lower: ([String]) -> [String] = { $0.map(BridgeText.lower) }
        // Who gets the device's token is the file's call in a release build, like the identity
        // below: the library's default is the block's own Config API only, so a tokenHosts from
        // JS would ADD hosts that receive the token.
        if release, let nativeBlock, nativeBlock.tokenHosts == nil, jsTokenHosts != nil {
            throw BridgeInputError("\(b.path).tokenHosts: a release build takes it only from the app's native security file "
                + "(\(native?.source ?? "")); declare tokenHosts for Config API '\(id)' there")
        }
        var tokenHosts = jsTokenHosts
        if let n = nativeBlock?.tokenHosts {
            if let j = jsTokenHosts, !NativeSecurity.sameKeys(lower(j), lower(n)) { throw fixed("tokenHosts") }
            tokenHosts = n
        }
        var fixedEnrollmentUrl = enrollmentUrl
        if let n = nativeBlock?.enrollmentUrl {
            if let j = enrollmentUrl, !BridgeText.same(j, n) { throw fixed("enrollmentUrl") }
            fixedEnrollmentUrl = n
        }
        var fixedRenewalUrl = renewalUrl
        if let n = nativeBlock?.renewalUrl {
            if let j = renewalUrl, !BridgeText.same(j, n) { throw fixed("renewalUrl") }
            fixedRenewalUrl = n
        }
        // The device's identity goes to the enrollment and renewal addresses as well as to url:
        // in a release build JS may give them only where the file names them (url itself must be
        // in the file, SecurityPolicy.apply), like tokenHosts and clientCertHosts.
        if release, let nativeBlock {
            for (key, given, declared) in [("enrollmentUrl", enrollmentUrl, nativeBlock.enrollmentUrl),
                                           ("renewalUrl", renewalUrl, nativeBlock.renewalUrl)]
                where declared == nil && given != nil {
                throw BridgeInputError("\(b.path).\(key): a release build takes it only from the app's native security file "
                    + "(\(native?.source ?? "")); declare \(key) for Config API '\(id)' there")
            }
        }
        // Who gets the device's identity is the file's call in a release build: JS cannot
        // add a host the file does not name.
        if release, let nativeBlock, nativeBlock.clientCertHosts == nil, clientCertHosts != nil {
            throw BridgeInputError("\(b.path).clientCertHosts: a release build takes it only from the app's native security file "
                + "(\(native?.source ?? "")); declare clientCertHosts for Config API '\(id)' there")
        }
        var certHosts = clientCertHosts
        if let n = nativeBlock?.clientCertHosts {
            if let j = clientCertHosts, !NativeSecurity.sameKeys(lower(j), lower(n)) { throw fixed("clientCertHosts") }
            certHosts = n
        }

        // With managed trust roots a host WITHOUT a pin entry is accepted through the platform CAs
        // and the signed config's roots. `wantPinsFor` decides which hosts' pins the signed view
        // carries, so a bundle that narrows it takes a pinned host's pins away and leaves it on
        // root trust (review 2026-11-14): where the file turns managed roots on, a release build
        // takes the list from the file's block only (none there = every host's pins).
        if release, let nativeBlock, native?.require.managedTrustRoots == true, nativeBlock.wantPinsFor == nil, wantPinsFor != nil {
            throw BridgeInputError("\(b.path).wantPinsFor: the app's native security file (\(native?.source ?? "")) turns managed trust roots on "
                + "and does not give wantPinsFor for Config API '\(id)'; a release build takes it only from there (a host left out of the "
                + "list would be trusted through the roots instead of its pins)")
        }
        var pinsFor = wantPinsFor
        if let n = nativeBlock?.wantPinsFor {
            if let j = wantPinsFor, !NativeSecurity.sameKeys(lower(j), lower(n)) { throw fixed("wantPinsFor") }
            pinsFor = n
        }

        // The trust anchors and relaxations: the native security file decides, JS only repeats.
        let sec = try SecurityPolicy.apply(
            path: b.path, id: id,
            js: SecurityFields(
                bootstrapPins: bootstrapPins, oneKey: oneKey, keys: keys, requiredSignatures: requiredSignatures,
                recoveryKeys: recoveryKeys, requiredRecovery: requiredRecovery, serverScope: serverScope,
                clientCaPins: clientCaPins, allowUnsigned: allowUnsigned, allowUnpinned: allowUnpinned,
                allowServerKey: allowServerKey
            ),
            native: native, release: release
        )

        let register: (PinVaultConfig.Builder) -> Void = { builder in builder.configApi(id, url: blockUrl) { api in
            if let v = sec.bootstrapPins { api.bootstrapPins(v) }
            if let fixedConfigEndpoint { api.configEndpoint(fixedConfigEndpoint) }
            if let fixedHealthEndpoint { api.healthEndpoint(fixedHealthEndpoint) }
            if let v = sec.oneKey { api.signaturePublicKey(v) }
            if let v = sec.keys { api.signaturePublicKeys(v) }
            if let v = sec.requiredSignatures { api.requiredSignatures(v) }
            if let v = sec.recoveryKeys { api.recoveryPublicKeys(v) }
            if let v = sec.requiredRecovery { api.requiredRecoverySignatures(v) }
            if sec.allowUnsigned { api.allowUnsigned() }
            if let v = sec.serverScope { api.serverScope(v) }
            if sec.allowUnpinned { api.allowUnpinnedConfigApi() }
            // The native security file allowed them for this block and, in a release build, the app's
            // Info.plist acknowledged them (checked at the top of parse): the library keeps them in a
            // release build too. allowServerGeneratedKey needs no call: that check alone guards it.
            if native != nil, sec.allowUnsigned || sec.allowUnpinned { api.allowRelaxationsInRelease() }
            if sec.allowServerKey { api.allowServerGeneratedKey() }
            if let v = sec.clientCaPins { api.clientCaPins(v) }
            if let lifetime { api.maxClientCertLifetimeDays(lifetime) }
            if let certHosts { api.clientCertHosts(certHosts) }
            if let fixedEnrollmentEndpoint { api.enrollmentEndpoint(fixedEnrollmentEndpoint) }
            if let fixedClientCertEndpoint { api.clientCertEndpoint(fixedClientCertEndpoint) }
            if let fixedVaultReportEndpoint { api.vaultReportEndpoint(fixedVaultReportEndpoint) }
            if let fixedClientCertLabel { api.clientCertLabel(fixedClientCertLabel) }
            if let pinsFor { api.wantPinsFor(pinsFor) }
            if let fixedRenewalUrl { api.renewalUrl(fixedRenewalUrl) }
            if let fixedEnrollmentUrl { api.enrollmentUrl(fixedEnrollmentUrl) }
            if let threshold { api.clientCertRenewalThreshold(threshold) }
            if disableRenewal { api.disableClientCertRenewal() }
            if attestation { api.attestation() }
            if let (amount, unit) = attestationInterval { api.attestationInterval(amount, unit) }
            if let tokenHosts { api.tokenHosts(tokenHosts) }
            if proof { api.proofOfPossession() }
        } }
        return PendingConfigApi(id: id, register: register)
    }

    static func addVaultFile(_ builder: PinVaultConfig.Builder, _ f: Fields, _ tokens: VaultTokenStore, native: NativeSecurity?,
                             release: Bool, notes: ReleaseNotes? = nil) throws {
        let jsKey = try f.requireString("key", maxLength: 128)
        let jsEndpoint = try relEndpoint(f, "endpoint", maxLength: 512)
        let jsSignatureKey = try f.string("signaturePublicKey", maxLength: keyLength, multiline: true)
        let updateWithPins = try f.bool("updateWithPins")
        let storage = try f.enumValue("storage", StorageStrategy.self)
        let jsConfigApi = try f.string("configApi", maxLength: 128)
        let jsPolicy = try f.enumValue("accessPolicy", VaultFileAccessPolicy.self)
        let jsEncryption = try f.enumValue("encryption", VaultFileEncryption.self)
        let jsUserAuth = try f.enumValue("userAuth", UserAuth.self)
        let maxOfflineAge = try f.object("maxOfflineAge").map(duration)
        let wipeWhenStale = try f.bool("wipeWhenStale") == true
        try f.finish()
        var offlineAge = maxOfflineAge

        // A declared file goes to the library under the FILE's key string.
        let key = native?.vaultEntry(jsKey)?.key ?? jsKey
        if release, let native, native.vaultFiles == nil {
            // A release build with a native file takes a vault file's signature key, encryption and
            // screen lock from it: without a vaultFiles section the bundle would choose them (review 2026-11-12).
            throw BridgeInputError("\(f.path): vault file '\(key)' is not declared in the app's native security file (\(native.source)); "
                + "a release build takes vault files only from its vaultFiles section")
        }
        // A file the native security file names: what its entry gives is the value.
        var declared: NativeSecurity.VaultFilePolicy?
        if native?.vaultFiles != nil {
            guard let entry = native?.vaultEntry(jsKey)?.policy else {
                throw BridgeInputError("\(f.path): vault file '\(key)' is not declared in the app's native security file (\(native?.source ?? ""))")
            }
            declared = entry
        }
        func fixed(_ field: String) -> BridgeInputError {
            BridgeInputError("\(f.path).\(field): differs from the app's native security file (\(native?.source ?? "")); the native value is fixed")
        }
        // The signature key, the encryption and the screen lock decide whose signature the file is
        // checked with and whether its content needs the device's lock. In a release build with a
        // native file they are the entry's alone: one it leaves out is the library's default (the
        // block's signing keys, PLAIN, NONE), never the bundle's value — a bare `{"key": …}` entry
        // used to hand all three to the bundle (review 2026-11-14).
        let entryOnly = release && native != nil
        func fromEntry<T>(_ field: String, _ entryValue: T?, _ jsValue: T?, same: (T, T) -> Bool) throws -> T? {
            if let entryValue {
                if let jsValue, !same(jsValue, entryValue) { throw fixed(field) }
                return entryValue
            }
            if entryOnly, jsValue != nil {
                throw BridgeInputError("\(f.path).\(field): the app's native security file (\(native?.source ?? "")) does not give \(field) for "
                    + "vault file '\(key)', and a release build takes it only from there; declare it in that file's vaultFiles entry")
            }
            return jsValue
        }
        let signatureKey = try fromEntry("signaturePublicKey", declared?.signaturePublicKey, jsSignatureKey) {
            BridgeText.same(BridgeText.trim($0), BridgeText.trim($1))
        }
        let encryption = try fromEntry("encryption", declared?.encryption, jsEncryption) { $0 == $1 }
        let userAuth = try fromEntry("userAuth", declared?.userAuth, jsUserAuth) { $0 == $1 }
        // Its path on the Config API and how the device shows it may download it: fixed where the
        // entry gives them, the config's otherwise.
        func fixedByEntry<T: Equatable>(_ field: String, _ entryValue: T?, _ jsValue: T?) throws -> T? {
            if let entryValue, let jsValue, jsValue != entryValue { throw fixed(field) }
            return entryValue ?? jsValue
        }
        func fixedTextByEntry(_ field: String, _ entryValue: String?, _ jsValue: String?) throws -> String? {
            if let entryValue, let jsValue, !BridgeText.same(jsValue, entryValue) { throw fixed(field) }
            return entryValue ?? jsValue
        }
        // Which server file is stored under the entry's settings (its signature key, encryption,
        // lock): a release build takes the path from the entry only, so an entry without one
        // cannot serve a file JS sends (2.14.0). A debug build goes on and notes it.
        if let declared, declared.endpoint == nil, let native {
            let why = "the app's native security file (\(native.source)) gives no endpoint for vault file '\(key)', and a release "
                + "build takes it only from there (JS would decide which server file is stored under the entry's settings); "
                + "declare endpoint in that file's vaultFiles entry"
            if entryOnly { throw BridgeInputError("\(f.path).endpoint: " + why) }
            notes?.items.append("\(f.path).endpoint: " + why + ".")
        }
        guard let endpoint = try fixedTextByEntry("endpoint", declared?.endpoint, jsEndpoint) else {
            throw BridgeInputError("\(f.path).endpoint: required")
        }
        // Which Config API serves the file: fixed where the entry gives it. A file without its own
        // signaturePublicKey is checked with the signing keys of that block, so in a release build
        // with a native file JS may name it only where it cannot pick another block than an absent
        // value would (the library's ConfigApiBlock.defaultId): the file declares at most one
        // block, or JS names the default one (review 2026-11-17).
        if entryOnly, let native, declared?.configApi == nil, let jsConfigApi,
           native.blocks.count > 1, !BridgeText.same(jsConfigApi, ConfigApiBlock.defaultId) {
            throw BridgeInputError("\(f.path).configApi: the app's native security file (\(native.source)) declares more than one "
                + "Config API and does not give configApi for vault file '\(key)', and a release build takes it only from there "
                + "(the block named also vouches for the file); declare it in that file's vaultFiles entry")
        }
        // The file's id string where the file declares that block.
        let configApi = try fixedTextByEntry("configApi", declared?.configApi, jsConfigApi).map { native?.declared($0)?.id ?? $0 }
        let policy = try fixedByEntry("accessPolicy", declared?.accessPolicy, jsPolicy)
        if let max = declared?.maxOfflineAgeMs, maxOfflineAge == nil {
            offlineAge = (max, .milliseconds)
        }
        let forceWipe = declared?.wipeWhenStale == true
        // The tighter of the file's own cap and the config-wide one: a per-file value
        // overrides the config's, so it must not escape the config-wide cap either.
        let cap = [declared?.maxOfflineAgeMs, native?.require.vaultFileMaxOfflineAgeMs].compactMap { $0 }.min()
        if let cap, let (a, u) = maxOfflineAge {
            let ms = millis(a, u)
            // 0 = no limit: longer than any.
            if ms == 0 || ms > cap {
                throw BridgeInputError("\(f.path).maxOfflineAge: longer than the app's native security file allows (\(cap / 1000) s)")
            }
        }

        builder.vaultFile(key) { file in
            file.endpoint(endpoint)
            if let signatureKey { file.signaturePublicKey(signatureKey) }
            if let updateWithPins { file.updateWithPins(updateWithPins) }
            if let storage { file.storage(storage) }
            if let configApi { file.configApi(configApi) }
            if let policy {
                file.accessPolicy(policy)
                if policy == .token || policy == .tokenMtls {
                    // Read on every download; the token never leaves native memory.
                    file.accessToken { tokens.get(key) }
                }
            }
            if let encryption { file.encryption(encryption) }
            if let userAuth { file.userAuth(userAuth) }
            if let (amount, unit) = offlineAge { file.maxOfflineAge(amount, unit) }
            if wipeWhenStale || forceWipe { file.wipeWhenStale() }
        }
    }

    /// `unlockFile` prompt texts + the content encoding.
    public static func unlockPrompt(_ json: String) throws -> (VaultFileUnlockPrompt, String) {
        let p = try StrictJSON.parseObject(json, path: "prompt", maxChars: 16 * 1024)
        let prompt = VaultFileUnlockPrompt(
            // Free text: shown to the person on the Face ID / passcode prompt.
            title: try p.requireString("title", maxLength: 256, freeText: true),
            subtitle: try p.string("subtitle", maxLength: 256, freeText: true),
            description: try p.string("description", maxLength: 1024, freeText: true),
            negativeButtonText: try p.string("negativeButtonText", maxLength: 64, freeText: true) ?? "Cancel"
        )
        let encoding = try ResultMapper.checkEncoding(try p.string("encoding", maxLength: 16) ?? ResultMapper.utf8)
        try p.finish()
        return (prompt, encoding)
    }
}
