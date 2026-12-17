// The Swift side of the Flutter plugin (the MethodChannel delegate). It calls
// PinVault.shared and nothing else: no pinning, key handling or vault
// decryption happens in this file. Inputs are parsed by ConfigParser and
// PinnedFetch, results mapped by ResultMapper, guard requests emitted to the
// `pinvault_flutter/guard` EventChannel.
import Foundation
import PinVault
import Flutter
#if canImport(UIKit)
import UIKit
#endif

public class SwiftPinVaultFlutterPlugin: NSObject, FlutterPlugin {

    // Process-wide, like the library: a Dart hot reload makes a new plugin
    // object, not a new PinVault. These stay put across reloads.
    static let tokens = VaultTokenStore()
    private static let lock = NSLock()
    private static var startedInProcess = false
    private static var dartGuard: DartEnvironmentGuard?
    private static var buildKindLogged = false
    /// The native security file the label rule judges against: the one the last start loaded, or
    /// loaded on demand by a label-taking method called before start (the bundle's file never changes).
    private static var labelFile: (loaded: Bool, native: NativeSecurity?) = (false, nil)
    private static let startQueue = StartQueue()

    /// Every engine the plugin is registered with (a background engine has its
    /// own instance). The library's connection events go to all of them.
    private static let attached = NSHashTable<SwiftPinVaultFlutterPlugin>.weakObjects()

    // This engine's ends of the EventChannels (guarded by `lock`). Guard
    // requests go to the engine that called start: its Dart side holds the guard.
    private var eventsSink: FlutterEventSink?
    private var guardSink: FlutterEventSink?

    // This engine's messenger, for the per-socket channels `ws_connect` creates.
    private let messenger: FlutterBinaryMessenger

    // Live WebSocket connections, by socket id, with the engine (plugin
    // instance) whose Dart side holds each one.
    private static var sockets: [String: (connection: PinVaultWebSocketConnection, owner: ObjectIdentifier)] = [:]

    private let mapper = ResultMapper(tokens: SwiftPinVaultFlutterPlugin.tokens)

    private init(messenger: FlutterBinaryMessenger) {
        self.messenger = messenger
        super.init()
    }

    // MARK: registration

    public static func register(with registrar: FlutterPluginRegistrar) {
        let instance = SwiftPinVaultFlutterPlugin(messenger: registrar.messenger())
        locked { attached.add(instance) }

        let method = FlutterMethodChannel(name: "pinvault_flutter", binaryMessenger: registrar.messenger())
        registrar.addMethodCallDelegate(instance, channel: method)

        let events = FlutterEventChannel(name: "pinvault_flutter/events", binaryMessenger: registrar.messenger())
        events.setStreamHandler(SinkStreamHandler(instance) { plugin, sink in plugin.setEventsSink(sink) })

        let guardChannel = FlutterEventChannel(name: "pinvault_flutter/guard", binaryMessenger: registrar.messenger())
        guardChannel.setStreamHandler(SinkStreamHandler(instance) { plugin, sink in plugin.setGuardSink(sink) })
    }

    /// Registers the periodic update's `BGTaskScheduler` launch handler, for
    /// `schedulePeriodicUpdates`. Call it from `AppDelegate`'s
    /// `application(_:didFinishLaunchingWithOptions:)`, before it returns; the
    /// Info.plist must list `io.github.umutcansu.pinvault.refresh` under
    /// `BGTaskSchedulerPermittedIdentifiers` (else false, nothing registered).
    /// Without it the update only runs while the app is in the foreground.
    @discardableResult
    public static func registerBackgroundTask() -> Bool {
        PinVault.shared.registerBackgroundTask()
    }

    public func detachFromEngine(for registrar: FlutterPluginRegistrar) {
        let owner = ObjectIdentifier(self)
        let orphaned = Self.locked { () -> [PinVaultWebSocketConnection] in
            Self.attached.remove(self)
            eventsSink = nil
            guardSink = nil
            return Self.sockets.values.filter { $0.owner == owner }.map { $0.connection }
        }
        // Nobody can hear this engine's sockets any more (as on Android): closed,
        // not left open with the device's token and identity on them. Outside
        // the lock: a socket that ends takes itself off the list.
        orphaned.forEach { $0.cancel() }
    }

    // MARK: helpers

    private static func locked<T>(_ body: () -> T) -> T {
        lock.lock(); defer { lock.unlock() }
        return body()
    }

    private static var started: Bool {
        lock.lock(); defer { lock.unlock() }
        return startedInProcess
    }

    fileprivate func setEventsSink(_ sink: FlutterEventSink?) {
        Self.locked { eventsSink = sink }
    }

    fileprivate func setGuardSink(_ sink: FlutterEventSink?) {
        Self.locked { guardSink = sink }
    }

    /// Flutter takes channel messages (replies, events) only on the platform
    /// thread; off it they can be lost. Events always go through the main
    /// queue, so their order holds.
    static func onMain(_ body: @escaping () -> Void) {
        DispatchQueue.main.async(execute: body)
    }

    /// `result` answered on the platform thread, whichever thread finishes the call.
    static func mainResult(_ result: @escaping FlutterResult) -> FlutterResult {
        return { value in
            if Thread.isMainThread { result(value) } else { onMain { result(value) } }
        }
    }

    private func emitGuardRequest(_ requestId: String, _ operation: String) {
        let sink = Self.locked { guardSink }
        let request: [String: Any] = ["requestId": requestId, "operation": operation]
        Self.onMain { sink?(request) }
    }

    private static func emitConnectionEvent(_ event: PinVaultConnectionEvent) {
        let sinks = locked { attached.allObjects.compactMap { $0.eventsSink } }
        let mapped = ResultMapper(tokens: tokens).event(event)
        onMain { sinks.forEach { $0(mapped) } }
    }

    static func addSocket(_ id: String, _ connection: PinVaultWebSocketConnection, owner: SwiftPinVaultFlutterPlugin) {
        lock.lock(); defer { lock.unlock() }
        sockets[id] = (connection, ObjectIdentifier(owner))
    }

    static func removeSocket(_ id: String) {
        lock.lock(); defer { lock.unlock() }
        sockets.removeValue(forKey: id)
    }

    /// Runs a library call with the Dart guard's verdicts on `operations` asked
    /// beforehand, so the library's synchronous guard check holds no thread.
    private static func guarded<T>(_ operations: [GuardedOperation], _ body: () async throws -> T) async rethrows -> T {
        guard let g = locked({ dartGuard }) else { return try await body() }
        return try await g.withVerdicts(operations, body)
    }

    private func run(_ result: @escaping FlutterResult, _ body: @escaping () async throws -> Any?) {
        Task.detached {
            do {
                result(try await body() ?? NSNull())
            } catch let e as BridgeInputError {
                result(FlutterError(code: "E_INVALID_ARGUMENT", message: Self.tokens.redact(e.message) ?? "", details: nil))
            } catch {
                result(FlutterError(
                    code: "E_NATIVE",
                    message: Self.tokens.redact("\(error)") ?? "",
                    details: self.exceptionInfo(error)
                ))
            }
        }
    }

    private func exceptionInfo(_ error: any Error) -> [String: Any] {
        let mapped = mapper.exception(error) as? [String: Any] ?? [:]
        return ["exceptionName": mapped["name"] ?? "Error", "exceptionMessage": mapped["message"] ?? NSNull()]
    }

    /// A vault file key: the library's rule (it names the stored copy's file).
    private static func checkKey(_ key: String) throws {
        let allowed = key.utf8.allSatisfy { byte in
            (byte >= 0x30 && byte <= 0x39) || (byte >= 0x41 && byte <= 0x5A) || (byte >= 0x61 && byte <= 0x7A) ||
                byte == 0x2E || byte == 0x5F || byte == 0x2D
        }
        if key.isEmpty || key.utf8.count > 64 || !allowed || key.allSatisfy({ $0 == "." }) {
            throw BridgeInputError("key: must match [A-Za-z0-9._-]{1,64} and not be only dots")
        }
    }

    /// This target's DEBUG or the library's: the stricter of the two (review 2026-12-02).
    private static var releaseBuild: Bool {
        #if DEBUG
        return NativeSecurity.releaseBuild(bridgeRelease: false)
        #else
        return NativeSecurity.releaseBuild(bridgeRelease: true)
        #endif
    }

    /// The `label` argument of every enrollment method (``LabelPolicy``): a host identity's name
    /// is never a label, and a release build with a native file takes only a label one of its
    /// blocks uses. The file is read only when the release part needs it.
    private static func checkLabel(_ label: String?) throws {
        guard let label else { return }
        let release = releaseBuild
        var native: NativeSecurity?
        if release && LabelPolicy.problem(label, native: nil, release: false) == nil {
            if let cached = locked({ labelFile.loaded ? labelFile : nil }) {
                native = cached.native
            } else {
                native = try NativeSecurity.load()
                locked { labelFile = (true, native) }
            }
        }
        if let problem = LabelPolicy.problem(label, native: native, release: release) { throw BridgeInputError(problem) }
    }

    private static func checkToken(_ token: String?) throws {
        if let token, token.count > 4096 { throw BridgeInputError("token: longer than 4096 characters") }
    }

    private static func invalidArgument(_ result: @escaping FlutterResult, _ message: String) {
        result(FlutterError(code: "E_INVALID_ARGUMENT", message: message, details: nil))
    }

    // MARK: dispatch

    public func handle(_ call: FlutterMethodCall, result reply: @escaping FlutterResult) {
        let result = Self.mainResult(reply)

        switch call.method {
        case "start":
            guard let json = call.arguments as? String else {
                return Self.invalidArgument(result, "start: expected a JSON string")
            }
            handleStart(json, result: result)

        case "updateNow":
            run(result) { self.mapper.update(await PinVault.shared.updateNow()) }

        case "currentVersion":
            run(result) { PinVault.shared.currentVersion() }

        case "hostPinVersions":
            run(result) { PinVault.shared.hostPinVersions() }

        case "pinsForHost":
            guard let hostname = call.arguments as? String else {
                return Self.invalidArgument(result, "pinsForHost: expected a hostname string")
            }
            run(result) { ["pins": PinVault.shared.pinsForHost(hostname) ?? NSNull()] as [String: Any] }

        case "signingStatus":
            let configApiId = call.arguments as? String
            run(result) { PinVault.shared.signingStatus(configApiId: configApiId).map(self.mapper.signing) }

        case "isForceUpdate":
            run(result) { PinVault.shared.isForceUpdate() }

        case "reset":
            run(result) { PinVault.shared.reset(); return nil }

        case "schedulePeriodicUpdates":
            let intervalHours = Self.intValue(call.arguments)
            run(result) {
                guard Self.started else { return false }
                if let h = intervalHours, h < 1 || h > 24 * 30 {
                    throw BridgeInputError("intervalHours: must be between 1 and 720")
                }
                return PinVault.shared.schedulePeriodicUpdates(intervalHours: intervalHours.map { Int64($0) })
            }

        case "cancelPeriodicUpdates":
            run(result) { PinVault.shared.cancelPeriodicUpdates(); return nil }

        case "enableDebugLogging":
            run(result) {
                #if DEBUG
                PinVault.enableDebugLogging()
                return true
                #else
                return false
                #endif
            }

        case "fetch":
            guard let json = call.arguments as? String else {
                return Self.invalidArgument(result, "fetch: expected a JSON string")
            }
            handleFetch(json, result: result)

        case "deviceId":
            // The id the library sends, kept from the first read on this install — not
            // the vendor id as it is now, which changes under an enrolled certificate
            // when a test build is installed over another (2.20.0, GitHub #6).
            run(result) { await PinVault.shared.deviceId() }

        case "enrollForResult":
            let args = call.arguments as? [String: Any]
            guard let token = args?["token"] as? String else {
                return Self.invalidArgument(result, "enrollForResult: expected {token, label}")
            }
            let label = args?["label"] as? String
            run(result) {
                if token.isEmpty || token.count > 4096 { throw BridgeInputError("token: must be 1 to 4096 characters") }
                try Self.checkLabel(label)
                return await Self.tokens.withTransientSecret(token) {
                    self.mapper.enrollment(await Self.guarded([.enroll]) { await PinVault.shared.enrollForResult(token: token, label: label) })
                }
            }

        case "autoEnrollForResult":
            run(result) { self.mapper.enrollment(await Self.guarded([.enroll]) { await PinVault.shared.autoEnrollForResult() }) }

        case "checkPendingEnrollment":
            run(result) { self.mapper.enrollment(await Self.guarded([.enroll]) { await PinVault.shared.checkPendingEnrollment() }) }

        case "isEnrolled":
            let label = call.arguments as? String
            run(result) { try Self.checkLabel(label); return PinVault.shared.isEnrolled(label: label) }

        case "isEnrollmentPending":
            let label = call.arguments as? String
            run(result) { try Self.checkLabel(label); return PinVault.shared.isEnrollmentPending(label: label) }

        case "enrollmentVerificationCode":
            let label = call.arguments as? String
            run(result) { try Self.checkLabel(label); return PinVault.shared.enrollmentVerificationCode(label: label) }

        case "enrolledClientCN":
            let label = call.arguments as? String
            run(result) { try Self.checkLabel(label); return PinVault.shared.enrolledClientCN(label: label) }

        case "enrolledClientNotAfter":
            let label = call.arguments as? String
            run(result) { try Self.checkLabel(label); return PinVault.shared.enrolledClientNotAfter(label: label) }

        case "unenroll":
            let args = call.arguments as? [String: Any]
            let label = args?["label"] as? String
            let wipe = (args?["wipeVaultFiles"] as? Bool) ?? false
            run(result) { try Self.checkLabel(label); PinVault.shared.unenroll(label: label, wipeVaultFiles: wipe); return nil }

        case "identityKeySecurityLevel":
            let label = call.arguments as? String
            run(result) { try Self.checkLabel(label); return PinVault.shared.identityKeySecurityLevel(label: label)?.rawValue }

        case "setVaultToken":
            let args = call.arguments as? [String: Any]
            guard let key = args?["key"] as? String else {
                return Self.invalidArgument(result, "setVaultToken: expected {key, token}")
            }
            let token = args?["token"] as? String
            run(result) {
                try Self.checkKey(key)
                try Self.checkToken(token)
                Self.tokens.put(key, token)
                return nil
            }

        case "clearVaultTokens":
            run(result) { Self.tokens.clear() }

        case "fetchFile":
            let args = call.arguments as? [String: Any]
            guard let key = args?["key"] as? String else {
                return Self.invalidArgument(result, "fetchFile: expected {key, token}")
            }
            let token = args?["token"] as? String
            run(result) {
                try Self.checkKey(key)
                try Self.checkToken(token)
                if let token { Self.tokens.put(key, token) }
                return self.mapper.vaultFile(await Self.guarded([.fetchFile]) { await PinVault.shared.fetchFile(key) })
            }

        case "loadFile":
            let args = call.arguments as? [String: Any]
            guard let key = args?["key"] as? String else {
                return Self.invalidArgument(result, "loadFile: expected {key, encoding}")
            }
            let encoding = args?["encoding"] as? String ?? ResultMapper.utf8
            run(result) {
                try Self.checkKey(key)
                let enc = try ResultMapper.checkEncoding(encoding)
                return await Self.guarded([.loadFile]) { PinVault.shared.loadFile(key) }.map { ResultMapper.encode($0, enc) }
            }

        case "fileStatus":
            guard let key = call.arguments as? String else {
                return Self.invalidArgument(result, "fileStatus: expected a key string")
            }
            run(result) { try Self.checkKey(key); return PinVault.shared.fileStatus(key).rawValue }

        case "unlockFile":
            let args = call.arguments as? [String: Any]
            guard let key = args?["key"] as? String, let promptJSON = args?["prompt"] as? String else {
                return Self.invalidArgument(result, "unlockFile: expected {key, prompt}")
            }
            run(result) {
                try Self.checkKey(key)
                let (prompt, encoding) = try ConfigParser.unlockPrompt(promptJSON)
                // LAContext's Face ID / passcode prompt is the library's.
                return self.mapper.unlock(
                    await Self.guarded([.unlockFile]) { await PinVault.shared.unlockFile(key: key, prompt: prompt) },
                    encoding: encoding
                )
            }

        case "isFileLocked":
            guard let key = call.arguments as? String else {
                return Self.invalidArgument(result, "isFileLocked: expected a key string")
            }
            run(result) { try Self.checkKey(key); return PinVault.shared.isFileLocked(key) }

        case "hasFile":
            guard let key = call.arguments as? String else {
                return Self.invalidArgument(result, "hasFile: expected a key string")
            }
            run(result) { try Self.checkKey(key); return PinVault.shared.hasFile(key) }

        case "fileVersion":
            guard let key = call.arguments as? String else {
                return Self.invalidArgument(result, "fileVersion: expected a key string")
            }
            run(result) { try Self.checkKey(key); return PinVault.shared.fileVersion(key) }

        case "clearFile":
            guard let key = call.arguments as? String else {
                return Self.invalidArgument(result, "clearFile: expected a key string")
            }
            run(result) { try Self.checkKey(key); PinVault.shared.clearFile(key); return nil }

        case "syncAllFiles":
            run(result) { (await Self.guarded([.fetchFile]) { await PinVault.shared.syncAllFiles() }).mapValues(self.mapper.vaultFile) }

        case "attestNow":
            let configApiId = call.arguments as? String
            run(result) { self.mapper.attestation(await PinVault.shared.attestNow(configApiId: configApiId)) }

        case "fetchAttestationToken":
            let host = call.arguments as? String
            run(result) { self.mapper.attestationToken(await PinVault.shared.fetchAttestationToken(host: host)) }

        case "attestationStatus":
            let configApiId = call.arguments as? String
            run(result) { self.mapper.attestation(PinVault.shared.attestationStatus(configApiId: configApiId)) }

        case "answerGuard":
            let args = call.arguments as? [String: Any]
            guard let requestId = args?["requestId"] as? String, let allowed = args?["allowed"] as? Bool else {
                return Self.invalidArgument(result, "answerGuard: expected {requestId, allowed}")
            }
            let g = Self.locked { Self.dartGuard }
            g?.answer(requestId, allowed: allowed)
            result(nil)

        case "ws_connect":
            handleWebSocket(call.arguments, result: result)

        default:
            result(FlutterMethodNotImplemented)
        }
    }

    private static func intValue(_ v: Any?) -> Int? {
        if let n = v as? NSNumber { return n.intValue }
        if let i = v as? Int { return i }
        return nil
    }

    // MARK: start

    private func handleStart(_ json: String, result: @escaping FlutterResult) {
        Task.detached {
            await Self.startQueue.run {
                let parsed: ParsedConfig
                var newGuard: DartEnvironmentGuard?
                do {
                    // This target's DEBUG or the library's: the stricter of the two (review 2026-12-02).
                    #if DEBUG
                    let release = NativeSecurity.releaseBuild(bridgeRelease: false)
                    #else
                    let release = NativeSecurity.releaseBuild(bridgeRelease: true)
                    #endif
                    let firstStart = Self.locked { () -> Bool in
                        defer { Self.buildKindLogged = true }
                        return !Self.buildKindLogged
                    }
                    if firstStart {
                        NSLog("PinVault: Flutter plugin starts as a %@ build", release ? "release" : "debug")
                    }
                    // Judged by the library first (Core/NativeSecurity.swift); its source and SHA-256
                    // are logged so a build pipeline can pin the file the app shipped.
                    let native = try NativeSecurity.load()
                    // The relaxations of the file the app acknowledges natively (Info.plist
                    // PinVaultAcceptFileRelaxations), judged against the file in ConfigParser.parse.
                    let acknowledged = FileRelaxations.raw()
                    if let native { NSLog("PinVault: %@", native.startLogLine(acknowledged: acknowledged)) }
                    Self.locked { Self.labelFile = (true, native) }
                    parsed = try ConfigParser.parse(
                        json, tokens: Self.tokens,
                        guardFactory: { timeout in
                            // Asked in this engine (the one that called start), not the latest one.
                            let g = DartEnvironmentGuard(timeoutMs: timeout) { requestId, operation in
                                self.emitGuardRequest(requestId, operation)
                            }
                            newGuard = g
                            return g
                        },
                        listener: { event in
                            Self.emitConnectionEvent(event)
                        },
                        native: native,
                        release: release,
                        acceptedRelaxations: acknowledged,
                        noFileAllowed: NativeSecurity.noFileAllowed()
                    )
                } catch let e as BridgeInputError {
                    // The guard of the running config stays: a refused config changes nothing.
                    // Apps often swallow the rejected start: the relaxation refusal also goes to the log.
                    if BridgeText.hasPrefix(e.message, FileRelaxations.refusalPrefix) { NSLog("PinVault: %@", e.message) }
                    result(FlutterError(code: "E_INVALID_CONFIG", message: Self.tokens.redact(e.message) ?? "", details: nil))
                    return
                } catch {
                    let message = (error as? PinVaultError)?.message ?? "\(error)"
                    result(FlutterError(code: "E_INVALID_CONFIG", message: Self.tokens.redact(message) ?? "", details: nil))
                    return
                }
                // Debug build: what a release build would refuse about the file's relaxations, once per start.
                // The text names PinVault itself.
                if let warning = parsed.relaxationWarning { NSLog("%@", warning) }
                Self.locked { Self.dartGuard = newGuard }
                // A second start applies the new config: the library keeps the
                // first one otherwise (the samples restart the same way).
                if Self.started { PinVault.shared.reset() }
                // INIT, and ENROLL for a pending enrollment the start picks up.
                let initResult = await Self.guarded([.start, .enroll]) { await PinVault.shared.start(config: parsed.config) }
                Self.locked { Self.startedInProcess = true }
                // Says whether the anchors came from the native security file (README "Native security file").
                var answer = ResultMapper(tokens: Self.tokens).initResult(initResult)
                answer["nativeSecurityApplied"] = parsed.nativeSecurityApplied
                result(answer)
            }
        }
    }

    // MARK: pinned HTTP

    private func handleFetch(_ json: String, result: @escaping FlutterResult) {
        Task.detached {
            let request: FetchRequest
            do {
                request = try PinnedFetch.parse(json)
            } catch let e as BridgeInputError {
                result(FlutterError(code: "E_INVALID_ARGUMENT", message: Self.tokens.redact(e.message) ?? "", details: nil))
                return
            } catch {
                result(FlutterError(code: "E_INVALID_ARGUMENT", message: Self.tokens.redact("\(error)") ?? "", details: nil))
                return
            }
            guard Self.started else {
                result(FlutterError(code: "E_NOT_STARTED", message: "PinVault has not started: call start() first", details: nil))
                return
            }
            let session = request.settings.map { PinVault.shared.session(settings: $0) } ?? PinVault.shared.session()
            do {
                result(try await PinnedFetch.execute(session, request))
            } catch {
                let info = self.exceptionInfo(error)
                let name = info["exceptionName"] as? String ?? "Error"
                let message = info["exceptionMessage"] as? String ?? ""
                result(FlutterError(code: "E_FETCH", message: "\(name): \(message)", details: info))
            }
        }
    }

    // MARK: WebSocket

    private func handleWebSocket(_ arguments: Any?, result: @escaping FlutterResult) {
        let args = arguments as? [String: Any]
        guard let socketId = args?["socketId"] as? String, !socketId.isEmpty else {
            return Self.invalidArgument(result, "ws_connect: expected {socketId, url, headers}")
        }
        guard let urlString = args?["url"] as? String, let url = URL(string: urlString) else {
            return Self.invalidArgument(result, "ws_connect: url is not a valid URL")
        }
        // Fail closed: only wss://, only with a host.
        guard url.scheme?.lowercased() == "wss", url.host != nil else {
            return Self.invalidArgument(result, "ws_connect: only wss:// URLs are accepted")
        }
        var headers: [String: String] = [:]
        if let raw = args?["headers"] as? [String: Any] {
            for (name, value) in raw {
                guard let value = value as? String, Self.isHeaderName(name),
                      !value.contains("\r"), !value.contains("\n") else {
                    return Self.invalidArgument(result, "ws_connect: the URL or a header is not valid")
                }
                // The upgrade is an HTTP request on the pinned connection: what `fetch`
                // refuses from the caller (the attestation headers, Host, the connection
                // and framing headers) is refused here too, with the handshake's own
                // Sec-WebSocket-*.
                if let why = PinnedFetch.refusedSocketHeader(name) {
                    return Self.invalidArgument(result, "ws_connect: headers.\(name.prefix(40)): \(why)")
                }
                headers[name] = value
            }
        }
        // The subprotocols: the caller cannot set Sec-WebSocket-Protocol, the bridge
        // writes it from the checked list.
        let protocols: [String]
        do {
            if let raw = args?["protocols"], !(raw is NSNull), !(raw is [Any]) {
                throw BridgeInputError("protocols: must be a list")
            }
            protocols = try PinnedFetch.socketProtocols(args?["protocols"] as? [Any])
        } catch {
            return Self.invalidArgument(result, "ws_connect: \((error as? BridgeInputError)?.message ?? "protocols are not valid")")
        }
        // Like every other call: nothing is set up before start() (the socket
        // itself would fail later, inside its event stream, with channels registered).
        guard Self.started else {
            result(FlutterError(code: "E_NOT_STARTED", message: "PinVault has not started: call start() first", details: nil))
            return
        }

        let messenger = self.messenger
        let connection = PinVaultWebSocketConnection(socketId: socketId, url: url, headers: headers, protocols: protocols)
        Self.addSocket(socketId, connection, owner: self)

        let eventChannel = FlutterEventChannel(name: "pinvault_flutter/ws/\(socketId)/events", binaryMessenger: messenger)
        let methodChannel = FlutterMethodChannel(name: "pinvault_flutter/ws/\(socketId)/methods", binaryMessenger: messenger)
        methodChannel.setMethodCallHandler { call, reply in
            let result = SwiftPinVaultFlutterPlugin.mainResult(reply)
            switch call.method {
            case "send":
                let a = call.arguments as? [String: Any]
                connection.send(data: a?["data"], binary: (a?["binary"] as? Bool) ?? false, result: result)
            case "close":
                let a = call.arguments as? [String: Any]
                let code = SwiftPinVaultFlutterPlugin.intValue(a?["code"]) ?? 1000
                let reason = a?["reason"] as? String
                connection.close(code: code, reason: reason, result: result)
            default:
                result(FlutterMethodNotImplemented)
            }
        }
        // Dart cancels the event stream on every ending; the channels go with it.
        eventChannel.setStreamHandler(WebSocketStreamHandler(connection) {
            methodChannel.setMethodCallHandler(nil)
            eventChannel.setStreamHandler(nil)
        })

        result(nil)
    }

    /// An RFC 9110 token, as the Dart side checks it.
    private static func isHeaderName(_ name: String) -> Bool {
        let extra = Set("!#$%&'*+-.^_`|~".utf8)
        return !name.isEmpty && name.utf8.allSatisfy { b in
            (b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5A) || (b >= 0x61 && b <= 0x7A) || extra.contains(b)
        }
    }
}

/// Serialises `start` calls (a second start resets and starts again).
private actor StartQueue {
    private var tail: Task<Void, Never>?

    func run(_ body: @escaping @Sendable () async -> Void) async {
        let previous = tail
        let task = Task {
            await previous?.value
            await body()
        }
        tail = task
        await task.value
    }
}

// MARK: Event channel stream handlers

/// Hands one engine's end of an EventChannel to its plugin instance.
private final class SinkStreamHandler: NSObject, FlutterStreamHandler {
    private weak var plugin: SwiftPinVaultFlutterPlugin?
    private let set: (SwiftPinVaultFlutterPlugin, FlutterEventSink?) -> Void

    init(_ plugin: SwiftPinVaultFlutterPlugin, _ set: @escaping (SwiftPinVaultFlutterPlugin, FlutterEventSink?) -> Void) {
        self.plugin = plugin
        self.set = set
    }

    func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        if let plugin { set(plugin, events) }
        return nil
    }

    func onCancel(withArguments arguments: Any?) -> FlutterError? {
        if let plugin { set(plugin, nil) }
        return nil
    }
}

// MARK: WebSocket

/// One `wss://` connection over the library's pinned session
/// (`PinVault.shared.session().makeWebSocketTask(for:)`), so the TLS handshake
/// runs the library's server-trust AND client-certificate (mTLS) decision —
/// the same delegate that answers data tasks' challenges. Fail closed: before
/// `start` (or after a failed one) the library refuses the socket, and only
/// `wss://` is accepted by the caller. The shared session is never invalidated
/// here (other requests ride it); only this socket's task is cancelled.
final class PinVaultWebSocketConnection: NSObject {
    let socketId: String
    let url: URL
    let headers: [String: String]
    /// The subprotocols asked for, already checked (`PinnedFetch.socketProtocols`).
    let protocols: [String]

    private let lock = NSLock()
    private var task: URLSessionWebSocketTask?
    private var session: PinnedSession?
    private var events: FlutterEventSink?
    private var closed = false
    /// Frames sent before the task exists (it is made after the attestation
    /// token is had); sent in order once it does. While `draining`, new
    /// frames still queue behind them, so none overtakes a queued one.
    private var pending: [(URLSessionWebSocketTask.Message, FlutterResult)] = []
    private var draining = false

    init(socketId: String, url: URL, headers: [String: String], protocols: [String] = []) {
        self.socketId = socketId
        self.url = url
        self.headers = headers
        self.protocols = protocols
        super.init()
    }

    /// Starts the connection; `events` receives the frames. Called when the
    /// Dart side listens on `pinvault_flutter/ws/<socketId>/events`. The
    /// upgrade request carries the attestation token (and proof) of a token
    /// host, attesting first when none is held — as OkHttp's `newWebSocket`
    /// does on Android.
    func open(events: @escaping FlutterEventSink) {
        lock.lock(); self.events = events; lock.unlock()

        let url = self.url
        let headers = self.headers
        let protocols = self.protocols
        Task {
            do {
                let session = PinVault.shared.session()
                var request = URLRequest(url: url)
                for (name, value) in headers { request.addValue(value, forHTTPHeaderField: name) }
                // URLSession sends the request's header in the upgrade (what
                // `webSocketTask(with:protocols:)` does for a URL).
                if !protocols.isEmpty { request.setValue(protocols.joined(separator: ", "), forHTTPHeaderField: "Sec-WebSocket-Protocol") }
                let task = try await session.makeWebSocketTask(for: request)
                guard self.adopt(task, of: session) else {
                    task.cancel(with: .normalClosure, reason: nil)
                    return
                }
                task.resume()
                self.drain(task)
                receive()
            } catch {
                emit(["type": "error", "error": Self.describe(error)])
                finish()
            }
        }
    }

    /// Keeps `task`, with new frames still queued until ``drain(_:)`` has sent
    /// the earlier ones; false when the socket ended meanwhile (the caller
    /// cancels the task).
    private func adopt(_ task: URLSessionWebSocketTask, of session: PinnedSession) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return false }
        self.session = session
        self.task = task
        draining = true
        return true
    }

    /// Sends the queued frames in order, then lets `send` go straight to the task.
    private func drain(_ task: URLSessionWebSocketTask) {
        while true {
            lock.lock()
            let batch = pending
            pending = []
            if batch.isEmpty { draining = false }
            lock.unlock()
            if batch.isEmpty { return }
            for (message, result) in batch { Self.send(message, on: task, result: result) }
        }
    }

    private func receive() {
        lock.lock(); let t = task; lock.unlock()
        t?.receive { [weak self] result in
            guard let self else { return }
            switch result {
            case .success(let message):
                switch message {
                case .string(let text):
                    self.emit(["type": "message", "data": text])
                case .data(let data):
                    self.emit(["type": "message", "data": FlutterStandardTypedData(bytes: data)])
                @unknown default:
                    break
                }
                self.receive()
            case .failure(let error):
                // The library's session delegate takes no didClose callback, so
                // a clean close also arrives here.
                // A normal close leaves the task's closeCode set; an abnormal
                // failure leaves it `.invalid`.
                if let t, t.closeCode != .invalid {
                    self.emit(["type": "closed"])
                } else {
                    self.emit(["type": "error", "error": Self.describe(error)])
                }
                self.finish()
            }
        }
    }

    func send(data: Any?, binary: Bool, result: @escaping FlutterResult) {
        let message: URLSessionWebSocketTask.Message
        if binary || data is FlutterStandardTypedData {
            let bytes: Data
            if let typed = data as? FlutterStandardTypedData {
                bytes = typed.data
            } else if let text = data as? String {
                bytes = Data(text.utf8)
            } else {
                result(FlutterError(code: "E_INVALID_ARGUMENT", message: "send: data must be a string or binary", details: nil))
                return
            }
            message = .data(bytes)
        } else {
            guard let text = data as? String else {
                result(FlutterError(code: "E_INVALID_ARGUMENT", message: "send: data must be a string or binary", details: nil))
                return
            }
            message = .string(text)
        }
        lock.lock()
        if closed {
            lock.unlock()
            result(FlutterError(code: "E_NOT_STARTED", message: "socket is not open", details: nil))
            return
        }
        guard let t = task, !draining else {
            // Still being opened, or earlier frames still going out: queued behind them.
            pending.append((message, result))
            lock.unlock()
            return
        }
        lock.unlock()
        Self.send(message, on: t, result: result)
    }

    private static func send(_ message: URLSessionWebSocketTask.Message, on task: URLSessionWebSocketTask, result: @escaping FlutterResult) {
        task.send(message) { error in
            if let error {
                result(FlutterError(code: "E_FETCH", message: describe(error), details: nil))
            } else {
                result(nil)
            }
        }
    }

    func close(code: Int, reason: String?, result: @escaping FlutterResult) {
        lock.lock(); let t = task; lock.unlock()
        if let t {
            t.cancel(with: URLSessionWebSocketTask.CloseCode(rawValue: code) ?? .normalClosure, reason: reason.map { Data($0.utf8) })
        } else {
            finish()
        }
        result(nil)
    }

    func cancel() {
        lock.lock(); let t = task; lock.unlock()
        t?.cancel(with: .normalClosure, reason: nil)
        finish()
    }

    private func emit(_ map: [String: Any]) {
        lock.lock(); let sink = events; lock.unlock()
        SwiftPinVaultFlutterPlugin.onMain { sink?(map) }
    }

    private func finish() {
        lock.lock()
        guard !closed else { lock.unlock(); return }
        closed = true
        events = nil
        task = nil
        session = nil
        let unsent = pending
        pending = []
        lock.unlock()
        for (_, result) in unsent {
            result(FlutterError(code: "E_NOT_STARTED", message: "socket is not open", details: nil))
        }
        SwiftPinVaultFlutterPlugin.removeSocket(socketId)
    }

    static func describe(_ error: Error) -> String {
        let mapped = ResultMapper(tokens: SwiftPinVaultFlutterPlugin.tokens).exception(error) as? [String: Any] ?? [:]
        let name = mapped["name"] as? String ?? "Error"
        let message = mapped["message"] as? String ?? ""
        return "\(name): \(message)"
    }
}

private final class WebSocketStreamHandler: NSObject, FlutterStreamHandler {
    let connection: PinVaultWebSocketConnection
    private var dropChannels: (() -> Void)?

    /// `dropChannels` unregisters this socket's channels (it holds them until then).
    init(_ connection: PinVaultWebSocketConnection, dropChannels: @escaping () -> Void) {
        self.connection = connection
        self.dropChannels = dropChannels
    }

    func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        connection.open(events: events)
        return nil
    }

    func onCancel(withArguments arguments: Any?) -> FlutterError? {
        connection.cancel()
        let drop = dropChannels
        dropChannels = nil
        // After this reply is on its way.
        DispatchQueue.main.async { drop?() }
        return nil
    }
}
