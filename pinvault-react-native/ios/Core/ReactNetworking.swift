// React Native's own https traffic (fetch, XMLHttpRequest, <Image>) through
// PinVault's pinned session — the engine behind RNPinVaultURLRequestHandler,
// the RCTURLRequestHandler that RCTNetworking prefers over its
// RCTHTTPRequestHandler for https. Foundation only, so it is tested on the Mac.
//
// The rules are the Android hook's:
// - before `start()` (and after a start that failed: the library's session
//   then refuses every request) every https request fails — fail closed;
// - pinning, `PinVault-Token`, pin-mismatch recovery: the library's session;
//   a redirect from https into plain http is not followed (the library's
//   sessions never follow one; the 3xx is the answer);
// - no cookies and no cache (the library's sessions are ephemeral, without a
//   cookie store or URL cache);
// - a release build (`#if DEBUG` off) refuses plain http and ws, every host,
//   before and after `start()` (`cleartextRefused`); a debug build leaves
//   them to RN (Metro, the dev tools). No switch other than the Info.plist
//   opt-out of the whole hook (`PinVaultPinReactNativeNetworking` = NO), as
//   Android's only way out is removing its networking provider;
// - the answer is bounded (`maxResponseBytes`, default 50 MiB): the library
//   stops reading past it.
//
// The library hands out whole answers (`PinnedSession.data(for:)`), so RN
// gets the response, then the body in chunks, then the completion — after the
// body has been read; progress events arrive at the end.
import Foundation

public enum ReactNetworking {
    public static let defaultMaxResponseBytes: Int64 = 50 * 1024 * 1024
    public static let maxResponseBytesLimit: Int64 = 256 * 1024 * 1024
    /// Body pieces handed to RN's delegate.
    public static let chunkSize = 64 * 1024
    public static let errorDomain = "PinVault"

    /// What a request needs: `send` = the pinned session's bounded `data(for:maxResponseBytes:)`,
    /// nil before `start()`.
    public typealias Send = @Sendable (URLRequest, Int64) async throws -> (Data, URLResponse)

    /// RN's `RCTURLRequestDelegate`, as blocks (Core does not link React).
    public struct Callbacks: @unchecked Sendable {
        public let didSendData: (Int64) -> Void
        public let didReceiveResponse: (URLResponse) -> Void
        public let didReceiveData: (Data) -> Void
        public let didComplete: ((any Error)?) -> Void

        public init(
            didSendData: @escaping (Int64) -> Void,
            didReceiveResponse: @escaping (URLResponse) -> Void,
            didReceiveData: @escaping (Data) -> Void,
            didComplete: @escaping ((any Error)?) -> Void
        ) {
            self.didSendData = didSendData
            self.didReceiveResponse = didReceiveResponse
            self.didReceiveData = didReceiveData
            self.didComplete = didComplete
        }
    }

    /// https always. Plain http only with [httpsOnly] (a release build): it is
    /// claimed so that it can be refused (``prepare``) instead of going to RN's
    /// own, unpinned handler. Without it (debug: Metro, the dev tools) plain
    /// http stays with RN's handler (ATS refuses it unless the app allows it).
    /// Other schemes (file, data, blob) are never claimed.
    public static func handles(_ request: URLRequest, httpsOnly: Bool = false) -> Bool {
        switch request.url?.scheme?.lowercased() {
        case "https": return true
        case "http": return httpsOnly
        default: return false
        }
    }

    /// The refusal of plain http / ws through React Native's networking in a
    /// release build — Android's rule (PinVaultNetworking.kt: no cleartext
    /// connection spec on any client its hooks touch, before and after
    /// `start()`, every host): nothing checks a pin on a request that goes
    /// out in the clear. OkHttp's wording.
    public static func cleartextRefused() -> NSError {
        error(
            "UnknownServiceException",
            "CLEARTEXT communication not enabled for client: a release build refuses plain http / ws through React Native's networking"
        )
    }

    /// RNPinVaultURLRequestHandler's `canHandleRequest:`. [enabled] = the
    /// Info.plist switch `PinVaultPinReactNativeNetworking` (NO: nothing is
    /// claimed, http and https stay with RN — Android's "remove the provider").
    public static func claims(_ request: URLRequest, enabled: Bool, httpsOnly: Bool) -> Bool {
        enabled && handles(request, httpsOnly: httpsOnly)
    }

    /// The error a WebSocket to [url] fails with before it connects
    /// (RNPinVaultWebSocketPinning.mm), nil when it may connect: with
    /// [httpsOnly] (a release build) every URL SocketRocket would open without
    /// TLS is refused (its SRURLRequiresSSL: only wss / https get TLS).
    /// [enabled] = the Info.plist switch, which also leaves the hook out.
    public static func webSocketRefusal(_ url: URL?, enabled: Bool, httpsOnly: Bool) -> NSError? {
        guard enabled, httpsOnly else { return nil }
        let scheme = url?.scheme?.lowercased()
        return scheme == "wss" || scheme == "https" ? nil : cleartextRefused()
    }

    /// The error a WebSocket fails with before it connects when its upgrade
    /// request sets one of ``callerRefusedHeaders``, nil when it sets none
    /// (RNPinVaultWebSocketPinning.mm; review 2026-12-17, F1). SocketRocket
    /// writes `Host` from the URL first and the request's own header fields
    /// after it, so a `Host` from JS was the one on the wire: the upgrade went,
    /// over the connection pinned for the URL's host and with that host's
    /// cookies and token, to whichever site the header named.
    public static func webSocketHeaderRefusal(_ request: URLRequest) -> NSError? {
        guard let problem = callerHeaderProblem(request) else { return nil }
        return error("IOException", "PinVault: a WebSocket may not set \(problem)")
    }

    /// The error RN hands to JS (`fetch` rejects with "Network request failed").
    public static func error(_ name: String, _ message: String) -> NSError {
        NSError(domain: errorDomain, code: 1, userInfo: [
            NSLocalizedDescriptionKey: "\(name): \(message)",
            "exceptionName": name,
        ])
    }

    /// ``prepare(_:send:maxResponseBytes:describe:callbacks:)`` + `resume()`.
    @discardableResult
    public static func start(
        _ request: URLRequest,
        send: Send?,
        maxResponseBytes: Int64,
        describe: @escaping @Sendable (any Error) -> (String, String),
        callbacks: Callbacks
    ) -> ReactNetworkingTask {
        let task = prepare(request, send: send, maxResponseBytes: maxResponseBytes, describe: describe, callbacks: callbacks)
        task.resume()
        return task
    }

    /// The request, not started yet: the task is the request token RN keeps,
    /// and nothing reaches the delegate before `resume()` (RN's rule: the
    /// token first, then the callbacks).
    /// - Parameter describe: an error → (exception name, message) for JS.
    /// The headers JS may not set on a request through React Native's
    /// networking — what `PinVault.fetch` refuses too (review 2026-12-12, F6;
    /// Kotlin `BridgeNetworking.CALLER_REFUSED_HEADERS`): a `Host` names another
    /// site on the pinned connection, `PinVault-Token` / `PinVault-Proof` are the
    /// library's own.
    public static let callerRefusedHeaders = ["Host", "PinVault-Token", "PinVault-Proof"]

    /// The first of ``callerRefusedHeaders`` `request` carries, or nil.
    static func refusedCallerHeader(_ request: URLRequest) -> String? {
        callerRefusedHeaders.first { request.value(forHTTPHeaderField: $0) != nil }
    }

    /// What is wrong with the headers JS set on `request`, as the end of the
    /// sentence "… may not set …", or nil.
    ///
    /// `URLRequest` takes any string as a header name, and CFNetwork (on an
    /// HTTP/1.1 connection) and SocketRocket both write it to the wire as it
    /// is: `"Host "` goes out as `Host : other`, and a name with a line break
    /// in it writes whole lines of its own — a second `Host:`, a framing
    /// header — past a check that only looks for the names it knows. So a name
    /// must be a header name (an RFC 9110 token, what `PinVault.fetch` asks
    /// for) and a value may not hold a line break, before the names are judged.
    ///
    /// The method is the same kind of text: `httpMethod` takes any string and
    /// it opens the request line, so `"GET /x HTTP/1.1\r\nHost: other\r\nX:"`
    /// wrote the request line and a `Host` of its own. It must be a token too.
    static func callerHeaderProblem(_ request: URLRequest) -> String? {
        if let method = request.httpMethod,
           method.isEmpty || !method.unicodeScalars.allSatisfy({ PinnedFetch.tokenChars.contains($0) }) {
            let shown = String(String.UnicodeScalarView(method.unicodeScalars.filter { PinnedFetch.tokenChars.contains($0) }).prefix(16))
            return "a method that is not an HTTP method ('\(shown)…'): it would write text of its own into the request"
        }
        for (name, value) in request.allHTTPHeaderFields ?? [:] {
            guard !name.isEmpty, name.unicodeScalars.allSatisfy({ PinnedFetch.tokenChars.contains($0) }) else {
                // Shown without what makes it dangerous: only the token characters of the name.
                let shown = String(String.UnicodeScalarView(name.unicodeScalars.filter { PinnedFetch.tokenChars.contains($0) }).prefix(40))
                return "a header whose name is not a header name ('\(shown)…'): it would write text of its own into the request"
            }
            // Every control character but a tab: a line break ends the header, the rest have no place in one.
            if value.unicodeScalars.contains(where: { ($0.value < 0x20 && $0 != "\t") || $0.value == 0x7F }) {
                return "the \(name) header with a line break or another control character in its value"
            }
        }
        guard let name = refusedCallerHeader(request) else { return nil }
        return "the \(name) header (the library sets it, or it would name another site on the pinned connection)"
    }

    public static func prepare(
        _ request: URLRequest,
        send: Send?,
        maxResponseBytes: Int64,
        describe: @escaping @Sendable (any Error) -> (String, String),
        callbacks: Callbacks
    ) -> ReactNetworkingTask {
        let task = ReactNetworkingTask(callbacks)
        let sent = Int64(request.httpBody?.count ?? 0)
        // Only https is sent: anything else that reached this handler was
        // claimed to be refused (``handles(_:httpsOnly:)``), before start or after.
        let https = request.url?.scheme?.lowercased() == "https"
        let headerProblem = callerHeaderProblem(request)
        task.body = {
            guard https else { throw ReactNetworking.cleartextRefused() }
            if let headerProblem {
                throw ReactNetworking.error("IOException",
                    "PinVault: a request through React Native's networking may not set \(headerProblem)")
            }
            guard let send else {
                throw ReactNetworking.error(
                    "IllegalStateException", "PinVault has not started: https requests are refused until start() returns"
                )
            }
            do {
                let (data, response) = try await send(request, maxResponseBytes)
                return (data, response, sent)
            } catch {
                let (name, message) = describe(error)
                throw ReactNetworking.error(name, message)
            }
        }
        return task
    }
}

/// One React Native request: its token, and its cancellation.
@objc(RNPinVaultReactNetworkingTask)
public final class ReactNetworkingTask: NSObject, @unchecked Sendable {
    private let callbacks: ReactNetworking.Callbacks
    private let lock = NSLock()
    private var work: _Concurrency.Task<Void, Never>?
    private var cancelled = false
    /// Set by `prepare`, run by `resume`.
    var body: (@Sendable () async throws -> (Data, URLResponse, Int64))?

    init(_ callbacks: ReactNetworking.Callbacks) {
        self.callbacks = callbacks
    }

    public var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    /// RN cancelled (`cancelRequest:`): the request stops, the delegate hears nothing more.
    @objc public func cancel() {
        lock.lock()
        cancelled = true
        let w = work
        lock.unlock()
        w?.cancel()
    }

    /// Sends the request (once).
    @objc public func resume() {
        lock.lock()
        let body = self.body
        self.body = nil
        lock.unlock()
        guard let body else { return }
        let callbacks = self.callbacks
        let w = _Concurrency.Task.detached { [self] in
            do {
                let (data, response, sent) = try await body()
                if isCancelled { return }
                if sent > 0 { callbacks.didSendData(sent) }
                callbacks.didReceiveResponse(response)
                var offset = 0
                while offset < data.count {
                    if isCancelled { return }
                    let end = min(offset + ReactNetworking.chunkSize, data.count)
                    callbacks.didReceiveData(data.subdata(in: offset..<end))
                    offset = end
                }
                callbacks.didComplete(nil)
            } catch {
                if isCancelled { return }
                callbacks.didComplete(error)
            }
        }
        lock.lock()
        work = w
        let alreadyCancelled = cancelled
        lock.unlock()
        if alreadyCancelled { w.cancel() }
    }
}
