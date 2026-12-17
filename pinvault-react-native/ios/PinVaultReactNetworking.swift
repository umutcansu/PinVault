// The Swift side of RNPinVaultURLRequestHandler.mm: React Native's https
// requests (fetch, XMLHttpRequest, <Image>) through PinVault's pinned session.
// The rules live in Core/ReactNetworking.swift.
import Foundation
import Security
import PinVault

@objc(RNPinVaultReactNetworking)
public final class PinVaultReactNetworking: NSObject {

    /// Info.plist `PinVaultPinReactNativeNetworking` = NO hands https back to
    /// React Native's own (unpinned) handler — a native opt-out, which a JS
    /// bundle cannot flip. Default: on. Read from the unlocalized Info.plist
    /// (`infoDictionary`), never through an `InfoPlist.strings` value.
    @objc public static let enabled: Bool =
        (Bundle.main.infoDictionary?["PinVaultPinReactNativeNetworking"] as? Bool) ?? true

    /// A release build of the app: no plain http / ws through React Native's
    /// networking (Core/ReactNetworking.swift, Android's rule). The same
    /// decision as `PinVaultBridge.start`: this target compiled without `DEBUG`
    /// OR the PinVault library says it is a release build — the stricter of the
    /// two, so the bridge and the library never disagree (review 2026-12-02).
    @objc public static var releaseBuild: Bool {
        #if DEBUG
        let bridgeRelease = false
        #else
        let bridgeRelease = true
        #endif
        return NativeSecurity.releaseBuild(bridgeRelease: bridgeRelease)
    }

    /// https; in a release build also plain http, which ``prepare`` fails.
    @objc public static func canHandle(_ request: URLRequest) -> Bool {
        ReactNetworking.claims(request, enabled: enabled, httpsOnly: releaseBuild)
    }

    /// RNPinVaultWebSocketPinning.mm: the error a WebSocket to [url] fails with
    /// before it connects, nil when it may connect (wss / https, a debug
    /// build, or the Info.plist opt-out — which also leaves the hook out).
    @objc public static func webSocketRefusal(_ url: URL?) -> NSError? {
        ReactNetworking.webSocketRefusal(url, enabled: enabled, httpsOnly: releaseBuild)
    }

    /// RNPinVaultWebSocketPinning.mm: the error a TLS WebSocket fails with before
    /// it connects when JS set `Host`, `PinVault-Token` or `PinVault-Proof` on
    /// it — what the https handler refuses on `fetch` — nil otherwise.
    @objc public static func webSocketHeaderRefusal(_ request: URLRequest) -> NSError? {
        ReactNetworking.webSocketHeaderRefusal(request)
    }

    /// The server-trust check of a `wss` WebSocket (RNPinVaultWebSocketPinning.mm):
    /// the decision of every PinVault session for the host and port the socket
    /// was opened for. Fail-closed: before `start`, after a failed one, or
    /// while a restart resets the library, every handshake is refused.
    @objc public static func acceptsWebSocketTrust(_ trust: SecTrust, host: String, port: Int) -> Bool {
        do {
            try PinVault.shared.evaluateServerTrust(trust, host: host, port: port)
            return true
        } catch {
            let (name, message) = PinVaultBridge.describe(error)
            NSLog("PinVault: WebSocket to %@:%ld refused (%@: %@)", host, port, name, message)
            return false
        }
    }

    /// The attestation headers (`PinVault-Token`, `PinVault-Proof`) a `wss`
    /// WebSocket's upgrade request carries (RNPinVaultWebSocketPinning.mm), as
    /// OkHttp's `newWebSocket` adds them on Android: the held token only —
    /// without one the socket goes without and an attestation starts.
    @objc public static func webSocketUpgradeHeaders(_ url: URL) -> [String: String] {
        guard PinVaultBridge.isStarted else { return [:] }
        return PinVault.shared.webSocketUpgradeHeaders(for: url)
    }

    /// The request token for RN; nothing reaches the blocks before `resume()`.
    @objc public static func prepare(
        _ request: URLRequest,
        didSendData: @escaping (Int64) -> Void,
        didReceiveResponse: @escaping (URLResponse) -> Void,
        didReceiveData: @escaping (Data) -> Void,
        didComplete: @escaping (NSError?) -> Void
    ) -> ReactNetworkingTask {
        var send: ReactNetworking.Send?
        if PinVaultBridge.isStarted {
            send = { (request: URLRequest, limit: Int64) async throws -> (Data, URLResponse) in
                try await PinVault.shared.session().data(for: request, maxResponseBytes: limit)
            }
        }
        return ReactNetworking.prepare(
            request,
            send: send,
            maxResponseBytes: PinVaultBridge.reactNativeMaxResponseBytes,
            describe: PinVaultBridge.describe,
            callbacks: ReactNetworking.Callbacks(
                didSendData: didSendData,
                didReceiveResponse: didReceiveResponse,
                didReceiveData: didReceiveData,
                didComplete: { didComplete($0.map { $0 as NSError }) }
            )
        )
    }
}
