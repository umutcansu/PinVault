// Kingfisher over PinVault's trust decision. Copy this file and
// PinVaultRecoveryGate.swift into your app (it is the code the README shows);
// PinVault itself does not depend on Kingfisher.
//
//   // after `await PinVault.shared.start(config:)` returned `.ready`
//   let pinning = PinVaultKingfisher()            // keep it: a downloader holds it weakly
//   pinning.install()                             // KingfisherManager.shared (KFImage, kf.setImage)
//
// Each image download's TLS handshake is judged by
// `PinVault.shared.evaluateServerTrust` (pins, leaf validity, `requireCaTrust`,
// hostname; fail closed before `start`), with the real port of the request.
// A download refused at the handshake fetches the config once and is retried
// when it changed (a pin change on the server). The fetches are bounded by
// PinVaultRecoveryGate (6 per 5 minutes, 3 fruitless ones per host).
//
// Not covered: client certificates (mTLS image hosts fail), `PinVault-Token`,
// and a re-check of pooled connections — after a pin update set a new
// `sessionConfiguration` on the downloader (that rebuilds its URLSession).

import Foundation
import Kingfisher
import PinVault
#if canImport(PinVaultRecoveryGate)
import PinVaultRecoveryGate   // this repo's package; in your app the file is in your own module
#endif

public final class PinVaultKingfisher: AuthenticationChallengeResponsible, RetryStrategy, @unchecked Sendable {
    public init() {}

    /// Wires this object into `downloader` and `manager`'s default options. Call it once.
    public func install(
        downloader: ImageDownloader = KingfisherManager.shared.downloader,
        manager: KingfisherManager = KingfisherManager.shared
    ) {
        downloader.authenticationChallengeResponder = self
        manager.defaultOptions.append(.retryStrategy(self))
    }

    // MARK: AuthenticationChallengeResponsible

    public func downloader(
        _ downloader: ImageDownloader,
        didReceive challenge: URLAuthenticationChallenge
    ) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        judge(challenge)
    }

    public func downloader(
        _ downloader: ImageDownloader,
        task: URLSessionTask,
        didReceive challenge: URLAuthenticationChallenge
    ) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        judge(challenge)
    }

    private func judge(_ challenge: URLAuthenticationChallenge) -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        let space = challenge.protectionSpace
        guard space.authenticationMethod == NSURLAuthenticationMethodServerTrust, let trust = space.serverTrust else {
            return (.performDefaultHandling, nil)
        }
        do {
            try PinVault.shared.evaluateServerTrust(trust, host: space.host, port: space.port)
            return (.useCredential, URLCredential(trust: trust))
        } catch {
            PinVaultRecoveryGate.shared.noteRefusal(host: space.host)
            return (.cancelAuthenticationChallenge, nil)
        }
    }

    // MARK: RetryStrategy

    public func retry(context: RetryContext, retryHandler: @escaping @Sendable (RetryDecision) -> Void) {
        // Only a download whose handshake this object refused is worth a config fetch:
        // the gate answers false for a host without a noted refusal.
        guard context.retriedCount == 0, let host = context.source.url?.host else { return retryHandler(.stop) }
        Task {
            retryHandler(await PinVaultRecoveryGate.shared.recover(host: host) ? .retry(userInfo: nil) : .stop)
        }
    }
}
