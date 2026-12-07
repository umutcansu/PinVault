// The lines pinvault-ios/README.md and the file headers show, compiled with
// the host app so they stay correct. Never called.
import Alamofire
import PinVault
import PinVaultAlamofire
import PinVaultKingfisher

@MainActor
final class ReadmeSnippets {
    var session = PinVaultAlamofire.makeSession()
    var pinning: PinVaultKingfisher?

    func alamofire() async throws -> String {
        let session = PinVaultAlamofire.makeSession()
        let text = try await session.request("https://api.example.com/v1/me").serializingString().value
        _ = PinVaultAlamofire.makeSession(ports: ["api.example.com": 8443])
        return text
    }

    func kingfisher() {
        let pinning = PinVaultKingfisher()
        pinning.install()
        self.pinning = pinning
    }

    func rebuildOnUpdate() {
        let api = self
        PinVault.shared.setOnUpdateListener { result in
            if case .updated = result { api.session = PinVaultAlamofire.makeSession() }
        }
    }
}
