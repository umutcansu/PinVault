// Alamofire and Kingfisher over PinVault, end to end against the repo's
// demo-server on an iOS simulator (README.md in this folder). The mock host the
// config pins for the Mac's LAN address answers, the other mock host's
// certificate is refused, and after the server gives the pinned host a new
// certificate (regenerate-cert, as an operator would) the next request
// recovers through the retrier. Skipped unless PINVAULT_HOST is set
// (xcodebuild: TEST_RUNNER_PINVAULT_HOST=<the Mac's LAN address>).

import Alamofire
import Foundation
import Kingfisher
import PinVault
import PinVaultAlamofire
import PinVaultKingfisher
import XCTest

private let env = ProcessInfo.processInfo.environment
private let host = env["PINVAULT_HOST"] ?? ""
private let pinnedPort = env["PINVAULT_PINNED_PORT"] ?? "8444"
private let unpinnedPort = env["PINVAULT_UNPINNED_PORT"] ?? "8443"
private let apiKey = env["PINVAULT_API_KEY"] ?? "admin-key-123"

/// The demo-server's TLS Config API (8091) and its recovery door's CA (8093).
private let configApiPins = ["ziA0hyMDbayVXZ0g8AkkJz+wmKPZYjMAwb+GdNg5HYM=", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]
private let recoveryPins = ["WnVy/WigjwYatqBdJv6lM32kkpxMxYXwzgdlyrvVrTU=", "TOZS0AAIaxwCKUEIKWb3X/4h0S27clD6Aijou32QiQo="]

private struct StartFailed: Error, CustomStringConvertible { let description: String }

private actor Started {
    static let shared = Started()
    private var done = false

    func ensure() async throws {
        if done { return }
        let config = try PinVaultConfig.Builder()
            .configApi("default", url: "https://\(host):8091/") { block in
                block.bootstrapPins([
                    HostPin(hostname: host, sha256: configApiPins),
                    HostPin(hostname: "\(host):8093", sha256: recoveryPins),
                ])
                block.configEndpoint("api/v1/certificate-config?signed=false")
                block.allowUnsigned()
            }
            .build()
        let result = await PinVault.shared.start(config: config)
        guard case .ready = result else { throw StartFailed(description: "start: \(result)") }
        done = true
    }
}

final class NetworkLibrariesTests: XCTestCase {
    override func setUp() async throws {
        guard !host.isEmpty else { throw XCTSkip("needs PINVAULT_HOST (the demo-server's address)") }
        try await Started.shared.ensure()
    }

    private func url(_ port: String, _ path: String = "/health") -> URL {
        URL(string: "https://\(host):\(port)\(path)")!
    }

    /// The pin the mock host says it serves (its /health answer).
    private func servedPin(_ health: String) -> String? {
        guard let data = health.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return json["serverCertPin"] as? String
    }

    /// The operator's "new certificate" button (management API).
    private func regenerateCertificate() async throws {
        var request = URLRequest(url: URL(string: "http://\(host):8090/api/v1/hosts/\(host)/regenerate-cert")!)
        request.httpMethod = "POST"
        request.setValue(apiKey, forHTTPHeaderField: "X-API-Key")
        request.setValue("default", forHTTPHeaderField: "X-Scope")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        let (body, response) = try await URLSession(configuration: .ephemeral).data(for: request)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        XCTAssertTrue((200..<300).contains(status), "regenerate-cert: \(status) \(String(decoding: body, as: UTF8.self))")
        try await Task.sleep(nanoseconds: 3_000_000_000) // the mock host restarts with the new certificate
    }

    func testAlamofireRightPinWrongPinAndPinChange() async throws {
        let session = PinVaultAlamofire.makeSession(configuration: .ephemeral)

        let first = try await session.request(url(pinnedPort)).validate().serializingString().value
        XCTAssertTrue(first.contains("\"status\":\"ok\""), first)

        let refused = await session.request(url(unpinnedPort)).serializingString().result
        guard case .failure(let error) = refused else { return XCTFail("a certificate the config does not pin was accepted") }
        XCTAssertTrue(error.isServerTrustEvaluationError, "\(error)")

        let before = PinVault.shared.pinsForHost(host)
        try await regenerateCertificate()
        let after = try await session.request(url(pinnedPort)).validate().serializingString().value
        XCTAssertNotEqual(PinVault.shared.pinsForHost(host), before, "the device took the new pins")
        XCTAssertNotEqual(servedPin(after), servedPin(first), "a new certificate answered")
    }

    func testKingfisherRightPinWrongPinAndPinChange() async throws {
        let pinning = PinVaultKingfisher()
        let downloader = ImageDownloader(name: "pinvault-test")
        downloader.sessionConfiguration = .ephemeral
        let manager = KingfisherManager(downloader: downloader, cache: ImageCache(name: "pinvault-test"))
        pinning.install(downloader: downloader, manager: manager)
        let body = BodyRecorder()
        let options: KingfisherOptionsInfo = [.forceRefresh, .cacheMemoryOnly, .processor(body)]

        // The mock host answers JSON, not an image: BodyRecorder turns any body
        // into a 1×1 image and keeps the text, which proves the bytes arrived.
        _ = try await manager.retrieveImage(with: url(pinnedPort, "/health?1"), options: options)
        let first = body.last
        XCTAssertTrue(first.contains("\"status\":\"ok\""), first)

        do {
            _ = try await manager.retrieveImage(with: url(unpinnedPort, "/health?2"), options: options)
            XCTFail("a certificate the config does not pin was accepted")
        } catch let error as KingfisherError {
            guard case .responseError = error else { return XCTFail("\(error)") }
        }

        let before = PinVault.shared.pinsForHost(host)
        try await regenerateCertificate()
        _ = try await manager.retrieveImage(with: url(pinnedPort, "/health?3"), options: options)
        XCTAssertNotEqual(PinVault.shared.pinsForHost(host), before, "the device took the new pins")
        XCTAssertNotEqual(servedPin(body.last), servedPin(first), "a new certificate answered")
    }
}

/// Records the downloaded bytes as text and answers with a 1×1 image.
private final class BodyRecorder: ImageProcessor, @unchecked Sendable {
    let identifier = "pinvault.body-recorder"
    private let lock = NSLock()
    private var text = ""
    var last: String { lock.withLock { text } }

    func process(item: ImageProcessItem, options: KingfisherParsedOptionsInfo) -> KFCrossPlatformImage? {
        if case .data(let data) = item { lock.withLock { text = String(decoding: data, as: UTF8.self) } }
        let renderer = UIGraphicsImageRenderer(size: CGSize(width: 1, height: 1))
        return renderer.image { _ in }
    }
}
