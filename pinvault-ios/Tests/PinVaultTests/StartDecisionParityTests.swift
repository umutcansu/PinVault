import Foundation
import XCTest
@testable import PinVault

/// What a start decides for each stored state and server answer, from ONE file:
/// `Fixtures/parity/start-offline.json`. The Android library
/// (`ssl/StartDecisionParityTest`) reads the same file. The two platforms once
/// differed here (a refused config stayed in the iOS sessions; a rollback mark
/// was never cleared on iOS): a start that is Ready on one and Failed on the
/// other, or that leaves a config pinning on one only, fails this test.
final class StartDecisionParityTests: XCTestCase {

    private func config(_ raw: [String: Any]) throws -> CertificateConfig {
        let version = try XCTUnwrap(raw["version"] as? Int)
        let pins = try XCTUnwrap(raw["pins"] as? [String]).map { String(repeating: $0, count: 43) + "=" }
        return CertificateConfig(
            version: version,
            pins: [HostPin(hostname: "api.test", sha256: pins, version: version)],
            forceUpdate: try XCTUnwrap(raw["forceUpdate"] as? Bool),
            issuedAt: try XCTUnwrap((raw["issuedAt"] as? NSNumber)?.int64Value),
            expiresAt: try XCTUnwrap((raw["expiresAt"] as? NSNumber)?.int64Value)
        )
    }

    func testEveryStartDecisionIsTheSharedOne() async throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "start-offline", withExtension: "json", subdirectory: "Fixtures/parity"))
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let now = try XCTUnwrap((json["now"] as? NSNumber)?.int64Value)
        let rawConfigs = try XCTUnwrap(json["configs"] as? [String: [String: Any]])
        var configs: [String: CertificateConfig] = [:]
        for (name, raw) in rawConfigs { configs[name] = try config(raw) }
        let cases = try XCTUnwrap(json["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 16)

        var mismatches: [String] = []
        for c in cases {
            let storedName = c["stored"] as? String
            let server = try XCTUnwrap(c["server"] as? String)
            let expect = try XCTUnwrap(c["expect"] as? [String: Any])

            let store = CertificateConfigStore(prefs: InMemoryPreferences())
            store.clock = { now }
            let provider = HttpClientProvider(sslManager: DynamicSSLManager())
            let api = FakeConfigApi()
            if let storedName { try store.save(try XCTUnwrap(configs[storedName])) }
            switch server {
            case "down": api.fails("offline")
            case "stored": api.returns(try XCTUnwrap(configs[storedName ?? "current"]))
            case "newer": api.returns(try XCTUnwrap(configs["newer"]))
            case "newerUnhealthy":
                api.returns(try XCTUnwrap(configs["newer"]))
                api.healthy = { false }
            default: return XCTFail("unknown server answer \(server)")
            }
            let updater = SSLCertificateUpdater(
                configApi: api, configStore: store, httpClientProvider: provider, maxRetryCount: 1, clock: { now }, sleep: { _ in }
            )

            let result = try await updater.initializeAndUpdate()
            var actual: [String: Any] = [:]
            switch result {
            case .ready(let version):
                actual["result"] = "ready"
                actual["version"] = version
            case .failed(_, let exception):
                actual["result"] = "failed"
                let name = (exception as? PinVaultError)?.exceptionName ?? "\(String(describing: exception))"
                let bare = name.hasSuffix("Exception") ? String(name.dropLast("Exception".count)) : name
                actual["error"] = bare.prefix(1).lowercased() + bare.dropFirst()
            }
            let loaded = provider.currentConfig?.version

            let label = "stored=\(storedName ?? "none") server=\(server)"
            if actual["result"] as? String != expect["result"] as? String
                || actual["version"] as? Int != expect["version"] as? Int
                || actual["error"] as? String != expect["error"] as? String
                || loaded != expect["loadedVersion"] as? Int {
                mismatches.append("\(label): expected \(expect), got \(actual) loadedVersion=\(loaded.map(String.init) ?? "null")")
            }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from start-offline.json:\n" + mismatches.joined(separator: "\n"))
    }
}
