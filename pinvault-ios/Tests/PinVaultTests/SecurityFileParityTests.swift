import Foundation
import XCTest
@testable import PinVault

/// Starting from the app's security file, from ONE file:
/// `Fixtures/parity/security-file.json`. The Android library
/// (`config/SecurityFile.kt`) reads the same file; the React Native / Flutter
/// bridges read the same security file format. A file one platform accepts and
/// the other refuses, or reads into another config, is a fleet split in two.
final class SecurityFileParityTests: XCTestCase {

    private func fixture() throws -> [String: Any] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "security-file", withExtension: "json", subdirectory: "Fixtures/parity"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }

    /// `fileText` exactly as the fixture writes it. JSONSerialization hands
    /// strings over as NSString, whose bridging drops a leading U+FEFF (the
    /// "two byte-order marks" case would arrive with one); JSONDecoder keeps it.
    private struct RawTexts: Decodable {
        struct Case: Decodable { let name: String; let fileText: String? }
        let cases: [Case]
    }

    private func rawTexts() throws -> [String: String] {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "security-file", withExtension: "json", subdirectory: "Fixtures/parity"))
        let decoded = try JSONDecoder().decode(RawTexts.self, from: Data(contentsOf: url))
        return Dictionary(decoded.cases.compactMap { c in c.fileText.map { (c.name, $0) } }, uniquingKeysWith: { a, _ in a })
    }

    private func text(of testCase: [String: Any], raw: [String: String]) throws -> String {
        if let name = testCase["name"] as? String, let text = raw[name] { return text }
        let file = try XCTUnwrap(testCase["file"])
        return String(decoding: try JSONSerialization.data(withJSONObject: file), as: UTF8.self)
    }

    private func options(of testCase: [String: Any]) -> SecurityFileOptions {
        let given = testCase["options"] as? [String: Any]
        return SecurityFileOptions(
            includeOptional: given?["includeOptional"] as? [String] ?? [],
            acceptFileRelaxationsInRelease: given?["acceptFileRelaxationsInRelease"] as? [String] ?? []
        )
    }

    func testEveryCaseIsAcceptedOrRefusedAndReadAsTheFixtureSays() throws {
        let cases = try XCTUnwrap(fixture()["cases"] as? [[String: Any]])
        XCTAssertGreaterThanOrEqual(cases.count, 95)
        let raw = try rawTexts()
        var mismatches: [String] = []
        for c in cases {
            let name = c["name"] as? String ?? "?"
            let expect = try XCTUnwrap(c["expect"] as? [String: Any], name)
            let accepted = try XCTUnwrap(expect["accepted"] as? Bool, name)
            let result = Result { try PinVaultConfig.fromSecurityFileText(try text(of: c, raw: raw), source: "fixture", options: options(of: c)) }
            switch (result, accepted) {
            case (.success(let config), true):
                mismatches += compare(name, expect, Self.summary(config))
                // The release rule, with the build kind the case names (debug without `release`).
                let refusal = PinVault.releaseRefusal(config, releaseBuild: c["release"] as? Bool == true)
                if let refused = expect["releaseRefused"] as? Bool, refused != (refusal != nil) {
                    mismatches.append("\(name): release refused = \(refusal != nil) (\(refusal?.message ?? "-")), expected \(refused)")
                }
                if let part = expect["releaseErrorContains"] as? String, refusal?.message.contains(part) != true {
                    mismatches.append("\(name): release refusal \"\(refusal?.message ?? "none")\" does not contain \"\(part)\"")
                }
            case (.failure(let error), false):
                if let part = expect["errorContains"] as? String, !"\(error)".contains(part) {
                    mismatches.append("\(name): error \"\(error)\" does not contain \"\(part)\"")
                }
                if !(error is SecurityFileError) { mismatches.append("\(name): \(type(of: error)) is not a SecurityFileError") }
            case (.success, false):
                mismatches.append("\(name): accepted, the fixture refuses it")
            case (.failure(let error), true):
                mismatches.append("\(name): refused (\(error)), the fixture accepts it")
            }
        }
        XCTAssertTrue(mismatches.isEmpty, "differs from security-file.json:\n" + mismatches.joined(separator: "\n"))
    }

    /// A file using every key the fixture lists parses, and lists exactly those keys.
    func testAFileWithEveryAcceptedKeyParses() throws {
        let keys = try XCTUnwrap(fixture()["keys"] as? [String: Any])
        let pins = ["6js491FVyjNMXgvTpgowb2wKqkcpeypJ9ZG3yenXSto=", "DYlpWroRQVTPdfRJ/IED+iWC/BjHVRH3xU2QaYdaW+Q="]
        let signing = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE04VXLFV69g8w89xqPOaHxxsyaVspZIAfSL8WRNMYy0wAvVkQmrZJvLHdx3O89Y8jdHNnn92lGy5QtW1//HXZVA=="
        let recovery = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEw2xgv/fuD/z7DabXjJZOylNaWQKA/LDBbWzQUbeH1XJT7bLHvle8RJdrWYr2fD4XJph2QWzlsRJgP5t36ZZvbg=="
        let block: [String: Any] = [
            "id": "default-tls", "url": "https://config.example.com:8091/",
            "bootstrapPins": [["hostname": "config.example.com", "sha256": pins]],
            "signaturePublicKeys": [signing], "requiredSignatures": 1,
            "recoveryPublicKeys": [recovery], "requiredRecoverySignatures": 1,
            "serverScope": "default-tls", "clientCaPins": [pins[0]],
            "attestation": true, "tokenHosts": ["api.example.com"], "proofOfPossession": true,
            "clientCertHosts": ["api.example.com:443"],
            "enrollmentUrl": "https://config.example.com:8091/", "renewalUrl": "https://config.example.com:8093/",
            "healthEndpoint": "health", "configEndpoint": "pinning/v2/config", "enrollmentEndpoint": "pinning/v2/enroll",
            "clientCertEndpoint": "pinning/v2/certs", "vaultReportEndpoint": "pinning/v2/vault-report", "clientCertLabel": "acme",
            "maxClientCertLifetimeDays": 90, "wantPinsFor": ["api.example.com"],
            "optional": false, "allowUnsigned": false, "allowUnpinnedConfigApi": false, "allowServerGeneratedKey": true,
        ]
        let require: [String: Any] = [
            "requireUnlockedDevice": true, "requireUnlockedDeviceAllowFallback": true, "requireHardwareBackedKeys": true,
            "requirePinnedReactNativeNetworking": true, "allowUnpinnedReactNativeNetworking": false,
            "managedTrustRoots": true, "wipeVaultFilesOnRevocation": true, "requireCaTrust": ["api.example.com"],
            "expectedSignerSha256": [String(repeating: "ab", count: 32)],
            "expectedBundleIds": ["com.example.app"], "expectedTeamIds": ["ABCDE12345"],
            "expiredConfigGraceSeconds": 60, "vaultFileMaxOfflineAgeSeconds": 604800, "userAuthStrength": "BIOMETRIC_CURRENT_SET",
        ]
        let vaultFile: [String: Any] = [
            "key": "statement", "signaturePublicKey": signing, "encryption": "USER_AUTH", "userAuth": "REQUIRED",
            "maxOfflineAgeSeconds": 86400, "wipeWhenStale": true, "configApi": "default-tls",
            "endpoint": "api/v1/vault/statement", "accessPolicy": "TOKEN",
        ]
        let file: [String: Any] = [
            "configApis": [block],
            "require": require,
            "vaultFiles": [vaultFile],
            "ios": ["resolve": ["config.example.com": "10.0.0.12"]],
        ]
        // staticPins may not stand next to configApis: a second file carries them.
        let offline: [String: Any] = ["staticPins": ["version": 1, "pins": [["hostname": "api.example.com", "sha256": pins]]]]
        let rootKeys = Set(file.keys).union(offline.keys)
        XCTAssertEqual(rootKeys, Set(try XCTUnwrap(keys["root"] as? [String])), "the test's root misses a key")
        for (section, object) in [("configApis[]", block), ("require", require), ("vaultFiles[]", vaultFile),
                                  ("ios", file["ios"] as? [String: Any] ?? [:])] {
            XCTAssertEqual(Set(object.keys), Set(try XCTUnwrap(keys[section] as? [String], section)), "the test's \(section) misses a key")
        }

        let text = String(decoding: try JSONSerialization.data(withJSONObject: file), as: UTF8.self)
        let config = try PinVaultConfig.fromSecurityFileText(text, source: "every key")
        let api = try XCTUnwrap(config.defaultConfigApi)
        XCTAssertEqual(api.recoveryPublicKeys, [recovery])
        XCTAssertTrue(api.attestationEnabled)
        XCTAssertTrue(api.tokenProof)
        XCTAssertTrue(api.allowServerGeneratedKey)
        XCTAssertEqual(api.healthEndpoint, "health")
        XCTAssertEqual(api.configEndpoint, "pinning/v2/config")
        XCTAssertEqual(api.enrollmentEndpoint, "pinning/v2/enroll")
        XCTAssertEqual(api.clientCertEndpoint, "pinning/v2/certs")
        XCTAssertEqual(api.vaultReportEndpoint, "pinning/v2/vault-report")
        XCTAssertEqual(api.clientCertLabel, "acme")
        XCTAssertTrue(config.requireUnlockedDevice)
        XCTAssertTrue(config.requireUnlockedDeviceFallback)
        XCTAssertEqual(config.userAuthStrength, .biometricCurrentSet)
        XCTAssertEqual(config.expectedBundleIds, ["com.example.app"])
        XCTAssertEqual(config.expectedTeamIds, ["ABCDE12345"])
        XCTAssertEqual(config.resolvedHosts, ["config.example.com": "10.0.0.12"])
        XCTAssertEqual(config.expiredConfigGraceMs, 60_000)
        XCTAssertTrue(config.expectedSignerSha256.isEmpty, "Android's key is read for the shape only")
        let vault = try XCTUnwrap(config.vaultFiles["statement"])
        XCTAssertEqual(vault.encryption, .userAuth)
        XCTAssertEqual(vault.userAuth, .required)
        XCTAssertEqual(vault.maxOfflineAgeMs, 86_400_000)
        XCTAssertTrue(vault.wipeWhenStale)
        XCTAssertEqual(vault.accessPolicy, .token)
        let offlineText = String(decoding: try JSONSerialization.data(withJSONObject: offline), as: UTF8.self)
        let offlineConfig = try PinVaultConfig.fromSecurityFileText(offlineText, source: "static pins")
        XCTAssertEqual(offlineConfig.staticPins?.pins.map(\.hostname), ["api.example.com"])
    }

    // MARK: Summary

    /// The fixture's view of a built config (see its `_about`).
    static func summary(_ config: PinVaultConfig) -> [String: Any] {
        let blocks: [[String: Any]] = config.orderedConfigApis.map { b in
            [
                "id": b.id,
                "url": b.configUrl,
                "bootstrapHosts": b.bootstrapPins.map(\.hostname).sorted(),
                "signatureKeys": b.effectiveSignatureKeys().count,
                "requiredSignatures": b.requiredSignatures,
                "recoveryKeys": b.recoveryPublicKeys.count,
                "serverScope": b.serverScope ?? NSNull(),
                "attestation": b.attestationEnabled,
                "allowUnsigned": b.allowUnsigned,
                "allowUnpinnedConfigApi": b.allowUnpinnedConfigApi,
                "clientCaPins": b.clientCaPins.count,
                "enrollmentUrl": b.enrollmentUrl ?? NSNull(),
                "renewalUrl": b.renewalUrl ?? NSNull(),
                "tokenHosts": b.tokenHosts,
                // The builder keeps `https://host:port/`; the file (and Android) say `host:port`.
                "clientCertHosts": b.clientCertHosts.map(hostPort),
                "maxClientCertLifetimeDays": b.maxClientCertLifetimeDays,
                "wantPinsFor": b.wantPinsFor,
                "configEndpoint": b.configEndpoint,
                "enrollmentEndpoint": b.enrollmentEndpoint,
                "clientCertEndpoint": b.clientCertEndpoint,
                "vaultReportEndpoint": b.vaultReportEndpoint,
                "clientCertLabel": b.clientCertLabel,
            ]
        }
        return [
            "blocks": blocks,
            "staticPinHosts": (config.staticPins?.pins.map(\.hostname) ?? []).sorted(),
            "vaultFiles": config.vaultFileKeys,
            "require": [
                "managedTrustRoots": config.managedTrustRoots,
                "requireCaTrust": config.caTrustHosts,
                "wipeVaultFilesOnRevocation": config.wipeVaultFilesOnRevocation,
                "expiredConfigGraceMs": config.expiredConfigGraceMs,
                "vaultFileMaxOfflineAgeMs": config.vaultFileMaxOfflineAgeMs,
                "requireUnlockedDevice": config.requireUnlockedDevice,
                "requireHardwareBackedKeys": config.requireHardwareBackedKeys,
                "userAuthStrength": config.userAuthStrength.rawValue,
                "expectedBundleIds": config.expectedBundleIds,
                "expectedTeamIds": config.expectedTeamIds,
            ] as [String: Any],
        ]
    }

    private static func hostPort(_ url: String) -> String {
        var s = url
        if s.hasPrefix("https://") { s.removeFirst("https://".count) }
        if s.hasSuffix("/") { s.removeLast() }
        return s
    }

    /// Keys a platform has no counterpart for (the fixture's `_about`).
    private static let notOnIOS: Set<String> = ["expectedSignerSha256"]

    private func compare(_ name: String, _ expect: [String: Any], _ actual: [String: Any]) -> [String] {
        var out: [String] = []
        for (key, expected) in expect where !["accepted", "releaseRefused", "releaseErrorContains"].contains(key) {
            switch key {
            case "blocks":
                let want = expected as? [[String: Any]] ?? []
                let got = actual["blocks"] as? [[String: Any]] ?? []
                if want.count != got.count {
                    out.append("\(name): \(got.count) blocks started (\(got.map { $0["id"] ?? "" })), expected \(want.count)")
                    continue
                }
                for (i, (w, g)) in zip(want, got).enumerated() {
                    for (k, v) in w where !same(v, g[k]) { out.append("\(name): blocks[\(i)].\(k) = \(json(g[k])), expected \(json(v))") }
                }
            case "require":
                let got = actual["require"] as? [String: Any] ?? [:]
                for (k, v) in expected as? [String: Any] ?? [:] where !Self.notOnIOS.contains(k) {
                    guard let g = got[k] else { out.append("\(name): require.\(k) has no iOS counterpart in the test"); continue }
                    if !same(v, g) { out.append("\(name): require.\(k) = \(json(g)), expected \(json(v))") }
                }
            default:
                if !same(expected, actual[key]) { out.append("\(name): \(key) = \(json(actual[key])), expected \(json(expected))") }
            }
        }
        return out
    }

    private func json(_ value: Any?) -> String {
        guard let data = try? JSONSerialization.data(withJSONObject: [value ?? NSNull()], options: [.sortedKeys, .fragmentsAllowed]) else {
            return "\(String(describing: value))"
        }
        return String(decoding: data, as: UTF8.self)
    }

    private func same(_ a: Any?, _ b: Any?) -> Bool { json(a) == json(b) }
}
