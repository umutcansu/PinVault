import Foundation
import XCTest

/// Every place the library names a public-key algorithm, a key type or a key
/// size is on one list: `Fixtures/crypto-inventory.txt`. A line that appears,
/// disappears or changes fails this test, so a new key type or signature
/// algorithm cannot arrive without `CRYPTO_INVENTORY.md` (repository root)
/// being looked at. The Android library and the server have the same test over
/// their own sources.
///
/// After a deliberate change: update `CRYPTO_INVENTORY.md` when an algorithm,
/// key type or size changed, then rewrite the list with
/// `UPDATE_CRYPTO_INVENTORY=1 swift test --filter CryptoInventoryTests`.
final class CryptoInventoryTests: XCTestCase {

    private static let patterns: [NSRegularExpression] = [
        #"\.(?:ecdsaSignature|rsaSignature|rsaEncryption|eciesEncryption|ecdhKeyExchange)[A-Za-z0-9]+"#,
        #"\bkSecAttrKeyType[A-Za-z]+"#,
        #"\bkSecAttrKeySizeInBits\b"#,
        #"\bkSecAttrTokenIDSecureEnclave\b"#,
        #"\b(?:P256|P384|P521|Curve25519|SecureEnclave|MLDSA[0-9]*|MLKEM[0-9]*|HPKE|XWingMLKEM768X25519)\."#,
        #"\bSecKey(?:CreateRandomKey|CreateSignature|VerifySignature|CreateEncryptedData|CreateDecryptedData)\b"#,
        #"\.isValidSignature\("#,
        #""(?:ES|HS|RS|PS)(?:256|384|512)""#,
        #""[0-2](?:\.[0-9]+){5,}""#,
    ].map { try! NSRegularExpression(pattern: $0) }

    private func packageDirectory() -> URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    private func actual(sources: URL) throws -> [String] {
        let files = (FileManager.default.enumerator(at: sources, includingPropertiesForKeys: nil)?.allObjects as? [URL] ?? [])
            .filter { $0.pathExtension == "swift" }
        var counts: [String: Int] = [:]
        for file in files {
            let path = String(file.path.dropFirst(sources.path.count + 1))
            for raw in try String(contentsOf: file, encoding: .utf8).components(separatedBy: "\n") {
                let line = raw.trimmingCharacters(in: .whitespaces)
                if line.hasPrefix("//") || line.hasPrefix("*") || line.hasPrefix("/*") { continue }
                let range = NSRange(line.startIndex..., in: line)
                if Self.patterns.contains(where: { $0.firstMatch(in: line, range: range) != nil }) {
                    counts["\(path): \(line)", default: 0] += 1
                }
            }
        }
        return counts.map { $0.value > 1 ? "\($0.key)  ×\($0.value)" : $0.key }.sorted()
    }

    func testEveryUseOfAPublicKeyAlgorithmIsOnTheInventoryList() throws {
        let sources = packageDirectory().appendingPathComponent("Sources/PinVault")
        let list = packageDirectory().appendingPathComponent("Tests/PinVaultTests/Fixtures/crypto-inventory.txt")
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: sources.path, isDirectory: &isDirectory), isDirectory.boolValue else {
            throw XCTSkip("the sources are not on this machine (\(sources.path))")
        }
        let now = try actual(sources: sources)
        if ProcessInfo.processInfo.environment["UPDATE_CRYPTO_INVENTORY"] == "1" {
            try (now.joined(separator: "\n") + "\n").write(to: list, atomically: true, encoding: .utf8)
            return
        }
        let listed = ((try? String(contentsOf: list, encoding: .utf8)) ?? "").components(separatedBy: "\n").filter { !$0.isEmpty }
        let changes = now.filter { !listed.contains($0) }.map { "+ \($0)" } + listed.filter { !now.contains($0) }.map { "- \($0)" }
        XCTAssertTrue(
            changes.isEmpty,
            "crypto usage changed. Update CRYPTO_INVENTORY.md if an algorithm, key type or size changed, then run "
                + "UPDATE_CRYPTO_INVENTORY=1 swift test --filter CryptoInventoryTests\n" + changes.joined(separator: "\n"))
    }
}
