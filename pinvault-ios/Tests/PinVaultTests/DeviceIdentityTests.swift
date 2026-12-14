import Foundation
import XCTest
@testable import PinVault

/// The device id is the vendor id as it was first read on this install, kept
/// next to the client certificates (GitHub issue #6: the vendor id changes when
/// a build is installed from Xcode or ad hoc over another one, the enrolled
/// certificate stays, and the server binds the certificate to the old id).
final class DeviceIdentityTests: XCTestCase {

    private let first = "6f1c2a9e-3b4d-4e5f-8a7b-9c0d1e2f3a4b"
    private let second = "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"

    /// Store keys that fail altogether while `broken` (the Keychain before the first unlock).
    private final class BrokenKeys: PrefsCipher, @unchecked Sendable {
        private let real = KeyedPrefsCipher(source: InMemoryPrefsKeySource())
        private let state = Locked(false)
        var broken: Bool {
            get { state.get() }
            set { state.set(newValue) }
        }
        private func check() throws { if broken { throw ProviderException(message: "Keychain operation failed") } }
        func seal(_ plaintext: Data, aad: Data) throws -> Data { try check(); return try real.seal(plaintext, aad: aad) }
        func open(_ sealed: Data, aad: Data) throws -> Data { try check(); return try real.open(sealed, aad: aad) }
        func mac(_ input: Data) throws -> Data { try check(); return try real.mac(input) }
    }

    private func source(_ environment: SecureStoreEnvironment) -> DeviceIdSource {
        DeviceIdSource {
            try SecurePreferences.openStrict(fileName: ClientCertSecureStore.fileName, namespace: DeviceIdentity.namespace, environment: environment)
        }
    }

    func testANewInstallTakesTodaysVendorId() throws {
        let environment = try testStoreEnvironment(self)
        XCTAssertEqual(source(environment).deviceId(vendorId: { self.first }), first)
    }

    func testTheStoredIdOutlivesAChangedVendorId() throws {
        let environment = try testStoreEnvironment(self)
        XCTAssertEqual(source(environment).deviceId(vendorId: { self.first }), first)
        // The next start, after a build installed from Xcode over this one.
        let asked = Locked(0)
        let id = source(environment).deviceId(vendorId: { asked.withLock { $0 += 1 }; return self.second })
        XCTAssertEqual(id, first)
        XCTAssertEqual(asked.get(), 0, "the vendor id is not even read once one is stored")
    }

    func testAnUnreadableStoreMeansNoIdAndNothingRemembered() throws {
        let cipher = BrokenKeys()
        let environment = try testStoreEnvironment(self, cipher: cipher)
        XCTAssertEqual(source(environment).deviceId(vendorId: { self.first }), first)

        let later = source(environment)
        cipher.broken = true
        let asked = Locked(0)
        XCTAssertNil(later.deviceId(vendorId: { asked.withLock { $0 += 1 }; return self.second }), "never the live vendor id")
        XCTAssertEqual(asked.get(), 0)
        XCTAssertFalse(later.isKnown)

        cipher.broken = false
        XCTAssertEqual(later.deviceId(vendorId: { self.second }), first, "asked again once the store opens")
    }

    func testNoVendorIdYetIsNotRemembered() throws {
        let environment = try testStoreEnvironment(self)
        let source = source(environment)
        XCTAssertNil(source.deviceId(vendorId: { nil }))
        XCTAssertFalse(source.isKnown)
        XCTAssertEqual(source.deviceId(vendorId: { self.first }), first)
    }

    func testAMalformedStoredIdIsReplaced() throws {
        let environment = try testStoreEnvironment(self)
        let prefs = try SecurePreferences.openStrict(fileName: ClientCertSecureStore.fileName, namespace: DeviceIdentity.namespace, environment: environment)
        try prefs.edit().putString(DeviceIdSource.key, "not-a-device-id").commit()
        XCTAssertEqual(source(environment).deviceId(vendorId: { self.first }), first)
        XCTAssertEqual(try prefs.getString(DeviceIdSource.key, nil), first)
    }

    func testTheFileIsExcludedFromBackup() throws {
        let environment = try testStoreEnvironment(self)
        _ = source(environment).deviceId(vendorId: { self.first })
        let file = environment.directory.appendingPathComponent(ClientCertSecureStore.fileName + ".plist")
        XCTAssertTrue(FileManager.default.fileExists(atPath: file.path))
        XCTAssertEqual(try file.resourceValues(forKeys: [.isExcludedFromBackupKey]).isExcludedFromBackup, true)
    }

    func testTheCertificatesInTheSameFileAreLeftAlone() throws {
        let environment = try testStoreEnvironment(self)
        let certs = try ClientCertSecureStore.open(environment: environment)
        try certs.saveChain("default", pemChain: ["-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----"])
        _ = source(environment).deviceId(vendorId: { self.first })
        XCTAssertTrue(try certs.exists("default"))
        try certs.clear("default")
        XCTAssertEqual(source(environment).deviceId(vendorId: { self.second }), first, "unenroll keeps the id: it is the install's")
    }

    func testAPlatformWithoutAVendorIdNeverTouchesTheStore() {
        let opened = Locked(0)
        let source = DeviceIdSource(enabled: false) {
            opened.withLock { $0 += 1 }
            return InMemoryPreferences()
        }
        XCTAssertNil(source.deviceId(vendorId: { self.first }))
        XCTAssertEqual(opened.get(), 0)
    }

    func testTheShapeOfAnId() {
        XCTAssertTrue(DeviceIdSource.isWellFormed(first))
        XCTAssertFalse(DeviceIdSource.isWellFormed(first.uppercased()))
        XCTAssertFalse(DeviceIdSource.isWellFormed(""))
        XCTAssertFalse(DeviceIdSource.isWellFormed(String(first.dropLast())))
        XCTAssertFalse(DeviceIdSource.isWellFormed(first.replacingOccurrences(of: "-", with: "x")))
        XCTAssertFalse(DeviceIdSource.isWellFormed("unknown-device"))
    }
}
