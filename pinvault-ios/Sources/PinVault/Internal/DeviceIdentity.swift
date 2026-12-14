import Foundation
#if canImport(UIKit)
import UIKit
#endif

/// The single source of the device id PinVault presents to a Config API
/// (`X-Device-Id` on scoped config fetches and vault downloads, `deviceUid` at
/// enrollment); they must agree or the server-side ACL silently fails to match.
///
/// iOS: `UIDevice.identifierForVendor`, lowercased, as it was the FIRST time
/// it was read on this install. The value is kept (``DeviceIdSource``) because
/// the server binds it to the client certificate at enrollment, and the
/// vendor id can change under that certificate: Apple changes it when a test
/// build is installed from Xcode or with ad hoc distribution over an existing
/// one, and the container — the enrolled certificate with it — stays.
/// A soft identifier, not an authentication factor.
enum DeviceIdentity {

    /// Where the id is kept: next to the client certificates, in their file
    /// (excluded from backup, deleted with the app), under its own namespace.
    static let namespace = "pinvault_device_identity"

    /// Whether the platform has a vendor id at all (false on macOS: no id is
    /// ever sent there, and the Keychain is never asked for one).
    static let platformHasId: Bool = {
        #if canImport(UIKit) && !os(watchOS)
        return true
        #else
        return false
        #endif
    }()

    static let shared = DeviceIdSource(
        enabled: platformHasId,
        store: { try SecurePreferences.openStrict(fileName: ClientCertSecureStore.fileName, namespace: namespace) }
    )

    /// The device id, or nil when there is none to send right now (macOS test
    /// runs; the store or the vendor id cannot be read yet, before the first
    /// unlock after a restart).
    static func deviceId() -> String? {
        shared.deviceId(vendorId: readVendorId)
    }

    /// Reads the id from an async context without blocking a thread on the main queue.
    static func warmUp() async {
        guard platformHasId, !shared.isKnown else { return }
        #if canImport(UIKit) && !os(watchOS)
        let id = await MainActor.run { UIDevice.current.identifierForVendor?.uuidString.lowercased() }
        _ = shared.deviceId(vendorId: { id })
        #endif
    }

    private static func readVendorId() -> String? {
        #if canImport(UIKit) && !os(watchOS)
        if Thread.isMainThread {
            return MainActor.assumeIsolated { UIDevice.current.identifierForVendor?.uuidString.lowercased() }
        }
        return DispatchQueue.main.sync {
            MainActor.assumeIsolated { UIDevice.current.identifierForVendor?.uuidString.lowercased() }
        }
        #else
        return nil
        #endif
    }
}

/// The device id of this install: the stored one, or — when none is stored —
/// the vendor id read now, which is stored from then on.
///
/// - A stored id that cannot be read (the store throws: the Keychain or the
///   file before the first unlock) means NO id is sent, never the live vendor
///   id: that one may be a different id than the certificate was bound to.
/// - Nothing is remembered while there is no id: the next call asks again.
/// - A stored value that is not a lowercase UUID is replaced by the vendor id.
/// - A copy of the store on another phone does not open there (the key is
///   `ThisDeviceOnly` in the Keychain): it reads as "none stored" and that
///   phone's own vendor id is taken.
final class DeviceIdSource: Sendable {

    static let key = "device_id"

    private let enabled: Bool
    private let store: @Sendable () throws -> any PreferenceStore
    private let known = Locked<String?>(nil)
    /// Serializes read-then-write of the store; never held while the main
    /// thread is asked for the vendor id.
    private let writing = NSLock()
    private static let log = PinVaultLog.tag("PinVault")

    init(enabled: Bool = true, store: @escaping @Sendable () throws -> any PreferenceStore) {
        self.enabled = enabled
        self.store = store
    }

    /// True once an id is known for this process.
    var isKnown: Bool { known.get() != nil }

    func deviceId(vendorId: () -> String?) -> String? {
        guard enabled else { return nil }
        if let id = known.get() { return id }
        switch stored() {
        case .unreadable:
            return nil
        case .found(let id):
            known.set(id)
            return id
        case .none:
            break
        }
        guard let vendor = vendorId(), Self.isWellFormed(vendor) else { return nil }
        return keep(vendor)
    }

    private enum Stored { case found(String), none, unreadable }

    private func stored() -> Stored {
        do {
            guard let value = try store().getString(Self.key, nil) else { return .none }
            if Self.isWellFormed(value) { return .found(value) }
            Self.log.w("DeviceIdentity: the stored device id is malformed — replacing it")
            return .none
        } catch {
            Self.log.w("DeviceIdentity: the stored device id cannot be read now — no device id is sent (\(error))")
            return .unreadable
        }
    }

    /// Stores `vendor` unless another caller stored an id first; returns the id in force.
    private func keep(_ vendor: String) -> String? {
        writing.lock()
        defer { writing.unlock() }
        if let id = known.get() { return id }
        do {
            let prefs = try store()
            if let other = try prefs.getString(Self.key, nil), Self.isWellFormed(other) {
                known.set(other)
                return other
            }
            if try !prefs.edit().putString(Self.key, vendor).commit() {
                // Kept in memory for this process; the next start writes it again.
                Self.log.w("DeviceIdentity: the device id could not be written to disk")
            }
        } catch {
            // The store could be read a moment ago: try again at the next call.
            Self.log.w("DeviceIdentity: the device id cannot be stored now — no device id is sent (\(error))")
            return nil
        }
        known.set(vendor)
        return vendor
    }

    /// A lowercase UUID, as `identifierForVendor.uuidString.lowercased()` gives it.
    static func isWellFormed(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 36 else { return false }
        for (index, byte) in bytes.enumerated() {
            switch index {
            case 8, 13, 18, 23: if byte != UInt8(ascii: "-") { return false }
            default:
                let hexDigit = (byte >= UInt8(ascii: "0") && byte <= UInt8(ascii: "9"))
                    || (byte >= UInt8(ascii: "a") && byte <= UInt8(ascii: "f"))
                if !hexDigit { return false }
            }
        }
        return true
    }
}

/// Static device labels: the iOS counterparts of `Build.MANUFACTURER` / `Build.MODEL`.
enum DeviceInfo {
    static let manufacturer = "Apple"

    /// The machine identifier (`iPhone17,1`); on the simulator the simulated
    /// device's (`SIMULATOR_MODEL_IDENTIFIER`); on a Mac `hw.model`.
    static let model: String = {
        if let simulated = ProcessInfo.processInfo.environment["SIMULATOR_MODEL_IDENTIFIER"], !simulated.isEmpty {
            return simulated
        }
        #if os(macOS)
        return sysctlString("hw.model") ?? "Mac"
        #else
        return sysctlString("hw.machine") ?? "unknown"
        #endif
    }()

    /// `major.minor[.patch]` of the running OS.
    static var osVersion: String {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        return version.patchVersion == 0
            ? "\(version.majorVersion).\(version.minorVersion)"
            : "\(version.majorVersion).\(version.minorVersion).\(version.patchVersion)"
    }

    private static func sysctlString(_ name: String) -> String? {
        var size = 0
        guard sysctlbyname(name, nil, &size, nil, 0) == 0, size > 0 else { return nil }
        var buffer = [CChar](repeating: 0, count: size)
        guard sysctlbyname(name, &buffer, &size, nil, 0) == 0 else { return nil }
        return String(decoding: buffer.prefix(while: { $0 != 0 }).map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}
