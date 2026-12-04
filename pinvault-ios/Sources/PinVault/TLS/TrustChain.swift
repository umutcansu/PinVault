import Foundation
import Security

/// The certificate path a `SecTrust` built, leaf first.
///
/// iOS 15 brought `SecTrustCopyCertificateChain`; iOS 14 only has the index
/// API it replaced (`SecTrustGetCertificateCount` / `…AtIndex`), which gives
/// the same certificates in the same order once the trust is evaluated. The
/// iOS 14 road evaluates first (the result is cached by `SecTrust`, so an
/// evaluated trust is not checked again); the caller's settings — anchors,
/// network fetch, verify date — apply as they do to the current call.
enum TrustChain {

    static func certificates(_ trust: SecTrust) -> [SecCertificate] {
        if #available(iOS 15.0, macOS 12.0, *) {
            return (SecTrustCopyCertificateChain(trust) as? [SecCertificate]) ?? []
        }
        return legacyCertificates(trust)
    }

    /// The iOS 14 road; callable on later systems so a test can hold it to the
    /// current one. Reached through a protocol so that builds for iOS 15 and
    /// later do not warn about the deprecated index API.
    static func legacyCertificates(_ trust: SecTrust) -> [SecCertificate] {
        (IndexChainReader.self as ChainReader.Type).read(trust)
    }
}

private protocol ChainReader {
    static func read(_ trust: SecTrust) -> [SecCertificate]
}

private enum IndexChainReader: ChainReader {
    @available(iOS, deprecated: 15.0)
    @available(macOS, deprecated: 12.0)
    static func read(_ trust: SecTrust) -> [SecCertificate] {
        _ = SecTrustEvaluateWithError(trust, nil)
        return (0..<SecTrustGetCertificateCount(trust)).compactMap { SecTrustGetCertificateAtIndex(trust, $0) }
    }
}
