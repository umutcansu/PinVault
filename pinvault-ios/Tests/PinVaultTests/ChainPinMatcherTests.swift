import Security
import XCTest
@testable import PinVault

/// Pins may name the leaf or an issuer the leaf really chains to. The issuer
/// case must not open a hole in a library that does no CA validation: a forged
/// leaf with the genuine intermediate appended has to be refused (Kotlin `ChainPinMatcherTest`).
final class ChainPinMatcherTests: XCTestCase {

    private let host = "api.chain.test"
    private let root = TLSFixture.cert("root")
    private let intermediate = TLSFixture.cert("intermediate")
    private let leaf = TLSFixture.cert("leaf")
    private let now = TLSFixture.validNow

    private func config(_ pins: [String], host: String? = nil) -> CertificateConfig {
        pinConfig(host ?? self.host, pins)
    }

    private func check(_ pins: [String], _ chain: [X509Certificate], manager: DynamicSSLManager = testManager()) throws {
        try manager.checkServerTrusted(chain, hostname: host, port: 443, config: config(pins))
    }

    private func assertRefused(_ pins: [String], _ chain: [X509Certificate], file: StaticString = #filePath, line: UInt = #line) {
        let error = assertThrowsPinVault(file: file, line: line) { try check(pins, chain) }
        guard case .certificate(let message, _)? = error else {
            return XCTFail("expected a pinning failure, got \(String(describing: error))", file: file, line: line)
        }
        XCTAssertTrue(message.contains("pinning failure"), message, file: file, line: line)
    }

    func testLeafPinIsAcceptedAsBefore() throws {
        try check([leaf.spkiPin], [leaf, intermediate])
    }

    func testIntermediatePinIsAcceptedWhenTheLeafIsIssuedByIt() throws {
        try check([intermediate.spkiPin], [leaf, intermediate])
    }

    func testRootPinIsAcceptedThroughAValidIntermediate() throws {
        try check([root.spkiPin], [leaf, intermediate, root])
    }

    func testForgedLeafWithTheGenuineIntermediateAppendedIsRefused() {
        // Same issuer name, signed by the attacker's own key.
        assertRefused([intermediate.spkiPin], [TLSFixture.cert("forged"), intermediate])
    }

    func testACertificateWithoutCARightsCannotVouchForTheLeaf() {
        assertRefused([root.spkiPin], [TLSFixture.cert("leaf-under-notca"), TLSFixture.cert("notca"), root])
    }

    func testExpiredPinnedIntermediateIsRefused() {
        let expired = TLSFixture.cert("expired-intermediate")
        assertRefused([expired.spkiPin], [TLSFixture.cert("leaf-under-expired-intermediate"), expired])
    }

    func testAnUnrelatedCertificateInTheMiddleBreaksThePathToAPinnedRoot() {
        assertRefused([root.spkiPin], [leaf, TLSFixture.cert("stranger"), root])
    }

    func testIssuerPinOfAnotherHostDoesNotApply() {
        let manager = testManager()
        let error = assertThrowsPinVault {
            try manager.checkServerTrusted([leaf, intermediate], hostname: host, port: 443, config: config([intermediate.spkiPin], host: "other.chain.test"))
        }
        guard case .unpinnedHost(let message, _)? = error else { return XCTFail("\(String(describing: error))") }
        XCTAssertTrue(message.contains("No pin entry"))
    }

    func testAnIssuerPinDoesNotAcceptACertificateTheCAIssuedForAnotherHost() throws {
        // Pinning a public intermediate would otherwise accept any site's certificate.
        let forOtherHost = TLSFixture.cert("other-host-leaf")
        var error = assertThrowsPinVault { try check([intermediate.spkiPin], [forOtherHost, intermediate]) }
        guard case .hostnameMismatch(let message, _)? = error else { return XCTFail("\(String(describing: error))") }
        XCTAssertTrue(message.contains("not issued for \(host)"), message)

        // A leaf without any subjectAltName is refused on an issuer pin too …
        let noName = TLSFixture.cert("nosan-leaf")
        error = assertThrowsPinVault { try check([intermediate.spkiPin], [noName, intermediate]) }
        guard case .hostnameMismatch? = error else { return XCTFail("\(String(describing: error))") }

        // … but its own key pin needs no name in the trust check: the pin is the identity.
        try check([noName.spkiPin], [noName, intermediate])
        XCTAssertFalse(ChainPinMatcher.leafNamesHost(leaf, ""))
        XCTAssertTrue(ChainPinMatcher.leafNamesHost(leaf, host))
    }

    func testAfterTheTrustCheckTheHandshakeStillVerifiesTheHostname() throws {
        // OkHttp's hostname verifier runs after every handshake of a library
        // client: a SAN-less leaf passes on its own pin in the trust check, and
        // is then refused as SSLPeerUnverifiedException.
        let noName = TLSFixture.cert("nosan-leaf")
        let trust = try serverTrust([noName, intermediate])
        let manager = testManager()
        let configValue = config([noName.spkiPin])
        do {
            try manager.evaluateServerTrust(trust, hostname: host, port: 443, mode: .pinned({ configValue }))
            XCTFail("the hostname must be verified")
        } catch DynamicSSLManager.PinCheckError.peerUnverified(let message) {
            XCTAssertTrue(message.hasPrefix("Hostname \(host) not verified:"), message)
            XCTAssertTrue(message.contains("certificate: sha256/\(noName.spkiPin)"), message)
        }
        // With a named leaf the whole decision passes.
        let named = try serverTrust([leaf, intermediate])
        let leafConfig = config([leaf.spkiPin])
        try manager.evaluateServerTrust(named, hostname: host, port: 443, mode: .pinned({ leafConfig }))
    }

    // MARK: What an issuer pin may vouch for

    /// A leaf for `host` under `ca`, with the given extendedKeyUsage purposes (nil: no such extension).
    private func leafUnder(_ ca: ClientCertTestCA, eku: [String]?, signer: TestKeyPair? = nil, issuerName: Data? = nil) -> X509Certificate {
        var extensions = [ClientCertTestCA.subjectAltName(dns: host)]
        if let eku { extensions.append(ClientCertTestCA.extendedKeyUsage(eku)) }
        return ca.issue(
            cn: host, spki: TestKeyPair().spki, notBefore: Date().addingTimeInterval(-3600), notAfter: Date().addingTimeInterval(86_400),
            issuerName: issuerName, signer: signer, extensions: extensions
        )
    }

    private func liveCheck(_ pins: [String], _ chain: [X509Certificate]) throws {
        let manager = DynamicSSLManager()
        try manager.checkServerTrusted(chain, hostname: host, port: 443, config: config(pins))
    }

    func testAnIssuerPinAcceptsALeafWithoutExtendedKeyUsageOrWithServerAuth() throws {
        let ca = ClientCertTestCA(cn: "Site CA")
        try liveCheck([ca.pin], [leafUnder(ca, eku: nil), ca.certificate])
        try liveCheck([ca.pin], [leafUnder(ca, eku: ["1.3.6.1.5.5.7.3.1"]), ca.certificate])
        try liveCheck([ca.pin], [leafUnder(ca, eku: ["1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.1"]), ca.certificate])
        try liveCheck([ca.pin], [leafUnder(ca, eku: ["2.5.29.37.0"]), ca.certificate])
    }

    func testAnIssuerPinRefusesALeafThatIsNotATlsServerCertificate() {
        let ca = ClientCertTestCA(cn: "Site CA")
        // clientAuth only, codeSigning + emailProtection, and an extension that lists nothing.
        for eku in [["1.3.6.1.5.5.7.3.2"], ["1.3.6.1.5.5.7.3.3", "1.3.6.1.5.5.7.3.4"], []] {
            let leaf = leafUnder(ca, eku: eku)
            XCTAssertNil(ChainPinMatcher.match([leaf, ca.certificate], accepted: [ca.pin], now: Date()), "\(eku)")
            let error = assertThrowsPinVault { try liveCheck([ca.pin], [leaf, ca.certificate]) }
            guard case .certificate(let message, _)? = error else { return XCTFail("\(String(describing: error))") }
            XCTAssertTrue(message.contains("pinning failure"), message)
            // Its own key pinned is the leaf path: the pin is the identity, the usage is not asked.
            XCTAssertNoThrow(try liveCheck([leaf.spkiPin], [leaf, ca.certificate]))
        }
    }

    func testAnExtendedKeyUsageWithAnUnreadableElementIsRefusedEvenNextToServerAuth() throws {
        let ca = ClientCertTestCA(cn: "Site CA")
        // serverAuth, then an element that is no OID (an INTEGER), and one whose OID bytes are cut short.
        for damage in [DER.integer(1), Data([0x06, 0x02, 0x2B, 0x86])] {
            let eku = DER.sequence([
                try DER.objectIdentifier(X509OID.extendedKeyUsage),
                DER.octetString(DER.sequence([try DER.objectIdentifier("1.3.6.1.5.5.7.3.1"), damage])),
            ])
            let leaf = ca.issue(
                cn: host, spki: TestKeyPair().spki, notBefore: Date().addingTimeInterval(-3600), notAfter: Date().addingTimeInterval(86_400),
                extensions: [ClientCertTestCA.subjectAltName(dns: host), eku]
            )
            XCTAssertEqual(leaf.extendedKeyUsage, [], "unreadable as a whole")
            XCTAssertFalse(ChainPinMatcher.mayVouchAsIssuer(ca.certificate, for: leaf))
            XCTAssertNil(ChainPinMatcher.match([leaf, ca.certificate], accepted: [ca.pin], now: Date()))
        }
    }

    func testAPinnedCertificateThatIsNotACACannotVouchForALeafItSigned() {
        // A pinned server key that signs a certificate for the host: the
        // pinned certificate is the trust anchor, and nobody else asks whether
        // an anchor may sign at all.
        let ca = ClientCertTestCA(cn: "Site CA")
        let serverKey = TestKeyPair()
        let serverName = ClientCertTestCA.name("pinned.server")
        let pinnedServer = ClientCertTestCA.make(
            issuer: serverName, subject: serverName, spki: serverKey.spki,
            notBefore: Date().addingTimeInterval(-3600), notAfter: Date().addingTimeInterval(86_400), ca: false, signer: serverKey
        )
        XCTAssertFalse(pinnedServer.isCA)
        let forged = leafUnder(ca, eku: nil, signer: serverKey, issuerName: serverName)
        XCTAssertNil(ChainPinMatcher.match([forged, pinnedServer], accepted: [pinnedServer.spkiPin], now: Date()))
        XCTAssertFalse(ChainPinMatcher.mayVouchAsIssuer(pinnedServer, for: forged))
        XCTAssertTrue(ChainPinMatcher.mayVouchAsIssuer(ca.certificate, for: forged))
    }

    func testMatcherReportsWhichPinMatched() {
        let accepted: Set<String> = [intermediate.spkiPin, root.spkiPin]
        XCTAssertEqual(ChainPinMatcher.match([leaf, intermediate, root], accepted: accepted, now: now), intermediate.spkiPin)
        XCTAssertNil(ChainPinMatcher.match([leaf], accepted: accepted, now: now))
        XCTAssertNil(ChainPinMatcher.match([], accepted: accepted, now: now))
        XCTAssertTrue(ChainPinMatcher.chainsTo([leaf, intermediate], 1, now: now))
        XCTAssertTrue(ChainPinMatcher.chainsTo([leaf, intermediate, root], 2, now: now))
        XCTAssertFalse(ChainPinMatcher.chainsTo([leaf, root], 1, now: now))
        XCTAssertFalse(ChainPinMatcher.chainsTo([leaf, intermediate], 0, now: now))
        XCTAssertFalse(ChainPinMatcher.chainsTo([leaf, intermediate], 2, now: now))
    }

    func testThePathIsJudgedAtTheLibraryClock() {
        // After the leaf expired, its issuer pin no longer vouches for it.
        let later = leaf.notAfter.addingTimeInterval(86_400)
        XCTAssertFalse(ChainPinMatcher.chainsTo([leaf, intermediate], 1, now: later))
        // Before the anchor became valid either.
        let earlier = intermediate.notBefore.addingTimeInterval(-86_400)
        XCTAssertFalse(ChainPinMatcher.chainsTo([leaf, intermediate], 1, now: earlier))
    }

    /// iOS 14 reads the built path through the index API; it must give the
    /// same certificates, in the same order, as `SecTrustCopyCertificateChain`
    /// — after an evaluation with a pinned anchor (issuer pins, CA check) and on
    /// a trust nobody evaluated yet (`presentedChain` on a handshake's trust).
    func testTheIOS14ChainReaderGivesTheSamePathAsTheCurrentOne() throws {
        let der: ([SecCertificate]) -> [Data] = { $0.map { SecCertificateCopyData($0) as Data } }

        let evaluated = try serverTrust([leaf, intermediate, root])
        XCTAssertEqual(SecTrustSetAnchorCertificates(evaluated, [try XCTUnwrap(root.secCertificate())] as CFArray), errSecSuccess)
        XCTAssertEqual(SecTrustSetAnchorCertificatesOnly(evaluated, true), errSecSuccess)
        XCTAssertEqual(SecTrustSetNetworkFetchAllowed(evaluated, false), errSecSuccess)
        XCTAssertEqual(SecTrustSetVerifyDate(evaluated, now as CFDate), errSecSuccess)
        XCTAssertTrue(SecTrustEvaluateWithError(evaluated, nil))
        let legacy = der(TrustChain.legacyCertificates(evaluated))
        XCTAssertEqual(legacy, [leaf, intermediate, root].map(\.der))
        XCTAssertEqual(legacy, der(TrustChain.certificates(evaluated)))

        let current = der(TrustChain.certificates(try serverTrust([leaf, intermediate])))
        let unevaluated = try serverTrust([leaf, intermediate])
        SecTrustSetNetworkFetchAllowed(unevaluated, false)
        XCTAssertEqual(der(TrustChain.legacyCertificates(unevaluated)), current)
        XCTAssertEqual(current.first, leaf.der)
    }

    /// A `SecTrust` over `chain`, as a handshake would hand it over.
    private func serverTrust(_ chain: [X509Certificate]) throws -> SecTrust {
        var trust: SecTrust?
        let status = SecTrustCreateWithCertificates(chain.compactMap { $0.secCertificate() } as CFArray, SecPolicyCreateBasicX509(), &trust)
        XCTAssertEqual(status, errSecSuccess)
        return try XCTUnwrap(trust)
    }
}
