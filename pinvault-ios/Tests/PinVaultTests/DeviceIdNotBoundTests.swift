import Foundation
import XCTest
@testable import PinVault

/// `403 {"error":"device_identity_mismatch"}`: the server knows the
/// certificate but not as the certificate of the device id the request named
/// (GitHub issue #6). Told to the app once per certificate as
/// ``ClientCertRenewalStatus/deviceIdNotBound`` when the connection presented
/// the identity loaded now; nothing is wiped, and the re-enroll notice of the
/// same certificate stays free for a real revocation (Kotlin `DeviceIdNotBoundTest`).
final class DeviceIdNotBoundTests: XCTestCase {

    private final class Recorder: @unchecked Sendable {
        let notBound = Locked<[String]>([])
        let reenroll = Locked<[String]>([])
        let wipes = Locked(0)
    }

    private let mismatchBody = #"{"error":"device_identity_mismatch","message":"The client certificate does not belong to device 0f0e."}"#
    private var server: TestServer!

    override func tearDown() {
        server?.stop()
    }

    // MARK: The interceptor

    private func answering(_ status: Int, _ body: String, presented: X509Certificate?, _ interceptor: ReenrollRequiredInterceptor) -> PinnedSession {
        PinnedSession(interceptors: [interceptor], transport: FakeTransport { _ in
            PinnedResponse(
                data: Data(body.utf8),
                response: HTTPURLResponse(url: URL(string: "https://config.test/")!, statusCode: status, httpVersion: nil, headerFields: nil)!,
                presentedClientCertificate: presented
            )
        })
    }

    func testTheInterceptorReportsAMismatchOnItsOwnHookWithThePresentedCertificate() async throws {
        let reenroll = Locked<[String]>([])
        let seen = Locked<[String?]>([])
        let interceptor = ReenrollRequiredInterceptor(
            onReenrollRequired: { reason, _ in reenroll.withLock { $0.append(reason) } },
            onDeviceIdNotBound: { presented in seen.withLock { $0.append(presented?.subject.commonName) } }
        )
        let leaf = TLSFixture.identity("client-a").leaf
        let (data, response) = try await answering(403, mismatchBody, presented: leaf, interceptor).data(from: URL(string: "https://config.test/")!)

        XCTAssertEqual(seen.get(), ["client-a"])
        XCTAssertTrue(reenroll.get().isEmpty, "a mismatch is not a revocation")
        XCTAssertEqual((response as! HTTPURLResponse).statusCode, 403, "the response goes on untouched")
        XCTAssertEqual(String(decoding: data, as: UTF8.self), mismatchBody)
    }

    func testOnlyA403WithThatCodeIsAMismatch() async throws {
        let seen = Locked(0)
        let interceptor = ReenrollRequiredInterceptor(onReenrollRequired: { _, _ in }, onDeviceIdNotBound: { _ in seen.withLock { $0 += 1 } })
        let url = URL(string: "https://config.test/")!
        _ = try await answering(409, mismatchBody, presented: nil, interceptor).data(from: url)
        _ = try await answering(200, mismatchBody, presented: nil, interceptor).data(from: url)
        _ = try await answering(403, #"{"error":"device_id_refused"}"#, presented: nil, interceptor).data(from: url)
        _ = try await answering(403, "device_identity_mismatch", presented: nil, interceptor).data(from: url)
        XCTAssertEqual(seen.get(), 0)
        XCTAssertEqual(ReenrollRequiredInterceptor.errorCode(Data(mismatchBody.utf8)), "device_identity_mismatch")
        XCTAssertEqual(ReenrollRequiredInterceptor.errorCode(Data("[]".utf8)), "")
    }

    // MARK: A block over real mTLS

    /// A block on `server`, its identity `client-a` loaded the way an enrolled one is.
    private func client(_ recorder: Recorder) async throws -> ConfigApiClient {
        server = try TestServer(p12: "server", chain: ["intermediate"], clientAuth: .required)
        try await server.start()
        let block = try ConfigApiBlock.Builder("api", url: server.url().absoluteString)
            .bootstrapPins([HostPin(hostname: "localhost", sha256: [TLSFixture.pin("leaf"), TLSFixture.backupPin])])
            .allowUnsigned()
            .build()
        let identity = TLSFixture.identity("client-a")
        let collaborators = ConfigApiClient.Collaborators(
            enrolledIdentity: { _, manager in
                manager.loadClientKey(identity)
                return .loaded
            },
            onIdentityRevoked: { _ in recorder.wipes.withLock { $0 += 1 } },
            onReenrollRequired: { _, reason in recorder.reenroll.withLock { $0.append(reason) } },
            onDeviceIdNotBound: { id in recorder.notBound.withLock { $0.append(id) } }
        )
        return try ConfigApiClient(
            block: block,
            collaborators: collaborators,
            storeEnvironment: SecureStoreEnvironment(directory: try temporaryStoreDirectory(self)),
            sslManager: testManager()
        )
    }

    /// What an mTLS listener answers an iPhone: `409` + `X-PinVault-Status: 403`.
    private func refused(_ body: String) -> TestServer.Response {
        .status(409, body, headers: ["X-PinVault-Status": "403"])
    }

    func testAMismatchOnTheLoadedIdentitysConnectionIsToldOnceAndWipesNothing() async throws {
        let recorder = Recorder()
        let client = try await client(recorder)
        for _ in 0..<3 { server.enqueue(refused(mismatchBody)) }

        for _ in 0..<3 { _ = try? await client.api.downloadVaultFile(endpoint: "api/v1/vault/x") }

        XCTAssertEqual(server.requestCount, 3)
        XCTAssertEqual(server.takeRequest()?.clientCertificate?.subject.commonName, "client-a")
        XCTAssertEqual(recorder.notBound.get(), ["api"], "told once per certificate")
        XCTAssertEqual(recorder.wipes.get(), 0, "not a revocation: nothing is wiped")
        XCTAssertTrue(recorder.reenroll.get().isEmpty)
    }

    func testALaterRevocationOfTheSameCertificateIsStillToldAndWipes() async throws {
        let recorder = Recorder()
        let client = try await client(recorder)
        server.enqueue(refused(mismatchBody))
        server.enqueue(refused(#"{"error":"reenroll_required","message":"revoked"}"#))

        _ = try? await client.api.downloadVaultFile(endpoint: "api/v1/vault/x")
        _ = try? await client.api.downloadVaultFile(endpoint: "api/v1/vault/x")

        XCTAssertEqual(recorder.notBound.get(), ["api"])
        XCTAssertEqual(recorder.reenroll.get(), ["revoked"], "the mismatch did not use up the re-enroll notice")
        XCTAssertEqual(recorder.wipes.get(), 1)
    }

    func testAMismatchOnAConnectionWithoutTheLoadedIdentityIsNotAboutIt() async throws {
        let recorder = Recorder()
        let client = try await client(recorder)
        let device = TLSFixture.identity("client-a")
        XCTAssertFalse(client.deviceIdNotBound(presented: nil))
        XCTAssertFalse(client.deviceIdNotBound(presented: TLSFixture.identity("client-b").leaf))
        XCTAssertTrue(client.deviceIdNotBound(presented: device.leaf))
        XCTAssertFalse(client.deviceIdNotBound(presented: device.leaf))
    }

    // MARK: The event

    func testTheEventCarriesTheCodeAndNotTheServersMessage() {
        let event = PinVault.deviceIdNotBoundEvent("api")
        guard case let .clientCertRenewal(status, notAfter, via, configApiId, _, _, failureReason) = event else {
            return XCTFail("\(event)")
        }
        XCTAssertEqual(status, .deviceIdNotBound)
        XCTAssertEqual(status.rawValue, "DEVICE_ID_NOT_BOUND")
        XCTAssertEqual(notAfter, 0)
        XCTAssertNil(via)
        XCTAssertEqual(configApiId, "api")
        XCTAssertEqual(failureReason, "device_identity_mismatch")
    }
}
