import XCTest
@testable import AppArmorX

final class AppArmorXSwiftTests: XCTestCase {
    func testPostureScanReportsEvidenceHonestOnSimulator() {
        let client = AppArmorXSwiftClient.configure(persistentKeychain: false)
        let posture = client.scanPosture()
        XCTAssertFalse(posture.evidence.isEmpty)
        XCTAssertTrue(posture.evidence.contains { $0.checkId == "ios-dyld-injection" && $0.status == "CLEAR" })
        XCTAssertTrue(posture.evidence.contains { $0.checkId == "ios-signature" && $0.status == "UNAVAILABLE" })
        XCTAssertIdentical(AppArmorXSwiftClient.shared, client)
    }

    func testVaultSigningAndEciesEncryptionAndAttestEnvelope() async throws {
        let client = AppArmorXSwiftClient(persistentKeychain: false)
        let alias = "swiftpm-test-\(Int(Date().timeIntervalSince1970))"
        let meta = try await client.ensureKey(alias: alias, protection: .softwareAllowed)
        XCTAssertEqual(meta.publicKeyDer.size, 91)

        let sig = try await client.sign(alias: alias, payload: Data("swift-payload".utf8))
        XCTAssertGreaterThan(sig.signatureDer.size, 0)

        let aad = Data("tenant:a".utf8)
        let secret = Data("top-secret-swift".utf8)
        let cipher = try await client.encrypt(alias: alias, plaintext: secret, associatedData: aad, protection: .softwareAllowed)
        let recovered = try await client.decrypt(alias: alias, ciphertext: cipher, associatedData: aad)
        XCTAssertEqual(recovered, secret)

        let envelope = try await client.attestRequest(method: "POST", canonicalPathWithQuery: "/v1/pay")
        XCTAssertEqual(envelope.outcome, "UNAVAILABLE")
        XCTAssertEqual(envelope.platform, "ios_app_attest")

        let session = client.pinnedURLSession()
        XCTAssertTrue(session.delegate is AppArmorXURLSessionDelegate)

        var streamCount = 0
        for await snapshot in client.postureStream(intervalSeconds: 0.1) {
            XCTAssertFalse(snapshot.evidence.isEmpty)
            streamCount += 1
            if streamCount >= 1 { break }
        }
        XCTAssertEqual(streamCount, 1)
    }

    func testRequiredChecksBundleIdTeamIdAndOptInParameters() async throws {
        // 1. Mismatched expectedBundleId triggers ios-bundle-id DETECTED -> RESTRICTED (when bundleIdentifier is present)
        let mismatchClient = AppArmorXSwiftClient(
            expectedBundleId: "com.apparmorx.mismatched.bundle",
            persistentKeychain: false,
            antiPtraceHardening: false,
            killOnConfirmedHooking: false,
            debuggable: true,
            telemetryEndpoint: "",
            telemetryHmacKey: ""
        )
        let mismatchPosture = mismatchClient.scanPosture()
        if Bundle.main.bundleIdentifier != nil {
            XCTAssertEqual(mismatchPosture.state, "RESTRICTED")
            XCTAssertTrue(mismatchPosture.evidence.contains { $0.checkId == "ios-bundle-id" && $0.status == "DETECTED" })
        } else {
            XCTAssertTrue(mismatchPosture.evidence.contains { $0.checkId == "ios-bundle-id" && $0.status == "UNAVAILABLE" })
        }
        try await mismatchClient.flushTelemetry()
        mismatchClient.close()

        // 2. Setting expectedTeamId includes ios-signature in requiredChecks -> UNAVAILABLE on Simulator (never READY);
        // ios-environment-simulator is also DETECTED on Simulator so state is RESTRICTED or INDETERMINATE.
        let teamClient = AppArmorXSwiftClient(
            expectedBundleId: nil,
            expectedTeamId: "TEAM123456",
            persistentKeychain: false,
            antiPtraceHardening: true,
            killOnConfirmedHooking: true,
            debuggable: true
        )
        let teamPosture = teamClient.scanPosture()
        XCTAssertNotEqual(teamPosture.state, "READY")
        XCTAssertTrue(["INDETERMINATE", "RESTRICTED"].contains(teamPosture.state))
        XCTAssertTrue(teamPosture.evidence.contains { $0.checkId == "ios-signature" && $0.status == "UNAVAILABLE" })
        XCTAssertTrue(teamPosture.evidence.contains { $0.checkId == "ios-environment-simulator" && $0.status == "DETECTED" })
        teamClient.close()
    }
}
