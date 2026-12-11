import Foundation
import AppArmorX
#if canImport(UIKit)
import UIKit
#endif

@objc(AppArmorXReactNative)
public final class AppArmorXReactNative: NSObject {
    private var client: AppArmorXSwiftClient?
    private var urlSessionDelegate: AppArmorXURLSessionDelegate?
    #if canImport(UIKit)
    private var screenShield: AppArmorXScreenShield?
    #endif

    @objc
    public func initialize(
        _ config: [String: Any],
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        let ed25519PublicKey = config["ed25519PublicKey"] as? String ?? ""
        let expectedBundleId = config["expectedPackageOrBundleId"] as? String
        let expectedTeamId = config["expectedTeamId"] as? String
        let remoteManifestUrl = config["remoteManifestUrl"] as? String ?? ""
        let clientIdentityAlias = config["clientIdentityAlias"] as? String
        let antiPtrace = config["antiPtraceHardening"] as? Bool ?? false
        let killHooking = config["killOnConfirmedHooking"] as? Bool ?? false
        let enableScreenShield = config["enableScreenShield"] as? Bool ?? false
        let installPinning = config["installPinning"] as? Bool ?? true
        let telemetryEndpoint = config["telemetryEndpoint"] as? String ?? ""
        let telemetryHmacKey = config["telemetryHmacKey"] as? String ?? ""

        let configured = AppArmorXSwiftClient.configure(
            ed25519PublicKey: ed25519PublicKey,
            expectedBundleId: expectedBundleId ?? Bundle.main.bundleIdentifier,
            expectedTeamId: expectedTeamId,
            remoteManifestUrl: remoteManifestUrl,
            clientIdentityLabel: clientIdentityAlias,
            antiPtraceHardening: antiPtrace,
            killOnConfirmedHooking: killHooking,
            telemetryEndpoint: telemetryEndpoint,
            telemetryHmacKey: telemetryHmacKey
        )
        self.client = configured

        if installPinning {
            activatePinnedNetworking(for: configured, identityAlias: clientIdentityAlias)
        }

        if !remoteManifestUrl.isEmpty {
            Task {
                _ = try? await configured.refreshPins(force: false)
            }
        }

        #if canImport(UIKit)
        Task { @MainActor in
            if enableScreenShield {
                let shield = self.screenShield ?? AppArmorXScreenShield()
                shield.start()
                self.screenShield = shield
            } else {
                self.screenShield?.stop()
            }
        }
        #endif

        resolver(nil)
    }

    @objc
    public func setScreenShieldEnabled(
        _ enabled: Bool,
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        #if canImport(UIKit)
        Task { @MainActor in
            if enabled {
                let shield = self.screenShield ?? AppArmorXScreenShield()
                shield.start()
                self.screenShield = shield
            } else {
                self.screenShield?.stop()
            }
        }
        #endif
        resolver(nil)
    }

    @objc
    public func dispose(
        _ resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        client?.close()
        client = nil
        urlSessionDelegate = nil
        AppArmorXPinnedURLProtocol.sharedClient = nil
        #if canImport(UIKit)
        Task { @MainActor in
            self.screenShield?.stop()
            self.screenShield = nil
        }
        #endif
        resolver(nil)
    }

    @objc
    public func scanPosture(
        _ resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        let posture = client.scanPosture()
        let evidence = posture.evidence.map { item -> [String: Any] in
            var dict: [String: Any] = [
                "checkId": item.checkId,
                "engine": "APPLE_NATIVE",
                "status": item.status,
                "isAdvisory": item.isAdvisory,
                "timestampEpochMs": item.timestampEpochMs,
            ]
            if let reason = item.reasonCode {
                dict["reasonCode"] = reason
            }
            return dict
        }
        resolver([
            "state": posture.state,
            "policySequence": posture.policySequence,
            "generatedAtEpochMs": posture.generatedAtEpochMs,
            "evidence": evidence,
        ])
    }

    @objc
    public func applySignedPinManifest(
        _ envelopeBase64: String,
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        guard let data = Data(base64Encoded: envelopeBase64, options: .ignoreUnknownCharacters) else {
            rejecter("E_INVALID_BASE64", "Invalid Base64 pin manifest envelope", nil)
            return
        }
        resolver(client.applySignedPinManifest(data))
    }

    @objc
    public func applySignedPolicy(
        _ envelopeBase64: String,
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        guard let data = Data(base64Encoded: envelopeBase64, options: .ignoreUnknownCharacters) else {
            rejecter("E_INVALID_BASE64", "Invalid Base64 policy envelope", nil)
            return
        }
        resolver(client.applySignedPolicy(data))
    }

    @objc
    public func refreshPins(
        _ force: Bool,
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        Task {
            do {
                let ok = try await client.refreshPins(force: force)
                resolver(ok)
            } catch {
                rejecter("E_REFRESH_PINS", error.localizedDescription, error)
            }
        }
    }

    @objc
    public func installPinnedNetworking(
        _ resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        activatePinnedNetworking(for: client, identityAlias: nil)
        resolver(nil)
    }

    private func activatePinnedNetworking(for activeClient: AppArmorXSwiftClient, identityAlias: String?) {
        self.urlSessionDelegate = activeClient.makePinnedSessionDelegate(clientIdentityLabel: identityAlias)
        AppArmorXPinnedURLProtocol.sharedClient = activeClient
        URLProtocol.registerClass(AppArmorXPinnedURLProtocol.self)
        let selector = NSSelectorFromString("install")
        if let installer = NSClassFromString("AppArmorXPinnedSessionInstaller") as? NSObject.Type,
           installer.responds(to: selector) {
            _ = installer.perform(selector)
        }
    }

    @objc
    public func ensureKeyPair(
        _ alias: String,
        protection: String,
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        let level = AppArmorXKeyProtection(rawValue: protection) ?? .hardwarePreferred
        Task {
            do {
                let meta = try await client.ensureKey(alias: alias, protection: level)
                let pubCount = Int(meta.publicKeyDer.size)
                var bytes = [UInt8](repeating: 0, count: pubCount)
                for i in 0..<pubCount {
                    bytes[i] = UInt8(bitPattern: meta.publicKeyDer.get(index: Int32(i)))
                }
                resolver(Data(bytes).base64EncodedString())
            } catch {
                rejecter("E_VAULT_KEY", error.localizedDescription, error)
            }
        }
    }

    @objc
    public func signWithVault(
        _ alias: String,
        payloadBase64: String,
        promptTitle: String?,
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        guard let payload = Data(base64Encoded: payloadBase64, options: .ignoreUnknownCharacters) else {
            rejecter("E_INVALID_BASE64", "Invalid Base64 payload", nil)
            return
        }
        Task {
            do {
                let res = try await client.sign(alias: alias, payload: payload, promptTitle: promptTitle)
                let sigCount = Int(res.signatureDer.size)
                var bytes = [UInt8](repeating: 0, count: sigCount)
                for i in 0..<sigCount {
                    bytes[i] = UInt8(bitPattern: res.signatureDer.get(index: Int32(i)))
                }
                resolver(Data(bytes).base64EncodedString())
            } catch {
                rejecter("E_VAULT_SIGN", error.localizedDescription, error)
            }
        }
    }

    @objc
    public func encryptWithVault(
        _ alias: String,
        plaintextBase64: String,
        associatedDataBase64: String?,
        protection: String,
        promptTitle: String?,
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        guard let plaintext = Data(base64Encoded: plaintextBase64, options: .ignoreUnknownCharacters) else {
            rejecter("E_INVALID_BASE64", "Invalid Base64 plaintext", nil)
            return
        }
        let aad = associatedDataBase64.flatMap { Data(base64Encoded: $0, options: .ignoreUnknownCharacters) } ?? Data()
        let level = AppArmorXKeyProtection(rawValue: protection) ?? .hardwarePreferred
        Task {
            do {
                let cipher = try await client.encrypt(
                    alias: alias,
                    plaintext: plaintext,
                    associatedData: aad,
                    protection: level,
                    promptTitle: promptTitle
                )
                resolver(cipher.base64EncodedString())
            } catch {
                rejecter("E_VAULT_ENCRYPT", error.localizedDescription, error)
            }
        }
    }

    @objc
    public func decryptWithVault(
        _ alias: String,
        ciphertextBase64: String,
        associatedDataBase64: String?,
        promptTitle: String?,
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        guard let ciphertext = Data(base64Encoded: ciphertextBase64, options: .ignoreUnknownCharacters) else {
            rejecter("E_INVALID_BASE64", "Invalid Base64 ciphertext", nil)
            return
        }
        let aad = associatedDataBase64.flatMap { Data(base64Encoded: $0, options: .ignoreUnknownCharacters) } ?? Data()
        Task {
            do {
                let plain = try await client.decrypt(
                    alias: alias,
                    ciphertext: ciphertext,
                    associatedData: aad,
                    promptTitle: promptTitle
                )
                resolver(plain.base64EncodedString())
            } catch {
                rejecter("E_VAULT_DECRYPT", error.localizedDescription, error)
            }
        }
    }

    @objc
    public func attestRequest(
        _ method: String,
        canonicalPathWithQuery: String,
        bodyBase64: String,
        epochSeconds: NSNumber,
        nonceUuid: String,
        resolver: @escaping (Any?) -> Void,
        rejecter: @escaping (String, String, Error?) -> Void
    ) {
        guard let client else {
            rejecter("E_NOT_INITIALIZED", "Call AppArmorX.initialize() first", nil)
            return
        }
        let body = bodyBase64.isEmpty
            ? Data()
            : (Data(base64Encoded: bodyBase64, options: .ignoreUnknownCharacters) ?? Data())
        Task {
            do {
                let env = try await client.attestRequest(
                    method: method,
                    canonicalPathWithQuery: canonicalPathWithQuery,
                    body: body,
                    epochSeconds: epochSeconds.int64Value,
                    nonceUuid: nonceUuid
                )
                resolver([
                    "outcome": env.outcome,
                    "platform": env.platform,
                    "tokenOrAssertion": env.tokenOrAssertion as Any,
                    "keyId": env.keyId as Any,
                    "timestamp": env.timestamp,
                    "nonce": env.nonce,
                    "requestHash": env.requestHash,
                    "errorReason": env.errorReason as Any,
                ])
            } catch {
                rejecter("E_ATTEST", error.localizedDescription, error)
            }
        }
    }

    @objc
    public static func makePinnedSessionConfiguration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.default
        config.protocolClasses = [AppArmorXPinnedURLProtocol.self] + (config.protocolClasses ?? [])
        return config
    }
}

/// URLProtocol intercepting pinned-host HTTPS requests and forwarding them over AppArmorX's
/// `AppArmorXURLSessionDelegate` for SPKI pin and mTLS enforcement.
public final class AppArmorXPinnedURLProtocol: URLProtocol, URLSessionDataDelegate {
    private static let handledKey = "com.apparmorx.reactnative.handled"
    public static var sharedClient: AppArmorXSwiftClient?

    private var dataTask: URLSessionDataTask?
    private var pinnedSession: URLSession?

    public override class func canInit(with request: URLRequest) -> Bool {
        guard property(forKey: handledKey, in: request) == nil,
              let url = request.url,
              url.scheme?.lowercased() == "https",
              let host = url.host,
              let client = sharedClient else {
            return false
        }
        return !client.activePins(forHost: host).isEmpty
    }

    public override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    public override func startLoading() {
        guard let mutable = (request as NSURLRequest).mutableCopy() as? NSMutableURLRequest,
              let activeClient = Self.sharedClient else {
            client?.urlProtocol(self, didFailWithError: NSError(domain: "AppArmorX", code: -1))
            return
        }
        URLProtocol.setProperty(true, forKey: Self.handledKey, in: mutable)
        let session = activeClient.pinnedURLSession(configuration: .ephemeral)
        self.pinnedSession = session
        let task = session.dataTask(with: mutable as URLRequest) { [weak self] data, response, error in
            guard let self else { return }
            if let error {
                self.client?.urlProtocol(self, didFailWithError: error)
                return
            }
            if let response {
                self.client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            }
            if let data {
                self.client?.urlProtocol(self, didLoad: data)
            }
            self.client?.urlProtocolDidFinishLoading(self)
        }
        self.dataTask = task
        task.resume()
    }

    public override func stopLoading() {
        dataTask?.cancel()
        pinnedSession?.invalidateAndCancel()
        dataTask = nil
        pinnedSession = nil
    }
}
