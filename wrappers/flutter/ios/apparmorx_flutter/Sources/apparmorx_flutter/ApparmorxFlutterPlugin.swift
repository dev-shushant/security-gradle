import Flutter
import UIKit
import AppArmorX

public final class ApparmorxFlutterPlugin: NSObject, FlutterPlugin, FlutterStreamHandler {
    private var client: AppArmorXSwiftClient?
    private var screenShield: AppArmorXScreenShield?
    private var postureTask: Task<Void, Never>?
    private var postureIntervalSeconds: TimeInterval = 5.0

    public static func register(with registrar: FlutterPluginRegistrar) {
        let channel = FlutterMethodChannel(name: "com.apparmorx.flutter/bridge", binaryMessenger: registrar.messenger())
        let eventChannel = FlutterEventChannel(name: "com.apparmorx.flutter/posture", binaryMessenger: registrar.messenger())
        let instance = ApparmorxFlutterPlugin()
        registrar.addMethodCallDelegate(instance, channel: channel)
        eventChannel.setStreamHandler(instance)
    }

    public func onListen(withArguments arguments: Any?, eventSink events: @escaping FlutterEventSink) -> FlutterError? {
        postureTask?.cancel()
        guard let client else { return nil }
        let stream = client.postureStream(intervalSeconds: postureIntervalSeconds)
        postureTask = Task {
            for await summary in stream {
                let payload = self.summaryToDict(summary)
                await MainActor.run {
                    events(payload)
                }
            }
        }
        return nil
    }

    public func onCancel(withArguments arguments: Any?) -> FlutterError? {
        postureTask?.cancel()
        postureTask = nil
        return nil
    }

    public func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        switch call.method {
        case "initialize":
            let args = call.arguments as? [String: Any] ?? [:]
            let pubKey = args["ed25519PublicKey"] as? String ?? ""
            let bundleId = args["expectedPackageOrBundleId"] as? String
            let teamId = args["expectedTeamId"] as? String
            let remoteUrl = args["remoteManifestUrl"] as? String ?? ""
            let identityAlias = args["clientIdentityAlias"] as? String
            let antiPtrace = args["antiPtraceHardening"] as? Bool ?? false
            let killHooking = args["killOnConfirmedHooking"] as? Bool ?? false
            let enableShield = args["enableScreenShield"] as? Bool ?? false
            let telemetryEndpoint = args["telemetryEndpoint"] as? String ?? ""
            let telemetryHmacKey = args["telemetryHmacKey"] as? String ?? ""
            let intervalMs = (args["postureIntervalMs"] as? NSNumber)?.doubleValue ?? 5000.0
            self.postureIntervalSeconds = max(0.25, intervalMs / 1000.0)

            let configured = AppArmorXSwiftClient.configure(
                ed25519PublicKey: pubKey,
                expectedBundleId: bundleId ?? Bundle.main.bundleIdentifier,
                expectedTeamId: teamId,
                remoteManifestUrl: remoteUrl,
                clientIdentityLabel: identityAlias,
                antiPtraceHardening: antiPtrace,
                killOnConfirmedHooking: killHooking,
                telemetryEndpoint: telemetryEndpoint,
                telemetryHmacKey: telemetryHmacKey
            )
            self.client = configured
            if enableShield {
                Task { @MainActor in
                    let shield = self.screenShield ?? AppArmorXScreenShield()
                    shield.start()
                    self.screenShield = shield
                }
            } else {
                Task { @MainActor in
                    self.screenShield?.stop()
                }
            }
            result(nil)

        case "setScreenShieldEnabled":
            let enabled = call.arguments as? Bool ?? false
            Task { @MainActor in
                if enabled {
                    let shield = self.screenShield ?? AppArmorXScreenShield()
                    shield.start()
                    self.screenShield = shield
                } else {
                    self.screenShield?.stop()
                }
            }
            result(nil)

        case "dispose":
            postureTask?.cancel()
            postureTask = nil
            client?.close()
            client = nil
            Task { @MainActor in
                self.screenShield?.stop()
                self.screenShield = nil
            }
            result(nil)

        case "scanPosture":
            guard let client else {
                result(FlutterError(code: "E_NOT_INITIALIZED", message: "Call initialize first", details: nil))
                return
            }
            result(summaryToDict(client.scanPosture()))

        case "applySignedPinManifest":
            guard let client, let data = call.arguments as? FlutterStandardTypedData else {
                result(false)
                return
            }
            result(client.applySignedPinManifest(data.data))

        case "applySignedPolicy":
            guard let client, let data = call.arguments as? FlutterStandardTypedData else {
                result(false)
                return
            }
            result(client.applySignedPolicy(data.data))

        case "refreshPins":
            guard let client else {
                result(FlutterError(code: "E_NOT_INITIALIZED", message: "Call initialize first", details: nil))
                return
            }
            let force = call.arguments as? Bool ?? true
            Task {
                do {
                    let ok = try await client.refreshPins(force: force)
                    await MainActor.run { result(ok) }
                } catch {
                    await MainActor.run {
                        result(FlutterError(code: "E_REFRESH_PINS", message: error.localizedDescription, details: nil))
                    }
                }
            }

        case "getActivePinsForHost":
            guard let client, let host = call.arguments as? String else {
                result([String]())
                return
            }
            result(client.activePins(forHost: host))

        case "getAllActivePins":
            guard let client,
                  let manifest = client.bridge.effectiveManifest(),
                  !manifest.emergencyBypassAllPins else {
                result([String: [String]]())
                return
            }
            var map: [String: [String]] = [:]
            for rule in manifest.rules {
                map[rule.hostPattern.lowercased()] = rule.spkiSha256Pins
            }
            result(map)

        case "ensureKeyPair":
            guard let client else {
                result(FlutterError(code: "E_NOT_INITIALIZED", message: "Call initialize first", details: nil))
                return
            }
            let args = call.arguments as? [String: Any] ?? [:]
            let alias = args["alias"] as? String ?? ""
            let protection = AppArmorXKeyProtection(rawValue: args["protectionLevel"] as? String ?? "HARDWARE_PREFERRED") ?? .hardwarePreferred
            Task {
                do {
                    let meta = try await client.ensureKey(alias: alias, protection: protection)
                    let count = Int(meta.publicKeyDer.size)
                    var bytes = [UInt8](repeating: 0, count: count)
                    for i in 0..<count {
                        bytes[i] = UInt8(bitPattern: meta.publicKeyDer.get(index: Int32(i)))
                    }
                    await MainActor.run {
                        result(FlutterStandardTypedData(bytes: Data(bytes)))
                    }
                } catch {
                    await MainActor.run {
                        result(FlutterError(code: "E_VAULT_KEY", message: error.localizedDescription, details: nil))
                    }
                }
            }

        case "signWithVault":
            guard let client else {
                result(FlutterError(code: "E_NOT_INITIALIZED", message: "Call initialize first", details: nil))
                return
            }
            let args = call.arguments as? [String: Any] ?? [:]
            let alias = args["alias"] as? String ?? ""
            let payload = (args["payload"] as? FlutterStandardTypedData)?.data ?? Data()
            let promptTitle = args["promptTitle"] as? String
            Task {
                do {
                    let res = try await client.sign(alias: alias, payload: payload, promptTitle: promptTitle)
                    let count = Int(res.signatureDer.size)
                    var bytes = [UInt8](repeating: 0, count: count)
                    for i in 0..<count {
                        bytes[i] = UInt8(bitPattern: res.signatureDer.get(index: Int32(i)))
                    }
                    await MainActor.run {
                        result(FlutterStandardTypedData(bytes: Data(bytes)))
                    }
                } catch {
                    await MainActor.run {
                        result(FlutterError(code: "E_VAULT_SIGN", message: error.localizedDescription, details: nil))
                    }
                }
            }

        case "encryptWithVault":
            guard let client else {
                result(FlutterError(code: "E_NOT_INITIALIZED", message: "Call initialize first", details: nil))
                return
            }
            let args = call.arguments as? [String: Any] ?? [:]
            let alias = args["alias"] as? String ?? ""
            let plaintext = (args["plaintext"] as? FlutterStandardTypedData)?.data ?? Data()
            let aad = (args["associatedData"] as? FlutterStandardTypedData)?.data ?? Data()
            let protection = AppArmorXKeyProtection(rawValue: args["protectionLevel"] as? String ?? "HARDWARE_PREFERRED") ?? .hardwarePreferred
            let promptTitle = args["promptTitle"] as? String
            Task {
                do {
                    let cipher = try await client.encrypt(
                        alias: alias,
                        plaintext: plaintext,
                        associatedData: aad,
                        protection: protection,
                        promptTitle: promptTitle
                    )
                    await MainActor.run {
                        result(FlutterStandardTypedData(bytes: cipher))
                    }
                } catch {
                    await MainActor.run {
                        result(FlutterError(code: "E_VAULT_ENCRYPT", message: error.localizedDescription, details: nil))
                    }
                }
            }

        case "decryptWithVault":
            guard let client else {
                result(FlutterError(code: "E_NOT_INITIALIZED", message: "Call initialize first", details: nil))
                return
            }
            let args = call.arguments as? [String: Any] ?? [:]
            let alias = args["alias"] as? String ?? ""
            let ciphertext = (args["ciphertext"] as? FlutterStandardTypedData)?.data ?? Data()
            let aad = (args["associatedData"] as? FlutterStandardTypedData)?.data ?? Data()
            let promptTitle = args["promptTitle"] as? String
            Task {
                do {
                    let plain = try await client.decrypt(
                        alias: alias,
                        ciphertext: ciphertext,
                        associatedData: aad,
                        promptTitle: promptTitle
                    )
                    await MainActor.run {
                        result(FlutterStandardTypedData(bytes: plain))
                    }
                } catch {
                    await MainActor.run {
                        result(FlutterError(code: "E_VAULT_DECRYPT", message: error.localizedDescription, details: nil))
                    }
                }
            }

        case "attestRequest":
            guard let client else {
                result(FlutterError(code: "E_NOT_INITIALIZED", message: "Call initialize first", details: nil))
                return
            }
            let args = call.arguments as? [String: Any] ?? [:]
            let method = args["method"] as? String ?? "GET"
            let path = args["canonicalPathWithQuery"] as? String ?? "/"
            let body = (args["bodyBytes"] as? FlutterStandardTypedData)?.data ?? Data()
            let epoch = (args["epochSeconds"] as? NSNumber)?.int64Value ?? Int64(Date().timeIntervalSince1970)
            let nonce = args["nonceUuid"] as? String ?? UUID().uuidString.lowercased()
            Task {
                do {
                    let env = try await client.attestRequest(
                        method: method,
                        canonicalPathWithQuery: path,
                        body: body,
                        epochSeconds: epoch,
                        nonceUuid: nonce
                    )
                    await MainActor.run {
                        result([
                            "outcome": env.outcome,
                            "platform": env.platform,
                            "tokenOrAssertion": env.tokenOrAssertion as Any,
                            "keyId": env.keyId as Any,
                            "timestamp": env.timestamp,
                            "nonce": env.nonce,
                            "requestHash": env.requestHash,
                            "errorReason": env.errorReason as Any,
                        ])
                    }
                } catch {
                    await MainActor.run {
                        result(FlutterError(code: "E_ATTEST", message: error.localizedDescription, details: nil))
                    }
                }
            }

        default:
            result(FlutterMethodNotImplemented)
        }
    }

    private func summaryToDict(_ posture: ApplePostureSummary) -> [String: Any] {
        [
            "state": posture.state,
            "policySequence": posture.policySequence,
            "generatedAtEpochMs": posture.generatedAtEpochMs,
            "evidence": posture.evidence.map { item in
                [
                    "checkId": item.checkId,
                    "engine": "APPLE_NATIVE",
                    "status": item.status,
                    "reasonCode": item.reasonCode as Any,
                    "isAdvisory": item.isAdvisory,
                    "timestampEpochMs": item.timestampEpochMs,
                ]
            },
        ]
    }
}
