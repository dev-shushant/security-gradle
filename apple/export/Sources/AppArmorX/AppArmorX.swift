import Foundation
import Security
import AppArmorXCore
#if canImport(UIKit)
import UIKit
#endif

public enum AppArmorXKeyProtection: String, Sendable {
    case hardwarePreferred = "HARDWARE_PREFERRED"
    case hardwareStrict = "HARDWARE_STRICT"
    case biometryCurrentSet = "BIOMETRY_CURRENT_SET"
    case softwareAllowed = "SOFTWARE_ALLOWED"
}

/// Native Swift wrapper around `AppArmorXCore.xcframework` providing minimal 1-line configuration,
/// pinned + mTLS `URLSession`, continuous `AsyncStream` RASP posture monitoring, Secure Enclave
/// signing & ECIES encryption, App Attest assertions, and opt-in screen-capture shielding.
public final class AppArmorXSwiftClient: @unchecked Sendable {
    public let bridge: AppArmorXApple

    private static let lock = NSLock()
    private static var _shared: AppArmorXSwiftClient?

    public static var shared: AppArmorXSwiftClient {
        lock.lock()
        defer { lock.unlock() }
        if let existing = _shared { return existing }
        let fallback = AppArmorXSwiftClient()
        _shared = fallback
        return fallback
    }

#if DEBUG
    public static let defaultDebuggable = true
#else
    public static let defaultDebuggable = false
#endif

    @discardableResult
    public static func configure(
        ed25519PublicKey: String = "",
        expectedBundleId: String? = Bundle.main.bundleIdentifier,
        expectedTeamId: String? = nil,
        remoteManifestUrl: String = "",
        clientIdentityLabel: String? = nil,
        persistentKeychain: Bool = true,
        antiPtraceHardening: Bool = false,
        killOnConfirmedHooking: Bool = false,
        debuggable: Bool = AppArmorXSwiftClient.defaultDebuggable,
        telemetryEndpoint: String = "",
        telemetryHmacKey: String = ""
    ) -> AppArmorXSwiftClient {
        let client = AppArmorXSwiftClient(
            ed25519PublicKey: ed25519PublicKey,
            expectedBundleId: expectedBundleId,
            expectedTeamId: expectedTeamId,
            remoteManifestUrl: remoteManifestUrl,
            clientIdentityLabel: clientIdentityLabel,
            persistentKeychain: persistentKeychain,
            antiPtraceHardening: antiPtraceHardening,
            killOnConfirmedHooking: killOnConfirmedHooking,
            debuggable: debuggable,
            telemetryEndpoint: telemetryEndpoint,
            telemetryHmacKey: telemetryHmacKey
        )
        lock.lock()
        _shared = client
        lock.unlock()
        return client
    }

    public init(
        ed25519PublicKey: String = "",
        expectedBundleId: String? = Bundle.main.bundleIdentifier,
        expectedTeamId: String? = nil,
        remoteManifestUrl: String = "",
        clientIdentityLabel: String? = nil,
        persistentKeychain: Bool = true,
        antiPtraceHardening: Bool = false,
        killOnConfirmedHooking: Bool = false,
        debuggable: Bool = AppArmorXSwiftClient.defaultDebuggable,
        telemetryEndpoint: String = "",
        telemetryHmacKey: String = ""
    ) {
        self.bridge = AppArmorXApple(
            ed25519PublicKey: ed25519PublicKey,
            expectedBundleId: expectedBundleId,
            expectedTeamId: expectedTeamId,
            remoteManifestUrl: remoteManifestUrl,
            clientIdentityLabel: clientIdentityLabel,
            persistentKeychain: persistentKeychain,
            antiPtraceHardening: antiPtraceHardening,
            killOnConfirmedHooking: killOnConfirmedHooking,
            debuggable: debuggable,
            telemetryEndpoint: telemetryEndpoint,
            telemetryHmacKey: telemetryHmacKey
        )
    }

    public func scanPosture() -> ApplePostureSummary {
        bridge.scanPosture()
    }

    public func flushTelemetry() async throws {
        try await bridge.flushTelemetry()
    }

    public func close() {
        bridge.close()
    }

    public func postureStream(intervalSeconds: TimeInterval = 5.0) -> AsyncStream<ApplePostureSummary> {
        let clampedInterval = max(0.1, intervalSeconds)
        return AsyncStream { continuation in
            let task = Task {
                while !Task.isCancelled {
                    continuation.yield(self.scanPosture())
                    try? await Task.sleep(nanoseconds: UInt64(clampedInterval * 1_000_000_000))
                }
                continuation.finish()
            }
            continuation.onTermination = { _ in
                task.cancel()
            }
        }
    }

    public func applySignedPinManifest(_ data: Data) -> Bool {
        bridge.applySignedPinManifest(envelopeBytes: data.toKotlinByteArray())
    }

    public func refreshPins(force: Bool = true) async throws -> Bool {
        try await bridge.refreshPins(force: force).boolValue
    }

    public func applySignedPolicy(_ data: Data) -> Bool {
        bridge.applySignedPolicy(envelopeBytes: data.toKotlinByteArray())
    }

    public func activePins(forHost host: String) -> [String] {
        bridge.activePinsForHost(host: host)
    }

    public func makePinnedSessionDelegate(clientIdentityLabel: String? = nil) -> AppArmorXURLSessionDelegate {
        AppArmorXURLSessionDelegate(
            client: self,
            clientIdentityLabel: clientIdentityLabel ?? bridge.clientIdentityLabel
        )
    }

    public func pinnedURLSession(
        configuration: URLSessionConfiguration = .default,
        clientIdentityLabel: String? = nil
    ) -> URLSession {
        URLSession(
            configuration: configuration,
            delegate: makePinnedSessionDelegate(clientIdentityLabel: clientIdentityLabel),
            delegateQueue: nil
        )
    }

    public func ensureKey(
        alias: String,
        protection: AppArmorXKeyProtection = .hardwarePreferred
    ) async throws -> KeyMetadata {
        try await bridge.ensureKey(alias: alias, protectionName: protection.rawValue)
    }

    public func sign(
        alias: String,
        payload: Data,
        promptTitle: String? = nil
    ) async throws -> SignatureResult {
        try await bridge.sign(
            alias: alias,
            payload: payload.toKotlinByteArray(),
            promptTitle: promptTitle
        )
    }

    public func encrypt(
        alias: String,
        plaintext: Data,
        associatedData: Data = Data(),
        protection: AppArmorXKeyProtection = .hardwarePreferred,
        promptTitle: String? = nil
    ) async throws -> Data {
        let encrypted = try await bridge.encrypt(
            alias: alias,
            plaintext: plaintext.toKotlinByteArray(),
            associatedData: associatedData.toKotlinByteArray(),
            protectionName: protection.rawValue,
            promptTitle: promptTitle
        )
        return encrypted.ciphertext.toData()
    }

    public func decrypt(
        alias: String,
        ciphertext: Data,
        associatedData: Data = Data(),
        promptTitle: String? = nil
    ) async throws -> Data {
        let plain = try await bridge.decrypt(
            alias: alias,
            ciphertext: ciphertext.toKotlinByteArray(),
            associatedData: associatedData.toKotlinByteArray(),
            promptTitle: promptTitle
        )
        return plain.toData()
    }

    public func bootstrapAttestKey(challengeHash32Bytes: Data) async throws -> AppleBootstrapAttestResult {
        try await bridge.bootstrapAttestKey(challengeHash32Bytes: challengeHash32Bytes.toKotlinByteArray())
    }

    public func attestRequest(
        method: String,
        canonicalPathWithQuery: String,
        body: Data = Data(),
        epochSeconds: Int64 = Int64(Date().timeIntervalSince1970),
        nonceUuid: String = UUID().uuidString.lowercased()
    ) async throws -> AppleAttestEnvelope {
        try await bridge.attestRequest(
            method: method,
            canonicalPathWithQuery: canonicalPathWithQuery,
            bodyBytes: body.toKotlinByteArray(),
            epochSeconds: epochSeconds,
            nonceUuid: nonceUuid
        )
    }
}

public final class AppArmorXURLSessionDelegate: NSObject, URLSessionDelegate {
    private let client: AppArmorXSwiftClient
    private let clientIdentityLabel: String?

    public init(client: AppArmorXSwiftClient, clientIdentityLabel: String? = nil) {
        self.client = client
        self.clientIdentityLabel = clientIdentityLabel
    }

    public func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        let method = challenge.protectionSpace.authenticationMethod
        if method == NSURLAuthenticationMethodClientCertificate {
            let decision = DarwinPinningEvaluator.shared.evaluateChallenge(
                challenge: challenge,
                manifest: client.bridge.effectiveManifest(),
                failureMode: PinFailureMode.failClosed,
                nowEpochSec: Int64(Date().timeIntervalSince1970),
                clientIdentityLabel: clientIdentityLabel
            )
            let disposition = URLSession.AuthChallengeDisposition(rawValue: Int(decision.disposition))
                ?? .cancelAuthenticationChallenge
            completionHandler(disposition, decision.credential)
            return
        }

        guard method == NSURLAuthenticationMethodServerTrust,
              challenge.protectionSpace.serverTrust != nil else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        guard let manifest = client.bridge.effectiveManifest() else {
            completionHandler(.performDefaultHandling, nil)
            return
        }

        let decision = DarwinPinningEvaluator.shared.evaluateChallenge(
            challenge: challenge,
            manifest: manifest,
            failureMode: PinFailureMode.failClosed,
            nowEpochSec: Int64(Date().timeIntervalSince1970),
            clientIdentityLabel: clientIdentityLabel
        )
        let disposition = URLSession.AuthChallengeDisposition(rawValue: Int(decision.disposition))
            ?? .cancelAuthenticationChallenge
        completionHandler(disposition, decision.credential)
    }
}

#if canImport(UIKit)
@MainActor
public final class AppArmorXScreenShield {
    private var capturedObserver: NSObjectProtocol?
    private var backgroundObserver: NSObjectProtocol?
    private var foregroundObserver: NSObjectProtocol?
    private weak var blurView: UIVisualEffectView?

    public init() {}

    public func start() {
        stop()
        let center = NotificationCenter.default
        capturedObserver = center.addObserver(
            forName: UIScreen.capturedDidChangeNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.syncOverlay() }
        }
        backgroundObserver = center.addObserver(
            forName: UIApplication.willResignActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.showOverlay() }
        }
        foregroundObserver = center.addObserver(
            forName: UIApplication.didBecomeActiveNotification,
            object: nil,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor in self?.syncOverlay() }
        }
        syncOverlay()
    }

    public func stop() {
        let center = NotificationCenter.default
        capturedObserver.map { center.removeObserver($0) }
        backgroundObserver.map { center.removeObserver($0) }
        foregroundObserver.map { center.removeObserver($0) }
        capturedObserver = nil
        backgroundObserver = nil
        foregroundObserver = nil
        hideOverlay()
    }

    private func syncOverlay() {
        let isCaptured = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .contains { $0.screen.isCaptured }
        if isCaptured {
            showOverlay()
        } else {
            hideOverlay()
        }
    }

    private func showOverlay() {
        guard blurView == nil,
              let window = UIApplication.shared.connectedScenes
                  .compactMap({ $0 as? UIWindowScene })
                  .flatMap({ $0.windows })
                  .first(where: { $0.isKeyWindow }) else {
            return
        }
        let view = UIVisualEffectView(effect: UIBlurEffect(style: .systemUltraThinMaterialDark))
        view.frame = window.bounds
        view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        window.addSubview(view)
        blurView = view
    }

    private func hideOverlay() {
        blurView?.removeFromSuperview()
        blurView = nil
    }
}
#endif

private extension Data {
    func toKotlinByteArray() -> KotlinByteArray {
        let array = KotlinByteArray(size: Int32(count))
        for (index, byte) in enumerated() {
            array.set(index: Int32(index), value: Int8(bitPattern: byte))
        }
        return array
    }
}

private extension KotlinByteArray {
    func toData() -> Data {
        var bytes = [UInt8](repeating: 0, count: Int(size))
        for i in 0..<Int(size) {
            bytes[i] = UInt8(bitPattern: get(index: Int32(i)))
        }
        return Data(bytes)
    }
}
