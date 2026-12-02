# AppArmorX v2 Multiplatform Developer Guide

**Author & Maintainer:** Shushant Tiwari (`com.apparmorx`) · **License:** Apache-2.0

AppArmorX v2 provides a single Kotlin Multiplatform (KMP) security core serving five mobile ecosystems alongside an open-source JVM verification SDK — designed around **minimal 1-line host integration**, zero install caps, zero forced telemetry, and fail-closed `CLEAR` / `DETECTED` / `UNAVAILABLE` evidence semantics.

---

## 1. Kotlin Multiplatform / Compose Multiplatform (`:sdk`)

### Android (1-line init + automatic Gradle plugin policy loading)

If the `com.apparmorx.security` Gradle plugin is applied to the app module, `AppArmorX.initAndroid(this)` automatically reads `assets/apparmorx/policy.properties` (signer pins, payload digests, hooks, and enforcement policy) and persists signed pin manifests in `noBackupFilesDir`.

```kotlin
// Application.onCreate() — 1 line
AppArmorX.initAndroid(this) {
    remoteManifestUrl = "https://cdn.example.com/apparmorx/pins.json"
    playIntegrityCloudProjectNumber = 123456789012L
}

// Anywhere in shared commonMain code:
val posture = AppArmorX.scan()
when (posture.state) {
    ProtectionState.READY -> Unit
    ProtectionState.RESTRICTED -> showSecurityBlock()
    ProtectionState.INDETERMINATE, ProtectionState.CHECKING -> handleIndeterminate()
}

// Pre-configured Ktor 3.x client: Ed25519 SPKI pinning + mTLS + near-expiry refresh + request attestation
val response = AppArmorX.httpClient.post("https://api.example.com/v1/payments") {
    setBody(payloadJson)
}
```

### Apple / iOS (`initApple`)

```kotlin
AppArmorX.initApple {
    ed25519PublicKey = "MCowBQYDK2VwAyEA..."
    remoteManifestUrl = "https://cdn.example.com/apparmorx/pins.json"
}
```

### Hardware Key Vault (Signing, AES-256-GCM / ECIES Encryption & Internal Biometrics)

- **Android:** AES-256-GCM & ECDSA inside StrongBox / TEE with internal API 28+ `BiometricPrompt` orchestration when `KeyProtectionLevel.BIOMETRY_CURRENT_SET` is requested (tracks foreground `Activity` automatically).
- **iOS:** Secure Enclave / Keychain ECIES-AES-GCM (`SecKeyCreateEncryptedData`) and ECDSA signing.

```kotlin
val enc = client.vault.encrypt(
    alias = "session-secret",
    plaintext = secretBytes,
    associatedData = userId.encodeToByteArray(),
    protection = KeyProtectionLevel.BIOMETRY_CURRENT_SET,
    promptConfig = BiometricPromptConfig(title = "Confirm transaction"),
).getOrThrow()
```

### OpenTelemetry OTLP Telemetry (`:core:telemetry`)

Disabled unless you supply an explicit HTTPS `endpoint`:

```kotlin
val sink = OtlpTelemetrySink(
    endpoint = "https://otel.example.com/v1/logs",
    dispatcher = dispatcher,
    applicationId = "com.example.app",
    hmacKey = hmacSecret,
)
```

---

## 2. Native iOS (`apple/export` SwiftPM + `AppArmorXCore.xcframework`)

Build the release XCFramework locally:

```bash
./gradlew :apple:export:assembleAppArmorXCoreReleaseXCFramework --configuration-cache
```

Reference `apple/export` as a Swift Package in Xcode (`iOS 15.0+`):

```swift
import AppArmorX

// 1-line configuration (in App.init / didFinishLaunching)
AppArmorXSwiftClient.configure(
    ed25519PublicKey: "MCowBQYDK2VwAyEA...",
    remoteManifestUrl: "https://cdn.example.com/apparmorx/pins.json"
)

// Continuous posture stream + pinned/mTLS URLSession
let session = AppArmorXSwiftClient.shared.pinnedURLSession()
for await posture in AppArmorXSwiftClient.shared.postureStream(intervalSeconds: 5) {
    print(posture.state)
}
```

---

## 3. Flutter (`wrappers/flutter`)

```dart
import 'package:apparmorx_flutter/apparmorx_flutter.dart';

// 1-line setup: initializes native SDK, syncs active pins, and installs BoringSSL HttpOverrides.global
await AppArmorXFlutter.initialize(
  ed25519PublicKey: 'MCowBQYDK2VwAyEA...',
  remoteManifestUrl: 'https://cdn.example.com/apparmorx/pins.json',
  enableScreenShield: true,
);

// Reactive posture monitoring
AppArmorXFlutter.postureStream().listen((report) {
  debugPrint('Posture: ${report['state']}');
});

// Request-bound attestation headers or hardware AES/ECIES encryption
final headers = await AppArmorXFlutter.attestedHeadersForRequest(
  method: 'POST',
  canonicalPathWithQuery: '/v1/transfers',
  bodyBytes: body,
);
```

Uses SwiftPM (`wrappers/flutter/ios/apparmorx_flutter/Package.swift`) on iOS and `HttpClient.connectionFactory` BoringSSL OS-chain + SPKI verification in Dart.

---

## 4. React Native (`wrappers/react-native`)

Supports React Native New Architecture TurboModules (`NativeAppArmorX`) and Expo CNG (`@apparmorx/react-native/plugin`):

```ts
import { AppArmorX } from '@apparmorx/react-native';

// 1-line setup: initializes native SDK, wires OkHttp/URLProtocol pinning, and wraps fetch()
await AppArmorX.initialize({
  ed25519PublicKey: 'MCowBQYDK2VwAyEA...',
  attestedUrlPrefixes: ['https://api.example.com/v1/'],
  enableScreenShield: true,
});

// Plain fetch() now carries SPKI pinning + X-AppArmorX-* hardware attestation headers
await fetch('https://api.example.com/v1/transfers', {
  method: 'POST',
  body: JSON.stringify({ amount: 500 }),
});
```

---

## 5. Open-Source JVM Server Verification (`:verifier:jvm`)

1-call HTTP verification (`AppArmorXHttpVerifier`), standard-library Google Play Integrity API client (`PlayIntegrityGoogleApiClient`), local JWE+JWS Play Integrity unwrapping, Android Key Attestation OID `1.3.6.1.4.1.11129.2.1.17`, Apple App Attest CBOR + monotonic `signCount`, and OTLP JSON + HMAC-SHA256 verification (`OtlpTelemetryVerifier`):

```kotlin
val requestVerifier = AppArmorXRequestVerifier(
    playIntegrityVerifier = PlayIntegrityVerifier(
        expectedPackageName = "com.example.app",
        decoder = PlayIntegrityGoogleApiClient("com.example.app", accessTokenProvider = { fetchGoogleOAuthToken() }),
    ),
    androidKeyAttestationVerifier = AndroidKeyAttestationVerifier(trustedRootCertSha256Hex = setOf(googleRootSha)),
    appleAppAttestVerifier = AppleAppAttestVerifier(teamId = "TEAM123456", bundleId = "com.example.app"),
)
val httpVerifier = AppArmorXHttpVerifier(requestVerifier)

// Inside your server route / filter / JDK HttpExchange handler:
val result = httpVerifier.verifyHttpRequest(method, pathWithQuery, bodyBytes, headers)
```

See [HONEST-LIMITS.md](HONEST-LIMITS.md) and [PROBE-MATRIX.md](PROBE-MATRIX.md) for verified hardware boundaries.
