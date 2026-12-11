# AppArmorX v2 Multiplatform Developer Guide

**Author & Maintainer:** Shushant Tiwari (`com.apparmorx`) · **License:** Apache-2.0

AppArmorX v2 provides a single Kotlin Multiplatform (KMP) security core serving five mobile ecosystems alongside an open-source JVM verification SDK — designed around **minimal 1-line host integration**, zero install caps, zero forced telemetry, and fail-closed `CLEAR` / `DETECTED` / `UNAVAILABLE` evidence semantics.

---

## 1. Kotlin Multiplatform / Compose Multiplatform (`:sdk`)

### Android (1-line init + automatic Gradle plugin policy loading)

If the `com.apparmorx.security` Gradle plugin is applied to the app module, `AppArmorX.initAndroid(this)` automatically reads `assets/apparmorx/policy.properties` (signer pins, payload digests, telemetry URL/HMAC/detail/custom headers, screen protection flags `secureScreen`/`filterTouches`, opt-in hardening flags `antiPtraceHardening`/`killOnConfirmedHooking`, and enforcement policy) and persists signed pin manifests in `noBackupFilesDir`. Debuggable builds always force `antiPtraceHardening` and `killOnConfirmedHooking` to `false`.

```kotlin
// Application.onCreate() — 1 line
AppArmorX.initAndroid(this) {
    remoteManifestUrl = "https://cdn.example.com/apparmorx/pins.json"
    playIntegrityCloudProjectNumber = 123456789012L
    telemetryEndpoint = "https://otel.example.com/v1/logs" // opt-in; disabled when blank
    telemetryHmacKey = hmacSecret
    secureScreen = true // applies FLAG_SECURE & touch-obscurity filtering via AndroidScreenShield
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

// Explicit telemetry drain & resource cleanup in tests / shutdown hooks:
AppArmorX.requireCurrent().flushTelemetry()
AppArmorX.requireCurrent().close()
```

### Apple / iOS (`initApple`)

```kotlin
AppArmorX.initApple {
    ed25519PublicKey = "MCowBQYDK2VwAyEA..."
    remoteManifestUrl = "https://cdn.example.com/apparmorx/pins.json"
    telemetryEndpoint = "https://otel.example.com/v1/logs"
    telemetryHmacKey = hmacSecret
}
```

### Opt-in Telemetry Worker & Process Termination Boundaries

- **Telemetry Worker (`:core:telemetry` + `:sdk`):** Disabled unless an explicit HTTPS `telemetryEndpoint` is provided. Scans enqueue bounded JSON OTLP events onto an internal background channel (`Channel` + `OfflineEventQueue` fallback) using `JvmHttpTelemetryTransport` (`instanceFollowRedirects = false`) or the pinned Ktor client, signing exact UTF-8 bytes with `X-AppArmorX-Timestamp` and `X-AppArmorX-Signature: sha256=<hex>`.
- **`killOnConfirmedHooking` Boundary:** Remains `false` by default across every profile (`DEVELOPMENT`, `STANDARD`, `HARDENED`) and is forced `false` on debuggable builds at both build time and runtime. When explicitly enabled in release builds, it terminates the process **only** on `DETECTED` hooking/injection evidence (never on `UNAVAILABLE`/`INDETERMINATE` or root/signer findings). Because evidence is checked periodically or on lifecycle events rather than continuously, it cannot prevent an attacker action already in flight when detection fires — only further activity in the same process.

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
    remoteManifestUrl: "https://cdn.example.com/apparmorx/pins.json",
    telemetryEndpoint: "https://otel.example.com/v1/logs",
    telemetryHmacKey: hmacSecret,
    antiPtraceHardening: false,
    killOnConfirmedHooking: false // opt-in only; off in DEBUG builds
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
  telemetryEndpoint: 'https://otel.example.com/v1/logs',
  telemetryHmacKey: hmacSecret,
  postureIntervalMs: 5000,
  enableScreenShield: true,
);

// Dynamic screen-shield toggle + cleanup
await AppArmorXFlutter.setScreenShieldEnabled(true);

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

await AppArmorXFlutter.dispose();
```

Uses SwiftPM (`wrappers/flutter/ios/apparmorx_flutter/Package.swift`) on iOS, `ActivityAware` + `AndroidScreenShield` on Android, and `HttpClient.connectionFactory` BoringSSL OS-chain + SPKI verification in Dart.

---

## 4. React Native (`wrappers/react-native`)

Supports React Native New Architecture TurboModules (`NativeAppArmorX`) and Expo CNG (`@apparmorx/react-native/plugin`):

```ts
import { AppArmorX } from '@apparmorx/react-native';

// 1-line setup: initializes native SDK, wires OkHttp/URLSession pinning, and wraps fetch()
await AppArmorX.initialize({
  ed25519PublicKey: 'MCowBQYDK2VwAyEA...',
  attestedUrlPrefixes: ['https://api.example.com/v1/'],
  telemetryEndpoint: 'https://otel.example.com/v1/logs',
  telemetryHmacKey: hmacSecret,
  enableScreenShield: true,
});

await AppArmorX.setScreenShieldEnabled(true);

// Plain fetch() now carries SPKI pinning + X-AppArmorX-* hardware attestation headers
await fetch('https://api.example.com/v1/transfers', {
  method: 'POST',
  body: JSON.stringify({ amount: 500 }),
});

await AppArmorX.dispose();
```

Android wires `AndroidScreenShield` via `LifecycleEventListener`; iOS installs `RCTSetCustomNSURLSessionConfigurationProvider` via `AppArmorXPinnedSessionInstaller` so React Native's built-in `URLSession` networking honours the active SPKI `AppArmorXURLProtocol` evaluator.

---

## 5. Open-Source JVM Server Verification (`:verifier:jvm`)

1-call HTTP verification (`AppArmorXHttpVerifier`), CI/server Ed25519 keygen & signed manifest/policy creation (`AppArmorXPolicySigner`), standard-library Google Play Integrity API client (`PlayIntegrityGoogleApiClient`), local JWE+JWS Play Integrity unwrapping, Android Key Attestation OID `1.3.6.1.4.1.11129.2.1.17`, Apple App Attest CBOR + monotonic `signCount` (`JdbcAppAttestKeyRegistry`), and OTLP JSON + HMAC-SHA256 verification (`OtlpTelemetryVerifier`):

```kotlin
val signingKeys = AppArmorXPolicySigner.generateEd25519KeyPair()
val signedManifestBytes = AppArmorXPolicySigner.signPinManifest(
    privateKeyPkcs8Base64 = signingKeys.privateKeyPkcs8Base64,
    sequence = 1L,
    issuedAtEpochSec = nowSec,
    expiresAtEpochSec = nowSec + 86_400L * 47L,
    rules = listOf(PinRule("api.example.com", listOf(primaryPin, backupPin))),
)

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
