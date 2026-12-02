<p align="center">
  <img src="docs/brand/out/social-card.png" alt="AppArmorX: Run the attack. See what leaked." width="100%">
</p>

<h3 align="center">Mobile security with zero or 1-line host integration.<br>Zero-code Android Gradle plugin · 1-line Multiplatform SDK (KMP, iOS, Flutter, React Native) · Open JVM verifier.</h3>

<p align="center">
  <a href="https://plugins.gradle.org/plugin/com.apparmorx.security"><img alt="Gradle Plugin Portal" src="https://img.shields.io/gradle-plugin-portal/v/com.apparmorx.security?label=Gradle%20Plugin%20Portal&color=1f6feb"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-3fb950"></a>
  <a href=".github/workflows/ci.yml"><img alt="CI" src="https://github.com/dev-shushant/security-gradle/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="Android minSdk 29" src="https://img.shields.io/badge/minSdk-29-3ddc84">
  <img alt="Status: pre-release" src="https://img.shields.io/badge/status-pre--release%200.1.1%20%2B%20v2%20branch-d29922">
</p>

<p align="center">
  <a href="https://plugins.gradle.org/plugin/com.apparmorx.security">Plugin Portal</a> ·
  <a href="QUICKSTART.md">Quickstart (Gradle)</a> ·
  <a href="docs/MULTIPLATFORM-GUIDE.md">Multiplatform v2 Guide</a> ·
  <a href="docs/USER-GUIDE.md">User guide</a> ·
  <a href="docs/ARCHITECTURE.md">Architecture</a> ·
  <a href="docs/VALIDATION.md">Validation</a> ·
  <a href="docs/HONEST-LIMITS.md">Honest limits</a>
</p>

---

> **v1 (`0.1.1` live on Gradle Plugin Portal):** Zero-code Android Gradle plugin adding compile-time ASM guards, external dependency JAR/AAR firewall rewriting, and 28-probe runtime protection. See [qualification evidence](docs/RELEASE-QUALIFICATION-0.1.1.md).
> **v2 (`feat/v2-multiplatform` local/source preview):** Extends AppArmorX into a reusable KMP core, 1-line SDKs (`:sdk`, SwiftPM/`XCFramework`, Flutter, React Native), 47-day Ed25519 SPKI rotation, StrongBox/Secure Enclave vault, and open `:verifier:jvm` backend attestation — kept strictly internal inside each SDK. Supported coverage and recorded limits still apply.

## Minimal or zero integration — you pick the entry point

### Option A — Android Gradle plugin (`0.1.1`, 0 lines of app code)

```kotlin
plugins {
    id("com.android.application")
    id("com.apparmorx.security") version "0.1.1"
}
```

Published on the [Gradle Plugin Portal](https://plugins.gradle.org/plugin/com.apparmorx.security) as `com.apparmorx.security`. At build time AppArmorX rewrites bytecode across Activities, Services, Receivers, Application, and external SDK dependencies, bundles a native detection engine, derives your signer pin from `signingConfig`, and audits the packaged APK. Your source tree is never touched.

### Option B — Multiplatform Zero-Trust SDK (`feat/v2-multiplatform`, 1 line in host app)

For apps targeting **Compose Multiplatform / KMP**, **Native iOS (SwiftPM / `AppArmorXCore.xcframework`)**, **Flutter**, or **React Native**, or requiring **server-verified Play Integrity / Key Attestation / App Attest**, **47-day Ed25519 SPKI pinning**, and **Hardware Key Vault** (StrongBox / TEE / Secure Enclave + internal biometrics):

```kotlin
// KMP / Android (auto-reads bundled Gradle plugin policy.properties if present)
AppArmorX.initAndroid(this) { playIntegrityCloudProjectNumber = 123456789012L }
// Pre-configured Ktor client with SPKI pinning, mTLS, refresh & X-AppArmorX-* attestation:
AppArmorX.httpClient.post("https://api.example.com/v1/transfer") { setBody(payloadJson) }
```

```swift
// iOS SwiftPM (iOS 15+): 1-line setup + pinnedURLSession()
AppArmorXSwiftClient.configure(ed25519PublicKey: "MCowBQY...", remoteManifestUrl: "https://cdn.example.com/pins.json")
```

```dart
// Flutter: initializes native RASP/Attest/Vault, syncs pins & sets BoringSSL HttpOverrides.global
await AppArmorXFlutter.initialize(remoteManifestUrl: 'https://cdn.example.com/pins.json', enableScreenShield: true);
```

```ts
// React Native (TurboModule + Expo CNG): installs OkHttp/URLProtocol pinning & auto-attests matching fetch() URLs
await AppArmorX.initialize({ attestedUrlPrefixes: ['https://api.example.com/v1/'], enableScreenShield: true });
```

See [docs/MULTIPLATFORM-GUIDE.md](docs/MULTIPLATFORM-GUIDE.md) and [`verifier/jvm`](verifier/jvm) for backend verification (`AppArmorXHttpVerifier`).

## See it work

The demo app simulates a rogue SDK reading the clipboard, device ID and location, and switching off HTTPS
checking. The right column is the measured result on a Pixel 7 Pro.

<p align="center">
  <img src="docs/brand/out/attack-vs-block.png" alt="What a rogue SDK sees, without and with AppArmorX" width="88%">
</p>

<table align="center">
  <tr>
    <td align="center"><img src="docs/brand/shots/1-top.png" width="250" alt="Live protection status"><br><sub><b>Live status.</b> Unknown is never shown as safe.</sub></td>
    <td align="center"><img src="docs/brand/shots/2-attacks.png" width="250" alt="Attack simulator, all attacks blocked"><br><sub><b>Attack simulator.</b> Run the attack, see the result.</sub></td>
    <td align="center"><img src="docs/brand/shots/3-checks.png" width="250" alt="Per-check results"><br><sub><b>Every check.</b> Passed, detected, or couldn't run.</sub></td>
  </tr>
</table>

## How it works

<p align="center">
  <img src="docs/brand/out/architecture.png" alt="AppArmorX architecture: build-time Gradle plugin and on-device runtime" width="100%">
</p>

| Build time (Gradle) | On the device (runtime) |
|---|---|
| Verifies configured signed policy (Ed25519, rollback floor), otherwise bundled defaults | Startup gate before the first screen |
| ASM bytecode rewrite: guards + firewall rerouting | 28 checks across JVM, framework and native C++ |
| Bundles the native engine (`arm64-v8a`, `x86_64`) | Dependency firewall for SDK call sites |
| Audits the merged manifest, emits SARIF | Configurable response: observe, warn, block, finish |
| **Fails the build if required protection is missing** | One security posture across all app processes |

## What you get

| | |
|---|---|
| **Runtime self-protection** | Root, debugger and tracer attach, Frida/Xposed/Substrate artifacts, injected threads, anonymous executable memory, libc hook trampolines, SELinux state, emulator signals, APK integrity. Sensitive `/proc` reads use direct syscalls so a hooked libc cannot trivially lie to them. [All 28 checks](docs/PROBE-MATRIX.md) |
| **Three-state evidence** | `CLEAR`, `DETECTED`, `UNAVAILABLE`. A probe that could not run is **never** reported as clean |
| **Dependency firewall** | Compile-time rerouting of clipboard, device-ID, location and TLS-setup calls, including calls made inside third-party libraries |
| **Headless coverage** | Services and BroadcastReceivers are gated, not only Activities |
| **Mirage mode** (opt-in) | Random micro-delays instead of an obvious crash that tells an attacker which check fired |
| **UI protection** (opt-in) | `FLAG_SECURE` for screenshots, recording and recents; tapjacking filter |
| **Zero-config signer pin** | Derived from your release `signingConfig`, so re-signed APKs are detected |
| **DevSecOps output** | Self-contained HTML report, SARIF 2.1.0 for GitHub Code Scanning or SonarQube, manifest audit, coverage verifier, Configuration Cache compatible |
| **Optional trust & telemetry** | Hardware-backed key attestation, Play Integrity adapter, HMAC-signed reports to **your own** server. Off unless you configure it. [Telemetry](docs/TELEMETRY.md) |

### Dependency firewall

| Intercepted call | Effect |
|---|---|
| `ClipboardManager.getPrimaryClip` / `hasPrimaryClip` | returns nothing |
| `Settings.Secure` `ANDROID_ID`, `TelephonyManager.getDeviceId` / `getImei` | sanitised values |
| `LocationManager.getLastKnownLocation` | returns nothing |
| `HttpsURLConnection` hostname verifier / `SSLContext.init` | permissive verifiers and trust-all managers rejected |

## Why it exists

| Typical app-protection tooling | AppArmorX |
|---|---|
| Paid, closed source, per-app licences | Free and inspectable; the core needs no account, hosted service or Google Play |
| SDK integration: init calls, listeners, custom block screens | Gradle plugin only; consumer source is never edited |
| Third-party SDKs quietly scrape clipboard, IMEI, location | Compile-time firewall reroutes those calls |
| "Passed" when a check could not run | Unavailable is never treated as safe |
| Claims of "unbypassable" protection | None made. See [Honest limits](#honest-limits) |

## Quick start

**1. Apply the plugin** in your application module (library modules fail the build by design):

```kotlin
plugins {
    id("com.android.application")
    id("com.apparmorx.security") version "0.1.1"
}
```

Gradle uses the Plugin Portal by default. If your app declares `pluginManagement.repositories`, include
`gradlePluginPortal()` alongside `google()` and `mavenCentral()`. See [repository setup](QUICKSTART.md#1-make-the-plugin-resolvable).

**2. Build**

```bash
./gradlew assembleRelease --configuration-cache
```

**3. Open the report** at `build/reports/apparmorx/protection-report-release.html`: verdict, active layers,
overrides, manifest findings and payload digests.

**4. Pick a profile (optional).** No configuration gives you `STANDARD`.

| Profile | Response to a *confirmed* threat | Firewall | Startup gate | Screen capture block |
|---|---|---|---|---|
| `DEVELOPMENT` | observe and record only | off | off | off |
| **`STANDARD`** (default) | `BLOCK_SCREEN` | on | off | off |
| `HARDENED` | `BLOCK_SCREEN` | on | **fail-closed** | on |

```kotlin
security {
    profile.set("HARDENED")   // DEVELOPMENT | STANDARD | HARDENED
}
```

Debuggable variants never enforce a response, and unavailable evidence never triggers enforcement unless you
opt in. No profile kills the process by default. Full walkthrough: [QUICKSTART.md](QUICKSTART.md) ·
reference: [docs/USER-GUIDE.md](docs/USER-GUIDE.md).

Reading posture from code is optional:

```kotlin
when (SecurityGuard.lastObservedState()) {
    ProtectionState.READY         -> { /* verified */ }
    ProtectionState.RESTRICTED    -> { /* confirmed detection */ }
    ProtectionState.INDETERMINATE -> { /* evidence missing or stale: not "clean" */ }
    ProtectionState.CHECKING      -> { /* startup scan in progress */ }
}
```

## Verified, not assumed

- **Physical device (v1):** Pixel 7 Pro (Android 17), `connectedDebugAndroidTest` **21/21 passing**; the same 21 pass on an API 35 arm64 emulator and both API 37 clean & vulnerable headless AVDs (`AppArmorX_Clean_37`, `AppArmorX_Vuln_37`).
- **Repackaging & tampering reproduced:** re-signed a tampered APK with a different keystore; `signing-certificate` flipped `CLEAR` -> `DETECTED` live on both v1 (`sample`) and a v2 minified Release APK (`AppArmorX.initAndroid`).
- **Clean-vs-Vulnerable headless simulator matrix (Android + iOS):** [`verify-simulators-headless.py`](scripts/verify-simulators-headless.py) verified clean vs compromised states locally:
  - **Android (API 37 `user` vs `userdebug` `adb root` + `setenforce 0`):** `native-selinux` flipped `UNAVAILABLE` -> `DETECTED`, `native-frida-port` flipped `UNAVAILABLE` -> `CLEAR`, `/system/xbin/su` DAC `EACCES` stayed `UNAVAILABLE` (never coerced to `CLEAR`), `HARDWARE_PREFERRED` vault rejected emulator software keys while `SOFTWARE_ALLOWED` round-tripped ECDSA/AES-256-GCM, and `KeyAttestation` succeeded.
  - **iOS (`iPhone 18 Pro` clean vs `iPhone 18 Pro Max` launched with `DYLD_INSERT_LIBRARIES=libFridaGadgetTest.dylib` + mismatched bundle ID):** `ios-dyld-injection` and `ios-bundle-id` flipped `CLEAR` -> `DETECTED` (`RESTRICTED`), `AppArmorXTests` passed via `xcodebuild test`, and hardware-only checks (`ios-jailbreak-fs`, `ios-macho-cryptid`, `ios-signature`, `AppAttest`) stayed `UNAVAILABLE`.
- **Wrapper SDKs & local artifact matrix:** [`verify-v2-local.py`](scripts/verify-v2-local.py) verified all 60 local Maven candidate artifacts + external clean-room Gradle consumer (`:backend:test` + R8 `:android-app:assembleRelease` + config-cache), React Native `@apparmorx/react-native` (`npm test` + `npm pack`), CocoaPods lint (`ruby -c`), SwiftPM `AppArmorXCore.xcframework`, and Flutter `3.50.1` / Dart `3.14.0` (`wrappers/flutter` BoringSSL SPKI TLS + MethodChannel tests & `samples/flutter-app`).
- **Real Frida/root attack (v1), not simulated:** the firewall blocked 4/4 attacks from the app's own code; the opt-in `killOnConfirmedHooking` + `HookWatchdog` prevented a live MITM when Frida attached to a running process, and does **not** stop spawn-time injection. Both outcomes are documented together.
- **CI:** unit tests, plugin validation, lint, publish-to-Maven-Local and a minified R8 sample release build on every push.

Full log with commands and evidence: [Verification](docs/VERIFICATION.md) · [Validation](docs/VALIDATION.md) · [Status](docs/STATUS.md).

## Honest limits

Security claims should be falsifiable.

- **Nothing here is unbypassable.** An attacker with kernel or hypervisor control can patch any client-side protection. AppArmorX raises attacker cost and gives you evidence; it does not make a compromised device trustworthy.
- **Client-side checks complement server-side authorisation; they never replace it.**
- **Tested on one physical Android device family so far**, plus headless Android emulators & iOS simulators; physical iOS code-signed hardware (`AppAttest` / Secure Enclave / FairPlay `cryptid` / provisioning profile) and an independent penetration test remain untested locally.
- **Unity hosts remain unimplemented and untested.** Native wrappers for Flutter and React Native protect platform channels, pinning/TLS, and native RASP layers; they do not obfuscate Dart AOT code or JS/Hermes bundles.

The complete list, including what spawn-time injection can still do: **[docs/HONEST-LIMITS.md](docs/HONEST-LIMITS.md)**.

## Repository layout

| Module | Role |
|---|---|
| [`plugin/`](plugin) | Gradle plugin: policy verification, ASM visitors, manifest audit, SARIF, coverage verification |
| [`runtime/`](runtime) | Android library (`minSdk 24+`): initializer, scanner, firewall, enforcement, telemetry |
| [`policy/`](policy) | Pure-JVM signed-policy verification wrapper for Gradle tooling |
| [`core/`](core) | KMP Core (`model`, `policy`, `telemetry`, `pinning`, `pinning-ktor`, `vault`, `rasp-jni`, `rasp`, `attest`, `attest-ktor`) |
| [`sdk/`](sdk) · [`sdk-testing/`](sdk-testing) | Unified multiplatform `AppArmorX` entry facade and deterministic test harness |
| [`verifier/jvm/`](verifier/jvm) | Open-source JVM server verification SDK (Play Integrity, Android Key Attestation, Apple App Attest, HMAC telemetry) |
| [`apple/export/`](apple/export) | SwiftPM package and `AppArmorXCore.xcframework` with `URLSessionDelegate` pinning helper |
| [`wrappers/`](wrappers) | Flutter (`apparmorx_flutter` Pigeon + Dart BoringSSL SPKI pinning) and React Native (`@apparmorx/react-native` TurboModule + Expo CNG) |
| [`sample/`](sample) | Demo app consuming the plugin, with on-device and adversarial tests |

## Documentation

[Quickstart](QUICKSTART.md) · [User guide](docs/USER-GUIDE.md) · [Architecture & threat model](docs/ARCHITECTURE.md) ·
[Probe matrix](docs/PROBE-MATRIX.md) · [Hooking response](docs/HOOKING-RESPONSE.md) · [Telemetry](docs/TELEMETRY.md) ·
[Design specification](docs/DESIGN-SPEC.md) · [Policy format](docs/POLICY.md) · [Validation](docs/VALIDATION.md) ·
[Status](docs/STATUS.md) · [Roadmap research](docs/RESEARCH-ROADMAP.md) · [Release notes](docs/RELEASE-NOTES-v0.1.1.md) ·
[Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

## Ownership & license

Authored and maintained by **Shushant Tiwari**. Copyright 2026 Shushant Tiwari.
Licensed under the [Apache License, Version 2.0](LICENSE): free to use, modify and redistribute,
including commercially, with attribution and without a warranty.
