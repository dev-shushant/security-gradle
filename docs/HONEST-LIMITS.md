# Honest limits

Security claims should be falsifiable, so these are stated up front. This is the full list; the
[README](../README.md) carries a short summary.

- **Nothing here is unbypassable.** A determined attacker with kernel or hypervisor control can analyse and
  patch any client-side protection. AppArmorX raises attacker cost and gives you evidence; it does not
  make a compromised device trustworthy.
- **Client-side checks complement server-side authorisation; they never replace it.**
- **The dependency firewall covers supported rewritten call sites, not arbitrary code executing in the process.**
  A reproduced Frida payload called framework TLS APIs directly and completed a MITM request. The opt-in
  watchdog stopped the recorded attach-mode payload in its tested timing/environment, but cannot promise
  prevention of every attach attack or the action already in flight. Spawn-time injection also succeeded.
  See [VALIDATION.md](VALIDATION.md) for both results; no independent comparison with commercial products was performed.
- **Server-side decisions remain necessary for valuable operations.** `:core:attest` implements
  canonical SHA-256 request binding for Play Integrity Standard API, Android Key Attestation, and Apple
  `DCAppAttestService`, paired with `:verifier:jvm` (`RequestBindingVerifier`, `AppArmorXHttpVerifier`,
  `PlayIntegrityVerifier`, `PlayIntegrityGoogleApiClient`, `AndroidKeyAttestationVerifier`,
  `AppleAppAttestVerifier`, `OtlpTelemetryVerifier`, `HmacTelemetryVerifier`). On de-Googled /
  missing-GMS devices, Android pre-Key Attestation environments, or iOS Simulators, attestation probes
  report `AttestationResult.Unavailable` — never fabricated tokens. You must configure your real trusted
  Google/Apple root certificates, OAuth credentials, and backend risk policy.
- **iOS physical-device vs Simulator limits.** `ios-dyld-injection` and `ios-native-debugger` (`sysctl`
  `P_TRACED`) execute directly on both iOS Simulator and physical ARM64 devices. Because Simulator runs
  inside macOS (`TARGET_OS_SIMULATOR`), `ios-jailbreak-fs`, `ios-sandbox-integrity`, `ios-macho-cryptid`,
  `ios-mach-exception-ports`, and `ios-signature` report `UNAVAILABLE` on Simulator instead of coercing to
  `CLEAR`. Full `SVC #0x80` jailbreak path checks, FairPlay `LC_ENCRYPTION_INFO_64`, and provisioning
  `TeamIdentifier` verification require a real signed iOS ARM64 device build.
- **Hardware Key Vault limits.** Unentitled test binaries on iOS Simulator lack Keychain Sharing
  entitlements (`-34018 errSecMissingEntitlement`), so `persistentKeys = false` is provided strictly for
  ephemeral test verification (and `KeychainAppAttestKeyIdStore` falls back to `UserDefaults` on `-34018`)
  while production apps default to `persistentKeys = true` (`BIOMETRY_CURRENT_SET` / Secure Enclave fails
  closed on Simulator). Android StrongBox automatically falls back to TEE only under `HARDWARE_PREFERRED`,
  while `HARDWARE_STRICT` fails closed if StrongBox/TEE is absent.
- **Tested on one Android physical device family and macOS iOS Simulator.** Physical iOS code signing
  was not available locally (`0` valid code-signing identities in Keychain), and no independent third-party
  penetration test has been performed across the full KMP/iOS/Flutter/React Native matrix yet.
- **Full GOT relocation validation** is not complete; `native-relocation-integrity` covers W^X headers and
  pointer-bounds only.
- **Payload integrity** (the packaged-APK anti-tamper claim) is presence-checked plus optional digest pins;
  a signed integrity manifest over the full payload is the next planned step.
- **Unavailable is not clean.** On OEM-restricted or sandboxed devices some probes report
  `UNAVAILABLE`/`INDETERMINATE`; these only trigger enforcement if you set `enforceIndeterminate`.
- The `sample` release build uses a placeholder signer purely to exercise the packaging gate.
- Application module only: applying the `:plugin` Gradle plugin to an Android library module fails the build by design.
- **Flutter / React Native wrapper status.** React Native (`wrappers/react-native`) Node tests, `npm pack`
  tarball contents, and `AppArmorXReactNative.podspec` + `AppArmorX.podspec` Ruby syntax pass locally,
  covering canonical binding, header formatting, `fetch()` prefix interception, `AndroidScreenShield`
  wiring, `RCTSetCustomNSURLSessionConfigurationProvider` iOS `URLSession` pinning installation, and
  opt-in hardening/telemetry forwarding. Flutter (`wrappers/flutter` + `samples/flutter-app`) passes
  `flutter analyze` and `flutter test` under Flutter 3.50.1 / Dart 3.14.0, including OpenSSL SPKI DER
  extraction, live TLS `HttpServer.bindSecure` handshake checks via `AppArmorXHttpOverrides` (valid
  SPKI match, mismatch reject, untrusted-CA fail-closed), `ActivityAware`/`AndroidScreenShield` lifecycle
  wiring, and `MethodChannel`/`EventChannel` bridging. Full `flutter build apk`/`ios` and React Native
  Gradle/Metro host builds are not yet run in this workspace, and protecting the native shell does not
  obfuscate Dart snapshots (`--obfuscate`) or Hermes JS bytecode on its own. Note also that any
  app-distributed HMAC telemetry key is extractable by a reverse engineer and authenticates the endpoint
  pipeline against casual noise rather than proving an uncompromised client.
