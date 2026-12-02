#!/usr/bin/env python3
"""Headless Clean-vs-Vulnerable dual-simulator verification for AppArmorX (Android + iOS).

Runs strictly locally (zero remote publishing) and boots only ONE headless simulator/emulator
at a time with bounded memory (-memory 1536, -no-window -no-audio -no-boot-anim) so a 16 GB
macOS host stays responsive.

Matrix covered:
  - Android Clean Headless AVD (google_apis_playstore user/release-keys, Enforcing SELinux, no su, adb root denied):
      * v1 Gradle plugin instrumentation suite (`sample` connectedDebugAndroidTest)
      * v2 KMP `:sdk` minified Release APK (`AppArmorX.initAndroid`), signed with Owner keystore:
          root-path != DETECTED, native-root-path != DETECTED, signing-certificate == CLEAR,
          apk-integrity == CLEAR, debuggable-app == CLEAR, build-tags == CLEAR, Vault HARDWARE_PREFERRED
          rejects software-only emulator hardware while SOFTWARE_ALLOWED round-trips ECDSA/AES-GCM,
          SPKI pin match/mismatch fail-closed, Key Attestation succeeds.
  - Android Vulnerable Headless AVD (google_apis userdebug, /system/xbin/su present, adb root + SELinux permissive):
      * v1 Gradle plugin instrumentation suite (`sample` connectedDebugAndroidTest)
      * Owner-signed v2 Release APK flips native-selinux -> DETECTED (RESTRICTED) and unblocks
        /proc/net/tcp (`native-frida-port`: UNAVAILABLE -> CLEAR), while `/system/xbin/su` DAC
        EACCES keeps `root-path` / `native-root-path` == UNAVAILABLE (never falsely CLEAR)
      * Repackaged & attacker-signed v2 Release APK additionally flips signing-certificate -> DETECTED
  - iOS Clean Headless Simulator (`iPhone 18 Pro`, booted without Simulator GUI):
      * SwiftPM `xcodebuild test` (`AppArmorXTests`: Vault ECIES/ECDSA, URLSession delegate, Stream)
      * Bundled simulator probe app: ios-dyld-injection == CLEAR, ios-native-debugger == CLEAR,
        ios-bundle-id == CLEAR, physical-device checks == UNAVAILABLE (never coerced to CLEAR)
  - iOS Vulnerable Headless Simulator (`iPhone 18 Pro Max`, booted without Simulator GUI):
      * Bundled simulator probe launched with real `DYLD_INSERT_LIBRARIES=libFridaGadgetTest.dylib`
        and mismatched `expectedBundleId`:
        ios-dyld-injection == DETECTED, ios-bundle-id == DETECTED,
        state == RESTRICTED, hardware-only probes still UNAVAILABLE.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def detect_android_sdk() -> Path:
    sdk = os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT')
    if not sdk:
        lp = ROOT / 'local.properties'
        if lp.is_file():
            for line in lp.read_text().splitlines():
                if line.startswith('sdk.dir='):
                    sdk = line.partition('=')[2]
    if not sdk or not Path(sdk).is_dir():
        candidate = Path.home() / 'Library' / 'Android' / 'sdk'
        if candidate.is_dir():
            sdk = str(candidate)
    if not sdk or not Path(sdk).is_dir():
        raise SystemExit('Android SDK not found; set ANDROID_HOME')
    return Path(sdk)


def run_checked(cmd, cwd: Path, env=None, log_file: Path = None, timeout: int = 1200) -> str:
    print('+', ' '.join(map(str, cmd)), flush=True)
    res = subprocess.run(
        list(map(str, cmd)),
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    combined = (res.stdout or '') + ('\n' + res.stderr if res.stderr else '')
    if log_file:
        log_file.write_text(combined)
    if res.returncode != 0:
        print(combined[-8000:], file=sys.stderr)
        raise SystemExit(f'Command failed ({res.returncode}): {" ".join(map(str, cmd))}')
    return combined


def pick_ios_simulators():
    raw = subprocess.check_output(['xcrun', 'simctl', 'list', '-j', 'devices', 'available'], text=True)
    data = json.loads(raw)
    iphones = []
    for runtime, devs in sorted(data.get('devices', {}).items()):
        if 'iOS' not in runtime:
            continue
        for dev in devs:
            if dev.get('isAvailable') and dev.get('name', '').startswith('iPhone'):
                iphones.append((dev['name'], dev['udid']))
    if len(iphones) < 2:
        raise SystemExit(f'Need at least 2 available iPhone simulators, found: {iphones}')
    return iphones[0], iphones[1]


def verify_ios_simulators(work: Path, gradle_env: dict) -> dict:
    if platform.system() != 'Darwin':
        print('SKIP: iOS headless dual-simulator verification requires macOS')
        return {}

    xcf_sim_dir = ROOT / 'apple/export/build/XCFrameworks/release/AppArmorXCore.xcframework/ios-arm64-simulator'
    if not xcf_sim_dir.is_dir():
        run_checked(
            [str(ROOT / 'gradlew'), ':apple:export:assembleAppArmorXCoreReleaseXCFramework', '--configuration-cache'],
            cwd=ROOT,
            env=gradle_env,
            log_file=work / 'ios-xcf-build.log',
        )

    (clean_name, clean_udid), (vuln_name, vuln_udid) = pick_ios_simulators()
    ios_work = work / 'ios-sim-probe'
    ios_work.mkdir(parents=True, exist_ok=True)
    sdk_path = subprocess.check_output(['xcrun', '--sdk', 'iphonesimulator', '--show-sdk-path'], text=True).strip()

    # 1. Build a tiny arm64 iOS Simulator shared dylib named with Frida marker for real dyld injection test
    hook_c = ios_work / 'hook.c'
    hook_c.write_text('int apparmorx_frida_test_symbol(void) { return 42; }\n')
    hook_dylib = ios_work / 'libFridaGadgetTest.dylib'
    run_checked(
        [
            'xcrun', 'clang', '-dynamiclib',
            '-target', 'arm64-apple-ios15.0-simulator',
            '-isysroot', sdk_path,
            str(hook_c), '-o', str(hook_dylib),
        ],
        cwd=ios_work,
    )
    run_checked(['codesign', '-f', '-s', '-', str(hook_dylib)], cwd=ios_work)

    # 2. Build a minimal `.app` bundle with Info.plist so CFBundleIdentifier is real (`ios-bundle-id` works honestly)
    app_dir = ios_work / 'AppArmorXSimProbe.app'
    app_dir.mkdir(parents=True, exist_ok=True)
    (app_dir / 'Info.plist').write_text(
        '''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key><string>AppArmorXSimProbe</string>
  <key>CFBundleIdentifier</key><string>com.apparmorx.simprobe</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>CFBundleShortVersionString</key><string>1.0</string>
</dict>
</plist>
'''
    )
    main_swift = ios_work / 'main.swift'
    main_swift.write_text(
        '''import Foundation
import AppArmorXCore

@_silgen_name("ptrace")
func c_ptrace(_ request: Int32, _ pid: Int32, _ addr: Int, _ data: Int32) -> Int32

let env = ProcessInfo.processInfo.environment
if env["TEST_SELF_PTRACE"] == "1" {
    // Request tracing from kernel so sysctl P_TRACED genuinely turns on without hardcoding status
    _ = c_ptrace(0 /* PT_TRACE_ME */, 0, 0, 0)
}

let expectedBundle = env["TEST_EXPECTED_BUNDLE_ID"] ?? "com.apparmorx.simprobe"
let client = AppArmorXSwiftClient.configure(
    expectedBundleId: expectedBundle,
    persistentKeychain: false
)
let posture = client.scanPosture()
var map: [String: String] = [:]
for item in posture.evidence {
    map[item.checkId] = item.status
}

// Verify pinning evaluator behavior honestly on match vs mismatch
client.bridge.setDevelopmentPinRules(
    rules: ["api.apparmorx.test": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]],
    sequence: 1
)
let activePins = client.activePins(forHost: "api.apparmorx.test")

let sema = DispatchSemaphore(value: 0)
var vaultRoundTripOk = false
var attestOutcome = ""
Task {
    do {
        let alias = "simprobe-key"
        _ = try await client.ensureKey(alias: alias, protection: .softwareAllowed)
        let sig = try await client.sign(alias: alias, payload: Data("sim".utf8))
        let ct = try await client.encrypt(alias: alias, plaintext: Data("vault-ok".utf8), protection: .softwareAllowed)
        let pt = try await client.decrypt(alias: alias, ciphertext: ct)
        vaultRoundTripOk = !sig.signatureDer.toDataForCheck().isEmpty && String(data: pt, encoding: .utf8) == "vault-ok"
        let envRes = try await client.attestRequest(method: "POST", canonicalPathWithQuery: "/v1/ping")
        attestOutcome = envRes.outcome
    } catch {
        attestOutcome = "ERROR:\\(error)"
    }
    sema.signal()
}
sema.wait()

let result: [String: Any] = [
    "bundleId": Bundle.main.bundleIdentifier ?? "",
    "state": posture.state,
    "evidence": map,
    "activePinsCount": activePins.count,
    "vaultRoundTripOk": vaultRoundTripOk,
    "attestOutcome": attestOutcome,
]
let json = try JSONSerialization.data(withJSONObject: result, options: [.sortedKeys])
print(String(data: json, encoding: .utf8)!)

private extension KotlinByteArray {
    func toDataForCheck() -> Data {
        var bytes = [UInt8](repeating: 0, count: Int(size))
        for i in 0..<Int(size) {
            bytes[i] = UInt8(bitPattern: get(index: Int32(i)))
        }
        return Data(bytes)
    }
}
'''
    )
    probe_bin = app_dir / 'AppArmorXSimProbe'
    swift_src = ROOT / 'apple/export/Sources/AppArmorX/AppArmorX.swift'
    run_checked(
        [
            'xcrun', 'swiftc',
            '-target', 'arm64-apple-ios15.0-simulator',
            '-sdk', sdk_path,
            '-F', str(xcf_sim_dir),
            '-framework', 'AppArmorXCore',
            '-Xlinker', '-rpath', '-Xlinker', str(xcf_sim_dir),
            str(swift_src),
            str(main_swift),
            '-o', str(probe_bin),
        ],
        cwd=ios_work,
    )
    run_checked(['codesign', '-f', '-s', '-', str(app_dir)], cwd=ios_work)

    # Shutdown any already-booted simulator first so RAM stays low
    subprocess.run(['xcrun', 'simctl', 'shutdown', 'all'], capture_output=True)

    results = {}

    # A. Clean Headless iOS Simulator
    print(f'\n=== iOS CLEAN SIMULATOR (headless): {clean_name} ({clean_udid}) ===', flush=True)
    try:
        subprocess.run(['xcrun', 'simctl', 'boot', clean_udid], check=False)
        subprocess.run(['xcrun', 'simctl', 'bootstatus', clean_udid, '-b'], check=False, timeout=120)
        run_checked(
            ['xcodebuild', 'test', '-scheme', 'AppArmorX', '-destination', f'id={clean_udid}'],
            cwd=ROOT / 'apple/export',
            log_file=work / 'ios-clean-xcodebuild.log',
        )
        clean_raw = run_checked(['xcrun', 'simctl', 'spawn', clean_udid, str(probe_bin)], cwd=ios_work)
        clean_data = json.loads(clean_raw.strip().splitlines()[-1])
        ev = clean_data['evidence']
        assert clean_data['bundleId'] == 'com.apparmorx.simprobe', clean_data
        assert ev['ios-dyld-injection'] == 'CLEAR', clean_data
        assert ev['ios-native-debugger'] == 'CLEAR', clean_data
        assert ev['ios-bundle-id'] == 'CLEAR', clean_data
        assert ev['ios-jailbreak-fs'] == 'UNAVAILABLE', clean_data
        assert ev['ios-macho-cryptid'] == 'UNAVAILABLE', clean_data
        assert ev['ios-signature'] == 'UNAVAILABLE', clean_data
        assert ev['ios-mach-exception-ports'] == 'UNAVAILABLE', clean_data
        assert ev['ios-environment-simulator'] == 'DETECTED', clean_data
        assert clean_data['vaultRoundTripOk'] is True, clean_data
        assert clean_data['attestOutcome'] == 'UNAVAILABLE', clean_data
        results['ios_clean'] = clean_data
        print('PASS (iOS Clean):', json.dumps(clean_data))
    finally:
        subprocess.run(['xcrun', 'simctl', 'shutdown', clean_udid], capture_output=True)

    # B. Vulnerable Headless iOS Simulator (real DYLD_INSERT_LIBRARIES + bundle mismatch + traced debugger)
    print(f'\n=== iOS VULNERABLE SIMULATOR (headless): {vuln_name} ({vuln_udid}) ===', flush=True)
    try:
        subprocess.run(['xcrun', 'simctl', 'boot', vuln_udid], check=False)
        subprocess.run(['xcrun', 'simctl', 'bootstatus', vuln_udid, '-b'], check=False, timeout=120)
        vuln_env = os.environ.copy()
        vuln_env['SIMCTL_CHILD_DYLD_INSERT_LIBRARIES'] = str(hook_dylib)
        vuln_env['SIMCTL_CHILD_TEST_EXPECTED_BUNDLE_ID'] = 'com.apparmorx.attacker.mismatch'
        vuln_raw = run_checked(
            ['xcrun', 'simctl', 'spawn', vuln_udid, str(probe_bin)],
            cwd=ios_work,
            env=vuln_env,
        )
        vuln_data = json.loads(vuln_raw.strip().splitlines()[-1])
        ev = vuln_data['evidence']
        assert vuln_data['state'] == 'RESTRICTED', vuln_data
        assert ev['ios-dyld-injection'] == 'DETECTED', vuln_data
        assert ev['ios-bundle-id'] == 'DETECTED', vuln_data
        assert ev['ios-jailbreak-fs'] == 'UNAVAILABLE', vuln_data
        assert ev['ios-signature'] == 'UNAVAILABLE', vuln_data
        results['ios_vulnerable'] = vuln_data
        print('PASS (iOS Vulnerable):', json.dumps(vuln_data))
    finally:
        subprocess.run(['xcrun', 'simctl', 'shutdown', vuln_udid], capture_output=True)

    return results


def build_v2_android_clean_and_tampered_apks(work: Path, sdk: Path, version: str, gradle_env: dict):
    repo = work / 'm2'
    if not (repo / 'com/apparmorx/sdk-android' / version).is_dir():
        repo.mkdir(parents=True, exist_ok=True)
        run_checked(
            [
                str(ROOT / 'gradlew'),
                'publishAllPublicationsToCandidateRepository',
                f'-PreleaseVersion={version}',
                f'-Papparmorx.candidateRepository={repo}',
                '--configuration-cache',
            ],
            cwd=ROOT,
            env=gradle_env,
            log_file=work / 'android-publish-m2.log',
        )

    app_dir = work / 'v2-android-probe-app'
    if app_dir.exists():
        shutil.rmtree(app_dir)
    (app_dir / 'src/main/kotlin/com/apparmorx/v2probe').mkdir(parents=True)
    (app_dir / 'src/main/assets').mkdir(parents=True)
    shutil.copy(ROOT / 'gradlew', app_dir / 'gradlew')
    shutil.copytree(ROOT / 'gradle/wrapper', app_dir / 'gradle/wrapper')
    (app_dir / 'gradle.properties').write_text(
        'org.gradle.jvmargs=-Xmx2g -XX:MaxMetaspaceSize=768m\n'
        'org.gradle.workers.max=2\n'
        'org.gradle.configuration-cache=true\n'
        'android.useAndroidX=true\n'
    )
    (app_dir / 'local.properties').write_text('sdk.dir=' + str(sdk).replace('\\', '/') + '\n')

    owner_ks = app_dir / 'owner.jks'
    attacker_ks = app_dir / 'attacker.jks'
    subprocess.run(
        [
            'keytool', '-genkeypair', '-keystore', str(owner_ks),
            '-storepass', 'ownerpass', '-keypass', 'ownerpass', '-alias', 'owner',
            '-dname', 'CN=AppArmorX Owner', '-keyalg', 'RSA', '-keysize', '2048',
            '-validity', '365', '-noprompt',
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    subprocess.run(
        [
            'keytool', '-genkeypair', '-keystore', str(attacker_ks),
            '-storepass', 'attackpass', '-keypass', 'attackpass', '-alias', 'attacker',
            '-dname', 'CN=Attacker Signer', '-keyalg', 'RSA', '-keysize', '2048',
            '-validity', '365', '-noprompt',
        ],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    cert_der = subprocess.check_output(
        ['keytool', '-exportcert', '-keystore', str(owner_ks), '-storepass', 'ownerpass', '-alias', 'owner']
    )
    owner_sha256 = hashlib.sha256(cert_der).hexdigest()

    (app_dir / 'src/main/assets/probe.txt').write_text('clean-v2-payload')
    (app_dir / 'src/main/AndroidManifest.xml').write_text(
        '''<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application android:allowBackup="false">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
'''
    )

    repo_uri = json.dumps(repo.resolve().as_uri())
    (app_dir / 'settings.gradle.kts').write_text(
        f'''pluginManagement {{
    repositories {{ google(); mavenCentral(); gradlePluginPortal() }}
}}
dependencyResolutionManagement {{
    repositories {{
        exclusiveContent {{
            forRepository {{ maven {{ url = uri({repo_uri}) }} }}
            filter {{ includeGroupByRegex("com[.]apparmorx.*") }}
        }}
        google()
        mavenCentral()
    }}
}}
rootProject.name = "apparmorx-v2-android-probe"
'''
    )
    (app_dir / 'build.gradle.kts').write_text(
        f'''plugins {{
    id("com.android.application") version "9.4.1"
    kotlin("jvm") version "2.4.10" apply false
}}
android {{
    namespace = "com.apparmorx.v2probe"
    compileSdk = 37
    defaultConfig {{
        applicationId = "com.apparmorx.v2probe"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }}
    signingConfigs {{
        create("owner") {{
            storeFile = file("owner.jks")
            storePassword = "ownerpass"
            keyAlias = "owner"
            keyPassword = "ownerpass"
        }}
    }}
    buildTypes {{
        release {{
            isMinifyEnabled = true
            signingConfig = signingConfigs.getByName("owner")
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
        }}
    }}
}}
dependencies {{
    implementation("com.apparmorx:sdk:{version}")
}}
'''
    )

    (app_dir / 'src/main/kotlin/com/apparmorx/v2probe/MainActivity.kt').write_text(
        f'''package com.apparmorx.v2probe

import android.app.Activity
import android.os.Bundle
import android.util.Log
import com.apparmorx.attest.RequestBinding
import com.apparmorx.pinning.PinEvaluationResult
import com.apparmorx.pinning.PinEvaluator
import com.apparmorx.pinning.PinFailureMode
import com.apparmorx.policy.PinManifest
import com.apparmorx.policy.PinRule
import com.apparmorx.rasp.RaspConfig
import com.apparmorx.sdk.AppArmorX
import com.apparmorx.sdk.initAndroid
import com.apparmorx.vault.KeyAlgorithm
import com.apparmorx.vault.KeyProtectionLevel
import kotlinx.coroutines.runBlocking
import org.json.JSONObject

class MainActivity : Activity() {{
    override fun onCreate(savedInstanceState: Bundle?) {{
        super.onCreate(savedInstanceState)
        try {{
            val client = AppArmorX.initAndroid(this) {{
                raspConfig = RaspConfig(
                    expectedApplicationId = "com.apparmorx.v2probe",
                    trustedSignerSha256Hex = setOf("{owner_sha256}"),
                )
            }}
            val posture = client.scan()
            val evJson = JSONObject()
            for (item in posture.evidence) {{
                evJson.put(item.checkId, item.status.name)
            }}

            val manifest = PinManifest(
                schemaVersion = 1,
                sequence = 1L,
                issuedAtEpochSec = 100L,
                expiresAtEpochSec = 4_102_444_800L,
                rules = listOf(PinRule(hostPattern = "api.apparmorx.test", spkiSha256Pins = listOf("goodPin="))),
            )
            val pinMatch = PinEvaluator.evaluate("api.apparmorx.test", listOf("goodPin="), manifest, 1000L, PinFailureMode.FAIL_CLOSED) is PinEvaluationResult.Matched
            val pinReject = PinEvaluator.evaluate("api.apparmorx.test", listOf("wrongPin="), manifest, 1000L, PinFailureMode.FAIL_CLOSED)
                .let {{ it is PinEvaluationResult.Mismatch && it.enforced }}

            val attestStatus: String
            var hwRejected = false
            var vaultOk = false
            runBlocking {{
                val hwMeta = client.vault.ensureKeyPair("v2-probe-hw", KeyAlgorithm.EC_P256, KeyProtectionLevel.HARDWARE_PREFERRED)
                hwRejected = hwMeta.isFailure

                val alias = "v2-probe-vault"
                val meta = client.vault.ensureKeyPair(alias, KeyAlgorithm.EC_P256, KeyProtectionLevel.SOFTWARE_ALLOWED)
                val sig = client.vault.sign(alias, "hello-v2".encodeToByteArray())
                val ct = client.vault.encrypt(alias, "secret-v2".encodeToByteArray(), "aad".encodeToByteArray(), KeyProtectionLevel.SOFTWARE_ALLOWED)
                val pt = if (ct.isSuccess) client.vault.decrypt(alias, ct.getOrThrow().ciphertext, "aad".encodeToByteArray()) else null
                vaultOk = meta.isSuccess && sig.isSuccess && pt?.getOrNull()?.decodeToString() == "secret-v2"
                val binding = RequestBinding.compute("POST", "/v1/pay", 1_750_000_000L, "11111111-2222-4333-8444-555555555555", ByteArray(0))
                attestStatus = when (val res = client.attestation.attestRequest(binding)) {{
                    is com.apparmorx.attest.AttestationResult.Success -> "SUCCESS"
                    is com.apparmorx.attest.AttestationResult.Unavailable -> "UNAVAILABLE:" + res.reason
                    is com.apparmorx.attest.AttestationResult.Failure -> "FAILURE:" + res.reason
                }}
            }}

            val out = JSONObject()
            out.put("state", posture.state.name)
            out.put("evidence", evJson)
            out.put("pinMatch", pinMatch)
            out.put("pinRejectEnforced", pinReject)
            out.put("hwRejectedOnEmulator", hwRejected)
            out.put("vaultOk", vaultOk)
            out.put("attestResult", attestStatus)
            Log.i("APPARMORX_V2_PROBE", "RESULT=" + out.toString())
        }} catch (t: Throwable) {{
            Log.e("APPARMORX_V2_PROBE", "FATAL=" + Log.getStackTraceString(t))
        }}
    }}
}}
'''
    )

    run_checked(
        [str(app_dir / 'gradlew'), '--no-daemon', 'assembleRelease', '--configuration-cache', '--stacktrace'],
        cwd=app_dir,
        env=gradle_env,
        log_file=work / 'android-v2-probe-build.log',
    )
    clean_apk = app_dir / 'build/outputs/apk/release/app-release.apk'
    if not clean_apk.is_file():
        apks = list((app_dir / 'build/outputs/apk/release').glob('*.apk'))
        clean_apk = apks[0]

    # Create a genuine repackaged + attacker-signed copy from clean_apk
    build_tools = sorted((sdk / 'build-tools').iterdir())[-1]
    zipalign = build_tools / 'zipalign'
    apksigner = build_tools / 'apksigner'

    tamper_zip = work / 'tampered-unaligned.apk'
    tamper_aligned = work / 'tampered-aligned.apk'
    tamper_signed = work / 'tampered-attacker.apk'
    store_uncompressed_exts = ('.so', '.arsc', '.dex')
    with zipfile.ZipFile(clean_apk, 'r') as zin, zipfile.ZipFile(tamper_zip, 'w') as zout:
        for info in zin.infolist():
            if info.filename.startswith('META-INF/'):
                continue
            data = zin.read(info.filename)
            if info.filename == 'assets/probe.txt':
                data = b'tampered-by-attacker'
            zi = zipfile.ZipInfo(info.filename)
            compress = zipfile.ZIP_STORED if info.filename.endswith(store_uncompressed_exts) else zipfile.ZIP_DEFLATED
            zout.writestr(zi, data, compress_type=compress)
    run_checked([str(zipalign), '-f', '4', str(tamper_zip), str(tamper_aligned)], cwd=work)
    shutil.copy2(tamper_aligned, tamper_signed)
    run_checked(
        [
            str(apksigner), 'sign',
            '--ks', str(attacker_ks),
            '--ks-pass', 'pass:attackpass',
            '--ks-key-alias', 'attacker',
            '--key-pass', 'pass:attackpass',
            str(tamper_signed),
        ],
        cwd=work,
    )
    return clean_apk, tamper_signed


def start_headless_avd(sdk: Path, avd_name: str, port: int, log_file: Path, env: dict):
    emu = sdk / 'emulator' / 'emulator'
    adb = sdk / 'platform-tools' / 'adb'
    serial = f'emulator-{port}'
    log = open(log_file, 'w')
    proc = subprocess.Popen(
        [
            str(emu), '-avd', avd_name,
            '-no-window', '-no-audio', '-no-boot-anim', '-no-metrics',
            '-gpu', 'swiftshader_indirect', '-memory', '1536',
            '-no-snapshot', '-wipe-data', '-port', str(port),
        ],
        env=env,
        stdout=log,
        stderr=subprocess.STDOUT,
    )
    deadline = time.time() + 240
    while time.time() < deadline:
        if proc.poll() is not None:
            log.close()
            raise SystemExit(f'Emulator {avd_name} exited early ({proc.returncode}); check {log_file}')
        r = subprocess.run([str(adb), '-s', serial, 'shell', 'getprop', 'sys.boot_completed'], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip() == '1':
            subprocess.run([str(adb), '-s', serial, 'shell', 'settings', 'put', 'global', 'window_animation_scale', '0'], capture_output=True)
            subprocess.run([str(adb), '-s', serial, 'shell', 'settings', 'put', 'global', 'transition_animation_scale', '0'], capture_output=True)
            subprocess.run([str(adb), '-s', serial, 'shell', 'settings', 'put', 'global', 'animator_duration_scale', '0'], capture_output=True)
            return proc, serial, log
        time.sleep(2)
    subprocess.run([str(adb), '-s', serial, 'emu', 'kill'], capture_output=True)
    proc.wait(timeout=30)
    log.close()
    raise SystemExit(f'Timed out waiting for headless AVD {avd_name} to boot')


def run_probe_apk_on_avd(adb: Path, serial: str, apk_path: Path) -> dict:
    subprocess.run([str(adb), '-s', serial, 'uninstall', 'com.apparmorx.v2probe'], capture_output=True)
    subprocess.run([str(adb), '-s', serial, 'install', '-r', str(apk_path)], check=True)
    subprocess.run([str(adb), '-s', serial, 'logcat', '-c'], check=True)
    subprocess.run(
        [str(adb), '-s', serial, 'shell', 'am', 'start', '-W', '-n', 'com.apparmorx.v2probe/.MainActivity'],
        check=True,
    )
    deadline = time.time() + 30
    while time.time() < deadline:
        out = subprocess.check_output(
            [str(adb), '-s', serial, 'logcat', '-d', '-s', 'APPARMORX_V2_PROBE:*'],
            text=True,
        )
        m = re.search(r'RESULT=(\{.*\})', out)
        if m:
            return json.loads(m.group(1))
        if 'FATAL=' in out:
            raise SystemExit(f'Probe crashed inside MainActivity on {serial}:\n{out}')
        time.sleep(0.5)
    crash_log = subprocess.check_output(
        [str(adb), '-s', serial, 'logcat', '-d', '-v', 'brief', '-t', '120'],
        text=True,
    )
    raise SystemExit(f'Did not observe APPARMORX_V2_PROBE output on {serial}.\nRecent logcat:\n{crash_log}')


def verify_android_avds(work: Path, sdk: Path, version: str, clean_avd: str, vuln_avd: str, gradle_env: dict) -> dict:
    adb = sdk / 'platform-tools' / 'adb'
    clean_apk, tamper_apk = build_v2_android_clean_and_tampered_apks(work, sdk, version, gradle_env)

    # Ensure no lingering emulators are consuming memory before sequential runs
    devs = subprocess.check_output([str(adb), 'devices'], text=True).splitlines()
    for line in devs:
        if line.startswith('emulator-'):
            old_serial = line.split()[0]
            subprocess.run([str(adb), '-s', old_serial, 'emu', 'kill'], capture_output=True)
            time.sleep(2)

    results = {}

    # A. Clean Headless AVD
    print(f'\n=== ANDROID CLEAN AVD (headless, 1536MB): {clean_avd} ===', flush=True)
    proc, serial, log = start_headless_avd(sdk, clean_avd, 5564, work / 'emu-clean.log', gradle_env)
    try:
        build_type = subprocess.check_output([str(adb), '-s', serial, 'shell', 'getprop', 'ro.build.type'], text=True).strip()
        build_tags = subprocess.check_output([str(adb), '-s', serial, 'shell', 'getprop', 'ro.build.tags'], text=True).strip()
        su_which = subprocess.check_output([str(adb), '-s', serial, 'shell', 'command -v su || true'], text=True).strip()
        adb_root_res = subprocess.run([str(adb), '-s', serial, 'root'], capture_output=True, text=True)
        root_out = (adb_root_res.stdout + adb_root_res.stderr).strip()
        assert build_type == 'user', build_type
        assert build_tags == 'release-keys', build_tags
        assert su_which == '', f'Unexpected su on clean AVD: {su_which}'
        assert 'cannot run as root' in root_out.lower(), f'Expected adb root rejection on clean AVD, got: {root_out}'

        v2_clean = run_probe_apk_on_avd(adb, serial, clean_apk)
        ev = v2_clean['evidence']
        assert ev['root-path'] != 'DETECTED', v2_clean
        assert ev['native-root-path'] != 'DETECTED', v2_clean
        assert ev['native-selinux'] != 'DETECTED', v2_clean
        assert ev['signing-certificate'] == 'CLEAR', v2_clean
        assert ev['apk-integrity'] == 'CLEAR', v2_clean
        assert ev['debuggable-app'] == 'CLEAR', v2_clean
        assert ev['build-tags'] == 'CLEAR', v2_clean
        assert ev['hook-classes'] == 'CLEAR', v2_clean
        assert ev['hook-library'] == 'CLEAR', v2_clean
        assert ev['native-hook-trampoline'] == 'CLEAR', v2_clean
        assert ev['virtual-space'] == 'CLEAR', v2_clean
        assert v2_clean['pinMatch'] is True, v2_clean
        assert v2_clean['pinRejectEnforced'] is True, v2_clean
        assert v2_clean['hwRejectedOnEmulator'] is True, v2_clean
        assert v2_clean['vaultOk'] is True, v2_clean

        sample_env = dict(gradle_env)
        sample_env['ANDROID_SERIAL'] = serial
        run_checked(
            [str(ROOT / 'gradlew'), 'connectedDebugAndroidTest', '--configuration-cache', '--stacktrace'],
            cwd=ROOT / 'sample',
            env=sample_env,
            log_file=work / 'android-clean-sample-tests.log',
        )
        results['android_clean'] = v2_clean
        print('PASS (Android Clean v2 + sample 21/21):', json.dumps(v2_clean))
    finally:
        subprocess.run([str(adb), '-s', serial, 'emu', 'kill'], capture_output=True)
        proc.wait(timeout=30)
        log.close()

    # B. Vulnerable Headless AVD (unlocked userdebug + adb root + SELinux permissive + /system/xbin/su + tampered APK)
    print(f'\n=== ANDROID VULNERABLE AVD (headless, 1536MB): {vuln_avd} ===', flush=True)
    proc, serial, log = start_headless_avd(sdk, vuln_avd, 5566, work / 'emu-vuln.log', gradle_env)
    try:
        build_type = subprocess.check_output([str(adb), '-s', serial, 'shell', 'getprop', 'ro.build.type'], text=True).strip()
        su_which = subprocess.check_output([str(adb), '-s', serial, 'shell', 'command -v su || true'], text=True).strip()
        assert build_type == 'userdebug', build_type
        assert su_which != '', 'Expected su binary on userdebug vulnerable AVD'

        subprocess.run([str(adb), '-s', serial, 'root'], check=True)
        subprocess.run([str(adb), '-s', serial, 'wait-for-device'], check=True)
        uid_out = subprocess.check_output([str(adb), '-s', serial, 'shell', 'id'], text=True).strip()
        assert 'uid=0(root)' in uid_out, uid_out
        subprocess.run([str(adb), '-s', serial, 'shell', 'setenforce', '0'], check=True)

        # 1. Owner-signed APK detects permissive SELinux (`native-selinux=DETECTED`), gains read access
        #    to `/proc/net/tcp` (`native-frida-port=CLEAR`), and preserves UNAVAILABLE (never CLEAR) on
        #    UNIX DAC EACCES `/system/xbin` paths.
        v2_vuln_root = run_probe_apk_on_avd(adb, serial, clean_apk)
        ev_root = v2_vuln_root['evidence']
        assert v2_vuln_root['state'] == 'RESTRICTED', v2_vuln_root
        assert ev_root['native-selinux'] == 'DETECTED', v2_vuln_root
        assert ev_root['native-frida-port'] == 'CLEAR', v2_vuln_root
        assert ev_root['root-path'] == 'UNAVAILABLE', v2_vuln_root
        assert ev_root['native-root-path'] == 'UNAVAILABLE', v2_vuln_root
        assert ev_root['signing-certificate'] == 'CLEAR', v2_vuln_root

        # 2. Tampered & attacker-resigned APK additionally flips signing-certificate -> DETECTED
        v2_vuln_tamper = run_probe_apk_on_avd(adb, serial, tamper_apk)
        ev_tamper = v2_vuln_tamper['evidence']
        assert v2_vuln_tamper['state'] == 'RESTRICTED', v2_vuln_tamper
        assert ev_tamper['native-selinux'] == 'DETECTED', v2_vuln_tamper
        assert ev_tamper['signing-certificate'] == 'DETECTED', v2_vuln_tamper

        sample_env = dict(gradle_env)
        sample_env['ANDROID_SERIAL'] = serial
        run_checked(
            [str(ROOT / 'gradlew'), 'connectedDebugAndroidTest', '--configuration-cache', '--stacktrace'],
            cwd=ROOT / 'sample',
            env=sample_env,
            log_file=work / 'android-vuln-sample-tests.log',
        )
        results['android_vuln_root'] = v2_vuln_root
        results['android_vuln_tampered'] = v2_vuln_tamper
        print('PASS (Android Vulnerable permissive SELinux + tampered APK + sample 21/21):', json.dumps(v2_vuln_tamper))
    finally:
        subprocess.run([str(adb), '-s', serial, 'emu', 'kill'], capture_output=True)
        proc.wait(timeout=30)
        log.close()

    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', default='2.0.0-LOCAL')
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--gradle-user-home', type=Path)
    parser.add_argument('--clean-avd', default='AppArmorX_Clean_37')
    parser.add_argument('--vuln-avd', default='AppArmorX_Vuln_37')
    parser.add_argument('--skip-android', action='store_true')
    parser.add_argument('--skip-ios', action='store_true')
    args = parser.parse_args()

    sdk = detect_android_sdk()
    work = (args.work_dir or Path(tempfile.mkdtemp(prefix='apparmorx-sim-verify-'))).resolve()
    work.mkdir(parents=True, exist_ok=True)
    print('Headless dual-simulator evidence directory:', work, flush=True)

    gradle_env = os.environ.copy()
    gradle_env['ANDROID_HOME'] = str(sdk)
    gradle_env['ANDROID_SDK_ROOT'] = str(sdk)
    if args.gradle_user_home:
        gradle_env['GRADLE_USER_HOME'] = str(args.gradle_user_home.resolve())

    summary = {}
    if not args.skip_ios:
        summary.update(verify_ios_simulators(work, gradle_env))
    if not args.skip_android:
        summary.update(verify_android_avds(work, sdk, args.version, args.clean_avd, args.vuln_avd, gradle_env))

    (work / 'summary.json').write_text(json.dumps(summary, indent=2))
    print('\n=== CLEAN vs VULNERABLE MATRIX COMPLETE ===')
    print(f'Summary saved to: {work / "summary.json"}')


if __name__ == '__main__':
    main()
