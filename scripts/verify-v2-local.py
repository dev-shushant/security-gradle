#!/usr/bin/env python3
"""End-to-end local lockstep verification for AppArmorX v2 without remote publishing.

Exercises strictly on this machine:
1. Local Maven candidate publication (`-PreleaseVersion=2.0.0-LOCAL -Papparmorx.candidateRepository=...`)
   covering `:sdk`, `:sdk-testing`, `:verifier:jvm`, all `:core:*` artifacts (with `core-` prefixing
   to prevent `:policy` collision), `:core:rasp-jni`, `:plugin`, `:runtime`, and `:policy`.
2. Clean-room external multi-module Gradle consumer (Kotlin/JVM backend verifier test + AGP 9.4.1
   minified release Android app with zero `includeBuild`), verifying Gradle configuration-cache reuse
   and packaged native ABIs inside the APK.
3. `@apparmorx/react-native` local tests and `npm pack` tarball verification.
4. Ruby podspec syntax checks plus macOS XCFramework zip + `swift package compute-checksum` + SwiftPM iOS
   Simulator `xcodebuild test` (when running on macOS unless `--skip-apple`).
"""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import Optional
import zipfile


EXPECTED_MAVEN_ARTIFACTS = (
    'apparmorx-security-plugin',
    'core-attest',
    'core-attest-android',
    'core-attest-iosarm64',
    'core-attest-iossimulatorarm64',
    'core-attest-jvm',
    'core-attest-ktor',
    'core-attest-ktor-android',
    'core-attest-ktor-iosarm64',
    'core-attest-ktor-iossimulatorarm64',
    'core-attest-ktor-jvm',
    'core-model',
    'core-model-android',
    'core-model-iosarm64',
    'core-model-iossimulatorarm64',
    'core-model-jvm',
    'core-pinning',
    'core-pinning-android',
    'core-pinning-iosarm64',
    'core-pinning-iossimulatorarm64',
    'core-pinning-jvm',
    'core-pinning-ktor',
    'core-pinning-ktor-android',
    'core-pinning-ktor-iosarm64',
    'core-pinning-ktor-iossimulatorarm64',
    'core-pinning-ktor-jvm',
    'core-policy',
    'core-policy-android',
    'core-policy-iosarm64',
    'core-policy-iossimulatorarm64',
    'core-policy-jvm',
    'core-rasp',
    'core-rasp-android',
    'core-rasp-iosarm64',
    'core-rasp-iossimulatorarm64',
    'core-rasp-jni',
    'core-rasp-jvm',
    'core-telemetry',
    'core-telemetry-android',
    'core-telemetry-iosarm64',
    'core-telemetry-iossimulatorarm64',
    'core-telemetry-jvm',
    'core-vault',
    'core-vault-android',
    'core-vault-iosarm64',
    'core-vault-iossimulatorarm64',
    'core-vault-jvm',
    'policy',
    'runtime',
    'sdk',
    'sdk-android',
    'sdk-iosarm64',
    'sdk-iossimulatorarm64',
    'sdk-jvm',
    'sdk-testing',
    'sdk-testing-android',
    'sdk-testing-iosarm64',
    'sdk-testing-iossimulatorarm64',
    'sdk-testing-jvm',
    'verifier-jvm',
)


def detect_android_sdk(root: Path) -> Path:
    sdk = os.environ.get('ANDROID_HOME') or os.environ.get('ANDROID_SDK_ROOT')
    if not sdk and (root / 'local.properties').exists():
        for line in (root / 'local.properties').read_text().splitlines():
            if line.startswith('sdk.dir='):
                sdk = line.partition('=')[2]
    if not sdk or not Path(sdk).is_dir():
        raise SystemExit('Set ANDROID_HOME (or sdk.dir in local.properties) to an installed Android SDK')
    return Path(sdk).resolve()


def run_step(cmd, cwd: Path, env=None, log_file: Optional[Path] = None, timeout: int = 1200):
    print('+', ' '.join(str(c) for c in cmd), flush=True)
    if log_file is None:
        subprocess.run(cmd, cwd=cwd, env=env, check=True, timeout=timeout)
        return ''
    with log_file.open('w') as fh:
        res = subprocess.run(cmd, cwd=cwd, env=env, stdout=fh, stderr=subprocess.STDOUT, timeout=timeout)
    text = log_file.read_text()
    if res.returncode:
        print(text[-16000:])
        raise SystemExit(res.returncode)
    return text


def verify_local_maven_publish(root: Path, work: Path, version: str, gradle_env: dict) -> Path:
    repo = work / 'm2'
    repo.mkdir(parents=True, exist_ok=True)
    run_step(
        [
            str(root / 'gradlew'),
            'publishAllPublicationsToCandidateRepository',
            f'-PreleaseVersion={version}',
            f'-Papparmorx.candidateRepository={repo}',
            '--configuration-cache',
            '--stacktrace',
        ],
        cwd=root,
        env=gradle_env,
        log_file=work / 'publish-candidate.log',
    )
    group_dir = repo / 'com' / 'apparmorx'
    actual = {p.name for p in group_dir.iterdir() if p.is_dir()}
    missing = [name for name in EXPECTED_MAVEN_ARTIFACTS if name not in actual]
    if missing:
        raise SystemExit(f'Missing expected Maven artifacts in {group_dir}: {missing}')

    sdk_android_pom = (group_dir / 'sdk-android' / version / f'sdk-android-{version}.pom').read_text()
    if '<artifactId>core-policy-android</artifactId>' not in sdk_android_pom:
        raise SystemExit('sdk-android POM must depend on core-policy-android (avoiding :policy collision)')
    verifier_pom = (group_dir / 'verifier-jvm' / version / f'verifier-jvm-{version}.pom').read_text()
    if '<artifactId>core-policy-jvm</artifactId>' not in verifier_pom:
        raise SystemExit('verifier-jvm POM must depend on core-policy-jvm')
    print(f'PASS: All {len(EXPECTED_MAVEN_ARTIFACTS)} local Maven artifacts published and verified in {repo}')
    return repo


def verify_clean_room_consumer(root: Path, work: Path, repo: Path, sdk: Path, version: str, gradle_env: dict):
    consumer = work / 'consumer-v2'
    consumer.mkdir(parents=True, exist_ok=True)
    shutil.copy(root / 'gradlew', consumer / 'gradlew')
    shutil.copytree(root / 'gradle' / 'wrapper', consumer / 'gradle' / 'wrapper')
    (consumer / 'gradle.properties').write_text(
        'org.gradle.jvmargs=-Xmx2g -XX:MaxMetaspaceSize=768m\n'
        'org.gradle.workers.max=2\n'
        'org.gradle.configuration-cache=true\n'
        'android.useAndroidX=true\n'
    )
    (consumer / 'local.properties').write_text('sdk.dir=' + str(sdk).replace('\\', '/') + '\n')

    repo_uri = json.dumps(repo.resolve().as_uri())
    (consumer / 'settings.gradle.kts').write_text(
        f'''pluginManagement {{
    repositories {{
        google()
        gradlePluginPortal()
        mavenCentral()
    }}
}}
dependencyResolutionManagement {{
    repositories {{
        exclusiveContent {{
            forRepository {{
                maven {{ url = uri({repo_uri}) }}
            }}
            filter {{
                includeGroupByRegex("com[.]apparmorx.*")
            }}
        }}
        google()
        mavenCentral()
    }}
}}
rootProject.name = "apparmorx-v2-cleanroom-consumer"
include(":backend", ":android-app")
'''
    )
    (consumer / 'build.gradle.kts').write_text(
        '''plugins {
    kotlin("jvm") version "2.4.10" apply false
    id("com.android.application") version "9.4.1" apply false
}
'''
    )

    backend = consumer / 'backend'
    (backend / 'src' / 'test' / 'kotlin' / 'com' / 'example' / 'consumer').mkdir(parents=True)
    (backend / 'build.gradle.kts').write_text(
        f'''plugins {{
    kotlin("jvm")
}}
kotlin {{ jvmToolchain(17) }}
dependencies {{
    implementation("com.apparmorx:sdk:{version}")
    implementation("com.apparmorx:verifier-jvm:{version}")
    testImplementation("com.apparmorx:sdk-testing:{version}")
    testImplementation("junit:junit:4.13.2")
}}
'''
    )
    (backend / 'src' / 'test' / 'kotlin' / 'com' / 'example' / 'consumer' / 'CleanRoomSmokeTest.kt').write_text(
        '''package com.example.consumer

import com.apparmorx.attest.RequestBinding
import com.apparmorx.sdk.AppArmorX
import com.apparmorx.sdk.initJvm
import com.apparmorx.sdk.testing.FakeHardwareKeyVault
import com.apparmorx.verifier.AppArmorXHttpVerifier
import com.apparmorx.verifier.AppArmorXRequestVerifier
import com.apparmorx.verifier.FileBackedNonceReplayCache
import com.apparmorx.verifier.RequestBindingVerifier
import com.apparmorx.verifier.VerifiedRequestOutcome
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files

class CleanRoomSmokeTest {
    @Test
    fun sdkAndVerifierWorkCleanlyFromMavenCandidate() = runBlocking {
        AppArmorX.resetShared()
        val client = AppArmorX.initJvm {
            customVault = FakeHardwareKeyVault()
        }
        val posture = client.scan()
        assertTrue(posture.generatedAtEpochMs >= 0L)

        val cacheFile = Files.createTempFile("apparmorx-consumer-nonce-", ".db").toFile().apply { deleteOnExit() }
        val clockSec = { 1_750_000_000L }
        val httpVerifier = AppArmorXHttpVerifier(
            AppArmorXRequestVerifier(
                bindingVerifier = RequestBindingVerifier(
                    replayCache = FileBackedNonceReplayCache(cacheFile, clockEpochSec = clockSec),
                    clockEpochSec = clockSec,
                ),
                allowUnavailable = true,
            ),
        )
        val nonce = "11111111-2222-4333-8444-555555555555"
        val headers = mapOf(
            "X-AppArmorX-Platform" to "android-play-integrity",
            "X-AppArmorX-Timestamp" to "1750000000",
            "X-AppArmorX-Nonce" to nonce,
            "X-AppArmorX-RequestHash" to RequestBinding
                .compute("POST", "/v1/ping", 1_750_000_000L, nonce, ByteArray(0))
                .requestHashBase64Url,
            "X-AppArmorX-Attest-Unavailable" to "unavailable-jvm-consumer",
        )
        val first = httpVerifier.verifyHttpRequestBlocking("POST", "/v1/ping", ByteArray(0), headers)
        assertTrue(first.allowed)
        assertTrue(first.outcome is VerifiedRequestOutcome.Unavailable)

        val replay = httpVerifier.verifyHttpRequestBlocking("POST", "/v1/ping", ByteArray(0), headers)
        assertFalse(replay.allowed)
        assertEquals(403, replay.httpStatus)
    }
}
'''
    )

    android_app = consumer / 'android-app'
    (android_app / 'src' / 'main' / 'kotlin' / 'com' / 'example' / 'android').mkdir(parents=True)
    (android_app / 'build.gradle.kts').write_text(
        f'''plugins {{
    id("com.android.application")
}}
android {{
    namespace = "com.example.android"
    compileSdk = 37
    defaultConfig {{
        applicationId = "com.example.android"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }}
    buildTypes {{
        release {{
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
        }}
    }}
}}
dependencies {{
    implementation("com.apparmorx:sdk:{version}")
}}
'''
    )
    (android_app / 'src' / 'main' / 'AndroidManifest.xml').write_text(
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
    (android_app / 'src' / 'main' / 'kotlin' / 'com' / 'example' / 'android' / 'MainActivity.kt').write_text(
        '''package com.example.android

import android.app.Activity
import android.os.Bundle
import com.apparmorx.sdk.AppArmorX
import com.apparmorx.sdk.initAndroid

class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val client = AppArmorX.initAndroid(this)
        client.scan()
    }
}
'''
    )

    consumer_env = dict(gradle_env)
    cmd = [
        str(consumer / 'gradlew'),
        '--no-daemon',
        ':backend:test',
        ':android-app:assembleRelease',
        '--configuration-cache',
        '--configuration-cache-problems=fail',
        '--stacktrace',
    ]
    run_step(cmd, cwd=consumer, env=consumer_env, log_file=work / 'consumer-run-1.log')
    run2 = run_step(cmd, cwd=consumer, env=consumer_env, log_file=work / 'consumer-run-2.log')
    if 'Reusing configuration cache.' not in run2:
        raise SystemExit('Clean-room consumer second run did not reuse configuration cache')

    apks = list((android_app / 'build' / 'outputs' / 'apk' / 'release').glob('*.apk'))
    if not apks:
        raise SystemExit('Missing consumer Android release APK')
    with zipfile.ZipFile(apks[0]) as zf:
        names = set(zf.namelist())
        for abi in ('arm64-v8a', 'x86_64'):
            if f'lib/{abi}/libapparmorx.so' not in names:
                raise SystemExit(f'Missing transitive core-rasp-jni native library in consumer APK: {abi}')
    print('PASS: Clean-room v2 consumer (:backend:test + minified :android-app:assembleRelease + cache reuse)')


def verify_react_native(root: Path, work: Path):
    rn_dir = root / 'wrappers' / 'react-native'
    run_step(['npm', 'test'], cwd=rn_dir)
    pack_dir = work / 'npm-pack'
    pack_dir.mkdir(parents=True, exist_ok=True)
    res = subprocess.run(
        ['npm', 'pack', '--pack-destination', str(pack_dir)],
        cwd=rn_dir,
        check=True,
        capture_output=True,
        text=True,
    )
    tgz_name = res.stdout.strip().splitlines()[-1]
    tgz_path = pack_dir / tgz_name
    if not tgz_path.is_file():
        raise SystemExit(f'Missing packed RN tarball at {tgz_path}')
    with tarfile.open(tgz_path, 'r:gz') as tf:
        members = set(tf.getnames())
    required = {
        'package/package.json',
        'package/src/index.ts',
        'package/src/NativeAppArmorX.ts',
        'package/android/build.gradle.kts',
        'package/android/src/main/java/com/apparmorx/reactnative/AppArmorXTurboModule.kt',
        'package/ios/AppArmorXReactNative.swift',
        'package/ios/AppArmorXReactNative.podspec',
        'package/plugin/src/withAppArmorX.ts',
    }
    missing = [m for m in required if m not in members]
    if missing:
        raise SystemExit(f'Packed RN tarball missing expected files: {missing}')
    if any(m.startswith('package/test/') for m in members):
        raise SystemExit('Packed RN tarball unexpectedly includes test/ directory')
    print(f'PASS: @apparmorx/react-native tests + clean tarball {tgz_path.name}')


def verify_podspec_syntax(root: Path):
    if not shutil.which('ruby'):
        print('SKIP: ruby not available for podspec syntax check')
        return
    for podspec in (
        root / 'apple' / 'export' / 'AppArmorX.podspec',
        root / 'wrappers' / 'react-native' / 'ios' / 'AppArmorXReactNative.podspec',
    ):
        run_step(['ruby', '-c', str(podspec)], cwd=root)
    print('PASS: Podspec Ruby syntax valid for AppArmorX and AppArmorXReactNative')


def verify_apple_local(root: Path, work: Path, gradle_env: dict):
    if platform.system() != 'Darwin':
        print('SKIP: Apple XCFramework/XCTest verification requires macOS')
        return
    run_step(
        [
            str(root / 'gradlew'),
            ':apple:export:assembleAppArmorXCoreReleaseXCFramework',
            '--configuration-cache',
            '--stacktrace',
        ],
        cwd=root,
        env=gradle_env,
        log_file=work / 'apple-xcframework.log',
    )
    xcf = root / 'apple' / 'export' / 'build' / 'XCFrameworks' / 'release' / 'AppArmorXCore.xcframework'
    if not xcf.is_dir():
        raise SystemExit(f'Missing assembled XCFramework at {xcf}')
    zip_out = work / 'AppArmorXCore.xcframework.zip'
    run_step(['ditto', '-c', '-k', '--sequesterRsrc', '--keepParent', str(xcf), str(zip_out)], cwd=root)
    checksum = subprocess.check_output(
        ['swift', 'package', 'compute-checksum', str(zip_out)],
        cwd=root / 'apple' / 'export',
        text=True,
    ).strip()
    if not re.fullmatch(r'[0-9a-f]{64}', checksum):
        raise SystemExit(f'Unexpected SwiftPM checksum output: {checksum}')
    print(f'PASS: Assembled AppArmorXCore.xcframework.zip (sha256={checksum})')

    sim_out = subprocess.check_output(['xcrun', 'simctl', 'list', 'devices', 'available', 'iPhone'], text=True)
    m = re.search(r'(iPhone [^\n(]+)', sim_out)
    if not m:
        raise SystemExit('No available iPhone Simulator found for xcodebuild test')
    sim_name = m.group(1).strip()
    run_step(
        ['xcodebuild', 'test', '-scheme', 'AppArmorX', '-destination', f'platform=iOS Simulator,name={sim_name}'],
        cwd=root / 'apple' / 'export',
        log_file=work / 'xcodebuild-test.log',
    )
    print(f'PASS: SwiftPM xcodebuild test on iOS Simulator ({sim_name})')


def detect_flutter_bin() -> Optional[Path]:
    which_flutter = shutil.which('flutter')
    if which_flutter:
        return Path(which_flutter)
    default_bin = Path.home() / 'development' / 'flutter' / 'bin' / 'flutter'
    if default_bin.is_file():
        return default_bin
    return None


def verify_flutter(root: Path):
    flutter_bin = detect_flutter_bin()
    if not flutter_bin:
        print('SKIP: flutter CLI not installed in PATH or ~/development/flutter/bin')
        return
    flutter_env = os.environ.copy()
    flutter_env['PATH'] = f"{flutter_bin.parent}:{flutter_env.get('PATH', '')}"
    for rel in ('wrappers/flutter', 'samples/flutter-app'):
        pkg_dir = root / rel
        run_step([str(flutter_bin), 'pub', 'get'], cwd=pkg_dir, env=flutter_env)
        run_step([str(flutter_bin), 'analyze'], cwd=pkg_dir, env=flutter_env)
        run_step([str(flutter_bin), 'test', '-r', 'expanded'], cwd=pkg_dir, env=flutter_env)
    print('PASS: Flutter plugin (wrappers/flutter) & minimal sample (samples/flutter-app) analyzed and tested cleanly')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', default='2.0.0-LOCAL')
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--gradle-user-home', type=Path)
    parser.add_argument('--skip-apple', action='store_true')
    parser.add_argument('--skip-flutter', action='store_true')
    args = parser.parse_args()

    if not re.fullmatch(r'[A-Za-z0-9_.-]+', args.version):
        parser.error('Invalid version')

    root = Path(__file__).resolve().parents[1]
    sdk = detect_android_sdk(root)
    work = (args.work_dir or Path(tempfile.mkdtemp(prefix='apparmorx-v2-local-'))).resolve()
    work.mkdir(parents=True, exist_ok=True)
    print('Evidence directory:', work, flush=True)

    gradle_env = os.environ.copy()
    gradle_env['ANDROID_HOME'] = str(sdk)
    if args.gradle_user_home:
        gradle_env['GRADLE_USER_HOME'] = str(args.gradle_user_home.resolve())

    repo = verify_local_maven_publish(root, work, args.version, gradle_env)
    verify_clean_room_consumer(root, work, repo, sdk, args.version, gradle_env)
    verify_react_native(root, work)
    if not args.skip_flutter:
        verify_flutter(root)
    verify_podspec_syntax(root)
    if not args.skip_apple:
        verify_apple_local(root, work, gradle_env)
    print('PASS: All local AppArmorX v2 packaging & clean-room verification checks succeeded.')


if __name__ == '__main__':
    main()
