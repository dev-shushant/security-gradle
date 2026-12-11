import 'dart:convert';
import 'dart:io';

import 'package:apparmorx_flutter/apparmorx_flutter.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const bridgeChannel = MethodChannel('com.apparmorx.flutter/bridge');
  const postureChannelName = 'com.apparmorx.flutter/posture';

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bridgeChannel, null);
    HttpOverrides.global = null;
  });

  test('SPKI SHA-256 extraction and BoringSSL HttpOverrides enforce pins and chain validation', () async {
    final tmpDir = await Directory.systemTemp.createTemp('apparmorx_flutter_tls_');
    addTearDown(() async {
      if (await tmpDir.exists()) {
        await tmpDir.delete(recursive: true);
      }
    });

    final caKeyPath = '${tmpDir.path}/ca.key.pem';
    final caCertPath = '${tmpDir.path}/ca.cert.pem';
    final keyPath = '${tmpDir.path}/server.key.pem';
    final csrPath = '${tmpDir.path}/server.csr.pem';
    final certPath = '${tmpDir.path}/server.cert.pem';
    final extPath = '${tmpDir.path}/server.ext.cnf';
    final derCertPath = '${tmpDir.path}/server.cert.der';
    final spkiDerPath = '${tmpDir.path}/server.spki.der';

    await File(extPath).writeAsString(
      'basicConstraints=CA:FALSE\n'
      'keyUsage=digitalSignature,keyEncipherment\n'
      'extendedKeyUsage=serverAuth\n'
      'subjectAltName=DNS:localhost,IP:127.0.0.1\n',
    );

    final caResult = Process.runSync('openssl', <String>[
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '2',
      '-subj',
      '/CN=AppArmorXTestCA',
      '-keyout',
      caKeyPath,
      '-out',
      caCertPath,
    ]);
    expect(caResult.exitCode, 0, reason: caResult.stderr.toString());

    final csrResult = Process.runSync('openssl', <String>[
      'req',
      '-new',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-subj',
      '/CN=localhost',
      '-keyout',
      keyPath,
      '-out',
      csrPath,
    ]);
    expect(csrResult.exitCode, 0, reason: csrResult.stderr.toString());

    final signResult = Process.runSync('openssl', <String>[
      'x509',
      '-req',
      '-in',
      csrPath,
      '-CA',
      caCertPath,
      '-CAkey',
      caKeyPath,
      '-CAcreateserial',
      '-days',
      '2',
      '-extfile',
      extPath,
      '-out',
      certPath,
    ]);
    expect(signResult.exitCode, 0, reason: signResult.stderr.toString());

    final derResult = Process.runSync('openssl', <String>[
      'x509',
      '-in',
      certPath,
      '-outform',
      'DER',
      '-out',
      derCertPath,
    ]);
    expect(derResult.exitCode, 0, reason: derResult.stderr.toString());

    final pubPemPath = '${tmpDir.path}/server.pub.pem';
    final pubPem = Process.runSync('openssl', <String>['x509', '-in', certPath, '-pubkey', '-noout', '-out', pubPemPath]);
    expect(pubPem.exitCode, 0, reason: pubPem.stderr.toString());
    final spkiResult = Process.runSync(
      'openssl',
      <String>['pkey', '-pubin', '-in', pubPemPath, '-outform', 'DER', '-out', spkiDerPath],
    );
    expect(spkiResult.exitCode, 0, reason: spkiResult.stderr.toString());

    final certDer = await File(derCertPath).readAsBytes();
    final expectedSpkiDer = await File(spkiDerPath).readAsBytes();
    final expectedPin = base64.encode(sha256.convert(expectedSpkiDer).bytes);

    expect(extractSubjectPublicKeyInfoDer(certDer), equals(expectedSpkiDer));
    expect(computeCertificateSpkiSha256Base64(certDer), equals(expectedPin));

    final serverContext = SecurityContext()
      ..useCertificateChain(certPath)
      ..usePrivateKey(keyPath);
    final server = await HttpServer.bindSecure(InternetAddress.loopbackIPv4, 0, serverContext);
    addTearDown(() => server.close(force: true));
    server.listen((HttpRequest req) {
      req.response
        ..statusCode = HttpStatus.ok
        ..write('apparmorx-tls-ok');
      req.response.close();
    });

    final trustedClientContext = SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificates(caCertPath);

    // 1. Trusted chain + matching SPKI pin succeeds
    final seenEvaluations = <bool>[];
    final matchingOverrides = AppArmorXHttpOverrides(
      pinResolver: (host) => host == 'localhost' || host == '127.0.0.1' ? <String>[expectedPin] : const <String>[],
      failClosed: true,
      onPinEvaluation: (_, matched) => seenEvaluations.add(matched),
    );
    final okClient = matchingOverrides.createHttpClient(trustedClientContext);
    try {
      final req = await okClient.getUrl(Uri.parse('https://127.0.0.1:${server.port}/ping'));
      final resp = await req.close();
      final body = await utf8.decoder.bind(resp).join();
      expect(resp.statusCode, HttpStatus.ok);
      expect(body, 'apparmorx-tls-ok');
      expect(seenEvaluations, <bool>[true]);
    } finally {
      okClient.close(force: true);
    }

    // 2. Trusted chain + wrong SPKI pin fails closed with HandshakeException
    final mismatchedEvaluations = <bool>[];
    final mismatchOverrides = AppArmorXHttpOverrides(
      pinResolver: (_) => <String>['AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='],
      failClosed: true,
      onPinEvaluation: (_, matched) => mismatchedEvaluations.add(matched),
    );
    final badPinClient = mismatchOverrides.createHttpClient(trustedClientContext);
    try {
      await expectLater(
        () async {
          final req = await badPinClient.getUrl(Uri.parse('https://127.0.0.1:${server.port}/ping'));
          await req.close();
        }(),
        throwsA(isA<HandshakeException>()),
      );
      expect(mismatchedEvaluations, <bool>[false]);
    } finally {
      badPinClient.close(force: true);
    }

    // 3. Untrusted root fails closed even when leaf SPKI pin matches
    final untrustedContext = SecurityContext(withTrustedRoots: false);
    final untrustedClient = matchingOverrides.createHttpClient(untrustedContext);
    try {
      await expectLater(
        () async {
          final req = await untrustedClient.getUrl(Uri.parse('https://127.0.0.1:${server.port}/ping'));
          await req.close();
        }(),
        throwsA(isA<HandshakeException>()),
      );
    } finally {
      untrustedClient.close(force: true);
    }
  });

  test('AppArmorXFlutter initialize, pin sync, posture stream, vault, and request attestation', () async {
    final recordedMethods = <String>[];
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bridgeChannel, (MethodCall call) async {
      recordedMethods.add(call.method);
      switch (call.method) {
        case 'initialize':
          return null;
        case 'getAllActivePins':
          return <String, List<String>>{
            '*.api.example.com': <String>['pinA='],
          };
        case 'scanPosture':
          return <String, Object?>{
            'state': 'READY',
            'policySequence': 4,
            'evidence': <Map<String, Object?>>[
              <String, Object?>{'checkId': 'root-path', 'status': 'CLEAR'},
            ],
          };
        case 'ensureKeyPair':
          return Uint8List.fromList(<int>[1, 2, 3]);
        case 'signWithVault':
          return Uint8List.fromList(<int>[4, 5]);
        case 'encryptWithVault':
          return Uint8List.fromList(<int>[6, 7]);
        case 'decryptWithVault':
          return Uint8List.fromList(<int>[8, 9]);
        case 'attestRequest':
          return <String, Object?>{
            'outcome': 'SUCCESS',
            'platform': 'android_play_integrity',
            'tokenOrAssertion': 'tok-123',
            'keyId': 'kid-1',
            'timestamp': '1796200000',
            'nonce': '00000000-0000-4000-8000-000000000001',
            'requestHash': 'req-hash-b64',
            'errorReason': null,
          };
        default:
          return null;
      }
    });

    await AppArmorXFlutter.initialize(
      ed25519PublicKey: 'MCowBQYDK2VwAyEAtest',
      remoteManifestUrl: 'https://cdn.example.com/pins.json',
      antiPtraceHardening: true,
      telemetryEndpoint: 'https://otel.example.com/v1/logs',
      telemetryHmacKey: 'hmac-secret',
      postureIntervalMs: 2500,
      enableScreenShield: true,
    );

    expect(recordedMethods, containsAll(<String>['initialize', 'getAllActivePins']));
    expect(HttpOverrides.current, isA<AppArmorXHttpOverrides>());
    expect(AppArmorXFlutter.resolvePinsForHost('pay.api.example.com'), <String>['pinA=']);
    expect(AppArmorXFlutter.resolvePinsForHost('other.example.net'), isEmpty);

    await AppArmorXFlutter.setScreenShieldEnabled(false);
    expect(recordedMethods, contains('setScreenShieldEnabled'));

    await AppArmorXFlutter.dispose();
    expect(recordedMethods, contains('dispose'));

    final posture = await AppArmorXFlutter.scanPosture();
    expect(posture['state'], 'READY');

    expect(await AppArmorXFlutter.ensureKeyPair('k1'), equals(Uint8List.fromList(<int>[1, 2, 3])));
    expect(await AppArmorXFlutter.signWithVault('k1', Uint8List.fromList(<int>[9])), equals(Uint8List.fromList(<int>[4, 5])));
    expect(await AppArmorXFlutter.encryptWithVault('k1', Uint8List.fromList(<int>[9])), equals(Uint8List.fromList(<int>[6, 7])));
    expect(await AppArmorXFlutter.decryptWithVault('k1', Uint8List.fromList(<int>[6, 7])), equals(Uint8List.fromList(<int>[8, 9])));

    final headers = await AppArmorXFlutter.attestedHeadersForRequest(
      method: 'POST',
      canonicalPathWithQuery: '/v1/transfers',
      bodyBytes: Uint8List.fromList(utf8.encode('{"amount":500}')),
    );
    expect(headers['X-AppArmorX-Platform'], 'android_play_integrity');
    expect(headers['X-AppArmorX-Attest'], 'tok-123');
    expect(headers['X-AppArmorX-KeyId'], 'kid-1');
    expect(headers['X-AppArmorX-RequestHash'], 'req-hash-b64');

    final computed = AppArmorXFlutter.computeRequestHashBase64Url(
      method: ' post ',
      canonicalPathWithQuery: 'v1/pay?a=1',
      epochSeconds: 1796200000,
      nonceUuid: 'nonce-1',
      bodyBytes: Uint8List.fromList(utf8.encode('abc')),
    );
    expect(computed.contains('='), isFalse);
    expect(computed.length, 43);

    // EventChannel stream forwarding
    const codec = StandardMethodCodec();
    final streamFuture = AppArmorXFlutter.postureStream().first;
    await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger.handlePlatformMessage(
      postureChannelName,
      codec.encodeSuccessEnvelope(<String, Object?>{'state': 'RESTRICTED'}),
      (_) {},
    );
    expect((await streamFuture)['state'], 'RESTRICTED');
  });

  test('AppArmorXFlutter validates config arguments forwarded to native initialize', () async {
    Map<String, Object?>? capturedInitArgs;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(bridgeChannel, (MethodCall call) async {
      if (call.method == 'initialize') {
        capturedInitArgs = Map<String, Object?>.from(call.arguments as Map);
        return null;
      }
      if (call.method == 'getAllActivePins') {
        return <String, List<String>>{};
      }
      if (call.method == 'refreshPins') {
        throw PlatformException(code: 'E_REFRESH_PINS', message: 'offline');
      }
      return null;
    });

    await AppArmorXFlutter.initialize(
      ed25519PublicKey: 'pk',
      expectedPackageOrBundleId: 'com.apparmorx.demo',
      antiPtraceHardening: true,
      killOnConfirmedHooking: false,
      telemetryEndpoint: 'https://telemetry.apparmorx.example/logs',
      telemetryHmacKey: 'secret-1',
      postureIntervalMs: 3000,
      enableScreenShield: true,
      installHttpOverrides: false,
    );

    expect(capturedInitArgs, isNotNull);
    expect(capturedInitArgs!['antiPtraceHardening'], isTrue);
    expect(capturedInitArgs!['telemetryEndpoint'], 'https://telemetry.apparmorx.example/logs');
    expect(capturedInitArgs!['telemetryHmacKey'], 'secret-1');
    expect(capturedInitArgs!['postureIntervalMs'], 3000);
    expect(capturedInitArgs!['enableScreenShield'], isTrue);
    await expectLater(AppArmorXFlutter.refreshPins(), throwsA(isA<PlatformException>()));
  });
}
