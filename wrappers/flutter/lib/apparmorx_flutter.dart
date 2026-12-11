export 'src/apparmorx_http_overrides.dart';

import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';

import 'src/apparmorx_http_overrides.dart';

/// Public Flutter entrypoint delegating over `com.apparmorx.flutter/bridge` backed natively
/// by AppArmorX `:sdk` on Android and `AppArmorX.xcframework` via SwiftPM on iOS.
class AppArmorXFlutter {
  static const MethodChannel _channel = MethodChannel('com.apparmorx.flutter/bridge');
  static const EventChannel _postureChannel = EventChannel('com.apparmorx.flutter/posture');

  static final Map<String, List<String>> _cachedHostPins = <String, List<String>>{};
  static final Random _random = Random.secure();

  /// 1-line zero-boilerplate initialization: configures native RASP, pinning, vault & attestation,
  /// syncs any bundled/cached SPKI pins from native `PinManifestStore`, and automatically installs
  /// `HttpOverrides.global` (unless [installHttpOverrides] is set to `false`).
  static Future<void> initialize({
    String ed25519PublicKey = '',
    String? expectedPackageOrBundleId,
    String? expectedTeamId,
    String remoteManifestUrl = '',
    String? clientIdentityAlias,
    int playIntegrityCloudProjectNumber = 0,
    bool failClosedPinning = true,
    bool antiPtraceHardening = false,
    bool killOnConfirmedHooking = false,
    bool enableScreenShield = false,
    String telemetryEndpoint = '',
    String telemetryHmacKey = '',
    int postureIntervalMs = 5000,
    bool installHttpOverrides = true,
  }) async {
    await _channel.invokeMethod<void>('initialize', <String, Object?>{
      'ed25519PublicKey': ed25519PublicKey,
      'expectedPackageOrBundleId': expectedPackageOrBundleId,
      'expectedTeamId': expectedTeamId,
      'remoteManifestUrl': remoteManifestUrl,
      'clientIdentityAlias': clientIdentityAlias,
      'playIntegrityCloudProjectNumber': playIntegrityCloudProjectNumber,
      'failClosedPinning': failClosedPinning,
      'antiPtraceHardening': antiPtraceHardening,
      'killOnConfirmedHooking': killOnConfirmedHooking,
      'enableScreenShield': enableScreenShield,
      'telemetryEndpoint': telemetryEndpoint,
      'telemetryHmacKey': telemetryHmacKey,
      'postureIntervalMs': postureIntervalMs,
    });
    await syncAllActivePins();
    if (installHttpOverrides) {
      HttpOverrides.global = createHttpOverrides(failClosed: failClosedPinning);
    }
  }

  static Future<void> setScreenShieldEnabled(bool enabled) async {
    await _channel.invokeMethod<void>('setScreenShieldEnabled', enabled);
  }

  static Future<void> dispose() async {
    await _channel.invokeMethod<void>('dispose');
    _cachedHostPins.clear();
  }

  static Future<Map<Object?, Object?>> scanPosture() async {
    final res = await _channel.invokeMapMethod<Object?, Object?>('scanPosture');
    return res ?? <Object?, Object?>{};
  }

  static Stream<Map<Object?, Object?>> postureStream() {
    return _postureChannel
        .receiveBroadcastStream()
        .map((dynamic event) => Map<Object?, Object?>.from(event as Map));
  }

  static Future<bool> applySignedPinManifest(
    Uint8List envelopeBytes, {
    List<String> refreshHosts = const [],
  }) async {
    final ok = await _channel.invokeMethod<bool>('applySignedPinManifest', envelopeBytes) ?? false;
    if (ok) {
      await syncAllActivePins();
      for (final host in refreshHosts) {
        final pins = await _channel.invokeListMethod<String>('getActivePinsForHost', host) ?? const <String>[];
        _cachedHostPins[host.toLowerCase()] = pins;
      }
    }
    return ok;
  }

  static Future<bool> applySignedPolicy(Uint8List envelopeBytes) async {
    return await _channel.invokeMethod<bool>('applySignedPolicy', envelopeBytes) ?? false;
  }

  static Future<bool> refreshPins({bool force = true}) async {
    final ok = await _channel.invokeMethod<bool>('refreshPins', force) ?? false;
    if (ok) {
      await syncAllActivePins();
    }
    return ok;
  }

  static Future<void> syncAllActivePins() async {
    final raw = await _channel.invokeMapMethod<String, dynamic>('getAllActivePins');
    if (raw == null) return;
    _cachedHostPins.clear();
    raw.forEach((String hostPattern, dynamic value) {
      if (value is List) {
        _cachedHostPins[hostPattern.toLowerCase()] = value.map((e) => e.toString()).toList();
      }
    });
  }

  static List<String> resolvePinsForHost(String host) {
    final normalized = host.toLowerCase();
    final exact = _cachedHostPins[normalized];
    if (exact != null && exact.isNotEmpty) return exact;
    for (final entry in _cachedHostPins.entries) {
      final clean = entry.key.replaceFirst(RegExp(r'^\*\.'), '');
      if (normalized == clean || normalized.endsWith('.$clean')) {
        return entry.value;
      }
    }
    return const <String>[];
  }

  static AppArmorXHttpOverrides createHttpOverrides({bool failClosed = true}) {
    return AppArmorXHttpOverrides(
      pinResolver: resolvePinsForHost,
      failClosed: failClosed,
    );
  }

  static Future<Uint8List> ensureKeyPair(
    String alias, {
    String protectionLevel = 'HARDWARE_PREFERRED',
  }) async {
    final res = await _channel.invokeMethod<Uint8List>('ensureKeyPair', <String, Object?>{
      'alias': alias,
      'protectionLevel': protectionLevel,
    });
    return res ?? Uint8List(0);
  }

  static Future<Uint8List> signWithVault(
    String alias,
    Uint8List payload, {
    String? promptTitle,
  }) async {
    final res = await _channel.invokeMethod<Uint8List>('signWithVault', <String, Object?>{
      'alias': alias,
      'payload': payload,
      'promptTitle': promptTitle,
    });
    return res ?? Uint8List(0);
  }

  static Future<Uint8List> encryptWithVault(
    String alias,
    Uint8List plaintext, {
    Uint8List? associatedData,
    String protectionLevel = 'HARDWARE_PREFERRED',
    String? promptTitle,
  }) async {
    final res = await _channel.invokeMethod<Uint8List>('encryptWithVault', <String, Object?>{
      'alias': alias,
      'plaintext': plaintext,
      'associatedData': associatedData,
      'protectionLevel': protectionLevel,
      'promptTitle': promptTitle,
    });
    return res ?? Uint8List(0);
  }

  static Future<Uint8List> decryptWithVault(
    String alias,
    Uint8List ciphertext, {
    Uint8List? associatedData,
    String? promptTitle,
  }) async {
    final res = await _channel.invokeMethod<Uint8List>('decryptWithVault', <String, Object?>{
      'alias': alias,
      'ciphertext': ciphertext,
      'associatedData': associatedData,
      'promptTitle': promptTitle,
    });
    return res ?? Uint8List(0);
  }

  static Future<Map<String, dynamic>> attestRequest({
    required String method,
    required String canonicalPathWithQuery,
    Uint8List? bodyBytes,
    int? epochSeconds,
    String? nonceUuid,
  }) async {
    final res = await _channel.invokeMapMethod<String, dynamic>('attestRequest', <String, Object?>{
      'method': method,
      'canonicalPathWithQuery': canonicalPathWithQuery,
      'bodyBytes': bodyBytes ?? Uint8List(0),
      'epochSeconds': epochSeconds ?? (DateTime.now().millisecondsSinceEpoch ~/ 1000),
      'nonceUuid': nonceUuid ?? _randomUuidV4(),
    });
    return res ?? <String, dynamic>{};
  }

  static Future<Map<String, String>> attestedHeadersForRequest({
    required String method,
    required String canonicalPathWithQuery,
    Uint8List? bodyBytes,
  }) async {
    final env = await attestRequest(
      method: method,
      canonicalPathWithQuery: canonicalPathWithQuery,
      bodyBytes: bodyBytes,
    );
    final headers = <String, String>{
      if (env['platform'] != null) 'X-AppArmorX-Platform': env['platform'].toString(),
      if (env['timestamp'] != null) 'X-AppArmorX-Timestamp': env['timestamp'].toString(),
      if (env['nonce'] != null) 'X-AppArmorX-Nonce': env['nonce'].toString(),
      if (env['requestHash'] != null) 'X-AppArmorX-RequestHash': env['requestHash'].toString(),
    };
    if (env['outcome'] == 'SUCCESS' && env['tokenOrAssertion'] != null) {
      headers['X-AppArmorX-Attest'] = env['tokenOrAssertion'].toString();
      if (env['keyId'] != null) {
        headers['X-AppArmorX-KeyId'] = env['keyId'].toString();
      }
    } else if (env['errorReason'] != null) {
      headers['X-AppArmorX-Attest-Unavailable'] = env['errorReason'].toString();
    }
    return headers;
  }

  static String computeRequestHashBase64Url({
    required String method,
    required String canonicalPathWithQuery,
    required int epochSeconds,
    required String nonceUuid,
    Uint8List? bodyBytes,
  }) {
    final normalizedPath = canonicalPathWithQuery.startsWith('/') ? canonicalPathWithQuery : '/$canonicalPathWithQuery';
    final bodyHex = sha256.convert(bodyBytes ?? Uint8List(0)).toString();
    final canonical = '${method.trim().toUpperCase()}\n$normalizedPath\n$epochSeconds\n$nonceUuid\n$bodyHex';
    final digest = sha256.convert(utf8.encode(canonical)).bytes;
    return base64Url.encode(digest).replaceAll('=', '');
  }

  static String _randomUuidV4() {
    final bytes = List<int>.generate(16, (_) => _random.nextInt(256));
    bytes[6] = (bytes[6] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    String hex(int n) => n.toRadixString(16).padLeft(2, '0');
    return '${hex(bytes[0])}${hex(bytes[1])}${hex(bytes[2])}${hex(bytes[3])}-'
        '${hex(bytes[4])}${hex(bytes[5])}-'
        '${hex(bytes[6])}${hex(bytes[7])}-'
        '${hex(bytes[8])}${hex(bytes[9])}-'
        '${bytes.sublist(10, 16).map(hex).join()}';
  }
}
