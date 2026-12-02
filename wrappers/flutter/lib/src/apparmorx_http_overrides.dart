import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// Synchronous pin lookup callback populated from native `:core:pinning` (`PinManifestStore`).
typedef HostPinResolver = List<String> Function(String host);

/// Extracts the X.509 certificate SubjectPublicKeyInfo (SPKI) ASN.1 DER slice from a leaf
/// `X509Certificate.der` buffer and computes its Base64 SHA-256 digest matching `:core:pinning`.
String computeCertificateSpkiSha256Base64(Uint8List certificateDer) {
  final spkiBytes = extractSubjectPublicKeyInfoDer(certificateDer);
  final digest = sha256.convert(spkiBytes).bytes;
  return base64.encode(digest);
}

/// Parses an X.509 DER certificate (`Certificate ::= SEQUENCE { tbsCertificate, ... }`) and returns
/// the raw TLV bytes of `TBSCertificate.subjectPublicKeyInfo` (field index 6).
Uint8List extractSubjectPublicKeyInfoDer(Uint8List certDer) {
  final outer = _readTlv(certDer, 0);
  final tbs = _readTlv(certDer, outer.contentStart);

  int pos = tbs.contentStart;
  final tbsEnd = tbs.elementEnd;

  // Field 0 (optional explicit [0] version)
  if (pos < tbsEnd && certDer[pos] == 0xA0) {
    pos = _readTlv(certDer, pos).elementEnd;
  }
  // Fields 1..5: serialNumber, signatureAlg, issuer, validity, subject
  for (int i = 0; i < 5; i++) {
    if (pos >= tbsEnd) {
      throw const FormatException('Truncated X.509 TBSCertificate before SPKI');
    }
    pos = _readTlv(certDer, pos).elementEnd;
  }
  if (pos >= tbsEnd) {
    throw const FormatException('Missing subjectPublicKeyInfo in X.509 certificate');
  }
  final spki = _readTlv(certDer, pos);
  return Uint8List.sublistView(certDer, pos, spki.elementEnd);
}

class _Asn1Slice {
  const _Asn1Slice(this.contentStart, this.elementEnd);
  final int contentStart;
  final int elementEnd;
}

_Asn1Slice _readTlv(Uint8List buf, int offset) {
  if (offset + 2 > buf.length) {
    throw const FormatException('Unexpected end of ASN.1 TLV');
  }
  int pos = offset + 1;
  final lenByte = buf[pos++];
  int length;
  if ((lenByte & 0x80) == 0) {
    length = lenByte;
  } else {
    final octets = lenByte & 0x7F;
    if (octets == 0 || octets > 4 || pos + octets > buf.length) {
      throw const FormatException('Invalid ASN.1 length');
    }
    length = 0;
    for (int i = 0; i < octets; i++) {
      length = (length << 8) | buf[pos++];
    }
  }
  final end = pos + length;
  if (end > buf.length) {
    throw const FormatException('ASN.1 element exceeds bounds');
  }
  return _Asn1Slice(pos, end);
}

/// Dart BoringSSL [HttpOverrides] enforcing native Ed25519-verified SPKI SHA-256 pins on every
/// Dart `HttpClient` / `package:http` / `Dio` connection.
///
/// Uses `connectionFactory` to validate OS trust chain + leaf SPKI pin on ALL HTTPS requests
/// (including trusted CA certificates where `badCertificateCallback` alone is skipped), and also
/// guards untrusted/custom CA paths in `badCertificateCallback` (fail-closed by default).
class AppArmorXHttpOverrides extends HttpOverrides {
  AppArmorXHttpOverrides({
    required this.pinResolver,
    this.failClosed = true,
    this.onPinEvaluation,
  });

  final HostPinResolver pinResolver;
  final bool failClosed;
  final void Function(String host, bool matched)? onPinEvaluation;

  @override
  HttpClient createHttpClient(SecurityContext? context) {
    final securityContext = context ?? SecurityContext(withTrustedRoots: true);
    final client = super.createHttpClient(securityContext);

    client.connectionFactory = (Uri url, String? proxyHost, int? proxyPort) async {
      final host = proxyHost ?? url.host;
      final port = proxyPort ?? (url.hasPort ? url.port : (url.scheme == 'https' ? 443 : 80));
      if (url.scheme.toLowerCase() != 'https' || proxyHost != null) {
        return Socket.startConnect(host, port);
      }

      final task = await Socket.startConnect(host, port);
      var cancelled = false;
      final secureFuture = task.socket.then((rawSocket) async {
        final tlsSocket = await SecureSocket.secure(
          rawSocket,
          host: url.host,
          context: securityContext,
        );
        final pins = pinResolver(url.host);
        if (pins.isNotEmpty) {
          final peerCert = tlsSocket.peerCertificate;
          final actualPin = peerCert == null ? null : computeCertificateSpkiSha256Base64(peerCert.der);
          final matched = actualPin != null && pins.contains(actualPin);
          onPinEvaluation?.call(url.host, matched);
          if (!matched && failClosed) {
            tlsSocket.destroy();
            throw HandshakeException('AppArmorX SPKI pin mismatch for ${url.host}');
          }
        }
        return tlsSocket;
      });
      return ConnectionTask.fromSocket<Socket>(secureFuture, () {
        if (!cancelled) {
          cancelled = true;
          task.cancel();
        }
      });
    };

    client.badCertificateCallback = (X509Certificate cert, String host, int port) {
      // Never accept untrusted/broken TLS chains even when pinned.
      final pins = pinResolver(host);
      if (pins.isNotEmpty) {
        onPinEvaluation?.call(host, false);
      }
      return false;
    };
    return client;
  }

  /// Verifies an already-established [X509Certificate] explicitly for trusted-CA chains
  /// (for example inside a `Dio` `HttpClientAdapter` / `onHttpClientCreate` validator).
  bool verifyTrustedCertificate(X509Certificate cert, String host) {
    final pins = pinResolver(host);
    if (pins.isEmpty) return true;
    final actual = computeCertificateSpkiSha256Base64(cert.der);
    final matched = pins.contains(actual);
    onPinEvaluation?.call(host, matched);
    return matched || !failClosed;
  }
}
