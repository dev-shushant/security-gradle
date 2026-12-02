import 'package:pigeon/pigeon.dart';

class FlutterInitConfig {
  FlutterInitConfig({
    this.ed25519PublicKey = '',
    this.expectedPackageOrBundleId,
    this.expectedTeamId,
    this.remoteManifestUrl = '',
    this.clientIdentityAlias,
    this.playIntegrityCloudProjectNumber = 0,
    this.failClosedPinning = true,
    this.killOnConfirmedHooking = false,
    this.enableScreenShield = false,
  });

  String ed25519PublicKey;
  String? expectedPackageOrBundleId;
  String? expectedTeamId;
  String remoteManifestUrl;
  String? clientIdentityAlias;
  int playIntegrityCloudProjectNumber;
  bool failClosedPinning;
  bool killOnConfirmedHooking;
  bool enableScreenShield;
}

class FlutterEvidenceItem {
  FlutterEvidenceItem({
    required this.checkId,
    required this.engine,
    required this.status,
    this.reasonCode,
    required this.isAdvisory,
    required this.timestampEpochMs,
  });

  String checkId;
  String engine;
  String status;
  String? reasonCode;
  bool isAdvisory;
  int timestampEpochMs;
}

class FlutterPostureReport {
  FlutterPostureReport({
    required this.state,
    required this.policySequence,
    required this.generatedAtEpochMs,
    required this.evidence,
  });

  String state;
  int policySequence;
  int generatedAtEpochMs;
  List<FlutterEvidenceItem?> evidence;
}

class FlutterAttestEnvelope {
  FlutterAttestEnvelope({
    required this.outcome,
    required this.platform,
    this.tokenOrAssertion,
    this.keyId,
    required this.timestamp,
    required this.nonce,
    required this.requestHash,
    this.errorReason,
  });

  String outcome;
  String platform;
  String? tokenOrAssertion;
  String? keyId;
  String timestamp;
  String nonce;
  String requestHash;
  String? errorReason;
}

@HostApi()
abstract class AppArmorXHostApi {
  @async
  void initialize(FlutterInitConfig config);

  @async
  FlutterPostureReport scanPosture();

  @async
  bool applySignedPinManifest(Uint8List envelopeBytes);

  @async
  bool applySignedPolicy(Uint8List envelopeBytes);

  @async
  bool refreshPins(bool force);

  @async
  List<String?> getActivePinsForHost(String host);

  @async
  Map<String?, List<String?>?> getAllActivePins();

  @async
  Uint8List ensureKeyPair(String alias, String protectionLevel);

  @async
  Uint8List signWithVault(String alias, Uint8List payload, String? promptTitle);

  @async
  Uint8List encryptWithVault(
    String alias,
    Uint8List plaintext,
    Uint8List? associatedData,
    String protectionLevel,
    String? promptTitle,
  );

  @async
  Uint8List decryptWithVault(
    String alias,
    Uint8List ciphertext,
    Uint8List? associatedData,
    String? promptTitle,
  );

  @async
  FlutterAttestEnvelope attestRequest(
    String method,
    String canonicalPathWithQuery,
    Uint8List bodyBytes,
    int epochSeconds,
    String nonceUuid,
  );
}
