import type { TurboModule } from 'react-native';
import { TurboModuleRegistry } from 'react-native';

export interface NativeEvidenceItem {
  checkId: string;
  engine: string;
  status: 'CLEAR' | 'DETECTED' | 'UNAVAILABLE';
  reasonCode: string | null;
  isAdvisory: boolean;
  timestampEpochMs: number;
}

export interface NativePostureReport {
  state: 'CHECKING' | 'READY' | 'INDETERMINATE' | 'RESTRICTED';
  policySequence: number;
  generatedAtEpochMs: number;
  evidence: NativeEvidenceItem[];
}

export interface NativeAttestEnvelope {
  outcome: 'SUCCESS' | 'UNAVAILABLE' | 'FAILURE';
  platform: string;
  tokenOrAssertion: string | null;
  keyId: string | null;
  timestamp: string;
  nonce: string;
  requestHash: string;
  errorReason: string | null;
}

export interface NativeInitConfig {
  ed25519PublicKey?: string;
  expectedPackageOrBundleId?: string;
  expectedTeamId?: string;
  remoteManifestUrl?: string;
  clientIdentityAlias?: string;
  playIntegrityCloudProjectNumber?: number;
  failClosedPinning?: boolean;
  antiPtraceHardening?: boolean;
  killOnConfirmedHooking?: boolean;
  installPinning?: boolean;
  enableScreenShield?: boolean;
  telemetryEndpoint?: string;
  telemetryHmacKey?: string;
}

export interface Spec extends TurboModule {
  initialize(config: NativeInitConfig): Promise<void>;
  setScreenShieldEnabled(enabled: boolean): Promise<void>;
  dispose(): Promise<void>;
  scanPosture(): Promise<NativePostureReport>;
  applySignedPinManifest(envelopeBase64: string): Promise<boolean>;
  applySignedPolicy(envelopeBase64: string): Promise<boolean>;
  refreshPins(force: boolean): Promise<boolean>;
  installPinnedNetworking(): Promise<void>;
  ensureKeyPair(alias: string, protection: string): Promise<string>;
  signWithVault(alias: string, payloadBase64: string, promptTitle: string | null): Promise<string>;
  encryptWithVault(
    alias: string,
    plaintextBase64: string,
    associatedDataBase64: string | null,
    protection: string,
    promptTitle: string | null,
  ): Promise<string>;
  decryptWithVault(
    alias: string,
    ciphertextBase64: string,
    associatedDataBase64: string | null,
    promptTitle: string | null,
  ): Promise<string>;
  attestRequest(
    method: string,
    canonicalPathWithQuery: string,
    bodyBase64: string,
    epochSeconds: number,
    nonceUuid: string,
  ): Promise<NativeAttestEnvelope>;
}

export default TurboModuleRegistry.getEnforcing<Spec>('NativeAppArmorX');
