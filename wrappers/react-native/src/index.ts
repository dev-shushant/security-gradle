import NativeAppArmorX, {
  type NativeAttestEnvelope,
  type NativeInitConfig,
  type NativePostureReport,
  type Spec,
} from './NativeAppArmorX';

export type {
  NativeAttestEnvelope,
  NativeEvidenceItem,
  NativeInitConfig,
  NativePostureReport,
} from './NativeAppArmorX';

export enum KeyProtectionLevel {
  HARDWARE_PREFERRED = 'HARDWARE_PREFERRED',
  HARDWARE_STRICT = 'HARDWARE_STRICT',
  BIOMETRY_CURRENT_SET = 'BIOMETRY_CURRENT_SET',
}

export interface AppArmorXInitOptions extends NativeInitConfig {
  /**
   * Optional list of URL prefixes (e.g. `['https://api.example.com/v1/']`). When supplied,
   * `AppArmorX.initialize(...)` automatically installs a zero-boilerplate `globalThis.fetch`
   * wrapper that attaches `X-AppArmorX-*` hardware attestation headers to matching requests.
   */
  attestedUrlPrefixes?: string[];
}

export function formatCanonicalBindingString(params: {
  method: string;
  canonicalPathWithQuery: string;
  epochSeconds: number;
  nonceUuid: string;
  bodySha256Hex: string;
}): string {
  const method = params.method.trim().toUpperCase();
  const path = params.canonicalPathWithQuery.trim().startsWith('/')
    ? params.canonicalPathWithQuery.trim()
    : `/${params.canonicalPathWithQuery.trim()}`;
  return `${method}\n${path}\n${params.epochSeconds}\n${params.nonceUuid}\n${params.bodySha256Hex}`;
}

export function envelopeToHttpHeaders(envelope: NativeAttestEnvelope): Record<string, string> {
  const headers: Record<string, string> = {
    'X-AppArmorX-Platform': envelope.platform,
    'X-AppArmorX-Timestamp': envelope.timestamp,
    'X-AppArmorX-Nonce': envelope.nonce,
    'X-AppArmorX-RequestHash': envelope.requestHash,
  };
  if (envelope.outcome === 'SUCCESS' && envelope.tokenOrAssertion) {
    headers['X-AppArmorX-Attest'] = envelope.tokenOrAssertion;
    if (envelope.keyId) {
      headers['X-AppArmorX-KeyId'] = envelope.keyId;
    }
  } else if (envelope.errorReason) {
    headers['X-AppArmorX-Attest-Unavailable'] = envelope.errorReason;
  }
  return headers;
}

type FetchFn = typeof globalThis.fetch;

let originalGlobalFetch: FetchFn | null = null;
const APPARMORX_WRAPPED_FLAG = '__appArmorXWrapped';

export function createAttestedFetch(params: {
  baseFetch: FetchFn;
  nativeModule: Pick<Spec, 'attestRequest'>;
  attestedUrlPrefixes: string[];
  nowEpochSeconds?: () => number;
  nonceFactory?: () => string;
}): FetchFn {
  const prefixes = params.attestedUrlPrefixes.filter((p) => p.trim().length > 0);
  const nowSec = params.nowEpochSeconds ?? (() => Math.floor(Date.now() / 1000));
  const nextNonce = params.nonceFactory ?? cryptoRandomUuidV4;

  const wrapped: FetchFn = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const rawUrl = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const shouldAttest = prefixes.some((prefix) => rawUrl.startsWith(prefix));
    if (!shouldAttest) {
      return params.baseFetch(input, init);
    }

    const method = (init?.method ?? (typeof input !== 'string' && !(input instanceof URL) ? input.method : 'GET')).toUpperCase();
    const parsedUrl = new URL(rawUrl);
    const canonicalPathWithQuery = `${parsedUrl.pathname || '/'}${parsedUrl.search}`;
    const bodyBase64 = encodeBodyBase64(init?.body);
    const envelope = await params.nativeModule.attestRequest(
      method,
      canonicalPathWithQuery,
      bodyBase64,
      nowSec(),
      nextNonce(),
    );
    const attestHeaders = envelopeToHttpHeaders(envelope);

    const mergedHeaders = new Headers(
      init?.headers ?? (typeof input !== 'string' && !(input instanceof URL) ? input.headers : undefined),
    );
    for (const [key, value] of Object.entries(attestHeaders)) {
      mergedHeaders.set(key, value);
    }
    return params.baseFetch(input, { ...init, headers: mergedHeaders });
  };

  (wrapped as unknown as Record<string, boolean>)[APPARMORX_WRAPPED_FLAG] = true;
  return wrapped;
}

function installFetchAttestation(prefixes: string[]): void {
  if (prefixes.length === 0 || typeof globalThis.fetch !== 'function') return;
  const current = globalThis.fetch as FetchFn & Record<string, boolean>;
  if (!current[APPARMORX_WRAPPED_FLAG]) {
    originalGlobalFetch = current;
  }
  const base = originalGlobalFetch ?? current;
  globalThis.fetch = createAttestedFetch({
    baseFetch: base,
    nativeModule: NativeAppArmorX,
    attestedUrlPrefixes: prefixes,
  });
}

export function uninstallFetchAttestation(): void {
  if (originalGlobalFetch) {
    globalThis.fetch = originalGlobalFetch;
    originalGlobalFetch = null;
  }
}

export const AppArmorX = {
  /**
   * 1-line zero-boilerplate setup: initializes the native AppArmorX SDK, installs OkHttp /
   * NSURLSession SPKI pinning (unless `installPinning === false`), and optionally wraps
   * `globalThis.fetch` to auto-attach hardware attestation headers for `attestedUrlPrefixes`.
   */
  initialize: async (config: AppArmorXInitOptions = {}): Promise<void> => {
    const { attestedUrlPrefixes, ...nativeConfig } = config;
    await NativeAppArmorX.initialize(nativeConfig);
    if (nativeConfig.installPinning !== false) {
      await NativeAppArmorX.installPinnedNetworking();
    }
    if (attestedUrlPrefixes && attestedUrlPrefixes.length > 0) {
      installFetchAttestation(attestedUrlPrefixes);
    }
  },
  setScreenShieldEnabled: (enabled: boolean): Promise<void> => NativeAppArmorX.setScreenShieldEnabled(enabled),
  dispose: async (): Promise<void> => {
    uninstallFetchAttestation();
    await NativeAppArmorX.dispose();
  },
  scanPosture: (): Promise<NativePostureReport> => NativeAppArmorX.scanPosture(),
  applySignedPinManifest: (envelopeBase64: string): Promise<boolean> =>
    NativeAppArmorX.applySignedPinManifest(envelopeBase64),
  applySignedPolicy: (envelopeBase64: string): Promise<boolean> =>
    NativeAppArmorX.applySignedPolicy(envelopeBase64),
  refreshPins: (force = true): Promise<boolean> => NativeAppArmorX.refreshPins(force),
  installPinnedNetworking: (): Promise<void> => NativeAppArmorX.installPinnedNetworking(),
  uninstallFetchAttestation,
  ensureKeyPair: (
    alias: string,
    protection: KeyProtectionLevel = KeyProtectionLevel.HARDWARE_PREFERRED,
  ): Promise<string> => NativeAppArmorX.ensureKeyPair(alias, protection),
  signWithVault: (alias: string, payloadBase64: string, promptTitle?: string): Promise<string> =>
    NativeAppArmorX.signWithVault(alias, payloadBase64, promptTitle ?? null),
  encryptWithVault: (
    alias: string,
    plaintextBase64: string,
    options?: {
      associatedDataBase64?: string;
      protection?: KeyProtectionLevel;
      promptTitle?: string;
    },
  ): Promise<string> =>
    NativeAppArmorX.encryptWithVault(
      alias,
      plaintextBase64,
      options?.associatedDataBase64 ?? null,
      options?.protection ?? KeyProtectionLevel.HARDWARE_PREFERRED,
      options?.promptTitle ?? null,
    ),
  decryptWithVault: (
    alias: string,
    ciphertextBase64: string,
    options?: {
      associatedDataBase64?: string;
      promptTitle?: string;
    },
  ): Promise<string> =>
    NativeAppArmorX.decryptWithVault(
      alias,
      ciphertextBase64,
      options?.associatedDataBase64 ?? null,
      options?.promptTitle ?? null,
    ),
  attestRequest: (
    method: string,
    canonicalPathWithQuery: string,
    bodyBase64 = '',
    epochSeconds = Math.floor(Date.now() / 1000),
    nonceUuid = cryptoRandomUuidV4(),
  ): Promise<NativeAttestEnvelope> =>
    NativeAppArmorX.attestRequest(method, canonicalPathWithQuery, bodyBase64, epochSeconds, nonceUuid),
};

function encodeBodyBase64(body: BodyInit | null | undefined): string {
  if (body == null) return '';
  if (typeof body === 'string') {
    return bytesToBase64(utf8Encode(body));
  }
  if (body instanceof ArrayBuffer) {
    return bytesToBase64(new Uint8Array(body));
  }
  if (ArrayBuffer.isView(body)) {
    return bytesToBase64(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
  }
  return '';
}

function utf8Encode(text: string): Uint8Array {
  if (typeof TextEncoder !== 'undefined') {
    return new TextEncoder().encode(text);
  }
  const bytes: number[] = [];
  for (let i = 0; i < text.length; i++) {
    bytes.push(text.charCodeAt(i) & 0xff);
  }
  return new Uint8Array(bytes);
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function cryptoRandomUuidV4(): string {
  const hex = '0123456789abcdef';
  let out = '';
  for (let i = 0; i < 36; i++) {
    if (i === 8 || i === 13 || i === 18 || i === 23) {
      out += '-';
    } else if (i === 14) {
      out += '4';
    } else if (i === 19) {
      out += hex[(Math.floor(Math.random() * 16) & 0x3) | 0x8];
    } else {
      out += hex[Math.floor(Math.random() * 16)];
    }
  }
  return out;
}
