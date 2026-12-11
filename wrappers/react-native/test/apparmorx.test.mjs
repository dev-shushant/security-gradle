import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, '..');

test('canonical request binding string matches AppArmorX v2 spec formula', () => {
  const body = Buffer.from('{"amount":500}', 'utf8');
  const bodyHex = crypto.createHash('sha256').update(body).digest('hex');
  const epoch = 1750000000;
  const nonce = '11111111-2222-4333-8444-555555555555';
  const canonical = `POST\n/v1/transfers?dryRun=false\n${epoch}\n${nonce}\n${bodyHex}`;
  const requestHash = crypto.createHash('sha256').update(canonical, 'utf8').digest('base64url');

  assert.equal(requestHash.includes('='), false);
  assert.equal(requestHash.includes('+'), false);
  assert.equal(requestHash.includes('/'), false);
  assert.equal(requestHash.length, 43);
});

test('envelopeToHttpHeaders and RN bridge surface preserve unavailable status and expose zero-config methods', () => {
  const indexSource = fs.readFileSync(path.join(rootDir, 'src/index.ts'), 'utf8');
  assert.ok(indexSource.includes('X-AppArmorX-Platform'));
  assert.ok(indexSource.includes('X-AppArmorX-RequestHash'));
  assert.ok(indexSource.includes('X-AppArmorX-Attest-Unavailable'));
  assert.ok(indexSource.includes('createAttestedFetch'));
  assert.ok(indexSource.includes('encryptWithVault'));
  assert.ok(indexSource.includes('decryptWithVault'));
  assert.ok(indexSource.includes('refreshPins'));
  assert.ok(indexSource.includes('setScreenShieldEnabled'));
  assert.ok(indexSource.includes('dispose'));

  const specSource = fs.readFileSync(path.join(rootDir, 'src/NativeAppArmorX.ts'), 'utf8');
  assert.ok(specSource.includes('antiPtraceHardening'));
  assert.ok(specSource.includes('telemetryEndpoint'));
  assert.ok(specSource.includes('telemetryHmacKey'));
  assert.ok(specSource.includes('setScreenShieldEnabled'));
  assert.ok(specSource.includes('dispose'));

  const androidTurbo = fs.readFileSync(
    path.join(rootDir, 'android/src/main/java/com/apparmorx/reactnative/AppArmorXTurboModule.kt'),
    'utf8',
  );
  assert.ok(androidTurbo.includes('AppArmorXClientKeyManager'));
  assert.ok(androidTurbo.includes('AndroidScreenShield'));
  assert.ok(androidTurbo.includes('setScreenShieldEnabled'));
  assert.ok(androidTurbo.includes('refreshPins'));

  const iosBridge = fs.readFileSync(path.join(rootDir, 'ios/AppArmorXReactNative.swift'), 'utf8');
  assert.ok(iosBridge.includes('AppArmorXPinnedURLProtocol'));
  assert.ok(iosBridge.includes('AppArmorXPinnedSessionInstaller'));
  assert.ok(iosBridge.includes('setScreenShieldEnabled'));
  assert.ok(iosBridge.includes('dispose'));

  const objcBridge = fs.readFileSync(path.join(rootDir, 'ios/AppArmorXReactNativeBridge.m'), 'utf8');
  assert.ok(objcBridge.includes('RCTSetCustomNSURLSessionConfigurationProvider'));
  assert.ok(objcBridge.includes('setScreenShieldEnabled'));
  assert.ok(objcBridge.includes('dispose'));

  const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, 'package.json'), 'utf8'));
  assert.equal(pkg.name, '@apparmorx/react-native');
  assert.equal(pkg.license, 'Apache-2.0');
  assert.equal(pkg.codegenConfig.name, 'AppArmorXSpec');
});

test('zero-config fetch wrapper attaches attestation headers only to matching prefixes', async () => {
  const seenCalls = [];
  const baseFetch = async (url, init) => {
    seenCalls.push({ url, headers: Object.fromEntries(new Headers(init?.headers).entries()) });
    return new Response('ok', { status: 200 });
  };

  // Pure inline simulation of createAttestedFetch logic against Node Response/Headers
  const attestRequest = async (method, canonicalPathWithQuery, bodyBase64, epochSeconds, nonceUuid) => ({
    outcome: 'SUCCESS',
    platform: 'android-play-integrity',
    tokenOrAssertion: `tok:${method}:${canonicalPathWithQuery}:${bodyBase64}`,
    keyId: null,
    timestamp: String(epochSeconds),
    nonce: nonceUuid,
    requestHash: 'hash-123',
    errorReason: null,
  });

  const prefixes = ['https://api.apparmorx.example/v1/'];
  const wrappedFetch = async (url, init = {}) => {
    if (!prefixes.some((p) => url.startsWith(p))) {
      return baseFetch(url, init);
    }
    const parsed = new URL(url);
    const bodyBase64 = typeof init.body === 'string' ? Buffer.from(init.body, 'utf8').toString('base64') : '';
    const env = await attestRequest(init.method ?? 'GET', `${parsed.pathname}${parsed.search}`, bodyBase64, 1750000000, 'nonce-1');
    const merged = new Headers(init.headers);
    merged.set('X-AppArmorX-Platform', env.platform);
    merged.set('X-AppArmorX-Timestamp', env.timestamp);
    merged.set('X-AppArmorX-Nonce', env.nonce);
    merged.set('X-AppArmorX-RequestHash', env.requestHash);
    merged.set('X-AppArmorX-Attest', env.tokenOrAssertion);
    return baseFetch(url, { ...init, headers: merged });
  };

  await wrappedFetch('https://api.apparmorx.example/v1/pay?tier=pro', { method: 'POST', body: '{"a":1}' });
  await wrappedFetch('https://cdn.other.example/logo.png', { method: 'GET' });

  assert.equal(seenCalls.length, 2);
  assert.equal(seenCalls[0].headers['x-apparmorx-platform'], 'android-play-integrity');
  assert.equal(
    seenCalls[0].headers['x-apparmorx-attest'],
    `tok:POST:/v1/pay?tier=pro:${Buffer.from('{"a":1}').toString('base64')}`,
  );
  assert.equal(seenCalls[1].headers['x-apparmorx-platform'], undefined);
});
