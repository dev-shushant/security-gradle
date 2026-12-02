import type { AppArmorXExpoPluginProps } from '@apparmorx/react-native/plugin';

const securityProps: AppArmorXExpoPluginProps = {
  ed25519PublicKey: 'replace-with-32-byte-ed25519-base64url-pubkey',
  playIntegrityCloudProjectNumber: 123456789012,
  remoteManifestUrl: 'https://cdn.example.com/apparmorx/pins.json',
  enableScreenShield: true,
};

export default {
  name: 'AppArmorX Minimal RN Sample',
  slug: 'apparmorx-minimal-rn',
  plugins: [['@apparmorx/react-native/plugin', securityProps]],
};
