export interface AppArmorXExpoPluginProps {
  ed25519PublicKey?: string;
  playIntegrityCloudProjectNumber?: number;
  remoteManifestUrl?: string;
  expectedTeamId?: string;
  enableScreenShield?: boolean;
  antiPtraceHardening?: boolean;
  telemetryEndpoint?: string;
  iosMinimumVersion?: string;
}

/**
 * Expo CNG (Continuous Native Generation) config plugin configuring Android Gradle/Manifest
 * metadata and iOS deployment floor for `@apparmorx/react-native`.
 */
export function withAppArmorX(config: Record<string, any>, props: AppArmorXExpoPluginProps = {}): Record<string, any> {
  const ios = {
    ...(config.ios ?? {}),
    deploymentTarget: props.iosMinimumVersion ?? config.ios?.deploymentTarget ?? '15.0',
    infoPlist: {
      ...(config.ios?.infoPlist ?? {}),
      AppArmorXEd25519PublicKey: props.ed25519PublicKey ?? '',
      ...(props.remoteManifestUrl ? { AppArmorXRemoteManifestUrl: props.remoteManifestUrl } : {}),
      ...(props.expectedTeamId ? { AppArmorXExpectedTeamId: props.expectedTeamId } : {}),
    },
  };
  const android = {
    ...(config.android ?? {}),
    permissions: Array.from(new Set([...(config.android?.permissions ?? []), 'android.permission.INTERNET'])),
  };
  return {
    ...config,
    ios,
    android,
    extra: {
      ...(config.extra ?? {}),
      appArmorX: {
        ed25519PublicKey: props.ed25519PublicKey ?? '',
        playIntegrityCloudProjectNumber: props.playIntegrityCloudProjectNumber ?? 0,
        remoteManifestUrl: props.remoteManifestUrl ?? '',
        expectedTeamId: props.expectedTeamId ?? '',
        enableScreenShield: Boolean(props.enableScreenShield),
        antiPtraceHardening: Boolean(props.antiPtraceHardening),
        telemetryEndpoint: props.telemetryEndpoint ?? '',
      },
    },
  };
}

export default withAppArmorX;
