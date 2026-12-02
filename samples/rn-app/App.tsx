import React, { useEffect, useState } from 'react';
import { Text, View } from 'react-native';
import { AppArmorX, type NativePostureReport } from '@apparmorx/react-native';

export default function App() {
  const [posture, setPosture] = useState<NativePostureReport | null>(null);

  useEffect(() => {
    (async () => {
      // 1-line setup: initializes RASP + pinning (OkHttp/URLProtocol) + auto-attests matching fetch() URLs
      await AppArmorX.initialize({
        attestedUrlPrefixes: ['https://api.example.com/v1/'],
      });
      setPosture(await AppArmorX.scanPosture());
    })();
  }, []);

  async function submitProtectedPayment() {
    // Plain fetch(): pinning + X-AppArmorX-* hardware attestation headers are injected internally
    await fetch('https://api.example.com/v1/pay', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ amount: 500 }),
    });
  }

  return (
    <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center' }}>
      <Text onPress={submitProtectedPayment}>
        AppArmorX Posture: {posture?.state ?? 'CHECKING'}
      </Text>
    </View>
  );
}
