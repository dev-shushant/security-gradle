import 'package:flutter/widgets.dart';
import 'package:apparmorx_flutter/apparmorx_flutter.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // 1-line setup: initializes native RASP/Attest/Vault + syncs pins + sets HttpOverrides.global
  await AppArmorXFlutter.initialize(
    remoteManifestUrl: 'https://cdn.example.com/apparmorx/pins.json',
    enableScreenShield: true,
  );
  runApp(const AppArmorXMinimalFlutterApp());
}

class AppArmorXMinimalFlutterApp extends StatelessWidget {
  const AppArmorXMinimalFlutterApp({super.key});

  @override
  Widget build(BuildContext context) {
    return Directionality(
      textDirection: TextDirection.ltr,
      child: Center(
        child: StreamBuilder<Map<Object?, Object?>>(
          stream: AppArmorXFlutter.postureStream(),
          builder: (context, snapshot) {
            final state = snapshot.data?['state']?.toString() ?? 'CHECKING';
            return Text('AppArmorX Posture: $state');
          },
        ),
      ),
    );
  }
}
