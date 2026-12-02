import 'package:flutter_test/flutter_test.dart';
import 'package:apparmorx_minimal_flutter_sample/main.dart';

void main() {
  testWidgets('renders AppArmorX minimal sample posture widget', (WidgetTester tester) async {
    await tester.pumpWidget(const AppArmorXMinimalFlutterApp());
    expect(find.text('AppArmorX Posture: CHECKING'), findsOneWidget);
  });
}
