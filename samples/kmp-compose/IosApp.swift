import SwiftUI
import AppArmorX

@main
struct AppArmorXMinimalSampleApp: App {
    @StateObject private var security = SecurityModel()

    init() {
        AppArmorXSwiftClient.configure(
            ed25519PublicKey: Bundle.main.object(forInfoDictionaryKey: "AppArmorXEd25519PublicKey") as? String ?? "",
            remoteManifestUrl: "https://cdn.example.com/apparmorx/pins.json"
        )
    }

    var body: some Scene {
        WindowGroup {
            VStack(spacing: 12) {
                Text("AppArmorX Posture: \(security.state)")
                    .font(.headline)
            }
            .task {
                for await report in AppArmorXSwiftClient.shared.postureStream(intervalSeconds: 5) {
                    security.state = report.state
                }
            }
        }
    }
}

@MainActor
final class SecurityModel: ObservableObject {
    @Published var state: String = "CHECKING"
}
