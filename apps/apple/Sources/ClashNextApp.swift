import SwiftUI

@main
@MainActor
struct ClashNextApp: App {
    @State private var tunnel = SplitTunnelController()

    var body: some Scene {
        WindowGroup("ClashNext") {
            ProfileInspectorView(tunnel: tunnel)
        }
        #if os(macOS)
        .defaultSize(width: 520, height: 400)
        #endif
    }
}
