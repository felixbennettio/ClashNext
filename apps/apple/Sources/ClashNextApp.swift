import SwiftUI

@main
struct ClashNextApp: App {
    var body: some Scene {
        WindowGroup("ClashNext") {
            ProfileInspectorView()
        }
        #if os(macOS)
        .defaultSize(width: 520, height: 400)
        #endif
    }
}
