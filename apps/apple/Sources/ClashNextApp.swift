import SwiftUI

@main
@MainActor
struct ClashNextApp: App {
    @State private var store = ClashNextStore()

    var body: some Scene {
        WindowGroup("ClashNext", id: "main") {
            ClashNextRootView(store: store)
        }
        #if os(macOS)
        .defaultSize(width: 1080, height: 720)
        #endif

        #if os(macOS)
        MenuBarExtra("ClashNext", systemImage: "waveform.path.ecg") {
            MacMenuBarMicroPanelView(store: store)
        }
        .menuBarExtraStyle(.window)
        #endif
    }
}
