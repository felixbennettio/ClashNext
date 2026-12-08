import SwiftUI

@main
@MainActor
struct ClashNextApp: App {
    @State private var store = ClashNextStore()

    @AppStorage("client.appearance") private var appearance = ClientAppearance.system

    @AppStorage("client.accent") private var accent = ClientAccent.blue
    #if os(macOS)
    @AppStorage("client.menuRate") private var menuRate = false
    #endif

    var body: some Scene {
        WindowGroup("ClashNext", id: "main") {
            ClashNextRootView(store: store)
                .tint(accent.color)
                .preferredColorScheme(appearance.scheme)
        }
        #if os(macOS)
        .defaultSize(width: 1080, height: 720)
        #endif

        #if os(macOS)
        MenuBarExtra {
            MacMenuBarMicroPanelView(store: store)
                .tint(accent.color)
                .preferredColorScheme(appearance.scheme)
        } label: {
            let running = store.isSystemTunnelConnected || store.isLocalRuntimeRunning
            Image(systemName: running ? "waveform.circle.fill" : "waveform.circle")
            if menuRate { Text(InstrumentFormat.rate(store.snapshot?.traffic.down_bps)) }
        }
        .menuBarExtraStyle(.window)
        #endif
    }
}
