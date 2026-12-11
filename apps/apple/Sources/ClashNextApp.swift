import SwiftUI

@main
@MainActor
struct ClashNextApp: App {
    @State private var store = ClashNextStore()
    @AppStorage("client.appearance") private var appearance = ClientAppearance.system

    #if os(macOS)
    @AppStorage("client.menuRate") private var menuRate = false
    #endif

    var body: some Scene {
        WindowGroup("ClashNext", id: "main") {
            ClashNextRootView(store: store)
                .tint(.primary)
                .preferredColorScheme(appearance.scheme)
        }
        #if os(macOS)
        .defaultSize(width: 1080, height: 720)
        #endif

        #if os(macOS)
        MenuBarExtra {
            MacRouteStatusMenu(store: store)
        } label: {
            let running = store.isSystemTunnelConnected || store.isLocalRuntimeRunning
            let rate = InstrumentFormat.rate(store.snapshot?.traffic.down_bps)
            let status = running ? "ClashNext / 代理运行中" : "ClashNext / 代理未运行"
            Image("RouteStatus")
                .renderingMode(.template)
                .accessibilityLabel(menuRate ? "\(status) / 下载 \(rate)" : status)
            if menuRate { Text(rate).monospacedDigit().accessibilityHidden(true) }
        }
        .menuBarExtraStyle(.menu)
        #endif
    }
}
