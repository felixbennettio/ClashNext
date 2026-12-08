import Foundation
import SwiftUI

#if os(macOS)
import AppKit
#endif

// MARK: - iPhone One-Handed 5-Tab Instrument View

@MainActor
struct CompactPhoneInstrumentView: View {
    @Bindable var store: ClashNextStore
    let onOpenProfile: () -> Void
    let onOpenDiffFile: () -> Void
    let onExportDiagnostics: () -> Void

    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        TabView(selection: $store.selectedCompactTab) {
            page("首页", symbol: "house", tab: 0) {
                compactSignalCard(palette: palette)
                StatusBannersView(store: store)
                PendingDiffBannerView(store: store)
                ProfileControlPlaneView(store: store, onOpenProfile: onOpenProfile)
                TakeoverControlPlaneView(store: store)
                RuntimeSummaryCard(store: store)
            }
            page("策略", symbol: "slider.horizontal.3", tab: 1) {
                RoutingModeSelectorStrip(store: store)
                PolicyGroupsPlaneView(store: store)
            }
            page("连接", symbol: "point.3.connected.trianglepath.dotted", tab: 2) {
                LiveConnectionsPlaneView(store: store)
            }
            page("配置", symbol: "doc.on.doc", tab: 3) {
                StatusBannersView(store: store)
                PendingDiffBannerView(store: store)
                ProfileControlPlaneView(store: store, onOpenProfile: onOpenProfile)
                ProfileDiffPlaneView(store: store, onOpenDiffFile: onOpenDiffFile)
            }
            page("更多", symbol: "ellipsis.circle", tab: 4) {
                StatusBannersView(store: store)
                RouteTracePlaneView(store: store)
                ClientSettingsView(store: store)
                DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics)
            }
        }
    }

    private func page<Content: View>(_ title: String, symbol: String, tab: Int, @ViewBuilder content: () -> Content) -> some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14, content: content).padding(14)
            }
            .background(InstrumentPalette(isDark: colorScheme == .dark).canvas)
            .navigationTitle(title)
        }
        .tabItem { Label(title, systemImage: symbol) }
        .tag(tab)
    }

    @ViewBuilder
    private func compactSignalCard(palette: InstrumentPalette) -> some View {
        InstrumentPlane {
            HStack {
                SignalFlowThreeStageStrip(store: store)
                Spacer()
            }
            HStack {
                RoutingModeSelectorStrip(store: store)
                Spacer()
                VStack(alignment: .trailing, spacing: 2) {
                    Text("▲ \(InstrumentFormat.rate(store.snapshot?.traffic.up_bps))")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(InstrumentPalette.healthy)
                    Text("▼ \(InstrumentFormat.rate(store.snapshot?.traffic.down_bps))")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(InstrumentPalette.focus)
                }
            }
            SignalWaveformView(
                samples: store.snapshot?.traffic.history ?? [],
                filterPeaksOnly: store.peakWaveformOnly
            )
        }
    }
}

// MARK: - macOS Status Bar Micro-Panel (`MenuBarExtra` 340pt Window)

#if os(macOS)
@MainActor
struct MacMenuBarMicroPanelView: View {
    @Bindable var store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Image(systemName: "waveform.path.ecg")
                    .foregroundStyle(InstrumentPalette.focus)
                Text("ClashNext Signal")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(palette.inkPrimary)
                Spacer()
                InstrumentBadge(
                    label: (store.isSystemTunnelConnected || store.isLocalRuntimeRunning) ? "LIVE" : "STANDBY",
                    tone: (store.isSystemTunnelConnected || store.isLocalRuntimeRunning) ? .healthy : .neutral
                )
            }

            RoutingModeSelectorStrip(store: store)

            HStack {
                Text("▲ \(InstrumentFormat.rate(store.snapshot?.traffic.up_bps))")
                    .foregroundStyle(InstrumentPalette.healthy)
                Spacer()
                Text("▼ \(InstrumentFormat.rate(store.snapshot?.traffic.down_bps))")
                    .foregroundStyle(InstrumentPalette.focus)
            }
            .font(.system(size: 12, weight: .semibold, design: .monospaced))
            .monospacedDigit()

            Divider()

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Local Mixed Proxy")
                        .font(.system(size: 12, weight: .medium))
                    Text(store.isLocalRuntimeRunning ? "127.0.0.1:\(store.localProxyPort)" : "Stopped")
                        .font(.system(size: 10, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(palette.inkSecondary)
                }
                Spacer()
                Button(store.isLocalRuntimeRunning ? "Stop" : "Start") {
                    Task { await store.toggleLocalRuntime() }
                }
                .buttonStyle(.borderedProminent)
                .disabled(store.isLocalRuntimeBusy)
                .tint(store.isLocalRuntimeRunning ? InstrumentPalette.blocked : InstrumentPalette.healthy)
                .controlSize(.small)
            }

            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("System VPN Tunnel")
                        .font(.system(size: 12, weight: .medium))
                    Text(store.systemTunnelStatusLabel)
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(palette.inkSecondary)
                        .lineLimit(1)
                }
                Spacer()
                if store.canStopSystemTunnel {
                    Button("Disconnect") {
                        store.stopSystemTunnel()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                } else {
                    Button("Connect") {
                        Task { await store.startSystemTunnel() }
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                    .disabled(!store.canStartSystemTunnel)
                }
            }

            if let primaryGroup = store.snapshot?.orderedGroups.first(where: { $0.isSelectable }) {
                Divider()
                VStack(alignment: .leading, spacing: 4) {
                    Text("GROUP · \(primaryGroup.name)")
                        .font(.system(size: 10, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.inkMuted)
                    Menu(primaryGroup.now) {
                        ForEach(primaryGroup.all, id: \.self) { member in
                            Button(member) {
                                Task { await store.selectGroupMember(group: primaryGroup.name, member: member) }
                            }
                        }
                    }
                    .font(.system(size: 11, design: .monospaced))
                }
            }

            let topSessions = Array(store.filteredConnections.prefix(3))
            if !topSessions.isEmpty {
                Divider()
                Text("TOP ACTIVE SESSIONS")
                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                    .foregroundStyle(palette.inkMuted)
                ForEach(topSessions) { conn in
                    HStack {
                        Text(conn.displayDestination)
                            .lineLimit(1)
                        Spacer()
                        Text(InstrumentFormat.rate(conn.download_bps + conn.upload_bps))
                            .foregroundStyle(InstrumentPalette.focus)
                    }
                    .font(.system(size: 10, design: .monospaced))
                    .monospacedDigit()
                }
            }

            Divider()

            HStack(spacing: 8) {
                Menu("打开页面") {
                    ForEach(WorkbenchSection.allCases) { page in
                        Button {
                            store.selectedSection = page
                            openWindow(id: "main")
                            NSApplication.shared.activate()
                        } label: { Label(page.rawValue, systemImage: page.symbol) }
                    }
                }

                Button("Copy Proxy Env") {
                    InstrumentFormat.copyToClipboard(store.proxyEnvCommand)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
        }
        .padding(12)
        .frame(width: 340)
        .background(palette.plane)
    }
}
#endif
