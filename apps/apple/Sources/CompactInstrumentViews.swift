import Foundation
import SwiftUI

#if os(macOS)
import AppKit
#endif

// MARK: - iPhone One-Handed 4-Tab Instrument View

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
            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: 12) {
                        compactSignalCard(palette: palette)
                        StatusBannersView(store: store)
                        PendingDiffBannerView(store: store)
                        ProfileControlPlaneView(store: store, onOpenProfile: onOpenProfile)
                        TakeoverControlPlaneView(store: store)
                    }
                    .padding(14)
                }
                .background(palette.canvas)
                .navigationTitle("ClashNext")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
            }
            .tabItem {
                Label("Dashboard", systemImage: "waveform.path.ecg")
            }
            .tag(0)

            NavigationStack {
                ScrollView {
                    PolicyGroupsPlaneView(store: store)
                        .padding(14)
                }
                .background(palette.canvas)
                .navigationTitle("Policy Groups")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
            }
            .tabItem {
                Label("Groups", systemImage: "slider.horizontal.3")
            }
            .tag(1)

            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        RouteTracePlaneView(store: store)
                        LiveConnectionsPlaneView(store: store)
                    }
                    .padding(14)
                }
                .background(palette.canvas)
                .navigationTitle("Trace & Sessions")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
            }
            .tabItem {
                Label("Trace", systemImage: "arrow.triangle.branch")
            }
            .tag(2)

            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        ProfileDiffPlaneView(store: store, onOpenDiffFile: onOpenDiffFile)
                        DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics)
                    }
                    .padding(14)
                }
                .background(palette.canvas)
                .navigationTitle("Diagnostics")
                #if os(iOS)
                .navigationBarTitleDisplayMode(.inline)
                #endif
            }
            .tabItem {
                Label("Diagnostics", systemImage: "stethoscope")
            }
            .tag(3)
        }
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
                    Text("▲ \(InstrumentFormat.rate(store.snapshot?.traffic.up_bps ?? 0))")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(InstrumentPalette.healthy)
                    Text("▼ \(InstrumentFormat.rate(store.snapshot?.traffic.down_bps ?? 0))")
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
                Text("▲ \(InstrumentFormat.rate(store.snapshot?.traffic.up_bps ?? 0))")
                    .foregroundStyle(InstrumentPalette.healthy)
                Spacer()
                Text("▼ \(InstrumentFormat.rate(store.snapshot?.traffic.down_bps ?? 0))")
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
                Button("Open Main Window") {
                    openWindow(id: "main")
                    NSApplication.shared.activate()
                }
                .buttonStyle(.borderedProminent)
                .tint(InstrumentPalette.focus)
                .controlSize(.small)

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
