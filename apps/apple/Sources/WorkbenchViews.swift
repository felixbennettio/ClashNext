import Combine
import Foundation
import NetworkExtension
import SwiftUI
import UniformTypeIdentifiers

#if os(macOS)
import AppKit
#endif

@MainActor
struct ClashNextRootView: View {
    @Bindable var store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.scenePhase) private var scenePhase
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    #endif

    @State private var showingProfileImporter = false
    @State private var showingDiffImporter = false
    @State private var showingDiagnosticsExporter = false
    @State private var exportDocument = RedactedDiagnosticsDocument(data: Data())

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        Group {
            #if os(macOS)
            DesktopWorkbenchView(
                store: store,
                onOpenProfile: { showingProfileImporter = true },
                onOpenDiffFile: { showingDiffImporter = true },
                onExportDiagnostics: triggerDiagnosticsExport
            )
            #else
            if horizontalSizeClass == .regular {
                DesktopWorkbenchView(
                    store: store,
                    onOpenProfile: { showingProfileImporter = true },
                    onOpenDiffFile: { showingDiffImporter = true },
                    onExportDiagnostics: triggerDiagnosticsExport
                )
            } else {
                CompactPhoneInstrumentView(
                    store: store,
                    onOpenProfile: { showingProfileImporter = true },
                    onOpenDiffFile: { showingDiffImporter = true },
                    onExportDiagnostics: triggerDiagnosticsExport
                )
            }
            #endif
        }
        .background(palette.canvas.ignoresSafeArea())
        .fileImporter(
            isPresented: $showingProfileImporter,
            allowedContentTypes: ProfileInspector.supportedContentTypes
        ) { result in
            switch result {
            case .success(let url):
                Task { await store.importProfileFile(at: url) }
            case .failure(let error):
                let ns = error as NSError
                if ns.domain == NSCocoaErrorDomain && ns.code == NSUserCancelledError { return }
            }
        }
        .fileImporter(
            isPresented: $showingDiffImporter,
            allowedContentTypes: ProfileInspector.supportedContentTypes
        ) { result in
            if case .success(let url) = result {
                Task { await store.compareAgainstFile(at: url) }
            }
        }
        .fileExporter(
            isPresented: $showingDiagnosticsExporter,
            document: exportDocument,
            contentType: .json,
            defaultFilename: "clashnext-redacted-diagnostics.json"
        ) { _ in }
        .task {
            #if os(macOS)
            NSApplication.shared.activate()
            #endif
            await store.bootstrapIfNeeded()
        }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active {
                Task { await store.refreshTunnelPreferences() }
            }
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange).receive(on: RunLoop.main)) { _ in
            store.updateTunnelStatus()
        }
        .onReceive(NotificationCenter.default.publisher(for: .NEVPNConfigurationChange).receive(on: RunLoop.main)) { _ in
            Task { await store.refreshTunnelPreferences() }
        }
    }

    private func triggerDiagnosticsExport() {
        exportDocument = RedactedDiagnosticsDocument(data: store.redactedDiagnosticsData())
        showingDiagnosticsExporter = true
    }
}

// MARK: - Desktop & iPad Live Workbench (Prototype B)

@MainActor
struct DesktopWorkbenchView: View {
    @Bindable var store: ClashNextStore
    let onOpenProfile: () -> Void
    let onOpenDiffFile: () -> Void
    let onExportDiagnostics: () -> Void

    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(spacing: 0) {
            TopSignalHeaderView(store: store, onOpenProfile: onOpenProfile)
            Rectangle()
                .fill(palette.hairline)
                .frame(height: 1)

            HStack(spacing: 0) {
                sidebarRail(palette: palette)
                    .frame(width: 220)
                Rectangle()
                    .fill(palette.hairline)
                    .frame(width: 1)

                ScrollView {
                    VStack(alignment: .leading, spacing: 14) {
                        StatusBannersView(store: store)
                        PendingDiffBannerView(store: store)

                        switch store.selectedSection {
                        case .overview:
                            HStack(alignment: .top, spacing: 14) {
                                VStack(alignment: .leading, spacing: 14) {
                                    ProfileControlPlaneView(store: store, onOpenProfile: onOpenProfile)
                                    TakeoverControlPlaneView(store: store)
                                }
                                .frame(maxWidth: 390)

                                VStack(alignment: .leading, spacing: 14) {
                                    PolicyGroupsPlaneView(store: store)
                                }
                                .frame(maxWidth: .infinity)
                            }
                        case .connections:
                            LiveConnectionsPlaneView(store: store)
                        case .trace:
                            RouteTracePlaneView(store: store)
                        case .diff:
                            ProfileDiffPlaneView(store: store, onOpenDiffFile: onOpenDiffFile)
                        case .doctor:
                            DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics)
                        }
                    }
                    .padding(16)
                }
                .background(palette.canvas)
            }
        }
        .background(palette.canvas)
    }

    @ViewBuilder
    private func sidebarRail(palette: InstrumentPalette) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("INSTRUMENT PLANES")
                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                .foregroundStyle(palette.inkMuted)
                .padding(.horizontal, 10)
                .padding(.top, 12)
                .padding(.bottom, 4)

            ForEach(WorkbenchSection.allCases) { section in
                let active = store.selectedSection == section
                Button {
                    store.selectedSection = section
                } label: {
                    HStack(spacing: 8) {
                        Image(systemName: section.symbol)
                            .font(.system(size: 12, weight: .semibold))
                            .frame(width: 18)
                        Text(section.rawValue)
                            .font(.system(size: 13, weight: active ? .semibold : .regular))
                        Spacer()
                        if section == .connections, let count = store.snapshot?.counts.active_connections, count > 0 {
                            Text("\(count)")
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(active ? InstrumentPalette.focus : palette.inkMuted)
                        }
                    }
                    .foregroundStyle(active ? InstrumentPalette.focus : palette.inkPrimary)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 8)
                    .background(active ? palette.recessed : Color.clear)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .strokeBorder(active ? InstrumentPalette.focus.opacity(0.35) : Color.clear, lineWidth: 1)
                    )
                }
                .buttonStyle(.plain)
            }

            Spacer()

            VStack(alignment: .leading, spacing: 6) {
                SignalWaveformView(
                    samples: store.snapshot?.traffic.history ?? [],
                    filterPeaksOnly: store.peakWaveformOnly
                )
                Toggle("Peak Filter (≥25%)", isOn: $store.peakWaveformOnly)
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(palette.inkSecondary)
                    .toggleStyle(.switch)
                    .controlSize(.mini)
            }
            .padding(.top, 8)
        }
        .padding(10)
        .frame(maxHeight: .infinity, alignment: .topLeading)
        .background(palette.plane)
    }
}

// MARK: - Top Signal Header (3-Stage Signal Flow + Mode Switch + Throughput)

@MainActor
struct TopSignalHeaderView: View {
    @Bindable var store: ClashNextStore
    let onOpenProfile: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 8) {
                    Image(systemName: "waveform.path.ecg")
                        .foregroundStyle(InstrumentPalette.focus)
                        .font(.system(size: 15, weight: .semibold))
                    Text("ClashNext")
                        .font(.system(size: 15, weight: .bold))
                        .foregroundStyle(palette.inkPrimary)
                    InstrumentBadge(
                        label: store.snapshot?.engine.uppercased() ?? "RUST-NATIVE",
                        tone: .focus,
                        showDot: false
                    )
                }
                SignalFlowThreeStageStrip(store: store)
            }

            Spacer(minLength: 8)

            RoutingModeSelectorStrip(store: store)

            VStack(alignment: .trailing, spacing: 3) {
                HStack(spacing: 10) {
                    Text("▲ \(InstrumentFormat.rate(store.snapshot?.traffic.up_bps ?? 0))")
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(InstrumentPalette.healthy)
                    Text("▼ \(InstrumentFormat.rate(store.snapshot?.traffic.down_bps ?? 0))")
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(InstrumentPalette.focus)
                }
                Text(
                    "TOT ▲ \(InstrumentFormat.bytes(store.snapshot?.traffic.bytes_uploaded ?? 0)) · ▼ \(InstrumentFormat.bytes(store.snapshot?.traffic.bytes_downloaded ?? 0))"
                )
                .font(.system(size: 10, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(palette.inkMuted)
            }

            Button(action: onOpenProfile) {
                Label("Open Profile…", systemImage: "folder")
            }
            .buttonStyle(.bordered)
            .keyboardShortcut("o", modifiers: .command)
            .accessibilityIdentifier("header-open-profile-button")
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 10)
        .background(palette.plane)
    }
}

@MainActor
struct SignalFlowThreeStageStrip: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        let ingressLabel: String = {
            if store.isSystemTunnelConnected {
                return "TUN L3"
            }
            if store.isLocalRuntimeRunning {
                return "MIXED 127.0.0.1:\(store.localProxyPort)"
            }
            return "STANDBY"
        }()
        let policyLabel = "\(store.activeMode.upperLabel) · \(store.currentProfile?.report.counts?.rules ?? 0)R"
        let egressLabel: String = {
            if store.activeMode == .direct { return "DIRECT" }
            if let firstGroup = store.snapshot?.orderedGroups.first {
                return "\(firstGroup.name) → \(firstGroup.now)"
            }
            return store.currentProfile != nil ? "STATIC IR" : "NO PROFILE"
        }()

        HStack(spacing: 6) {
            Text(ingressLabel)
                .foregroundStyle(
                    (store.isSystemTunnelConnected || store.isLocalRuntimeRunning)
                        ? InstrumentPalette.healthy
                        : palette.inkMuted
                )
            Text("→").foregroundStyle(palette.inkMuted)
            Text(policyLabel)
                .foregroundStyle(InstrumentPalette.focus)
            Text("→").foregroundStyle(palette.inkMuted)
            Text(egressLabel)
                .foregroundStyle(palette.inkSecondary)
                .lineLimit(1)
        }
        .font(.system(size: 11, weight: .medium, design: .monospaced))
        .monospacedDigit()
    }
}

@MainActor
struct RoutingModeSelectorStrip: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        HStack(spacing: 4) {
            ForEach(RoutingModeOption.allCases) { option in
                let selected = store.activeMode == option
                Button {
                    Task { await store.setRoutingMode(option) }
                } label: {
                    Text(option.title)
                        .font(.system(size: 12, weight: selected ? .semibold : .medium, design: .monospaced))
                        .foregroundStyle(selected ? .white : palette.inkPrimary)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 5)
                        .background(selected ? InstrumentPalette.focus : Color.clear)
                        .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier(option.accessibilityID)
            }
        }
        .padding(3)
        .background(palette.recessed)
        .clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 7, style: .continuous)
                .strokeBorder(palette.hairline, lineWidth: 1)
        )
    }
}

// MARK: - Banners & Pre-Import Diff Preview

@MainActor
struct StatusBannersView: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        if let error = store.errorBanner {
            HStack(spacing: 8) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(InstrumentPalette.blocked)
                Text(error)
                    .font(.system(size: 12))
                    .foregroundStyle(palette.inkPrimary)
                Spacer()
            }
            .padding(10)
            .background(palette.recessed)
            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(InstrumentPalette.blocked.opacity(0.45), lineWidth: 1)
            )
        } else if let status = store.statusBanner {
            HStack(spacing: 8) {
                Circle()
                    .fill(InstrumentPalette.healthy)
                    .frame(width: 7, height: 7)
                Text(status)
                    .font(.system(size: 12))
                    .foregroundStyle(palette.inkSecondary)
                Spacer()
            }
            .padding(9)
            .background(palette.recessed)
            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(palette.hairline, lineWidth: 1)
            )
        }
    }
}

@MainActor
struct PendingDiffBannerView: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        if let next = store.pendingReplacementProfile, let diff = store.pendingReplacementDiff {
            let palette = InstrumentPalette(isDark: colorScheme == .dark)
            InstrumentPlane {
                HStack {
                    InstrumentBadge(label: "PRE-IMPORT DIFF PREVIEW", tone: .degraded)
                    Text(next.sourceName)
                        .font(.system(size: 13, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.inkPrimary)
                    Spacer()
                    Button("Discard") {
                        store.discardPendingReplacement()
                    }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("discard-import-replacement")

                    Button("Apply Replacement") {
                        Task { await store.confirmPendingReplacement() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(InstrumentPalette.focus)
                    .accessibilityIdentifier("confirm-import-replacement")
                }

                let addedNodes = diff.nodes?.added.count ?? 0
                let removedNodes = diff.nodes?.removed.count ?? 0
                let changedNodes = diff.nodes?.changed.count ?? 0
                let routeShifts = diff.target_changes.count
                Text(
                    "Nodes +\(addedNodes) / -\(removedNodes) / Δ\(changedNodes) · Rules \(diff.rules?.old_count ?? 0) → \(diff.rules?.new_count ?? 0) · \(routeShifts)/\(diff.evaluated_targets) sample target routes changed"
                )
                .font(.system(size: 12, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(palette.inkSecondary)
            }
        }
    }
}

// MARK: - Profile & Takeover Control Planes

@MainActor
struct ProfileControlPlaneView: View {
    let store: ClashNextStore
    let onOpenProfile: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        InstrumentPlane {
            HStack {
                Text("PROFILE SOURCE")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(palette.inkMuted)
                Spacer()
                if let fmt = store.currentProfile?.format {
                    InstrumentBadge(label: fmt.shortBadge, tone: .focus, showDot: false)
                }
            }

            if let profile = store.currentProfile {
                Text(profile.sourceName)
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(palette.inkPrimary)
                    .lineLimit(1)

                if let counts = profile.report.counts {
                    Text("\(counts.nodes) Nodes · \(counts.groups) Groups · \(counts.rules) Rules")
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(InstrumentPalette.focus)
                        .accessibilityIdentifier("profile-counts-summary")
                }

                if let sha = profile.report.profile_id {
                    Text("SHA-256 \(sha.prefix(20))…")
                        .font(.system(size: 11, design: .monospaced))
                        .foregroundStyle(palette.inkSecondary)
                        .textSelection(.enabled)
                }

                if let cnrbRules = profile.compiledRuleCount {
                    InstrumentBadge(label: "CNRB MMAP READY · \(cnrbRules) RULES", tone: .healthy)
                }
            } else {
                Text("No active subscription loaded")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(palette.inkPrimary)
                Text("Import a Clash .yaml/.yml, Sing-box .json, or Surge .conf profile up to \(ProfileInspector.maximumSizeMiB) MiB, or load the sanitized sample subscription.")
                    .font(.system(size: 12))
                    .foregroundStyle(palette.inkSecondary)
            }

            HStack(spacing: 8) {
                Button(action: onOpenProfile) {
                    Label("Open Profile…", systemImage: "folder")
                }
                .buttonStyle(.borderedProminent)
                .tint(InstrumentPalette.focus)
                .disabled(store.isCheckingProfile)
                .accessibilityIdentifier("open-profile-button")

                Button {
                    Task { await store.loadSampleProfile() }
                } label: {
                    Label("Load Sample", systemImage: "waveform.badge.plus")
                }
                .buttonStyle(.bordered)
                .disabled(store.isCheckingProfile)
                .accessibilityIdentifier("load-sample-profile")
            }
        }
    }
}

@MainActor
struct TakeoverControlPlaneView: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        InstrumentPlane {
            HStack {
                Text("TAKEOVER LAYERS")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(palette.inkMuted)
                Spacer()
                Text("MODE: \(store.activeMode.upperLabel)")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(InstrumentPalette.focus)
                    .accessibilityIdentifier("active-mode-readout")
            }

            // Layer 1: Local Mixed Proxy (`CNRuntimeHandle`)
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("1 · Local Mixed Proxy")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.inkPrimary)
                    Spacer()
                    if store.isLocalRuntimeRunning {
                        Text("LISTENING 127.0.0.1:\(store.localProxyPort)")
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(InstrumentPalette.healthy)
                            .accessibilityIdentifier("local-runtime-active-badge")
                    } else {
                        InstrumentBadge(label: "OFFLINE", tone: .neutral)
                    }
                }
                Text("In-process Rust SOCKS5 + HTTP CONNECT listener (`cn_runtime_open`). Runs without VPN entitlements.")
                    .font(.system(size: 11))
                    .foregroundStyle(palette.inkSecondary)

                if let pool = store.snapshot?.takeover.fake_ip_pool {
                    Text("Fake-IP Pool v4 \(pool.ipv4_used)/\(pool.ipv4_capacity) · v6 \(pool.ipv6_used)/\(pool.ipv6_capacity)")
                        .font(.system(size: 11, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(palette.inkMuted)
                }

                HStack(spacing: 8) {
                    Button {
                        Task { await store.toggleLocalRuntime() }
                    } label: {
                        Text(store.isLocalRuntimeRunning ? "Stop Local Proxy" : "Start Local Proxy")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(store.isLocalRuntimeRunning ? InstrumentPalette.blocked : InstrumentPalette.healthy)
                    .disabled(store.isLocalRuntimeBusy)
                    .accessibilityIdentifier("toggle-local-runtime")

                    Button("Copy Proxy Env") {
                        InstrumentFormat.copyToClipboard(store.proxyEnvCommand)
                    }
                    .buttonStyle(.bordered)
                }
            }
            .padding(10)
            .background(palette.recessed)
            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))

            // Layer 2: System VPN Tunnel (`NEPacketTunnelProvider`)
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("2 · System VPN Tunnel")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.inkPrimary)
                    Spacer()
                    InstrumentBadge(
                        label: store.isSystemTunnelConnected ? "TUN ACTIVE" : (store.vpnEntitlementRequired ? "ENTITLEMENT REQ" : "IDLE"),
                        tone: store.isSystemTunnelConnected ? .healthy : (store.vpnEntitlementRequired ? .degraded : .neutral)
                    )
                }
                Text(store.systemTunnelStatusLabel)
                    .font(.system(size: 11, weight: .medium, design: .monospaced))
                    .foregroundStyle(store.vpnEntitlementRequired ? InstrumentPalette.degraded : palette.inkSecondary)

                if let notice = store.tunnelNotice {
                    Text(notice)
                        .font(.system(size: 11))
                        .foregroundStyle(InstrumentPalette.degraded)
                }

                HStack(spacing: 8) {
                    Button("Start System Tunnel") {
                        Task { await store.startSystemTunnel() }
                    }
                    .buttonStyle(.bordered)
                    .disabled(!store.canStartSystemTunnel)

                    if store.canStopSystemTunnel {
                        Button("Stop Tunnel") {
                            store.stopSystemTunnel()
                        }
                        .buttonStyle(.bordered)
                    }
                }
            }
            .padding(10)
            .background(palette.recessed)
            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))

            #if os(macOS)
            // Layer 3: macOS System Proxy Helper
            VStack(alignment: .leading, spacing: 6) {
                HStack {
                    Text("3 · macOS System Proxy Helper")
                        .font(.system(size: 13, weight: .semibold))
                        .foregroundStyle(palette.inkPrimary)
                    Spacer()
                    Button("Copy networksetup") {
                        InstrumentFormat.copyToClipboard(store.macOSSystemProxyCommand)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
                Text(store.macOSSystemProxyCommand)
                    .font(.system(size: 10, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(palette.inkMuted)
                    .lineLimit(2)
                    .textSelection(.enabled)
            }
            .padding(10)
            .background(palette.recessed)
            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
            #endif
        }
    }
}

// MARK: - Policy Groups & 4-Metric Outbound Nodes Plane

@MainActor
struct PolicyGroupsPlaneView: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(alignment: .leading, spacing: 14) {
            InstrumentPlane {
                HStack {
                    Text("POLICY GROUPS")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.inkMuted)
                    Spacer()
                    if let snap = store.snapshot {
                        Text("\(snap.orderedGroups.count) ACTIVE GROUPS")
                            .font(.system(size: 11, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(palette.inkSecondary)
                    }
                }

                if let snap = store.snapshot, !snap.orderedGroups.isEmpty {
                    ForEach(snap.orderedGroups) { group in
                        VStack(alignment: .leading, spacing: 8) {
                            HStack {
                                Text(group.name)
                                    .font(.system(size: 14, weight: .semibold))
                                    .foregroundStyle(palette.inkPrimary)
                                InstrumentBadge(label: group.kind.uppercased(), tone: .neutral, showDot: false)
                                Spacer()
                                Text("NOW → \(group.now)")
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(InstrumentPalette.focus)
                            }

                            ScrollView(.horizontal, showsIndicators: false) {
                                HStack(spacing: 6) {
                                    ForEach(group.all, id: \.self) { member in
                                        let isCurrent = group.now == member
                                        Button {
                                            guard group.isSelectable else { return }
                                            Task { await store.selectGroupMember(group: group.name, member: member) }
                                        } label: {
                                            HStack(spacing: 4) {
                                                Text(member)
                                                    .font(.system(size: 11, weight: isCurrent ? .semibold : .regular, design: .monospaced))
                                                if let node = snap.nodes[member], let rtt = node.ewma_rtt_ms ?? node.last_rtt_ms {
                                                    Text("\(rtt)ms")
                                                        .font(.system(size: 10, design: .monospaced))
                                                        .monospacedDigit()
                                                        .foregroundStyle(InstrumentFormat.rttTone(rtt, healthy: node.healthy).color(in: palette))
                                                }
                                            }
                                            .foregroundStyle(isCurrent ? .white : palette.inkPrimary)
                                            .padding(.horizontal, 9)
                                            .padding(.vertical, 5)
                                            .background(isCurrent ? InstrumentPalette.focus : palette.plane)
                                            .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                                            .overlay(
                                                RoundedRectangle(cornerRadius: 5, style: .continuous)
                                                    .strokeBorder(isCurrent ? InstrumentPalette.focus : palette.hairline, lineWidth: 1)
                                            )
                                        }
                                        .buttonStyle(.plain)
                                        .disabled(!group.isSelectable)
                                    }
                                }
                            }
                        }
                        .padding(10)
                        .background(palette.recessed)
                        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    }
                } else {
                    Text("Start Local Mixed Proxy (or System Tunnel) to inspect live policy group selections and switch outbound members.")
                        .font(.system(size: 12))
                        .foregroundStyle(palette.inkSecondary)
                }
            }

            InstrumentPlane {
                HStack {
                    Text("OUTBOUND NODES · 4-METRIC TELEMETRY")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.inkMuted)
                    Spacer()
                    Text("HANDSHAKE · PROBE · EWMA · EXIT IP")
                        .font(.system(size: 10, design: .monospaced))
                        .foregroundStyle(palette.inkMuted)
                }

                if let snap = store.snapshot, !snap.nodes.isEmpty {
                    ForEach(snap.nodes.values.sorted(by: { $0.name < $1.name })) { node in
                        NodeFourMetricRow(node: node)
                    }
                } else {
                    Text("No live outbound node telemetry yet. Load a profile and start the Local Mixed Proxy to observe 4-metric node health.")
                        .font(.system(size: 12))
                        .foregroundStyle(palette.inkSecondary)
                }
            }
        }
    }
}

@MainActor
struct NodeFourMetricRow: View {
    let node: RuntimeNodeSnapshotV2
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        let tone = InstrumentFormat.rttTone(node.ewma_rtt_ms ?? node.last_rtt_ms, healthy: node.healthy)

        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Circle()
                    .fill(tone.color(in: palette))
                    .frame(width: 7, height: 7)
                Text(node.name)
                    .font(.system(size: 13, weight: .semibold))
                    .foregroundStyle(palette.inkPrimary)
                InstrumentBadge(label: node.protocolName.uppercased(), tone: .neutral, showDot: false)
                if node.udp {
                    InstrumentBadge(label: "UDP", tone: .healthy, showDot: false)
                }
                if let via = node.dialer_proxy {
                    InstrumentBadge(label: "VIA \(via)", tone: .focus, showDot: false)
                }
                Spacer()
                Text("ACT \(node.active_connections) · OK \(node.success_count) · ERR \(node.failure_count)")
                    .font(.system(size: 10, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(palette.inkMuted)
            }

            HStack(spacing: 12) {
                metricCell(title: "1. HANDSHAKE", value: InstrumentFormat.rtt(node.handshake_rtt_ms), palette: palette)
                metricCell(title: "2. PROBE", value: InstrumentFormat.rtt(node.probe_rtt_ms), palette: palette)
                metricCell(title: "3. EWMA", value: InstrumentFormat.rtt(node.ewma_rtt_ms ?? node.last_rtt_ms), palette: palette)
                metricCell(
                    title: "4. EXIT OBSERVATION",
                    value: exitSummary(node.exit_observation),
                    palette: palette
                )
            }
        }
        .padding(10)
        .background(palette.recessed)
        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
    }

    @ViewBuilder
    private func metricCell(title: String, value: String, palette: InstrumentPalette) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title)
                .font(.system(size: 9, weight: .semibold, design: .monospaced))
                .foregroundStyle(palette.inkMuted)
            Text(value)
                .font(.system(size: 11, weight: .medium, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(palette.inkPrimary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
    }

    private func exitSummary(_ obs: ExitObservationV2?) -> String {
        guard let obs else { return "Unobserved" }
        let cc = obs.country_code.map { " \($0)" } ?? ""
        return "\(obs.exit_ip)\(cc)"
    }
}

// MARK: - Live Connections Plane

@MainActor
struct LiveConnectionsPlaneView: View {
    @Bindable var store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme
    @FocusState private var searchFocused: Bool

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        InstrumentPlane {
            HStack(spacing: 10) {
                Text("LIVE CONNECTIONS")
                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                    .foregroundStyle(palette.inkMuted)
                Spacer()
                if let counts = store.snapshot?.counts {
                    Text(
                        "ACTIVE \(counts.active_connections) · PROXY \(counts.proxied_connections) · DIRECT \(counts.direct_connections) · REJECT \(counts.rejected_connections)"
                    )
                    .font(.system(size: 11, design: .monospaced))
                    .monospacedDigit()
                    .foregroundStyle(palette.inkSecondary)
                }
            }

            HStack(spacing: 8) {
                TextField("Filter host, IP, port, rule, or chain (press ⌘F / /)…", text: $store.connectionSearch)
                    .textFieldStyle(.roundedBorder)
                    .focused($searchFocused)
                    .autocorrectionDisabled()
                    #if os(iOS)
                    .textInputAutocapitalization(.never)
                    #endif

                #if os(macOS)
                Button("/") {
                    searchFocused = true
                }
                .keyboardShortcut("/", modifiers: [])
                .opacity(0.01)
                .frame(width: 1, height: 1)
                #endif

                Picker("Sort", selection: $store.connectionSort) {
                    ForEach(ConnectionSortOrder.allCases) { order in
                        Text(order.rawValue).tag(order)
                    }
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 240)
            }

            let items = store.filteredConnections
            if items.isEmpty {
                Text(
                    store.isLocalRuntimeRunning || store.isSystemTunnelConnected
                        ? "0 active sessions matching filter."
                        : "Start Local Mixed Proxy or System Tunnel to inspect live L4/L7 sessions."
                )
                .font(.system(size: 12, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(palette.inkSecondary)
                .padding(.vertical, 8)
            } else {
                ForEach(items) { conn in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 3) {
                            HStack(spacing: 6) {
                                Text("#\(conn.id)")
                                    .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(InstrumentPalette.focus)
                                Text(conn.network.uppercased())
                                    .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(palette.inkMuted)
                                Text(conn.displayDestination)
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .monospacedDigit()
                                    .foregroundStyle(palette.inkPrimary)
                                    .lineLimit(1)
                            }
                            Text(
                                "Rule: \(conn.rule) · Chain: \(conn.chains.joined(separator: " → ")) · DNS: \(conn.dns_status ?? "passthrough")"
                            )
                            .font(.system(size: 11, design: .monospaced))
                            .monospacedDigit()
                            .foregroundStyle(palette.inkSecondary)
                            .lineLimit(1)
                        }
                        Spacer()
                        VStack(alignment: .trailing, spacing: 2) {
                            Text("▲ \(InstrumentFormat.rate(conn.upload_bps)) · ▼ \(InstrumentFormat.rate(conn.download_bps))")
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(palette.inkPrimary)
                            Text("TOT \(InstrumentFormat.bytes(conn.upload + conn.download))")
                                .font(.system(size: 10, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(palette.inkMuted)
                        }
                        Button("Trace") {
                            Task {
                                await store.runTrace(connectionID: conn.id)
                                store.selectedSection = .trace
                            }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                    }
                    .padding(9)
                    .background(palette.recessed)
                    .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                }
            }
        }
    }
}

// MARK: - Hop-by-Hop Route Trace & Simulator Plane

@MainActor
struct RouteTracePlaneView: View {
    @Bindable var store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme

    private let presets = ["api.anthropic.com", "github.com", "ads.example.test", "192.168.1.1"]

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(alignment: .leading, spacing: 14) {
            InstrumentPlane {
                HStack {
                    Text("ROUTE TRACE & RULE SIMULATOR")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.inkMuted)
                    Spacer()
                    if let trace = store.lastTrace {
                        Text(trace.originBadgeText)
                            .font(.system(size: 11, weight: .semibold, design: .monospaced))
                            .foregroundStyle(trace.isLiveObserved ? InstrumentPalette.healthy : InstrumentPalette.degraded)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(palette.recessed)
                            .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                            .accessibilityIdentifier("trace-origin-badge")
                    }
                }

                HStack(spacing: 8) {
                    TextField("Domain or IP address", text: $store.traceTarget)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 13, design: .monospaced))
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .accessibilityIdentifier("trace-target-field")

                    TextField("Port", text: $store.tracePortText)
                        .textFieldStyle(.roundedBorder)
                        .font(.system(size: 13, design: .monospaced))
                        .monospacedDigit()
                        .frame(width: 72)

                    Toggle("UDP", isOn: $store.traceIsUDP)
                        .toggleStyle(.button)
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))

                    Button {
                        Task { await store.runTrace() }
                    } label: {
                        Text("Evaluate Trace")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(InstrumentPalette.focus)
                    .disabled(store.isTracing || (store.currentProfile == nil && !store.isLocalRuntimeRunning && !store.isSystemTunnelConnected))
                    .accessibilityIdentifier("run-trace-button")
                }

                ScrollView(.horizontal, showsIndicators: false) {
                    HStack(spacing: 6) {
                        ForEach(presets, id: \.self) { sample in
                            Button(sample) {
                                store.traceTarget = sample
                                Task { await store.runTrace() }
                            }
                            .buttonStyle(.bordered)
                            .controlSize(.small)
                            .font(.system(size: 11, design: .monospaced))
                        }
                    }
                }
            }

            if let trace = store.lastTrace {
                InstrumentPlane {
                    if let err = trace.error {
                        HStack(spacing: 8) {
                            InstrumentBadge(label: "TRACE ERROR", tone: .blocked)
                            Text(err.category)
                                .font(.system(size: 13, weight: .semibold, design: .monospaced))
                                .foregroundStyle(InstrumentPalette.blocked)
                        }
                    } else {
                        HStack {
                            Text("HOP-BY-HOP RESOLUTION")
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .foregroundStyle(palette.inkMuted)
                            Spacer()
                            let action = (trace.final_action ?? "pending").uppercased()
                            Text("FINAL: \(action)")
                                .font(.system(size: 12, weight: .bold, design: .monospaced))
                                .foregroundStyle(finalActionTone(trace.final_action).color(in: palette))
                                .accessibilityIdentifier("trace-final-action")
                        }

                        // Step 1: DNS
                        if let dns = trace.dns_step {
                            traceRow(
                                step: "1 · DNS STEP",
                                detail: "status=\(dns.status)"
                                    + (dns.mapped_fake_ip.map { " · fake_ip=\($0)" } ?? "")
                                    + (dns.recovered_domain.map { " · domain=\($0)" } ?? "")
                                    + (dns.resolved_ip.map { " · ip=\($0)" } ?? ""),
                                palette: palette
                            )
                        }

                        // Step 2: Rule Match
                        VStack(alignment: .leading, spacing: 3) {
                            Text("2 · RULE ENGINE")
                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                .foregroundStyle(palette.inkMuted)
                            Text(trace.ruleSummaryLine)
                                .font(.system(size: 13, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(InstrumentPalette.focus)
                                .accessibilityIdentifier("trace-rule-summary")
                        }
                        .padding(9)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(palette.recessed)
                        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))

                        // Step 3: Policy Group Hops
                        if !trace.group_hops.isEmpty {
                            let chain = trace.group_hops.map { "\($0.group) [\($0.kind)] → \($0.selected)" }.joined(separator: "  ▸  ")
                            traceRow(step: "3 · POLICY GROUP HOPS", detail: chain, palette: palette)
                        }

                        // Step 4: Outbound Dialer Chain
                        if !trace.outbound_chain.isEmpty {
                            let hops = trace.outbound_chain.map { hop in
                                let rtt = hop.ewma_rtt_ms ?? hop.rtt_ms
                                let rttSuffix = rtt.map { " (\($0)ms)" } ?? ""
                                return "\(hop.node) <\(hop.protocolName)>\(rttSuffix)"
                            }.joined(separator: "  ⟹  ")
                            traceRow(step: "4 · OUTBOUND DIALER CHAIN", detail: hops, palette: palette)
                        }
                    }
                }
            }
        }
    }

    @ViewBuilder
    private func traceRow(step: String, detail: String, palette: InstrumentPalette) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(step)
                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                .foregroundStyle(palette.inkMuted)
            Text(detail)
                .font(.system(size: 12, design: .monospaced))
                .monospacedDigit()
                .foregroundStyle(palette.inkPrimary)
                .textSelection(.enabled)
        }
        .padding(9)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(palette.recessed)
        .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
    }

    private func finalActionTone(_ action: String?) -> SignalTone {
        switch action {
        case "proxy": .focus
        case "direct": .healthy
        case "reject", "reject_drop": .blocked
        default: .degraded
        }
    }
}

// MARK: - Profile Diff & Redacted Diagnostics Planes

@MainActor
struct ProfileDiffPlaneView: View {
    let store: ClashNextStore
    let onOpenDiffFile: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(alignment: .leading, spacing: 14) {
            InstrumentPlane {
                HStack {
                    Text("STATIC PROFILE DIFF (SECRET-REDACTED)")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.inkMuted)
                    Spacer()
                    InstrumentBadge(label: "ESTIMATED · offline_profile", tone: .degraded)
                }

                Text("Compare the active subscription against a candidate revision before applying. Credentials, UUIDs, and private keys are never echoed.")
                    .font(.system(size: 12))
                    .foregroundStyle(palette.inkSecondary)

                HStack(spacing: 8) {
                    Button(action: onOpenDiffFile) {
                        Label("Compare File…", systemImage: "doc.badge.gearshape")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(InstrumentPalette.focus)

                    Button {
                        Task { await store.compareWithSampleCanary() }
                    } label: {
                        Label("Compare Sample Canary", systemImage: "arrow.left.arrow.right")
                    }
                    .buttonStyle(.bordered)
                }
            }

            if let diff = store.lastProfileDiff {
                InstrumentPlane {
                    HStack {
                        Text(
                            "SHA-256 \((diff.old_profile_id ?? "-").prefix(12))… → \((diff.new_profile_id ?? "-").prefix(12))…"
                        )
                        .font(.system(size: 12, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.inkPrimary)
                        Spacer()
                        InstrumentBadge(
                            label: diff.mode_changed ? "MODE CHANGED" : "MODE \(diff.new_mode?.uppercased() ?? "RULE")",
                            tone: diff.mode_changed ? .degraded : .healthy
                        )
                    }

                    if let nodes = diff.nodes, let groups = diff.groups, let rules = diff.rules {
                        Text(
                            "Nodes: +\(nodes.added.count) / -\(nodes.removed.count) / Δ\(nodes.changed.count) (\(nodes.unchanged_count) unchanged) · Groups: +\(groups.added.count) / -\(groups.removed.count) / Δ\(groups.changed.count) · Rules: \(rules.old_count) → \(rules.new_count)"
                        )
                        .font(.system(size: 12, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(palette.inkSecondary)
                    }

                    if !diff.target_changes.isEmpty {
                        Text("SAMPLE TARGET ROUTE SHIFTS (\(diff.target_changes.count)/\(diff.evaluated_targets))")
                            .font(.system(size: 10, weight: .semibold, design: .monospaced))
                            .foregroundStyle(palette.inkMuted)

                        ForEach(diff.target_changes) { shift in
                            VStack(alignment: .leading, spacing: 3) {
                                Text(shift.target)
                                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(palette.inkPrimary)
                                Text(
                                    "\(shift.old_rule_target ?? shift.old_rule_status) (\(shift.old_final_action ?? "-"))  →  \(shift.new_rule_target ?? shift.new_rule_status) (\(shift.new_final_action ?? "-"))"
                                )
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(InstrumentPalette.degraded)
                            }
                            .padding(8)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .background(palette.recessed)
                            .clipShape(RoundedRectangle(cornerRadius: 5, style: .continuous))
                        }
                    }
                }
            }
        }
    }
}

@MainActor
struct DoctorDiagnosticsPlaneView: View {
    let store: ClashNextStore
    let onExportDiagnostics: () -> Void
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        VStack(alignment: .leading, spacing: 14) {
            InstrumentPlane {
                HStack {
                    Text("DOCTOR & MEMORY PRESSURE CONTROLS")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.inkMuted)
                    Spacer()
                }

                Text("Compiled CNRB rules use a read-only memory map. Trim releases dynamic cache entries in active runtimes.")
                    .font(.system(size: 12))
                    .foregroundStyle(palette.inkSecondary)

                if let summary = store.lastMemoryTrimSummary {
                    Text(summary)
                        .font(.system(size: 11, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(InstrumentPalette.focus)
                }

                HStack(spacing: 8) {
                    Button {
                        Task { await store.triggerMemoryWarningTrim() }
                    } label: {
                        Label("Trim Dynamic Caches", systemImage: "memorychip")
                    }
                    .buttonStyle(.bordered)

                    Button {
                        InstrumentFormat.copyToClipboard(store.redactedDiagnosticsString())
                    } label: {
                        Label("Copy Redacted JSON", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)

                    Button(action: onExportDiagnostics) {
                        Label("Export Redacted JSON…", systemImage: "square.and.arrow.up")
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(InstrumentPalette.focus)
                }
            }

            if let events = store.snapshot?.events, !events.isEmpty {
                InstrumentPlane {
                    Text("REDACTED RUNTIME EVENT RING (\(events.count))")
                        .font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .foregroundStyle(palette.inkMuted)

                    ForEach(events.suffix(12).reversed()) { event in
                        HStack(spacing: 8) {
                            Text("#\(event.seq)")
                                .font(.system(size: 10, weight: .semibold, design: .monospaced))
                                .monospacedDigit()
                                .foregroundStyle(InstrumentPalette.focus)
                            Text(event.kind)
                                .font(.system(size: 11, weight: .semibold, design: .monospaced))
                                .foregroundStyle(palette.inkPrimary)
                            Text("\(event.subject) · \(event.detail)")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(palette.inkSecondary)
                                .lineLimit(1)
                            Spacer()
                        }
                        .padding(.vertical, 3)
                    }
                }
            }
        }
    }
}
