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

    private enum ImportPurpose { case profile, comparison }
    @State private var importPurpose: ImportPurpose = .profile
    @State private var showingImporter = false
    @State private var showingDiagnosticsExporter = false
    @State private var exportDocument = RedactedDiagnosticsDocument(data: Data())

    private func presentImporter(for purpose: ImportPurpose) {
        importPurpose = purpose
        showingImporter = true
    }

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        Group {
            #if os(macOS)
            DesktopWorkbenchView(
                store: store,
                onOpenProfile: { presentImporter(for: .profile) },
                onOpenDiffFile: { presentImporter(for: .comparison) },
                onExportDiagnostics: triggerDiagnosticsExport
            )
            #else
            CompactPhoneInstrumentView(
                store: store,
                onOpenProfile: { presentImporter(for: .profile) },
                onOpenDiffFile: { presentImporter(for: .comparison) },
                onExportDiagnostics: triggerDiagnosticsExport
            )
            #endif
        }
        .foregroundStyle(palette.inkPrimary)
        .background(palette.canvas.ignoresSafeArea())
        .fileImporter(
            isPresented: $showingImporter,
            allowedContentTypes: ProfileInspector.supportedContentTypes
        ) { result in
            guard case .success(let url) = result else { return }
            switch importPurpose {
            case .profile:
                Task { await store.importProfileFile(at: url) }
            case .comparison:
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

// MARK: - Workbench and command bar

#if os(macOS)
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
            HStack(spacing: 0) {
                sidebarRail
                    .frame(width: 186)
                    .background(palette.plane)
                palette.hairline.frame(width: 1).accessibilityHidden(true)
                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        InstrumentHeading(eyebrow: store.selectedSection.eyebrow, title: store.selectedSection.title, page: true)
                        if store.selectedSection != .overview {
                            StatusBannersView(store: store)
                            PendingDiffBannerView(store: store)
                        }
                        sectionContent
                    }
                    .frame(maxWidth: store.selectedSection.isWide ? 1100 : InstrumentLayout.readingWidth, alignment: .leading)
                    .padding(.horizontal, 28)
                    .padding(.vertical, 24)
                    .frame(maxWidth: .infinity)
                }
                .id(store.selectedSection)
            }
        }
        .frame(minWidth: 640, minHeight: 440)
    }

    @ViewBuilder private var sectionContent: some View {
        switch store.selectedSection {
        case .overview:
            OverviewConsole(store: store) {
                Button("查看策略组") { store.selectedSection = .policies }
                    .buttonStyle(InstrumentButtonStyle())
            }
        case .policies:
            RoutingModeSelectorStrip(store: store)
            PolicyGroupsPlaneView(store: store)
        case .connections:
            LiveConnectionsPlaneView(store: store)
        case .profiles:
            ProfileControlPlaneView(store: store, onOpenProfile: onOpenProfile)
            ProfileDiffPlaneView(store: store, onOpenDiffFile: onOpenDiffFile)
        case .advanced:
            RouteTracePlaneView(store: store)
            DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics)
        case .settings:
            ClientSettingsView(store: store)
        }
    }

    private var sidebarRail: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 2) {
                InstrumentHeading(eyebrow: "WORKSPACE", title: "工作区")
                    .padding(.horizontal, 9)
                    .padding(.bottom, 12)
                ForEach(WorkbenchSection.allCases) { section in
                    let selected = section == store.selectedSection
                    Button {
                        store.selectedSection = section
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: section.symbol).frame(width: 18)
                            Text(section.rawValue)
                            Spacer(minLength: 2)
                            if section == .connections, let count = store.snapshot?.counts.active_connections, count > 0 {
                                Text("\(count)").monospacedDigit()
                            }
                        }
                    }
                    .buttonStyle(InstrumentButtonStyle(treatment: .navigation, selected: selected, horizontalPadding: 9))
                    .accessibilityAddTraits(selected ? .isSelected : [])
                    InstrumentRule()
                }
            }
            .padding(12)
        }
        .frame(maxHeight: .infinity, alignment: .top)
    }
}

private extension WorkbenchSection {
    var isWide: Bool { self == .overview || self == .connections }
    var title: String { self == .overview ? "运行总览" : rawValue }
    var eyebrow: String {
        switch self {
        case .overview: "OVERVIEW"
        case .policies: "POLICIES"
        case .connections: "CONNECTIONS"
        case .profiles: "PROFILES"
        case .advanced: "ADVANCED"
        case .settings: "SETTINGS"
        }
    }
}
#endif

@MainActor
struct TopSignalHeaderView: View {
    let store: ClashNextStore
    var onOpenProfile: (() -> Void)? = nil

    var body: some View {
        HStack(spacing: 12) {
            Text("ClashNext")
                .font(.headline.weight(.heavy).width(.expanded))
                .tracking(0.8)
                .lineLimit(1)
                .foregroundStyle(InstrumentPalette.commandInk)
                .layoutPriority(1)
            Spacer(minLength: 0)
            Label(status, systemImage: running ? "checkmark.square" : "square")
                .font(.caption.weight(.semibold))
                .lineLimit(1)
                .foregroundStyle(InstrumentPalette.commandInk)
            #if os(macOS)
            if store.selectedSection != .overview && store.selectedSection != .policies {
                RoutingModeSelectorStrip(store: store, command: true)
            }
            if let onOpenProfile {
                Button(action: onOpenProfile) {
                    Label("打开配置…", systemImage: "folder")
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .command))
                .keyboardShortcut("o", modifiers: .command)
                .accessibilityIdentifier("header-open-profile-button")
            }
            #endif
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 6)
        .frame(minHeight: InstrumentLayout.minimumTarget)
        .background { InstrumentPalette.command }
        .environment(\.colorScheme, .dark)
        .overlay(alignment: .bottom) { InstrumentPalette.commandRule.frame(height: 1).allowsHitTesting(false) }
    }

    private var running: Bool { store.isSystemTunnelConnected || store.isLocalRuntimeRunning }
    private var status: String {
        if store.isSystemTunnelConnected { return "系统隧道已连接" }
        if store.isLocalRuntimeRunning { return "本地代理运行中" }
        return "代理未运行"
    }
}

@MainActor
struct RoutingModeSelectorStrip: View {
    let store: ClashNextStore
    var command = false

    var body: some View {
        InstrumentActionRow {
            ForEach(RoutingModeOption.allCases) { option in
                let selected = store.activeMode == option
                Button {
                    Task { await store.setRoutingMode(option) }
                } label: {
                    HStack(spacing: 5) {
                        if selected { Image(systemName: "checkmark").accessibilityHidden(true) }
                        Text(option.title)
                    }
                }
                .buttonStyle(InstrumentButtonStyle(treatment: command ? .command : .secondary, selected: selected))
                .accessibilityAddTraits(selected ? .isSelected : [])
                .accessibilityIdentifier(option.accessibilityID)
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("路由模式")
    }
}



// MARK: - Runtime console

@MainActor
struct OverviewConsole<Shortcut: View>: View {
    let store: ClashNextStore
    @ViewBuilder let shortcut: () -> Shortcut
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            if typeSize.isAccessibilitySize {
                stackedHero
            } else {
                ViewThatFits(in: .horizontal) {
                    HStack(alignment: .top, spacing: 1) {
                        CoreStatusCard(store: store).frame(minWidth: 310)
                        ThroughputCard(store: store).frame(minWidth: 290)
                    }
                    stackedHero
                }
            }
            StatusBannersView(store: store)
            PendingDiffBannerView(store: store)
            TakeoverControlPlaneView(store: store)
            RuntimeSummaryCard(store: store)
            shortcut()
        }
    }

    private var stackedHero: some View {
        VStack(alignment: .leading, spacing: 1) {
            CoreStatusCard(store: store)
            ThroughputCard(store: store)
        }
    }
}

@MainActor
struct CoreStatusCard: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        let palette = InstrumentPalette(isDark: scheme == .dark)
        let running = store.isLocalRuntimeRunning
        InstrumentPlane(strongRule: true, padding: 16) {
            InstrumentEyebrow("LOCAL RUNTIME")
            Text(running ? "本地核心运行中" : "本地核心已停止")
                .font(.title2.bold())
                .foregroundStyle(palette.inkPrimary)
                .accessibilityAddTraits(.isHeader)
            if running {
                Text("LISTENING 127.0.0.1:\(store.localProxyPort)")
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(palette.inkSecondary)
                    .accessibilityIdentifier("local-runtime-active-badge")
            }
            Button(running ? "停止核心" : "启动核心") {
                Task { await store.toggleLocalRuntime() }
            }
            .buttonStyle(InstrumentButtonStyle(treatment: .primary))
            .disabled(store.isLocalRuntimeBusy)
            .accessibilityIdentifier("toggle-local-runtime")

            InstrumentRule()
            VStack(alignment: .leading, spacing: 5) {
                Text("路由模式").font(.subheadline.weight(.semibold))
                RoutingModeSelectorStrip(store: store)
                Text("MODE: \(store.activeMode.upperLabel)")
                    .font(.caption.weight(.semibold).width(.expanded))
                    .foregroundStyle(palette.inkSecondary)
                    .accessibilityIdentifier("active-mode-readout")
                if store.activeMode != .direct, let group = store.snapshot?.orderedGroups.first {
                    Text("首个策略组 / \(group.name) → \(group.now)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(palette.inkSecondary)
                }
            }
        }
    }
}

@MainActor
struct ThroughputCard: View {
    @Bindable var store: ClashNextStore
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let traffic = store.snapshot?.traffic
        InstrumentPlane(strongRule: true, padding: 16) {
            InstrumentHeading(eyebrow: "TRAFFIC", title: "实时流量")
            let layout = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(alignment: .top, spacing: 8))
            layout {
                InstrumentFigure(label: "下载速率", value: InstrumentFormat.rate(traffic?.down_bps), prominent: true)
                InstrumentFigure(label: "上传速率", value: InstrumentFormat.rate(traffic?.up_bps), prominent: true)
            }
            InstrumentRule()
            LabeledContent("累计下载 / 上传", value: "\(InstrumentFormat.bytes(traffic?.bytes_downloaded)) / \(InstrumentFormat.bytes(traffic?.bytes_uploaded))")
                .font(.caption.monospacedDigit())
            LabeledContent("活跃连接", value: store.snapshot.map { String($0.counts.active_connections) } ?? "—")
                .font(.caption.monospacedDigit())
            SignalWaveformView(samples: traffic?.history ?? [], filterPeaksOnly: store.peakWaveformOnly)
            Toggle("仅显示峰值（≥25%）", isOn: $store.peakWaveformOnly)
                .toggleStyle(InstrumentToggleStyle())
        }
    }
}

@MainActor
struct TakeoverControlPlaneView: View {
    let store: ClashNextStore

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "NETWORK TAKEOVER", title: "网络接管")
            InstrumentRule()
            VStack(alignment: .leading, spacing: 8) {
                LabeledContent("本地混合代理", value: store.isLocalRuntimeRunning ? "127.0.0.1:\(store.localProxyPort)" : "未运行")
                    .font(.subheadline.monospacedDigit())
                Text("HTTP / SOCKS5").font(.caption).foregroundStyle(.secondary)
                if let pool = store.snapshot?.takeover.fake_ip_pool {
                    Text("Fake-IP / IPv4 \(pool.ipv4_used)/\(pool.ipv4_capacity) / IPv6 \(pool.ipv6_used)/\(pool.ipv6_capacity)")
                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                }
                Button("复制代理环境变量") { InstrumentFormat.copyToClipboard(store.proxyEnvCommand) }
                    .buttonStyle(InstrumentButtonStyle())
            }
            InstrumentRule()
            VStack(alignment: .leading, spacing: 8) {
                Text("系统 VPN 隧道").font(.subheadline.bold())
                Text(store.systemTunnelStatusLabel).font(.subheadline).foregroundStyle(.secondary)
                if let notice = store.tunnelNotice {
                    Text(notice).font(.caption).foregroundStyle(.secondary)
                }
                InstrumentActionRow {
                    Button("启动系统隧道") { Task { await store.startSystemTunnel() } }
                        .buttonStyle(InstrumentButtonStyle())
                        .disabled(!store.canStartSystemTunnel)
                    if store.canStopSystemTunnel {
                        Button("停止系统隧道") { store.stopSystemTunnel() }
                            .buttonStyle(InstrumentButtonStyle())
                    }
                }
            }
            #if os(macOS)
            InstrumentRule()
            Text("系统代理命令").font(.subheadline.bold())
            Text(store.macOSSystemProxyCommand)
                .font(.caption.monospaced())
                .foregroundStyle(.secondary)
                .textSelection(.enabled)
            Button("复制 networksetup 命令") { InstrumentFormat.copyToClipboard(store.macOSSystemProxyCommand) }
                .buttonStyle(InstrumentButtonStyle())
            #endif
        }
    }
}
@MainActor
struct StatusBannersView: View {
    let store: ClashNextStore
    @Environment(\.colorScheme) private var colorScheme

    var body: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        if let message = store.errorBanner ?? store.statusBanner {
            let warning = store.errorBanner != nil
            HStack(alignment: .top, spacing: 10) {
                Image(systemName: warning ? "exclamationmark" : "info")
                    .font(.caption.weight(.bold))
                    .frame(width: 24, height: 24)
                    .foregroundStyle(warning ? InstrumentPalette.onSignal : palette.inkPrimary)
                    .background(warning ? InstrumentPalette.signal : palette.recessed)
                    .accessibilityHidden(true)
                Text(message).font(.subheadline).foregroundStyle(palette.inkPrimary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(10)
            .background(palette.plane)
            .overlay(alignment: .bottom) { InstrumentRule() }
            .accessibilityElement(children: .combine)
        }
    }
}

@MainActor
struct PendingDiffBannerView: View {
    let store: ClashNextStore

    var body: some View {
        if let next = store.pendingReplacementProfile, let diff = store.pendingReplacementDiff {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "REPLACEMENT PREVIEW", title: "替换预览")
                Text(next.sourceName).font(.headline)
                let addedNodes = diff.nodes?.added.count ?? 0
                let removedNodes = diff.nodes?.removed.count ?? 0
                let changedNodes = diff.nodes?.changed.count ?? 0
                let routeShifts = diff.target_changes.count
                Text("节点 +\(addedNodes) / −\(removedNodes) / Δ\(changedNodes) │ 规则 \(diff.rules?.old_count ?? 0) → \(diff.rules?.new_count ?? 0) │ 样本路由变化 \(routeShifts)/\(diff.evaluated_targets)")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                InstrumentActionRow {
                    Button("应用替换") { Task { await store.confirmPendingReplacement() } }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                        .accessibilityIdentifier("confirm-import-replacement")
                    Button("放弃替换") { store.discardPendingReplacement() }
                        .buttonStyle(InstrumentButtonStyle())
                        .accessibilityIdentifier("discard-import-replacement")
                }
            }
        }
    }
}
@MainActor
struct ProfileControlPlaneView: View {
    let store: ClashNextStore
    let onOpenProfile: () -> Void

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "PROFILE SOURCE", title: "配置来源")
            if let profile = store.currentProfile {
                Text(profile.sourceName).font(.headline).textSelection(.enabled)
                InstrumentBadge(label: profile.format.shortBadge, tone: .neutral, showDot: false)
                if let counts = profile.report.counts {
                    Text("\(counts.nodes) Nodes / \(counts.groups) Groups / \(counts.rules) Rules")
                        .font(.subheadline.weight(.semibold).width(.expanded).monospacedDigit())
                        .accessibilityLabel("\(counts.nodes) Nodes · \(counts.groups) Groups · \(counts.rules) Rules")
                        .accessibilityIdentifier("profile-counts-summary")
                }
                if let sha = profile.report.profile_id {
                    Text("SHA-256 \(sha.prefix(20))…").font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                if let rules = profile.compiledRuleCount {
                    InstrumentBadge(label: "CNRB / \(rules) 条已编译规则", tone: .healthy)
                }
            } else {
                InstrumentEmpty(message: "导入 Clash（.yaml / .yml）、Sing-box（.json）或 Surge（.conf）配置（上限 \(ProfileInspector.maximumSizeMiB) MiB），或加载示例。")
            }
            InstrumentActionRow {
                Button(action: onOpenProfile) {
                    Label("打开配置…", systemImage: "folder")
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                .disabled(store.isCheckingProfile)
                .accessibilityIdentifier("open-profile-button")

                Button {
                    Task { await store.loadSampleProfile() }
                } label: {
                    Label("加载示例", systemImage: "doc.badge.plus")
                }
                .buttonStyle(InstrumentButtonStyle())
                .disabled(store.isCheckingProfile)
                .accessibilityIdentifier("load-sample-profile")
            }
        }
    }
}

// MARK: - Policies and connections

@MainActor
struct PolicyGroupsPlaneView: View {
    let store: ClashNextStore
    @State private var query = ""
    @State private var sortByRTT = false

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "POLICY GROUPS", title: "策略组")
                if let snapshot = store.snapshot, !snapshot.orderedGroups.isEmpty {
                    Text("\(snapshot.orderedGroups.count) 个运行中策略组")
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(.secondary)
                    ForEach(snapshot.orderedGroups) { group in
                        InstrumentRule()
                        VStack(alignment: .leading, spacing: 8) {
                            Text(group.name).font(.headline).accessibilityAddTraits(.isHeader)
                            Text("\(group.kind.uppercased()) │ 当前 \(group.now)")
                                .font(.subheadline).foregroundStyle(.secondary)
                            ScrollView(.horizontal) {
                                HStack(spacing: 6) {
                                    ForEach(group.all, id: \.self) { member in
                                        let selected = member == group.now
                                        let node = snapshot.nodes[member]
                                        let latency = node?.ewma_rtt_ms ?? node?.last_rtt_ms
                                        if group.isSelectable {
                                            Button {
                                                Task { await store.selectGroupMember(group: group.name, member: member) }
                                            } label: {
                                                Text(memberLabel(member, latency: latency, healthy: node?.healthy))
                                                    .monospacedDigit()
                                            }
                                            .buttonStyle(InstrumentButtonStyle(selected: selected))
                                            .accessibilityAddTraits(selected ? .isSelected : [])
                                        } else {
                                            InstrumentBadge(label: memberLabel(member, latency: latency, healthy: node?.healthy),
                                                            tone: selected ? .healthy : .neutral, showDot: selected)
                                        }
                                    }
                                }
                                .padding(2)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                } else {
                    InstrumentEmpty(message: "启动本地混合代理或系统隧道后，这里会显示运行中的策略组及其成员。")
                }
            }
            InstrumentPlane {
                InstrumentHeading(eyebrow: "OUTBOUND NODES", title: "出站节点")
                if let snapshot = store.snapshot, !snapshot.nodes.isEmpty {
                    TextField("搜索节点或协议", text: $query).instrumentField()
                    Toggle("按探测延迟排序", isOn: $sortByRTT).toggleStyle(InstrumentToggleStyle())
                    let nodes = snapshot.nodes.values.filter {
                        query.isEmpty || $0.name.localizedCaseInsensitiveContains(query) || $0.protocolName.localizedCaseInsensitiveContains(query)
                    }.sorted { lhs, rhs in
                        if sortByRTT, lhs.probe_rtt_ms != rhs.probe_rtt_ms {
                            return (lhs.probe_rtt_ms ?? .max) < (rhs.probe_rtt_ms ?? .max)
                        }
                        return lhs.name < rhs.name
                    }
                    if nodes.isEmpty {
                        InstrumentEmpty(message: "没有匹配的节点。请试试其他搜索词。")
                    }
                    ForEach(nodes) { node in
                        InstrumentRule()
                        NodeFourMetricRow(node: node)
                    }
                } else {
                    InstrumentEmpty(message: "配置生效并启动代理后，这里会显示节点延迟、连接计数和观测出口。")
                }
            }
        }
    }

    private func memberLabel(_ name: String, latency: UInt64?, healthy: Bool?) -> String {
        let rate = latency.map { " / \($0) ms" } ?? ""
        if healthy == false { return name + rate + " / 不健康" }
        if let latency, latency > 180 { return name + rate + " / 高延迟" }
        if let latency, latency >= 80 { return name + rate + " / 延迟偏高" }
        return name + rate
    }
}

@MainActor
struct NodeFourMetricRow: View {
    let node: RuntimeNodeSnapshotV2
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(node.name).font(.headline)
            Text("\(node.protocolName.uppercased()) │ \(healthLabel)")
                .font(.caption).foregroundStyle(.secondary)
            Text("活跃 \(node.active_connections) / 成功 \(node.success_count) / 失败 \(node.failure_count)")
                .font(.subheadline.monospacedDigit())
            if node.udp { Text("支持 UDP").font(.caption) }
            if let via = node.dialer_proxy { Text("经由 \(via)").font(.caption) }
            Grid(alignment: .leading, horizontalSpacing: 12, verticalSpacing: 8) {
                if typeSize.isAccessibilitySize {
                    GridRow { handshake }
                    GridRow { probe }
                    GridRow { average }
                    GridRow { exit }
                } else {
                    GridRow { handshake; probe }
                    GridRow { average; exit }
                }
            }
        }
        .padding(.vertical, 5)
    }

    private var healthLabel: String { node.healthy ? "健康" : "不健康" }

    private var handshake: some View { InstrumentFigure(label: "握手 RTT", value: InstrumentFormat.rtt(node.handshake_rtt_ms)) }
    private var probe: some View { InstrumentFigure(label: "探测 RTT", value: InstrumentFormat.rtt(node.probe_rtt_ms)) }
    private var average: some View { InstrumentFigure(label: "EWMA", value: InstrumentFormat.rtt(node.ewma_rtt_ms ?? node.last_rtt_ms)) }
    private var exit: some View {
        let observation = node.exit_observation
        let value = observation.map { info in info.exit_ip + (info.country_code.map { " \($0)" } ?? "") } ?? "未观测"
        return InstrumentFigure(label: "观测出口", value: value)
    }
}

@MainActor
struct LiveConnectionsPlaneView: View {
    @Bindable var store: ClashNextStore
    @State private var selectedID: UInt64?
    @FocusState private var searchFocused: Bool
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        if typeSize.isAccessibilitySize {
            stackedConnections
        } else {
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 14) {
                    connectionList.frame(minWidth: 410)
                    connectionDetail.frame(width: 235)
                }
                stackedConnections
            }
        }
    }

    private var stackedConnections: some View {
        VStack(spacing: 14) {
            connectionList
            connectionDetail
        }
    }

    private var connectionDetail: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "ROUTE DETAILS", title: "路由详情")
            if let id = selectedID, let conn = store.snapshot?.connections.first(where: { $0.id == id }) {
                Text(conn.displayDestination).font(.headline).textSelection(.enabled)
                InstrumentRule()
                LabeledContent("协议", value: conn.network.uppercased())
                LabeledContent("规则", value: conn.rule)
                Text(conn.chains.joined(separator: " → ")).foregroundStyle(.secondary)
                let observation = conn.chains.reversed().compactMap { store.snapshot?.nodes[$0]?.exit_observation }.first
                LabeledContent("节点观测出口", value: observation?.exit_ip ?? "未观测")
                LabeledContent("ASN", value: observation?.asn ?? "未观测")
                Button("追踪此连接") {
                    Task {
                        await store.runTrace(connectionID: conn.id)
                        store.selectedSection = .advanced
                        store.selectedCompactTab = 4
                    }
                }
                .buttonStyle(InstrumentButtonStyle(treatment: .primary))
            } else {
                InstrumentEmpty(message: selectedID == nil ? "选择连接后，这里会显示它的路由和观测出口。" : "此连接已结束或快照不可用。")
            }
        }
    }

    private var connectionList: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "LIVE CONNECTIONS", title: "实时连接")
            if let counts = store.snapshot?.counts {
                Text("活跃 \(counts.active_connections) / 代理 \(counts.proxied_connections) / 直连 \(counts.direct_connections) / 拒绝 \(counts.rejected_connections)")
                    .font(.subheadline.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            TextField("筛选主机、IP、端口、规则或链路", text: $store.connectionSearch)
                .focused($searchFocused)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(.never)
                #endif
                .instrumentField()
            #if os(macOS)
            Button("搜索连接") { searchFocused = true }
                .keyboardShortcut("f", modifiers: .command)
                .accessibilityHidden(true)
                .frame(width: 0, height: 0)
                .opacity(0)
            Button("筛选连接") { searchFocused = true }
                .keyboardShortcut("/", modifiers: [])
                .accessibilityHidden(true)
                .frame(width: 1, height: 1)
                .opacity(0.01)
            #endif
            InstrumentActionRow {
                ForEach(ConnectionSortOrder.allCases) { order in
                    let selected = order == store.connectionSort
                    Button(sortLabel(order)) { store.connectionSort = order }
                        .buttonStyle(InstrumentButtonStyle(selected: selected))
                        .accessibilityAddTraits(selected ? .isSelected : [])
                }
            }
            .accessibilityElement(children: .contain)
            .accessibilityLabel("连接排序")

            Text("已建立的连接保留原有出口。").font(.caption).foregroundStyle(.secondary)
            let items = store.filteredConnections
            if items.isEmpty {
                InstrumentEmpty(message: store.snapshot != nil
                    ? "当前没有符合筛选条件的活跃连接。"
                    : "本地代理或系统隧道提供快照后，这里会显示活跃连接。")
            } else {
                ForEach(items) { connection in
                    InstrumentRule()
                    connectionRow(connection)
                }
            }
        }
    }

    private func sortLabel(_ order: ConnectionSortOrder) -> String {
        switch order {
        case .throughput: "实时速率"
        case .download: "累计下载"
        case .newest: "最新"
        }
    }

    private func connectionRow(_ conn: ConnectionSnapshotV2) -> some View {
        let selected = selectedID == conn.id
        return HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                Text("#\(conn.id) / \(conn.network.uppercased())").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                Text(conn.displayDestination).font(.subheadline.bold()).textSelection(.enabled)
                Text("规则 \(conn.rule) │ 链路 \(conn.chains.joined(separator: " → ")) │ DNS \(conn.dns_status ?? "passthrough")")
                    .font(.caption).foregroundStyle(.secondary)
                Text("上传 \(InstrumentFormat.rate(conn.upload_bps)) / 下载 \(InstrumentFormat.rate(conn.download_bps)) / 总计 \(InstrumentFormat.bytes(conn.upload + conn.download))")
                    .font(.caption.monospacedDigit())
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Button("详情") { selectedID = conn.id }
                .buttonStyle(InstrumentButtonStyle(selected: selected, horizontalPadding: 8))
                .accessibilityAddTraits(selected ? .isSelected : [])
                .accessibilityLabel("查看 \(conn.displayDestination) 的路由详情")
        }
        .padding(.vertical, 4)
    }
}

// MARK: - Route trace, profile comparison, and diagnostics

@MainActor
struct RouteTracePlaneView: View {
    @Bindable var store: ClashNextStore
    @Environment(\.dynamicTypeSize) private var typeSize

    private let presets = ["api.anthropic.com", "github.com", "ads.example.test", "192.168.1.1"]

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "ROUTE TRACE", title: "路由追踪")
                let fields = typeSize.isAccessibilitySize ? AnyLayout(VStackLayout(alignment: .leading, spacing: 8)) : AnyLayout(HStackLayout(spacing: 8))
                fields {
                    TextField("域名或 IP 地址", text: $store.traceTarget)
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        #endif
                        .instrumentField()
                        .accessibilityIdentifier("trace-target-field")
                    TextField("端口", text: $store.tracePortText)
                        .monospacedDigit()
                        .instrumentField()
                        .frame(width: typeSize.isAccessibilitySize ? nil : 80)
                }
                InstrumentActionRow {
                    Button(store.isTracing ? "正在追踪…" : "执行追踪") {
                        Task { await store.runTrace() }
                    }
                    .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    .disabled(store.isTracing || (store.currentProfile == nil && !store.isLocalRuntimeRunning && !store.isSystemTunnelConnected))
                    .accessibilityIdentifier("run-trace-button")
                    Toggle("UDP", isOn: $store.traceIsUDP).toggleStyle(InstrumentToggleStyle())
                }
                ScrollView(.horizontal) {
                    HStack(spacing: 6) {
                        ForEach(presets, id: \.self) { sample in
                            Button(sample) {
                                store.traceTarget = sample
                                Task { await store.runTrace() }
                            }
                            .buttonStyle(InstrumentButtonStyle())
                        }
                    }
                    .padding(2)
                }
            }

            InstrumentPlane {
                InstrumentHeading(eyebrow: "TRACE RESULT", title: "追踪结果")
                if let trace = store.lastTrace {
                    InstrumentBadge(label: trace.originBadgeText, tone: trace.isLiveObserved ? .healthy : .degraded,
                                    showDot: false, textIdentifier: "trace-origin-badge")
                    if let error = trace.error {
                        InstrumentRule()
                        Label("追踪失败 / \(error.category)", systemImage: "exclamationmark.square")
                            .font(.subheadline.weight(.semibold))
                    } else {
                        traceSteps(trace)
                    }
                } else {
                    InstrumentEmpty(message: "执行追踪后，这里会显示 DNS、匹配规则和出站链路。")
                }
            }
        }
    }

    @ViewBuilder private func traceSteps(_ trace: RouteTraceV2) -> some View {
        let action = (trace.final_action ?? "pending").uppercased()
        Text("FINAL: \(action)")
            .font(.subheadline.weight(.bold).width(.expanded))
            .accessibilityIdentifier("trace-final-action")
        if let dns = trace.dns_step {
            traceRow("01 / DNS", detail: "status=\(dns.status)"
                     + (dns.mapped_fake_ip.map { " / fake_ip=\($0)" } ?? "")
                     + (dns.recovered_domain.map { " / domain=\($0)" } ?? "")
                     + (dns.resolved_ip.map { " / ip=\($0)" } ?? ""))
        }
        InstrumentRule()
        VStack(alignment: .leading, spacing: 4) {
            Text("02 / 匹配规则").font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(trace.ruleSummaryLine)
                .font(.subheadline.weight(.semibold))
                .monospacedDigit()
                .accessibilityIdentifier("trace-rule-summary")
        }
        if !trace.group_hops.isEmpty {
            let chain = trace.group_hops.map { "\($0.group) [\($0.kind)] → \($0.selected)" }.joined(separator: "  /  ")
            traceRow("03 / 策略组", detail: chain)
        }
        if !trace.outbound_chain.isEmpty {
            let hops = trace.outbound_chain.map { hop in
                let latency = (hop.ewma_rtt_ms ?? hop.rtt_ms).map { " (\($0) ms)" } ?? ""
                return "\(hop.node) <\(hop.protocolName)>\(latency)"
            }.joined(separator: "  →  ")
            traceRow("04 / 出站链路", detail: hops)
        }
    }

    @ViewBuilder private func traceRow(_ title: String, detail: String) -> some View {
        InstrumentRule()
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            Text(detail).font(.subheadline.monospacedDigit()).textSelection(.enabled)
        }
    }
}

@MainActor
struct ProfileDiffPlaneView: View {
    let store: ClashNextStore
    let onOpenDiffFile: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "PROFILE COMPARISON", title: "配置对比")
                Text("在应用候选配置前，与当前配置进行离线对比。结果不会显示凭据、UUID 或私钥。")
                    .font(.subheadline).foregroundStyle(.secondary)
                InstrumentActionRow {
                    Button(action: onOpenDiffFile) { Label("对比文件…", systemImage: "doc.badge.gearshape") }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    Button {
                        Task { await store.compareWithSampleCanary() }
                    } label: {
                        Label("对比示例变更", systemImage: "arrow.left.arrow.right")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                }
            }
            if let diff = store.lastProfileDiff {
                diffResult(diff)
            }
        }
    }

    private func diffResult(_ diff: ProfileDiffV2) -> some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "COMPARISON RESULT", title: "对比结果")
            Text("SHA-256 \((diff.old_profile_id ?? "—").prefix(12))… → \((diff.new_profile_id ?? "—").prefix(12))…")
                .font(.caption.monospaced()).textSelection(.enabled)
            if diff.mode_changed {
                InstrumentBadge(label: "路由模式已变更", tone: .degraded)
            } else if let mode = diff.new_mode {
                InstrumentBadge(label: "路由模式 / \(mode.uppercased())", tone: .neutral, showDot: false)
            }
            if let nodes = diff.nodes, let groups = diff.groups, let rules = diff.rules {
                InstrumentRule()
                Text("节点 +\(nodes.added.count) / −\(nodes.removed.count) / Δ\(nodes.changed.count) / \(nodes.unchanged_count) 项未变")
                Text("策略组 +\(groups.added.count) / −\(groups.removed.count) / Δ\(groups.changed.count) │ 规则 \(rules.old_count) → \(rules.new_count)")
            }
            if !diff.target_changes.isEmpty {
                InstrumentRule()
                Text("样本路由变化 \(diff.target_changes.count)/\(diff.evaluated_targets)").font(.subheadline.bold())
                ForEach(diff.target_changes) { shift in
                    InstrumentRule()
                    VStack(alignment: .leading, spacing: 4) {
                        Text(shift.target).font(.subheadline.weight(.semibold))
                        Text("\(shift.old_rule_target ?? shift.old_rule_status) (\(shift.old_final_action ?? "—")) → \(shift.new_rule_target ?? shift.new_rule_status) (\(shift.new_final_action ?? "—"))")
                            .font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        }
        .font(.subheadline.monospacedDigit())
    }
}

@MainActor
struct DoctorDiagnosticsPlaneView: View {
    let store: ClashNextStore
    let onExportDiagnostics: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "RUNTIME DIAGNOSTICS", title: "运行诊断")
                Text("已编译的 CNRB 规则使用只读内存映射。清理缓存会释放运行时的动态缓存条目。")
                    .font(.subheadline).foregroundStyle(.secondary)
                if let summary = store.lastMemoryTrimSummary {
                    Text(summary).font(.caption.monospacedDigit())
                }
                InstrumentActionRow {
                    Button(action: onExportDiagnostics) { Label("导出脱敏 JSON…", systemImage: "square.and.arrow.up") }
                        .buttonStyle(InstrumentButtonStyle(treatment: .primary))
                    Button {
                        InstrumentFormat.copyToClipboard(store.redactedDiagnosticsString())
                    } label: {
                        Label("复制脱敏 JSON", systemImage: "doc.on.doc")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                    Button {
                        Task { await store.triggerMemoryWarningTrim() }
                    } label: {
                        Label("清理动态缓存", systemImage: "memorychip")
                    }
                    .buttonStyle(InstrumentButtonStyle())
                }
            }

            InstrumentPlane {
                InstrumentHeading(eyebrow: "DNS AND FAKE-IP", title: "DNS 与 Fake-IP")
                LabeledContent("DNS", value: store.snapshot.map { $0.takeover.dns_enabled ? "已启用" : "已关闭" } ?? "等待快照")
                if let pool = store.snapshot?.takeover.fake_ip_pool {
                    InstrumentRule()
                    LabeledContent("IPv4 地址池", value: "\(pool.ipv4_used) / \(pool.ipv4_capacity)")
                    LabeledContent("IPv6 地址池", value: "\(pool.ipv6_used) / \(pool.ipv6_capacity)")
                }
            }
            InstrumentPlane {
                InstrumentHeading(eyebrow: "RUNTIME EVENTS", title: "运行事件")
                if let events = store.snapshot?.events, !events.isEmpty {
                    Text("已脱敏 / 显示最近 \(min(events.count, 12)) 条，共 \(events.count) 条")
                        .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                    ForEach(events.suffix(12).reversed()) { event in
                        InstrumentRule()
                        VStack(alignment: .leading, spacing: 3) {
                            Text("#\(event.seq) / \(event.kind)").font(.subheadline.bold()).monospacedDigit()
                            Text("\(event.subject) │ \(event.detail)").font(.subheadline).foregroundStyle(.secondary)
                        }
                    }
                } else {
                    InstrumentEmpty(message: "运行时记录事件后，这里会显示最近的脱敏事件。")
                }
            }
        }
    }
}

@MainActor
struct ClientSettingsView: View {
    let store: ClashNextStore
    @AppStorage("client.appearance") private var appearance = ClientAppearance.system
    #if os(macOS)
    @AppStorage("client.menuRate") private var menuRate = false
    #endif

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            InstrumentPlane {
                InstrumentHeading(eyebrow: "APPEARANCE", title: "外观")
                InstrumentActionRow {
                    ForEach(ClientAppearance.allCases, id: \.self) { option in
                        let selected = appearance == option
                        Button(option.rawValue) { appearance = option }
                            .buttonStyle(InstrumentButtonStyle(selected: selected))
                            .accessibilityAddTraits(selected ? .isSelected : [])
                    }
                }
                .accessibilityElement(children: .contain)
                .accessibilityLabel("主题")
                #if os(macOS)
                InstrumentRule()
                Toggle("菜单栏显示下载速率", isOn: $menuRate).toggleStyle(InstrumentToggleStyle())
                #endif
            }
            InstrumentPlane {
                InstrumentHeading(eyebrow: "NETWORK STATUS", title: "网络状态")
                LabeledContent("监听地址", value: store.snapshot?.takeover.listen_addr ?? "未观测")
                InstrumentRule()
                LabeledContent("系统隧道", value: store.systemTunnelStatusLabel)
                InstrumentRule()
                LabeledContent("网络范围", value: store.snapshot?.takeover.network_scope ?? "未观测")
            }
        }
    }
}

@MainActor
struct RuntimeSummaryCard: View {
    let store: ClashNextStore

    var body: some View {
        InstrumentPlane {
            InstrumentHeading(eyebrow: "RUNTIME SNAPSHOT", title: "运行时快照")
            let exit = store.snapshot?.nodes.values.compactMap(\.exit_observation).max { $0.observed_unix_ms < $1.observed_unix_ms }
            LabeledContent("运行引擎", value: store.snapshot?.engine ?? "等待快照")
            InstrumentRule()
            LabeledContent("最近观测出口", value: exit?.exit_ip ?? "未观测")
            InstrumentRule()
            LabeledContent("ASN", value: exit?.asn ?? "未观测")
            InstrumentRule()
            LabeledContent("运行规则", value: store.snapshot.map { String($0.rule_count) } ?? "等待快照")
            InstrumentRule()
            LabeledContent("活跃连接", value: store.snapshot.map { String($0.counts.active_connections) } ?? "等待快照")
        }
        .monospacedDigit()
    }
}
