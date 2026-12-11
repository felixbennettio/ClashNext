import SwiftUI

#if os(iOS)
@MainActor
struct CompactPhoneInstrumentView: View {
    @Bindable var store: ClashNextStore
    let onOpenProfile: () -> Void
    let onOpenDiffFile: () -> Void
    let onExportDiagnostics: () -> Void

    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    private struct Destination {
        let tab: String
        let eyebrow: String
        let title: String
        let symbol: String
    }

    private static let destinations = [
        Destination(tab: "首页", eyebrow: "OVERVIEW", title: "运行总览", symbol: "house"),
        Destination(tab: "策略", eyebrow: "POLICIES", title: "策略", symbol: "slider.horizontal.3"),
        Destination(tab: "连接", eyebrow: "CONNECTIONS", title: "连接", symbol: "point.3.connected.trianglepath.dotted"),
        Destination(tab: "配置", eyebrow: "PROFILES", title: "配置", symbol: "doc.on.doc"),
        Destination(tab: "更多", eyebrow: "TOOLS", title: "工具", symbol: "ellipsis")
    ]

    var body: some View {
        VStack(spacing: 0) {
            TopSignalHeaderView(store: store)
            TabView(selection: $store.selectedCompactTab) {
                page(0) {
                    OverviewConsole(store: store) {
                        Button { store.selectedCompactTab = 3 } label: {
                            Label(store.currentProfile?.sourceName ?? "配置来源", systemImage: "folder")
                        }
                        .buttonStyle(InstrumentButtonStyle())
                    }
                }
                page(1) {
                    InstrumentPlane {
                        InstrumentHeading(eyebrow: "ROUTING MODE", title: "路由模式")
                        RoutingModeSelectorStrip(store: store)
                    }
                    PolicyGroupsPlaneView(store: store)
                }
                page(2) {
                    LiveConnectionsPlaneView(store: store)
                }
                page(3) {
                    StatusBannersView(store: store)
                    PendingDiffBannerView(store: store)
                    ProfileControlPlaneView(store: store, onOpenProfile: onOpenProfile)
                    ProfileDiffPlaneView(store: store, onOpenDiffFile: onOpenDiffFile)
                }
                page(4) {
                    RouteTracePlaneView(store: store)
                    StatusBannersView(store: store)
                    ClientSettingsView(store: store)
                    DoctorDiagnosticsPlaneView(store: store, onExportDiagnostics: onExportDiagnostics)
                }
            }
            .toolbar(.hidden, for: .tabBar)
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { tabBar }
    }

    private var tabBar: some View {
        let palette = InstrumentPalette(isDark: colorScheme == .dark)
        return VStack(spacing: 0) {
            InstrumentRule()
            if dynamicTypeSize.isAccessibilitySize {
                ScrollView(.horizontal) {
                    HStack(spacing: 4) {
                        ForEach(Self.destinations.indices, id: \.self) { tab($0, expands: false) }
                    }
                    .padding(6)
                }
            } else {
                HStack(spacing: 4) {
                    ForEach(Self.destinations.indices, id: \.self) { tab($0, expands: true) }
                }
                .padding(6)
                .frame(maxWidth: InstrumentLayout.readingWidth)
            }
        }
        .frame(maxWidth: .infinity)
        .background(palette.plane.ignoresSafeArea(edges: .bottom))
    }

    private func tab(_ index: Int, expands: Bool) -> some View {
        let destination = Self.destinations[index]
        let selected = store.selectedCompactTab == index
        return Button {
            store.selectedCompactTab = index
        } label: {
            VStack(spacing: 4) {
                Image(systemName: destination.symbol).imageScale(.small)
                Text(destination.tab)
                    .font(.caption.weight(selected ? .bold : .medium))
            }
            .frame(minWidth: 44, maxWidth: expands ? .infinity : nil)
        }
        .buttonStyle(InstrumentButtonStyle(treatment: .navigation, selected: selected, horizontalPadding: 4))
        .accessibilityLabel(destination.tab)
        .accessibilityIdentifier(destination.tab)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func page<Content: View>(_ index: Int, @ViewBuilder content: () -> Content) -> some View {
        let destination = Self.destinations[index]
        return NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    InstrumentHeading(eyebrow: destination.eyebrow, title: destination.title, page: true)
                    content()
                }
                .frame(maxWidth: index == 0 || index == 2 ? 1050 : InstrumentLayout.readingWidth, alignment: .leading)
                .padding(.horizontal, 16)
                .padding(.vertical, 18)
                .frame(maxWidth: .infinity)
            }
            .scrollDismissesKeyboard(.interactively)
            .toolbar(.hidden, for: .navigationBar, .tabBar)
        }
        .tabItem { Label(destination.tab, systemImage: destination.symbol) }
        .tag(index)
    }
}
#endif

#if os(macOS)
import AppKit

@MainActor
struct MacRouteStatusMenu: View {
    let store: ClashNextStore
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        Button("打开 ClashNext") { showWindow() }
        Menu("打开页面") {
            ForEach(WorkbenchSection.allCases) { page in
                Button(page.rawValue) { showWindow(page) }
            }
        }

        Divider()

        Section("运行状态") {
            let local = store.isLocalRuntimeRunning
            Text(local ? "本地代理 / 127.0.0.1:\(store.localProxyPort)" : "本地代理已停止")
            Text(store.systemTunnelStatusLabel)
            Text("下载 \(InstrumentFormat.rate(store.snapshot?.traffic.down_bps)) / 上传 \(InstrumentFormat.rate(store.snapshot?.traffic.up_bps))")
            Button(local ? "停止本地代理" : "启动本地代理") {
                Task { await store.toggleLocalRuntime() }
            }
            .disabled(store.isLocalRuntimeBusy)
            if store.canStopSystemTunnel {
                Button("断开系统隧道") { store.stopSystemTunnel() }
            } else {
                Button("连接系统隧道") { Task { await store.startSystemTunnel() } }
                    .disabled(!store.canStartSystemTunnel)
            }
        }

        Section("路由") {
            Picker("路由模式", selection: Binding(
                get: { store.activeMode },
                set: { option in Task { await store.setRoutingMode(option) } }
            )) {
                ForEach(RoutingModeOption.allCases) { option in
                    Text(option.title).tag(option)
                }
            }
            .pickerStyle(.menu)

            if let group = store.snapshot?.orderedGroups.first(where: { $0.isSelectable }) {
                Picker(group.name, selection: Binding(
                    get: { group.now },
                    set: { member in Task { await store.selectGroupMember(group: group.name, member: member) } }
                )) {
                    ForEach(group.all, id: \.self) { member in Text(member).tag(member) }
                }
                .pickerStyle(.menu)
            }

            Button("复制代理环境变量") { InstrumentFormat.copyToClipboard(store.proxyEnvCommand) }
        }

        let sessions = Array(store.filteredConnections.prefix(3))
        if !sessions.isEmpty {
            Section("活跃连接") {
                ForEach(sessions) { connection in
                    Text("\(connection.displayDestination) / \(InstrumentFormat.rate(connection.download_bps + connection.upload_bps))")
                }
            }
        }
    }

    private func showWindow(_ page: WorkbenchSection? = nil) {
        if let page { store.selectedSection = page }
        openWindow(id: "main")
        NSApplication.shared.activate()
    }
}
#endif
