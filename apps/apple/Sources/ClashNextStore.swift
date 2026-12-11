import CNProfile
import Foundation
import NetworkExtension
import Observation

actor LocalRuntimeDriver {
    private var handleAddr: UInt = 0
    private var boundPort: UInt16 = 0

    deinit {
        if handleAddr != 0 {
            var ptr = OpaquePointer(bitPattern: handleAddr)
            _ = cn_runtime_close(&ptr)
        }
    }

    func open(
        format: ProfileFormat,
        profileData: Data,
        cnrbPath: String?,
        requestedPort: UInt16 = 0
    ) -> UInt16? {
        close()
        var port: UInt16 = 0
        let opened: OpaquePointer? = profileData.withUnsafeBytes { (raw: UnsafeRawBufferPointer) in
            let profilePtr = raw.bindMemory(to: UInt8.self).baseAddress
            let tryOpen: (Int32) -> OpaquePointer? = { dnsFlag in
                if let cnrbPath, !cnrbPath.isEmpty {
                    let pathBytes = Array(cnrbPath.utf8)
                    if let handle = pathBytes.withUnsafeBufferPointer({ pBuf in
                        cn_runtime_open(
                            format.rawValue,
                            profilePtr,
                            raw.count,
                            pBuf.baseAddress,
                            pBuf.count,
                            dnsFlag,
                            requestedPort,
                            &port
                        )
                    }) {
                        return handle
                    }
                }
                return cn_runtime_open(
                    format.rawValue,
                    profilePtr,
                    raw.count,
                    nil,
                    0,
                    dnsFlag,
                    requestedPort,
                    &port
                )
            }
            return tryOpen(1) ?? tryOpen(0)
        }
        guard let opened, port != 0 else {
            return nil
        }
        handleAddr = UInt(bitPattern: opened)
        boundPort = port
        return port
    }

    func reload(format: ProfileFormat, profileData: Data, cnrbPath: String?) -> Bool {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return false }
        let rc = profileData.withUnsafeBytes { (raw: UnsafeRawBufferPointer) -> UInt32 in
            let profilePtr = raw.bindMemory(to: UInt8.self).baseAddress
            if let cnrbPath, !cnrbPath.isEmpty {
                let pathBytes = Array(cnrbPath.utf8)
                return pathBytes.withUnsafeBufferPointer { pBuf in
                    cn_runtime_reload(
                        handle,
                        format.rawValue,
                        profilePtr,
                        raw.count,
                        pBuf.baseAddress,
                        pBuf.count
                    )
                }
            }
            return cn_runtime_reload(handle, format.rawValue, profilePtr, raw.count, nil, 0)
        }
        return rc == 0
    }

    func setMode(_ mode: RoutingModeOption) -> Bool {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return false }
        return cn_runtime_set_mode(handle, mode.rawValue) == 0
    }

    func selectGroup(group: String, member: String) -> Bool {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return false }
        let rc = Array(group.utf8).withUnsafeBufferPointer { gBuf in
            Array(member.utf8).withUnsafeBufferPointer { mBuf in
                cn_runtime_select_group(handle, gBuf.baseAddress, gBuf.count, mBuf.baseAddress, mBuf.count)
            }
        }
        return rc == 0
    }

    func snapshot() -> RuntimeSnapshotV2? {
        guard let handle = OpaquePointer(bitPattern: handleAddr),
              let raw = cn_runtime_snapshot_json(handle) else {
            return nil
        }
        defer { cn_json_free(raw) }
        let data = Data(bytes: raw, count: strlen(raw))
        return try? JSONDecoder().decode(RuntimeSnapshotV2.self, from: data)
    }

    func trace(target: String, port: UInt16, udp: Bool, connectionID: UInt64) -> RouteTraceV2? {
        guard let handle = OpaquePointer(bitPattern: handleAddr),
              connectionID != 0 || !target.isEmpty else {
            return nil
        }
        let raw = Array(target.utf8).withUnsafeBufferPointer { tBuf in
            cn_runtime_trace_query_json(handle, tBuf.baseAddress, tBuf.count, port, udp ? 1 : 0, connectionID)
        }
        guard let raw else { return nil }
        defer { cn_json_free(raw) }
        let data = Data(bytes: raw, count: strlen(raw))
        return try? JSONDecoder().decode(RouteTraceV2.self, from: data)
    }

    func trimMemory() -> Int? {
        guard let handle = OpaquePointer(bitPattern: handleAddr) else { return nil }
        var evicted = 0
        guard cn_runtime_memory_warning(handle, &evicted) == 0 else { return nil }
        return evicted
    }

    func close() {
        guard handleAddr != 0 else { return }
        var ptr = OpaquePointer(bitPattern: handleAddr)
        _ = cn_runtime_close(&ptr)
        handleAddr = 0
        boundPort = 0
    }
}

enum WorkbenchSection: String, CaseIterable, Identifiable, Sendable {
    case overview = "首页"
    case policies = "策略"
    case connections = "连接"
    case profiles = "配置"
    case advanced = "高级功能"
    case settings = "设置"

    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .overview: "house"
        case .policies: "slider.horizontal.3"
        case .connections: "point.3.connected.trianglepath.dotted"
        case .profiles: "doc.on.doc"
        case .advanced: "stethoscope"
        case .settings: "gearshape"
        }
    }
}

enum ConnectionSortOrder: String, CaseIterable, Identifiable, Sendable {
    case throughput = "Rate"
    case download = "Total Down"
    case newest = "Newest"

    var id: String { rawValue }
}

@MainActor
@Observable
final class ClashNextStore {
    private enum TunnelPreferencesState {
        case unknown
        case empty
        case installed(NETunnelProviderManager)
        case multiple
        case unavailable
    }

    private struct LoadedManagers: @unchecked Sendable {
        let values: [NETunnelProviderManager]
    }

    // Navigation & UI filters
    var selectedSection: WorkbenchSection = .overview
    var selectedCompactTab: Int = 0
    var connectionSearch: String = ""
    var connectionSort: ConnectionSortOrder = .throughput
    var peakWaveformOnly: Bool = false

    // Profile & Diff state
    private(set) var currentProfile: InspectedProfile?
    private(set) var pendingReplacementProfile: InspectedProfile?
    private(set) var pendingReplacementDiff: ProfileDiffV2?
    private(set) var lastProfileDiff: ProfileDiffV2?
    private(set) var isCheckingProfile = false

    // Runtime & Telemetry state
    private(set) var activeMode: RoutingModeOption = .rule
    private(set) var isLocalRuntimeRunning = false
    private(set) var isLocalRuntimeBusy = false
    private(set) var localProxyPort: UInt16 = 0
    private(set) var snapshot: RuntimeSnapshotV2?
    private(set) var lastMemoryTrimSummary: String?

    // Route Trace state
    var traceTarget: String = "api.anthropic.com"
    var tracePortText: String = "443"
    var traceIsUDP: Bool = false
    private(set) var lastTrace: RouteTraceV2?
    private(set) var isTracing = false

    // System VPN (`NEPacketTunnelProvider`) state
    private var tunnelPreferences = TunnelPreferencesState.unknown
    private(set) var vpnStatus: NEVPNStatus?
    private(set) var isTunnelBusy = false
    private(set) var vpnEntitlementRequired = false
    private(set) var tunnelNotice: String?

    // Feedback banners
    private(set) var statusBanner: String?
    private(set) var errorBanner: String?

    @ObservationIgnored private let localDriver = LocalRuntimeDriver()
    @ObservationIgnored private var pollTask: Task<Void, Never>?
    @ObservationIgnored private var bootstrapped = false

    #if os(macOS) && CN_MACOS_DIRECT
    private let providerBundleID = Bundle.main.object(forInfoDictionaryKey: "CNProviderBundleIdentifier") as? String
    #else
    private let providerBundleID = Bundle.main.bundleIdentifier.map { $0 + ".tunnel" }
    private let appGroupID = (Bundle.main.object(forInfoDictionaryKey: "CNAppGroup") as? String)
        ?? "group.zone.routeforge.clashnext"
    private let keychain: TunnelProfileKeychain? = {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "CNKeychainGroup") as? String,
              !group.isEmpty else { return nil }
        return TunnelProfileKeychain(accessGroup: group)
    }()
    #endif

    var isSystemTunnelConnected: Bool {
        vpnStatus == .connected
    }

    var systemTunnelStatusLabel: String {
        if vpnEntitlementRequired || providerBundleID == nil {
            return "VPN Entitlement Required for System Tunnel"
        }
        #if !(os(macOS) && CN_MACOS_DIRECT)
        if keychain == nil { return "VPN Entitlement Required for System Tunnel" }
        #endif
        switch tunnelPreferences {
        case .unavailable:
            return "VPN Entitlement Required for System Tunnel"
        case .unknown:
            return "Checking VPN configuration…"
        case .empty:
            return "System Tunnel Not Installed"
        case .multiple:
            return "Multiple VPN Configurations"
        case .installed:
            break
        }
        switch vpnStatus {
        case .connected: return "System Tunnel Connected"
        case .connecting: return "System Tunnel Connecting…"
        case .reasserting: return "System Tunnel Reasserting…"
        case .disconnecting: return "System Tunnel Disconnecting…"
        case .disconnected: return "System Tunnel Disconnected"
        case .invalid: return "System Tunnel Disabled"
        default: return "System Tunnel Idle"
        }
    }

    var canStartSystemTunnel: Bool {
        guard currentProfile != nil, !isTunnelBusy, providerBundleID != nil else { return false }
        #if !(os(macOS) && CN_MACOS_DIRECT)
        guard keychain != nil else { return false }
        #endif
        if vpnEntitlementRequired { return false }
        switch tunnelPreferences {
        case .empty, .unknown:
            return true
        case .installed:
            return vpnStatus == nil || vpnStatus == .disconnected || vpnStatus == .invalid
        case .unavailable:
            #if os(macOS) && CN_MACOS_DIRECT
            // The first preference query may precede system extension activation.
            return true
            #else
            return false
            #endif
        case .multiple:
            return false
        }
    }

    var canStopSystemTunnel: Bool {
        !isTunnelBusy && (vpnStatus == .connecting || vpnStatus == .connected || vpnStatus == .reasserting)
    }

    var proxyEnvCommand: String {
        let port = localProxyPort == 0 ? 7890 : localProxyPort
        return "export https_proxy=http://127.0.0.1:\(port) http_proxy=http://127.0.0.1:\(port) all_proxy=socks5h://127.0.0.1:\(port)"
    }

    var macOSSystemProxyCommand: String {
        let port = localProxyPort == 0 ? 7890 : localProxyPort
        return "networksetup -setwebproxy Wi-Fi 127.0.0.1 \(port) && networksetup -setsecurewebproxy Wi-Fi 127.0.0.1 \(port) && networksetup -setsocksfirewallproxy Wi-Fi 127.0.0.1 \(port)"
    }

    var filteredConnections: [ConnectionSnapshotV2] {
        guard let list = snapshot?.connections else { return [] }
        let needle = connectionSearch.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let matching = needle.isEmpty ? list : list.filter { conn in
            conn.host.lowercased().contains(needle)
                || (conn.destination_ip?.lowercased().contains(needle) ?? false)
                || conn.rule.lowercased().contains(needle)
                || conn.chains.joined(separator: " ").lowercased().contains(needle)
                || "\(conn.destination_port)".contains(needle)
        }
        switch connectionSort {
        case .throughput:
            return matching.sorted { ($0.download_bps + $0.upload_bps) > ($1.download_bps + $1.upload_bps) }
        case .download:
            return matching.sorted { $0.download > $1.download }
        case .newest:
            return matching.sorted { $0.id > $1.id }
        }
    }

    // MARK: - Lifecycle & Bootstrapping

    func bootstrapIfNeeded() async {
        guard !bootstrapped else { return }
        bootstrapped = true
        let args = ProcessInfo.processInfo.arguments
        #if os(macOS)
        if let index = args.firstIndex(of: "--review-page"), args.indices.contains(index + 1) {
            let pages: [String: WorkbenchSection] = [
                "home": .overview, "policy": .policies, "connections": .connections,
                "profiles": .profiles, "advanced": .advanced, "settings": .settings
            ]
            if let page = pages[args[index + 1]] { selectedSection = page }
        }
        #endif
        await refreshTunnelPreferences()
        if args.contains("--load-sample") {
            await loadSampleProfile()
            if args.contains("--start-local-runtime") {
                await startLocalRuntime()
            }
        }
    }

    private func ensurePollingState() {
        let shouldPoll = isLocalRuntimeRunning || isSystemTunnelConnected
        if shouldPoll && pollTask == nil {
            pollTask = Task { [weak self] in
                while !Task.isCancelled {
                    guard let self else { return }
                    await self.refreshLiveSnapshot()
                    do {
                        try await Task.sleep(for: .seconds(1))
                    } catch {
                        return
                    }
                }
            }
        } else if !shouldPoll {
            pollTask?.cancel()
            pollTask = nil
            snapshot = nil
        }
    }

    // MARK: - Profile Import, Sample Subscription & Diff Preview

    func loadSampleProfile() async {
        isCheckingProfile = true
        errorBanner = nil
        defer { isCheckingProfile = false }

        let sampleData = Data(SampleProfiles.primaryClashYAML.utf8)
        let canaryData = Data(SampleProfiles.canaryClashYAML.utf8)
        let cnrbURL = makeCnrbFileURL(label: "sample-\(UUID().uuidString)")

        do {
            let result = try await Task.detached(priority: .userInitiated) {
                let inspected = try ProfileInspector.inspectBytes(
                    sampleData,
                    sourceName: SampleProfiles.primaryName,
                    format: .clash,
                    cnrbOutputURL: cnrbURL
                )
                let canaryDiff = try? ProfileInspector.diffProfiles(
                    oldData: sampleData,
                    oldFormat: .clash,
                    newData: canaryData,
                    newFormat: .clash
                )
                return (inspected, canaryDiff)
            }.value
            pendingReplacementProfile = nil
            pendingReplacementDiff = nil
            lastProfileDiff = result.1
            await applyProfile(result.0)
            statusBanner = "Loaded sanitized sample subscription (\(result.0.report.counts?.rules ?? 0) rules)."
        } catch let err as ProfileInspectionError {
            errorBanner = err.userMessage
        } catch {
            errorBanner = ProfileInspectionError.classify(error).userMessage
        }
    }

    func importProfileFile(at url: URL) async {
        isCheckingProfile = true
        errorBanner = nil
        statusBanner = nil
        defer { isCheckingProfile = false }

        let existing = currentProfile
        let cnrbURL = makeCnrbFileURL(label: "imported-\(UUID().uuidString.prefix(8))")

        do {
            let outcome = try await Task.detached(priority: .userInitiated) {
                let (bytes, format) = try ProfileInspector.readFile(at: url)
                let inspected = try ProfileInspector.inspectBytes(
                    bytes,
                    sourceName: url.lastPathComponent,
                    format: format,
                    cnrbOutputURL: cnrbURL
                )
                let diff: ProfileDiffV2?
                if let existing {
                    diff = try ProfileInspector.diffProfiles(
                        oldData: existing.bytes,
                        oldFormat: existing.format,
                        newData: bytes,
                        newFormat: format
                    )
                } else {
                    diff = nil
                }
                return (inspected, diff)
            }.value

            if existing != nil, let diff = outcome.1 {
                pendingReplacementProfile = outcome.0
                pendingReplacementDiff = diff
                lastProfileDiff = diff
                statusBanner = "Diff preview ready for \(outcome.0.sourceName). Confirm replacement to apply."
            } else {
                await applyProfile(outcome.0)
                statusBanner = "Imported \(outcome.0.sourceName)."
            }
        } catch let err as ProfileInspectionError {
            errorBanner = err.userMessage
        } catch {
            errorBanner = ProfileInspectionError.classify(error).userMessage
        }
    }

    func confirmPendingReplacement() async {
        guard let next = pendingReplacementProfile else { return }
        pendingReplacementProfile = nil
        pendingReplacementDiff = nil
        await applyProfile(next)
        statusBanner = "Applied replacement profile \(next.sourceName)."
    }

    func discardPendingReplacement() {
        if let path = pendingReplacementProfile?.compiledCnrbPath {
            try? FileManager.default.removeItem(atPath: path)
        }
        pendingReplacementProfile = nil
        pendingReplacementDiff = nil
    }

    func compareAgainstFile(at url: URL) async {
        guard let base = currentProfile else {
            await importProfileFile(at: url)
            return
        }
        isCheckingProfile = true
        errorBanner = nil
        defer { isCheckingProfile = false }

        do {
            let diff = try await Task.detached(priority: .userInitiated) {
                let (bytes, format) = try ProfileInspector.readFile(at: url)
                return try ProfileInspector.diffProfiles(
                    oldData: base.bytes,
                    oldFormat: base.format,
                    newData: bytes,
                    newFormat: format
                )
            }.value
            lastProfileDiff = diff
            statusBanner = "Computed static diff against \(url.lastPathComponent)."
        } catch let err as ProfileInspectionError {
            errorBanner = err.userMessage
        } catch {
            errorBanner = ProfileInspectionError.classify(error).userMessage
        }
    }

    func compareWithSampleCanary() async {
        let baseData = currentProfile?.bytes ?? Data(SampleProfiles.primaryClashYAML.utf8)
        let baseFormat = currentProfile?.format ?? .clash
        let canaryData = Data(SampleProfiles.canaryClashYAML.utf8)

        do {
            let diff = try await Task.detached(priority: .userInitiated) {
                try ProfileInspector.diffProfiles(
                    oldData: baseData,
                    oldFormat: baseFormat,
                    newData: canaryData,
                    newFormat: .clash
                )
            }.value
            lastProfileDiff = diff
            statusBanner = "Compared active profile against \(SampleProfiles.canaryName)."
        } catch {
            errorBanner = "Couldn’t compute canary profile diff."
        }
    }

    private func applyProfile(_ profile: InspectedProfile) async {
        let previousCnrb = currentProfile?.compiledCnrbPath
        currentProfile = profile
        if isLocalRuntimeRunning {
            let reloaded = await localDriver.reload(
                format: profile.format,
                profileData: profile.bytes,
                cnrbPath: profile.compiledCnrbPath
            )
            if reloaded {
                await refreshLiveSnapshot()
            } else {
                await stopLocalRuntime()
                errorBanner = "Local listener stopped because it could not load the replacement profile."
            }
        }
        if let previousCnrb, previousCnrb != profile.compiledCnrbPath {
            try? FileManager.default.removeItem(atPath: previousCnrb)
        }
        await runTrace()
    }

    private func makeCnrbFileURL(label: String) -> URL {
        #if os(macOS) && CN_MACOS_DIRECT
        let container = FileManager.default.temporaryDirectory
        #else
        let container = FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: appGroupID)
            ?? FileManager.default.temporaryDirectory
        #endif
        return container.appendingPathComponent("clashnext-\(label).cnrb")
    }

    // MARK: - Takeover Layer 1: In-Process Local Mixed Proxy (`CNRuntimeHandle`)

    func toggleLocalRuntime() async {
        if isLocalRuntimeRunning {
            await stopLocalRuntime()
        } else {
            await startLocalRuntime()
        }
    }

    func startLocalRuntime() async {
        guard !isLocalRuntimeBusy else { return }
        if currentProfile == nil {
            await loadSampleProfile()
        }
        guard let profile = currentProfile else { return }

        isLocalRuntimeBusy = true
        errorBanner = nil
        defer { isLocalRuntimeBusy = false }

        guard let port = await localDriver.open(
            format: profile.format,
            profileData: profile.bytes,
            cnrbPath: profile.compiledCnrbPath,
            requestedPort: 0
        ) else {
            errorBanner = "Couldn’t bind local Mixed proxy listener."
            return
        }

        _ = await localDriver.setMode(activeMode)
        localProxyPort = port
        isLocalRuntimeRunning = true
        ensurePollingState()
        await refreshLiveSnapshot()
        await runTrace()
        statusBanner = "Local Mixed proxy listening on 127.0.0.1:\(port)."
    }

    func stopLocalRuntime() async {
        guard !isLocalRuntimeBusy else { return }
        isLocalRuntimeBusy = true
        defer { isLocalRuntimeBusy = false }

        await localDriver.close()
        isLocalRuntimeRunning = false
        localProxyPort = 0
        if !isSystemTunnelConnected {
            snapshot = nil
        }
        ensurePollingState()
        await runTrace()
        statusBanner = "Local Mixed proxy stopped."
    }

    // MARK: - Routing Mode, Policy Groups, Trace & Memory Trim

    func setRoutingMode(_ mode: RoutingModeOption) async {
        activeMode = mode
        if isLocalRuntimeRunning {
            _ = await localDriver.setMode(mode)
        }
        if isSystemTunnelConnected {
            _ = await sendTunnelIPC(["op": "set_mode", "mode": mode.rawValue])
        }
        await refreshLiveSnapshot()
        if lastTrace != nil {
            await runTrace()
        }
    }

    func selectGroupMember(group: String, member: String) async {
        if isLocalRuntimeRunning {
            _ = await localDriver.selectGroup(group: group, member: member)
        }
        if isSystemTunnelConnected {
            _ = await sendTunnelIPC(["op": "select_group", "group": group, "member": member])
        }
        await refreshLiveSnapshot()
        if lastTrace != nil {
            await runTrace()
        }
    }

    func runTrace(connectionID: UInt64 = 0) async {
        let host = traceTarget.trimmingCharacters(in: .whitespacesAndNewlines)
        let port = UInt16(tracePortText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 443
        let isUDP = traceIsUDP

        isTracing = true
        defer { isTracing = false }

        if isSystemTunnelConnected {
            if let data = await sendTunnelIPC([
                "op": "trace",
                "target": connectionID == 0 ? host : "",
                "udp": isUDP,
                "port": port,
                "conn_id": connectionID
            ]), let decoded = try? JSONDecoder().decode(RouteTraceV2.self, from: data) {
                lastTrace = decoded
                return
            }
        }

        if !isSystemTunnelConnected, isLocalRuntimeRunning {
            if let live = await localDriver.trace(target: connectionID == 0 ? host : "", port: port, udp: isUDP, connectionID: connectionID) {
                lastTrace = live
                return
            }
        }

        guard connectionID == 0 else {
            lastTrace = nil
            errorBanner = "Live connection trace unavailable."
            return
        }
        guard let profile = currentProfile, !host.isEmpty else { return }
        do {
            let offline = try await Task.detached(priority: .userInitiated) {
                try ProfileInspector.traceOffline(
                    profile.bytes,
                    format: profile.format,
                    destination: host,
                    port: port,
                    isUDP: isUDP
                )
            }.value
            lastTrace = offline
        } catch {
            errorBanner = "Route trace failed for \(host)."
        }
    }

    func triggerMemoryWarningTrim() async {
        var summaries = [String]()
        if isLocalRuntimeRunning, let evicted = await localDriver.trimMemory() {
            summaries.append("Local runtime evicted \(evicted) Fake-IP entries")
        }
        if isSystemTunnelConnected,
           let data = await sendTunnelIPC(["op": "memory_warning"]),
           let reply = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           reply["status"] as? String == "ok" {
            summaries.append("Tunnel extension trimmed dynamic caches")
        }
        if summaries.isEmpty {
            lastMemoryTrimSummary = "No live runtime active; CNRB rule table remains mmap-ready."
        } else {
            lastMemoryTrimSummary = summaries.joined(separator: " · ")
        }
        await refreshLiveSnapshot()
    }

    func refreshLiveSnapshot() async {
        if isSystemTunnelConnected {
            if let data = await sendTunnelIPC(["op": "snapshot"]),
               let decoded = try? JSONDecoder().decode(RuntimeSnapshotV2.self, from: data) {
                guard isSystemTunnelConnected else { return }
                snapshot = decoded
                activeMode = RoutingModeOption(slug: decoded.mode)
            } else {
                snapshot = nil
            }
            return
        }
        if isLocalRuntimeRunning {
            if let live = await localDriver.snapshot() {
                guard isLocalRuntimeRunning, !isSystemTunnelConnected else { return }
                snapshot = live
                activeMode = RoutingModeOption(slug: live.mode)
            } else {
                snapshot = nil
            }
        }
    }

    // MARK: - Takeover Layer 2: System VPN Tunnel (`NEPacketTunnelProvider`)

    private var installedTunnelManager: NETunnelProviderManager? {
        if case let .installed(manager) = tunnelPreferences {
            return manager
        }
        return nil
    }

    func updateTunnelStatus() {
        let connection = installedTunnelManager?.connection
        vpnStatus = connection?.status
        ensurePollingState()
        if isSystemTunnelConnected {
            tunnelNotice = nil
            Task { await refreshLiveSnapshot() }
        } else if vpnStatus == .disconnected, let connection {
            connection.fetchLastDisconnectError { [weak self] error in
                guard let error else { return }
                let description = error.localizedDescription
                Task { @MainActor [weak self] in
                    guard let self, self.vpnStatus == .disconnected else { return }
                    self.tunnelNotice = "Tunnel disconnected: \(description)"
                }
            }
        }
    }
    func refreshTunnelPreferences() async {
        guard let providerBundleID else {
            tunnelPreferences = .unavailable
            return
        }
        let loaded: LoadedManagers? = await withCheckedContinuation { continuation in
            NETunnelProviderManager.loadAllFromPreferences { @Sendable managers, error in
                continuation.resume(returning: error == nil ? LoadedManagers(values: managers ?? []) : nil)
            }
        }
        guard let loaded else {
            tunnelPreferences = .unavailable
            return
        }
        let matches = loaded.values.filter {
            ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerBundleID
        }
        switch matches.count {
        case 0: tunnelPreferences = .empty
        case 1: tunnelPreferences = .installed(matches[0])
        default: tunnelPreferences = .multiple
        }
        updateTunnelStatus()
    }

    func startSystemTunnel() async {
        guard canStartSystemTunnel,
              let profile = currentProfile,
              let providerBundleID else {
            return
        }

        isTunnelBusy = true
        tunnelNotice = nil
        errorBanner = nil
        defer { isTunnelBusy = false }

        #if os(macOS) && CN_MACOS_DIRECT
        do {
            try await DirectSystemExtensionActivation.activate(identifier: providerBundleID) { [weak self] in
                self?.tunnelNotice = "Approve the ClashNext network extension in System Settings to continue."
            }
            tunnelNotice = nil
        } catch {
            tunnelNotice = "Couldn’t activate the system extension: \(error.localizedDescription) Move ClashNext to /Applications and check System Settings."
            return
        }
        #else
        guard let keychain else { return }
        let keychainItem: TunnelProfileKeychain.Item
        do {
            let profileBytes = profile.bytes
            keychainItem = try await Task.detached(priority: .userInitiated) {
                try keychain.add(profileBytes)
            }.value
        } catch TunnelProfileKeychain.StorageError.missingEntitlement {
            vpnEntitlementRequired = true
            tunnelNotice = "Unsigned build: VPN Entitlement Required for System Tunnel. Use Local Mixed Proxy for live inspection."
            return
        } catch {
            vpnEntitlementRequired = true
            tunnelNotice = "Shared Keychain unavailable (VPN Entitlement Required for System Tunnel)."
            return
        }
        #endif

        await refreshTunnelPreferences()
        let manager: NETunnelProviderManager
        switch tunnelPreferences {
        case .empty, .unknown:
            manager = NETunnelProviderManager()
        case .installed(let existing):
            manager = existing
        case .multiple, .unavailable:
            #if os(macOS) && CN_MACOS_DIRECT
            tunnelNotice = "Couldn’t select a unique ClashNext VPN configuration. Check VPN settings and try again."
            #else
            _ = await Task.detached { keychain.removeUnreferenced(keychainItem) }.value
            vpnEntitlementRequired = true
            tunnelNotice = "VPN Entitlement Required for System Tunnel."
            #endif
            return
        }

        #if !(os(macOS) && CN_MACOS_DIRECT)
        let previousRef = manager.protocolConfiguration?.passwordReference
        #endif
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = providerBundleID
        proto.serverAddress = "ClashNext UserspaceTunEngine"
        #if !(os(macOS) && CN_MACOS_DIRECT)
        proto.passwordReference = keychainItem.reference
        #endif
        let engineConfig: [String: Any] = [
            "format": profile.format.rawValue,
            "mtu": 1500,
            "sniff": 1,
            "routingMode": activeMode.rawValue
        ]
        #if os(macOS) && CN_MACOS_DIRECT
        proto.providerConfiguration = engineConfig
        #else
        var providerConfig = engineConfig
        if let cnrbPath = profile.compiledCnrbPath {
            providerConfig["cnrbPath"] = cnrbPath
        }
        proto.providerConfiguration = providerConfig
        #endif
        proto.includeAllNetworks = false

        manager.protocolConfiguration = proto
        manager.localizedDescription = "ClashNext Signal Tunnel"
        manager.isOnDemandEnabled = false
        manager.onDemandRules = nil
        manager.isEnabled = true

        let saveError: String? = await withCheckedContinuation { continuation in
            manager.saveToPreferences { @Sendable error in
                continuation.resume(returning: error?.localizedDescription)
            }
        }
        if let saveError {
            #if !(os(macOS) && CN_MACOS_DIRECT)
            _ = await Task.detached { keychain.removeUnreferenced(keychainItem) }.value
            #endif
            tunnelNotice = "Couldn’t save VPN configuration: \(saveError)"
            return
        }

        await refreshTunnelPreferences()
        #if os(macOS) && CN_MACOS_DIRECT
        guard let session = installedTunnelManager?.connection as? NETunnelProviderSession else {
            tunnelNotice = "Couldn’t verify saved NetworkExtension configuration."
            return
        }
        #else
        guard let activeManager = installedTunnelManager,
              activeManager.protocolConfiguration?.passwordReference == keychainItem.reference else {
            tunnelNotice = "Couldn’t verify saved NetworkExtension configuration."
            return
        }
        if let previousRef, previousRef != keychainItem.reference {
            _ = await Task.detached { keychain.removeReplaced(reference: previousRef) }.value
        }
        #endif

        do {
            #if os(macOS) && CN_MACOS_DIRECT
            // The system extension runs outside the user Keychain context.
            try session.startTunnel(options: ["CNProfileData": profile.bytes as NSData])
            #else
            try activeManager.connection.startVPNTunnel()
            #endif
            updateTunnelStatus()
            tunnelNotice = "System Tunnel start requested."
        } catch {
            tunnelNotice = "Couldn’t start System Tunnel: \(error.localizedDescription)"
        }
    }

    func stopSystemTunnel() {
        guard canStopSystemTunnel, let manager = installedTunnelManager else { return }
        manager.connection.stopVPNTunnel()
        updateTunnelStatus()
    }

    private func sendTunnelIPC(_ object: [String: Any]) async -> Data? {
        guard let session = installedTunnelManager?.connection as? NETunnelProviderSession,
              vpnStatus == .connected,
              let requestData = try? JSONSerialization.data(withJSONObject: object) else {
            return nil
        }
        return await withCheckedContinuation { continuation in
            do {
                try session.sendProviderMessage(requestData) { @Sendable response in
                    continuation.resume(returning: response)
                }
            } catch {
                continuation.resume(returning: nil)
            }
        }
    }

    // MARK: - Redacted Diagnostics Export

    func redactedDiagnosticsData() -> Data {
        #if os(macOS)
        let platform = "macOS"
        #else
        let platform = "iOS"
        #endif
        let version = (Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String) ?? "0.1.0"
        let bundle = RedactedDiagnosticsBundle(
            exported_unix_ms: UInt64(Date().timeIntervalSince1970 * 1000.0),
            platform: platform,
            app_version: version,
            profile_format: currentProfile?.format.shortBadge,
            profile_sha256: currentProfile?.report.profile_id,
            profile_counts: currentProfile?.report.counts,
            cnrb_compiled_rules: currentProfile?.compiledRuleCount,
            local_proxy_listening: isLocalRuntimeRunning,
            local_proxy_port: localProxyPort,
            system_vpn_status: systemTunnelStatusLabel,
            system_vpn_entitlement_ready: !vpnEntitlementRequired,
            active_mode: activeMode.upperLabel,
            traffic: snapshot?.traffic,
            counts: snapshot?.counts,
            trace_origin: lastTrace?.origin,
            trace_action: lastTrace?.final_action,
            diff_targets_evaluated: lastProfileDiff?.evaluated_targets,
            diff_targets_changed: lastProfileDiff?.target_changes.count
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return (try? encoder.encode(bundle)) ?? Data("{}".utf8)
    }

    func redactedDiagnosticsString() -> String {
        String(data: redactedDiagnosticsData(), encoding: .utf8) ?? "{}"
    }
}
