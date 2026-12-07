import CNProfile
import Foundation
import SwiftUI
import UniformTypeIdentifiers

enum ProfileFormat: UInt32, CaseIterable, Codable, Sendable, Identifiable {
    case clash = 0
    case surge = 1
    case singbox = 2

    var id: UInt32 { rawValue }

    var label: String {
        switch self {
        case .clash: "Clash YAML"
        case .surge: "Surge Conf"
        case .singbox: "Sing-box JSON"
        }
    }

    var shortBadge: String {
        switch self {
        case .clash: "CLASH"
        case .surge: "SURGE"
        case .singbox: "SINGBOX"
        }
    }

    static func infer(from url: URL, data: Data) -> Self {
        switch url.pathExtension.lowercased() {
        case "json":
            return .singbox
        case "conf":
            return .surge
        case "yaml", "yml":
            return .clash
        default:
            if let prefix = String(data: data.prefix(256), encoding: .utf8)?
                .trimmingCharacters(in: .whitespacesAndNewlines) {
                if prefix.hasPrefix("{") { return .singbox }
                if prefix.contains("[General]") || prefix.contains("[Proxy]") || prefix.contains("[Rule]") {
                    return .surge
                }
            }
            return .clash
        }
    }
}

enum RoutingModeOption: UInt32, CaseIterable, Codable, Sendable, Identifiable {
    case rule = 0
    case global = 1
    case direct = 2

    var id: UInt32 { rawValue }

    var title: String {
        switch self {
        case .rule: "Rule"
        case .global: "Global"
        case .direct: "Direct"
        }
    }

    var upperLabel: String {
        switch self {
        case .rule: "RULE"
        case .global: "GLOBAL"
        case .direct: "DIRECT"
        }
    }

    var accessibilityID: String {
        switch self {
        case .rule: "mode-rule"
        case .global: "mode-global"
        case .direct: "mode-direct"
        }
    }

    init(slug: String) {
        switch slug.lowercased() {
        case "global": self = .global
        case "direct": self = .direct
        default: self = .rule
        }
    }
}

// MARK: - Client Contract v1 Offline Envelope

struct OfflineReport: Codable, Sendable, Equatable {
    struct Counts: Codable, Sendable, Equatable {
        let nodes: Int
        let groups: Int
        let rules: Int
    }

    struct Decision: Codable, Sendable, Equatable {
        let status: String
        let rule_index: Int?
        let kind: String?
        let target: String?
    }

    struct Failure: Codable, Sendable, Equatable {
        let category: String
    }

    let schema_version: Int
    let status: String
    let origin: String
    let profile_id: String?
    let counts: Counts?
    let decision: Decision?
    let error: Failure?
}

struct InspectedProfile: Sendable, Equatable {
    let sourceName: String
    let format: ProfileFormat
    let bytes: Data
    let report: OfflineReport
    let compiledCnrbPath: String?
    let compiledRuleCount: UInt32?
}

// MARK: - Client Contract v2 Runtime Snapshot

struct ExitObservationV2: Codable, Sendable, Equatable {
    let exit_ip: String
    let country_code: String?
    let asn: String?
    let observed_unix_ms: UInt64
}

struct RuntimeEventV2: Codable, Sendable, Equatable, Identifiable {
    let seq: UInt64
    let unix_ms: UInt64
    let kind: String
    let subject: String
    let detail: String

    var id: UInt64 { seq }
}

struct FakeIpPoolSnapshotV2: Codable, Sendable, Equatable {
    let ipv4_used: Int
    let ipv4_capacity: Int
    let ipv6_used: Int
    let ipv6_capacity: Int
}

struct TakeoverSnapshotV2: Codable, Sendable, Equatable {
    let proxy_listening: Bool
    let listen_addr: String?
    let tun_active: Bool
    let network_scope: String
    let dns_enabled: Bool
    let sniff_enabled: Bool
    let fake_ip_pool: FakeIpPoolSnapshotV2?
}

struct TrafficSampleV2: Codable, Sendable, Equatable {
    let unix_sec: UInt64
    let up_bps: UInt64
    let down_bps: UInt64
}

struct TrafficSnapshotV2: Codable, Sendable, Equatable {
    let up_bps: UInt64
    let down_bps: UInt64
    let bytes_uploaded: UInt64
    let bytes_downloaded: UInt64
    let history: [TrafficSampleV2]
}

struct CountsSnapshotV2: Codable, Sendable, Equatable {
    let active_connections: Int
    let total_connections: UInt64
    let direct_connections: UInt64
    let proxied_connections: UInt64
    let rejected_connections: UInt64
}

struct GroupSnapshotV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let kind: String
    let now: String
    let all: [String]
    let url: String?

    var id: String { name }

    var isSelectable: Bool {
        kind == "select"
    }
}

struct RuntimeNodeSnapshotV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let protocolName: String
    let udp: Bool
    let dialer_proxy: String?
    let active_connections: Int
    let success_count: UInt64
    let failure_count: UInt64
    let healthy: Bool
    let handshake_rtt_ms: UInt64?
    let probe_rtt_ms: UInt64?
    let last_rtt_ms: UInt64?
    let ewma_rtt_ms: UInt64?
    let last_error: String?
    let last_sample_unix_ms: UInt64?
    let exit_observation: ExitObservationV2?

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case protocolName = "protocol"
        case udp
        case dialer_proxy
        case active_connections
        case success_count
        case failure_count
        case healthy
        case handshake_rtt_ms
        case probe_rtt_ms
        case last_rtt_ms
        case ewma_rtt_ms
        case last_error
        case last_sample_unix_ms
        case exit_observation
    }
}

struct ConnectionSnapshotV2: Codable, Sendable, Equatable, Identifiable {
    let id: UInt64
    let started_unix_ms: UInt64
    let network: String
    let source_port: UInt16
    let destination_ip: String?
    let destination_port: UInt16
    let host: String
    let rule: String
    let rule_index: Int?
    let rule_kind: String?
    let dns_status: String?
    let chains: [String]
    let upload: UInt64
    let download: UInt64
    let upload_bps: UInt64
    let download_bps: UInt64

    var displayDestination: String {
        let label = host.isEmpty ? (destination_ip ?? "unknown") : host
        return "\(label):\(destination_port)"
    }
}

struct RuntimeSnapshotV2: Codable, Sendable, Equatable {
    let schema_version: UInt32
    let origin: String
    let status: String
    let sampled_unix_ms: UInt64
    let mode: String
    let engine: String
    let rule_count: UInt32
    let takeover: TakeoverSnapshotV2
    let traffic: TrafficSnapshotV2
    let counts: CountsSnapshotV2
    let groups: [String: GroupSnapshotV2]
    let group_order: [String]
    let nodes: [String: RuntimeNodeSnapshotV2]
    let connections: [ConnectionSnapshotV2]
    let events: [RuntimeEventV2]

    var orderedGroups: [GroupSnapshotV2] {
        var result = [GroupSnapshotV2]()
        var seen = Set<String>()
        for key in group_order {
            if let group = groups[key], seen.insert(key).inserted {
                result.append(group)
            }
        }
        for key in groups.keys.sorted() where seen.insert(key).inserted {
            if let group = groups[key] {
                result.append(group)
            }
        }
        return result
    }
}

// MARK: - Client Contract v2 Route Trace & Profile Diff

struct ContractErrorV2: Codable, Sendable, Equatable {
    let category: String
}

struct TraceInputV2: Codable, Sendable, Equatable {
    let target: String
    let domain: String?
    let ip: String?
    let port: UInt16?
    let network: String
    let process: String?
    let connection_id: UInt64?
}

struct TraceDnsStepV2: Codable, Sendable, Equatable {
    let status: String
    let recovered_domain: String?
    let mapped_fake_ip: String?
    let resolved_ip: String?
}

struct TraceRuleStepV2: Codable, Sendable, Equatable {
    let status: String
    let rule_index: Int?
    let kind: String?
    let target: String?
}

struct TraceGroupHopV2: Codable, Sendable, Equatable, Identifiable {
    let group: String
    let kind: String
    let selected: String

    var id: String { "\(group)->\(selected)" }
}

struct TraceOutboundHopV2: Codable, Sendable, Equatable, Identifiable {
    let node: String
    let protocolName: String
    let healthy: Bool?
    let rtt_ms: UInt64?
    let ewma_rtt_ms: UInt64?

    var id: String { "\(node):\(protocolName)" }

    enum CodingKeys: String, CodingKey {
        case node
        case protocolName = "protocol"
        case healthy
        case rtt_ms
        case ewma_rtt_ms
    }
}

struct RouteTraceV2: Codable, Sendable, Equatable {
    let schema_version: UInt32
    let origin: String
    let status: String
    let profile_id: String?
    let input: TraceInputV2?
    let mode: String?
    let dns_step: TraceDnsStepV2?
    let rule_step: TraceRuleStepV2?
    let group_hops: [TraceGroupHopV2]
    let outbound_chain: [TraceOutboundHopV2]
    let final_action: String?
    let error: ContractErrorV2?

    var isLiveObserved: Bool {
        origin == "live_runtime"
    }

    var originBadgeText: String {
        isLiveObserved ? "OBSERVED · live_runtime" : "ESTIMATED · offline_profile"
    }

    var ruleSummaryLine: String {
        guard let step = rule_step else { return "No rule step" }
        switch step.status {
        case "matched":
            let idx = step.rule_index.map { "#\($0)" } ?? "#?"
            let kind = step.kind ?? "RULE"
            let target = step.target ?? "—"
            return "\(idx) \(kind) → \(target)"
        case "bypassed_by_mode":
            return "BYPASSED BY MODE → \(step.target ?? mode?.uppercased() ?? "MODE")"
        case "needs_address":
            let idx = step.rule_index.map { "#\($0)" } ?? "#?"
            return "\(idx) NEEDS IP RESOLUTION"
        case "no_match":
            return "NO MATCHING RULE"
        default:
            return step.status
        }
    }
}

struct NodeDiffEntryV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let protocolName: String
    let dialer_proxy: String?

    var id: String { name }

    enum CodingKeys: String, CodingKey {
        case name
        case protocolName = "protocol"
        case dialer_proxy
    }
}

struct NodeDiffChangedV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let old_protocol: String
    let new_protocol: String
    let endpoint_changed: Bool
    let dialer_proxy_changed: Bool
    let settings_changed: Bool

    var id: String { name }
}

struct NodesDiffSummaryV2: Codable, Sendable, Equatable {
    let added: [NodeDiffEntryV2]
    let removed: [NodeDiffEntryV2]
    let changed: [NodeDiffChangedV2]
    let unchanged_count: Int
}

struct GroupDiffEntryV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let kind: String
    let default_member: String?
    let members: [String]

    var id: String { name }
}

struct GroupDiffChangedV2: Codable, Sendable, Equatable, Identifiable {
    let name: String
    let old_kind: String
    let new_kind: String
    let old_default: String?
    let new_default: String?
    let added_members: [String]
    let removed_members: [String]
    let order_changed: Bool

    var id: String { name }
}

struct GroupsDiffSummaryV2: Codable, Sendable, Equatable {
    let added: [GroupDiffEntryV2]
    let removed: [GroupDiffEntryV2]
    let changed: [GroupDiffChangedV2]
    let unchanged_count: Int
}

struct RulesDiffSummaryV2: Codable, Sendable, Equatable {
    let old_count: Int
    let new_count: Int
    let equal: Bool
    let order_changed: Bool
    let added_lines: [String]
    let removed_lines: [String]
}

struct TargetRouteChangeV2: Codable, Sendable, Equatable, Identifiable {
    let target: String
    let old_rule_status: String
    let new_rule_status: String
    let old_rule_target: String?
    let new_rule_target: String?
    let old_outbound_chain: [String]
    let new_outbound_chain: [String]
    let old_final_action: String?
    let new_final_action: String?

    var id: String { target }
}

struct ProfileDiffV2: Codable, Sendable, Equatable {
    let schema_version: UInt32
    let origin: String
    let status: String
    let old_profile_id: String?
    let new_profile_id: String?
    let old_mode: String?
    let new_mode: String?
    let mode_changed: Bool
    let nodes: NodesDiffSummaryV2?
    let groups: GroupsDiffSummaryV2?
    let rules: RulesDiffSummaryV2?
    let evaluated_targets: Int
    let target_changes: [TargetRouteChangeV2]
    let error: ContractErrorV2?
}

// MARK: - Redacted Diagnostics Export Document

struct RedactedDiagnosticsBundle: Codable, Sendable {
    let exported_unix_ms: UInt64
    let platform: String
    let app_version: String
    let profile_format: String?
    let profile_sha256: String?
    let profile_counts: OfflineReport.Counts?
    let cnrb_compiled_rules: UInt32?
    let local_proxy_listening: Bool
    let local_proxy_port: UInt16
    let system_vpn_status: String
    let system_vpn_entitlement_ready: Bool
    let active_mode: String
    let traffic: TrafficSnapshotV2?
    let counts: CountsSnapshotV2?
    let trace_origin: String?
    let trace_action: String?
    let diff_targets_evaluated: Int?
    let diff_targets_changed: Int?
}

struct RedactedDiagnosticsDocument: FileDocument, Sendable {
    static let readableContentTypes: [UTType] = [.json]

    let data: Data

    init(data: Data) {
        self.data = data
    }

    init(configuration: ReadConfiguration) throws {
        self.data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}
