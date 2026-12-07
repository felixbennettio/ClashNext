//! Client Contract v2: shared runtime snapshot, route trace (offline & live),
//! and static profile diff schemas consumed by CLI, CUI/TUI, HTTP controller, and FFI.

use crate::MAX_PROFILE_BYTES;
use cn_ir::{
    clash::import_clash_yaml,
    model::{
        GroupKind, IrProfile, OutboundGroup, OutboundSettings, ProtocolKind, RoutingMode, RuleType,
    },
    singbox::import_singbox_json,
    surge::import_surge_conf,
};
use cn_rules::{Decision, Query, RuleCatalog, RuleTable};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, HashSet},
    net::IpAddr,
    path::Path,
};

pub const RUNTIME_CONTRACT_SCHEMA_VERSION: u32 = 2;

const MAX_GROUP_HOPS: usize = 32;
const MAX_DIALER_HOPS: usize = 8;
const MAX_DIFF_RULE_LINES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitObservation {
    pub exit_ip: String,
    pub country_code: Option<String>,
    pub asn: Option<String>,
    pub observed_unix_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeEventKind {
    ModeChanged,
    GroupSelected,
    ProfileReloaded,
    RulesUpdated,
    NodeFailure,
    ProbeCompleted,
    DnsError,
    MemoryWarning,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeEvent {
    pub seq: u64,
    pub unix_ms: u64,
    pub kind: RuntimeEventKind,
    pub subject: String,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionCounts {
    pub direct_connections: u64,
    pub proxied_connections: u64,
    pub rejected_connections: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FakeIpPoolSnapshotV2 {
    pub ipv4_used: usize,
    pub ipv4_capacity: usize,
    pub ipv6_used: usize,
    pub ipv6_capacity: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TakeoverSnapshotV2 {
    pub proxy_listening: bool,
    pub listen_addr: Option<String>,
    pub tun_active: bool,
    pub network_scope: String,
    pub dns_enabled: bool,
    pub sniff_enabled: bool,
    pub fake_ip_pool: Option<FakeIpPoolSnapshotV2>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSampleV2 {
    pub unix_sec: u64,
    pub up_bps: u64,
    pub down_bps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSnapshotV2 {
    pub up_bps: u64,
    pub down_bps: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub history: Vec<TrafficSampleV2>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountsSnapshotV2 {
    pub active_connections: usize,
    pub total_connections: u64,
    pub direct_connections: u64,
    pub proxied_connections: u64,
    pub rejected_connections: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSnapshotV2 {
    pub name: String,
    pub kind: String,
    pub now: String,
    pub all: Vec<String>,
    pub url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeNodeSnapshotV2 {
    pub name: String,
    pub protocol: String,
    pub udp: bool,
    pub dialer_proxy: Option<String>,
    pub active_connections: usize,
    pub success_count: u64,
    pub failure_count: u64,
    pub healthy: bool,
    pub handshake_rtt_ms: Option<u64>,
    pub probe_rtt_ms: Option<u64>,
    pub last_rtt_ms: Option<u64>,
    pub ewma_rtt_ms: Option<u64>,
    pub last_error: Option<String>,
    pub last_sample_unix_ms: Option<u64>,
    pub exit_observation: Option<ExitObservation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionSnapshotV2 {
    pub id: u64,
    pub started_unix_ms: u64,
    pub network: String,
    pub source_port: u16,
    pub destination_ip: Option<String>,
    pub destination_port: u16,
    pub host: String,
    pub rule: String,
    pub rule_index: Option<usize>,
    pub rule_kind: Option<String>,
    pub dns_status: Option<String>,
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub upload_bps: u64,
    pub download_bps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeSnapshotV2 {
    pub schema_version: u32,
    pub origin: String,
    pub status: String,
    pub sampled_unix_ms: u64,
    pub mode: String,
    pub engine: String,
    pub rule_count: u32,
    pub takeover: TakeoverSnapshotV2,
    pub traffic: TrafficSnapshotV2,
    pub counts: CountsSnapshotV2,
    pub groups: BTreeMap<String, GroupSnapshotV2>,
    pub group_order: Vec<String>,
    pub nodes: BTreeMap<String, RuntimeNodeSnapshotV2>,
    pub connections: Vec<ConnectionSnapshotV2>,
    pub events: Vec<RuntimeEvent>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractErrorV2 {
    pub category: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceInputV2 {
    pub target: String,
    pub domain: Option<String>,
    pub ip: Option<String>,
    pub port: Option<u16>,
    pub network: String,
    pub process: Option<String>,
    pub connection_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceDnsStepV2 {
    pub status: String,
    pub recovered_domain: Option<String>,
    pub mapped_fake_ip: Option<String>,
    pub resolved_ip: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceRuleStepV2 {
    pub status: String,
    pub rule_index: Option<usize>,
    pub kind: Option<String>,
    pub target: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceGroupHopV2 {
    pub group: String,
    pub kind: String,
    pub selected: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceOutboundHopV2 {
    pub node: String,
    pub protocol: String,
    pub healthy: Option<bool>,
    pub rtt_ms: Option<u64>,
    pub ewma_rtt_ms: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTraceV2 {
    pub schema_version: u32,
    pub origin: String,
    pub status: String,
    pub profile_id: Option<String>,
    pub input: Option<TraceInputV2>,
    pub mode: Option<String>,
    pub dns_step: Option<TraceDnsStepV2>,
    pub rule_step: Option<TraceRuleStepV2>,
    pub group_hops: Vec<TraceGroupHopV2>,
    pub outbound_chain: Vec<TraceOutboundHopV2>,
    pub final_action: Option<String>,
    pub error: Option<ContractErrorV2>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDiffEntryV2 {
    pub name: String,
    pub protocol: String,
    pub dialer_proxy: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeDiffChangedV2 {
    pub name: String,
    pub old_protocol: String,
    pub new_protocol: String,
    pub endpoint_changed: bool,
    pub dialer_proxy_changed: bool,
    pub settings_changed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodesDiffSummaryV2 {
    pub added: Vec<NodeDiffEntryV2>,
    pub removed: Vec<NodeDiffEntryV2>,
    pub changed: Vec<NodeDiffChangedV2>,
    pub unchanged_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDiffEntryV2 {
    pub name: String,
    pub kind: String,
    pub default_member: Option<String>,
    pub members: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDiffChangedV2 {
    pub name: String,
    pub old_kind: String,
    pub new_kind: String,
    pub old_default: Option<String>,
    pub new_default: Option<String>,
    pub added_members: Vec<String>,
    pub removed_members: Vec<String>,
    pub order_changed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupsDiffSummaryV2 {
    pub added: Vec<GroupDiffEntryV2>,
    pub removed: Vec<GroupDiffEntryV2>,
    pub changed: Vec<GroupDiffChangedV2>,
    pub unchanged_count: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RulesDiffSummaryV2 {
    pub old_count: usize,
    pub new_count: usize,
    pub equal: bool,
    pub order_changed: bool,
    pub added_lines: Vec<String>,
    pub removed_lines: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetRouteChangeV2 {
    pub target: String,
    pub old_rule_status: String,
    pub new_rule_status: String,
    pub old_rule_target: Option<String>,
    pub new_rule_target: Option<String>,
    pub old_outbound_chain: Vec<String>,
    pub new_outbound_chain: Vec<String>,
    pub old_final_action: Option<String>,
    pub new_final_action: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileDiffV2 {
    pub schema_version: u32,
    pub origin: String,
    pub status: String,
    pub old_profile_id: Option<String>,
    pub new_profile_id: Option<String>,
    pub old_mode: Option<String>,
    pub new_mode: Option<String>,
    pub mode_changed: bool,
    pub nodes: Option<NodesDiffSummaryV2>,
    pub groups: Option<GroupsDiffSummaryV2>,
    pub rules: Option<RulesDiffSummaryV2>,
    pub evaluated_targets: usize,
    pub target_changes: Vec<TargetRouteChangeV2>,
    pub error: Option<ContractErrorV2>,
}

pub fn routing_mode_slug(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::Rule => "rule",
        RoutingMode::Global => "global",
        RoutingMode::Direct => "direct",
    }
}

pub fn group_kind_slug(kind: GroupKind) -> &'static str {
    match kind {
        GroupKind::Select => "select",
        GroupKind::UrlTest => "url-test",
        GroupKind::Fallback => "fallback",
        GroupKind::LoadBalance => "load-balance",
        GroupKind::SmartEwma => "smart-ewma",
    }
}

pub fn protocol_slug(kind: ProtocolKind) -> &'static str {
    match kind {
        ProtocolKind::Direct => "direct",
        ProtocolKind::Reject => "reject",
        ProtocolKind::RejectDrop => "reject-drop",
        ProtocolKind::Http => "http",
        ProtocolKind::Socks4 => "socks4",
        ProtocolKind::Socks4a => "socks4a",
        ProtocolKind::Socks5 => "socks5",
        ProtocolKind::Shadowsocks => "ss",
        ProtocolKind::ShadowsocksR => "ssr",
        ProtocolKind::Snell => "snell",
        ProtocolKind::Vmess => "vmess",
        ProtocolKind::Vless => "vless",
        ProtocolKind::Trojan => "trojan",
        ProtocolKind::Hysteria => "hysteria",
        ProtocolKind::Hysteria2 => "hysteria2",
        ProtocolKind::Tuic => "tuic",
        ProtocolKind::AnyTls => "anytls",
        ProtocolKind::ShadowTls => "shadowtls",
        ProtocolKind::NaiveProxy => "naive",
        ProtocolKind::Mieru => "mieru",
        ProtocolKind::Juicity => "juicity",
        ProtocolKind::Masque => "masque",
        ProtocolKind::Ssh => "ssh",
        ProtocolKind::WireGuard => "wireguard",
        ProtocolKind::AmneziaWg => "amnezia-wg",
        ProtocolKind::Tailscale => "tailscale",
    }
}

pub fn rule_type_slug(kind: RuleType) -> String {
    serde_json::to_value(kind)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{kind:?}"))
}

fn is_builtin_node_name(name: &str) -> bool {
    matches!(name, "DIRECT" | "REJECT" | "REJECT-DROP")
}

fn parse_ir_bounded(
    format: &str,
    bytes: &[u8],
) -> Result<(String, IrProfile), (Option<String>, &'static str)> {
    if bytes.is_empty() {
        return Err((None, "empty_profile"));
    }
    if bytes.len() > MAX_PROFILE_BYTES {
        return Err((None, "input_too_large"));
    }
    let profile_id = hex::encode(digest(&SHA256, bytes).as_ref());
    let Ok(input) = std::str::from_utf8(bytes) else {
        return Err((Some(profile_id), "invalid_encoding"));
    };
    let parsed = match format {
        "clash" => import_clash_yaml(input).ok(),
        "singbox" => import_singbox_json(input).ok(),
        "surge" => import_surge_conf(input).ok(),
        _ => return Err((Some(profile_id), "unsupported_format")),
    };
    match parsed {
        Some(profile) => Ok((profile_id, profile)),
        None => Err((Some(profile_id), "invalid_profile")),
    }
}

fn validate_trace_query(query: &Query<'_>) -> bool {
    if query.domain.is_none() && query.destination.is_none() {
        return false;
    }
    if let Some(name) = query.domain {
        if name.is_empty()
            || name.len() > 255
            || name.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return false;
        }
    }
    if let Some(net) = query.network {
        if !matches!(net, "tcp" | "udp") {
            return false;
        }
    }
    true
}

fn group_default_member(group: &OutboundGroup) -> Option<&str> {
    if group.proxies.is_empty() {
        return None;
    }
    match group.kind {
        GroupKind::Select => match &group.selected {
            Some(chosen) if group.proxies.iter().any(|m| m == chosen) => Some(chosen.as_str()),
            Some(_) => None,
            None => Some(group.proxies[0].as_str()),
        },
        GroupKind::Fallback
        | GroupKind::UrlTest
        | GroupKind::LoadBalance
        | GroupKind::SmartEwma => Some(group.proxies[0].as_str()),
    }
}

fn synthesized_global_default(profile: &IrProfile) -> &str {
    if let Some(first_group) = profile.groups.first() {
        return first_group.name.as_str();
    }
    for node in &profile.nodes {
        if !is_builtin_node_name(&node.name) {
            return node.name.as_str();
        }
    }
    "DIRECT"
}

fn resolve_ir_leaf<'a>(
    profile: &'a IrProfile,
    start_target: &'a str,
    mut group_hops: Option<&mut Vec<TraceGroupHopV2>>,
) -> Result<&'a str, &'static str> {
    let mut current = start_target;
    let mut visited = HashSet::new();
    loop {
        if visited.len() > MAX_GROUP_HOPS {
            return Err("invalid_profile");
        }
        if let Some(group) = profile.find_group(current) {
            if !visited.insert(current) {
                return Err("invalid_profile");
            }
            let Some(chosen) = group_default_member(group) else {
                return Err("invalid_profile");
            };
            if let Some(hops) = group_hops.as_deref_mut() {
                hops.push(TraceGroupHopV2 {
                    group: group.name.clone(),
                    kind: group_kind_slug(group.kind).to_string(),
                    selected: chosen.to_string(),
                });
            }
            current = chosen;
            continue;
        }
        if current == "GLOBAL" && profile.find_node("GLOBAL").is_none() {
            if !visited.insert("GLOBAL") {
                return Err("invalid_profile");
            }
            let chosen = synthesized_global_default(profile);
            if let Some(hops) = group_hops.as_deref_mut() {
                hops.push(TraceGroupHopV2 {
                    group: "GLOBAL".to_string(),
                    kind: "select".to_string(),
                    selected: chosen.to_string(),
                });
            }
            current = chosen;
            continue;
        }
        return Ok(current);
    }
}

fn resolve_ir_target_chain(
    profile: &IrProfile,
    start_target: &str,
) -> Result<(Vec<TraceGroupHopV2>, Vec<TraceOutboundHopV2>, String), &'static str> {
    let mut group_hops = Vec::new();
    let leaf = resolve_ir_leaf(profile, start_target, Some(&mut group_hops))?;
    if let Some(node) = profile.find_node(leaf) {
        match &node.settings {
            OutboundSettings::Direct => return Ok((group_hops, Vec::new(), "direct".to_string())),
            OutboundSettings::Reject {
                drop_silently: false,
            } => return Ok((group_hops, Vec::new(), "reject".to_string())),
            OutboundSettings::Reject {
                drop_silently: true,
            } => return Ok((group_hops, Vec::new(), "reject_drop".to_string())),
            _ => {}
        }

        let mut rev_chain = Vec::new();
        let mut seen_nodes = HashSet::new();
        let mut cur_node = node;
        loop {
            if !seen_nodes.insert(cur_node.name.as_str()) || seen_nodes.len() > MAX_DIALER_HOPS {
                return Err("invalid_profile");
            }
            rev_chain.push(TraceOutboundHopV2 {
                node: cur_node.name.clone(),
                protocol: protocol_slug(cur_node.kind()).to_string(),
                healthy: None,
                rtt_ms: None,
                ewma_rtt_ms: None,
            });
            let Some(via) = cur_node.dialer_proxy.as_deref() else {
                break;
            };
            let detour_leaf = resolve_ir_leaf(profile, via, None)?;
            let Some(detour_node) = profile.find_node(detour_leaf) else {
                return Err("invalid_profile");
            };
            if matches!(
                detour_node.settings,
                OutboundSettings::Direct | OutboundSettings::Reject { .. }
            ) {
                return Err("invalid_profile");
            }
            cur_node = detour_node;
        }
        rev_chain.reverse();
        return Ok((group_hops, rev_chain, "proxy".to_string()));
    }

    match leaf {
        "DIRECT" => Ok((group_hops, Vec::new(), "direct".to_string())),
        "REJECT" => Ok((group_hops, Vec::new(), "reject".to_string())),
        "REJECT-DROP" => Ok((group_hops, Vec::new(), "reject_drop".to_string())),
        _ => Err("invalid_profile"),
    }
}

fn failed_trace(origin: &str, profile_id: Option<String>, category: &str) -> RouteTraceV2 {
    RouteTraceV2 {
        schema_version: RUNTIME_CONTRACT_SCHEMA_VERSION,
        origin: origin.to_string(),
        status: "error".to_string(),
        profile_id,
        input: None,
        mode: None,
        dns_step: None,
        rule_step: None,
        group_hops: Vec::new(),
        outbound_chain: Vec::new(),
        final_action: None,
        error: Some(ContractErrorV2 {
            category: category.to_string(),
        }),
    }
}

pub fn trace_offline(format: &str, bytes: &[u8], query: &Query<'_>) -> Value {
    trace_offline_with_assets(format, bytes, query, None, None, None)
}

pub fn trace_offline_with_assets(
    format: &str,
    bytes: &[u8],
    query: &Query<'_>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
) -> Value {
    let trace = trace_offline_typed(format, bytes, query, rule_set_dir, geoip_path, geosite_path);
    serde_json::to_value(trace).unwrap_or_else(|_| {
        json!({
            "schema_version": RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "offline_profile",
            "status": "error",
            "error": { "category": "serialization_failed" }
        })
    })
}

fn trace_offline_typed(
    format: &str,
    bytes: &[u8],
    query: &Query<'_>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
) -> RouteTraceV2 {
    let (profile_id, profile) = match parse_ir_bounded(format, bytes) {
        Ok(pair) => pair,
        Err((pid, category)) => return failed_trace("offline_profile", pid, category),
    };
    if !validate_trace_query(query) {
        return failed_trace("offline_profile", Some(profile_id), "invalid_query");
    }
    let trace_res = evaluate_profile_trace(
        &profile,
        Some(profile_id.clone()),
        query,
        rule_set_dir,
        geoip_path,
        geosite_path,
    );
    match trace_res {
        Ok(t) => t,
        Err(category) => failed_trace("offline_profile", Some(profile_id), category),
    }
}

fn evaluate_profile_trace(
    profile: &IrProfile,
    profile_id: Option<String>,
    query: &Query<'_>,
    rule_set_dir: Option<&Path>,
    geoip_path: Option<&Path>,
    geosite_path: Option<&Path>,
) -> Result<RouteTraceV2, &'static str> {
    let target_label = query
        .domain
        .map(str::to_owned)
        .or_else(|| query.destination.map(|ip| ip.to_string()))
        .unwrap_or_default();
    let input = TraceInputV2 {
        target: target_label,
        domain: query.domain.map(str::to_owned),
        ip: query.destination.map(|ip| ip.to_string()),
        port: query.dst_port,
        network: query.network.unwrap_or("tcp").to_string(),
        process: query.process_name.or(query.process_path).map(str::to_owned),
        connection_id: None,
    };
    let dns_step = TraceDnsStepV2 {
        status: "estimated".to_string(),
        recovered_domain: None,
        mapped_fake_ip: None,
        resolved_ip: query.destination.map(|ip| ip.to_string()),
    };

    let (rule_step, group_hops, outbound_chain, final_action) = match profile.mode {
        RoutingMode::Direct => (
            TraceRuleStepV2 {
                status: "bypassed_by_mode".to_string(),
                rule_index: None,
                kind: None,
                target: Some("DIRECT".to_string()),
            },
            Vec::new(),
            Vec::new(),
            Some("direct".to_string()),
        ),
        RoutingMode::Global => {
            let (ghops, ochain, action) = resolve_ir_target_chain(profile, "GLOBAL")?;
            (
                TraceRuleStepV2 {
                    status: "bypassed_by_mode".to_string(),
                    rule_index: None,
                    kind: None,
                    target: Some("GLOBAL".to_string()),
                },
                ghops,
                ochain,
                Some(action),
            )
        }
        RoutingMode::Rule => {
            let catalog =
                RuleCatalog::from_profile(profile, rule_set_dir, geoip_path, geosite_path)
                    .map_err(|_| "invalid_profile")?;
            let table =
                RuleTable::compile_profile(profile, &catalog).map_err(|_| "invalid_profile")?;
            match table.evaluate(query) {
                Decision::Matched {
                    index,
                    kind,
                    target,
                } => {
                    let (ghops, ochain, action) = resolve_ir_target_chain(profile, target)?;
                    (
                        TraceRuleStepV2 {
                            status: "matched".to_string(),
                            rule_index: Some(index),
                            kind: Some(rule_type_slug(kind)),
                            target: Some(target.to_string()),
                        },
                        ghops,
                        ochain,
                        Some(action),
                    )
                }
                Decision::NeedsAddress { index } => (
                    TraceRuleStepV2 {
                        status: "needs_address".to_string(),
                        rule_index: Some(index),
                        kind: None,
                        target: None,
                    },
                    Vec::new(),
                    Vec::new(),
                    None,
                ),
                Decision::NoMatch => (
                    TraceRuleStepV2 {
                        status: "no_match".to_string(),
                        rule_index: None,
                        kind: None,
                        target: None,
                    },
                    Vec::new(),
                    Vec::new(),
                    None,
                ),
            }
        }
    };

    Ok(RouteTraceV2 {
        schema_version: RUNTIME_CONTRACT_SCHEMA_VERSION,
        origin: "offline_profile".to_string(),
        status: "ok".to_string(),
        profile_id,
        input: Some(input),
        mode: Some(routing_mode_slug(profile.mode).to_string()),
        dns_step: Some(dns_step),
        rule_step: Some(rule_step),
        group_hops,
        outbound_chain,
        final_action,
        error: None,
    })
}

fn failed_diff(old_id: Option<String>, new_id: Option<String>, category: &str) -> ProfileDiffV2 {
    ProfileDiffV2 {
        schema_version: RUNTIME_CONTRACT_SCHEMA_VERSION,
        origin: "offline_profile".to_string(),
        status: "error".to_string(),
        old_profile_id: old_id,
        new_profile_id: new_id,
        old_mode: None,
        new_mode: None,
        mode_changed: false,
        nodes: None,
        groups: None,
        rules: None,
        evaluated_targets: 0,
        target_changes: Vec::new(),
        error: Some(ContractErrorV2 {
            category: category.to_string(),
        }),
    }
}

pub fn diff_profiles(
    old_format: &str,
    old_bytes: &[u8],
    new_format: &str,
    new_bytes: &[u8],
    sample_targets: &[String],
) -> Value {
    let report = diff_profiles_typed(old_format, old_bytes, new_format, new_bytes, sample_targets);
    serde_json::to_value(report).unwrap_or_else(|_| {
        json!({
            "schema_version": RUNTIME_CONTRACT_SCHEMA_VERSION,
            "origin": "offline_profile",
            "status": "error",
            "error": { "category": "serialization_failed" }
        })
    })
}

fn diff_profiles_typed(
    old_format: &str,
    old_bytes: &[u8],
    new_format: &str,
    new_bytes: &[u8],
    sample_targets: &[String],
) -> ProfileDiffV2 {
    let (old_id, old_ir) = match parse_ir_bounded(old_format, old_bytes) {
        Ok(pair) => pair,
        Err((oid, cat)) => return failed_diff(oid, None, cat),
    };
    let (new_id, new_ir) = match parse_ir_bounded(new_format, new_bytes) {
        Ok(pair) => pair,
        Err((nid, cat)) => return failed_diff(Some(old_id), nid, cat),
    };

    // 1. Compare nodes (excluding built-ins; redacted so zero secrets appear in output).
    let old_nodes: BTreeMap<&str, &cn_ir::model::OutboundNode> = old_ir
        .nodes
        .iter()
        .filter(|n| !is_builtin_node_name(&n.name))
        .map(|n| (n.name.as_str(), n))
        .collect();
    let new_nodes: BTreeMap<&str, &cn_ir::model::OutboundNode> = new_ir
        .nodes
        .iter()
        .filter(|n| !is_builtin_node_name(&n.name))
        .map(|n| (n.name.as_str(), n))
        .collect();

    let mut nodes_added = Vec::new();
    let mut nodes_removed = Vec::new();
    let mut nodes_changed = Vec::new();
    let mut nodes_unchanged = 0usize;

    for (&name, &node) in &new_nodes {
        if !old_nodes.contains_key(name) {
            nodes_added.push(NodeDiffEntryV2 {
                name: name.to_string(),
                protocol: protocol_slug(node.kind()).to_string(),
                dialer_proxy: node.dialer_proxy.clone(),
            });
        }
    }
    for (&name, &old_node) in &old_nodes {
        match new_nodes.get(name) {
            None => nodes_removed.push(NodeDiffEntryV2 {
                name: name.to_string(),
                protocol: protocol_slug(old_node.kind()).to_string(),
                dialer_proxy: old_node.dialer_proxy.clone(),
            }),
            Some(&new_node) => {
                if old_node == new_node {
                    nodes_unchanged += 1;
                } else {
                    let endpoint_changed =
                        old_node.server != new_node.server || old_node.port != new_node.port;
                    let dialer_proxy_changed = old_node.dialer_proxy != new_node.dialer_proxy;
                    let settings_changed = old_node.settings != new_node.settings
                        || old_node.tls != new_node.tls
                        || old_node.udp != new_node.udp;
                    nodes_changed.push(NodeDiffChangedV2 {
                        name: name.to_string(),
                        old_protocol: protocol_slug(old_node.kind()).to_string(),
                        new_protocol: protocol_slug(new_node.kind()).to_string(),
                        endpoint_changed,
                        dialer_proxy_changed,
                        settings_changed,
                    });
                }
            }
        }
    }

    // 2. Compare policy groups.
    let old_groups: BTreeMap<&str, &OutboundGroup> =
        old_ir.groups.iter().map(|g| (g.name.as_str(), g)).collect();
    let new_groups: BTreeMap<&str, &OutboundGroup> =
        new_ir.groups.iter().map(|g| (g.name.as_str(), g)).collect();

    let mut groups_added = Vec::new();
    let mut groups_removed = Vec::new();
    let mut groups_changed = Vec::new();
    let mut groups_unchanged = 0usize;

    for (&name, &grp) in &new_groups {
        if !old_groups.contains_key(name) {
            groups_added.push(GroupDiffEntryV2 {
                name: name.to_string(),
                kind: group_kind_slug(grp.kind).to_string(),
                default_member: group_default_member(grp).map(str::to_owned),
                members: grp.proxies.clone(),
            });
        }
    }
    for (&name, &old_g) in &old_groups {
        match new_groups.get(name) {
            None => groups_removed.push(GroupDiffEntryV2 {
                name: name.to_string(),
                kind: group_kind_slug(old_g.kind).to_string(),
                default_member: group_default_member(old_g).map(str::to_owned),
                members: old_g.proxies.clone(),
            }),
            Some(&new_g) => {
                let old_def = group_default_member(old_g).map(str::to_owned);
                let new_def = group_default_member(new_g).map(str::to_owned);
                let old_set: HashSet<&str> = old_g.proxies.iter().map(String::as_str).collect();
                let new_set: HashSet<&str> = new_g.proxies.iter().map(String::as_str).collect();
                let added_members: Vec<String> = new_g
                    .proxies
                    .iter()
                    .filter(|m| !old_set.contains(m.as_str()))
                    .cloned()
                    .collect();
                let removed_members: Vec<String> = old_g
                    .proxies
                    .iter()
                    .filter(|m| !new_set.contains(m.as_str()))
                    .cloned()
                    .collect();
                let order_changed = old_g.proxies != new_g.proxies
                    && added_members.is_empty()
                    && removed_members.is_empty();
                if old_g.kind == new_g.kind
                    && old_def == new_def
                    && added_members.is_empty()
                    && removed_members.is_empty()
                    && !order_changed
                {
                    groups_unchanged += 1;
                } else {
                    groups_changed.push(GroupDiffChangedV2 {
                        name: name.to_string(),
                        old_kind: group_kind_slug(old_g.kind).to_string(),
                        new_kind: group_kind_slug(new_g.kind).to_string(),
                        old_default: old_def,
                        new_default: new_def,
                        added_members,
                        removed_members,
                        order_changed,
                    });
                }
            }
        }
    }

    // 3. Compare rules.
    let old_rule_lines: Vec<String> = old_ir.rules.iter().map(|r| r.to_clash_line()).collect();
    let new_rule_lines: Vec<String> = new_ir.rules.iter().map(|r| r.to_clash_line()).collect();
    let rules_equal = old_rule_lines == new_rule_lines;
    let old_rule_set: HashSet<&str> = old_rule_lines.iter().map(String::as_str).collect();
    let new_rule_set: HashSet<&str> = new_rule_lines.iter().map(String::as_str).collect();
    let added_lines: Vec<String> = new_rule_lines
        .iter()
        .filter(|l| !old_rule_set.contains(l.as_str()))
        .take(MAX_DIFF_RULE_LINES)
        .cloned()
        .collect();
    let removed_lines: Vec<String> = old_rule_lines
        .iter()
        .filter(|l| !new_rule_set.contains(l.as_str()))
        .take(MAX_DIFF_RULE_LINES)
        .cloned()
        .collect();
    let common_old: Vec<&str> = old_rule_lines
        .iter()
        .map(String::as_str)
        .filter(|l| new_rule_set.contains(l))
        .collect();
    let common_new: Vec<&str> = new_rule_lines
        .iter()
        .map(String::as_str)
        .filter(|l| old_rule_set.contains(l))
        .collect();
    let rules_order_changed = !rules_equal && common_old != common_new;

    // 4. Evaluate sample_targets against both profiles and surface any decision/chain change.
    let mut evaluated_targets = 0usize;
    let mut target_changes = Vec::new();
    for raw_target in sample_targets {
        let trimmed = raw_target.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed_ip = trimmed.parse::<IpAddr>().ok();
        let q = Query {
            domain: parsed_ip.is_none().then_some(trimmed),
            destination: parsed_ip,
            network: Some("tcp"),
            ..Query::default()
        };
        if !validate_trace_query(&q) {
            return failed_diff(Some(old_id), Some(new_id), "invalid_query");
        }
        let old_trace = match evaluate_profile_trace(&old_ir, None, &q, None, None, None) {
            Ok(t) => t,
            Err(cat) => return failed_diff(Some(old_id), Some(new_id), cat),
        };
        let new_trace = match evaluate_profile_trace(&new_ir, None, &q, None, None, None) {
            Ok(t) => t,
            Err(cat) => return failed_diff(Some(old_id), Some(new_id), cat),
        };
        evaluated_targets += 1;

        let old_rs = old_trace
            .rule_step
            .as_ref()
            .map(|r| r.status.clone())
            .unwrap_or_default();
        let new_rs = new_trace
            .rule_step
            .as_ref()
            .map(|r| r.status.clone())
            .unwrap_or_default();
        let old_rt = old_trace.rule_step.as_ref().and_then(|r| r.target.clone());
        let new_rt = new_trace.rule_step.as_ref().and_then(|r| r.target.clone());
        let old_chain: Vec<String> = old_trace
            .outbound_chain
            .iter()
            .map(|h| h.node.clone())
            .collect();
        let new_chain: Vec<String> = new_trace
            .outbound_chain
            .iter()
            .map(|h| h.node.clone())
            .collect();

        if old_rs != new_rs
            || old_rt != new_rt
            || old_chain != new_chain
            || old_trace.final_action != new_trace.final_action
        {
            target_changes.push(TargetRouteChangeV2 {
                target: trimmed.to_string(),
                old_rule_status: old_rs,
                new_rule_status: new_rs,
                old_rule_target: old_rt,
                new_rule_target: new_rt,
                old_outbound_chain: old_chain,
                new_outbound_chain: new_chain,
                old_final_action: old_trace.final_action,
                new_final_action: new_trace.final_action,
            });
        }
    }

    ProfileDiffV2 {
        schema_version: RUNTIME_CONTRACT_SCHEMA_VERSION,
        origin: "offline_profile".to_string(),
        status: "ok".to_string(),
        old_profile_id: Some(old_id),
        new_profile_id: Some(new_id),
        old_mode: Some(routing_mode_slug(old_ir.mode).to_string()),
        new_mode: Some(routing_mode_slug(new_ir.mode).to_string()),
        mode_changed: old_ir.mode != new_ir.mode,
        nodes: Some(NodesDiffSummaryV2 {
            added: nodes_added,
            removed: nodes_removed,
            changed: nodes_changed,
            unchanged_count: nodes_unchanged,
        }),
        groups: Some(GroupsDiffSummaryV2 {
            added: groups_added,
            removed: groups_removed,
            changed: groups_changed,
            unchanged_count: groups_unchanged,
        }),
        rules: Some(RulesDiffSummaryV2 {
            old_count: old_rule_lines.len(),
            new_count: new_rule_lines.len(),
            equal: rules_equal,
            order_changed: rules_order_changed,
            added_lines,
            removed_lines,
        }),
        evaluated_targets,
        target_changes,
        error: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_trace_follows_groups_dialer_proxy_chains_and_global_direct_modes_without_leaking_secrets(
    ) {
        let yaml = b"\
proxies:
  - name: entry-socks
    type: socks5
    server: 127.0.0.1
    port: 1080
    username: op-user
    password: super-secret-password-999
  - name: exit-vless
    type: vless
    server: edge.example.com
    port: 443
    uuid: a1b2c3d4-e5f6-47a8-9b0c-112233445566
    tls: true
    dialer-proxy: entry-socks
proxy-groups:
  - name: Outer
    type: select
    proxies: [Inner, DIRECT]
  - name: Inner
    type: url-test
    proxies: [exit-vless]
rules:
  - DOMAIN-SUFFIX,chained.test,Outer
  - IP-CIDR,10.0.0.0/8,DIRECT
  - DOMAIN,drop.test,REJECT-DROP
  - MATCH,REJECT
";

        let q_chain = Query {
            domain: Some("api.chained.test"),
            dst_port: Some(443),
            network: Some("tcp"),
            ..Query::default()
        };
        let trace = trace_offline("clash", yaml, &q_chain);
        assert_eq!(trace["schema_version"], 2);
        assert_eq!(trace["origin"], "offline_profile");
        assert_eq!(trace["status"], "ok");
        assert_eq!(trace["mode"], "rule");
        assert_eq!(trace["dns_step"]["status"], "estimated");
        assert_eq!(
            trace["rule_step"],
            json!({
                "status": "matched",
                "rule_index": 0,
                "kind": "DOMAIN-SUFFIX",
                "target": "Outer"
            })
        );
        assert_eq!(
            trace["group_hops"],
            json!([
                { "group": "Outer", "kind": "select", "selected": "Inner" },
                { "group": "Inner", "kind": "url-test", "selected": "exit-vless" }
            ])
        );
        assert_eq!(
            trace["outbound_chain"],
            json!([
                { "node": "entry-socks", "protocol": "socks5", "healthy": null, "rtt_ms": null, "ewma_rtt_ms": null },
                { "node": "exit-vless", "protocol": "vless", "healthy": null, "rtt_ms": null, "ewma_rtt_ms": null }
            ])
        );
        assert_eq!(trace["final_action"], "proxy");

        let serialized = trace.to_string();
        assert!(!serialized.contains("super-secret-password-999"));
        assert!(!serialized.contains("a1b2c3d4-e5f6-47a8-9b0c-112233445566"));
        assert!(!serialized.contains("op-user"));

        // Needs-address case when domain reaches resolving IP-CIDR rule.
        let q_needs_ip = Query {
            domain: Some("unresolved.example"),
            ..Query::default()
        };
        let needs_trace = trace_offline("clash", yaml, &q_needs_ip);
        assert_eq!(needs_trace["status"], "ok");
        assert_eq!(needs_trace["rule_step"]["status"], "needs_address");
        assert_eq!(needs_trace["rule_step"]["rule_index"], 1);
        assert!(needs_trace["final_action"].is_null());

        // REJECT-DROP case.
        let q_drop = Query {
            domain: Some("drop.test"),
            destination: Some("198.51.100.7".parse().unwrap()),
            ..Query::default()
        };
        let drop_trace = trace_offline("clash", yaml, &q_drop);
        assert_eq!(drop_trace["final_action"], "reject_drop");

        // Global and Direct modes bypass rule table cleanly.
        let global_yaml = b"\
mode: global
proxies:
  - { name: edge-ss, type: ss, server: 127.0.0.1, port: 8388, cipher: aes-128-gcm, password: hidden-ss-password }
proxy-groups:
  - { name: Main, type: select, proxies: [edge-ss] }
rules: ['MATCH,REJECT']
";
        let global_trace = trace_offline("clash", global_yaml, &q_drop);
        assert_eq!(global_trace["status"], "ok");
        assert_eq!(global_trace["mode"], "global");
        assert_eq!(global_trace["rule_step"]["status"], "bypassed_by_mode");
        assert_eq!(global_trace["rule_step"]["target"], "GLOBAL");
        assert_eq!(global_trace["outbound_chain"][0]["node"], "edge-ss");
        assert_eq!(global_trace["final_action"], "proxy");
        assert!(!global_trace.to_string().contains("hidden-ss-password"));

        let direct_yaml = b"mode: direct\nrules: ['MATCH,REJECT']\n";
        let direct_trace = trace_offline("clash", direct_yaml, &q_drop);
        assert_eq!(direct_trace["status"], "ok");
        assert_eq!(direct_trace["mode"], "direct");
        assert_eq!(direct_trace["rule_step"]["status"], "bypassed_by_mode");
        assert_eq!(direct_trace["final_action"], "direct");
    }

    #[test]
    fn diff_profiles_detects_node_group_rule_and_sample_target_routing_changes() {
        let old_yaml = b"\
proxies:
  - { name: hk-1, type: socks5, server: 127.0.0.1, port: 1080, username: u, password: secret-old }
  - { name: sg-1, type: socks5, server: 127.0.0.1, port: 1081 }
proxy-groups:
  - { name: Proxy, type: select, proxies: [hk-1, sg-1] }
rules:
  - DOMAIN-SUFFIX,app.example,Proxy
  - DOMAIN,legacy.example,sg-1
  - MATCH,DIRECT
";
        let new_yaml = b"\
proxies:
  - { name: hk-1, type: socks5, server: 127.0.0.1, port: 2080, username: u, password: secret-new }
  - { name: jp-1, type: socks5, server: 127.0.0.1, port: 1082 }
proxy-groups:
  - { name: Proxy, type: select, proxies: [jp-1, hk-1] }
rules:
  - DOMAIN,legacy.example,REJECT
  - DOMAIN-SUFFIX,app.example,Proxy
  - MATCH,DIRECT
";
        let samples = vec![
            "api.app.example".to_string(),
            "legacy.example".to_string(),
            "other.example".to_string(),
        ];
        let diff = diff_profiles("clash", old_yaml, "clash", new_yaml, &samples);
        assert_eq!(diff["schema_version"], 2);
        assert_eq!(diff["status"], "ok");
        assert_eq!(diff["nodes"]["added"][0]["name"], "jp-1");
        assert_eq!(diff["nodes"]["removed"][0]["name"], "sg-1");
        assert_eq!(diff["nodes"]["changed"][0]["name"], "hk-1");
        assert_eq!(diff["nodes"]["changed"][0]["endpoint_changed"], true);
        assert_eq!(diff["groups"]["changed"][0]["name"], "Proxy");
        assert_eq!(diff["groups"]["changed"][0]["old_default"], "hk-1");
        assert_eq!(diff["groups"]["changed"][0]["new_default"], "jp-1");
        assert_eq!(diff["rules"]["equal"], false);
        assert_eq!(diff["evaluated_targets"], 3);

        let changes = diff["target_changes"].as_array().unwrap();
        assert_eq!(changes.len(), 2);
        assert_eq!(changes[0]["target"], "api.app.example");
        assert_eq!(changes[0]["old_outbound_chain"], json!(["hk-1"]));
        assert_eq!(changes[0]["new_outbound_chain"], json!(["jp-1"]));
        assert_eq!(changes[1]["target"], "legacy.example");
        assert_eq!(changes[1]["old_final_action"], "proxy");
        assert_eq!(changes[1]["new_final_action"], "reject");

        let raw = diff.to_string();
        assert!(!raw.contains("secret-old"));
        assert!(!raw.contains("secret-new"));
    }
}
