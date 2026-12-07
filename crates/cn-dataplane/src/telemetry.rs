//! Lock-free session counters, per-outbound 4-metric health/error telemetry,
//! bounded live connection table with per-session bandwidth rates, redacted
//! runtime event timeline, and 60s traffic ring buffer.

use crate::Reply;
pub use cn_client::{
    ActionCounts, ExitObservation, RuntimeEvent, RuntimeEventKind, TraceGroupHopV2,
};
use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::watch,
};

const MAX_LIVE_CONNECTIONS: usize = 1024;
const TRAFFIC_RING_CAP: usize = 60;
const MAX_RUNTIME_EVENTS: usize = 128;
const MAX_EVENT_FIELD_CHARS: usize = 160;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    AuthenticationFailed,
    ConnectionRefused,
    PermissionDenied,
    HostUnreachable,
    TimedOut,
    ProtocolError,
    GeneralFailure,
}

impl FailureKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthenticationFailed => "authentication_failed",
            Self::ConnectionRefused => "connection_refused",
            Self::PermissionDenied => "permission_denied",
            Self::HostUnreachable => "host_unreachable",
            Self::TimedOut => "timed_out",
            Self::ProtocolError => "protocol_error",
            Self::GeneralFailure => "general_failure",
        }
    }

    pub(crate) fn from_reply(reply: Reply, auth_stage: bool) -> Self {
        if auth_stage && reply == Reply::NotAllowed {
            return Self::AuthenticationFailed;
        }
        match reply {
            Reply::ConnectionRefused => Self::ConnectionRefused,
            Reply::NotAllowed => Self::PermissionDenied,
            Reply::HostUnreachable => Self::HostUnreachable,
            Reply::CommandNotSupported | Reply::AddressTypeNotSupported => Self::ProtocolError,
            Reply::GeneralFailure | Reply::Succeeded => Self::GeneralFailure,
        }
    }
}

pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[derive(Debug, Default)]
pub(crate) struct NodeMetrics {
    active_connections: AtomicUsize,
    success_count: AtomicU64,
    failure_count: AtomicU64,
    consecutive_failures: AtomicU64,
    healthy: AtomicBool,
    has_rtt: AtomicBool,
    last_rtt_ms: AtomicU64,
    ewma_rtt_us: AtomicU64,
    has_handshake_rtt: AtomicBool,
    handshake_rtt_ms: AtomicU64,
    has_probe_rtt: AtomicBool,
    probe_rtt_ms: AtomicU64,
    has_sample_time: AtomicBool,
    last_sample_unix_ms: AtomicU64,
    last_error: RwLock<Option<FailureKind>>,
    exit_observation: RwLock<Option<ExitObservation>>,
}

impl NodeMetrics {
    fn new_healthy() -> Self {
        Self {
            healthy: AtomicBool::new(true),
            ..Self::default()
        }
    }

    fn touch_sample_time(&self) {
        self.last_sample_unix_ms
            .store(now_unix_ms(), Ordering::Relaxed);
        self.has_sample_time.store(true, Ordering::Relaxed);
    }

    fn observe_handshake_rtt(&self, rtt: Duration) {
        let ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
        self.handshake_rtt_ms.store(ms, Ordering::Relaxed);
        self.has_handshake_rtt.store(true, Ordering::Relaxed);
        self.touch_sample_time();
    }

    fn observe_probe_rtt(&self, rtt: Duration) {
        let ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
        self.probe_rtt_ms.store(ms, Ordering::Relaxed);
        self.has_probe_rtt.store(true, Ordering::Relaxed);
        self.observe_rtt(rtt);
    }

    fn observe_rtt(&self, rtt: Duration) {
        self.healthy.store(true, Ordering::Relaxed);
        self.consecutive_failures.store(0, Ordering::Relaxed);
        let sample_us = u64::try_from(rtt.as_micros()).unwrap_or(u64::MAX);
        let ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
        self.last_rtt_ms.store(ms, Ordering::Relaxed);
        if !self.has_rtt.swap(true, Ordering::Relaxed) {
            self.ewma_rtt_us.store(sample_us, Ordering::Relaxed);
        } else {
            let prev = self.ewma_rtt_us.load(Ordering::Relaxed);
            let next = prev
                .saturating_mul(7)
                .saturating_add(sample_us.saturating_mul(3))
                / 10;
            self.ewma_rtt_us.store(next, Ordering::Relaxed);
        }
        self.touch_sample_time();
    }

    fn snapshot(&self) -> NodeSnapshot {
        let has_rtt = self.has_rtt.load(Ordering::Relaxed);
        let has_hs = self.has_handshake_rtt.load(Ordering::Relaxed);
        let has_probe = self.has_probe_rtt.load(Ordering::Relaxed);
        let has_sample = self.has_sample_time.load(Ordering::Relaxed);
        NodeSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            success_count: self.success_count.load(Ordering::Relaxed),
            failure_count: self.failure_count.load(Ordering::Relaxed),
            healthy: self.healthy.load(Ordering::Relaxed),
            handshake_rtt_ms: has_hs.then(|| self.handshake_rtt_ms.load(Ordering::Relaxed)),
            probe_rtt_ms: has_probe.then(|| self.probe_rtt_ms.load(Ordering::Relaxed)),
            last_rtt_ms: has_rtt.then(|| self.last_rtt_ms.load(Ordering::Relaxed)),
            ewma_rtt_ms: has_rtt.then(|| self.ewma_rtt_us.load(Ordering::Relaxed) / 1000),
            last_error: *self.last_error.read(),
            last_sample_unix_ms: has_sample
                .then(|| self.last_sample_unix_ms.load(Ordering::Relaxed)),
            exit_observation: self.exit_observation.read().clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NodeSnapshot {
    pub active_connections: usize,
    pub success_count: u64,
    pub failure_count: u64,
    pub healthy: bool,
    pub handshake_rtt_ms: Option<u64>,
    pub probe_rtt_ms: Option<u64>,
    pub last_rtt_ms: Option<u64>,
    pub ewma_rtt_ms: Option<u64>,
    pub last_error: Option<FailureKind>,
    pub last_sample_unix_ms: Option<u64>,
    pub exit_observation: Option<ExitObservation>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TelemetrySnapshot {
    pub active_connections: usize,
    pub total_connections: u64,
    pub direct_connections: u64,
    pub proxied_connections: u64,
    pub rejected_connections: u64,
    pub bytes_uploaded: u64,
    pub bytes_downloaded: u64,
    pub selections: BTreeMap<String, String>,
    pub nodes: BTreeMap<String, NodeSnapshot>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ConnectionSnapshot {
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
    #[serde(default)]
    pub group_hops: Vec<TraceGroupHopV2>,
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
    pub upload_bps: u64,
    pub download_bps: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct TrafficSample {
    pub unix_sec: u64,
    pub up_bps: u64,
    pub down_bps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TrafficWindowSnapshot {
    pub up_bps: u64,
    pub down_bps: u64,
    pub history: Vec<TrafficSample>,
}

#[derive(Debug)]
struct ConnectionMeta {
    network: String,
    source_port: u16,
    destination_ip: Option<String>,
    destination_port: u16,
    host: String,
    rule: String,
    rule_index: Option<usize>,
    rule_kind: Option<String>,
    dns_status: Option<String>,
    group_hops: Vec<TraceGroupHopV2>,
    chains: Vec<String>,
}

impl Default for ConnectionMeta {
    fn default() -> Self {
        Self {
            network: "tcp".to_string(),
            source_port: 0,
            destination_ip: None,
            destination_port: 0,
            host: String::new(),
            rule: String::new(),
            rule_index: None,
            rule_kind: None,
            dns_status: None,
            group_hops: Vec::new(),
            chains: Vec::new(),
        }
    }
}

#[derive(Debug)]
struct LiveConnection {
    id: u64,
    started_unix_ms: u64,
    meta: RwLock<ConnectionMeta>,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    prev_upload: AtomicU64,
    prev_download: AtomicU64,
    upload_bps: AtomicU64,
    download_bps: AtomicU64,
    has_ticked: AtomicBool,
    cancel_tx: watch::Sender<bool>,
}

impl LiveConnection {
    fn snapshot(&self) -> ConnectionSnapshot {
        let meta = self.meta.read();
        ConnectionSnapshot {
            id: self.id,
            started_unix_ms: self.started_unix_ms,
            network: meta.network.clone(),
            source_port: meta.source_port,
            destination_ip: meta.destination_ip.clone(),
            destination_port: meta.destination_port,
            host: meta.host.clone(),
            rule: meta.rule.clone(),
            rule_index: meta.rule_index,
            rule_kind: meta.rule_kind.clone(),
            dns_status: meta.dns_status.clone(),
            group_hops: meta.group_hops.clone(),
            chains: meta.chains.clone(),
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
            upload_bps: self.upload_bps.load(Ordering::Relaxed),
            download_bps: self.download_bps.load(Ordering::Relaxed),
        }
    }
}

#[derive(Debug)]
struct TrafficRingState {
    last_sample_at: Option<(Instant, u64, u64)>,
    samples: VecDeque<TrafficSample>,
}

impl Default for TrafficRingState {
    fn default() -> Self {
        Self {
            last_sample_at: None,
            samples: VecDeque::with_capacity(TRAFFIC_RING_CAP),
        }
    }
}

#[derive(Debug, Default)]
pub struct Telemetry {
    active_connections: AtomicUsize,
    total_connections: AtomicU64,
    direct_connections: AtomicU64,
    proxied_connections: AtomicU64,
    rejected_connections: AtomicU64,
    next_conn_id: AtomicU64,
    next_event_seq: AtomicU64,
    bytes_uploaded: Arc<AtomicU64>,
    bytes_downloaded: Arc<AtomicU64>,
    nodes: RwLock<BTreeMap<String, Arc<NodeMetrics>>>,
    connections: RwLock<BTreeMap<u64, Arc<LiveConnection>>>,
    traffic_ring: Mutex<TrafficRingState>,
    events: Mutex<VecDeque<RuntimeEvent>>,
}

fn is_uuid_token(tok: &str) -> bool {
    let bytes = tok.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (idx, &b) in bytes.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn redact_url_userinfo(input: &str) -> String {
    let Some(scheme_sep) = input.find("://") else {
        return input.to_owned();
    };
    let rest = &input[scheme_sep + 3..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if let Some(at_pos) = authority.find('@') {
        let mut out = String::with_capacity(input.len());
        out.push_str(&input[..scheme_sep + 3]);
        out.push_str("[redacted]@");
        out.push_str(&rest[at_pos + 1..]);
        out
    } else {
        input.to_owned()
    }
}

pub(crate) fn redact_event_text(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let without_userinfo = redact_url_userinfo(&cleaned);

    let mut tokens_out: Vec<String> = Vec::new();
    let mut redact_next = false;
    for raw_tok in without_userinfo.split_whitespace() {
        if redact_next {
            tokens_out.push("[redacted]".to_string());
            redact_next = false;
            continue;
        }
        let lower = raw_tok.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "bearer"
                | "basic"
                | "password:"
                | "secret:"
                | "psk:"
                | "token:"
                | "uuid:"
                | "private-key:"
                | "private_key:"
                | "auth-key:"
                | "auth_key:"
        ) {
            tokens_out.push(raw_tok.to_string());
            redact_next = true;
            continue;
        }

        let trimmed_punct =
            raw_tok.trim_matches(|c: char| matches!(c, ',' | ';' | '"' | '\'' | '(' | ')'));
        if is_uuid_token(trimmed_punct) {
            tokens_out.push("[redacted-uuid]".to_string());
            continue;
        }

        if let Some((k, _)) = raw_tok.split_once('=') {
            let kl = k
                .trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != '_' && c != '-')
                .to_ascii_lowercase();
            if matches!(
                kl.as_str(),
                "password"
                    | "pass"
                    | "secret"
                    | "psk"
                    | "token"
                    | "bearer"
                    | "uuid"
                    | "private_key"
                    | "private-key"
                    | "preshared_key"
                    | "preshared-key"
                    | "auth_key"
                    | "auth-key"
                    | "auth_token"
                    | "auth-token"
            ) {
                tokens_out.push(format!("{k}=[redacted]"));
                continue;
            }
        }

        tokens_out.push(raw_tok.to_string());
    }

    let joined = tokens_out.join(" ");
    let mut truncated = String::new();
    for (idx, ch) in joined.chars().enumerate() {
        if idx >= MAX_EVENT_FIELD_CHARS {
            break;
        }
        truncated.push(ch);
    }
    truncated
}

impl Telemetry {
    pub fn new() -> Self {
        Self {
            next_conn_id: AtomicU64::new(1),
            next_event_seq: AtomicU64::new(1),
            bytes_uploaded: Arc::new(AtomicU64::new(0)),
            bytes_downloaded: Arc::new(AtomicU64::new(0)),
            events: Mutex::new(VecDeque::with_capacity(MAX_RUNTIME_EVENTS)),
            ..Self::default()
        }
    }

    pub(crate) fn ensure_nodes<'a>(&self, names: impl IntoIterator<Item = &'a str>) {
        let mut map = self.nodes.write();
        for name in names {
            map.entry(name.to_owned())
                .or_insert_with(|| Arc::new(NodeMetrics::new_healthy()));
        }
    }

    fn node(&self, name: &str) -> Arc<NodeMetrics> {
        if let Some(found) = self.nodes.read().get(name) {
            return Arc::clone(found);
        }
        let mut map = self.nodes.write();
        Arc::clone(
            map.entry(name.to_owned())
                .or_insert_with(|| Arc::new(NodeMetrics::new_healthy())),
        )
    }

    pub(crate) fn node_snapshot(&self, name: &str) -> Option<NodeSnapshot> {
        self.nodes.read().get(name).map(|m| m.snapshot())
    }

    pub(crate) fn enter_session(self: &Arc<Self>) -> SessionGuard {
        let id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        self.active_connections.fetch_add(1, Ordering::Relaxed);

        let conn_up = Arc::new(AtomicU64::new(0));
        let conn_down = Arc::new(AtomicU64::new(0));
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let entry = Arc::new(LiveConnection {
            id,
            started_unix_ms: now_unix_ms(),
            meta: RwLock::new(ConnectionMeta::default()),
            upload: Arc::clone(&conn_up),
            download: Arc::clone(&conn_down),
            prev_upload: AtomicU64::new(0),
            prev_download: AtomicU64::new(0),
            upload_bps: AtomicU64::new(0),
            download_bps: AtomicU64::new(0),
            has_ticked: AtomicBool::new(false),
            cancel_tx,
        });
        let tracked = {
            let mut conns = self.connections.write();
            if conns.len() < MAX_LIVE_CONNECTIONS {
                conns.insert(id, Arc::clone(&entry));
                Some(entry)
            } else {
                None
            }
        };

        SessionGuard {
            id,
            telemetry: Arc::clone(self),
            leases: Vec::new(),
            live: tracked,
            conn_up,
            conn_down,
            cancel_rx,
        }
    }

    pub fn record_direct(&self) {
        self.direct_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_proxied(&self) {
        self.proxied_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_rejected(&self) {
        self.rejected_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub fn action_counts(&self) -> ActionCounts {
        ActionCounts {
            direct_connections: self.direct_connections.load(Ordering::Relaxed),
            proxied_connections: self.proxied_connections.load(Ordering::Relaxed),
            rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
        }
    }

    pub fn record_event(&self, kind: RuntimeEventKind, subject: &str, detail: &str) {
        let seq = self.next_event_seq.fetch_add(1, Ordering::Relaxed);
        let event = RuntimeEvent {
            seq,
            unix_ms: now_unix_ms(),
            kind,
            subject: redact_event_text(subject),
            detail: redact_event_text(detail),
        };
        let mut ring = self.events.lock();
        if ring.len() >= MAX_RUNTIME_EVENTS {
            ring.pop_front();
        }
        ring.push_back(event);
    }

    pub fn events_snapshot(&self) -> Vec<RuntimeEvent> {
        self.events.lock().iter().cloned().collect()
    }

    pub(crate) fn record_node_success(&self, name: &str, rtt: Duration) -> NodeLease {
        let metrics = self.node(name);
        metrics.success_count.fetch_add(1, Ordering::Relaxed);
        metrics.observe_handshake_rtt(rtt);
        metrics.observe_rtt(rtt);
        *metrics.last_error.write() = None;
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        NodeLease(metrics)
    }

    pub fn record_handshake_rtt(&self, name: &str, rtt: Duration) {
        let metrics = self.node(name);
        metrics.observe_handshake_rtt(rtt);
    }

    pub fn record_probe_rtt(&self, name: &str, rtt: Duration) {
        let metrics = self.node(name);
        metrics.observe_probe_rtt(rtt);
        *metrics.last_error.write() = None;
    }

    pub fn record_exit_observation(&self, name: &str, observation: ExitObservation) {
        let metrics = self.node(name);
        *metrics.exit_observation.write() = Some(observation);
        metrics.touch_sample_time();
    }

    pub(crate) fn record_node_failure(&self, name: &str, kind: FailureKind) {
        let metrics = self.node(name);
        metrics.failure_count.fetch_add(1, Ordering::Relaxed);
        metrics.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        metrics.healthy.store(false, Ordering::Relaxed);
        *metrics.last_error.write() = Some(kind);
        metrics.touch_sample_time();
        self.record_event(RuntimeEventKind::NodeFailure, name, kind.as_str());
    }

    pub(crate) fn node_health_and_rtt(&self, name: &str) -> (bool, Option<u64>) {
        let Some(metrics) = self.nodes.read().get(name).cloned() else {
            return (true, None);
        };
        let healthy = metrics.healthy.load(Ordering::Relaxed);
        let rtt = metrics
            .has_rtt
            .load(Ordering::Relaxed)
            .then(|| metrics.last_rtt_ms.load(Ordering::Relaxed));
        (healthy, rtt)
    }

    /// Returns `(healthy, penalized_ewma_score_ms)` for `SmartEwma` routing.
    pub(crate) fn node_smart_score(&self, name: &str) -> (bool, Option<u64>) {
        let Some(metrics) = self.nodes.read().get(name).cloned() else {
            return (true, None);
        };
        let healthy = metrics.healthy.load(Ordering::Relaxed);
        let failures = metrics.consecutive_failures.load(Ordering::Relaxed);
        let active = metrics.active_connections.load(Ordering::Relaxed) as u64;
        let penalty = failures
            .saturating_mul(500)
            .saturating_add(active.saturating_mul(5));
        let score = metrics
            .has_rtt
            .load(Ordering::Relaxed)
            .then(|| (metrics.ewma_rtt_us.load(Ordering::Relaxed) / 1000).saturating_add(penalty));
        (healthy, score)
    }

    pub(crate) fn wrap_client_stream<S>(&self, stream: S) -> CountingStream<S> {
        CountingStream {
            inner: stream,
            global_up: Arc::clone(&self.bytes_uploaded),
            global_down: Arc::clone(&self.bytes_downloaded),
            session_up: None,
            session_down: None,
        }
    }

    pub(crate) fn add_traffic(&self, uploaded: u64, downloaded: u64) {
        if uploaded > 0 {
            self.bytes_uploaded.fetch_add(uploaded, Ordering::Relaxed);
        }
        if downloaded > 0 {
            self.bytes_downloaded
                .fetch_add(downloaded, Ordering::Relaxed);
        }
    }

    pub(crate) fn snapshot(&self, selections: BTreeMap<String, String>) -> TelemetrySnapshot {
        let nodes = self
            .nodes
            .read()
            .iter()
            .map(|(k, v)| (k.clone(), v.snapshot()))
            .collect();
        TelemetrySnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            total_connections: self.total_connections.load(Ordering::Relaxed),
            direct_connections: self.direct_connections.load(Ordering::Relaxed),
            proxied_connections: self.proxied_connections.load(Ordering::Relaxed),
            rejected_connections: self.rejected_connections.load(Ordering::Relaxed),
            bytes_uploaded: self.bytes_uploaded.load(Ordering::Relaxed),
            bytes_downloaded: self.bytes_downloaded.load(Ordering::Relaxed),
            selections,
            nodes,
        }
    }

    pub fn active_connections_list(&self) -> Vec<ConnectionSnapshot> {
        self.connections
            .read()
            .values()
            .map(|c| c.snapshot())
            .collect()
    }

    pub fn find_connection(&self, id: u64) -> Option<ConnectionSnapshot> {
        self.connections.read().get(&id).map(|c| c.snapshot())
    }

    pub fn close_connection(&self, id: u64) -> bool {
        let found = self.connections.read().get(&id).cloned();
        if let Some(conn) = found {
            let _ = conn.cancel_tx.send(true);
            true
        } else {
            false
        }
    }

    pub fn close_all_connections(&self) -> usize {
        let all: Vec<Arc<LiveConnection>> = self.connections.read().values().cloned().collect();
        let count = all.len();
        for conn in all {
            let _ = conn.cancel_tx.send(true);
        }
        count
    }

    /// Advances the global 60s traffic ring and updates per-connection `upload_bps` / `download_bps`
    /// using the delta over elapsed milliseconds since the previous tick (or instantaneous delta on first tick).
    pub fn tick_traffic_sample(&self) -> TrafficWindowSnapshot {
        let now_inst = Instant::now();
        let unix_sec = now_unix_ms() / 1000;
        let cur_up = self.bytes_uploaded.load(Ordering::Relaxed);
        let cur_down = self.bytes_downloaded.load(Ordering::Relaxed);

        let mut ring = self.traffic_ring.lock();
        let (up_bps, down_bps) = match ring.last_sample_at {
            None => {
                ring.last_sample_at = Some((now_inst, cur_up, cur_down));
                let conns = self.connections.read();
                for conn in conns.values() {
                    let cu = conn.upload.load(Ordering::Relaxed);
                    let cd = conn.download.load(Ordering::Relaxed);
                    let pu = conn.prev_upload.swap(cu, Ordering::Relaxed);
                    let pd = conn.prev_download.swap(cd, Ordering::Relaxed);
                    conn.has_ticked.store(true, Ordering::Relaxed);
                    conn.upload_bps
                        .store(cu.saturating_sub(pu), Ordering::Relaxed);
                    conn.download_bps
                        .store(cd.saturating_sub(pd), Ordering::Relaxed);
                }
                if ring.samples.len() >= TRAFFIC_RING_CAP {
                    ring.samples.pop_front();
                }
                ring.samples.push_back(TrafficSample {
                    unix_sec,
                    up_bps: cur_up,
                    down_bps: cur_down,
                });
                (cur_up, cur_down)
            }
            Some((prev_inst, prev_up, prev_down)) => {
                let dt_ms =
                    u64::try_from(now_inst.duration_since(prev_inst).as_millis()).unwrap_or(0);
                if dt_ms == 0 {
                    let conns = self.connections.read();
                    for conn in conns.values() {
                        if !conn.has_ticked.load(Ordering::Relaxed) {
                            let cu = conn.upload.load(Ordering::Relaxed);
                            let cd = conn.download.load(Ordering::Relaxed);
                            conn.upload_bps.store(cu, Ordering::Relaxed);
                            conn.download_bps.store(cd, Ordering::Relaxed);
                        }
                    }
                    ring.samples
                        .back()
                        .map(|s| (s.up_bps, s.down_bps))
                        .unwrap_or((0, 0))
                } else {
                    let du = cur_up.saturating_sub(prev_up);
                    let dd = cur_down.saturating_sub(prev_down);
                    let u_bps = du.saturating_mul(1000) / dt_ms;
                    let d_bps = dd.saturating_mul(1000) / dt_ms;
                    ring.last_sample_at = Some((now_inst, cur_up, cur_down));

                    let conns = self.connections.read();
                    for conn in conns.values() {
                        let cu = conn.upload.load(Ordering::Relaxed);
                        let cd = conn.download.load(Ordering::Relaxed);
                        let pu = conn.prev_upload.swap(cu, Ordering::Relaxed);
                        let pd = conn.prev_download.swap(cd, Ordering::Relaxed);
                        conn.has_ticked.store(true, Ordering::Relaxed);
                        conn.upload_bps.store(
                            cu.saturating_sub(pu).saturating_mul(1000) / dt_ms,
                            Ordering::Relaxed,
                        );
                        conn.download_bps.store(
                            cd.saturating_sub(pd).saturating_mul(1000) / dt_ms,
                            Ordering::Relaxed,
                        );
                    }

                    if ring.samples.len() >= TRAFFIC_RING_CAP {
                        ring.samples.pop_front();
                    }
                    ring.samples.push_back(TrafficSample {
                        unix_sec,
                        up_bps: u_bps,
                        down_bps: d_bps,
                    });
                    (u_bps, d_bps)
                }
            }
        };

        TrafficWindowSnapshot {
            up_bps,
            down_bps,
            history: ring.samples.iter().copied().collect(),
        }
    }

    /// Reads the current traffic window, advancing the sample when bytes changed, on first read,
    /// or after at least 1 second has elapsed so back-to-back snapshots within one second preserve rates.
    pub fn refresh_traffic_rates(&self) -> TrafficWindowSnapshot {
        let should_tick = {
            let ring = self.traffic_ring.lock();
            match ring.last_sample_at {
                None => true,
                Some((prev_inst, prev_up, prev_down)) => {
                    let cur_up = self.bytes_uploaded.load(Ordering::Relaxed);
                    let cur_down = self.bytes_downloaded.load(Ordering::Relaxed);
                    cur_up != prev_up
                        || cur_down != prev_down
                        || Instant::now().duration_since(prev_inst) >= Duration::from_secs(1)
                }
            }
        };
        if should_tick {
            return self.tick_traffic_sample();
        }
        let ring = self.traffic_ring.lock();
        let (up_bps, down_bps) = ring
            .samples
            .back()
            .map(|s| (s.up_bps, s.down_bps))
            .unwrap_or((0, 0));
        TrafficWindowSnapshot {
            up_bps,
            down_bps,
            history: ring.samples.iter().copied().collect(),
        }
    }

    pub fn sample_traffic_window(&self) -> TrafficWindowSnapshot {
        self.tick_traffic_sample()
    }

    pub fn shrink_on_memory_warning(&self) -> usize {
        let mut ring = self.traffic_ring.lock();
        let dropped = ring.samples.len();
        ring.samples.clear();
        ring.samples.shrink_to_fit();
        dropped
    }
}

pub(crate) struct NodeLease(Arc<NodeMetrics>);

impl Drop for NodeLease {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct SessionGuard {
    id: u64,
    telemetry: Arc<Telemetry>,
    leases: Vec<NodeLease>,
    live: Option<Arc<LiveConnection>>,
    conn_up: Arc<AtomicU64>,
    conn_down: Arc<AtomicU64>,
    cancel_rx: watch::Receiver<bool>,
}

impl SessionGuard {
    pub fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn attach_leases(&mut self, leases: Vec<NodeLease>) {
        self.leases.extend(leases);
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_route_metadata(
        &self,
        network: &str,
        source_port: u16,
        destination_ip: Option<IpAddr>,
        destination_port: u16,
        host: &str,
        rule: String,
        chains: Vec<String>,
    ) {
        self.set_route_metadata_v2(
            network,
            source_port,
            destination_ip,
            destination_port,
            host,
            rule,
            None,
            None,
            None,
            Vec::new(),
            chains,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn set_route_metadata_v2(
        &self,
        network: &str,
        source_port: u16,
        destination_ip: Option<IpAddr>,
        destination_port: u16,
        host: &str,
        rule: String,
        rule_index: Option<usize>,
        rule_kind: Option<String>,
        dns_status: Option<&str>,
        group_hops: Vec<TraceGroupHopV2>,
        chains: Vec<String>,
    ) {
        if let Some(live) = &self.live {
            let mut meta = live.meta.write();
            meta.network = network.to_owned();
            meta.source_port = source_port;
            meta.destination_ip = destination_ip.map(|ip| ip.to_string());
            meta.destination_port = destination_port;
            meta.host = host.to_owned();
            meta.rule = rule;
            meta.rule_index = rule_index;
            meta.rule_kind = rule_kind;
            meta.dns_status = dns_status.map(str::to_owned);
            meta.group_hops = group_hops;
            meta.chains = chains;
        }
    }

    pub(crate) fn cancel_receiver(&self) -> watch::Receiver<bool> {
        self.cancel_rx.clone()
    }

    pub(crate) fn wrap_session_stream<S>(&self, stream: S) -> CountingStream<S> {
        CountingStream {
            inner: stream,
            global_up: Arc::clone(&self.telemetry.bytes_uploaded),
            global_down: Arc::clone(&self.telemetry.bytes_downloaded),
            session_up: Some(Arc::clone(&self.conn_up)),
            session_down: Some(Arc::clone(&self.conn_down)),
        }
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if self.live.is_some() {
            self.telemetry.connections.write().remove(&self.id);
        }
        self.telemetry
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
        self.leases.clear();
    }
}

pub(crate) struct CountingStream<S> {
    inner: S,
    global_up: Arc<AtomicU64>,
    global_down: Arc<AtomicU64>,
    session_up: Option<Arc<AtomicU64>>,
    session_down: Option<Arc<AtomicU64>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let delta = buf.filled().len().saturating_sub(before) as u64;
            if delta > 0 {
                self.global_up.fetch_add(delta, Ordering::Relaxed);
                if let Some(su) = &self.session_up {
                    su.fetch_add(delta, Ordering::Relaxed);
                }
            }
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            let delta = *n as u64;
            if delta > 0 {
                self.global_down.fetch_add(delta, Ordering::Relaxed);
                if let Some(sd) = &self.session_down {
                    sd.fetch_add(delta, Ordering::Relaxed);
                }
            }
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn tracks_four_node_metrics_per_connection_rates_action_counts_and_redacted_events() {
        let telemetry = Arc::new(Telemetry::new());
        telemetry.ensure_nodes(["edge-a"]);

        // 1. Verify 4 locally measurable node metrics + sample timestamp.
        let lease = telemetry.record_node_success("edge-a", Duration::from_millis(9));
        telemetry.record_probe_rtt("edge-a", Duration::from_millis(24));
        telemetry.record_exit_observation(
            "edge-a",
            ExitObservation {
                exit_ip: "203.0.113.42".to_string(),
                country_code: Some("US".to_string()),
                asn: Some("AS13335".to_string()),
                observed_unix_ms: 1_700_000_000_000,
            },
        );
        let snap = telemetry.snapshot(BTreeMap::new());
        let node = &snap.nodes["edge-a"];
        assert_eq!(node.active_connections, 1);
        assert_eq!(node.handshake_rtt_ms, Some(9));
        assert_eq!(node.probe_rtt_ms, Some(24));
        assert!(node.ewma_rtt_ms.is_some());
        assert!(node.last_sample_unix_ms.is_some());
        assert_eq!(
            node.exit_observation.as_ref().unwrap().exit_ip,
            "203.0.113.42"
        );
        drop(lease);

        // 2. Verify per-connection upload_bps / download_bps on first tick and subsequent delta tick.
        let mut guard = telemetry.enter_session();
        guard.set_route_metadata_v2(
            "tcp",
            51000,
            Some("198.51.100.10".parse().unwrap()),
            443,
            "stream.example",
            "DOMAIN[0]".to_string(),
            Some(0),
            Some("DOMAIN".to_string()),
            Some("domain_passthrough"),
            vec![TraceGroupHopV2 {
                group: "Proxy".to_string(),
                kind: "select".to_string(),
                selected: "edge-a".to_string(),
            }],
            vec!["edge-a".to_string(), "Proxy".to_string()],
        );
        telemetry.record_proxied();
        telemetry.record_direct();
        telemetry.record_rejected();
        assert_eq!(
            telemetry.action_counts(),
            ActionCounts {
                direct_connections: 1,
                proxied_connections: 1,
                rejected_connections: 1,
            }
        );

        let (mut client_side, mut peer_side) = tokio::io::duplex(8192);
        let mut counted = guard.wrap_session_stream(&mut client_side);
        peer_side.write_all(&[b'u'; 1200]).await.unwrap();
        let mut rbuf = [0u8; 1200];
        counted.read_exact(&mut rbuf).await.unwrap();
        counted.write_all(&[b'd'; 2400]).await.unwrap();
        let mut sink = [0u8; 2400];
        peer_side.read_exact(&mut sink).await.unwrap();

        let win1 = telemetry.tick_traffic_sample();
        assert_eq!(win1.up_bps, 1200);
        assert_eq!(win1.down_bps, 2400);
        let c1 = telemetry.find_connection(guard.id()).unwrap();
        assert_eq!(c1.upload, 1200);
        assert_eq!(c1.download, 2400);
        assert_eq!(c1.upload_bps, 1200);
        assert_eq!(c1.download_bps, 2400);
        assert_eq!(c1.rule_index, Some(0));
        assert_eq!(c1.dns_status.as_deref(), Some("domain_passthrough"));

        tokio::time::sleep(Duration::from_millis(20)).await;
        peer_side.write_all(&[b'u'; 500]).await.unwrap();
        counted.read_exact(&mut rbuf[..500]).await.unwrap();
        let win2 = telemetry.tick_traffic_sample();
        assert!(win2.up_bps > 0);
        let c2 = telemetry.find_connection(guard.id()).unwrap();
        assert_eq!(c2.upload, 1700);
        assert!(c2.upload_bps > 0);
        assert_eq!(c2.download_bps, 0);
        let _ = &mut guard;

        // 3. Verify event timeline redaction and 128-entry ring bound.
        telemetry.record_event(
            RuntimeEventKind::ProfileReloaded,
            "https://alice:top-secret-pw@sub.example/cfg",
            "uuid=a1b2c3d4-e5f6-47a8-9b0c-112233445566 peer f81d4fae-7dec-11d0-a765-00a0c91e6bf6 Bearer my-bearer-tok psk=my-psk-key",
        );
        let evs = telemetry.events_snapshot();
        let serialized = serde_json::to_string(&evs).unwrap();
        assert!(!serialized.contains("top-secret-pw"));
        assert!(!serialized.contains("a1b2c3d4-e5f6-47a8-9b0c-112233445566"));
        assert!(!serialized.contains("f81d4fae-7dec-11d0-a765-00a0c91e6bf6"));
        assert!(!serialized.contains("my-bearer-tok"));
        assert!(!serialized.contains("my-psk-key"));
        assert!(serialized.contains("[redacted]"));
        assert!(serialized.contains("[redacted-uuid]"));

        for i in 0..140 {
            telemetry.record_event(
                RuntimeEventKind::ModeChanged,
                "routing_mode",
                &format!("step-{i}"),
            );
        }
        let capped = telemetry.events_snapshot();
        assert_eq!(capped.len(), MAX_RUNTIME_EVENTS);
        assert_eq!(capped.last().unwrap().detail, "step-139");
    }
}
