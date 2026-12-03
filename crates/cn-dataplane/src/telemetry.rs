//! Lock-free session counters, per-outbound EWMA health/error telemetry,
//! bounded live connection table with active termination, and 60s traffic ring buffer.

use crate::Reply;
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
    last_error: RwLock<Option<FailureKind>>,
}

impl NodeMetrics {
    fn new_healthy() -> Self {
        Self {
            healthy: AtomicBool::new(true),
            ..Self::default()
        }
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
    }

    fn snapshot(&self) -> NodeSnapshot {
        let has_rtt = self.has_rtt.load(Ordering::Relaxed);
        NodeSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            success_count: self.success_count.load(Ordering::Relaxed),
            failure_count: self.failure_count.load(Ordering::Relaxed),
            healthy: self.healthy.load(Ordering::Relaxed),
            last_rtt_ms: has_rtt.then(|| self.last_rtt_ms.load(Ordering::Relaxed)),
            ewma_rtt_ms: has_rtt.then(|| self.ewma_rtt_us.load(Ordering::Relaxed) / 1000),
            last_error: *self.last_error.read(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct NodeSnapshot {
    pub active_connections: usize,
    pub success_count: u64,
    pub failure_count: u64,
    pub healthy: bool,
    pub last_rtt_ms: Option<u64>,
    pub ewma_rtt_ms: Option<u64>,
    pub last_error: Option<FailureKind>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct TelemetrySnapshot {
    pub active_connections: usize,
    pub total_connections: u64,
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
    pub chains: Vec<String>,
    pub upload: u64,
    pub download: u64,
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
            chains: meta.chains.clone(),
            upload: self.upload.load(Ordering::Relaxed),
            download: self.download.load(Ordering::Relaxed),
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
    rejected_connections: AtomicU64,
    next_conn_id: AtomicU64,
    bytes_uploaded: Arc<AtomicU64>,
    bytes_downloaded: Arc<AtomicU64>,
    nodes: RwLock<BTreeMap<String, Arc<NodeMetrics>>>,
    connections: RwLock<BTreeMap<u64, Arc<LiveConnection>>>,
    traffic_ring: Mutex<TrafficRingState>,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

impl Telemetry {
    pub fn new() -> Self {
        Self {
            next_conn_id: AtomicU64::new(1),
            bytes_uploaded: Arc::new(AtomicU64::new(0)),
            bytes_downloaded: Arc::new(AtomicU64::new(0)),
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

    pub(crate) fn record_rejected(&self) {
        self.rejected_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_node_success(&self, name: &str, rtt: Duration) -> NodeLease {
        let metrics = self.node(name);
        metrics.success_count.fetch_add(1, Ordering::Relaxed);
        metrics.observe_rtt(rtt);
        *metrics.last_error.write() = None;
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        NodeLease(metrics)
    }

    pub fn record_probe_rtt(&self, name: &str, rtt: Duration) {
        let metrics = self.node(name);
        metrics.observe_rtt(rtt);
        *metrics.last_error.write() = None;
    }

    pub(crate) fn record_node_failure(&self, name: &str, kind: FailureKind) {
        let metrics = self.node(name);
        metrics.failure_count.fetch_add(1, Ordering::Relaxed);
        metrics.consecutive_failures.fetch_add(1, Ordering::Relaxed);
        metrics.healthy.store(false, Ordering::Relaxed);
        *metrics.last_error.write() = Some(kind);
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
        let score = metrics.has_rtt.load(Ordering::Relaxed).then(|| {
            (metrics.ewma_rtt_us.load(Ordering::Relaxed) / 1000).saturating_add(penalty)
        });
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

    pub fn sample_traffic_window(&self) -> TrafficWindowSnapshot {
        let now_inst = Instant::now();
        let unix_sec = now_unix_ms() / 1000;
        let cur_up = self.bytes_uploaded.load(Ordering::Relaxed);
        let cur_down = self.bytes_downloaded.load(Ordering::Relaxed);

        let mut ring = self.traffic_ring.lock();
        let (up_bps, down_bps) = match ring.last_sample_at {
            None => {
                ring.last_sample_at = Some((now_inst, cur_up, cur_down));
                (0, 0)
            }
            Some((prev_inst, prev_up, prev_down)) => {
                let dt_ms = u64::try_from(now_inst.duration_since(prev_inst).as_millis())
                    .unwrap_or(0);
                if dt_ms == 0 {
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
        if let Some(live) = &self.live {
            let mut meta = live.meta.write();
            meta.network = network.to_owned();
            meta.source_port = source_port;
            meta.destination_ip = destination_ip.map(|ip| ip.to_string());
            meta.destination_port = destination_port;
            meta.host = host.to_owned();
            meta.rule = rule;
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
