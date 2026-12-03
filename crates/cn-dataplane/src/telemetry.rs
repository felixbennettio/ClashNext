//! Lock-free session counters, per-outbound health/error telemetry, and byte-counting I/O wrapper.

use crate::Reply;
use parking_lot::RwLock;
use serde::Serialize;
use std::{
    collections::BTreeMap,
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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
    healthy: AtomicBool,
    has_rtt: AtomicBool,
    last_rtt_ms: AtomicU64,
    last_error: RwLock<Option<FailureKind>>,
}

impl NodeMetrics {
    fn new_healthy() -> Self {
        Self {
            healthy: AtomicBool::new(true),
            ..Self::default()
        }
    }

    fn snapshot(&self) -> NodeSnapshot {
        NodeSnapshot {
            active_connections: self.active_connections.load(Ordering::Relaxed),
            success_count: self.success_count.load(Ordering::Relaxed),
            failure_count: self.failure_count.load(Ordering::Relaxed),
            healthy: self.healthy.load(Ordering::Relaxed),
            last_rtt_ms: self
                .has_rtt
                .load(Ordering::Relaxed)
                .then(|| self.last_rtt_ms.load(Ordering::Relaxed)),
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

#[derive(Debug, Default)]
pub struct Telemetry {
    active_connections: AtomicUsize,
    total_connections: AtomicU64,
    rejected_connections: AtomicU64,
    bytes_uploaded: Arc<AtomicU64>,
    bytes_downloaded: Arc<AtomicU64>,
    nodes: RwLock<BTreeMap<String, Arc<NodeMetrics>>>,
}

impl Telemetry {
    pub fn new() -> Self {
        Self {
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
        self.total_connections.fetch_add(1, Ordering::Relaxed);
        self.active_connections.fetch_add(1, Ordering::Relaxed);
        SessionGuard {
            telemetry: Arc::clone(self),
            leases: Vec::new(),
        }
    }

    pub(crate) fn record_rejected(&self) {
        self.rejected_connections.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_node_success(&self, name: &str, rtt: Duration) -> NodeLease {
        let metrics = self.node(name);
        metrics.success_count.fetch_add(1, Ordering::Relaxed);
        metrics.healthy.store(true, Ordering::Relaxed);
        let ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
        metrics.last_rtt_ms.store(ms, Ordering::Relaxed);
        metrics.has_rtt.store(true, Ordering::Relaxed);
        *metrics.last_error.write() = None;
        metrics.active_connections.fetch_add(1, Ordering::Relaxed);
        NodeLease(metrics)
    }

    pub fn record_probe_rtt(&self, name: &str, rtt: Duration) {
        let metrics = self.node(name);
        metrics.healthy.store(true, Ordering::Relaxed);
        let ms = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX);
        metrics.last_rtt_ms.store(ms, Ordering::Relaxed);
        metrics.has_rtt.store(true, Ordering::Relaxed);
    }

    pub(crate) fn record_node_failure(&self, name: &str, kind: FailureKind) {
        let metrics = self.node(name);
        metrics.failure_count.fetch_add(1, Ordering::Relaxed);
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

    pub(crate) fn wrap_client_stream<S>(&self, stream: S) -> CountingStream<S> {
        CountingStream {
            inner: stream,
            read_bytes: Arc::clone(&self.bytes_uploaded),
            written_bytes: Arc::clone(&self.bytes_downloaded),
        }
    }

    pub(crate) fn add_traffic(&self, uploaded: u64, downloaded: u64) {
        if uploaded > 0 {
            self.bytes_uploaded.fetch_add(uploaded, Ordering::Relaxed);
        }
        if downloaded > 0 {
            self.bytes_downloaded.fetch_add(downloaded, Ordering::Relaxed);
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
}

pub(crate) struct NodeLease(Arc<NodeMetrics>);

impl Drop for NodeLease {
    fn drop(&mut self) {
        self.0.active_connections.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct SessionGuard {
    telemetry: Arc<Telemetry>,
    leases: Vec<NodeLease>,
}

impl SessionGuard {
    pub(crate) fn attach_leases(&mut self, leases: Vec<NodeLease>) {
        self.leases.extend(leases);
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.telemetry
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
        self.leases.clear();
    }
}

pub(crate) struct CountingStream<S> {
    inner: S,
    read_bytes: Arc<AtomicU64>,
    written_bytes: Arc<AtomicU64>,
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
                self.read_bytes.fetch_add(delta, Ordering::Relaxed);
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
            if *n > 0 {
                self.written_bytes.fetch_add(*n as u64, Ordering::Relaxed);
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
