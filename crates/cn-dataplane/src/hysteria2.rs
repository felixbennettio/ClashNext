//! Native Hysteria 2 over authenticated QUIC with HTTP/3 authentication.

use crate::{
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{bind_udp_matching, parse_node_endpoint, BoxStream, UpstreamEndpoint},
    telemetry::FailureKind,
    Reply,
};
use blake2::{digest::consts::U32, Blake2b, Digest};
use bytes::{BufMut, Bytes};
use cn_ir::model::{OutboundNode, OutboundSettings};
use http::{header::HeaderValue, Request};
use parking_lot::Mutex;
use quinn::{
    crypto::rustls::QuicClientConfig,
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, Endpoint, EndpointConfig, Runtime, TokioRuntime, UdpPoller,
};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::{pki_types::ServerName, RootCertStore};
use std::{
    collections::HashMap,
    fmt,
    future::poll_fn,
    io::{self, IoSliceMut},
    net::{SocketAddr, UdpSocket},
    pin::Pin,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
    sync::{mpsc, Mutex as AsyncMutex},
    task::JoinHandle,
    time::timeout,
};

const AUTH_URI: &str = "https://hysteria/auth";
const AUTH_OK: u16 = 233;
const TCP_REQUEST: u64 = 0x401;
const MAX_TCP_MESSAGE: usize = 2048;
const MAX_TCP_PADDING: usize = 4096;
const MAX_UDP_PAYLOAD: usize = 65_535;
const MAX_UDP_SESSIONS: usize = 256;
// Allow a full-sized UDP message to arrive before its consumer polls recv.
const UDP_QUEUE: usize = 96;
const UDP_DATAGRAM_BUDGET: usize = 1150;
const MAX_PARTIAL_PACKETS: usize = 4;
const FRAGMENT_TTL: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const SALT_LEN: usize = 8;

#[derive(Clone)]
pub struct Hysteria2Upstream {
    endpoint: UpstreamEndpoint,
    server_name: String,
    config: quinn::ClientConfig,
    auth: HeaderValue,
    salamander: Option<Arc<[u8]>>,
    udp_enabled: bool,
    session: Arc<AsyncMutex<Option<Arc<Session>>>>,
}

impl Hysteria2Upstream {
    pub fn direct_endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.direct_socket_addr()
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn udp_enabled(&self) -> bool {
        self.udp_enabled
    }

    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{}]", node.name);
        let err = |field, reason| ConfigError::new(format!("{prefix}.{field}"), reason);
        let OutboundSettings::Hysteria2 {
            password,
            obfs_salamander,
            up_mbps,
            down_mbps,
            port_hopping,
            hop_interval_secs,
        } = &node.settings
        else {
            return Err(err("type", "expected Hysteria 2 outbound settings"));
        };
        if node.dialer_proxy.is_some() {
            return Err(err(
                "dialer-proxy",
                "Hysteria 2 cannot dial through another proxy",
            ));
        }
        let endpoint = parse_node_endpoint(node, "Hysteria 2")?;
        if up_mbps.is_some() || down_mbps.is_some() {
            return Err(err(
                "bandwidth",
                "Hysteria 2 bandwidth settings are unsupported",
            ));
        }
        if port_hopping.is_some() || *hop_interval_secs != 30 {
            return Err(err("ports", "Hysteria 2 port hopping is unsupported"));
        }
        if obfs_salamander.as_ref().is_some_and(String::is_empty) {
            return Err(err(
                "obfs-password",
                "Salamander requires a nonempty password",
            ));
        }
        if password.is_empty() {
            return Err(err(
                "password",
                "Hysteria 2 requires authentication credentials",
            ));
        }
        let mut auth = HeaderValue::from_str(password)
            .map_err(|_| err("password", "invalid Hysteria 2 authentication header"))?;
        auth.set_sensitive(true);

        let mut server_name = node.server.clone();
        if let Some(tls) = &node.tls {
            if tls.skip_cert_verify {
                return Err(err("tls.skip-cert-verify", "skip-cert-verify is forbidden"));
            }
            if !tls.enabled {
                return Err(err("tls", "Hysteria 2 requires TLS"));
            }
            if tls.reality.is_some() || tls.utls_fingerprint.is_some() || tls.ech_config.is_some() {
                return Err(err(
                    "tls",
                    "REALITY, uTLS fingerprints, and ECH are unsupported",
                ));
            }
            if !tls.alpn.is_empty() && (tls.alpn.len() != 1 || tls.alpn[0] != "h3") {
                return Err(err("tls.alpn", "Hysteria 2 requires h3 ALPN"));
            }
            if let Some(sni) = &tls.sni {
                server_name.clone_from(sni);
            }
        }
        ServerName::try_from(server_name.as_str())
            .map_err(|_| err("tls.sni", "invalid TLS server name"))?;
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| err("tls", "could not configure QUIC TLS"))?
        .with_root_certificates(roots.clone())
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let crypto = QuicClientConfig::try_from(tls)
            .map_err(|_| err("tls", "could not configure QUIC TLS"))?;
        let mut transport = quinn::TransportConfig::default();
        transport
            .max_concurrent_bidi_streams(0u32.into())
            .datagram_receive_buffer_size(node.udp.then_some(256 * 1024))
            .datagram_send_buffer_size(256 * 1024);
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));

        Ok(Self {
            endpoint,
            server_name,
            config,
            auth,
            salamander: obfs_salamander
                .as_ref()
                .map(|key| Arc::from(key.as_bytes())),
            udp_enabled: node.udp,
            session: Arc::new(AsyncMutex::new(None)),
        })
    }

    async fn session(&self) -> Result<Arc<Session>, DialFailure> {
        timeout(HANDSHAKE_TIMEOUT, async {
            let mut slot = self.session.lock().await;
            if let Some(session) = slot.as_ref() {
                if session.connection.close_reason().is_none() && !session.h3.0.is_finished() {
                    return Ok(session.clone());
                }
            }
            *slot = None;
            let session = Arc::new(self.establish().await?);
            *slot = Some(session.clone());
            Ok(session)
        })
        .await
        .map_err(|_| timed_out())?
    }

    async fn establish(&self) -> Result<Session, DialFailure> {
        let remote = self.direct_endpoint().ok_or_else(DialFailure::protocol)?;
        let endpoint = make_endpoint(bind_udp_matching(remote), self.salamander.clone())
            .map_err(|_| DialFailure::general())?;
        let connection = endpoint
            .connect_with(self.config.clone(), remote, &self.server_name)
            .map_err(|_| DialFailure::general())?
            .await
            .map_err(|_| DialFailure::general())?;
        let mut pending = CloseUnauthenticated(Some(&connection));
        let (mut driver, mut sender) =
            h3::client::new(h3_quinn::Connection::new(connection.clone()))
                .await
                .map_err(|_| DialFailure::protocol())?;
        // The h3 sender must stay alive even after the auth request finishes.
        let keepalive = sender.clone();
        let h3 = Task(tokio::spawn(async move {
            let _keepalive = keepalive;
            let _ = poll_fn(|cx| driver.poll_close(cx)).await;
        }));
        let request = Request::post(AUTH_URI)
            .header("hysteria-auth", self.auth.clone())
            .header("hysteria-cc-rx", "0")
            .header("hysteria-padding", random_auth_padding()?)
            .body(())
            .map_err(|_| DialFailure::protocol())?;
        let mut stream = sender
            .send_request(request)
            .await
            .map_err(|_| DialFailure::protocol())?;
        stream.finish().await.map_err(|_| DialFailure::protocol())?;
        let response = stream
            .recv_response()
            .await
            .map_err(|_| DialFailure::protocol())?;
        if response.status().as_u16() != AUTH_OK {
            return Err(DialFailure {
                reply: Reply::NotAllowed,
                kind: FailureKind::AuthenticationFailed,
            });
        }
        let udp = match response_header(response.headers(), "hysteria-udp")? {
            "true" => true,
            "false" => false,
            _ => return Err(DialFailure::protocol()),
        };
        match response_header(response.headers(), "hysteria-cc-rx")? {
            "auto" | "0" => (),
            // Fixed-rate congestion control is unsupported.
            _ => return Err(DialFailure::protocol()),
        }
        pending.0 = None;
        drop(pending);

        let udp = udp && self.udp_enabled && connection.max_datagram_size().is_some();
        let flows = Arc::new(Mutex::new(Flows::default()));
        let udp_task = udp.then(|| {
            let connection = connection.clone();
            let flows = flows.clone();
            Task(tokio::spawn(async move {
                while let Ok(frame) = connection.read_datagram().await {
                    if let Some(fragment) = UdpFragment::decode(frame) {
                        if let Some(tx) = flows.lock().live.get(&fragment.session_id) {
                            let _ = tx.try_send(fragment);
                        }
                    }
                }
                let mut flows = flows.lock();
                flows.closed = true;
                flows.live.clear();
            }))
        });
        Ok(Session {
            connection,
            _endpoint: endpoint,
            h3,
            _udp_task: udp_task,
            udp,
            flows,
        })
    }

    pub(crate) async fn connect(&self, target: &TargetAddr<'_>) -> Result<BoxStream, DialFailure> {
        let address = target_address(target)?;
        let session = self.session().await?;
        timeout(HANDSHAKE_TIMEOUT, async {
            let (mut send, mut recv) = session
                .connection
                .open_bi()
                .await
                .map_err(|_| DialFailure::general())?;
            send.write_all(&tcp_request(&address)?)
                .await
                .map_err(|_| DialFailure::general())?;
            let status = recv.read_u8().await.map_err(|_| DialFailure::general())?;
            discard_field(&mut recv, MAX_TCP_MESSAGE).await?;
            discard_field(&mut recv, MAX_TCP_PADDING).await?;
            match status {
                0 => Ok(Box::new(TcpStream {
                    send,
                    recv,
                    _session: session,
                }) as BoxStream),
                1 => Err(DialFailure {
                    reply: Reply::HostUnreachable,
                    kind: FailureKind::HostUnreachable,
                }),
                _ => Err(DialFailure::protocol()),
            }
        })
        .await
        .map_err(|_| timed_out())?
    }

    pub(crate) async fn open_udp(
        &self,
        target: &TargetAddr<'_>,
    ) -> Result<Hysteria2Udp, DialFailure> {
        if !self.udp_enabled {
            return Err(udp_unavailable());
        }
        let address = target_address(target)?;
        let session = self.session().await?;
        if !session.udp {
            return Err(udp_unavailable());
        }
        let (tx, rx) = mpsc::channel(UDP_QUEUE);
        let session_id = {
            let mut flows = session.flows.lock();
            if flows.closed || flows.live.len() >= MAX_UDP_SESSIONS {
                return Err(DialFailure::general());
            }
            flows.next_id = flows
                .next_id
                .checked_add(1)
                .ok_or_else(DialFailure::general)?;
            let id = flows.next_id;
            flows.live.insert(id, tx);
            id
        };
        Ok(Hysteria2Udp {
            session,
            session_id,
            address,
            packet_id: AtomicU16::new(1),
            receiver: AsyncMutex::new(UdpReceiver {
                rx,
                partial: HashMap::new(),
            }),
        })
    }
}

fn response_header<'a>(
    headers: &'a http::HeaderMap,
    name: &'static str,
) -> Result<&'a str, DialFailure> {
    let mut values = headers.get_all(name).into_iter();
    let value = values.next().ok_or_else(DialFailure::protocol)?;
    if values.next().is_some() {
        return Err(DialFailure::protocol());
    }
    value.to_str().map_err(|_| DialFailure::protocol())
}

fn random_auth_padding() -> Result<HeaderValue, DialFailure> {
    const ALPHABET: &[u8; 64] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_";
    let mut padding = [0u8; 512];
    SystemRandom::new()
        .fill(&mut padding)
        .map_err(|_| DialFailure::general())?;
    let len = 256 + usize::from(padding[0]);
    for byte in &mut padding[..len] {
        *byte = ALPHABET[usize::from(*byte & 63)];
    }
    HeaderValue::from_bytes(&padding[..len]).map_err(|_| DialFailure::general())
}

fn timed_out() -> DialFailure {
    DialFailure {
        reply: Reply::HostUnreachable,
        kind: FailureKind::TimedOut,
    }
}

fn udp_unavailable() -> DialFailure {
    DialFailure {
        reply: Reply::CommandNotSupported,
        kind: FailureKind::ProtocolError,
    }
}

struct CloseUnauthenticated<'a>(Option<&'a quinn::Connection>);

impl Drop for CloseUnauthenticated<'_> {
    fn drop(&mut self) {
        if let Some(connection) = self.0 {
            connection.close(0u32.into(), b"");
        }
    }
}

struct Task(JoinHandle<()>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
struct Flows {
    next_id: u32,
    closed: bool,
    live: HashMap<u32, mpsc::Sender<UdpFragment>>,
}

struct Session {
    connection: quinn::Connection,
    _endpoint: Endpoint,
    h3: Task,
    _udp_task: Option<Task>,
    udp: bool,
    flows: Arc<Mutex<Flows>>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
    }
}

struct TcpStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    _session: Arc<Session>,
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        AsyncRead::poll_read(Pin::new(&mut self.recv), cx, buf)
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn target_address(target: &TargetAddr<'_>) -> Result<String, DialFailure> {
    if target.port == 0 {
        return Err(DialFailure::protocol());
    }
    match target.host {
        TargetHost::Ip(ip) => Ok(SocketAddr::new(ip, target.port).to_string()),
        TargetHost::Domain(name) if valid_domain(name) => Ok(format!("{name}:{}", target.port)),
        TargetHost::Domain(_) => Err(DialFailure::protocol()),
    }
}

fn put_varint(buf: &mut impl BufMut, value: u64) {
    match value {
        0..=0x3f => buf.put_u8(value as u8),
        0x40..=0x3fff => buf.put_u16(value as u16 | 0x4000),
        0x4000..=0x3fff_ffff => buf.put_u32(value as u32 | 0x8000_0000),
        _ => buf.put_u64(value | 0xc000_0000_0000_0000),
    }
}

fn decode_varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let width = 1 << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for &byte in input.get(1..width)? {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, width))
}

fn tcp_request(address: &str) -> Result<Vec<u8>, DialFailure> {
    let mut padding = [0u8; 320];
    SystemRandom::new()
        .fill(&mut padding)
        .map_err(|_| DialFailure::general())?;
    let len = 64 + usize::from(padding[0]);
    let mut request = Vec::with_capacity(address.len() + len + 6);
    put_varint(&mut request, TCP_REQUEST);
    put_varint(&mut request, address.len() as u64);
    request.extend_from_slice(address.as_bytes());
    put_varint(&mut request, len as u64);
    request.extend_from_slice(&padding[..len]);
    Ok(request)
}

async fn discard_field(stream: &mut quinn::RecvStream, limit: usize) -> Result<(), DialFailure> {
    let mut varint = [0u8; 8];
    varint[0] = stream.read_u8().await.map_err(|_| DialFailure::general())?;
    let width = 1 << (varint[0] >> 6);
    stream
        .read_exact(&mut varint[1..width])
        .await
        .map_err(|_| DialFailure::general())?;
    let (length, _) = decode_varint(&varint).ok_or_else(DialFailure::protocol)?;
    if length > limit as u64 {
        return Err(DialFailure::protocol());
    }
    let mut remaining = length as usize;
    let mut scratch = [0u8; 256];
    while remaining != 0 {
        let n = remaining.min(scratch.len());
        stream
            .read_exact(&mut scratch[..n])
            .await
            .map_err(|_| DialFailure::general())?;
        remaining -= n;
    }
    Ok(())
}

pub struct Hysteria2Udp {
    session: Arc<Session>,
    session_id: u32,
    address: String,
    packet_id: AtomicU16,
    receiver: AsyncMutex<UdpReceiver>,
}

impl Drop for Hysteria2Udp {
    fn drop(&mut self) {
        self.session.flows.lock().live.remove(&self.session_id);
    }
}

impl Hysteria2Udp {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(DialFailure::protocol());
        }
        let connection = &self.session.connection;
        let budget = connection
            .max_datagram_size()
            .ok_or_else(udp_unavailable)?
            .min(UDP_DATAGRAM_BUDGET);
        let mut header = Vec::with_capacity(self.address.len() + 10);
        header.put_u32(self.session_id);
        header.extend_from_slice(&[0; 4]);
        put_varint(&mut header, self.address.len() as u64);
        header.extend_from_slice(self.address.as_bytes());
        let chunk_size = budget
            .checked_sub(header.len())
            .filter(|&n| n != 0)
            .ok_or_else(DialFailure::protocol)?;
        let count = u8::try_from(payload.len().max(1).div_ceil(chunk_size))
            .map_err(|_| DialFailure::protocol())?;
        let packet_id = if count == 1 {
            0
        } else {
            self.packet_id.fetch_add(1, Ordering::Relaxed)
        };
        header[4..6].copy_from_slice(&packet_id.to_be_bytes());
        header[7] = count;
        for id in 0..count {
            header[6] = id;
            let start = usize::from(id) * chunk_size;
            let end = (start + chunk_size).min(payload.len());
            let mut frame = Vec::with_capacity(header.len() + end - start);
            frame.extend_from_slice(&header);
            frame.extend_from_slice(&payload[start..end]);
            connection
                .send_datagram_wait(Bytes::from(frame))
                .await
                .map_err(|_| DialFailure::general())?;
        }
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        let mut receiver = self.receiver.lock().await;
        loop {
            let fragment = receiver.rx.recv().await.ok_or_else(DialFailure::general)?;
            if !reply_matches_target(&self.address, fragment.address()) {
                continue;
            }
            if let Some(payload) = receiver.reassemble(fragment) {
                return Ok(payload);
            }
        }
    }
}

fn reply_matches_target(target: &str, reply: &str) -> bool {
    if let Ok(target) = target.parse::<SocketAddr>() {
        return reply.parse::<SocketAddr>() == Ok(target);
    }
    let Some((target_host, target_port)) = target.rsplit_once(':') else {
        return false;
    };
    if let Ok(reply) = reply.parse::<SocketAddr>() {
        // A relay may return the resolved source IP for a domain target.
        return target_port.parse::<u16>() == Ok(reply.port());
    }
    reply.rsplit_once(':').is_some_and(|(host, port)| {
        target_port == port
            && target_host
                .trim_end_matches('.')
                .eq_ignore_ascii_case(host.trim_end_matches('.'))
    })
}

struct UdpFragment {
    session_id: u32,
    packet_id: u16,
    index: u8,
    count: u8,
    address: Bytes,
    payload: Bytes,
}

impl UdpFragment {
    fn decode(frame: Bytes) -> Option<Self> {
        let session_id = u32::from_be_bytes(frame.get(..4)?.try_into().ok()?);
        let packet_id = u16::from_be_bytes(frame.get(4..6)?.try_into().ok()?);
        let index = *frame.get(6)?;
        let count = *frame.get(7)?;
        if count == 0 || (count > 1 && index >= count) {
            return None;
        }
        let (len, width) = decode_varint(frame.get(8..)?)?;
        if !(1..=2048).contains(&len) {
            return None;
        }
        let start = 8 + width;
        let end = start + len as usize;
        std::str::from_utf8(frame.get(start..end)?).ok()?;
        let payload = frame.get(end..)?;
        if payload.len() > MAX_UDP_PAYLOAD || (count > 1 && payload.is_empty()) {
            return None;
        }
        Some(Self {
            session_id,
            packet_id,
            index,
            count,
            address: frame.slice(start..end),
            payload: frame.slice(end..),
        })
    }

    fn address(&self) -> &str {
        std::str::from_utf8(&self.address).expect("validated UDP relay address")
    }
}

struct UdpReceiver {
    rx: mpsc::Receiver<UdpFragment>,
    partial: HashMap<u16, PartialPacket>,
}

struct PartialPacket {
    started: Instant,
    address: Bytes,
    size: usize,
    remaining: usize,
    parts: Vec<Option<Bytes>>,
}

impl UdpReceiver {
    fn reassemble(&mut self, fragment: UdpFragment) -> Option<Vec<u8>> {
        if fragment.count == 1 {
            return Some(fragment.payload.to_vec());
        }
        self.partial
            .retain(|_, partial| partial.started.elapsed() < FRAGMENT_TTL);
        if !self.partial.contains_key(&fragment.packet_id)
            && self.partial.len() >= MAX_PARTIAL_PACKETS
        {
            return None;
        }
        let partial = self
            .partial
            .entry(fragment.packet_id)
            .or_insert_with(|| PartialPacket {
                started: Instant::now(),
                address: fragment.address.clone(),
                size: 0,
                remaining: usize::from(fragment.count),
                parts: vec![None; usize::from(fragment.count)],
            });
        if partial.parts.len() != usize::from(fragment.count) || partial.address != fragment.address
        {
            return None;
        }
        let part = &mut partial.parts[usize::from(fragment.index)];
        if part.is_some() {
            return None;
        }
        partial.size += fragment.payload.len();
        if partial.size > MAX_UDP_PAYLOAD {
            self.partial.remove(&fragment.packet_id);
            return None;
        }
        *part = Some(fragment.payload);
        partial.remaining -= 1;
        if partial.remaining != 0 {
            return None;
        }
        let complete = self.partial.remove(&fragment.packet_id)?;
        let mut payload = Vec::with_capacity(complete.size);
        for part in complete.parts {
            payload.extend_from_slice(&part?);
        }
        Some(payload)
    }
}

fn make_endpoint(bind: SocketAddr, salamander: Option<Arc<[u8]>>) -> io::Result<Endpoint> {
    let runtime = Arc::new(TokioRuntime);
    let socket = UdpSocket::bind(bind)?;
    socket.set_nonblocking(true)?;
    let socket = runtime.wrap_udp_socket(socket)?;
    let socket = match salamander {
        Some(key) => Arc::new(SalamanderSocket { inner: socket, key }) as Arc<dyn AsyncUdpSocket>,
        None => socket,
    };
    Endpoint::new_with_abstract_socket(EndpointConfig::default(), None, socket, runtime)
}

struct SalamanderSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    key: Arc<[u8]>,
}

impl fmt::Debug for SalamanderSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SalamanderSocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut salt = [0; SALT_LEN];
        SystemRandom::new()
            .fill(&mut salt)
            .map_err(|_| io::Error::other("Salamander salt generation failed"))?;
        let key = salamander_key(&self.key, &salt);
        let mut packet = Vec::with_capacity(SALT_LEN + transmit.contents.len());
        packet.extend_from_slice(&salt);
        packet.extend(
            transmit
                .contents
                .iter()
                .zip(key.iter().cycle())
                .map(|(&b, &k)| b ^ k),
        );
        self.inner.try_send(&Transmit {
            contents: &packet,
            segment_size: None,
            ..*transmit
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for (buf, meta) in bufs.iter_mut().zip(&mut meta[..n]) {
            let stride = meta.stride;
            if stride <= SALT_LEN || meta.len <= SALT_LEN || meta.len > buf.len() {
                meta.len = 0;
                meta.stride = 1;
                continue;
            }
            let mut written = 0;
            // The underlying socket may receive multiple UDP segments in one GRO buffer.
            for offset in (0..meta.len).step_by(stride) {
                let end = (offset + stride).min(meta.len);
                if end - offset <= SALT_LEN {
                    break;
                }
                let key = salamander_key(&self.key, &buf[offset..offset + SALT_LEN]);
                let len = end - offset - SALT_LEN;
                buf.copy_within(offset + SALT_LEN..end, written);
                for (byte, key) in buf[written..written + len]
                    .iter_mut()
                    .zip(key.iter().cycle())
                {
                    *byte ^= key;
                }
                written += len;
            }
            meta.len = written;
            meta.stride = stride - SALT_LEN;
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    // Each wire datagram needs its own salt, so UDP transmit segmentation is disabled.
    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

fn salamander_key(password: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut hash = Blake2b::<U32>::new();
    hash.update(password);
    hash.update(salt);
    hash.finalize().into()
}

#[cfg(test)]
mod tests;
