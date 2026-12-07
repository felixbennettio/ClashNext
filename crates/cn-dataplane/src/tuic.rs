//! TUIC v4 and v5 over QUIC with verified TLS and bounded UDP associations.

use crate::{
    bootstrap::SocketProtector,
    outbound::{ConfigError, DialFailure, TargetAddr, TargetHost},
    protocols::{bind_udp_matching, parse_node_endpoint, BoxStream, UpstreamEndpoint},
    quic_obfs::quinn_client_endpoint,
    telemetry::FailureKind,
    Reply,
};
use bytes::{BufMut, Bytes, BytesMut};
use cn_ir::model::{OutboundNode, OutboundSettings};
use parking_lot::Mutex;
use quinn::{congestion, crypto::rustls::QuicClientConfig, Connection, Endpoint};
use rustls::{pki_types::ServerName, RootCertStore};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc, Weak,
    },
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{mpsc, Mutex as AsyncMutex},
    task::JoinHandle,
    time::{interval, timeout},
};
use uuid::Uuid;
use zeroize::Zeroizing;

const VERSION: u8 = 5;
const LEGACY_VERSION: u8 = 4;
const AUTHENTICATE: u8 = 0;
const RESPONSE: u8 = 0xff;
const CONNECT: u8 = 1;
const PACKET: u8 = 2;
const DISSOCIATE: u8 = 3;
const HEARTBEAT: u8 = 4;
const MAX_UDP_PAYLOAD: usize = 65_507;
const MAX_PACKET_HEADER: usize = 269;
const MAX_ASSOCIATIONS: usize = 256;
const MAX_FRAGMENTS: usize = 128;
const MAX_PARTIAL: usize = 4;
const DATAGRAM_QUEUE_CAPACITY: usize = 96;
const STREAM_QUEUE_CAPACITY: usize = 4;
const FRAGMENT_TTL: Duration = Duration::from_secs(5);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UdpMode {
    Datagram,
    Stream,
}

#[derive(Clone)]
pub struct TuicUpstream {
    endpoint: UpstreamEndpoint,
    server_name: String,
    config: quinn::ClientConfig,
    auth: Authentication,
    udp: Option<UdpMode>,
    session: Arc<AsyncMutex<Option<Arc<Session>>>>,
}

#[derive(Clone)]
enum Authentication {
    V4(Arc<Zeroizing<[u8; 32]>>),
    V5 { uuid: Uuid, password: Arc<[u8]> },
}

impl Authentication {
    fn version(&self) -> u8 {
        match self {
            Self::V4(_) => LEGACY_VERSION,
            Self::V5 { .. } => VERSION,
        }
    }

    async fn send(&self, connection: &Connection) -> Result<(), DialFailure> {
        match self {
            Self::V4(token) => {
                let mut frame = Zeroizing::new([0; 34]);
                frame[..2].copy_from_slice(&[LEGACY_VERSION, AUTHENTICATE]);
                frame[2..].copy_from_slice(&token[..]);
                send_uni(connection, &frame[..]).await
            }
            Self::V5 { uuid, password } => {
                let mut frame = Zeroizing::new([0; 50]);
                frame[..2].copy_from_slice(&[VERSION, AUTHENTICATE]);
                frame[2..18].copy_from_slice(uuid.as_bytes());
                connection
                    .export_keying_material(&mut frame[18..], uuid.as_bytes(), password)
                    .map_err(|_| DialFailure::protocol())?;
                send_uni(connection, &frame[..]).await
            }
        }
    }
}

impl TuicUpstream {
    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let err =
            |field, reason| ConfigError::new(format!("proxies[{}].{field}", node.name), reason);
        let OutboundSettings::Tuic {
            version,
            uuid,
            password,
            token,
            congestion_control,
            udp_relay_mode,
            zero_rtt,
        } = &node.settings
        else {
            return Err(err("type", "expected TUIC outbound settings"));
        };
        if *zero_rtt {
            return Err(err("zero-rtt", "TUIC 0-RTT is unsupported"));
        }
        if node.dialer_proxy.is_some() {
            return Err(err(
                "dialer-proxy",
                "TUIC cannot dial through another proxy",
            ));
        }
        let endpoint = parse_node_endpoint(node, "TUIC")?;
        let auth = match *version {
            LEGACY_VERSION if uuid.is_none() && password.is_none() => {
                let token = token
                    .as_deref()
                    .filter(|value| !value.trim().is_empty() && value.len() <= 4096)
                    .ok_or_else(|| err("token", "invalid TUIC v4 token"))?;
                Authentication::V4(Arc::new(Zeroizing::new(
                    *blake3::hash(token.as_bytes()).as_bytes(),
                )))
            }
            VERSION if token.is_none() => {
                let uuid = uuid
                    .as_deref()
                    .and_then(|value| Uuid::parse_str(value).ok())
                    .filter(|id| !id.is_nil())
                    .ok_or_else(|| err("uuid", "invalid TUIC UUID"))?;
                let password = password
                    .as_deref()
                    .filter(|value| !value.is_empty() && value.len() <= 4096)
                    .ok_or_else(|| err("password", "invalid TUIC password"))?;
                Authentication::V5 {
                    uuid,
                    password: Arc::from(password.as_bytes()),
                }
            }
            _ => {
                return Err(err(
                    "version",
                    "incompatible TUIC version or authentication fields",
                ))
            }
        };
        let udp_mode = match udp_relay_mode.as_str() {
            "native" => UdpMode::Datagram,
            "quic" => UdpMode::Stream,
            _ => return Err(err("udp-relay-mode", "unsupported TUIC UDP relay mode")),
        };
        let mut transport = quinn::TransportConfig::default();
        let controller: Arc<dyn congestion::ControllerFactory + Send + Sync> =
            match congestion_control.as_str() {
                "bbr" => Arc::new(congestion::BbrConfig::default()),
                "cubic" => Arc::new(congestion::CubicConfig::default()),
                "new_reno" | "new-reno" => Arc::new(congestion::NewRenoConfig::default()),
                _ => {
                    return Err(err(
                        "congestion-control",
                        "unsupported TUIC congestion controller",
                    ))
                }
            };
        transport
            .congestion_controller_factory(controller)
            .max_concurrent_bidi_streams(0u32.into())
            .max_concurrent_uni_streams(
                u32::from(node.udp && udp_mode == UdpMode::Stream)
                    .saturating_mul(16)
                    .into(),
            )
            .datagram_receive_buffer_size(Some(256 * 1024))
            .datagram_send_buffer_size(256 * 1024);

        let mut server_name = node.server.clone();
        let mut alpn = vec![b"h3".to_vec()];
        if let Some(tls) = &node.tls {
            if !tls.enabled || tls.skip_cert_verify {
                return Err(err("tls", "TUIC requires verified TLS"));
            }
            if tls.reality.is_some() || tls.utls_fingerprint.is_some() || tls.ech_config.is_some() {
                return Err(err(
                    "tls",
                    "REALITY, uTLS fingerprints, and ECH are unsupported",
                ));
            }
            if let Some(sni) = &tls.sni {
                server_name.clone_from(sni);
            }
            if !tls.alpn.is_empty() {
                if tls.alpn.len() > 16
                    || tls
                        .alpn
                        .iter()
                        .any(|name| name.is_empty() || name.len() > 255)
                {
                    return Err(err("tls.alpn", "invalid TUIC ALPN"));
                }
                alpn = tls
                    .alpn
                    .iter()
                    .map(|name| name.as_bytes().to_vec())
                    .collect();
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
        tls.alpn_protocols = alpn;
        let crypto = QuicClientConfig::try_from(tls)
            .map_err(|_| err("tls", "could not configure QUIC TLS"))?;
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(Self {
            endpoint,
            server_name,
            config,
            auth,
            udp: node.udp.then_some(udp_mode),
            session: Arc::new(AsyncMutex::new(None)),
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn supports_udp(&self) -> bool {
        self.udp.is_some()
    }

    async fn session(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
    ) -> Result<Arc<Session>, DialFailure> {
        timeout(COMMAND_TIMEOUT, async {
            let mut slot = self.session.lock().await;
            if let Some(session) = slot.as_ref() {
                if session.connection.close_reason().is_none()
                    && session.flows.lock().next_id < u16::MAX
                {
                    return Ok(session.clone());
                }
            }
            let endpoint = quinn_client_endpoint(bind_udp_matching(remote), protector)
                .map_err(|_| DialFailure::general())?;
            let connection = endpoint
                .connect_with(self.config.clone(), remote, &self.server_name)
                .map_err(|_| DialFailure::general())?
                .await
                .map_err(|_| DialFailure::general())?;
            self.auth.send(&connection).await?;
            let session = Session::new(endpoint, connection, self.auth.version(), self.udp);
            *slot = Some(session.clone());
            Ok(session)
        })
        .await
        .map_err(|_| timed_out())?
    }

    pub(crate) async fn connect(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        let target = Address::from_target(target)?;
        let session = self.session(remote, protector).await?;
        timeout(COMMAND_TIMEOUT, async {
            let version = self.auth.version();
            let mut header = BytesMut::from(&[version, CONNECT][..]);
            target.encode(&mut header);
            let (mut send, mut recv) = session
                .connection
                .open_bi()
                .await
                .map_err(|_| DialFailure::general())?;
            send.write_all(&header)
                .await
                .map_err(|_| DialFailure::general())?;
            if version == LEGACY_VERSION {
                let mut response = [0; 3];
                recv.read_exact(&mut response)
                    .await
                    .map_err(|_| DialFailure::general())?;
                match response {
                    [LEGACY_VERSION, RESPONSE, 0] => {}
                    [LEGACY_VERSION, RESPONSE, 0xff] => {
                        return Err(DialFailure::general());
                    }
                    _ => return Err(DialFailure::protocol()),
                }
            }
            Ok(Box::new(TcpStream {
                send,
                recv,
                _session: session,
            }) as BoxStream)
        })
        .await
        .map_err(|_| timed_out())?
    }

    pub(crate) async fn open_udp(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<TuicUdp, DialFailure> {
        let mode = self.udp.ok_or(DialFailure {
            reply: Reply::CommandNotSupported,
            kind: FailureKind::ProtocolError,
        })?;
        let destination = Address::from_target(target)?;
        let session = self.session(remote, protector).await?;
        if mode == UdpMode::Datagram && session.connection.max_datagram_size().is_none() {
            return Err(DialFailure::protocol());
        }
        let capacity = match mode {
            UdpMode::Datagram => DATAGRAM_QUEUE_CAPACITY,
            UdpMode::Stream => STREAM_QUEUE_CAPACITY,
        };
        let (tx, rx) = mpsc::channel(capacity);
        let association = {
            let mut flows = session.flows.lock();
            if flows.closed || flows.live.len() >= MAX_ASSOCIATIONS {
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
        Ok(TuicUdp {
            session,
            association,
            mode,
            destination,
            packet_id: AtomicU16::new(0),
            receiver: AsyncMutex::new(Receiver {
                rx,
                partial: HashMap::new(),
            }),
        })
    }
}

fn timed_out() -> DialFailure {
    DialFailure {
        reply: Reply::GeneralFailure,
        kind: FailureKind::TimedOut,
    }
}

async fn send_uni(connection: &Connection, packet: &[u8]) -> Result<(), DialFailure> {
    let mut send = connection
        .open_uni()
        .await
        .map_err(|_| DialFailure::general())?;
    send.write_all(packet)
        .await
        .map_err(|_| DialFailure::general())?;
    send.finish().map_err(|_| DialFailure::general())
}

#[derive(Default)]
struct Flows {
    next_id: u16,
    closed: bool,
    live: HashMap<u16, mpsc::Sender<Fragment>>,
}

struct Session {
    connection: Connection,
    _endpoint: Endpoint,
    version: u8,
    flows: Arc<Mutex<Flows>>,
    tasks: Vec<JoinHandle<()>>,
    dissociate: mpsc::Sender<u16>,
}

impl Session {
    fn new(
        endpoint: Endpoint,
        connection: Connection,
        version: u8,
        udp: Option<UdpMode>,
    ) -> Arc<Self> {
        Arc::new_cyclic(|session| {
            let flows = Arc::new(Mutex::new(Flows::default()));
            let (dissociate, mut commands) = mpsc::channel::<u16>(MAX_ASSOCIATIONS);
            let control = connection.clone();
            let weak: Weak<Session> = session.clone();
            let heartbeat = tokio::spawn(async move {
                let mut ticks = interval(Duration::from_secs(10));
                let heartbeat = Bytes::copy_from_slice(&[version, HEARTBEAT]);
                loop {
                    tokio::select! {
                        _ = control.closed() => break,
                        _ = ticks.tick() => {
                            if weak.strong_count() > 1 {
                                if version == LEGACY_VERSION {
                                    let _ = timeout(COMMAND_TIMEOUT, send_uni(&control, &heartbeat)).await;
                                } else {
                                    let _ = control.send_datagram(heartbeat.clone());
                                }
                            }
                        }
                        command = commands.recv() => {
                            let Some(id) = command else { break };
                            let mut frame = BytesMut::with_capacity(6);
                            frame.extend_from_slice(&[version, DISSOCIATE]);
                            if version == LEGACY_VERSION {
                                frame.put_u32(u32::from(id));
                            } else {
                                frame.put_u16(id);
                            }
                            let _ = timeout(COMMAND_TIMEOUT, send_uni(&control, &frame)).await;
                        }
                    }
                }
            });
            let mut tasks = vec![heartbeat];
            if let Some(mode) = udp {
                tasks.push(tokio::spawn(receive_packets(
                    connection.clone(),
                    version,
                    mode,
                    flows.clone(),
                )));
            }
            Self {
                connection,
                _endpoint: endpoint,
                version,
                flows,
                tasks,
                dissociate,
            }
        })
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.connection.close(0u32.into(), b"");
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn receive_packets(
    connection: Connection,
    version: u8,
    mode: UdpMode,
    flows: Arc<Mutex<Flows>>,
) {
    loop {
        let frame = match mode {
            UdpMode::Datagram => match connection.read_datagram().await {
                Ok(frame) => frame,
                Err(_) => break,
            },
            UdpMode::Stream => {
                let Ok(mut stream) = connection.accept_uni().await else {
                    break;
                };
                match timeout(
                    COMMAND_TIMEOUT,
                    stream.read_to_end(MAX_UDP_PAYLOAD + MAX_PACKET_HEADER),
                )
                .await
                {
                    Ok(Ok(frame)) => Bytes::from(frame),
                    _ => continue,
                }
            }
        };
        let fragment = if version == LEGACY_VERSION {
            Fragment::decode_v4(frame)
        } else {
            Fragment::decode(frame)
        };
        if let Some(fragment) = fragment {
            if let Some(tx) = flows.lock().live.get(&fragment.association) {
                let _ = tx.try_send(fragment);
            }
        }
    }
    let mut flows = flows.lock();
    flows.closed = true;
    flows.live.clear();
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum Address {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Address {
    fn from_target(target: TargetAddr<'_>) -> Result<Self, DialFailure> {
        if target.port == 0 {
            return Err(DialFailure::protocol());
        }
        match target.host {
            TargetHost::Ip(ip) => Ok(Self::Ip(SocketAddr::new(ip, target.port))),
            TargetHost::Domain(name) if valid_domain(name) => {
                Ok(Self::Domain(name.to_owned(), target.port))
            }
            _ => Err(DialFailure::protocol()),
        }
    }

    fn encode(&self, out: &mut BytesMut) {
        match self {
            Self::Ip(addr) => {
                match addr.ip() {
                    IpAddr::V4(ip) => {
                        out.put_u8(1);
                        out.extend_from_slice(&ip.octets());
                    }
                    IpAddr::V6(ip) => {
                        out.put_u8(2);
                        out.extend_from_slice(&ip.octets());
                    }
                }
                out.put_u16(addr.port());
            }
            Self::Domain(name, port) => {
                out.put_u8(0);
                out.put_u8(name.len() as u8);
                out.extend_from_slice(name.as_bytes());
                out.put_u16(*port);
            }
        }
    }

    fn decode(input: &[u8]) -> Option<(Option<Self>, usize)> {
        let kind = *input.first()?;
        let (start, end) = match kind {
            0xff => return Some((None, 1)),
            0 => (2, 2 + *input.get(1)? as usize),
            1 => (1, 5),
            2 => (1, 17),
            _ => return None,
        };
        let raw = input.get(start..end)?;
        let port = u16::from_be_bytes(input.get(end..end + 2)?.try_into().ok()?);
        if port == 0 {
            return None;
        }
        let address = match kind {
            0 => {
                let name = std::str::from_utf8(raw).ok()?;
                if !valid_domain(name) {
                    return None;
                }
                Self::Domain(name.to_owned(), port)
            }
            1 => Self::Ip((Ipv4Addr::from(<[u8; 4]>::try_from(raw).ok()?), port).into()),
            2 => Self::Ip((Ipv6Addr::from(<[u8; 16]>::try_from(raw).ok()?), port).into()),
            _ => return None,
        };
        Some((Some(address), end + 2))
    }

    fn accepts_source(&self, source: &Self) -> bool {
        match (self, source) {
            (Self::Ip(expected), Self::Ip(actual)) => {
                expected.port() == actual.port()
                    && expected.ip().to_canonical() == actual.ip().to_canonical()
            }
            (Self::Domain(_, port), Self::Ip(actual)) => *port == actual.port(),
            (Self::Domain(expected, port), Self::Domain(actual, actual_port)) => {
                port == actual_port
                    && expected
                        .trim_end_matches('.')
                        .eq_ignore_ascii_case(actual.trim_end_matches('.'))
            }
            _ => false,
        }
    }
}

fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

struct Fragment {
    association: u16,
    id: u16,
    total: usize,
    index: usize,
    source: Option<Address>,
    data: Bytes,
}

impl Fragment {
    fn decode_v4(frame: Bytes) -> Option<Self> {
        if frame.get(..2)? != [LEGACY_VERSION, PACKET] {
            return None;
        }
        let id = u32::from_be_bytes(frame.get(2..6)?.try_into().ok()?);
        let association = u16::try_from(id).ok()?;
        let size = usize::from(u16::from_be_bytes(frame.get(6..8)?.try_into().ok()?));
        let (source, consumed) = Address::decode(frame.get(8..)?)?;
        let start = 8 + consumed;
        if size > MAX_UDP_PAYLOAD || frame.len() != start + size {
            return None;
        }
        Some(Self {
            association,
            id: 0,
            total: 1,
            index: 0,
            source: Some(source?),
            data: frame.slice(start..),
        })
    }

    fn decode(frame: Bytes) -> Option<Self> {
        if frame.get(..2)? != [VERSION, PACKET] {
            return None;
        }
        let association = u16::from_be_bytes(frame.get(2..4)?.try_into().ok()?);
        let id = u16::from_be_bytes(frame.get(4..6)?.try_into().ok()?);
        let total = *frame.get(6)? as usize;
        let index = *frame.get(7)? as usize;
        let size = u16::from_be_bytes(frame.get(8..10)?.try_into().ok()?) as usize;
        if total == 0
            || total > MAX_FRAGMENTS
            || index >= total
            || size > MAX_UDP_PAYLOAD
            || (total > 1 && size == 0)
        {
            return None;
        }
        let (source, consumed) = Address::decode(frame.get(10..)?)?;
        let start = 10 + consumed;
        if frame.len() != start + size || source.is_some() != (index == 0) {
            return None;
        }
        Some(Self {
            association,
            id,
            total,
            index,
            source,
            data: frame.slice(start..),
        })
    }
}

pub struct TuicUdp {
    session: Arc<Session>,
    association: u16,
    mode: UdpMode,
    destination: Address,
    packet_id: AtomicU16,
    receiver: AsyncMutex<Receiver>,
}

impl TuicUdp {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(DialFailure::protocol());
        }
        let mut address = BytesMut::new();
        self.destination.encode(&mut address);
        let connection = &self.session.connection;
        if self.session.version == LEGACY_VERSION {
            let size = 8 + address.len() + payload.len();
            if self.mode == UdpMode::Datagram
                && connection
                    .max_datagram_size()
                    .is_none_or(|limit| size > limit.min(1150))
            {
                return Err(DialFailure::protocol());
            }
            let mut frame = BytesMut::with_capacity(size);
            frame.extend_from_slice(&[LEGACY_VERSION, PACKET]);
            frame.put_u32(u32::from(self.association));
            frame.put_u16(payload.len() as u16);
            frame.extend_from_slice(&address);
            frame.extend_from_slice(payload);
            return timeout(COMMAND_TIMEOUT, async {
                match self.mode {
                    UdpMode::Datagram => connection
                        .send_datagram_wait(frame.freeze())
                        .await
                        .map_err(|_| DialFailure::general()),
                    UdpMode::Stream => send_uni(connection, &frame).await,
                }
            })
            .await
            .map_err(|_| timed_out())?;
        }
        let chunk_size = match self.mode {
            UdpMode::Datagram => connection
                .max_datagram_size()
                .ok_or_else(DialFailure::protocol)?
                .min(1150)
                .checked_sub(10 + address.len())
                .filter(|size| *size > 0)
                .ok_or_else(DialFailure::protocol)?,
            UdpMode::Stream => MAX_UDP_PAYLOAD,
        };
        let total = payload.len().div_ceil(chunk_size).max(1);
        if total > MAX_FRAGMENTS {
            return Err(DialFailure::protocol());
        }
        let packet_id = self.packet_id.fetch_add(1, Ordering::Relaxed);
        timeout(COMMAND_TIMEOUT, async {
            for index in 0..total {
                let start = index * chunk_size;
                let chunk = &payload[start..(start + chunk_size).min(payload.len())];
                let mut frame = BytesMut::with_capacity(10 + address.len() + chunk.len());
                frame.extend_from_slice(&[VERSION, PACKET]);
                frame.put_u16(self.association);
                frame.put_u16(packet_id);
                frame.put_u8(total as u8);
                frame.put_u8(index as u8);
                frame.put_u16(chunk.len() as u16);
                if index == 0 {
                    frame.extend_from_slice(&address);
                } else {
                    frame.put_u8(0xff);
                }
                frame.extend_from_slice(chunk);
                match self.mode {
                    UdpMode::Datagram => connection
                        .send_datagram_wait(frame.freeze())
                        .await
                        .map_err(|_| DialFailure::general())?,
                    UdpMode::Stream => send_uni(connection, &frame).await?,
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| timed_out())?
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        let mut state = self.receiver.lock().await;
        while let Some(fragment) = state.rx.recv().await {
            if fragment
                .source
                .as_ref()
                .is_some_and(|source| !self.destination.accepts_source(source))
            {
                state.partial.remove(&fragment.id);
                continue;
            }
            if let Some(packet) = state.push(fragment) {
                return Ok(packet);
            }
        }
        Err(DialFailure::general())
    }
}

impl Drop for TuicUdp {
    fn drop(&mut self) {
        self.session.flows.lock().live.remove(&self.association);
        let _ = self.session.dissociate.try_send(self.association);
    }
}

struct Receiver {
    rx: mpsc::Receiver<Fragment>,
    partial: HashMap<u16, PartialPacket>,
}

struct PartialPacket {
    created: Instant,
    size: usize,
    outstanding: usize,
    parts: Vec<Option<Bytes>>,
}

impl Receiver {
    fn push(&mut self, fragment: Fragment) -> Option<Vec<u8>> {
        if fragment.total == 1 {
            return Some(fragment.data.to_vec());
        }
        let now = Instant::now();
        self.partial
            .retain(|_, packet| now.duration_since(packet.created) < FRAGMENT_TTL);
        if self.partial.len() == MAX_PARTIAL && !self.partial.contains_key(&fragment.id) {
            return None;
        }
        let packet = self
            .partial
            .entry(fragment.id)
            .or_insert_with(|| PartialPacket {
                created: now,
                size: 0,
                outstanding: fragment.total,
                parts: vec![None; fragment.total],
            });
        if packet.parts.len() != fragment.total
            || packet.size + fragment.data.len() > MAX_UDP_PAYLOAD
        {
            self.partial.remove(&fragment.id);
            return None;
        }
        let part = &mut packet.parts[fragment.index];
        if part.is_some() {
            return None;
        }
        packet.size += fragment.data.len();
        *part = Some(fragment.data);
        packet.outstanding -= 1;
        if packet.outstanding != 0 {
            return None;
        }
        let packet = self.partial.remove(&fragment.id)?;
        let mut data = Vec::with_capacity(packet.size);
        for part in packet.parts {
            data.extend_from_slice(&part?);
        }
        Some(data)
    }
}

#[cfg(test)]
mod tests;
