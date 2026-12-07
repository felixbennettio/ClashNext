use crate::{
    bootstrap::{connect_happy_eyeballs, SocketProtector},
    outbound::{ConfigError, DialFailure, TargetAddr},
    protocols::{
        encode_socks5_target, parse_node_endpoint, BoxStream, CompiledTls, UpstreamEndpoint,
    },
    telemetry::FailureKind,
    Reply,
};
use bytes::{Buf, Bytes, BytesMut};
use cn_ir::model::{OutboundNode, OutboundSettings};
use md5::Md5;
use parking_lot::{Mutex, RwLock};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::RootCertStore;
use sha2::{Digest, Sha256};
use std::{
    future::Future,
    io,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Weak,
    },
    time::Duration,
};
use tokio::{
    io::{self as tokio_io, AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf},
    sync::{mpsc, oneshot, Mutex as AsyncMutex},
    time::{sleep, timeout},
};

const WASTE: u8 = 0;
const SYN: u8 = 1;
const PSH: u8 = 2;
const FIN: u8 = 3;
const SETTINGS: u8 = 4;
const ALERT: u8 = 5;
const UPDATE_PADDING: u8 = 6;
const SYN_ACK: u8 = 7;
const HEART_REQUEST: u8 = 8;
const HEART_RESPONSE: u8 = 9;
const SERVER_SETTINGS: u8 = 10;
const HEADER_LEN: usize = 7;
const COPY_CHUNK: usize = 8192;
const MAX_IDLE: usize = 8;
const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_UDP: usize = 65_527;
const UOT_HOST: &[u8] = b"sp.v2.udp-over-tcp.arpa";
const DEFAULT_PADDING: &str = concat!(
    "stop=8\n0=30-30\n1=100-400\n",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n",
    "3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000",
);

#[derive(Clone)]
pub(crate) struct AnyTlsUpstream {
    endpoint: UpstreamEndpoint,
    tls: CompiledTls,
    auth: [u8; 32],
    udp: bool,
    pool: Arc<Pool>,
}

impl AnyTlsUpstream {
    pub(crate) fn from_node(
        node: &OutboundNode,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{}]", node.name);
        let OutboundSettings::AnyTls {
            password,
            padding_scheme,
            idle_session_check_interval_secs,
            idle_session_timeout_secs,
            min_idle_session,
        } = &node.settings
        else {
            return Err(ConfigError::new(&prefix, "expected AnyTLS settings"));
        };
        if node.dialer_proxy.is_some() {
            return Err(ConfigError::new(
                &prefix,
                "AnyTLS requires TCP without an upstream detour",
            ));
        }
        if password.is_empty() {
            return Err(ConfigError::new(&prefix, "AnyTLS requires a password"));
        }
        let endpoint = parse_node_endpoint(node, "AnyTLS")?;
        let opts = node
            .tls
            .as_ref()
            .filter(|opts| opts.enabled)
            .ok_or_else(|| ConfigError::new(&prefix, "AnyTLS requires verified TLS"))?;
        let tls = CompiledTls::from_opts(&node.name, &endpoint.host(), opts, roots)?;
        let padding = if padding_scheme.is_empty() {
            Padding::parse(DEFAULT_PADDING.as_bytes())
        } else {
            Padding::parse(padding_scheme.join("\n").as_bytes())
        }
        .map_err(|_| ConfigError::new(&prefix, "invalid AnyTLS padding scheme"))?;
        let min_idle = usize::from(min_idle_session.unwrap_or_default());
        if min_idle > MAX_IDLE {
            return Err(ConfigError::new(
                &prefix,
                "AnyTLS min-idle-session exceeds the pool limit",
            ));
        }
        let idle_duration = |value: Option<u32>, default: Duration| {
            value
                .filter(|seconds| *seconds > 5)
                .map(|seconds| Duration::from_secs(u64::from(seconds)))
                .unwrap_or(default)
        };
        Ok(Self {
            endpoint,
            tls,
            auth: Sha256::digest(password.as_bytes()).into(),
            udp: node.udp,
            pool: Arc::new(Pool {
                padding: RwLock::new(Arc::new(padding)),
                idle: Mutex::new(Vec::new()),
                idle_timeout: idle_duration(*idle_session_timeout_secs, IDLE_TIMEOUT),
                check_interval: idle_duration(
                    *idle_session_check_interval_secs,
                    Duration::from_secs(30),
                ),
                min_idle,
                sequence: AtomicU64::new(0),
            }),
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn supports_udp(&self) -> bool {
        self.udp
    }

    pub(crate) async fn connect(
        &self,
        addrs: &[SocketAddr],
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        self.open(addrs, protector, encode_socks5_target(target)?, &[])
            .await
    }

    pub(crate) async fn open_udp(
        &self,
        addrs: &[SocketAddr],
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<AnyTlsUdp, DialFailure> {
        if !self.udp {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let mut destination = vec![3, UOT_HOST.len() as u8];
        destination.extend_from_slice(UOT_HOST);
        destination.extend_from_slice(&[0, 0]);
        let mut request = vec![1]; // Connected UDP-over-TCP v2.
        request.extend(encode_socks5_target(target)?);
        let (reader, writer) =
            tokio_io::split(self.open(addrs, protector, destination, &request).await?);
        Ok(AnyTlsUdp {
            reader: AsyncMutex::new(DatagramReader {
                reader,
                header: [0; 2],
                header_read: 0,
                payload: Vec::new(),
                payload_read: 0,
            }),
            writer: AsyncMutex::new(writer),
        })
    }

    async fn open(
        &self,
        addrs: &[SocketAddr],
        protector: Option<&SocketProtector>,
        target: Vec<u8>,
        initial: &[u8],
    ) -> Result<BoxStream, DialFailure> {
        let opened = async {
            let pooled = self.pool.take().await;
            let reused = pooled.is_some();
            let mut session = match pooled {
                Some(session) => session,
                None => self.dial(addrs, protector).await?,
            };
            let id = match session.open(&self.pool, &target, initial).await {
                Err(error) if reused && is_transport_closed(error.kind()) => {
                    // Only the destination has been sent. No application data is replayed.
                    drop(session);
                    session = self.dial(addrs, protector).await?;
                    session.open(&self.pool, &target, initial).await
                }
                result => result,
            }
            .map_err(|_| DialFailure::protocol())?;
            let (front, mut back) = tokio_io::duplex(COPY_CHUNK * 2);
            let pool = self.pool.clone();
            tokio::spawn(async move {
                if session.relay(&pool, id, &mut back).await.is_ok() {
                    pool.park(session);
                }
            });
            Ok(Box::new(front) as BoxStream)
        };
        timeout(IO_TIMEOUT, opened)
            .await
            .unwrap_or(Err(DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::TimedOut,
            }))
    }

    async fn dial(
        &self,
        addrs: &[SocketAddr],
        protector: Option<&SocketProtector>,
    ) -> Result<Session, DialFailure> {
        let tcp = connect_happy_eyeballs(addrs, protector)
            .await
            .map_err(|_| DialFailure::general())?;
        let mut tls = self.tls.wrap_stream(Box::new(tcp)).await?;
        let padding = self.pool.padding.read().clone();
        let length = padding.auth_len().map_err(|_| DialFailure::general())?;
        let mut auth = Vec::with_capacity(34 + length);
        auth.extend_from_slice(&self.auth);
        auth.extend_from_slice(&(length as u16).to_be_bytes());
        auth.resize(34 + length, 0);
        tls.write_all(&auth)
            .await
            .map_err(|_| DialFailure::general())?;
        tls.flush().await.map_err(|_| DialFailure::general())?;
        let (reader, writer) = tokio_io::split(tls);
        Ok(Session {
            reader: FrameReader {
                reader,
                buffer: BytesMut::new(),
            },
            writer: FrameWriter {
                writer,
                padding,
                packet: 0,
            },
            sequence: self.pool.sequence.fetch_add(1, Ordering::Relaxed),
            last_id: 0,
            peer_v2: false,
        })
    }
}

struct Pool {
    padding: RwLock<Arc<Padding>>,
    idle: Mutex<Vec<(u64, Checkout)>>,
    sequence: AtomicU64,
    idle_timeout: Duration,
    check_interval: Duration,
    min_idle: usize,
}
type Checkout = oneshot::Sender<oneshot::Sender<Session>>;

impl Pool {
    async fn take(&self) -> Option<Session> {
        loop {
            let (_, checkout) = self.idle.lock().pop()?;
            let (send, recv) = oneshot::channel();
            if checkout.send(send).is_ok() {
                if let Ok(session) = recv.await {
                    return Some(session);
                }
            }
        }
    }
    fn expire(&self, sequence: u64) -> bool {
        let mut idle = self.idle.lock();
        idle.retain(|(_, sender)| !sender.is_closed());
        if idle.len() <= self.min_idle {
            return false;
        }
        if let Some(position) = idle.iter().position(|(seq, _)| *seq == sequence) {
            idle.remove(position);
        }
        true
    }

    fn park(self: &Arc<Self>, session: Session) {
        if session.last_id == u32::MAX {
            return;
        }
        let (checkout, claim) = oneshot::channel();
        {
            let mut idle = self.idle.lock();
            idle.retain(|(_, sender)| !sender.is_closed());
            let position = idle.partition_point(|(seq, _)| *seq < session.sequence);
            idle.insert(position, (session.sequence, checkout));
            if idle.len() > MAX_IDLE {
                idle.remove(0);
            }
        }
        tokio::spawn(watch_idle(
            session,
            Arc::downgrade(self),
            self.idle_timeout,
            claim,
        ));
    }
}

async fn watch_idle(
    mut session: Session,
    pool: Weak<Pool>,
    idle_timeout: Duration,
    mut claim: oneshot::Receiver<oneshot::Sender<Session>>,
) {
    let expiry = sleep(idle_timeout);
    tokio::pin!(expiry);
    loop {
        tokio::select! {
            biased;
            _ = &mut expiry => {
                let Some(pool) = pool.upgrade() else { break };
                if pool.expire(session.sequence) {
                    break;
                }
                expiry.as_mut().reset(tokio::time::Instant::now() + pool.check_interval);
            },
            accepted = &mut claim => {
                if let Ok(reply) = accepted {
                    let _ = reply.send(session);
                }
                break;
            }
            frame = session.reader.read() => {
                let (Ok(frame), Some(pool)) = (frame, pool.upgrade()) else { break };
                // A locally closed stream can still have data in flight.
                if frame.id == session.last_id
                    && (frame.command == PSH || (frame.command == FIN && frame.data.is_empty()))
                {
                    continue;
                }
                let Ok(action) = session.control(&pool, frame) else { break };
                match action {
                    Action::Ignore => {},
                    Action::Heartbeat(id) => {
                        if write_deadline(session.writer.frame(HEART_RESPONSE, id, &[])).await.is_err() {
                            break;
                        }
                    }
                    _ => break,
                }
            }
        }
    }
}

struct Session {
    reader: FrameReader,
    writer: FrameWriter,
    sequence: u64,
    last_id: u32,
    peer_v2: bool,
}

impl Session {
    async fn open(&mut self, pool: &Pool, target: &[u8], initial: &[u8]) -> io::Result<u32> {
        self.last_id = self.last_id.checked_add(1).ok_or_else(invalid_frame)?;
        let id = self.last_id;
        let mut opening = Vec::new();
        if id == 1 {
            let settings = format!(
                "v=2\nclient=clashnext/{}\npadding-md5={}",
                env!("CARGO_PKG_VERSION"),
                self.writer.padding.md5
            );
            push_frame(&mut opening, SETTINGS, 0, settings.as_bytes());
        }
        push_frame(&mut opening, SYN, id, &[]);
        push_frame(&mut opening, PSH, id, target);
        if !initial.is_empty() {
            push_frame(&mut opening, PSH, id, initial);
        }
        self.writer.packet(opening).await?;
        loop {
            let frame = self.reader.read().await?;
            match self.control(pool, frame)? {
                Action::Ignore => {}
                Action::Heartbeat(id) => self.writer.frame(HEART_RESPONSE, id, &[]).await?,
                Action::Ack if self.peer_v2 => return Ok(id),
                _ => return Err(invalid_frame()),
            }
        }
    }

    fn control(&mut self, pool: &Pool, frame: Frame) -> io::Result<Action> {
        classify(pool, &mut self.peer_v2, self.last_id, frame)
    }

    async fn relay(
        &mut self,
        pool: &Pool,
        id: u32,
        back: &mut tokio_io::DuplexStream,
    ) -> io::Result<()> {
        let (mut upload, mut download) = tokio_io::split(back);
        let (heartbeats, mut heartbeat) = mpsc::channel(8);
        let mut sending = false;
        let write = async {
            let mut buf = [0; COPY_CHUNK];
            loop {
                let (cmd, frame_id, n) = tokio::select! {
                    Some(request) = heartbeat.recv() => (HEART_RESPONSE, request, 0),
                    count = upload.read(&mut buf) => match count? {
                        0 => (FIN, id, 0),
                        n => (PSH, id, n),
                    },
                };
                sending = true;
                write_deadline(self.writer.frame(cmd, frame_id, &buf[..n])).await?;
                sending = false;
                if cmd == FIN {
                    return Ok::<(), io::Error>(());
                }
            }
        };
        let read = async {
            loop {
                let frame = self.reader.read().await?;
                match classify(pool, &mut self.peer_v2, id, frame)? {
                    Action::Ignore => {}
                    Action::Heartbeat(id) => {
                        heartbeats.send(id).await.map_err(|_| invalid_frame())?
                    }
                    Action::Data(payload) => download.write_all(&payload).await?,
                    Action::Close => return Ok::<(), io::Error>(()),
                    Action::Ack => return Err(invalid_frame()),
                }
            }
        };
        tokio::select! {
            result = write => result?,
            result = read => result?,
        }
        // A cancelled TLS write can leave a partial frame on the wire.
        if sending {
            Err(invalid_frame())
        } else {
            Ok(())
        }
    }
}

struct Frame {
    command: u8,
    id: u32,
    data: Bytes,
}

enum Action {
    Ignore,
    Ack,
    Close,
    Data(Bytes),
    Heartbeat(u32),
}

fn classify(pool: &Pool, peer_v2: &mut bool, id: u32, frame: Frame) -> io::Result<Action> {
    let Frame {
        command,
        id: stream,
        data,
    } = frame;
    let empty = data.is_empty();
    match command {
        WASTE => Ok(Action::Ignore),
        SERVER_SETTINGS if stream == 0 && server_version(&data) == Some(2) => {
            *peer_v2 = true;
            Ok(Action::Ignore)
        }
        UPDATE_PADDING if stream == 0 => {
            *pool.padding.write() = Arc::new(Padding::parse(&data)?);
            Ok(Action::Ignore)
        }
        HEART_REQUEST if empty => Ok(Action::Heartbeat(stream)),
        HEART_RESPONSE if empty => Ok(Action::Ignore),
        FIN if stream == id && empty => Ok(Action::Close),
        PSH if stream == id => Ok(Action::Data(data)),
        SYN_ACK if stream == id && empty => Ok(Action::Ack),
        FIN | PSH | SYN_ACK if stream != 0 && stream < id => Ok(Action::Ignore),
        ALERT => Err(invalid_frame()), // The peer's diagnostic text may contain secrets.
        _ => Err(invalid_frame()),
    }
}

fn server_version(data: &[u8]) -> Option<u8> {
    if data.len() > 1024 {
        return None;
    }
    std::str::from_utf8(data)
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("v="))?
        .parse()
        .ok()
}
struct FrameReader {
    reader: ReadHalf<BoxStream>,
    buffer: BytesMut,
}

impl FrameReader {
    // Retain partial reads when a concurrent upload or checkout cancels this call.
    async fn read(&mut self) -> io::Result<Frame> {
        let mut chunk = [0; 4096];
        loop {
            if self.buffer.len() >= HEADER_LEN {
                let length = u16::from_be_bytes([self.buffer[5], self.buffer[6]]) as usize;
                if self.buffer.len() >= HEADER_LEN + length {
                    let command = self.buffer.get_u8();
                    let id = self.buffer.get_u32();
                    self.buffer.advance(2);
                    return Ok(Frame {
                        command,
                        id,
                        data: self.buffer.split_to(length).freeze(),
                    });
                }
            }
            let count = self.reader.read(&mut chunk).await?;
            if count == 0 {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
            self.buffer.extend_from_slice(&chunk[..count]);
        }
    }
}

struct FrameWriter {
    writer: WriteHalf<BoxStream>,
    padding: Arc<Padding>,
    packet: usize,
}

impl FrameWriter {
    async fn frame(&mut self, cmd: u8, id: u32, data: &[u8]) -> io::Result<()> {
        let mut packet = Vec::with_capacity(HEADER_LEN + data.len());
        push_frame(&mut packet, cmd, id, data);
        self.packet(packet).await
    }

    async fn packet(&mut self, packet: Vec<u8>) -> io::Result<()> {
        self.packet = self.packet.saturating_add(1);
        let mut rest = packet.as_slice();
        for &step in self.padding.steps(self.packet) {
            match step {
                Step::Check if rest.is_empty() => break,
                Step::Check => {}
                Step::Range(lo, hi) => {
                    let length = sample(lo, hi)?;
                    if rest.len() > length {
                        self.writer.write_all(&rest[..length]).await?;
                        rest = &rest[length..];
                    } else {
                        let mut padded = rest.to_vec();
                        let padding = if rest.is_empty() {
                            length
                        } else {
                            length.saturating_sub(rest.len() + HEADER_LEN)
                        };
                        if padding > 0 {
                            push_frame(&mut padded, WASTE, 0, &vec![0; padding]);
                        }
                        self.writer.write_all(&padded).await?;
                        rest = &[];
                    }
                    self.writer.flush().await?;
                }
            }
        }
        if !rest.is_empty() {
            self.writer.write_all(rest).await?;
            self.writer.flush().await?;
        }
        Ok(())
    }
}

fn push_frame(out: &mut Vec<u8>, cmd: u8, id: u32, data: &[u8]) {
    out.push(cmd);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(
        &u16::try_from(data.len())
            .expect("bounded AnyTLS frame")
            .to_be_bytes(),
    );
    out.extend_from_slice(data);
}

fn is_transport_closed(kind: io::ErrorKind) -> bool {
    matches!(
        kind,
        io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::NotConnected
    )
}

fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid AnyTLS frame")
}

async fn write_deadline(write: impl Future<Output = io::Result<()>>) -> io::Result<()> {
    timeout(IO_TIMEOUT, write)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

#[derive(Clone, Copy)]
enum Step {
    Check,
    Range(u16, u16),
}

struct Padding {
    md5: String,
    stop: usize,
    rules: Vec<Option<Vec<Step>>>,
}

impl Padding {
    fn parse(raw: &[u8]) -> io::Result<Self> {
        const MAX_RULES: usize = 64;
        if raw.len() > 8192 {
            return Err(invalid_frame());
        }
        let mut stop = None;
        let mut rules = vec![None; MAX_RULES];
        for line in std::str::from_utf8(raw)
            .map_err(|_| invalid_frame())?
            .lines()
        {
            let (key, value) = line.split_once('=').ok_or_else(invalid_frame)?;
            if key == "stop" {
                let end = value
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n <= MAX_RULES)
                    .ok_or_else(invalid_frame)?;
                if stop.replace(end).is_some() {
                    return Err(invalid_frame());
                }
            } else {
                let index = key
                    .parse::<usize>()
                    .ok()
                    .and_then(|i| rules.get_mut(i))
                    .ok_or_else(invalid_frame)?;
                let mut steps = Vec::new();
                for token in value.split(',') {
                    if steps.len() >= 16 {
                        return Err(invalid_frame());
                    }
                    if token == "c" {
                        steps.push(Step::Check);
                        continue;
                    }
                    let (lo, hi) = token.split_once('-').ok_or_else(invalid_frame)?;
                    let lo = lo.parse::<u16>().map_err(|_| invalid_frame())?;
                    let hi = hi.parse::<u16>().map_err(|_| invalid_frame())?;
                    if lo == 0 || lo > hi || hi as usize > COPY_CHUNK {
                        return Err(invalid_frame());
                    }
                    steps.push(Step::Range(lo, hi));
                }
                if index.replace(steps).is_some() {
                    return Err(invalid_frame());
                }
            }
        }
        let stop = stop.ok_or_else(invalid_frame)?;
        if let Some(rule) = &rules[0] {
            if !matches!(rule.as_slice(), [Step::Range(..)]) {
                return Err(invalid_frame());
            }
        }
        Ok(Self {
            md5: hex::encode(Md5::digest(raw)),
            stop,
            rules,
        })
    }

    fn steps(&self, packet: usize) -> &[Step] {
        if packet < self.stop {
            self.rules[packet].as_deref().unwrap_or_default()
        } else {
            &[]
        }
    }

    fn auth_len(&self) -> io::Result<usize> {
        match self.rules[0].as_deref() {
            Some([Step::Range(lo, hi)]) => sample(*lo, *hi),
            _ => Ok(0),
        }
    }
}

fn sample(lo: u16, hi: u16) -> io::Result<usize> {
    if lo == hi {
        return Ok(lo as usize);
    }
    let mut random = [0; 4];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| io::Error::other("AnyTLS random source failed"))?;
    Ok(lo as usize + (u32::from_ne_bytes(random) % u32::from(hi - lo)) as usize)
}

pub(crate) struct AnyTlsUdp {
    reader: AsyncMutex<DatagramReader>,
    writer: AsyncMutex<WriteHalf<BoxStream>>,
}

impl AnyTlsUdp {
    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        if payload.len() > MAX_UDP {
            return Err(DialFailure::protocol());
        }
        let mut wire = Vec::with_capacity(2 + payload.len());
        wire.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        wire.extend_from_slice(payload);
        self.writer
            .lock()
            .await
            .write_all(&wire)
            .await
            .map_err(|_| DialFailure::general())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        self.reader.lock().await.recv().await
    }
}

struct DatagramReader {
    reader: ReadHalf<BoxStream>,
    header: [u8; 2],
    header_read: usize,
    payload: Vec<u8>,
    payload_read: usize,
}

impl DatagramReader {
    async fn recv(&mut self) -> Result<Vec<u8>, DialFailure> {
        while self.header_read < 2 {
            let n = self
                .reader
                .read(&mut self.header[self.header_read..])
                .await
                .map_err(|_| DialFailure::general())?;
            if n == 0 {
                return Err(DialFailure::general());
            }
            self.header_read += n;
        }
        let len = u16::from_be_bytes(self.header) as usize;
        if len > MAX_UDP {
            return Err(DialFailure::protocol());
        }
        self.payload.resize(len, 0);
        while self.payload_read < len {
            let n = self
                .reader
                .read(&mut self.payload[self.payload_read..])
                .await
                .map_err(|_| DialFailure::general())?;
            if n == 0 {
                return Err(DialFailure::general());
            }
            self.payload_read += n;
        }
        self.header_read = 0;
        self.payload_read = 0;
        Ok(std::mem::take(&mut self.payload))
    }
}

#[cfg(test)]
mod tests;
