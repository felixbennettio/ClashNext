//! Packet-queue L3 ingress with transparent TCP termination and bounded UDP flows.
use crate::{
    runtime::ProxyRuntime, sniff::peek_and_sniff, tun_udp::forward_udp_flow, Host, PrefixedStream,
    Request,
};
use parking_lot::Mutex;
use ring::rand::{SecureRandom, SystemRandom};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken},
    socket::tcp::{Socket, SocketBuffer, State},
    time::{Duration as StackDuration, Instant as StackInstant},
    wire::{HardwareAddress, IpCidr, Ipv4Address, TcpPacket},
};
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};
use tokio::{
    io::{
        self as async_io, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf,
    },
    runtime::Handle,
    sync::{mpsc, oneshot, Notify},
    task::JoinHandle,
    time::{interval, timeout, MissedTickBehavior},
};

const PACKET_QUEUE: usize = 128;
const TCP_LIMIT: usize = 96;
const UDP_LIMIT: usize = 96;
const UDP_QUEUE: usize = 8;
const TCP_BUFFER: usize = 8192;
const UDP_IDLE: Duration = Duration::from_secs(60);
const SYN_DEADLINE: Duration = Duration::from_secs(10);

/// Queue operations are bounded and never wait for packet processing or sockets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueueError {
    Again,
    Invalid,
    Closed,
}

pub struct UserspaceTunEngine {
    mtu: usize,
    input: mpsc::Sender<Vec<u8>>,
    output: Mutex<mpsc::Receiver<Vec<u8>>>,
    memory_pressure: Arc<Notify>,
    task: JoinHandle<()>,
}

impl UserspaceTunEngine {
    pub fn start(runtime: Arc<ProxyRuntime>, mtu: u16, executor: &Handle) -> io::Result<Self> {
        let mtu = usize::from(mtu);
        if !(1280..=9000).contains(&mtu) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TUN MTU",
            ));
        }
        let (input, incoming) = mpsc::channel(PACKET_QUEUE);
        let (outgoing, output) = mpsc::channel(PACKET_QUEUE);
        let memory_pressure = Arc::new(Notify::new());
        let stack = Stack::new(runtime, mtu, outgoing)?;
        let task = executor.spawn(stack.run(incoming, Arc::clone(&memory_pressure)));
        Ok(Self {
            mtu,
            input,
            output: Mutex::new(output),
            memory_pressure,
            task,
        })
    }

    pub fn send_packet(&self, packet: &[u8]) -> Result<(), QueueError> {
        if packet.len() < 20 || packet.len() > self.mtu {
            return Err(QueueError::Invalid);
        }
        let permit = self.input.try_reserve().map_err(|err| match err {
            mpsc::error::TrySendError::Full(_) => QueueError::Again,
            mpsc::error::TrySendError::Closed(_) => QueueError::Closed,
        })?;
        permit.send(packet.to_vec());
        Ok(())
    }

    /// `out` must be at least the configured MTU so short buffers cannot drop frames.
    pub fn recv_packet(&self, out: &mut [u8]) -> Result<usize, QueueError> {
        if out.len() < self.mtu {
            return Err(QueueError::Invalid);
        }
        let mut rx = self.output.try_lock().ok_or(QueueError::Again)?;
        let packet = rx.try_recv().map_err(|err| match err {
            mpsc::error::TryRecvError::Empty => QueueError::Again,
            mpsc::error::TryRecvError::Disconnected => QueueError::Closed,
        })?;
        out[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }

    pub fn on_memory_warning(&self) -> Result<(), QueueError> {
        if self.task.is_finished() {
            return Err(QueueError::Closed);
        }
        self.memory_pressure.notify_one();
        Ok(())
    }
}

impl Drop for UserspaceTunEngine {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    source: SocketAddr,
    destination: SocketAddr,
}

struct TcpFlow {
    handle: SocketHandle,
    created: Instant,
    bridge: Option<Bridge>,
}

struct Bridge {
    stream: DuplexStream,
    task: JoinHandle<()>,
    result: oneshot::Receiver<io::Result<()>>,
    client_finished: bool,
    remote_finished: bool,
    task_succeeded: bool,
}

impl Drop for Bridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct UdpFlow {
    input: mpsc::Sender<Vec<u8>>,
    task: JoinHandle<()>,
    last_used: Instant,
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Stack {
    runtime: Arc<ProxyRuntime>,
    device: QueueDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    started: Instant,
    tcp: HashMap<FlowKey, TcpFlow>,
    udp: HashMap<FlowKey, UdpFlow>,
}

const ANY_IP_GATEWAY: Ipv4Address = Ipv4Address::new(192, 0, 2, 1);

impl Stack {
    fn new(
        runtime: Arc<ProxyRuntime>,
        mtu: usize,
        output: mpsc::Sender<Vec<u8>>,
    ) -> io::Result<Self> {
        let mut seed = [0; 8];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| io::Error::other("TUN entropy unavailable"))?;
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = u64::from_ne_bytes(seed);
        let mut device = QueueDevice {
            mtu,
            frame: None,
            output,
        };
        let mut iface = Interface::new(config, &mut device, StackInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(ANY_IP_GATEWAY.into(), 32))
                .expect("one interface address");
        });
        iface
            .routes_mut()
            .add_default_ipv4_route(ANY_IP_GATEWAY)
            .expect("one interface route");
        iface.set_any_ip(true);
        Ok(Self {
            runtime,
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            started: Instant::now(),
            tcp: HashMap::new(),
            udp: HashMap::new(),
        })
    }

    async fn run(mut self, mut input: mpsc::Receiver<Vec<u8>>, memory_pressure: Arc<Notify>) {
        let mut ticks = interval(Duration::from_millis(10));
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut reap = interval(Duration::from_secs(1));
        reap.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let waker = Waker::from(Arc::new(TickWake));
        loop {
            tokio::select! {
                packet = input.recv() => {
                    let Some(packet) = packet else { break; };
                    self.ingress(packet);
                }
                _ = ticks.tick(), if !self.tcp.is_empty() => {}
                _ = reap.tick(), if !self.udp.is_empty() => {
                    self.udp.retain(|_, flow| {
                        !flow.task.is_finished() && flow.last_used.elapsed() < UDP_IDLE
                    });
                }
                _ = memory_pressure.notified() => {
                    self.udp.clear();
                    self.runtime.on_memory_warning();
                }
            }
            self.drive_tcp(&waker);
        }
    }

    fn poll_stack(&mut self) {
        let now = StackInstant::from_millis(self.started.elapsed().as_millis() as i64);
        self.iface.poll(now, &mut self.device, &mut self.sockets);
        // When the egress queue is saturated, TCP's peer can retransmit this ingress frame.
        self.device.frame = None;
    }

    fn ingress(&mut self, packet: Vec<u8>) {
        let Some(ip) = IpPacket::parse(&packet) else {
            return;
        };
        match ip.protocol {
            6 => {
                let Ok(tcp) = TcpPacket::new_checked(ip.payload) else {
                    return;
                };
                let key = ip.flow(tcp.src_port(), tcp.dst_port());
                if !key.valid() || !tcp.verify_checksum(&ip.source.into(), &ip.destination.into()) {
                    return;
                }
                let new_flow = !self.tcp.contains_key(&key);
                if new_flow {
                    if !tcp.syn()
                        || tcp.ack()
                        || tcp.rst()
                        || tcp.fin()
                        || self.tcp.len() >= TCP_LIMIT
                    {
                        return;
                    }
                    if self
                        .runtime
                        .drop_tun_open(key.destination, key.source.port(), "tcp")
                    {
                        return;
                    }
                    let mut socket = Socket::new(
                        SocketBuffer::new(vec![0; TCP_BUFFER]),
                        SocketBuffer::new(vec![0; TCP_BUFFER]),
                    );
                    if socket.listen(key.destination).is_err() {
                        return;
                    }
                    socket.set_timeout(Some(StackDuration::from_secs(120)));
                    self.tcp.insert(
                        key,
                        TcpFlow {
                            handle: self.sockets.add(socket),
                            created: Instant::now(),
                            bridge: None,
                        },
                    );
                }
                // smoltcp 0.11 applies AnyIP only to IPv4. For IPv6, admit the
                // exact destination of the current packet for address filtering.
                self.iface.update_ip_addrs(|addrs| {
                    addrs.truncate(1);
                    if ip.destination.is_ipv6() {
                        addrs
                            .push(IpCidr::new(ip.destination.into(), 128))
                            .expect("second interface address");
                    }
                });
                self.device.frame = Some(packet);
                self.poll_stack();
                if let Some(flow) = self.tcp.get(&key) {
                    if self.sockets.get::<Socket>(flow.handle).is_listening() {
                        let handle = flow.handle;
                        self.tcp.remove(&key);
                        self.sockets.remove(handle);
                    }
                }
            }
            17 => {
                if let Some((key, payload)) = ip.udp() {
                    self.ingress_udp(key, payload);
                }
            }
            _ => {}
        }
    }

    fn ingress_udp(&mut self, key: FlowKey, payload: &[u8]) {
        if let Some(flow) = self.udp.get_mut(&key) {
            if !flow.input.is_closed() {
                if let Ok(permit) = flow.input.try_reserve() {
                    permit.send(payload.to_vec());
                    flow.last_used = Instant::now();
                }
                return;
            }
        }
        if self
            .runtime
            .drop_tun_open(key.destination, key.source.port(), "udp")
        {
            return;
        }
        self.udp.remove(&key);
        if self.udp.len() == UDP_LIMIT {
            let oldest = self
                .udp
                .iter()
                .min_by_key(|(_, flow)| flow.last_used)
                .map(|(key, _)| *key);
            if let Some(oldest) = oldest {
                self.udp.remove(&oldest);
            }
        }
        let (input, incoming) = mpsc::channel(UDP_QUEUE);
        if input.try_send(payload.to_vec()).is_err() {
            return;
        }
        let task = tokio::spawn(forward_udp_flow(
            Arc::clone(&self.runtime),
            key.source,
            key.destination,
            incoming,
            self.device.output.clone(),
            self.device.mtu,
        ));
        self.udp.insert(
            key,
            UdpFlow {
                input,
                task,
                last_used: Instant::now(),
            },
        );
    }

    fn drive_tcp(&mut self, waker: &Waker) {
        if self.tcp.is_empty() {
            return;
        }
        let mut context = Context::from_waker(waker);
        for (key, flow) in &mut self.tcp {
            let socket = self.sockets.get_mut::<Socket>(flow.handle);
            match socket.state() {
                State::Closed | State::TimeWait => {
                    flow.bridge = None;
                    continue;
                }
                State::SynReceived if flow.created.elapsed() >= SYN_DEADLINE => {
                    socket.abort();
                    continue;
                }
                State::Established | State::CloseWait if flow.bridge.is_none() => {
                    flow.bridge = Some(Bridge::start(Arc::clone(&self.runtime), *key));
                }
                _ => {}
            }
            if let Some(bridge) = &mut flow.bridge {
                bridge.pump(socket, &mut context);
            }
        }
        self.poll_stack();
        let sockets = &mut self.sockets;
        self.tcp.retain(|_, flow| {
            let socket = sockets.get::<Socket>(flow.handle);
            if socket.state() == State::Closed && socket.local_endpoint().is_none() {
                sockets.remove(flow.handle);
                return false;
            }
            true
        });
    }
}

// The TCP actor polls bridge I/O on its active-flow tick. DuplexStream still
// wakes the upstream task immediately when the actor reads or writes its half.
struct TickWake;
impl Wake for TickWake {
    fn wake(self: Arc<Self>) {}
}

impl Bridge {
    fn start(runtime: Arc<ProxyRuntime>, key: FlowKey) -> Self {
        let (stream, client) = async_io::duplex(TCP_BUFFER);
        let (result_tx, result) = oneshot::channel();
        let task = tokio::spawn(async move {
            let result = forward_tcp(client, runtime, key).await;
            let _ = result_tx.send(result);
        });
        Self {
            stream,
            task,
            result,
            client_finished: false,
            remote_finished: false,
            task_succeeded: false,
        }
    }

    fn pump(&mut self, socket: &mut Socket<'_>, cx: &mut Context<'_>) {
        if !self.task_succeeded {
            match self.result.try_recv() {
                Ok(Ok(())) => self.task_succeeded = true,
                Err(oneshot::error::TryRecvError::Empty) => {}
                Ok(Err(_)) | Err(oneshot::error::TryRecvError::Closed) => {
                    socket.abort();
                    return;
                }
            }
        }
        if !self.client_finished && !self.task_succeeded {
            if socket.can_recv() {
                let mut failed = false;
                let _ = socket.recv(|buf| {
                    let n = match Pin::new(&mut self.stream).poll_write(cx, buf) {
                        Poll::Ready(Ok(n)) => n,
                        Poll::Ready(Err(_)) => {
                            failed = true;
                            0
                        }
                        Poll::Pending => 0,
                    };
                    (n, ())
                });
                if failed {
                    // The task owns the outcome. Let the next tick retrieve it.
                    self.client_finished = true;
                }
            }
            if !socket.may_recv() {
                self.client_finished = true;
                let _ = Pin::new(&mut self.stream).poll_shutdown(cx);
            }
        }
        if !self.remote_finished && socket.can_send() {
            let mut eof = false;
            let _ = socket.send(|buf| {
                let mut read = ReadBuf::new(buf);
                match Pin::new(&mut self.stream).poll_read(cx, &mut read) {
                    Poll::Ready(Ok(())) => eof = read.filled().is_empty(),
                    Poll::Ready(Err(_)) => eof = true,
                    Poll::Pending => {}
                }
                (read.filled().len(), ())
            });
            if eof {
                self.remote_finished = true;
                socket.close();
            }
        }
    }
}

async fn forward_tcp(
    mut client: DuplexStream,
    runtime: Arc<ProxyRuntime>,
    key: FlowKey,
) -> io::Result<()> {
    if key.destination.port() == 53 {
        let dns = runtime
            .dns()
            .ok_or_else(|| io::Error::other("TUN DNS is disabled"))?;
        loop {
            let result = timeout(Duration::from_secs(5), async {
                let mut prefix = [0; 2];
                if client.read(&mut prefix[..1]).await? == 0 {
                    return Ok::<_, io::Error>(false);
                }
                client.read_exact(&mut prefix[1..]).await?;
                let len = usize::from(u16::from_be_bytes(prefix));
                if !(12..=65507).contains(&len) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid DNS frame length",
                    ));
                }
                let mut query = vec![0; len];
                client.read_exact(&mut query).await?;
                let answer = dns.resolve_packet(&query, None).await?;
                let len = u16::try_from(answer.len())
                    .map_err(|_| io::Error::other("oversized DNS answer"))?;
                client.write_u16(len).await?;
                client.write_all(&answer).await?;
                Ok(true)
            })
            .await;
            match result {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => return Ok(()),
                Ok(Err(err)) => return Err(err),
                Err(_) => return Err(io::ErrorKind::TimedOut.into()),
            }
        }
    }

    let mut session = runtime.telemetry().enter_session();
    let destination = key.destination;
    let (prefix, domain) = if runtime.sniff_enabled() && !runtime.is_fake_ip(destination.ip()) {
        peek_and_sniff(&mut client, 8192, Duration::from_millis(250)).await?
    } else {
        (Vec::new(), None)
    };
    let request = Request {
        host: Host::Ip(destination.ip()),
        port: destination.port(),
    };
    let (mut upstream, _) = timeout(
        Duration::from_secs(10),
        runtime.connect_request_with_sniff(
            request,
            domain.as_deref(),
            key.source.port(),
            &mut session,
        ),
    )
    .await
    .map_err(|_| io::ErrorKind::TimedOut)?
    .map_err(|_| io::Error::other("TUN TCP outbound unavailable"))?;
    let mut cancel = session.cancel_receiver();
    let mut client = session.wrap_session_stream(PrefixedStream::new(prefix, client));
    tokio::select! {
        result = async_io::copy_bidirectional(&mut client, &mut upstream) => result.map(|_| ()),
        _ = cancel.changed() => Err(io::ErrorKind::Interrupted.into()),
    }
}

pub(crate) struct QueueDevice {
    pub(crate) mtu: usize,
    pub(crate) frame: Option<Vec<u8>>,
    pub(crate) output: mpsc::Sender<Vec<u8>>,
}

pub(crate) struct Ingress(Vec<u8>);
pub(crate) struct Egress<'a>(mpsc::Permit<'a, Vec<u8>>);

impl Device for QueueDevice {
    type RxToken<'a> = Ingress;
    type TxToken<'a> = Egress<'a>;

    fn receive(&mut self, _: StackInstant) -> Option<(Ingress, Egress<'_>)> {
        let permit = self.output.try_reserve().ok()?;
        Some((Ingress(self.frame.take()?), Egress(permit)))
    }

    fn transmit(&mut self, _: StackInstant) -> Option<Egress<'_>> {
        self.output.try_reserve().ok().map(Egress)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

impl RxToken for Ingress {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(mut self, f: F) -> R {
        f(&mut self.0)
    }
}

impl TxToken for Egress<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let result = f(&mut packet);
        self.0.send(packet);
        result
    }
}

pub(crate) struct IpPacket<'a> {
    pub(crate) source: IpAddr,
    pub(crate) destination: IpAddr,
    pub(crate) protocol: u8,
    pub(crate) payload: &'a [u8],
}

fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}

impl<'a> IpPacket<'a> {
    pub(crate) fn parse(bytes: &'a [u8]) -> Option<Self> {
        let version = bytes.first()? >> 4;
        let ip = match version {
            4 if bytes.len() >= 20 => {
                let header = usize::from(bytes[0] & 0xf) * 4;
                if header < 20
                    || header > bytes.len()
                    || usize::from(word(bytes, 2)) != bytes.len()
                    || word(bytes, 6) & !0x4000 != 0
                    || checksum(sum_words(&bytes[..header])) != 0
                {
                    return None;
                }
                let addr = |at| {
                    Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[at..at + 4]).expect("IPv4 address"))
                };
                Self {
                    source: addr(12).into(),
                    destination: addr(16).into(),
                    protocol: bytes[9],
                    payload: &bytes[header..],
                }
            }
            6 if bytes.len() >= 40 && usize::from(word(bytes, 4)) == bytes.len() - 40 => {
                let addr = |at| {
                    Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[at..at + 16]).expect("IPv6 address"))
                };
                // TUN accepts unfragmented IPv6 TCP and UDP with a base header.
                Self {
                    source: addr(8).into(),
                    destination: addr(24).into(),
                    protocol: bytes[6],
                    payload: &bytes[40..],
                }
            }
            _ => return None,
        };
        (unicast(ip.source) && unicast(ip.destination)).then_some(ip)
    }

    fn flow(&self, source_port: u16, destination_port: u16) -> FlowKey {
        FlowKey {
            source: SocketAddr::new(self.source, source_port),
            destination: SocketAddr::new(self.destination, destination_port),
        }
    }

    fn udp(&self) -> Option<(FlowKey, &'a [u8])> {
        let bytes = self.payload;
        if bytes.len() < 8 || usize::from(word(bytes, 4)) != bytes.len() {
            return None;
        }
        if word(bytes, 6) == 0 {
            if self.source.is_ipv6() {
                return None;
            }
        } else if udp_checksum(self.source, self.destination, bytes) != 0 {
            return None;
        }
        let key = self.flow(word(bytes, 0), word(bytes, 2));
        key.valid().then_some((key, &bytes[8..]))
    }
}

impl FlowKey {
    fn valid(self) -> bool {
        self.source.port() != 0 && self.destination.port() != 0
    }
}

fn unicast(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !ip.is_broadcast() && !ip.is_multicast() && ip.octets()[0] != 0,
        IpAddr::V6(ip) => {
            !ip.is_unspecified() && !ip.is_multicast() && ip.to_ipv4_mapped().is_none()
        }
    }
}

fn sum_words(bytes: &[u8]) -> u32 {
    let mut pairs = bytes.chunks_exact(2);
    let sum: u32 = pairs
        .by_ref()
        .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
        .sum();
    sum + pairs
        .remainder()
        .first()
        .map_or(0, |byte| u32::from(*byte) << 8)
}

fn checksum(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_checksum(source: IpAddr, destination: IpAddr, udp: &[u8]) -> u16 {
    let addresses = match (source, destination) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sum_words(&s.octets()) + sum_words(&d.octets()),
        (IpAddr::V6(s), IpAddr::V6(d)) => sum_words(&s.octets()) + sum_words(&d.octets()),
        _ => unreachable!("mismatched IP families"),
    };
    checksum(addresses + 17 + udp.len() as u32 + sum_words(udp))
}

pub(crate) fn encode_udp_reply(
    source: SocketAddr,
    destination: SocketAddr,
    data: &[u8],
    mtu: usize,
) -> Option<Vec<u8>> {
    let header = match (destination.ip(), source.ip()) {
        (IpAddr::V4(_), IpAddr::V4(_)) => 20,
        (IpAddr::V6(_), IpAddr::V6(_)) => 40,
        _ => return None,
    };
    let len = data.len().checked_add(header + 8)?;
    if len > mtu || len > usize::from(u16::MAX) {
        return None;
    }
    let mut packet = vec![0; len];
    match (destination.ip(), source.ip()) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
            packet[6] = 0x40;
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&src.octets());
            packet[16..20].copy_from_slice(&dst.octets());
            let check = checksum(sum_words(&packet[..header]));
            packet[10..12].copy_from_slice(&check.to_be_bytes());
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&((len - header) as u16).to_be_bytes());
            packet[6] = 17;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&src.octets());
            packet[24..40].copy_from_slice(&dst.octets());
        }
        _ => return None,
    }
    let udp = &mut packet[header..];
    udp[..2].copy_from_slice(&destination.port().to_be_bytes());
    udp[2..4].copy_from_slice(&source.port().to_be_bytes());
    udp[4..6].copy_from_slice(&((len - header) as u16).to_be_bytes());
    udp[8..].copy_from_slice(data);
    let check = udp_checksum(destination.ip(), source.ip(), udp);
    udp[6..8].copy_from_slice(&(if check == 0 { u16::MAX } else { check }).to_be_bytes());
    Some(packet)
}

#[cfg(test)]
mod tests;
