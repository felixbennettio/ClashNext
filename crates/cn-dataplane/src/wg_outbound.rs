//! WireGuard outbound and the userspace IP stack shared with CONNECT-IP.
use crate::{
    masque::{ConnectIpTunnel, CONNECT_IP_MTU},
    outbound::{ConfigError, DialFailure},
    protocols::{parse_node_endpoint, BoxStream, UpstreamEndpoint},
    telemetry::FailureKind,
    tun::QueueDevice,
    Reply,
};
use cn_ir::{model::OutboundNode, wireguard::OutboundPeerConfig};
use cn_mesh::{Output, Peer};
use ring::rand::{SecureRandom, SystemRandom};
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    socket::{tcp, udp},
    time::{Duration as StackDuration, Instant as StackInstant},
    wire::{HardwareAddress, IpCidr, IpEndpoint},
};
use std::{
    collections::HashMap,
    fmt,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
};
use tokio::{
    io::{duplex, AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    net::UdpSocket,
    sync::{mpsc, oneshot, Mutex, Notify},
    task::JoinHandle,
    time::{interval, timeout, MissedTickBehavior},
};

const COMMAND_LIMIT: usize = 128;
const FLOW_LIMIT: usize = 96;
const PACKET_LIMIT: usize = 32;
const STREAM_BUFFER: usize = 16 * 1024;
const TCP_TIMEOUT: Duration = Duration::from_secs(10);
const UDP_PACKETS_PER_FLOW: usize = 4;
const FIRST_EPHEMERAL: u16 = 49152;

#[derive(Clone)]
pub(crate) struct WireGuardOutbound {
    endpoint: UpstreamEndpoint,
    settings: Arc<OutboundPeerConfig>,
    commands: Arc<Mutex<Option<mpsc::Sender<Command>>>>,
    udp_enabled: bool,
    #[cfg(feature = "direct_edition")]
    generation: Option<(
        cn_mesh::tail_control::ControlUpdates,
        tokio::sync::watch::Receiver<()>,
    )>,
}

impl fmt::Debug for WireGuardOutbound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("WireGuardOutbound")
            .finish_non_exhaustive()
    }
}

impl WireGuardOutbound {
    pub(crate) fn from_node(node: &OutboundNode) -> Result<Self, ConfigError> {
        let endpoint = parse_node_endpoint(node, "WireGuard")?;
        let path = format!("proxies[{}]", node.name);
        let settings = match &endpoint {
            UpstreamEndpoint::DirectDomain { .. } => {
                let mut placeholder = node.clone();
                placeholder.server = "192.0.2.1".to_owned();
                OutboundPeerConfig::try_from(&placeholder)
            }
            _ => OutboundPeerConfig::try_from(node),
        }
        .map_err(|_| ConfigError::new(&path, "invalid WireGuard outbound configuration"))?;
        Peer::from_outbound_config(&settings, 0)
            .map_err(|_| ConfigError::new(path, "invalid WireGuard peer settings"))?;
        Ok(Self {
            endpoint,
            settings: Arc::new(settings),
            commands: Arc::new(Mutex::new(None)),
            udp_enabled: node.udp,
            #[cfg(feature = "direct_edition")]
            generation: None,
        })
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn udp_enabled(&self) -> bool {
        self.udp_enabled
    }

    #[cfg(feature = "direct_edition")]
    pub(crate) fn controlled(
        settings: OutboundPeerConfig,
        udp_enabled: bool,
        updates: cn_mesh::tail_control::ControlUpdates,
        owner: tokio::sync::watch::Receiver<()>,
    ) -> Self {
        Self {
            endpoint: UpstreamEndpoint::Direct(settings.endpoint),
            settings: Arc::new(settings),
            commands: Arc::default(),
            udp_enabled,
            generation: Some((updates, owner)),
        }
    }

    pub(crate) fn local_ip(&self, target: SocketAddr) -> Result<IpAddr, DialFailure> {
        if target.port() == 0
            || target.ip().is_unspecified()
            || target.ip().is_multicast()
            || !self
                .settings
                .allowed_ips
                .iter()
                .any(|net| net.contains(&target.ip()))
        {
            return Err(denied());
        }
        let local = match target.ip() {
            IpAddr::V4(ip) if !ip.is_broadcast() => IpAddr::V4(self.settings.ipv4),
            IpAddr::V6(_) => self.settings.ipv6.map(IpAddr::V6).ok_or_else(denied)?,
            IpAddr::V4(_) => return Err(denied()),
        };
        if local == target.ip() {
            return Err(denied());
        }
        Ok(local)
    }

    async fn actor(
        &self,
        outer: impl Future<Output = Result<(OuterSocket, IpAddr), DialFailure>> + Send,
    ) -> Result<mpsc::Sender<Command>, DialFailure> {
        let mut commands = self.commands.lock().await;
        #[cfg(feature = "direct_edition")]
        if let Some((updates, owner)) = &self.generation {
            if !matches!(updates.has_changed(), Ok(false)) || owner.has_changed().is_err() {
                return Err(denied());
            }
        }
        if let Some(commands) = commands.as_ref().filter(|entry| !entry.is_closed()) {
            return Ok(commands.clone());
        }
        let seed = random_seed()?;
        let index = u32::from_le_bytes([seed[0], seed[1], seed[2], 0]);
        let peer = Peer::from_outbound_config(&self.settings, index)
            .map_err(|_| DialFailure::general())?;
        let addresses =
            std::iter::once(self.settings.ipv4.into()).chain(self.settings.ipv6.map(IpAddr::V6));
        let stack = IpStack::new(usize::from(self.settings.mtu), addresses, seed);
        #[cfg(feature = "direct_edition")]
        let stack = IpStack {
            controlled: self.generation.is_some(),
            ..stack
        };
        let (outer, remote) = outer.await?;
        let (sender, receiver) = mpsc::channel(COMMAND_LIMIT);
        let run = stack.run_wireguard(receiver, peer, remote, outer);
        #[cfg(feature = "direct_edition")]
        let generation = self.generation.clone();
        tokio::spawn(async move {
            #[cfg(feature = "direct_edition")]
            if let Some((mut map, mut owner)) = generation {
                // Dropping the stack closes all live streams and datagram channels.
                tokio::select! { biased; _ = map.changed() => (), _ = owner.changed() => (), _ = run => () }
                return;
            }
            run.await;
        });
        *commands = Some(sender.clone());
        Ok(sender)
    }

    pub(crate) async fn connect_tcp(
        &self,
        target: SocketAddr,
        outer: impl Future<Output = Result<(OuterSocket, IpAddr), DialFailure>> + Send,
    ) -> Result<BoxStream, DialFailure> {
        let local_ip = self.local_ip(target)?;
        let commands = self.actor(outer).await?;
        open_tcp_flow(commands, local_ip, target).await
    }

    pub(crate) async fn connect_udp(
        &self,
        target: SocketAddr,
        outer: impl Future<Output = Result<(OuterSocket, IpAddr), DialFailure>> + Send,
    ) -> Result<TunnelUdp, DialFailure> {
        if !self.udp_enabled {
            return Err(denied());
        }
        let local_ip = self.local_ip(target)?;
        let commands = self.actor(outer).await?;
        open_udp_flow(commands, local_ip, target, usize::from(self.settings.mtu)).await
    }
}

async fn open_tcp_flow(
    commands: mpsc::Sender<Command>,
    local_ip: IpAddr,
    target: SocketAddr,
) -> Result<BoxStream, DialFailure> {
    let (ready, connected) = oneshot::channel();
    commands
        .send(Command::Tcp {
            target,
            local_ip,
            ready,
        })
        .await
        .map_err(|_| DialFailure::general())?;
    let stream = timeout(TCP_TIMEOUT, connected)
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| DialFailure::general())??;
    Ok(Box::new(TunnelStream {
        stream,
        _commands: commands,
    }))
}

async fn open_udp_flow(
    commands: mpsc::Sender<Command>,
    local_ip: IpAddr,
    target: SocketAddr,
    mtu: usize,
) -> Result<TunnelUdp, DialFailure> {
    let (output, incoming) = mpsc::channel(UDP_PACKETS_PER_FLOW);
    let (ready, opened) = oneshot::channel();
    commands
        .send(Command::Udp {
            target,
            local_ip,
            output,
            ready,
        })
        .await
        .map_err(|_| DialFailure::general())?;
    let id = timeout(TCP_TIMEOUT, opened)
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| DialFailure::general())??;
    Ok(TunnelUdp {
        id,
        payload_limit: mtu - if target.is_ipv4() { 28 } else { 48 },
        commands,
        incoming: Mutex::new(incoming),
    })
}

fn random_seed() -> Result<[u8; 8], DialFailure> {
    let mut seed = [0; 8];
    SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| DialFailure::general())?;
    Ok(seed)
}

fn denied() -> DialFailure {
    DialFailure {
        reply: Reply::NotAllowed,
        kind: FailureKind::GeneralFailure,
    }
}

fn timed_out() -> DialFailure {
    DialFailure {
        reply: Reply::HostUnreachable,
        kind: FailureKind::TimedOut,
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "IP tunnel session closed")
}

pub(crate) enum OuterSocket {
    Direct(UdpSocket),
    Relayed {
        input: mpsc::Sender<Vec<u8>>,
        output: mpsc::Receiver<Vec<u8>>,
        worker: JoinHandle<()>,
    },
}

impl OuterSocket {
    pub(crate) fn direct(socket: UdpSocket) -> Self {
        Self::Direct(socket)
    }

    pub(crate) fn relayed(
        input: mpsc::Sender<Vec<u8>>,
        output: mpsc::Receiver<Vec<u8>>,
        worker: JoinHandle<()>,
    ) -> Self {
        Self::Relayed {
            input,
            output,
            worker,
        }
    }

    async fn send(&self, packet: Vec<u8>) -> io::Result<()> {
        match self {
            Self::Direct(socket) => {
                // A timer will retransmit a lost handshake and TCP handles IP loss.
                match timeout(Duration::from_millis(500), socket.send(&packet)).await {
                    Ok(Err(error)) => Err(error),
                    _ => Ok(()),
                }
            }
            Self::Relayed { input, .. } => match input.try_send(packet) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => Ok(()),
                Err(mpsc::error::TrySendError::Closed(_)) => Err(closed()),
            },
        }
    }

    async fn recv(&mut self, out: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Direct(socket) => socket.recv(out).await,
            Self::Relayed { output, .. } => {
                let packet = output.recv().await.ok_or_else(closed)?;
                let len = packet.len().min(out.len());
                out[..len].copy_from_slice(&packet[..len]);
                Ok(len)
            }
        }
    }
}

impl Drop for OuterSocket {
    fn drop(&mut self) {
        if let Self::Relayed { worker, .. } = self {
            worker.abort();
        }
    }
}

struct TunnelStream {
    stream: DuplexStream,
    _commands: mpsc::Sender<Command>,
}

impl AsyncRead for TunnelStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for TunnelStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub(crate) struct TunnelUdp {
    id: u64,
    payload_limit: usize,
    commands: mpsc::Sender<Command>,
    incoming: Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl TunnelUdp {
    pub(crate) async fn send(&self, payload: &[u8]) -> io::Result<usize> {
        if payload.len() > self.payload_limit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "UDP datagram exceeds IP tunnel MTU",
            ));
        }
        let permit = self.commands.reserve().await.map_err(|_| closed())?;
        permit.send(Command::Datagram {
            id: self.id,
            payload: payload.to_vec(),
        });
        Ok(payload.len())
    }

    pub(crate) async fn recv(&self, out: &mut [u8]) -> io::Result<usize> {
        let packet = self.incoming.lock().await.recv().await.ok_or_else(closed)?;
        if packet.len() > out.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "UDP receive buffer is too small",
            ));
        }
        out[..packet.len()].copy_from_slice(&packet);
        Ok(packet.len())
    }
}

enum Command {
    Tcp {
        local_ip: IpAddr,
        target: SocketAddr,
        ready: oneshot::Sender<Result<DuplexStream, DialFailure>>,
    },
    Udp {
        local_ip: IpAddr,
        target: SocketAddr,
        output: mpsc::Sender<Vec<u8>>,
        ready: oneshot::Sender<Result<u64, DialFailure>>,
    },
    Datagram {
        id: u64,
        payload: Vec<u8>,
    },
}

struct TcpFlow {
    socket: SocketHandle,
    started: Instant,
    ready: Option<oneshot::Sender<Result<DuplexStream, DialFailure>>>,
    stream: Option<DuplexStream>,
    local_eof: bool,
    remote_eof: bool,
}

impl TcpFlow {
    fn drive(&mut self, socket: &mut tcp::Socket<'_>, cx: &mut Context<'_>) {
        if let Some(ready) = self.ready.take() {
            if ready.is_closed() {
                socket.abort();
                return;
            }
            match socket.state() {
                tcp::State::Established | tcp::State::CloseWait => {
                    let (actor, caller) = duplex(STREAM_BUFFER);
                    if ready.send(Ok(caller)).is_err() {
                        socket.abort();
                        return;
                    }
                    self.stream = Some(actor);
                }
                tcp::State::Closed => {
                    let _ = ready.send(Err(DialFailure::general()));
                }
                _ if self.started.elapsed() >= TCP_TIMEOUT => {
                    let _ = ready.send(Err(timed_out()));
                    socket.abort();
                }
                _ => self.ready = Some(ready),
            }
        }
        let Some(stream) = &mut self.stream else {
            return;
        };
        if !self.remote_eof && socket.can_recv() {
            let mut broken = false;
            let _ = socket.recv(|data| {
                let bytes = match Pin::new(&mut *stream).poll_write(cx, data) {
                    Poll::Ready(Ok(bytes)) => bytes,
                    Poll::Pending => 0,
                    Poll::Ready(Err(_)) => {
                        broken = true;
                        0
                    }
                };
                (bytes, ())
            });
            if broken {
                socket.abort();
                self.stream = None;
                return;
            }
        }
        if !self.remote_eof && !socket.may_recv() {
            self.remote_eof = true;
            let _ = Pin::new(&mut *stream).poll_shutdown(cx);
        }
        if !self.local_eof && socket.can_send() {
            let mut eof = false;
            let _ = socket.send(|data| {
                let mut read = ReadBuf::new(data);
                match Pin::new(&mut *stream).poll_read(cx, &mut read) {
                    Poll::Ready(Ok(())) => eof = read.filled().is_empty(),
                    Poll::Ready(Err(_)) => eof = true,
                    Poll::Pending => (),
                }
                (read.filled().len(), ())
            });
            if eof {
                self.local_eof = true;
                socket.close();
            }
        }
        // FIN can move the socket to TIME-WAIT while its last payload is still buffered.
        if !socket.is_active() && !socket.may_recv() {
            self.stream = None;
        }
    }
}

struct UdpFlow {
    port: u16,
    socket: SocketHandle,
    target: IpEndpoint,
    output: mpsc::Sender<Vec<u8>>,
}

pub(crate) struct IpStack {
    #[cfg(feature = "direct_edition")]
    controlled: bool,
    interface: Interface,
    device: QueueDevice,
    packets: mpsc::Receiver<Vec<u8>>,
    sockets: SocketSet<'static>,
    started: Instant,
    next_port: u16,
    next_udp: u64,
    tcp: HashMap<u16, TcpFlow>,
    udp: HashMap<u64, UdpFlow>,
}

impl IpStack {
    fn new(mtu: usize, addresses: impl Iterator<Item = IpAddr>, seed: [u8; 8]) -> Self {
        let (output, packets) = mpsc::channel(PACKET_LIMIT);
        let mut device = QueueDevice {
            mtu,
            frame: None,
            output,
        };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = u64::from_le_bytes(seed);
        let mut interface = Interface::new(config, &mut device, StackInstant::from_millis(0));
        interface.update_ip_addrs(|addrs| {
            for address in addresses {
                let prefix = if address.is_ipv4() { 32 } else { 128 };
                addrs
                    .push(IpCidr::new(address.into(), prefix))
                    .expect("at most one local address per address family");
            }
        });
        Self {
            #[cfg(feature = "direct_edition")]
            controlled: false,
            interface,
            device,
            packets,
            sockets: SocketSet::new(Vec::new()),
            started: Instant::now(),
            next_port: FIRST_EPHEMERAL + (u16::from_le_bytes([seed[4], seed[5]]) % 16384),
            next_udp: 0,
            tcp: HashMap::new(),
            udp: HashMap::new(),
        }
    }

    fn local_port(&mut self) -> Result<u16, DialFailure> {
        if self.tcp.len() + self.udp.len() >= FLOW_LIMIT {
            return Err(DialFailure::general());
        }
        loop {
            let port = self.next_port;
            self.next_port = if port == u16::MAX {
                FIRST_EPHEMERAL
            } else {
                port + 1
            };
            if !self.tcp.contains_key(&port) && !self.udp.values().any(|flow| flow.port == port) {
                return Ok(port);
            }
        }
    }

    fn command(&mut self, command: Command) {
        match command {
            Command::Tcp {
                local_ip,
                target,
                ready,
            } => {
                if ready.is_closed() {
                    return;
                }
                let result = self.local_port().and_then(|port| {
                    let mut socket = tcp::Socket::new(
                        tcp::SocketBuffer::new(vec![0; STREAM_BUFFER]),
                        tcp::SocketBuffer::new(vec![0; STREAM_BUFFER]),
                    );
                    socket.set_timeout(Some(StackDuration::from_secs(120)));
                    socket
                        .connect(
                            self.interface.context(),
                            target,
                            SocketAddr::new(local_ip, port),
                        )
                        .map_err(|_| DialFailure::general())?;
                    Ok((port, self.sockets.add(socket)))
                });
                match result {
                    Ok((port, socket)) => {
                        self.tcp.insert(
                            port,
                            TcpFlow {
                                socket,
                                ready: Some(ready),
                                stream: None,
                                started: Instant::now(),
                                local_eof: false,
                                remote_eof: false,
                            },
                        );
                    }
                    Err(error) => {
                        let _ = ready.send(Err(error));
                    }
                }
            }
            Command::Udp {
                local_ip,
                target,
                output,
                ready,
            } => {
                if ready.is_closed() {
                    return;
                }
                let result = self.local_port().and_then(|port| {
                    let id = self
                        .next_udp
                        .checked_add(1)
                        .ok_or_else(DialFailure::general)?;
                    let buffer = || {
                        udp::PacketBuffer::new(
                            vec![udp::PacketMetadata::EMPTY; UDP_PACKETS_PER_FLOW],
                            vec![0; self.device.mtu * UDP_PACKETS_PER_FLOW],
                        )
                    };
                    let mut socket = udp::Socket::new(buffer(), buffer());
                    socket
                        .bind(SocketAddr::new(local_ip, port))
                        .map_err(|_| DialFailure::general())?;
                    self.next_udp = id;
                    self.udp.insert(
                        id,
                        UdpFlow {
                            port,
                            socket: self.sockets.add(socket),
                            target: target.into(),
                            output,
                        },
                    );
                    Ok(id)
                });
                let _ = ready.send(result);
            }
            Command::Datagram { id, payload } => {
                if let Some(flow) = self.udp.get(&id) {
                    let socket = self.sockets.get_mut::<udp::Socket>(flow.socket);
                    let _ = socket.send_slice(&payload, flow.target);
                }
            }
        }
    }

    fn poll(&mut self) {
        let now = StackInstant::from_millis(self.started.elapsed().as_millis() as i64);
        self.interface
            .poll(now, &mut self.device, &mut self.sockets);
        self.device.frame = None;
    }

    fn drive_streams(&mut self, wake: &Waker) {
        let mut cx = Context::from_waker(wake);
        let sockets = &mut self.sockets;
        self.tcp.retain(|_, flow| {
            let socket = sockets.get_mut::<tcp::Socket>(flow.socket);
            flow.drive(socket, &mut cx);
            if socket.state() == tcp::State::Closed
                && socket.local_endpoint().is_none()
                && (flow.stream.is_none() || !socket.may_recv())
            {
                sockets.remove(flow.socket);
                return false;
            }
            true
        });
        self.udp.retain(|_, flow| {
            if flow.output.is_closed() {
                sockets.remove(flow.socket);
                return false;
            }
            let socket = sockets.get_mut::<udp::Socket>(flow.socket);
            while let Ok((bytes, metadata)) = socket.recv() {
                if metadata.endpoint == flow.target {
                    if let Ok(permit) = flow.output.try_reserve() {
                        permit.send(bytes.to_vec());
                    }
                }
            }
            true
        });
    }

    fn spawn_masque(tunnel: ConnectIpTunnel) -> Result<mpsc::Sender<Command>, DialFailure> {
        let stack = Self::new(
            CONNECT_IP_MTU,
            std::iter::once(tunnel.local_ip()),
            random_seed()?,
        );
        let (sender, receiver) = mpsc::channel(COMMAND_LIMIT);
        tokio::spawn(stack.run_masque(receiver, tunnel));
        Ok(sender)
    }

    pub(crate) async fn open_masque_tcp(
        tunnel: ConnectIpTunnel,
        target: SocketAddr,
    ) -> Result<BoxStream, DialFailure> {
        let local = tunnel.local_ip();
        open_tcp_flow(Self::spawn_masque(tunnel)?, local, target).await
    }

    pub(crate) async fn open_masque_udp(
        tunnel: ConnectIpTunnel,
        target: SocketAddr,
    ) -> Result<TunnelUdp, DialFailure> {
        let local = tunnel.local_ip();
        open_udp_flow(Self::spawn_masque(tunnel)?, local, target, CONNECT_IP_MTU).await
    }

    async fn run_masque(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut tunnel: ConnectIpTunnel,
    ) {
        // Each CONNECT-IP stack opens one socket, using its first local port.
        let local_port = self.next_port;
        let mut tick = interval(Duration::from_millis(20));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let ready = Arc::new(Ready(Notify::new()));
        let waker = Waker::from(Arc::clone(&ready));
        'actor: loop {
            tokio::select! {
                incoming = tunnel.recv(local_port) => {
                    let Ok(packet) = incoming else { break; };
                    self.device.frame = Some(packet);
                    self.poll();
                }
                command = commands.recv() => {
                    let Some(command) = command else { break; };
                    self.command(command);
                }
                _ = ready.0.notified() => {}
                _ = tick.tick() => {}
            }
            self.drive_streams(&waker);
            self.poll();
            while let Ok(packet) = self.packets.try_recv() {
                if !matches!(
                    timeout(Duration::from_secs(3), tunnel.send(&packet, local_port)).await,
                    Ok(Ok(()))
                ) {
                    break 'actor;
                }
            }
        }
    }

    async fn run_wireguard(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        mut peer: Peer,
        remote: IpAddr,
        mut outer: OuterSocket,
    ) {
        let mut wire = vec![0; 65508];
        let mut tick = interval(Duration::from_millis(20));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut maintenance = interval(Duration::from_millis(250));
        maintenance.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let ready = Arc::new(Ready(Notify::new()));
        let waker = Waker::from(Arc::clone(&ready));
        'actor: loop {
            tokio::select! {
                command = commands.recv() => {
                    let Some(command) = command else { break; };
                    self.command(command);
                }
                incoming = outer.recv(&mut wire) => {
                    let Ok(length) = incoming else { break; };
                    let result = OwnedOutput::from_peer(peer.receive(remote, &wire[..length]));
                    if self.emit(result, &mut peer, &outer).await.is_err() { break; }
                    for _ in 0..PACKET_LIMIT {
                        let result = OwnedOutput::from_peer(peer.drain());
                        if matches!(result, OwnedOutput::Idle) { break; }
                        if self.emit(result, &mut peer, &outer).await.is_err() { break 'actor; }
                    }
                }
                _ = ready.0.notified() => {}
                _ = tick.tick(), if !self.tcp.is_empty() || !self.udp.is_empty() => {}
                _ = maintenance.tick() => {
                    let result = OwnedOutput::from_peer(peer.tick());
                    if self.emit(result, &mut peer, &outer).await.is_err() { break; }
                }
            }
            self.drive_streams(&waker);
            self.poll();
            while let Ok(packet) = self.packets.try_recv() {
                #[cfg(feature = "direct_edition")]
                if self.controlled && !self.permits_flow_packet(&packet, false) {
                    continue;
                }
                let result = OwnedOutput::from_peer(peer.send(&packet));
                if self.emit(result, &mut peer, &outer).await.is_err() {
                    break 'actor;
                }
            }
        }
    }

    /// Admit only the exact bidirectional tuples of locally authorized flows. In
    /// particular, an exit peer's broad AllowedIPs cannot inject unrelated traffic.
    #[cfg(feature = "direct_edition")]
    fn permits_flow_packet(&self, packet: &[u8], incoming: bool) -> bool {
        let Some((proto, source, destination)) = crate::tail::packet_tuple(packet) else {
            return false;
        };
        let (local, remote) = if incoming {
            (destination, source)
        } else {
            (source, destination)
        };
        match proto {
            6 => self.tcp.get(&local.port()).is_some_and(|flow| {
                let socket = self.sockets.get::<tcp::Socket>(flow.socket);
                socket.local_endpoint() == Some(local.into())
                    && socket.remote_endpoint() == Some(remote.into())
            }),
            17 => self.udp.values().any(|flow| {
                let bound = self.sockets.get::<udp::Socket>(flow.socket).endpoint();
                bound.port == local.port()
                    && bound.addr == Some(local.ip().into())
                    && flow.target == remote.into()
            }),
            _ => false,
        }
    }

    async fn emit(
        &mut self,
        result: OwnedOutput,
        peer: &mut Peer,
        outer: &OuterSocket,
    ) -> io::Result<()> {
        match result {
            OwnedOutput::Idle => (),
            OwnedOutput::Tunnel(packet) => {
                #[cfg(feature = "direct_edition")]
                if self.controlled && !self.permits_flow_packet(&packet, true) {
                    return Ok(());
                }
                self.device.frame = Some(packet);
                self.poll();
            }
            OwnedOutput::Network(packet) => {
                for junk in peer.take_junk() {
                    outer.send(junk).await?;
                }
                outer.send(packet).await?;
            }
        }
        Ok(())
    }
}

struct Ready(Notify);
impl Wake for Ready {
    fn wake(self: Arc<Self>) {
        self.0.notify_one();
    }
    fn wake_by_ref(self: &Arc<Self>) {
        self.0.notify_one();
    }
}

enum OwnedOutput {
    Idle,
    Network(Vec<u8>),
    Tunnel(Vec<u8>),
}

impl OwnedOutput {
    fn from_peer(result: Result<Output<'_>, cn_mesh::Error>) -> Self {
        match result {
            Ok(Output::Network(packet)) => Self::Network(packet.to_vec()),
            Ok(Output::Tunnel(packet)) => Self::Tunnel(packet.to_vec()),
            Ok(Output::Idle) | Err(_) => Self::Idle,
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
