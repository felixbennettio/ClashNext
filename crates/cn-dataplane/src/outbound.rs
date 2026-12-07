//! Validated outbound table, policy groups (`Select` / `Fallback` / `UrlTest`),
//! `dialer-proxy` chain validation and native outbound dispatch.

use crate::{
    anytls::AnyTlsUpstream,
    bootstrap::{bind_protected_udp, connect_tcp_addr, SocketProtector},
    hysteria1::Hysteria1Upstream,
    hysteria2::Hysteria2Upstream,
    juicity::JuicityUpstream,
    masque::MasqueUpstream,
    naive::NaiveUpstream,
    protocols::{
        bind_udp_matching, encode_socks5_target, parse_node_endpoint, udp_reply_payload_offset,
        BoxStream, HttpConnectUpstream, ShadowsocksUpstream, TrojanUpstream, UpstreamEndpoint,
        VlessUpstream, UDP_BUFFER_LEN,
    },
    shadowtls::ShadowTls,
    snell::SnellUpstream,
    socks4::Socks4Upstream,
    ss2022::{is_ss2022_cipher, Shadowsocks2022Upstream},
    ssh::SshUpstream,
    telemetry::{FailureKind, Telemetry},
    tuic::TuicUpstream,
    vmess::VmessUpstream,
    wg_outbound::WireGuardOutbound,
    Reply,
};
use cn_dns::resolver::webpki_root_store;
use cn_ir::model::{
    GroupKind, IrProfile, OutboundGroup, OutboundNode, OutboundSettings, RoutingMode,
};
use rustls::RootCertStore;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};
use thiserror::Error;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
};

const VERSION: u8 = 5;
const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;
const NO_AUTH: u8 = 0;
const USER_PASS_AUTH: u8 = 2;
const AUTH_VERSION: u8 = 1;
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;
const MAX_GROUP_DEPTH: usize = 32;
pub(crate) const MAX_CHAIN_HOPS: usize = 8;
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{path}: {reason}")]
pub struct ConfigError {
    pub path: String,
    pub reason: &'static str,
}

impl ConfigError {
    pub(crate) fn new(path: impl Into<String>, reason: &'static str) -> Self {
        Self {
            path: path.into(),
            reason,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SelectionError {
    #[error("unknown proxy group `{0}`")]
    UnknownGroup(String),
    #[error("group `{0}` does not support manual selection")]
    NotSelectable(String),
    #[error("member `{member}` is not in group `{group}`")]
    InvalidMember { group: String, member: String },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetHost<'a> {
    Ip(IpAddr),
    Domain(&'a str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TargetAddr<'a> {
    pub host: TargetHost<'a>,
    pub port: u16,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Socks5Credentials {
    username: String,
    password: String,
}

impl fmt::Debug for Socks5Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Socks5Credentials([redacted])")
    }
}

#[derive(Clone)]
pub struct Socks5Upstream {
    endpoint: UpstreamEndpoint,
    auth: Option<Socks5Credentials>,
    udp_enabled: bool,
    #[cfg(feature = "direct_edition")]
    bridge_alive: Option<tokio::sync::watch::Receiver<()>>,
    #[cfg(feature = "direct_edition")]
    bridge_udp: Option<Arc<ShadowsocksUpstream>>,
    #[cfg(feature = "direct_edition")]
    pub(crate) snell_quic: Option<Arc<crate::snell::quic::Upstream>>,
}

impl fmt::Debug for Socks5Upstream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Socks5Upstream")
            .field("endpoint", &self.endpoint)
            .field("udp", &self.supports_udp())
            .finish_non_exhaustive()
    }
}

pub(crate) struct Socks5UdpSession {
    pub(crate) socket: UdpSocket,
    pub(crate) control: TcpStream,
    pub(crate) target_wire: Vec<u8>,
}

impl Socks5UdpSession {
    pub(crate) async fn send(
        socket: &UdpSocket,
        target_wire: &[u8],
        payload: &[u8],
    ) -> Result<(), DialFailure> {
        if payload.len() > 65_000 {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let mut frame = Vec::with_capacity(3 + target_wire.len() + payload.len());
        frame.extend_from_slice(&[0, 0, 0]); // RSV=0, FRAG=0
        frame.extend_from_slice(target_wire);
        frame.extend_from_slice(payload);
        socket
            .send(&frame)
            .await
            .map_err(|_| DialFailure::general())?;
        Ok(())
    }

    pub(crate) fn reply_payload<'a>(
        frame: &'a [u8],
        expected_target: Option<&[u8]>,
    ) -> Result<&'a [u8], DialFailure> {
        if frame.len() < 10 || !frame.starts_with(&[0, 0, 0]) {
            return Err(DialFailure::protocol());
        }
        let offset = udp_reply_payload_offset(&frame[3..], expected_target)?;
        Ok(&frame[3 + offset..])
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DialFailure {
    pub reply: Reply,
    pub kind: FailureKind,
}

impl DialFailure {
    pub(crate) fn general() -> Self {
        Self {
            reply: Reply::GeneralFailure,
            kind: FailureKind::GeneralFailure,
        }
    }

    pub(crate) fn protocol() -> Self {
        Self {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        }
    }
}

impl Socks5Upstream {
    pub fn direct_endpoint(&self) -> Option<SocketAddr> {
        self.endpoint.direct_socket_addr()
    }

    pub(crate) fn upstream_endpoint(&self) -> &UpstreamEndpoint {
        &self.endpoint
    }

    pub(crate) fn supports_udp(&self) -> bool {
        #[cfg(feature = "direct_edition")]
        if self.bridge_udp.is_some() || self.snell_quic.is_some() {
            return true;
        }
        self.udp_enabled && self.endpoint.is_direct()
    }

    fn from_node(node: &OutboundNode) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{}]", node.name);
        if node.tls.as_ref().is_some_and(|tls| tls.enabled) {
            return Err(ConfigError::new(
                format!("{prefix}.tls"),
                "TLS on SOCKS5 upstream is not supported yet",
            ));
        }
        let OutboundSettings::Socks {
            version,
            username,
            password,
        } = &node.settings
        else {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "outbound protocol is not supported by this dataplane",
            ));
        };
        if *version != VERSION {
            return Err(ConfigError::new(
                format!("{prefix}.type"),
                "only SOCKS5 upstreams are supported",
            ));
        }
        let endpoint = parse_node_endpoint(node, "SOCKS5")?;
        let auth = match (username, password) {
            (None, None) => None,
            (Some(u), Some(p)) => {
                if !(1..=255).contains(&u.len()) || !(1..=255).contains(&p.len()) {
                    return Err(ConfigError::new(
                        prefix,
                        "SOCKS5 credentials must be 1..=255 bytes",
                    ));
                }
                Some(Socks5Credentials {
                    username: u.clone(),
                    password: p.clone(),
                })
            }
            _ => {
                return Err(ConfigError::new(
                    prefix,
                    "SOCKS5 authentication requires both username and password",
                ))
            }
        };
        Ok(Self {
            endpoint,
            auth,
            udp_enabled: node.udp,
            #[cfg(feature = "direct_edition")]
            bridge_alive: None,
            #[cfg(feature = "direct_edition")]
            bridge_udp: None,
            #[cfg(feature = "direct_edition")]
            snell_quic: None,
        })
    }

    #[cfg(feature = "direct_edition")]
    pub(crate) fn bridged(
        address: SocketAddr,
        username: String,
        password: String,
        alive: tokio::sync::watch::Receiver<()>,
        bridge_udp: Option<Arc<ShadowsocksUpstream>>,
    ) -> Self {
        Self {
            endpoint: UpstreamEndpoint::Direct(address),
            auth: Some(Socks5Credentials { username, password }),
            udp_enabled: false,
            bridge_alive: Some(alive),
            bridge_udp,
            snell_quic: None,
        }
    }

    #[cfg(feature = "direct_edition")]
    pub(crate) fn udp_ingress(
        &self,
    ) -> Option<(&ShadowsocksUpstream, &tokio::sync::watch::Receiver<()>)> {
        self.bridge_udp.as_deref().zip(self.bridge_alive.as_ref())
    }

    #[cfg(feature = "direct_edition")]
    pub(crate) async fn probe_bridge(&self, address: SocketAddr) -> Result<(), DialFailure> {
        let mut stream = TcpStream::connect(address)
            .await
            .map_err(|_| DialFailure::general())?;
        self.negotiate_auth(&mut stream).await
    }

    async fn negotiate_auth<S: AsyncRead + AsyncWrite + Unpin + ?Sized>(
        &self,
        stream: &mut S,
    ) -> Result<(), DialFailure> {
        #[cfg(feature = "direct_edition")]
        let strict_auth = match &self.bridge_alive {
            Some(alive) if alive.has_changed().is_err() => return Err(DialFailure::general()),
            Some(_) => true,
            None => false,
        };
        #[cfg(not(feature = "direct_edition"))]
        let strict_auth = false;
        let greeting: &[u8] = if strict_auth {
            &[VERSION, 1, USER_PASS_AUTH]
        } else if self.auth.is_some() {
            &[VERSION, 2, NO_AUTH, USER_PASS_AUTH]
        } else {
            &[VERSION, 1, NO_AUTH]
        };
        stream
            .write_all(greeting)
            .await
            .map_err(|_| DialFailure::general())?;

        let mut choice = [0u8; 2];
        stream
            .read_exact(&mut choice)
            .await
            .map_err(|_| DialFailure::general())?;
        if choice[0] != VERSION {
            return Err(DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::ProtocolError,
            });
        }
        match (choice[1], &self.auth) {
            (NO_AUTH, _) if !strict_auth => Ok(()),
            (USER_PASS_AUTH, Some(creds)) => {
                let mut auth_frame =
                    Vec::with_capacity(3 + creds.username.len() + creds.password.len());
                auth_frame.push(AUTH_VERSION);
                auth_frame.push(creds.username.len() as u8);
                auth_frame.extend_from_slice(creds.username.as_bytes());
                auth_frame.push(creds.password.len() as u8);
                auth_frame.extend_from_slice(creds.password.as_bytes());
                stream
                    .write_all(&auth_frame)
                    .await
                    .map_err(|_| DialFailure::general())?;
                let mut status = [0u8; 2];
                stream
                    .read_exact(&mut status)
                    .await
                    .map_err(|_| DialFailure::general())?;
                #[cfg(feature = "direct_edition")]
                if self
                    .bridge_alive
                    .as_ref()
                    .is_some_and(|alive| alive.has_changed().is_err())
                {
                    return Err(DialFailure::general());
                }
                if status[0] != AUTH_VERSION || status[1] != 0 {
                    return Err(DialFailure {
                        reply: Reply::NotAllowed,
                        kind: FailureKind::AuthenticationFailed,
                    });
                }
                Ok(())
            }
            _ => Err(DialFailure {
                reply: Reply::NotAllowed,
                kind: FailureKind::AuthenticationFailed,
            }),
        }
    }

    pub(crate) async fn connect_over_stream(
        &self,
        mut stream: BoxStream,
        target: TargetAddr<'_>,
    ) -> Result<BoxStream, DialFailure> {
        let addr_wire = encode_socks5_target(target)?;
        let mut request = Vec::with_capacity(3 + addr_wire.len());
        request.extend_from_slice(&[VERSION, CONNECT, 0]);
        request.extend_from_slice(&addr_wire);

        self.negotiate_auth(&mut *stream).await?;
        stream
            .write_all(&request)
            .await
            .map_err(|_| DialFailure::general())?;
        stream.flush().await.map_err(|_| DialFailure::general())?;
        let _ = read_socks5_reply_addr(&mut *stream).await?;
        Ok(stream)
    }

    pub(crate) async fn exchange_udp(
        &self,
        server_addr: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, DialFailure> {
        if payload.len() > 65_000 {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let Socks5UdpSession {
            socket,
            mut control,
            target_wire,
        } = self.open_udp(server_addr, protector, target).await?;
        Socks5UdpSession::send(&socket, &target_wire, payload).await?;

        let mut recv_buf = vec![0; UDP_BUFFER_LEN];
        let mut unexpected = [0u8; 1];
        let n = tokio::select! {
            res = socket.recv(&mut recv_buf) => res.map_err(|_| DialFailure::general())?,
            _ = control.read(&mut unexpected) => return Err(DialFailure::general()),
        };
        Ok(Socks5UdpSession::reply_payload(&recv_buf[..n], None)?.to_vec())
    }

    pub(crate) async fn open_udp(
        &self,
        server_addr: SocketAddr,
        protector: Option<&SocketProtector>,
        target: TargetAddr<'_>,
    ) -> Result<Socks5UdpSession, DialFailure> {
        if !self.udp_enabled || !self.endpoint.is_direct() {
            return Err(DialFailure {
                reply: Reply::CommandNotSupported,
                kind: FailureKind::ProtocolError,
            });
        }
        let target_wire = encode_socks5_target(target)?;

        let mut ctrl_tcp = connect_tcp_addr(server_addr, protector)
            .await
            .map_err(|err| {
                let reply = crate::map_connect_error(err);
                DialFailure {
                    reply,
                    kind: FailureKind::from_reply(reply, false),
                }
            })?;
        self.negotiate_auth(&mut ctrl_tcp).await?;

        let mut assoc_req = Vec::with_capacity(22);
        assoc_req.extend_from_slice(&[VERSION, UDP_ASSOCIATE, 0]);
        match server_addr.ip() {
            IpAddr::V4(_) => {
                assoc_req.push(IPV4);
                assoc_req.extend_from_slice(&[0u8; 6]);
            }
            IpAddr::V6(_) => {
                assoc_req.push(IPV6);
                assoc_req.extend_from_slice(&[0u8; 18]);
            }
        }
        ctrl_tcp
            .write_all(&assoc_req)
            .await
            .map_err(|_| DialFailure::general())?;
        ctrl_tcp.flush().await.map_err(|_| DialFailure::general())?;
        let Some(bnd) = read_socks5_reply_addr(&mut ctrl_tcp).await? else {
            return Err(DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::ProtocolError,
            });
        };
        if bnd.port() == 0 {
            return Err(DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::ProtocolError,
            });
        }
        let relay_ip = if bnd.ip().is_unspecified() {
            server_addr.ip()
        } else {
            bnd.ip()
        };
        let relay_addr = SocketAddr::new(relay_ip, bnd.port());

        let sock = bind_protected_udp(bind_udp_matching(relay_addr), protector)
            .map_err(|_| DialFailure::general())?;
        sock.connect(relay_addr)
            .await
            .map_err(|_| DialFailure::general())?;

        Ok(Socks5UdpSession {
            socket: sock,
            control: ctrl_tcp,
            target_wire,
        })
    }
}

async fn read_socks5_reply_addr<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
) -> Result<Option<SocketAddr>, DialFailure> {
    let mut header = [0u8; 4];
    stream
        .read_exact(&mut header)
        .await
        .map_err(|_| DialFailure::general())?;
    let [version, reply_code, reserved, atyp] = header;
    if version != VERSION || reserved != 0 {
        return Err(DialFailure {
            reply: Reply::GeneralFailure,
            kind: FailureKind::ProtocolError,
        });
    }
    let bound = match atyp {
        IPV4 => {
            let mut b = [0u8; 6];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|_| DialFailure::general())?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        IPV6 => {
            let mut b = [0u8; 18];
            stream
                .read_exact(&mut b)
                .await
                .map_err(|_| DialFailure::general())?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            let port = u16::from_be_bytes([b[16], b[17]]);
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        DOMAIN => {
            let name_len = usize::from(stream.read_u8().await.map_err(|_| DialFailure::general())?);
            let mut discard = [0u8; 257];
            stream
                .read_exact(&mut discard[..name_len + 2])
                .await
                .map_err(|_| DialFailure::general())?;
            None
        }
        _ => {
            return Err(DialFailure {
                reply: Reply::GeneralFailure,
                kind: FailureKind::ProtocolError,
            })
        }
    };

    let reply = match reply_code {
        0 => return Ok(bound),
        2 => Reply::NotAllowed,
        3 | 4 => Reply::HostUnreachable,
        5 => Reply::ConnectionRefused,
        7 => Reply::CommandNotSupported,
        8 => Reply::AddressTypeNotSupported,
        _ => Reply::GeneralFailure,
    };
    Err(DialFailure {
        reply,
        kind: FailureKind::from_reply(reply, false),
    })
}

#[derive(Clone)]
pub(crate) enum RouteAction {
    Direct,
    Reject,
    RejectDrop,
    Socks4(Socks4Upstream),
    Ssh(SshUpstream),
    Socks5(Socks5Upstream),
    Http(HttpConnectUpstream),
    Naive(NaiveUpstream),
    Trojan(TrojanUpstream),
    Shadowsocks(ShadowsocksUpstream),
    Shadowsocks2022(Shadowsocks2022Upstream),
    Vless(VlessUpstream),
    Vmess(VmessUpstream),
    Hysteria1(Hysteria1Upstream),
    Hysteria2(Hysteria2Upstream),
    Masque(MasqueUpstream),
    Tuic(TuicUpstream),
    Juicity(JuicityUpstream),
    AnyTls(AnyTlsUpstream),
    ShadowTls(ShadowTls),
    Snell(SnellUpstream),
    #[cfg(feature = "direct_edition")]
    Tail(Arc<crate::tail::Tail>),
    WireGuard(WireGuardOutbound, Option<Arc<OutboundNode>>),
}

impl RouteAction {
    pub(crate) fn upstream_endpoint(&self) -> Option<&UpstreamEndpoint> {
        match self {
            Self::Direct | Self::Reject | Self::RejectDrop => None,
            Self::Socks4(u) => Some(u.upstream_endpoint()),
            Self::Ssh(u) => Some(u.upstream_endpoint()),
            Self::Socks5(u) => Some(u.upstream_endpoint()),
            Self::Naive(u) => Some(u.upstream_endpoint()),
            Self::Http(u) => Some(u.upstream_endpoint()),
            Self::Trojan(u) => Some(u.upstream_endpoint()),
            Self::Shadowsocks(u) => Some(u.upstream_endpoint()),
            Self::Shadowsocks2022(u) => Some(u.upstream_endpoint()),
            Self::Vless(u) => Some(u.upstream_endpoint()),
            Self::Vmess(u) => Some(u.upstream_endpoint()),
            Self::Hysteria1(u) => Some(u.upstream_endpoint()),
            Self::Hysteria2(u) => Some(u.upstream_endpoint()),
            Self::Masque(u) => Some(u.upstream_endpoint()),
            Self::Tuic(u) => Some(u.upstream_endpoint()),
            Self::Juicity(u) => Some(u.upstream_endpoint()),
            Self::AnyTls(u) => Some(u.upstream_endpoint()),
            Self::ShadowTls(u) => Some(u.upstream_endpoint()),
            Self::Snell(u) => Some(u.upstream_endpoint()),
            #[cfg(feature = "direct_edition")]
            Self::Tail(_) => None,
            Self::WireGuard(u, _) => Some(u.upstream_endpoint()),
        }
    }

    pub(crate) fn direct_socket_addr(&self) -> Option<SocketAddr> {
        self.upstream_endpoint()
            .and_then(UpstreamEndpoint::direct_socket_addr)
    }

    pub(crate) fn supports_udp(&self) -> bool {
        match self {
            Self::Direct | Self::Reject | Self::RejectDrop => true,
            Self::Socks5(u) => u.supports_udp(),
            Self::Shadowsocks(u) => u.supports_udp(),
            Self::Shadowsocks2022(u) => u.supports_udp(),
            Self::Trojan(u) => u.supports_udp(),
            Self::Vmess(u) => u.supports_udp(),
            Self::Vless(u) => u.supports_udp(),
            Self::Hysteria1(u) => u.supports_udp(),
            Self::Hysteria2(u) => u.udp_enabled(),
            Self::Masque(upstream) => upstream.supports_udp(),
            Self::Tuic(u) => u.supports_udp(),
            Self::Juicity(u) => u.supports_udp(),
            Self::AnyTls(u) => u.supports_udp(),
            Self::ShadowTls(_) => false,
            Self::Snell(u) => u.supports_udp(),
            #[cfg(feature = "direct_edition")]
            Self::Tail(u) => u.udp,
            Self::WireGuard(u, _) => u.udp_enabled(),
            Self::Http(_) | Self::Naive(_) | Self::Socks4(_) | Self::Ssh(_) => false,
        }
    }

    #[cfg(feature = "direct_edition")]
    pub(crate) fn udp_worker_exited(&self) -> bool {
        matches!(self, Self::Socks5(u) if u.bridge_alive.as_ref().is_some_and(|alive| alive.has_changed().is_err()))
    }

    pub(crate) fn supports_wireguard_outer(&self) -> bool {
        #[cfg(feature = "direct_edition")]
        if matches!(self, Self::Socks5(u) if u.bridge_alive.is_some()) {
            return false;
        }
        // The outer peer needs one persistent, bidirectional UDP association.
        matches!(
            self,
            Self::Socks5(_) | Self::Trojan(_) | Self::Shadowsocks(_) | Self::WireGuard(..)
        ) && self.supports_udp()
    }

    pub(crate) fn protocol_slug(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Reject => "reject",
            Self::RejectDrop => "reject-drop",
            Self::Socks4(u) => {
                if u.name().eq_ignore_ascii_case("Socks4a") {
                    "socks4a"
                } else {
                    "socks4"
                }
            }
            Self::Ssh(_) => "ssh",
            Self::Socks5(_) => "socks5",
            Self::Http(_) => "http",
            Self::Naive(_) => "naive",
            Self::Trojan(_) => "trojan",
            Self::Shadowsocks(_) | Self::Shadowsocks2022(_) => "ss",
            Self::Vless(_) => "vless",
            Self::Vmess(_) => "vmess",
            Self::Hysteria1(_) => "hysteria",
            Self::Hysteria2(_) => "hysteria2",
            Self::Masque(_) => "masque",
            Self::Tuic(_) => "tuic",
            Self::Juicity(_) => "juicity",
            Self::AnyTls(_) => "anytls",
            Self::ShadowTls(_) => "shadowtls",
            Self::Snell(_) => "snell",
            #[cfg(feature = "direct_edition")]
            Self::Tail(_) => "tailscale",
            Self::WireGuard(..) => "wireguard",
        }
    }

    pub(crate) fn dialer_proxy_name(&self) -> Option<&str> {
        self.upstream_endpoint()
            .and_then(UpstreamEndpoint::detour_target)
            .map(|(via, _)| via)
    }

    pub(crate) fn final_action_slug(&self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Reject => "reject",
            Self::RejectDrop => "reject_drop",
            _ => "proxy",
        }
    }
}

impl fmt::Debug for RouteAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Direct => f.write_str("Direct"),
            Self::Reject => f.write_str("Reject"),
            Self::RejectDrop => f.write_str("RejectDrop"),
            Self::Socks4(u) => f
                .debug_tuple(u.name())
                .field(u.upstream_endpoint())
                .finish(),
            Self::Ssh(u) => f.debug_tuple("SSH").field(u.upstream_endpoint()).finish(),
            Self::Socks5(u) => f
                .debug_tuple("Socks5")
                .field(u.upstream_endpoint())
                .finish(),
            Self::Naive(u) => f
                .debug_tuple("NaiveProxy")
                .field(u.upstream_endpoint())
                .finish(),
            Self::Http(u) => f.debug_tuple("Http").field(u.upstream_endpoint()).finish(),
            Self::Trojan(u) => f
                .debug_tuple("Trojan")
                .field(u.upstream_endpoint())
                .finish(),
            Self::Shadowsocks(u) => f
                .debug_tuple("Shadowsocks")
                .field(u.upstream_endpoint())
                .finish(),
            Self::Shadowsocks2022(u) => f
                .debug_tuple("Shadowsocks2022")
                .field(u.upstream_endpoint())
                .finish(),
            Self::Vless(u) => f.debug_tuple("Vless").field(u.upstream_endpoint()).finish(),
            Self::Vmess(u) => f.debug_tuple("Vmess").field(u.upstream_endpoint()).finish(),
            Self::Hysteria1(u) => f
                .debug_tuple("Hysteria1")
                .field(u.upstream_endpoint())
                .finish(),
            Self::Hysteria2(u) => f
                .debug_tuple("Hysteria2")
                .field(u.upstream_endpoint())
                .finish(),
            Self::Tuic(u) => f.debug_tuple("TUIC").field(u.upstream_endpoint()).finish(),
            Self::Juicity(u) => f
                .debug_tuple("JUICITY")
                .field(u.upstream_endpoint())
                .finish(),
            Self::Masque(u) => f
                .debug_tuple("MASQUE")
                .field(u.upstream_endpoint())
                .finish(),
            Self::ShadowTls(u) => f
                .debug_tuple("ShadowTLS")
                .field(u.upstream_endpoint())
                .finish(),
            Self::Snell(u) => f.debug_tuple("Snell").field(u.upstream_endpoint()).finish(),
            Self::AnyTls(u) => f
                .debug_tuple("AnyTLS")
                .field(u.upstream_endpoint())
                .finish(),
            #[cfg(feature = "direct_edition")]
            Self::Tail(_) => f.write_str("Tailscale"),
            Self::WireGuard(u, _) => f
                .debug_tuple("WireGuard")
                .field(u.upstream_endpoint())
                .finish(),
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum GroupStrategy {
    Select { default: String },
    Fallback,
    UrlTest { tolerance_ms: u16 },
    LoadBalance,
    SmartEwma { tolerance_ms: u16 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CompiledGroup {
    pub strategy: GroupStrategy,
    pub members: Vec<String>,
    pub test_url: String,
}

pub(crate) fn hash_target_addr(target: TargetAddr<'_>) -> u64 {
    const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const FNV_PRIME: u64 = 0x0100_0000_01b3;
    let mut h = FNV_OFFSET;
    match target.host {
        TargetHost::Ip(IpAddr::V4(v4)) => {
            for b in v4.octets() {
                h ^= u64::from(b);
                h = h.wrapping_mul(FNV_PRIME);
            }
        }
        TargetHost::Ip(IpAddr::V6(v6)) => {
            for b in v6.octets() {
                h ^= u64::from(b);
                h = h.wrapping_mul(FNV_PRIME);
            }
        }
        TargetHost::Domain(name) => {
            for b in name.bytes() {
                h ^= u64::from(b.to_ascii_lowercase());
                h = h.wrapping_mul(FNV_PRIME);
            }
        }
    }
    for b in target.port.to_be_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(FNV_PRIME);
    }
    h
}

impl CompiledGroup {
    fn from_ir(group: &OutboundGroup) -> Result<Self, ConfigError> {
        let prefix = format!("proxy-groups[{}]", group.name);
        if group.proxies.is_empty() {
            return Err(ConfigError::new(
                format!("{prefix}.proxies"),
                "proxy group requires at least one member",
            ));
        }
        let strategy = match group.kind {
            GroupKind::Select => {
                let default = match &group.selected {
                    Some(chosen) if group.proxies.contains(chosen) => chosen.clone(),
                    Some(_) => {
                        return Err(ConfigError::new(
                            format!("{prefix}.selected"),
                            "selected member is not in proxy group",
                        ))
                    }
                    None => group.proxies[0].clone(),
                };
                GroupStrategy::Select { default }
            }
            GroupKind::Fallback => GroupStrategy::Fallback,
            GroupKind::UrlTest => GroupStrategy::UrlTest {
                tolerance_ms: group.tolerance_ms,
            },
            GroupKind::LoadBalance => GroupStrategy::LoadBalance,
            GroupKind::SmartEwma => GroupStrategy::SmartEwma {
                tolerance_ms: group.tolerance_ms,
            },
        };
        Ok(Self {
            strategy,
            members: group.proxies.clone(),
            test_url: group.test_url.clone(),
        })
    }
}

#[derive(Clone, Debug)]
pub struct OutboundTable {
    nodes: HashMap<String, RouteAction>,
    groups: HashMap<String, CompiledGroup>,
    drop_targets: HashSet<String>,
    group_order: Vec<String>,
}

impl OutboundTable {
    fn builtins() -> Self {
        let mut nodes = HashMap::with_capacity(3);
        nodes.insert("DIRECT".to_string(), RouteAction::Direct);
        nodes.insert("REJECT".to_string(), RouteAction::Reject);
        nodes.insert("REJECT-DROP".to_string(), RouteAction::RejectDrop);
        Self {
            nodes,
            groups: HashMap::new(),
            drop_targets: HashSet::from(["REJECT-DROP".to_owned()]),
            group_order: Vec::new(),
        }
    }

    /// Only permits `DIRECT`, `REJECT` and `REJECT-DROP`, plus the default `GLOBAL` selector.
    pub fn direct_only() -> Self {
        let mut table = Self::builtins();
        table.groups.insert(
            "GLOBAL".to_string(),
            CompiledGroup {
                strategy: GroupStrategy::Select {
                    default: "DIRECT".to_string(),
                },
                members: vec!["DIRECT".to_string(), "REJECT".to_string()],
                test_url: "https://www.gstatic.com/generate_204".to_string(),
            },
        );
        table.group_order.push("GLOBAL".to_string());
        table
    }

    /// Compiles every route target and reachable group member referenced by
    /// `profile.rules` using the standard WebPKI TLS root store.
    pub fn from_profile(profile: &IrProfile) -> Result<Self, ConfigError> {
        Self::from_profile_with_roots(profile, &webpki_root_store())
    }

    /// Compiles every route target and reachable group member referenced by
    /// `profile.rules` using `roots` for TLS-backed outbounds (`HTTPS`, `Trojan`).
    pub fn from_profile_with_roots(
        profile: &IrProfile,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        Self::compile_profile(profile, false, |node| compile_node(node, roots))
    }

    /// Compiles all declared outbounds so external CNRB rules can route to them.
    pub fn from_all_outbounds_with_roots(
        profile: &IrProfile,
        roots: &RootCertStore,
    ) -> Result<Self, ConfigError> {
        Self::compile_profile(profile, true, |node| compile_node(node, roots))
    }

    #[cfg(feature = "direct_edition")]
    pub(crate) fn with_bridge_routes(
        profile: &IrProfile,
        roots: &RootCertStore,
        all_outbounds: bool,
        mut prepare: impl FnMut(&OutboundNode) -> Result<Option<Socks5Upstream>, ConfigError>,
    ) -> Result<Self, ConfigError> {
        Self::compile_profile(profile, all_outbounds, |node| match prepare(node)? {
            Some(bridge) => Ok(RouteAction::Socks5(bridge)),
            None => compile_node(node, roots),
        })
    }

    pub(crate) fn compile_profile(
        profile: &IrProfile,
        all_outbounds: bool,
        mut compile: impl FnMut(&OutboundNode) -> Result<RouteAction, ConfigError>,
    ) -> Result<Self, ConfigError> {
        let compile_all = all_outbounds || profile.mode == RoutingMode::Global;
        let mut table = Self::builtins();
        let mut visiting = HashSet::new();
        if compile_all {
            for (index, node) in profile.nodes.iter().enumerate() {
                table.compile_target(
                    profile,
                    &mut compile,
                    &node.name,
                    &format!("proxies[{index}]"),
                    &mut visiting,
                    0,
                    0,
                )?;
            }
            for (index, group) in profile.groups.iter().enumerate() {
                table.compile_target(
                    profile,
                    &mut compile,
                    &group.name,
                    &format!("proxy-groups[{index}]"),
                    &mut visiting,
                    0,
                    0,
                )?;
            }
        } else if profile.find_group("GLOBAL").is_some() {
            table.compile_target(
                profile,
                &mut compile,
                "GLOBAL",
                "proxy-groups[GLOBAL]",
                &mut visiting,
                0,
                0,
            )?;
        }
        for (index, rule) in profile.rules.iter().enumerate() {
            table.compile_target(
                profile,
                &mut compile,
                &rule.target,
                &format!("rules[{index}].target"),
                &mut visiting,
                0,
                0,
            )?;
        }
        table.synthesize_global_group(profile);
        table.build_group_order(profile);
        table.verify_chain_bounds()?;
        Ok(table)
    }

    fn synthesize_global_group(&mut self, profile: &IrProfile) {
        if self.groups.contains_key("GLOBAL") || self.nodes.contains_key("GLOBAL") {
            return;
        }
        let mut members = Vec::new();
        let mut seen = HashSet::new();
        let mut push_unique = |name: &str| {
            if seen.insert(name.to_owned()) {
                members.push(name.to_owned());
            }
        };
        for group in &profile.groups {
            if self.groups.contains_key(&group.name) {
                push_unique(&group.name);
            }
        }
        for node in &profile.nodes {
            if !matches!(node.name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP")
                && self.nodes.contains_key(&node.name)
            {
                push_unique(&node.name);
            }
        }
        push_unique("DIRECT");
        push_unique("REJECT");

        let default = members[0].clone();
        if members.iter().any(|member| self.can_drop(member)) {
            self.drop_targets.insert("GLOBAL".to_owned());
        }
        self.groups.insert(
            "GLOBAL".to_owned(),
            CompiledGroup {
                strategy: GroupStrategy::Select { default },
                members,
                test_url: "https://www.gstatic.com/generate_204".to_owned(),
            },
        );
    }

    fn build_group_order(&mut self, profile: &IrProfile) {
        let mut order = Vec::with_capacity(self.groups.len());
        let mut seen = HashSet::new();
        if self.groups.contains_key("GLOBAL") && seen.insert("GLOBAL".to_owned()) {
            order.push("GLOBAL".to_owned());
        }
        for g in &profile.groups {
            if self.groups.contains_key(&g.name) && seen.insert(g.name.clone()) {
                order.push(g.name.clone());
            }
        }
        let mut rest: Vec<&String> = self.groups.keys().collect();
        rest.sort();
        for name in rest {
            if seen.insert(name.clone()) {
                order.push(name.clone());
            }
        }
        self.group_order = order;
    }

    #[allow(clippy::too_many_arguments)]
    fn compile_target(
        &mut self,
        profile: &IrProfile,
        compile: &mut impl FnMut(&OutboundNode) -> Result<RouteAction, ConfigError>,
        target: &str,
        origin_path: &str,
        visiting: &mut HashSet<String>,
        group_depth: usize,
        chain_depth: usize,
    ) -> Result<(), ConfigError> {
        if group_depth > MAX_GROUP_DEPTH {
            return Err(ConfigError::new(
                origin_path,
                "proxy group nesting exceeds maximum depth",
            ));
        }
        if chain_depth > MAX_CHAIN_HOPS {
            return Err(ConfigError::new(
                origin_path,
                "dialer-proxy chain exceeds maximum depth",
            ));
        }
        if self.nodes.contains_key(target) || self.groups.contains_key(target) {
            return Ok(());
        }
        if !visiting.insert(target.to_owned()) {
            return Err(ConfigError::new(
                origin_path,
                "routing cycle detected in proxy groups or dialer-proxy chain",
            ));
        }
        let result = if let Some(group) = profile.find_group(target) {
            let compiled = CompiledGroup::from_ir(group)?;
            let group_path = format!("proxy-groups[{}].proxies", group.name);
            for member in &compiled.members {
                self.compile_target(
                    profile,
                    compile,
                    member,
                    &group_path,
                    visiting,
                    group_depth + 1,
                    chain_depth,
                )?;
            }
            if compiled.members.iter().any(|member| self.can_drop(member)) {
                self.drop_targets.insert(target.to_owned());
            }
            self.groups.insert(target.to_owned(), compiled);
            Ok(())
        } else if let Some(node) = profile.find_node(target) {
            let action = compile(node)?;
            if let Some((via, _)) = action
                .upstream_endpoint()
                .and_then(UpstreamEndpoint::detour_target)
            {
                let detour_path = format!("proxies[{}].dialer-proxy", node.name);
                self.compile_target(
                    profile,
                    compile,
                    via,
                    &detour_path,
                    visiting,
                    group_depth,
                    chain_depth + 1,
                )?;
            }
            if matches!(action, RouteAction::RejectDrop) {
                self.drop_targets.insert(target.to_owned());
            }
            self.nodes.insert(target.to_owned(), action);
            Ok(())
        } else {
            Err(ConfigError::new(origin_path, "unknown route target"))
        };
        visiting.remove(target);
        result
    }

    pub(crate) fn can_drop(&self, target: &str) -> bool {
        self.drop_targets.contains(target)
    }

    fn verify_chain_bounds(&self) -> Result<(), ConfigError> {
        let mut memo = HashMap::new();
        for (name, action) in &self.nodes {
            let hops = self.compute_max_hops(name, &mut memo);
            if hops > MAX_CHAIN_HOPS {
                return Err(ConfigError::new(
                    format!("proxies[{name}].dialer-proxy"),
                    "dialer-proxy chain exceeds maximum depth",
                ));
            }
            if let Some((via, _)) = action
                .upstream_endpoint()
                .and_then(UpstreamEndpoint::detour_target)
            {
                if self.can_drop(via) {
                    return Err(ConfigError::new(
                        format!("proxies[{name}].dialer-proxy"),
                        "silent-drop policies cannot act as a proxy transport",
                    ));
                }
                let wireguard_outer = matches!(action, RouteAction::WireGuard(..));
                if !self.has_reachable_proxy_hop(via, 0, wireguard_outer) {
                    return Err(ConfigError::new(
                        format!("proxies[{name}].dialer-proxy"),
                        if wireguard_outer {
                            "WireGuard dialer-proxy requires a persistent UDP proxy outbound"
                        } else {
                            "dialer-proxy must reference at least one proxy outbound"
                        },
                    ));
                }
            }
        }
        Ok(())
    }

    fn compute_max_hops(&self, target: &str, memo: &mut HashMap<String, usize>) -> usize {
        if let Some(&cached) = memo.get(target) {
            return cached;
        }
        let hops = if let Some(action) = self.nodes.get(target) {
            match action.upstream_endpoint() {
                None => 0,
                Some(UpstreamEndpoint::Direct(_) | UpstreamEndpoint::DirectDomain { .. }) => 1,
                Some(UpstreamEndpoint::Detour { via, .. }) => {
                    1usize.saturating_add(self.compute_max_hops(via, memo))
                }
            }
        } else if let Some(group) = self.groups.get(target) {
            group
                .members
                .iter()
                .map(|m| self.compute_max_hops(m, memo))
                .max()
                .unwrap_or(0)
        } else {
            0
        };
        memo.insert(target.to_owned(), hops);
        hops
    }

    fn has_reachable_proxy_hop(&self, target: &str, depth: usize, wireguard_outer: bool) -> bool {
        if depth > MAX_GROUP_DEPTH {
            return false;
        }
        if let Some(action) = self.nodes.get(target) {
            return if wireguard_outer {
                action.supports_wireguard_outer()
            } else {
                action.upstream_endpoint().is_some()
            };
        }
        if let Some(group) = self.groups.get(target) {
            return group
                .members
                .iter()
                .any(|m| self.has_reachable_proxy_hop(m, depth + 1, wireguard_outer));
        }
        false
    }

    pub fn has_target(&self, name: &str) -> bool {
        self.nodes.contains_key(name) || self.groups.contains_key(name)
    }

    pub(crate) fn proxy_node_names(&self) -> impl Iterator<Item = &str> {
        self.nodes
            .iter()
            .filter_map(|(name, action)| action.upstream_endpoint().map(|_| name.as_str()))
    }

    /// Collects leaf proxy nodes referenced by automated health groups (`Fallback`,
    /// `UrlTest`, `LoadBalance`, `SmartEwma`) paired with their configured `test_url`.
    pub(crate) fn auto_probe_targets(&self) -> BTreeMap<String, String> {
        let mut targets = BTreeMap::new();
        for group in self.groups.values() {
            if matches!(group.strategy, GroupStrategy::Select { .. }) {
                continue;
            }
            self.collect_group_leaf_nodes(&group.members, &group.test_url, 0, &mut targets);
        }
        targets
    }

    fn collect_group_leaf_nodes(
        &self,
        members: &[String],
        test_url: &str,
        depth: usize,
        out: &mut BTreeMap<String, String>,
    ) {
        if depth > MAX_GROUP_DEPTH {
            return;
        }
        for member in members {
            if let Some(action) = self.nodes.get(member) {
                if action.upstream_endpoint().is_some() {
                    out.entry(member.clone())
                        .or_insert_with(|| test_url.to_owned());
                }
            } else if let Some(sub) = self.groups.get(member) {
                self.collect_group_leaf_nodes(&sub.members, test_url, depth + 1, out);
            }
        }
    }

    pub(crate) fn default_selections(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        for (name, group) in &self.groups {
            if let GroupStrategy::Select { default } = &group.strategy {
                out.insert(name.clone(), default.clone());
            }
        }
        out
    }
    pub(crate) fn validate_selection(
        &self,
        group_name: &str,
        member: &str,
    ) -> Result<(), SelectionError> {
        let Some(group) = self.groups.get(group_name) else {
            return Err(SelectionError::UnknownGroup(group_name.to_owned()));
        };
        if !matches!(group.strategy, GroupStrategy::Select { .. }) {
            return Err(SelectionError::NotSelectable(group_name.to_owned()));
        }
        if !group.members.iter().any(|m| m == member) {
            return Err(SelectionError::InvalidMember {
                group: group_name.to_owned(),
                member: member.to_owned(),
            });
        }
        Ok(())
    }

    /// Replace only the WireGuard actors whose outer route can traverse this group.
    /// Existing flows retain their actor handles from the previous policy snapshot.
    pub(crate) fn refresh_wireguard_detours(&self, group: &str) -> Option<Self> {
        let mut dependencies = HashMap::new();
        let mut next = None;
        for (name, action) in &self.nodes {
            let RouteAction::WireGuard(_, Some(config)) = action else {
                continue;
            };
            if self.detour_depends_on_group(name, group, &mut dependencies) {
                let upstream = WireGuardOutbound::from_node(config)
                    .expect("WireGuard node was validated when the policy was compiled");
                next.get_or_insert_with(|| self.clone()).nodes.insert(
                    name.clone(),
                    RouteAction::WireGuard(upstream, Some(Arc::clone(config))),
                );
            }
        }
        next
    }

    fn detour_depends_on_group<'a>(
        &'a self,
        target: &'a str,
        changed_group: &str,
        memo: &mut HashMap<&'a str, bool>,
    ) -> bool {
        if target == changed_group {
            return true;
        }
        if let Some(&cached) = memo.get(target) {
            return cached;
        }
        // Policy compilation rejects cycles across both kinds of edge.
        let depends = if let Some(group) = self.groups.get(target) {
            group
                .members
                .iter()
                .any(|member| self.detour_depends_on_group(member, changed_group, memo))
        } else {
            self.nodes
                .get(target)
                .and_then(RouteAction::upstream_endpoint)
                .and_then(UpstreamEndpoint::detour_target)
                .is_some_and(|(via, _)| self.detour_depends_on_group(via, changed_group, memo))
        };
        memo.insert(target, depends);
        depends
    }

    pub(crate) fn describe_proxies(
        &self,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
        snap: &crate::telemetry::TelemetrySnapshot,
    ) -> serde_json::Map<String, serde_json::Value> {
        let mut map = serde_json::Map::new();
        let mut node_names: Vec<&String> = self.nodes.keys().collect();
        node_names.sort();
        for name in node_names {
            let action = &self.nodes[name];
            let kind = match action {
                RouteAction::Direct => "Direct",
                RouteAction::Reject => "Reject",
                RouteAction::RejectDrop => "RejectDrop",
                RouteAction::Socks4(u) => u.name(),
                RouteAction::Ssh(_) => "SSH",
                RouteAction::Socks5(_) => "Socks5",
                RouteAction::Http(_) => "Http",
                RouteAction::Naive(_) => "NaiveProxy",
                RouteAction::Trojan(_) => "Trojan",
                RouteAction::Shadowsocks(_) => "Shadowsocks",
                RouteAction::Shadowsocks2022(_) => "Shadowsocks2022",
                RouteAction::Vless(_) => "Vless",
                RouteAction::Vmess(_) => "Vmess",
                RouteAction::Hysteria1(_) => "Hysteria1",
                RouteAction::Hysteria2(_) => "Hysteria2",
                RouteAction::Masque(_) => "MASQUE",
                RouteAction::Tuic(_) => "TUIC",
                RouteAction::Juicity(_) => "JUICITY",
                RouteAction::AnyTls(_) => "AnyTLS",
                RouteAction::ShadowTls(_) => "ShadowTLS",
                RouteAction::Snell(_) => "Snell",
                #[cfg(feature = "direct_edition")]
                RouteAction::Tail(_) => "Tailscale",
                RouteAction::WireGuard(..) => "WireGuard",
            };
            let udp = action.supports_udp();
            if let Some(ns) = snap.nodes.get(name) {
                let history = match ns.last_rtt_ms {
                    Some(ms) => serde_json::json!([{ "delay": ms }]),
                    None => serde_json::json!([]),
                };
                map.insert(
                    name.clone(),
                    serde_json::json!({
                        "name": name,
                        "type": kind,
                        "udp": udp,
                        "alive": ns.healthy,
                        "active_connections": ns.active_connections,
                        "success_count": ns.success_count,
                        "failure_count": ns.failure_count,
                        "ewma_delay": ns.ewma_rtt_ms,
                        "history": history,
                    }),
                );
            } else {
                map.insert(
                    name.clone(),
                    serde_json::json!({
                        "name": name,
                        "type": kind,
                        "udp": udp,
                        "alive": true,
                        "history": [],
                    }),
                );
            }
        }

        let mut group_names: Vec<&String> = self.groups.keys().collect();
        group_names.sort();
        for name in group_names {
            let group = &self.groups[name];
            let (gtype, now) = match &group.strategy {
                GroupStrategy::Select { default } => {
                    let cur = selections
                        .get(name)
                        .filter(|m| group.members.contains(m))
                        .unwrap_or(default)
                        .clone();
                    ("Selector", cur)
                }
                GroupStrategy::Fallback => {
                    let cur = self
                        .resolve_candidates(name, selections, telemetry)
                        .first()
                        .map(|(n, _)| (*n).to_owned())
                        .unwrap_or_else(|| group.members[0].clone());
                    ("Fallback", cur)
                }
                GroupStrategy::UrlTest { .. } => {
                    let cur = self
                        .resolve_candidates(name, selections, telemetry)
                        .first()
                        .map(|(n, _)| (*n).to_owned())
                        .unwrap_or_else(|| group.members[0].clone());
                    ("URLTest", cur)
                }
                GroupStrategy::LoadBalance => {
                    let cur = self
                        .resolve_candidates(name, selections, telemetry)
                        .first()
                        .map(|(n, _)| (*n).to_owned())
                        .unwrap_or_else(|| group.members[0].clone());
                    ("LoadBalance", cur)
                }
                GroupStrategy::SmartEwma { .. } => {
                    let cur = self
                        .resolve_candidates(name, selections, telemetry)
                        .first()
                        .map(|(n, _)| (*n).to_owned())
                        .unwrap_or_else(|| group.members[0].clone());
                    ("SmartEWMA", cur)
                }
            };
            map.insert(
                name.clone(),
                serde_json::json!({
                    "name": name,
                    "type": gtype,
                    "now": now,
                    "all": group.members,
                }),
            );
        }
        map
    }

    pub(crate) fn snapshot_groups_v2(
        &self,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
    ) -> (Vec<String>, BTreeMap<String, cn_client::GroupSnapshotV2>) {
        let mut map = BTreeMap::new();
        for (name, group) in &self.groups {
            let kind = match group.strategy {
                GroupStrategy::Select { .. } => "select",
                GroupStrategy::Fallback => "fallback",
                GroupStrategy::UrlTest { .. } => "url-test",
                GroupStrategy::LoadBalance => "load-balance",
                GroupStrategy::SmartEwma { .. } => "smart-ewma",
            };
            let now = self
                .select_direct_group_member(name, group, selections, telemetry, 0, 0)
                .unwrap_or_else(|| group.members[0].clone());
            let url = (!matches!(group.strategy, GroupStrategy::Select { .. }))
                .then(|| group.test_url.clone());
            map.insert(
                name.clone(),
                cn_client::GroupSnapshotV2 {
                    name: name.clone(),
                    kind: kind.to_string(),
                    now,
                    all: group.members.clone(),
                    url,
                },
            );
        }
        let mut order = self.group_order.clone();
        if order.len() != map.len() {
            order = map.keys().cloned().collect();
        }
        (order, map)
    }

    pub(crate) fn snapshot_nodes_v2(
        &self,
        snap: &crate::telemetry::TelemetrySnapshot,
    ) -> BTreeMap<String, cn_client::RuntimeNodeSnapshotV2> {
        let mut out = BTreeMap::new();
        for (name, action) in &self.nodes {
            if matches!(name.as_str(), "DIRECT" | "REJECT" | "REJECT-DROP") {
                continue;
            }
            let ns = snap.nodes.get(name);
            out.insert(
                name.clone(),
                cn_client::RuntimeNodeSnapshotV2 {
                    name: name.clone(),
                    protocol: action.protocol_slug().to_string(),
                    udp: action.supports_udp(),
                    dialer_proxy: action.dialer_proxy_name().map(str::to_owned),
                    active_connections: ns.map_or(0, |s| s.active_connections),
                    success_count: ns.map_or(0, |s| s.success_count),
                    failure_count: ns.map_or(0, |s| s.failure_count),
                    healthy: ns.map_or(true, |s| s.healthy),
                    handshake_rtt_ms: ns.and_then(|s| s.handshake_rtt_ms),
                    probe_rtt_ms: ns.and_then(|s| s.probe_rtt_ms),
                    last_rtt_ms: ns.and_then(|s| s.last_rtt_ms),
                    ewma_rtt_ms: ns.and_then(|s| s.ewma_rtt_ms),
                    last_error: ns
                        .and_then(|s| s.last_error)
                        .map(|e| e.as_str().to_string()),
                    last_sample_unix_ms: ns.and_then(|s| s.last_sample_unix_ms),
                    exit_observation: ns.and_then(|s| s.exit_observation.clone()),
                },
            );
        }
        out
    }

    fn select_direct_group_member(
        &self,
        group_name: &str,
        group: &CompiledGroup,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
        hash_key: u64,
        depth: usize,
    ) -> Option<String> {
        if group.members.is_empty() || depth > MAX_GROUP_DEPTH {
            return None;
        }
        match &group.strategy {
            GroupStrategy::Select { default } => Some(
                selections
                    .get(group_name)
                    .filter(|m| group.members.contains(m))
                    .unwrap_or(default)
                    .clone(),
            ),
            GroupStrategy::Fallback => group
                .members
                .iter()
                .find(|m| self.member_looks_healthy(m, selections, telemetry, depth + 1))
                .or_else(|| group.members.first())
                .cloned(),
            GroupStrategy::LoadBalance => {
                let mut healthy: Vec<&String> = group
                    .members
                    .iter()
                    .filter(|m| self.member_looks_healthy(m, selections, telemetry, depth + 1))
                    .collect();
                if !healthy.is_empty() {
                    let shift = (hash_key as usize) % healthy.len();
                    healthy.rotate_left(shift);
                    Some(healthy[0].clone())
                } else {
                    group.members.first().cloned()
                }
            }
            GroupStrategy::UrlTest { tolerance_ms } | GroupStrategy::SmartEwma { tolerance_ms } => {
                let use_ewma = matches!(group.strategy, GroupStrategy::SmartEwma { .. });
                let mut annotated: Vec<(usize, &str, bool, Option<u64>)> = group
                    .members
                    .iter()
                    .enumerate()
                    .map(|(idx, m)| {
                        let (healthy, metric) = if use_ewma {
                            self.member_smart_score(m, selections, telemetry, depth + 1)
                        } else {
                            self.member_health_and_rtt(m, selections, telemetry, depth + 1)
                        };
                        (idx, m.as_str(), healthy, metric)
                    })
                    .collect();
                let min_metric = annotated
                    .iter()
                    .filter(|(_, _, healthy, _)| *healthy)
                    .filter_map(|(_, _, _, m)| *m)
                    .min();
                let threshold =
                    min_metric.map(|best| best.saturating_add(u64::from(*tolerance_ms)));
                annotated.sort_by_key(|&(idx, _, healthy, metric)| {
                    let health_rank = u8::from(!healthy);
                    let tier_and_rtt = match (threshold, metric) {
                        (Some(limit), Some(ms)) if ms <= limit => (0u8, 0u64),
                        (Some(_), Some(ms)) => (1u8, ms),
                        (_, None) => (2u8, u64::MAX),
                        (None, Some(ms)) => (0u8, ms),
                    };
                    (health_rank, tier_and_rtt.0, tier_and_rtt.1, idx)
                });
                annotated.first().map(|(_, m, _, _)| (*m).to_owned())
            }
        }
    }

    pub(crate) fn resolve_live_group_hops<'a>(
        &'a self,
        start_target: &'a str,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
        hash_key: u64,
    ) -> (
        Vec<cn_client::TraceGroupHopV2>,
        Option<(&'a str, &'a RouteAction)>,
    ) {
        let mut hops = Vec::new();
        let mut cur = start_target;
        let mut visited = HashSet::new();
        for depth in 0..=MAX_GROUP_DEPTH {
            if let Some((k, action)) = self.nodes.get_key_value(cur) {
                return (hops, Some((k.as_str(), action)));
            }
            let Some((gname, group)) = self.groups.get_key_value(cur) else {
                return (hops, None);
            };
            if !visited.insert(gname.as_str()) {
                return (hops, None);
            }
            let kind = match group.strategy {
                GroupStrategy::Select { .. } => "select",
                GroupStrategy::Fallback => "fallback",
                GroupStrategy::UrlTest { .. } => "url-test",
                GroupStrategy::LoadBalance => "load-balance",
                GroupStrategy::SmartEwma { .. } => "smart-ewma",
            };
            let Some(chosen) = self
                .select_direct_group_member(gname, group, selections, telemetry, hash_key, depth)
            else {
                return (hops, None);
            };
            let Some(member_ref) = group.members.iter().find(|m| *m == &chosen) else {
                return (hops, None);
            };
            hops.push(cn_client::TraceGroupHopV2 {
                group: gname.clone(),
                kind: kind.to_string(),
                selected: member_ref.clone(),
            });
            cur = member_ref.as_str();
        }
        (hops, None)
    }

    pub(crate) fn build_outbound_chain_v2(
        &self,
        leaf_name: &str,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
        hash_key: u64,
    ) -> (Vec<cn_client::TraceOutboundHopV2>, Option<String>) {
        let Some(action) = self.nodes.get(leaf_name) else {
            return (Vec::new(), None);
        };
        let final_action = action.final_action_slug().to_string();
        if matches!(
            action,
            RouteAction::Direct | RouteAction::Reject | RouteAction::RejectDrop
        ) {
            return (Vec::new(), Some(final_action));
        }

        let mut rev_chain = Vec::new();
        let mut seen = HashSet::new();
        let mut cur_name = leaf_name;
        let mut cur_action = action;

        while seen.len() < MAX_CHAIN_HOPS && seen.insert(cur_name.to_owned()) {
            let ns = telemetry.node_snapshot(cur_name);
            rev_chain.push(cn_client::TraceOutboundHopV2 {
                node: cur_name.to_owned(),
                protocol: cur_action.protocol_slug().to_string(),
                healthy: Some(ns.as_ref().map_or(true, |s| s.healthy)),
                rtt_ms: ns
                    .as_ref()
                    .and_then(|s| s.probe_rtt_ms.or(s.last_rtt_ms).or(s.handshake_rtt_ms)),
                ewma_rtt_ms: ns.as_ref().and_then(|s| s.ewma_rtt_ms),
            });

            let Some(via) = cur_action.dialer_proxy_name() else {
                break;
            };
            let (_, resolved) = self.resolve_live_group_hops(via, selections, telemetry, hash_key);
            let Some((next_leaf, next_action)) = resolved else {
                break;
            };
            if matches!(
                next_action,
                RouteAction::Direct | RouteAction::Reject | RouteAction::RejectDrop
            ) {
                break;
            }
            cur_name = next_leaf;
            cur_action = next_action;
        }

        rev_chain.reverse();
        (rev_chain, Some(final_action))
    }

    #[cfg(feature = "direct_edition")]
    pub(crate) fn tail(&self) -> Option<&Arc<crate::tail::Tail>> {
        self.nodes.values().find_map(|a| match a {
            RouteAction::Tail(t) => Some(t),
            _ => None,
        })
    }

    #[cfg(feature = "direct_edition")]
    pub(crate) fn isolate_tail<'a>(
        &self,
        mut candidates: Vec<(&'a str, &'a RouteAction)>,
        target: TargetAddr<'_>,
        original: Option<IpAddr>,
    ) -> Vec<(&'a str, &'a RouteAction)> {
        if let Some(tail) = self.tail() {
            let private = match target.host {
                TargetHost::Domain(name) => tail.owns_name(name),
                TargetHost::Ip(ip) => crate::tail::overlay(ip),
            };
            if private
                || original.is_some_and(crate::tail::overlay)
                || candidates
                    .iter()
                    .any(|(_, action)| matches!(action, RouteAction::Tail(_)))
            {
                candidates.retain(|(_, action)| {
                    matches!(action, RouteAction::Tail(_) | RouteAction::Reject)
                });
            }
        }
        candidates
    }

    pub(crate) fn resolve_candidates<'a>(
        &'a self,
        target: &'a str,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
    ) -> Vec<(&'a str, &'a RouteAction)> {
        self.resolve_candidates_hashed(target, selections, telemetry, 0)
    }

    pub(crate) fn resolve_candidates_hashed<'a>(
        &'a self,
        target: &'a str,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
        hash_key: u64,
    ) -> Vec<(&'a str, &'a RouteAction)> {
        let mut out = Vec::new();
        let mut seen_leaves = HashSet::new();
        self.collect_candidates(
            target,
            selections,
            telemetry,
            hash_key,
            0,
            &mut seen_leaves,
            &mut out,
        );
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn collect_candidates<'a>(
        &'a self,
        target: &'a str,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
        hash_key: u64,
        depth: usize,
        seen_leaves: &mut HashSet<&'a str>,
        out: &mut Vec<(&'a str, &'a RouteAction)>,
    ) {
        if depth > MAX_GROUP_DEPTH {
            return;
        }
        if let Some(action) = self.nodes.get(target) {
            if seen_leaves.insert(target) {
                out.push((target, action));
            }
            return;
        }
        let Some(group) = self.groups.get(target) else {
            return;
        };
        match &group.strategy {
            GroupStrategy::Select { default } => {
                let chosen = selections
                    .get(target)
                    .filter(|m| group.members.contains(m))
                    .unwrap_or(default);
                if let Some(member) = group.members.iter().find(|m| *m == chosen) {
                    self.collect_candidates(
                        member.as_str(),
                        selections,
                        telemetry,
                        hash_key,
                        depth + 1,
                        seen_leaves,
                        out,
                    );
                }
            }
            GroupStrategy::Fallback => {
                let mut healthy_members = Vec::with_capacity(group.members.len());
                let mut unhealthy_members = Vec::new();
                for member in &group.members {
                    if self.member_looks_healthy(member, selections, telemetry, depth + 1) {
                        healthy_members.push(member.as_str());
                    } else {
                        unhealthy_members.push(member.as_str());
                    }
                }
                for member in healthy_members.into_iter().chain(unhealthy_members) {
                    self.collect_candidates(
                        member,
                        selections,
                        telemetry,
                        hash_key,
                        depth + 1,
                        seen_leaves,
                        out,
                    );
                }
            }
            GroupStrategy::LoadBalance => {
                let mut healthy_members = Vec::with_capacity(group.members.len());
                let mut unhealthy_members = Vec::new();
                for member in &group.members {
                    if self.member_looks_healthy(member, selections, telemetry, depth + 1) {
                        healthy_members.push(member.as_str());
                    } else {
                        unhealthy_members.push(member.as_str());
                    }
                }
                if !healthy_members.is_empty() {
                    let shift = (hash_key as usize) % healthy_members.len();
                    healthy_members.rotate_left(shift);
                }
                for member in healthy_members.into_iter().chain(unhealthy_members) {
                    self.collect_candidates(
                        member,
                        selections,
                        telemetry,
                        hash_key,
                        depth + 1,
                        seen_leaves,
                        out,
                    );
                }
            }
            GroupStrategy::UrlTest { tolerance_ms } | GroupStrategy::SmartEwma { tolerance_ms } => {
                let use_ewma = matches!(group.strategy, GroupStrategy::SmartEwma { .. });
                let mut annotated: Vec<(usize, &str, bool, Option<u64>)> = group
                    .members
                    .iter()
                    .enumerate()
                    .map(|(idx, m)| {
                        let (healthy, metric) = if use_ewma {
                            self.member_smart_score(m, selections, telemetry, depth + 1)
                        } else {
                            self.member_health_and_rtt(m, selections, telemetry, depth + 1)
                        };
                        (idx, m.as_str(), healthy, metric)
                    })
                    .collect();
                let min_metric = annotated
                    .iter()
                    .filter(|(_, _, healthy, _)| *healthy)
                    .filter_map(|(_, _, _, m)| *m)
                    .min();
                let threshold =
                    min_metric.map(|best| best.saturating_add(u64::from(*tolerance_ms)));
                annotated.sort_by_key(|&(idx, _, healthy, metric)| {
                    let health_rank = u8::from(!healthy);
                    let tier_and_rtt = match (threshold, metric) {
                        (Some(limit), Some(ms)) if ms <= limit => (0u8, 0u64),
                        (Some(_), Some(ms)) => (1u8, ms),
                        (_, None) => (2u8, u64::MAX),
                        (None, Some(ms)) => (0u8, ms),
                    };
                    (health_rank, tier_and_rtt.0, tier_and_rtt.1, idx)
                });
                for (_, member, _, _) in annotated {
                    self.collect_candidates(
                        member,
                        selections,
                        telemetry,
                        hash_key,
                        depth + 1,
                        seen_leaves,
                        out,
                    );
                }
            }
        }
    }

    fn member_looks_healthy(
        &self,
        member: &str,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
        depth: usize,
    ) -> bool {
        self.member_health_and_rtt(member, selections, telemetry, depth)
            .0
    }

    fn member_health_and_rtt(
        &self,
        member: &str,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
        depth: usize,
    ) -> (bool, Option<u64>) {
        if depth > MAX_GROUP_DEPTH {
            return (false, None);
        }
        if let Some(action) = self.nodes.get(member) {
            return match action.upstream_endpoint() {
                None => (true, Some(0)),
                Some(UpstreamEndpoint::Direct(_) | UpstreamEndpoint::DirectDomain { .. }) => {
                    telemetry.node_health_and_rtt(member)
                }
                Some(UpstreamEndpoint::Detour { via, .. }) => {
                    let (self_healthy, self_rtt) = telemetry.node_health_and_rtt(member);
                    let (via_healthy, via_rtt) =
                        self.member_health_and_rtt(via, selections, telemetry, depth + 1);
                    let combined_rtt = match (self_rtt, via_rtt) {
                        (Some(ms), _) => Some(ms),
                        (None, Some(ms)) => Some(ms),
                        (None, None) => None,
                    };
                    (self_healthy && via_healthy, combined_rtt)
                }
            };
        }
        let Some(group) = self.groups.get(member) else {
            return (false, None);
        };
        match &group.strategy {
            GroupStrategy::Select { default } => {
                let chosen = selections
                    .get(member)
                    .filter(|m| group.members.contains(m))
                    .unwrap_or(default);
                self.member_health_and_rtt(chosen, selections, telemetry, depth + 1)
            }
            GroupStrategy::Fallback
            | GroupStrategy::UrlTest { .. }
            | GroupStrategy::LoadBalance
            | GroupStrategy::SmartEwma { .. } => {
                let mut any_healthy = false;
                let mut best_rtt: Option<u64> = None;
                for sub in &group.members {
                    let (h, rtt) =
                        self.member_health_and_rtt(sub, selections, telemetry, depth + 1);
                    if h {
                        any_healthy = true;
                        if let Some(ms) = rtt {
                            best_rtt = Some(best_rtt.map_or(ms, |cur| cur.min(ms)));
                        }
                    }
                }
                (any_healthy, best_rtt)
            }
        }
    }

    fn member_smart_score(
        &self,
        member: &str,
        selections: &BTreeMap<String, String>,
        telemetry: &Telemetry,
        depth: usize,
    ) -> (bool, Option<u64>) {
        if depth > MAX_GROUP_DEPTH {
            return (false, None);
        }
        if let Some(action) = self.nodes.get(member) {
            return match action.upstream_endpoint() {
                None => (true, Some(0)),
                Some(UpstreamEndpoint::Direct(_) | UpstreamEndpoint::DirectDomain { .. }) => {
                    telemetry.node_smart_score(member)
                }
                Some(UpstreamEndpoint::Detour { via, .. }) => {
                    let (self_healthy, self_score) = telemetry.node_smart_score(member);
                    let (via_healthy, via_score) =
                        self.member_smart_score(via, selections, telemetry, depth + 1);
                    let combined = match (self_score, via_score) {
                        (Some(a), Some(b)) => Some(a.saturating_add(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                    (self_healthy && via_healthy, combined)
                }
            };
        }
        let Some(group) = self.groups.get(member) else {
            return (false, None);
        };
        match &group.strategy {
            GroupStrategy::Select { default } => {
                let chosen = selections
                    .get(member)
                    .filter(|m| group.members.contains(m))
                    .unwrap_or(default);
                self.member_smart_score(chosen, selections, telemetry, depth + 1)
            }
            GroupStrategy::Fallback
            | GroupStrategy::UrlTest { .. }
            | GroupStrategy::LoadBalance
            | GroupStrategy::SmartEwma { .. } => {
                let mut any_healthy = false;
                let mut best_score: Option<u64> = None;
                for sub in &group.members {
                    let (h, s) = self.member_smart_score(sub, selections, telemetry, depth + 1);
                    if h {
                        any_healthy = true;
                        if let Some(ms) = s {
                            best_score = Some(best_score.map_or(ms, |cur| cur.min(ms)));
                        }
                    }
                }
                (any_healthy, best_score)
            }
        }
    }

    pub(crate) fn ensure_not_listener(&self, listener: SocketAddr) -> io::Result<()> {
        for action in self.nodes.values() {
            if action.direct_socket_addr() == Some(listener) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "outbound upstream points to listener",
                ));
            }
        }
        Ok(())
    }
}

pub(crate) fn compile_node(
    node: &OutboundNode,
    roots: &RootCertStore,
) -> Result<RouteAction, ConfigError> {
    match &node.settings {
        OutboundSettings::Direct => {
            if node.dialer_proxy.is_some()
                || node.tfo
                || node.mptcp
                || node.interface_name.is_some()
                || node.routing_mark.is_some()
            {
                return Err(ConfigError::new(
                    format!("proxies[{}]", node.name),
                    "custom socket options on DIRECT are not supported",
                ));
            }
            Ok(RouteAction::Direct)
        }
        OutboundSettings::Reject {
            drop_silently: false,
        } => Ok(RouteAction::Reject),
        OutboundSettings::Reject {
            drop_silently: true,
        } => Ok(RouteAction::RejectDrop),
        OutboundSettings::Socks { version: 4, .. } | OutboundSettings::Socks4a { .. } => {
            Ok(RouteAction::Socks4(Socks4Upstream::from_node(node)?))
        }
        OutboundSettings::Ssh { .. } => Ok(RouteAction::Ssh(SshUpstream::from_node(node)?)),
        OutboundSettings::Socks { .. } => Ok(RouteAction::Socks5(Socks5Upstream::from_node(node)?)),
        OutboundSettings::NaiveProxy { .. } => {
            Ok(RouteAction::Naive(NaiveUpstream::from_node(node, roots)?))
        }
        OutboundSettings::Http { .. } => Ok(RouteAction::Http(HttpConnectUpstream::from_node(
            node, roots,
        )?)),
        OutboundSettings::Trojan { .. } => {
            Ok(RouteAction::Trojan(TrojanUpstream::from_node(node, roots)?))
        }
        OutboundSettings::Shadowsocks { cipher, .. } if is_ss2022_cipher(cipher) => Ok(
            RouteAction::Shadowsocks2022(Shadowsocks2022Upstream::from_node(node, roots)?),
        ),
        OutboundSettings::Shadowsocks { .. } => Ok(RouteAction::Shadowsocks(
            ShadowsocksUpstream::from_node(node, roots)?,
        )),
        OutboundSettings::Vless { .. } => {
            Ok(RouteAction::Vless(VlessUpstream::from_node(node, roots)?))
        }
        OutboundSettings::Vmess { .. } => {
            Ok(RouteAction::Vmess(VmessUpstream::from_node(node, roots)?))
        }
        OutboundSettings::Masque { .. } => {
            Ok(RouteAction::Masque(MasqueUpstream::from_node(node, roots)?))
        }
        OutboundSettings::Hysteria { .. } => Ok(RouteAction::Hysteria1(
            Hysteria1Upstream::from_node(node, roots)?,
        )),
        OutboundSettings::Hysteria2 { .. } => Ok(RouteAction::Hysteria2(
            Hysteria2Upstream::from_node(node, roots)?,
        )),
        OutboundSettings::Tuic { .. } => {
            Ok(RouteAction::Tuic(TuicUpstream::from_node(node, roots)?))
        }
        OutboundSettings::Juicity { .. } => Ok(RouteAction::Juicity(JuicityUpstream::from_node(
            node, roots,
        )?)),
        OutboundSettings::AnyTls { .. } => {
            Ok(RouteAction::AnyTls(AnyTlsUpstream::from_node(node, roots)?))
        }
        OutboundSettings::ShadowTls { .. } => {
            Ok(RouteAction::ShadowTls(ShadowTls::from_node(node, roots)?))
        }
        OutboundSettings::Snell { .. } => Ok(RouteAction::Snell(SnellUpstream::from_node(node)?)),
        OutboundSettings::WireGuard { .. } => {
            let upstream = WireGuardOutbound::from_node(node)?;
            let config = upstream
                .upstream_endpoint()
                .detour_target()
                .map(|_| Arc::new(node.clone()));
            Ok(RouteAction::WireGuard(upstream, config))
        }
        _ => Err(ConfigError::new(
            format!("proxies[{}].type", node.name),
            "outbound protocol is not supported by this dataplane",
        )),
    }
}
