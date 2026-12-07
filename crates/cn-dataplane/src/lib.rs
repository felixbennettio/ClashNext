//! A bounded Mixed (SOCKS5 + HTTP `CONNECT` + HTTP forward) TCP relay with policy groups,
//! `dialer-proxy` multi-hop chaining, telemetry, atomic hot-reload, and native
//! SOCKS4/4a, SOCKS5, HTTP(S) CONNECT, Trojan, Shadowsocks AEAD and 2022,
//! VLESS, VMess AEAD, Hysteria2, TUIC v5, SSH, and WireGuard family outbounds.
//!
//! Inbound listeners bind loopback addresses only. `DIRECT` routes remain
//! restricted to loopback destinations (`127.0.0.1`, `::1`, and `localhost`
//! without DNS). Rules targeting a validated proxy node or `Select` /
//! `Fallback` / `UrlTest` group forward the requested literal IP or domain
//! verbatim and never fall back to `DIRECT` unless `DIRECT` is explicitly
//! configured as a group member.

mod anytls;
pub mod bootstrap;
#[cfg(feature = "direct_edition")]
pub mod bridge;
#[cfg(test)]
mod cli_test_support;
pub mod controller;
mod grpc;
mod http2;
mod hysteria1;
mod hysteria2;
mod hysteria_cc;
mod juicity;
mod masque;
mod naive;
pub mod outbound;
pub mod packet;
pub mod prober;
pub mod protocols;
mod quic_obfs;
mod reality;
pub mod runtime;
mod shadowtls;
mod snell;
pub mod sniff;
mod socks4;
mod ss2022;
mod ssh;
#[cfg(feature = "direct_edition")]
mod tail;
pub mod telemetry;
mod tuic;
pub mod tun;
mod tun_udp;
pub mod udp;
mod vision;
mod vless_udp;
mod vmess;
mod wg_outbound;
pub mod ws;
mod xhttp;
pub use bootstrap::{BootstrapDns, NetworkScope, SocketProtector};
use cn_rules::RuleTable;
use outbound::OutboundTable;
use protocols::{BoxStream, PrefixedStream};
pub use runtime::EngineBackend;
use runtime::ProxyRuntime;
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};
use telemetry::SessionGuard;
use tokio::{
    io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum number of accepted sessions, including handshakes and relays.
    pub max_connections: NonZeroUsize,
    /// Total time allowed for SOCKS5 negotiation, upstream connect, and reply.
    pub handshake_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: NonZeroUsize::new(64).unwrap(),
            handshake_timeout: Duration::from_secs(5),
        }
    }
}

pub struct MixedServer {
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    limits: Limits,
}

pub type Socks5Server = MixedServer;

impl MixedServer {
    /// Bind a native loopback address with loopback-only `DIRECT`, `REJECT`, and `REJECT-DROP`.
    /// Port zero selects an ephemeral port.
    pub async fn bind(addr: SocketAddr, rules: Arc<RuleTable>, limits: Limits) -> io::Result<Self> {
        let runtime = ProxyRuntime::new(rules, Arc::new(OutboundTable::direct_only()));
        runtime.set_network_scope(NetworkScope::LoopbackSandbox);
        Self::bind_runtime(addr, runtime, limits).await
    }

    /// Bind a native loopback address and route matched sessions through `outbounds`.
    pub async fn bind_with_outbounds(
        addr: SocketAddr,
        rules: Arc<RuleTable>,
        outbounds: Arc<OutboundTable>,
        limits: Limits,
    ) -> io::Result<Self> {
        let runtime = ProxyRuntime::new(rules, outbounds);
        Self::bind_runtime(addr, runtime, limits).await
    }

    /// Bind a native loopback address backed by an atomically reloadable [`ProxyRuntime`].
    pub async fn bind_runtime(
        addr: SocketAddr,
        runtime: Arc<ProxyRuntime>,
        limits: Limits,
    ) -> io::Result<Self> {
        if !addr.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 listener requires a loopback address",
            ));
        }
        if limits.handshake_timeout.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SOCKS5 handshake timeout must be positive",
            ));
        }
        if addr.port() != 0 {
            runtime.bind_listener(addr)?;
        }
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        runtime.bind_listener(local_addr)?;
        Ok(Self {
            listener,
            runtime,
            limits,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub fn runtime(&self) -> &Arc<ProxyRuntime> {
        &self.runtime
    }

    /// Accept clients until `shutdown` resolves or the listener fails.
    /// Closes the listener and cancels all accepted sessions before returning.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let Self {
            listener,
            runtime,
            limits,
        } = self;
        let mut sessions = JoinSet::new();
        let mut traffic_ticker = tokio::time::interval(Duration::from_secs(1));
        traffic_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tokio::pin!(shutdown);
        let result = loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break Ok(()),
                _ = sessions.join_next(), if !sessions.is_empty() => {},
                _ = traffic_ticker.tick() => {
                    let _ = runtime.telemetry().tick_traffic_sample();
                },
                accepted = listener.accept(), if sessions.len() < limits.max_connections.get() => {
                    match accepted {
                        Ok((client, peer)) if peer.ip().is_loopback() => {
                            sessions.spawn(serve_client(
                                client,
                                peer.port(),
                                Arc::clone(&runtime),
                                limits,
                            ));
                        }
                        Ok(_) => {},
                        Err(error) => break Err(error),
                    }
                }
            }
        };
        drop(listener);
        sessions.shutdown().await;
        result
    }
}

const VERSION: u8 = 5;
const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;
const NO_AUTH: u8 = 0;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Reply {
    Succeeded = 0,
    GeneralFailure = 1,
    NotAllowed = 2,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    CommandNotSupported = 7,
    AddressTypeNotSupported = 8,
}

pub(crate) fn map_connect_error(error: io::Error) -> Reply {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => Reply::ConnectionRefused,
        io::ErrorKind::PermissionDenied => Reply::NotAllowed,
        _ => Reply::GeneralFailure,
    }
}

pub(crate) enum Host {
    Ip(IpAddr),
    Domain(String),
}

pub(crate) struct Request {
    pub(crate) host: Host,
    pub(crate) port: u16,
}

enum SessionMode {
    Stream {
        initial_client_bytes: Vec<u8>,
        upstream: BoxStream,
    },
    UdpAssociate {
        udp_relay: UdpSocket,
    },
}

async fn serve_client(
    mut client: TcpStream,
    src_port: u16,
    runtime: Arc<ProxyRuntime>,
    limits: Limits,
) {
    let mut guard = runtime.telemetry().enter_session();
    let opening = handshake_mixed(&mut client, src_port, &runtime, &mut guard);
    match timeout(limits.handshake_timeout, opening).await {
        Ok(Ok(Some(SessionMode::Stream {
            initial_client_bytes,
            mut upstream,
        }))) => {
            let prefixed = PrefixedStream::new(initial_client_bytes, client);
            let mut counted_client = guard.wrap_session_stream(prefixed);
            let mut cancel_rx = guard.cancel_receiver();
            // EOF shuts down the opposite write half while the reverse copy continues;
            // controller `DELETE /connections` cancels the relay immediately.
            tokio::select! {
                _ = copy_bidirectional(&mut counted_client, &mut upstream) => {}
                _ = cancel_rx.changed() => {}
            }
            let _ = counted_client.shutdown().await;
            let _ = upstream.shutdown().await;
        }
        Ok(Ok(Some(SessionMode::UdpAssociate { udp_relay }))) => {
            serve_udp_association(&mut client, udp_relay, &runtime, limits.handshake_timeout).await;
        }
        _ => {}
    }
}

async fn serve_udp_association(
    client: &mut TcpStream,
    udp_relay: UdpSocket,
    runtime: &ProxyRuntime,
    packet_timeout: Duration,
) {
    let udp_relay = Arc::new(udp_relay);
    let mut quic = snell::quic::Association::default();
    let mut ctrl_buf = [0u8; 1];
    let mut pkt = vec![0u8; 65_535];
    loop {
        tokio::select! {
            ctrl = client.read(&mut ctrl_buf) => {
                match ctrl {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            recv_res = udp_relay.recv_from(&mut pkt) => {
                let Ok((n, peer)) = recv_res else {
                    break;
                };
                if !peer.ip().is_loopback() {
                    continue;
                }
                let Some((req, hdr_len)) = decode_socks5_udp_datagram(&pkt[..n]) else {
                    continue;
                };
                let header_wire = pkt[..hdr_len].to_vec();
                let payload = &pkt[hdr_len..n];
                match runtime.dispatch_udp_datagram(req, peer.port(), payload, packet_timeout).await {
                    Ok(runtime::UdpDispatch::Reply(reply_payload)) => {
                        let mut frame = header_wire;
                        frame.extend_from_slice(&reply_payload);
                        let _ = udp_relay.send_to(&frame, peer).await;
                    }
                    Ok(runtime::UdpDispatch::SnellQuic(route)) => {
                        quic.forward(&udp_relay, peer, header_wire, route, payload).await;
                    }
                    Err(_) => {}
                }
            }
        }
    }
}

fn decode_socks5_udp_datagram(pkt: &[u8]) -> Option<(Request, usize)> {
    if pkt.len() < 10 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
        return None;
    }
    match pkt[3] {
        IPV4 => {
            let ip = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
            let port = u16::from_be_bytes([pkt[8], pkt[9]]);
            if port == 0 {
                return None;
            }
            Some((
                Request {
                    host: Host::Ip(IpAddr::V4(ip)),
                    port,
                },
                10,
            ))
        }
        IPV6 => {
            if pkt.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&pkt[4..20]);
            let port = u16::from_be_bytes([pkt[20], pkt[21]]);
            if port == 0 {
                return None;
            }
            Some((
                Request {
                    host: Host::Ip(IpAddr::V6(Ipv6Addr::from(octets))),
                    port,
                },
                22,
            ))
        }
        DOMAIN => {
            let len = usize::from(*pkt.get(4)?);
            let hdr_len = 5 + len + 2;
            if len == 0 || pkt.len() < hdr_len {
                return None;
            }
            let name = std::str::from_utf8(&pkt[5..5 + len]).ok()?;
            if !name.bytes().all(|b| b.is_ascii_graphic()) {
                return None;
            }
            let port = u16::from_be_bytes([pkt[5 + len], pkt[6 + len]]);
            if port == 0 {
                return None;
            }
            Some((
                Request {
                    host: Host::Domain(name.to_owned()),
                    port,
                },
                hdr_len,
            ))
        }
        _ => None,
    }
}

async fn handshake_mixed(
    client: &mut TcpStream,
    src_port: u16,
    runtime: &ProxyRuntime,
    guard: &mut SessionGuard,
) -> io::Result<Option<SessionMode>> {
    let mut first = [0u8; 1];
    if client.read(&mut first).await? == 0 {
        return Ok(None);
    }
    match first[0] {
        VERSION => handshake_socks5(client, src_port, runtime, guard).await,
        b if b.is_ascii_alphabetic() => handshake_http(client, b, src_port, runtime, guard).await,
        _ => Ok(None),
    }
}

enum Socks5Command {
    Connect(Request),
    UdpAssociate,
}

async fn handshake_socks5(
    client: &mut TcpStream,
    src_port: u16,
    runtime: &ProxyRuntime,
    guard: &mut SessionGuard,
) -> io::Result<Option<SessionMode>> {
    let nmethods = usize::from(client.read_u8().await?);
    let mut methods = [0; 255];
    let methods = &mut methods[..nmethods];
    client.read_exact(methods).await?;
    if !methods.contains(&NO_AUTH) {
        client.write_all(&[VERSION, NO_ACCEPTABLE_METHOD]).await?;
        return Ok(None);
    }
    client.write_all(&[VERSION, NO_AUTH]).await?;

    match read_request(client).await? {
        Ok(Socks5Command::Connect(request)) => {
            let should_sniff = runtime.sniff_enabled()
                && matches!(&request.host, Host::Ip(ip) if !runtime.is_fake_ip(*ip));
            let (mut prefix, mut sniffed) = (Vec::new(), None);
            let mut acknowledged = false;
            if should_sniff {
                let (defer_reply, require_prefix) = runtime.sniff_reply_policy(&request, src_port);
                if !defer_reply {
                    send_reply(client, Reply::Succeeded, None).await?;
                    acknowledged = true;
                } else if require_prefix && client.peek(&mut [0; 1]).await? == 0 {
                    return Ok(None);
                }
                (prefix, sniffed) = sniff::peek_and_sniff(
                    client,
                    sniff::DEFAULT_SNIFF_MAX_BYTES,
                    sniff::DEFAULT_SNIFF_TIMEOUT,
                )
                .await?;
            }
            match runtime
                .connect_request_with_sniff(request, sniffed.as_deref(), src_port, guard)
                .await
            {
                Ok((upstream, local)) => {
                    if !acknowledged {
                        send_reply(client, Reply::Succeeded, local).await?;
                    }
                    Ok(Some(SessionMode::Stream {
                        initial_client_bytes: prefix,
                        upstream,
                    }))
                }
                Err(reply) => {
                    if !acknowledged {
                        send_reply(client, reply, None).await?;
                    }
                    Ok(None)
                }
            }
        }
        Ok(Socks5Command::UdpAssociate) => {
            let bind_ip = client.local_addr()?.ip();
            match UdpSocket::bind((bind_ip, 0)).await {
                Ok(udp_relay) => {
                    let bound = udp_relay.local_addr()?;
                    send_reply(client, Reply::Succeeded, Some(bound)).await?;
                    Ok(Some(SessionMode::UdpAssociate { udp_relay }))
                }
                Err(_) => {
                    send_reply(client, Reply::GeneralFailure, None).await?;
                    Ok(None)
                }
            }
        }
        Err(reply) => {
            send_reply(client, reply, None).await?;
            Ok(None)
        }
    }
}

enum ParsedHttpProxy {
    Connect {
        request: Request,
        leftover: Vec<u8>,
    },
    Forward {
        request: Request,
        rewritten_payload: Vec<u8>,
    },
}

async fn handshake_http(
    client: &mut TcpStream,
    first_byte: u8,
    src_port: u16,
    runtime: &ProxyRuntime,
    guard: &mut SessionGuard,
) -> io::Result<Option<SessionMode>> {
    let mut buf = Vec::with_capacity(512);
    buf.push(first_byte);
    let mut chunk = [0u8; 512];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            let _ = send_http_error(client, "431 Request Header Fields Too Large").await;
            return Ok(None);
        }
        let n = client.read(&mut chunk).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };

    let Some(parsed) = parse_http_proxy_buffer(&buf[..header_end], &buf[header_end..]) else {
        let _ = send_http_error(client, "400 Bad Request").await;
        return Ok(None);
    };

    match parsed {
        ParsedHttpProxy::Connect { request, leftover } => {
            let is_raw_ip = matches!(&request.host, Host::Ip(ip) if !runtime.is_fake_ip(*ip));
            let mut acknowledged = false;
            let (prefix, sniffed) = if is_raw_ip && leftover.is_empty() && runtime.sniff_enabled() {
                let (defer_reply, require_prefix) = runtime.sniff_reply_policy(&request, src_port);
                if !defer_reply {
                    client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await?;
                    client.flush().await?;
                    acknowledged = true;
                } else if require_prefix && client.peek(&mut [0; 1]).await? == 0 {
                    return Ok(None);
                }
                sniff::peek_and_sniff(
                    client,
                    sniff::DEFAULT_SNIFF_MAX_BYTES,
                    sniff::DEFAULT_SNIFF_TIMEOUT,
                )
                .await?
            } else {
                let domain = if is_raw_ip {
                    sniff::sniff_domain(&leftover)
                } else {
                    None
                };
                (leftover, domain)
            };
            match runtime
                .connect_request_with_sniff(request, sniffed.as_deref(), src_port, guard)
                .await
            {
                Ok((upstream, _)) => {
                    if !acknowledged {
                        client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await?;
                        client.flush().await?;
                    }
                    Ok(Some(SessionMode::Stream {
                        initial_client_bytes: prefix,
                        upstream,
                    }))
                }
                Err(reply) => {
                    if !acknowledged {
                        send_http_error(client, http_status_for_reply(reply)).await?;
                    }
                    Ok(None)
                }
            }
        }
        ParsedHttpProxy::Forward {
            request,
            rewritten_payload,
        } => match runtime.connect_request(request, src_port, guard).await {
            Ok((upstream, _)) => Ok(Some(SessionMode::Stream {
                initial_client_bytes: rewritten_payload,
                upstream,
            })),
            Err(reply) => {
                let _ = send_http_error(client, http_status_for_reply(reply)).await;
                Ok(None)
            }
        },
    }
}

fn http_status_for_reply(reply: Reply) -> &'static str {
    match reply {
        Reply::NotAllowed => "403 Forbidden",
        Reply::CommandNotSupported | Reply::AddressTypeNotSupported => "400 Bad Request",
        Reply::ConnectionRefused
        | Reply::HostUnreachable
        | Reply::GeneralFailure
        | Reply::Succeeded => "502 Bad Gateway",
    }
}

async fn send_http_error(client: &mut TcpStream, status: &'static str) -> io::Result<()> {
    let resp = format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    client.write_all(resp.as_bytes()).await?;
    client.flush().await?;
    client.shutdown().await
}

fn parse_http_proxy_buffer(header_bytes: &[u8], leftover: &[u8]) -> Option<ParsedHttpProxy> {
    let head = std::str::from_utf8(header_bytes).ok()?;
    let mut lines = head.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?;
    let raw_target = parts.next()?;
    let version = parts.next()?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return None;
    }

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = parse_authority(raw_target, None)?;
        return Some(ParsedHttpProxy::Connect {
            request: Request { host, port },
            leftover: leftover.to_vec(),
        });
    }

    let upper_method = method.to_ascii_uppercase();
    if !matches!(
        upper_method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS" | "PATCH"
    ) {
        return None;
    }
    if raw_target.len() <= 7 || !raw_target[..7].eq_ignore_ascii_case("http://") {
        return None;
    }
    let without_scheme = raw_target[7..]
        .split('#')
        .next()
        .unwrap_or(&raw_target[7..]);
    let (authority, origin_path) = if let Some(slash_idx) = without_scheme.find('/') {
        (
            &without_scheme[..slash_idx],
            without_scheme[slash_idx..].to_owned(),
        )
    } else if let Some(query_idx) = without_scheme.find('?') {
        (
            &without_scheme[..query_idx],
            format!("/{}", &without_scheme[query_idx..]),
        )
    } else {
        (without_scheme, "/".to_owned())
    };
    let (host, port) = parse_authority(authority, Some(80))?;

    let mut rewritten = Vec::with_capacity(header_bytes.len() + leftover.len() + 32);
    rewritten.extend_from_slice(format!("{upper_method} {origin_path} {version}\r\n").as_bytes());
    let mut saw_host = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, _)) = line.split_once(':') else {
            return None;
        };
        let trimmed_name = name.trim();
        if trimmed_name.eq_ignore_ascii_case("proxy-connection")
            || trimmed_name.eq_ignore_ascii_case("proxy-authorization")
            || trimmed_name.eq_ignore_ascii_case("keep-alive")
            || trimmed_name.eq_ignore_ascii_case("connection")
        {
            continue;
        }
        if trimmed_name.eq_ignore_ascii_case("host") {
            saw_host = true;
        }
        rewritten.extend_from_slice(line.as_bytes());
        rewritten.extend_from_slice(b"\r\n");
    }
    if !saw_host {
        rewritten.extend_from_slice(format!("Host: {authority}\r\n").as_bytes());
    }
    rewritten.extend_from_slice(b"Connection: close\r\n\r\n");
    rewritten.extend_from_slice(leftover);

    Some(ParsedHttpProxy::Forward {
        request: Request { host, port },
        rewritten_payload: rewritten,
    })
}

fn parse_authority(raw: &str, default_port: Option<u16>) -> Option<(Host, u16)> {
    if raw.is_empty() {
        return None;
    }
    if let Some(after_open) = raw.strip_prefix('[') {
        let close = after_open.find(']')?;
        let ipv6_str = &after_open[..close];
        let ip: Ipv6Addr = ipv6_str.parse().ok()?;
        let rest = &after_open[close + 1..];
        let port = if rest.is_empty() {
            default_port?
        } else {
            rest.strip_prefix(':')?.parse::<u16>().ok()?
        };
        if port == 0 {
            return None;
        }
        return Some((Host::Ip(IpAddr::V6(ip)), port));
    }

    let (host_str, port) = match raw.split_once(':') {
        Some((h, p)) => {
            if p.contains(':') {
                return None;
            }
            let parsed_port = p.parse::<u16>().ok()?;
            (h, parsed_port)
        }
        None => (raw, default_port?),
    };
    if port == 0 || host_str.is_empty() {
        return None;
    }
    if let Ok(ip) = host_str.parse::<IpAddr>() {
        return Some((Host::Ip(ip), port));
    }
    if host_str.len() <= 255
        && host_str
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        Some((Host::Domain(host_str.to_owned()), port))
    } else {
        None
    }
}

async fn read_request(client: &mut TcpStream) -> io::Result<Result<Socks5Command, Reply>> {
    let mut header = [0; 4];
    client.read_exact(&mut header).await?;
    let [version, command, reserved, address_type] = header;
    if version != VERSION {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let host = match address_type {
        IPV4 => {
            let mut address = [0; 4];
            client.read_exact(&mut address).await?;
            Some(Host::Ip(Ipv4Addr::from(address).into()))
        }
        IPV6 => {
            let mut address = [0; 16];
            client.read_exact(&mut address).await?;
            Some(Host::Ip(Ipv6Addr::from(address).into()))
        }
        DOMAIN => {
            let length = usize::from(client.read_u8().await?);
            let mut name = vec![0; length];
            client.read_exact(&mut name).await?;
            String::from_utf8(name)
                .ok()
                .filter(|name| !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic()))
                .map(Host::Domain)
        }
        _ => return Ok(Err(Reply::AddressTypeNotSupported)),
    };
    let port = client.read_u16().await?;
    if reserved != 0 {
        return Ok(Err(Reply::GeneralFailure));
    }
    let Some(host) = host else {
        return Ok(Err(Reply::AddressTypeNotSupported));
    };
    match command {
        CONNECT => {
            if port == 0 {
                return Ok(Err(Reply::GeneralFailure));
            }
            Ok(Ok(Socks5Command::Connect(Request { host, port })))
        }
        UDP_ASSOCIATE => Ok(Ok(Socks5Command::UdpAssociate)),
        _ => Ok(Err(Reply::CommandNotSupported)),
    }
}

async fn send_reply(
    client: &mut TcpStream,
    reply: Reply,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    let bound = bound.unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
    let mut frame = [0; 22];
    frame[0] = VERSION;
    frame[1] = reply as u8;
    let port_offset = match bound.ip() {
        IpAddr::V4(ip) => {
            frame[3] = IPV4;
            frame[4..8].copy_from_slice(&ip.octets());
            8
        }
        IpAddr::V6(ip) => {
            frame[3] = IPV6;
            frame[4..20].copy_from_slice(&ip.octets());
            20
        }
    };
    let end = port_offset + 2;
    frame[port_offset..end].copy_from_slice(&bound.port().to_be_bytes());
    client.write_all(&frame[..end]).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocols::{
            accept_shadowsocks_echo_once, accept_shadowsocks_udp_echo_once, accept_vless_echo_once,
            ShadowsocksCipher,
        },
        telemetry::FailureKind,
        ws::accept_ws_server_once,
    };
    use cn_dns::test_pki::issue_localhost_chain;
    use cn_ir::{
        clash::import_clash_yaml,
        model::{RuleSpec, RuleType},
    };
    use sha2::{Digest as _, Sha224};
    use tokio::{sync::oneshot, task::JoinHandle};
    use tokio_rustls::TlsAcceptor;

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    fn rule(rule_type: RuleType, payload: &str, target: &str) -> RuleSpec {
        RuleSpec {
            rule_type,
            payload: payload.into(),
            target: target.into(),
            no_resolve: false,
        }
    }

    async fn start_proxy(
        rules: &[RuleSpec],
    ) -> (SocketAddr, oneshot::Sender<()>, JoinHandle<io::Result<()>>) {
        let server = Socks5Server::bind(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Arc::new(RuleTable::compile(rules).unwrap()),
            Limits::default(),
        )
        .await
        .unwrap();
        let addr = server.local_addr().unwrap();
        let (stop, shutdown) = oneshot::channel();
        let task = tokio::spawn(server.serve(async move {
            let _ = shutdown.await;
        }));
        (addr, stop, task)
    }

    async fn start_profile_proxy(
        yaml: &str,
    ) -> (
        SocketAddr,
        Arc<ProxyRuntime>,
        oneshot::Sender<()>,
        JoinHandle<io::Result<()>>,
    ) {
        let profile = import_clash_yaml(yaml).unwrap();
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        let server = Socks5Server::bind_runtime(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Arc::clone(&runtime),
            Limits::default(),
        )
        .await
        .unwrap();
        let addr = server.local_addr().unwrap();
        let (stop, shutdown) = oneshot::channel();
        let task = tokio::spawn(server.serve(async move {
            let _ = shutdown.await;
        }));
        (addr, runtime, stop, task)
    }

    async fn negotiate(proxy: SocketAddr) -> TcpStream {
        let mut client = TcpStream::connect(proxy).await.unwrap();
        client.write_all(&[5, 2, 2, 0]).await.unwrap();
        let mut reply = [0; 2];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0]);
        client
    }

    async fn request(client: &mut TcpStream, address: &[u8], port: u16) -> [u8; 10] {
        let mut frame = vec![5, 1, 0];
        frame.extend_from_slice(address);
        frame.extend_from_slice(&port.to_be_bytes());
        client.write_all(&frame).await.unwrap();
        let mut reply = [0; 10];
        client.read_exact(&mut reply).await.unwrap();
        reply
    }

    async fn spawn_minimal_socks5_upstream(
        listener: TcpListener,
        tag: &'static [u8],
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            while let Ok((mut inbound, _)) = listener.accept().await {
                let tag = tag;
                tokio::spawn(async move {
                    let mut greet = [0u8; 2];
                    if inbound.read_exact(&mut greet).await.is_err() {
                        return;
                    }
                    let mut methods = vec![0u8; usize::from(greet[1])];
                    let _ = inbound.read_exact(&mut methods).await;
                    let _ = inbound.write_all(&[5, 0]).await;

                    let mut hdr = [0u8; 4];
                    if inbound.read_exact(&mut hdr).await.is_err() {
                        return;
                    }
                    let tail = match hdr[3] {
                        1 => 6,
                        4 => 18,
                        3 => usize::from(inbound.read_u8().await.unwrap_or(0)) + 2,
                        _ => return,
                    };
                    let mut rest = vec![0u8; tail];
                    let _ = inbound.read_exact(&mut rest).await;
                    let _ = inbound.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1]).await;

                    let mut buf = [0u8; 64];
                    loop {
                        let Ok(n) = inbound.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            let _ = inbound.shutdown().await;
                            break;
                        }
                        let mut out = Vec::with_capacity(tag.len() + 1 + n);
                        out.extend_from_slice(tag);
                        out.push(b':');
                        out.extend_from_slice(&buf[..n]);
                        if inbound.write_all(&out).await.is_err() {
                            break;
                        }
                    }
                });
            }
        })
    }

    #[tokio::test]
    async fn direct_relays_echo_after_client_half_close() {
        timeout(TEST_TIMEOUT, async {
            let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = echo.local_addr().unwrap().port();
            let (proxy, stop, task) =
                start_proxy(&[rule(RuleType::Domain, "localhost", "DIRECT")]).await;
            let mut client = negotiate(proxy).await;
            let reply = request(&mut client, b"\x03\x0aLOCALHOST.", port).await;
            let (mut upstream, peer) = echo.accept().await.unwrap();
            assert_eq!(&reply[..8], &[5, 0, 0, 1, 127, 0, 0, 1]);
            assert_eq!(u16::from_be_bytes([reply[8], reply[9]]), peer.port());

            let echo_task = tokio::spawn(async move {
                let mut payload = Vec::new();
                upstream.read_to_end(&mut payload).await.unwrap();
                upstream.write_all(&payload).await.unwrap();
                upstream.shutdown().await.unwrap();
            });
            client.write_all(b"loopback echo").await.unwrap();
            client.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed.as_slice(), b"loopback echo");
            echo_task.await.unwrap();
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn named_ir_rejects_keep_their_distinct_actions() {
        use cn_ir::model::{IrProfile, OutboundNode};
        let mut profile = IrProfile::default();
        for (mut node, name) in [
            (OutboundNode::reject(), "fast"),
            (OutboundNode::reject_drop(), "silent"),
        ] {
            node.name = name.into();
            profile.nodes.push(node);
        }
        profile.rules = vec![
            rule(RuleType::Domain, "localhost", "fast"),
            rule(RuleType::Match, "", "silent"),
        ];
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        let proxies = runtime.proxies_json();
        assert_eq!(proxies["fast"]["type"], "Reject");
        assert_eq!(proxies["silent"]["type"], "RejectDrop");
    }

    #[tokio::test]
    async fn dropped_handshake_expires_and_releases_its_only_slot() {
        timeout(TEST_TIMEOUT, async {
            let rules = RuleTable::compile(&[rule(RuleType::Match, "", "REJECT-DROP")]).unwrap();
            let server = MixedServer::bind(
                (Ipv4Addr::LOCALHOST, 0).into(),
                Arc::new(rules),
                Limits {
                    max_connections: NonZeroUsize::new(1).unwrap(),
                    handshake_timeout: Duration::from_millis(500),
                },
            )
            .await
            .unwrap();
            let addr = server.local_addr().unwrap();
            let (stop, shutdown) = oneshot::channel();
            let task = tokio::spawn(server.serve(async {
                let _ = shutdown.await;
            }));
            let mut first = negotiate(addr).await;
            first
                .write_all(&[5, 1, 0, 1, 127, 0, 0, 1, 0, 80])
                .await
                .unwrap();
            assert!(timeout(Duration::from_millis(100), first.read_u8())
                .await
                .is_err());
            assert_eq!(first.read(&mut [0]).await.unwrap(), 0);
            let _next = negotiate(addr).await;
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn denied_routes_do_not_dial() {
        timeout(TEST_TIMEOUT, async {
            let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = echo.local_addr().unwrap().port();
            let (proxy, stop, task) = start_proxy(&[
                rule(RuleType::Domain, "localhost", "REJECT"),
                rule(RuleType::IpCidr, "127.0.0.1/32", "ProxyGroup"),
                rule(RuleType::Domain, "unresolved.localhost", "DIRECT"),
            ])
            .await;
            let mut ipv6 = [0; 17];
            ipv6[0] = 4;
            ipv6[1..].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
            let addresses: [&[u8]; 4] = [
                b"\x03\x09localhost",
                &[1, 127, 0, 0, 1],
                b"\x03\x14unresolved.localhost",
                &ipv6,
            ];
            for address in addresses {
                let mut client = negotiate(proxy).await;
                assert_eq!(
                    request(&mut client, address, port).await,
                    [5, 2, 0, 1, 0, 0, 0, 0, 0, 0]
                );
                assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            }
            assert!(timeout(Duration::from_millis(50), echo.accept())
                .await
                .is_err());
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn shutdown_cancels_active_relay_and_handshake() {
        timeout(TEST_TIMEOUT, async {
            let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port = echo.local_addr().unwrap().port();
            let (proxy, stop, task) =
                start_proxy(&[rule(RuleType::Network, "tcp", "DIRECT")]).await;
            let mut client = negotiate(proxy).await;
            let reply = request(&mut client, &[1, 127, 0, 0, 1], port).await;
            assert_eq!(reply[1], 0);
            let (mut upstream, _) = echo.accept().await.unwrap();
            let mut byte = [0];
            client.write_all(b"x").await.unwrap();
            upstream.read_exact(&mut byte).await.unwrap();
            upstream.write_all(&byte).await.unwrap();
            client.read_exact(&mut byte).await.unwrap();
            assert_eq!(&byte, b"x");
            let mut stalled = negotiate(proxy).await;

            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(upstream.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(stalled.read(&mut [0]).await.unwrap(), 0);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn forwards_matched_domain_through_authenticated_socks5_upstream() {
        timeout(TEST_TIMEOUT, async {
            let backend = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let backend_addr = backend.local_addr().unwrap();
            let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let upstream_addr = upstream.local_addr().unwrap();

            let upstream_task = tokio::spawn(async move {
                let (mut inbound, _) = upstream.accept().await.unwrap();
                let mut greet = [0u8; 4];
                inbound.read_exact(&mut greet).await.unwrap();
                assert_eq!(greet, [5, 2, 0, 2]);
                inbound.write_all(&[5, 2]).await.unwrap();

                assert_eq!(inbound.read_u8().await.unwrap(), 1);
                let ulen = usize::from(inbound.read_u8().await.unwrap());
                let mut uname = vec![0u8; ulen];
                inbound.read_exact(&mut uname).await.unwrap();
                let plen = usize::from(inbound.read_u8().await.unwrap());
                let mut pass = vec![0u8; plen];
                inbound.read_exact(&mut pass).await.unwrap();
                assert_eq!(uname, b"operator");
                assert_eq!(pass, b" hunter2 ");
                inbound.write_all(&[1, 0]).await.unwrap();

                let mut head = [0u8; 5];
                inbound.read_exact(&mut head).await.unwrap();
                assert_eq!(&head[..4], &[5, 1, 0, 3]);
                let mut domain = vec![0u8; usize::from(head[4])];
                inbound.read_exact(&mut domain).await.unwrap();
                assert_eq!(domain, b"service.internal.test");
                let dst_port = inbound.read_u16().await.unwrap();
                assert_eq!(dst_port, backend_addr.port());

                let mut target = TcpStream::connect(backend_addr).await.unwrap();
                let egress_local = target.local_addr().unwrap();
                let mut reply = vec![5, 0, 0, 4];
                reply.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
                reply.extend_from_slice(&egress_local.port().to_be_bytes());
                inbound.write_all(&reply).await.unwrap();
                let _ = copy_bidirectional(&mut inbound, &mut target).await;
                egress_local
            });

            let backend_task = tokio::spawn(async move {
                let (mut conn, peer) = backend.accept().await.unwrap();
                let mut req = Vec::new();
                conn.read_to_end(&mut req).await.unwrap();
                assert_eq!(req, b"hello-via-socks");
                let response = format!("from={peer}");
                conn.write_all(response.as_bytes()).await.unwrap();
                conn.shutdown().await.unwrap();
                peer
            });

            let yaml = format!(
                "proxies:\n  - name: edge\n    type: socks5\n    server: 127.0.0.1\n    port: {}\n    username: operator\n    password: ' hunter2 '\nrules:\n  - DOMAIN,service.internal.test,edge\n  - MATCH,REJECT\n",
                upstream_addr.port()
            );
            let (proxy, runtime, stop, proxy_task) = start_profile_proxy(&yaml).await;

            let mut client = negotiate(proxy).await;
            let mut addr_wire = vec![3, b"service.internal.test".len() as u8];
            addr_wire.extend_from_slice(b"service.internal.test");
            let reply = request(&mut client, &addr_wire, backend_addr.port()).await;
            assert_eq!(reply[1], 0);
            client.write_all(b"hello-via-socks").await.unwrap();
            client.shutdown().await.unwrap();
            let mut body = String::new();
            client.read_to_string(&mut body).await.unwrap();

            let egress_local = upstream_task.await.unwrap();
            let observed_peer = backend_task.await.unwrap();
            assert_eq!(observed_peer, egress_local);
            assert_eq!(body, format!("from={egress_local}"));

            let snap = runtime.snapshot();
            assert_eq!(snap.bytes_uploaded, b"hello-via-socks".len() as u64);
            assert_eq!(snap.bytes_downloaded, body.len() as u64);
            assert_eq!(snap.nodes["edge"].success_count, 1);

            stop.send(()).unwrap();
            proxy_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn upstream_auth_or_transport_failures_never_fall_back_to_direct() {
        timeout(TEST_TIMEOUT, async {
            let direct_trap = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let trap_port = direct_trap.local_addr().unwrap().port();
            let auth_reject_srv = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let auth_port = auth_reject_srv.local_addr().unwrap().port();

            let reject_task = tokio::spawn(async move {
                let (mut inbound, _) = auth_reject_srv.accept().await.unwrap();
                let mut greet = [0u8; 4];
                inbound.read_exact(&mut greet).await.unwrap();
                inbound.write_all(&[5, 2]).await.unwrap();
                let mut hdr = [0u8; 2];
                inbound.read_exact(&mut hdr).await.unwrap();
                let mut u = vec![0u8; usize::from(hdr[1])];
                inbound.read_exact(&mut u).await.unwrap();
                let plen = usize::from(inbound.read_u8().await.unwrap());
                let mut p = vec![0u8; plen];
                inbound.read_exact(&mut p).await.unwrap();
                inbound.write_all(&[1, 1]).await.unwrap();
            });

            let closed_probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let closed_port = closed_probe.local_addr().unwrap().port();
            drop(closed_probe);

            let yaml = format!(
                "proxies:\n  - name: bad-auth\n    type: socks5\n    server: 127.0.0.1\n    port: {auth_port}\n    username: user\n    password: wrong\n  - name: dead-up\n    type: socks5\n    server: 127.0.0.1\n    port: {closed_port}\nrules:\n  - DOMAIN,auth.internal.test,bad-auth\n  - MATCH,dead-up\n"
            );
            let (proxy, runtime, stop, task) = start_profile_proxy(&yaml).await;

            let mut c1 = negotiate(proxy).await;
            let r1 = request(&mut c1, b"\x03\x12auth.internal.test", trap_port).await;
            assert_eq!(r1[1], Reply::NotAllowed as u8);
            reject_task.await.unwrap();

            let mut c2 = negotiate(proxy).await;
            let r2 = request(&mut c2, &[1, 127, 0, 0, 1], trap_port).await;
            assert_eq!(r2[1], Reply::ConnectionRefused as u8);

            let snap = runtime.snapshot();
            assert_eq!(
                snap.nodes["bad-auth"].last_error,
                Some(FailureKind::AuthenticationFailed)
            );
            assert_eq!(
                snap.nodes["dead-up"].last_error,
                Some(FailureKind::ConnectionRefused)
            );

            assert!(
                timeout(Duration::from_millis(50), direct_trap.accept())
                    .await
                    .is_err()
            );
            stop.send(()).unwrap();
            task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn select_fallback_urltest_and_atomic_hot_reload_preserve_active_sessions() {
        timeout(TEST_TIMEOUT, async {
            let up_a = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port_a = up_a.local_addr().unwrap().port();
            let task_a = spawn_minimal_socks5_upstream(up_a, b"A").await;

            let up_b = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let port_b = up_b.local_addr().unwrap().port();
            let task_b = spawn_minimal_socks5_upstream(up_b, b"B").await;

            let dead_probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let dead_port = dead_probe.local_addr().unwrap().port();
            drop(dead_probe);

            let yaml = format!(
                "proxies:\n  - {{name: node-a, type: socks5, server: 127.0.0.1, port: {port_a}}}\n  - {{name: node-b, type: socks5, server: 127.0.0.1, port: {port_b}}}\n  - {{name: node-dead, type: socks5, server: 127.0.0.1, port: {dead_port}}}\nproxy-groups:\n  - {{name: Manual, type: select, proxies: [node-a, node-b]}}\n  - {{name: Failover, type: fallback, proxies: [node-dead, node-b]}}\n  - {{name: Fastest, type: url-test, proxies: [node-a, node-b], tolerance: 20}}\nrules:\n  - DOMAIN,manual.test,Manual\n  - DOMAIN,failover.test,Failover\n  - DOMAIN,fast.test,Fastest\n  - MATCH,REJECT\n"
            );
            let (proxy, runtime, stop, proxy_task) = start_profile_proxy(&yaml).await;

            let mut held = negotiate(proxy).await;
            assert_eq!(request(&mut held, b"\x03\x0bmanual.test", 443).await[1], 0);
            held.write_all(b"one").await.unwrap();
            let mut reply_buf = [0u8; 5];
            held.read_exact(&mut reply_buf).await.unwrap();
            assert_eq!(&reply_buf, b"A:one");
            assert_eq!(runtime.snapshot().active_connections, 1);

            runtime.select_group("Manual", "node-b").unwrap();
            assert!(runtime.select_group("Manual", "nonexistent").is_err());
            let mut switched = negotiate(proxy).await;
            assert_eq!(
                request(&mut switched, b"\x03\x0bmanual.test", 443).await[1],
                0
            );
            switched.write_all(b"two").await.unwrap();
            switched.read_exact(&mut reply_buf).await.unwrap();
            assert_eq!(&reply_buf, b"B:two");
            drop(switched);

            let mut fb = negotiate(proxy).await;
            assert_eq!(request(&mut fb, b"\x03\x0dfailover.test", 443).await[1], 0);
            fb.write_all(b"tri").await.unwrap();
            fb.read_exact(&mut reply_buf).await.unwrap();
            assert_eq!(&reply_buf, b"B:tri");
            drop(fb);
            assert_eq!(
                runtime.snapshot().nodes["node-dead"].last_error,
                Some(FailureKind::ConnectionRefused)
            );

            runtime.record_probe_rtt("node-a", Duration::from_millis(120));
            runtime.record_probe_rtt("node-b", Duration::from_millis(25));
            let mut fast = negotiate(proxy).await;
            assert_eq!(request(&mut fast, b"\x03\x09fast.test", 443).await[1], 0);
            fast.write_all(b"ivr").await.unwrap();
            fast.read_exact(&mut reply_buf).await.unwrap();
            assert_eq!(&reply_buf, b"B:ivr");
            drop(fast);

            let invalid_profile = import_clash_yaml(
                "proxies:\n  - {name: unsupported, type: ssr, server: 127.0.0.1, port: 8388, cipher: aes-256-cfb, password: secret, protocol: origin, obfs: plain}\nrules: ['MATCH,unsupported']",
            )
            .unwrap();
            assert!(runtime.reload_profile(&invalid_profile).is_err());

            let reloaded_yaml = format!(
                "proxies:\n  - {{name: node-b, type: socks5, server: 127.0.0.1, port: {port_b}}}\nrules:\n  - DOMAIN,manual.test,REJECT\n  - DOMAIN,new-route.test,node-b\n  - MATCH,REJECT\n"
            );
            runtime
                .reload_profile(&import_clash_yaml(&reloaded_yaml).unwrap())
                .unwrap();

            let mut denied_after = negotiate(proxy).await;
            assert_eq!(
                request(&mut denied_after, b"\x03\x0bmanual.test", 443).await[1],
                Reply::NotAllowed as u8
            );
            let mut fresh = negotiate(proxy).await;
            assert_eq!(
                request(&mut fresh, b"\x03\x0enew-route.test", 443).await[1],
                0
            );
            fresh.write_all(b"new").await.unwrap();
            fresh.read_exact(&mut reply_buf).await.unwrap();
            assert_eq!(&reply_buf, b"B:new");
            drop(fresh);

            held.write_all(b"end").await.unwrap();
            held.read_exact(&mut reply_buf).await.unwrap();
            assert_eq!(&reply_buf, b"A:end");
            drop(held);

            stop.send(()).unwrap();
            proxy_task.await.unwrap().unwrap();
            task_a.abort();
            task_b.abort();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn https_connect_trojan_and_shadowsocks_aead_forward_and_reject_bad_credentials() {
        timeout(TEST_TIMEOUT, async {
            let chain = issue_localhost_chain("edge.tls.test", [1u8; 32], [2u8; 32]);
            let acceptor = TlsAcceptor::from(chain.server_config());

            // 1. HTTPS CONNECT upstream requiring Basic auth and returning buffered early greeting bytes.
            let https_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let https_port = https_listener.local_addr().unwrap().port();
            let https_acceptor = acceptor.clone();
            let https_task = tokio::spawn(async move {
                // First connection: valid Basic auth -> 200 + immediate banner in same write.
                let (tcp1, _) = https_listener.accept().await.unwrap();
                let mut tls1 = https_acceptor.accept(tcp1).await.unwrap();
                let mut req_buf = Vec::new();
                let mut tmp = [0u8; 256];
                while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tls1.read(&mut tmp).await.unwrap();
                    req_buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8(req_buf).unwrap();
                assert!(head.starts_with("CONNECT https.target.test:8443 HTTP/1.1\r\n"));
                assert!(head.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
                tls1.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\nEARLY+")
                    .await
                    .unwrap();
                let mut payload = Vec::new();
                tls1.read_to_end(&mut payload).await.unwrap();
                tls1.write_all(&payload).await.unwrap();
                let _ = tls1.shutdown().await;

                // Second connection: wrong auth -> 407 Proxy Authentication Required.
                let (tcp2, _) = https_listener.accept().await.unwrap();
                let mut tls2 = https_acceptor.accept(tcp2).await.unwrap();
                let _ = tls2.read(&mut tmp).await.unwrap();
                tls2.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    .await
                    .unwrap();
                let _ = tls2.shutdown().await;
            });

            // 2. Trojan upstream over TLS verifying 56-byte SHA-224 hex password + SOCKS5 address.
            let trojan_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let trojan_port = trojan_listener.local_addr().unwrap().port();
            let trojan_acceptor = acceptor.clone();
            let trojan_task = tokio::spawn(async move {
                let (tcp, _) = trojan_listener.accept().await.unwrap();
                let mut tls = trojan_acceptor.accept(tcp).await.unwrap();
                let mut cred = [0u8; 58];
                tls.read_exact(&mut cred).await.unwrap();
                let expected_hex = hex::encode(Sha224::digest(b"trojan-secret"));
                assert_eq!(&cred[..56], expected_hex.as_bytes());
                assert_eq!(&cred[56..58], b"\r\n");
                let mut cmd_atyp_len = [0u8; 3];
                tls.read_exact(&mut cmd_atyp_len).await.unwrap();
                assert_eq!(&cmd_atyp_len[..2], &[1, 3]);
                let mut host = vec![0u8; usize::from(cmd_atyp_len[2])];
                tls.read_exact(&mut host).await.unwrap();
                assert_eq!(host, b"trojan.target.test");
                let port = tls.read_u16().await.unwrap();
                assert_eq!(port, 443);
                let mut crlf = [0u8; 2];
                tls.read_exact(&mut crlf).await.unwrap();
                assert_eq!(&crlf, b"\r\n");

                let mut body = Vec::new();
                tls.read_to_end(&mut body).await.unwrap();
                tls.write_all(b"TROJAN:").await.unwrap();
                tls.write_all(&body).await.unwrap();
                let _ = tls.shutdown().await;
            });

            // 3. Shadowsocks AEAD (`chacha20-ietf-poly1305`) upstream.
            let ss_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let ss_port = ss_listener.local_addr().unwrap().port();
            let ss_task = tokio::spawn(async move {
                let (tcp, _) = ss_listener.accept().await.unwrap();
                accept_shadowsocks_echo_once(
                    tcp,
                    ShadowsocksCipher::ChaCha20IetfPoly1305,
                    "ss-pass-2026",
                    b"SS:",
                )
                .await
                .unwrap()
            });

            let yaml = format!(
                "proxies:\n  - {{name: https-ok, type: http, server: 127.0.0.1, port: {https_port}, username: user, password: pass, tls: true, sni: edge.tls.test}}\n  - {{name: https-bad-auth, type: http, server: 127.0.0.1, port: {https_port}, username: user, password: wrong, tls: true, sni: edge.tls.test}}\n  - {{name: https-bad-sni, type: http, server: 127.0.0.1, port: {https_port}, tls: true, sni: wrong.tls.test}}\n  - {{name: trojan-edge, type: trojan, server: 127.0.0.1, port: {trojan_port}, password: trojan-secret, sni: edge.tls.test}}\n  - {{name: ss-edge, type: ss, server: 127.0.0.1, port: {ss_port}, cipher: chacha20-ietf-poly1305, password: ss-pass-2026}}\nrules:\n  - DOMAIN,https.target.test,https-ok\n  - DOMAIN,badauth.target.test,https-bad-auth\n  - DOMAIN,badsni.target.test,https-bad-sni\n  - DOMAIN,trojan.target.test,trojan-edge\n  - DOMAIN,ss.target.test,ss-edge\n  - MATCH,REJECT\n"
            );
            let ir = import_clash_yaml(&yaml).unwrap();
            let runtime = ProxyRuntime::from_profile_with_roots(&ir, chain.root_store()).unwrap();
            let server = Socks5Server::bind_runtime(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                Arc::clone(&runtime),
                Limits::default(),
            )
            .await
            .unwrap();
            let proxy = server.local_addr().unwrap();
            let (stop, shutdown) = oneshot::channel();
            let proxy_task = tokio::spawn(server.serve(async move {
                let _ = shutdown.await;
            }));

            // Exercise HTTPS CONNECT
            let mut c_https = negotiate(proxy).await;
            assert_eq!(
                request(&mut c_https, b"\x03\x11https.target.test", 8443).await[1],
                0
            );
            c_https.write_all(b"BODY").await.unwrap();
            c_https.shutdown().await.unwrap();
            let mut resp = Vec::new();
            c_https.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"EARLY+BODY");

            // Exercise HTTPS 407 -> NotAllowed + AuthenticationFailed telemetry
            let mut c_407 = negotiate(proxy).await;
            assert_eq!(
                request(&mut c_407, b"\x03\x13badauth.target.test", 8443).await[1],
                Reply::NotAllowed as u8
            );
            assert_eq!(
                runtime.snapshot().nodes["https-bad-auth"].last_error,
                Some(FailureKind::AuthenticationFailed)
            );
            https_task.await.unwrap();

            // Exercise Trojan
            let mut c_trojan = negotiate(proxy).await;
            assert_eq!(
                request(&mut c_trojan, b"\x03\x12trojan.target.test", 443).await[1],
                0
            );
            c_trojan.write_all(b"hello-trojan").await.unwrap();
            c_trojan.shutdown().await.unwrap();
            resp.clear();
            c_trojan.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"TROJAN:hello-trojan");
            trojan_task.await.unwrap();

            // Exercise Shadowsocks AEAD
            let mut c_ss = negotiate(proxy).await;
            assert_eq!(
                request(&mut c_ss, b"\x03\x0ess.target.test", 9443).await[1],
                0
            );
            c_ss.write_all(b"aead-stream").await.unwrap();
            c_ss.shutdown().await.unwrap();
            resp.clear();
            c_ss.read_to_end(&mut resp).await.unwrap();
            assert_eq!(resp, b"SS:aead-stream");
            assert_eq!(ss_task.await.unwrap(), ("ss.target.test".to_string(), 9443));

            stop.send(()).unwrap();
            proxy_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn mixed_inbound_serves_socks5_http_connect_and_plain_http_on_same_port() {
        timeout(TEST_TIMEOUT, async {
            // Backend 1: raw echo target for SOCKS5 and HTTP CONNECT.
            let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let echo_port = echo.local_addr().unwrap().port();
            let echo_task = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut conn, _) = echo.accept().await.unwrap();
                    tokio::spawn(async move {
                        let mut data = Vec::new();
                        conn.read_to_end(&mut data).await.unwrap();
                        conn.write_all(b"ECHO:").await.unwrap();
                        conn.write_all(&data).await.unwrap();
                        let _ = conn.shutdown().await;
                    });
                }
            });

            // Backend 2: HTTP/1.1 origin verifying origin-form rewrite and stripped Proxy-Authorization.
            let origin = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let origin_port = origin.local_addr().unwrap().port();
            let origin_task = tokio::spawn(async move {
                let (mut conn, _) = origin.accept().await.unwrap();
                let mut raw = Vec::new();
                let mut tmp = [0u8; 512];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = conn.read(&mut tmp).await.unwrap();
                    raw.extend_from_slice(&tmp[..n]);
                }
                let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
                let mut body = raw[hdr_end..].to_vec();
                while body.len() < 4 {
                    let n = conn.read(&mut tmp).await.unwrap();
                    body.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8(raw[..hdr_end].to_vec()).unwrap();
                assert!(head.starts_with("POST /v1/ping?mode=mixed HTTP/1.1\r\n"), "{head}");
                assert!(!head.to_ascii_lowercase().contains("proxy-authorization"), "{head}");
                assert!(!head.to_ascii_lowercase().contains("proxy-connection"), "{head}");
                assert!(head.contains("Connection: close\r\n"), "{head}");
                assert_eq!(&body, b"DATA");
                conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nMIXEDOK")
                    .await
                    .unwrap();
                let _ = conn.shutdown().await;
            });

            let (proxy, _stop, _task) = start_proxy(&[
                rule(RuleType::Domain, "blocked.localhost", "REJECT"),
                rule(RuleType::IpCidr, "127.0.0.1/32", "DIRECT"),
                rule(RuleType::Domain, "localhost", "DIRECT"),
            ])
            .await;

            // 1. SOCKS5 on `proxy`
            let mut s5 = negotiate(proxy).await;
            assert_eq!(request(&mut s5, &[1, 127, 0, 0, 1], echo_port).await[1], 0);
            s5.write_all(b"via-s5").await.unwrap();
            s5.shutdown().await.unwrap();
            let mut out = Vec::new();
            s5.read_to_end(&mut out).await.unwrap();
            assert_eq!(out, b"ECHO:via-s5");

            // 2. HTTP CONNECT on the SAME `proxy` port (with pipelined payload bytes in initial write!)
            let mut hc = TcpStream::connect(proxy).await.unwrap();
            let connect_frame = format!(
                "CONNECT localhost:{echo_port} HTTP/1.1\r\nHost: localhost:{echo_port}\r\n\r\npipelined"
            );
            hc.write_all(connect_frame.as_bytes()).await.unwrap();
            hc.shutdown().await.unwrap();
            out.clear();
            hc.read_to_end(&mut out).await.unwrap();
            let out_str = std::str::from_utf8(&out).unwrap();
            assert!(
                out_str.starts_with("HTTP/1.1 200 Connection Established\r\n\r\nECHO:pipelined"),
                "{out_str}"
            );

            // 3. Plain HTTP forward proxy on the SAME `proxy` port
            let mut hp = TcpStream::connect(proxy).await.unwrap();
            let plain_req = format!(
                "POST http://127.0.0.1:{origin_port}/v1/ping?mode=mixed HTTP/1.1\r\nHost: 127.0.0.1:{origin_port}\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\nContent-Length: 4\r\n\r\nDATA"
            );
            hp.write_all(plain_req.as_bytes()).await.unwrap();
            out.clear();
            hp.read_to_end(&mut out).await.unwrap();
            let plain_resp = std::str::from_utf8(&out).unwrap();
            assert!(plain_resp.starts_with("HTTP/1.1 200 OK\r\n"), "{plain_resp}");
            assert!(plain_resp.ends_with("\r\n\r\nMIXEDOK"), "{plain_resp}");

            // 4. Denied route over HTTP CONNECT returns 403 Forbidden without dialing
            let mut denied = TcpStream::connect(proxy).await.unwrap();
            denied
                .write_all(b"CONNECT blocked.localhost:443 HTTP/1.1\r\nHost: blocked.localhost:443\r\n\r\n")
                .await
                .unwrap();
            out.clear();
            denied.read_to_end(&mut out).await.unwrap();
            assert!(
                String::from_utf8_lossy(&out).starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "{:?}",
                String::from_utf8_lossy(&out)
            );

            echo_task.await.unwrap();
            origin_task.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn multi_hop_dialer_proxy_chains_socks5_into_vless_tls_and_tracks_hop_telemetry() {
        timeout(TEST_TIMEOUT, async {
            let vless_uuid = uuid::Uuid::parse_str("a1b2c3d4-e5f6-47a8-9b0c-112233445566").unwrap();
            let chain = issue_localhost_chain("vless-hop.internal.test", [7u8; 32], [8u8; 32]);
            let tls_acceptor = TlsAcceptor::from(chain.server_config());

            // Hop 2: VLESS over TLS server accepting 1 valid session (with 2-byte response addons)
            // and 1 wrong-UUID session (rejected fail-closed).
            let vless_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let vless_addr = vless_listener.local_addr().unwrap();
            let vless_uuid_bytes = vless_uuid.into_bytes();
            let vless_task = tokio::spawn(async move {
                let (tcp1, _) = vless_listener.accept().await.unwrap();
                let tls1 = tls_acceptor.accept(tcp1).await.unwrap();
                let observed =
                    accept_vless_echo_once(tls1, vless_uuid_bytes, &[0x0a, 0x00], b"VLESS:")
                        .await
                        .unwrap();

                let (tcp2, _) = vless_listener.accept().await.unwrap();
                let tls2 = tls_acceptor.accept(tcp2).await.unwrap();
                let bad = accept_vless_echo_once(tls2, vless_uuid_bytes, &[], b"VLESS:").await;
                assert!(bad.is_err());
                observed
            });

            // Hop 1: SOCKS5 relay forwarding domain `vless-hop.internal.test` to `vless_addr`.
            let relay_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let relay_port = relay_listener.local_addr().unwrap().port();
            let relay_task = tokio::spawn(async move {
                for _ in 0..2 {
                    let (mut inbound, _) = relay_listener.accept().await.unwrap();
                    tokio::spawn(async move {
                        let mut greet = [0u8; 2];
                        inbound.read_exact(&mut greet).await.unwrap();
                        let mut methods = vec![0u8; usize::from(greet[1])];
                        inbound.read_exact(&mut methods).await.unwrap();
                        inbound.write_all(&[5, 0]).await.unwrap();

                        let mut hdr = [0u8; 5];
                        inbound.read_exact(&mut hdr).await.unwrap();
                        assert_eq!(&hdr[..4], &[5, 1, 0, 3]);
                        let mut host = vec![0u8; usize::from(hdr[4])];
                        inbound.read_exact(&mut host).await.unwrap();
                        assert_eq!(host, b"vless-hop.internal.test");
                        let port = inbound.read_u16().await.unwrap();
                        assert_eq!(port, vless_addr.port());

                        let mut next_hop = TcpStream::connect(vless_addr).await.unwrap();
                        inbound
                            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
                            .await
                            .unwrap();
                        let _ = copy_bidirectional(&mut inbound, &mut next_hop).await;
                    });
                }
            });

            let yaml = format!(
                "\
proxies:
  - name: hop1-socks
    type: socks5
    server: 127.0.0.1
    port: {relay_port}
  - name: hop2-vless
    type: vless
    server: vless-hop.internal.test
    port: {}
    uuid: {vless_uuid}
    tls: true
    dialer-proxy: hop1-socks
  - name: hop2-vless-bad-uuid
    type: vless
    server: vless-hop.internal.test
    port: {}
    uuid: 00000000-0000-4000-8000-000000000000
    tls: true
    dialer-proxy: hop1-socks
rules:
  - DOMAIN,app.chained.test,hop2-vless
  - DOMAIN,bad.chained.test,hop2-vless-bad-uuid
  - MATCH,REJECT
",
                vless_addr.port(),
                vless_addr.port()
            );
            let ir = import_clash_yaml(&yaml).unwrap();
            let runtime = ProxyRuntime::from_profile_with_roots(&ir, chain.root_store()).unwrap();
            let server = MixedServer::bind_runtime(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                Arc::clone(&runtime),
                Limits::default(),
            )
            .await
            .unwrap();
            let proxy = server.local_addr().unwrap();
            let (stop, shutdown) = oneshot::channel();
            let proxy_task = tokio::spawn(server.serve(async move {
                let _ = shutdown.await;
            }));

            // Exercise HTTP CONNECT -> Hop1 SOCKS5 -> Hop2 VLESS+TLS -> Final Target!
            let mut client = TcpStream::connect(proxy).await.unwrap();
            client
                .write_all(b"CONNECT app.chained.test:9443 HTTP/1.1\r\nHost: app.chained.test:9443\r\n\r\n")
                .await
                .unwrap();
            let mut resp_hdr = [0u8; 39];
            client.read_exact(&mut resp_hdr).await.unwrap();
            assert_eq!(&resp_hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");

            // While the 2-hop session is open, BOTH hops show `active_connections == 1`!
            let mid_snap = runtime.snapshot();
            assert_eq!(mid_snap.nodes["hop1-socks"].active_connections, 1);
            assert_eq!(mid_snap.nodes["hop2-vless"].active_connections, 1);

            client.write_all(b"chained-payload").await.unwrap();
            client.shutdown().await.unwrap();
            let mut echoed = Vec::new();
            client.read_to_end(&mut echoed).await.unwrap();
            assert_eq!(echoed, b"VLESS:chained-payload");
            drop(client);

            // Exercise wrong VLESS UUID -> server closes without response header -> no payload, no direct fallback.
            let mut bad_client = negotiate(proxy).await;
            assert_eq!(
                request(&mut bad_client, b"\x03\x10bad.chained.test", 9443).await[1],
                0
            );
            bad_client.write_all(b"probe").await.unwrap();
            bad_client.shutdown().await.unwrap();
            let mut bad_echo = Vec::new();
            let _ = bad_client.read_to_end(&mut bad_echo).await;
            assert!(bad_echo.is_empty());

            let observed = vless_task.await.unwrap();
            assert_eq!(observed, ("app.chained.test".to_string(), 9443));
            relay_task.await.unwrap();

            stop.send(()).unwrap();
            proxy_task.await.unwrap().unwrap();
            let end_snap = runtime.snapshot();
            assert_eq!(end_snap.nodes["hop1-socks"].active_connections, 0);
            assert_eq!(end_snap.nodes["hop2-vless"].active_connections, 0);
            assert_eq!(end_snap.nodes["hop1-socks"].success_count, 2);
            assert_eq!(end_snap.nodes["hop2-vless"].success_count, 1);
        })
        .await
        .unwrap();
    }

    #[test]
    fn profile_compilation_rejects_unsupported_targets_and_options() {
        let nine_hops = "\
proxies:
  - {name: h1, type: socks5, server: 127.0.0.1, port: 1001}
  - {name: h2, type: socks5, server: 127.0.0.1, port: 1002, dialer-proxy: h1}
  - {name: h3, type: socks5, server: 127.0.0.1, port: 1003, dialer-proxy: h2}
  - {name: h4, type: socks5, server: 127.0.0.1, port: 1004, dialer-proxy: h3}
  - {name: h5, type: socks5, server: 127.0.0.1, port: 1005, dialer-proxy: h4}
  - {name: h6, type: socks5, server: 127.0.0.1, port: 1006, dialer-proxy: h5}
  - {name: h7, type: socks5, server: 127.0.0.1, port: 1007, dialer-proxy: h6}
  - {name: h8, type: socks5, server: 127.0.0.1, port: 1008, dialer-proxy: h7}
  - {name: h9, type: socks5, server: 127.0.0.1, port: 1009, dialer-proxy: h8}
rules: ['MATCH,h9']
";
        for (yaml, expected_reason) in [
            (
                "proxies:\n  - {name: edge, type: socks5, server: 999.999.999.999, port: 1080}\nrules: ['MATCH,edge']",
                "invalid outbound server host",
            ),
            (
                "proxies:\n  - {name: edge, type: socks4, server: 127.0.0.1, port: 1080, udp: true}\nrules: ['MATCH,edge']",
                "require plain TCP",
            ),
            (
                "proxies:\n  - {name: edge, type: socks5, server: 127.0.0.1, port: 1080, tls: true}\nrules: ['MATCH,edge']",
                "TLS on SOCKS5",
            ),
            (
                "proxies:\n  - {name: edge, type: socks5, server: 127.0.0.1, port: 1080, username: only-user}\nrules: ['MATCH,edge']",
                "both username and password",
            ),
            (
                "proxies:\n  - {name: edge, type: trojan, server: 127.0.0.1, port: 443, password: sec, skip-cert-verify: true}\nrules: ['MATCH,edge']",
                "skip-cert-verify is forbidden",
            ),
            (
                "proxies:\n  - {name: edge, type: ss, server: 127.0.0.1, port: 8388, cipher: rc4-md5, password: sec}\nrules: ['MATCH,edge']",
                "unsupported Shadowsocks cipher",
            ),
            (
                "proxies:\n  - {name: edge, type: vless, server: 127.0.0.1, port: 443, uuid: not-a-uuid}\nrules: ['MATCH,edge']",
                "invalid VLESS UUID",
            ),
            (
                "proxies:\n  - {name: edge, type: vless, server: 127.0.0.1, port: 443, uuid: a1b2c3d4-e5f6-47a8-9b0c-112233445566, flow: xtls-rprx-vision}\nrules: ['MATCH,edge']",
                "VLESS Vision requires TLS and TCP transport",
            ),
            (
                "proxies:\n  - {name: edge, type: vless, server: 127.0.0.1, port: 443, uuid: a1b2c3d4-e5f6-47a8-9b0c-112233445566, flow: xtls-rprx-vision, tls: true, udp: true, packet-encoding: packetaddr}\nrules: ['MATCH,edge']",
                "VLESS Vision UDP requires XUDP packet encoding",
            ),
            (
                "proxies:\n  - {name: edge, type: socks5, server: 127.0.0.1, port: 1080, dialer-proxy: DIRECT}\nrules: ['MATCH,edge']",
                "not DIRECT or REJECT",
            ),
            (
                "proxies:\n  - {name: edge, type: socks5, server: host.example, port: 1080, dialer-proxy: OnlyDirect}\nproxy-groups:\n  - {name: OnlyDirect, type: select, proxies: [DIRECT]}\nrules: ['MATCH,edge']",
                "at least one proxy outbound",
            ),
            (nine_hops, "exceeds maximum depth"),
            (
                "proxies:\n  - {name: edge, type: ssr, server: 127.0.0.1, port: 8388, cipher: aes-256-cfb, password: sec, protocol: origin, obfs: plain}\nrules: ['MATCH,edge']",
                "not supported",
            ),
            (
                "proxies:\n  - {name: good, type: socks5, server: 127.0.0.1, port: 1080}\n  - {name: bad, type: ssr, server: 127.0.0.1, port: 8388, cipher: aes-256-cfb, password: sec, protocol: origin, obfs: plain}\nproxy-groups:\n  - {name: Auto, type: fallback, proxies: [good, bad]}\nrules: ['MATCH,Auto']",
                "not supported",
            ),
        ] {
            let profile = import_clash_yaml(yaml).unwrap();
            let err = OutboundTable::from_profile(&profile).unwrap_err();
            assert!(
                err.to_string().contains(expected_reason),
                "expected '{expected_reason}' in '{err}'"
            );
        }

        let mut profile = import_clash_yaml(
            "proxies:\n  - {name: edge, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: LB, type: load-balance, proxies: [edge]}\nrules: ['MATCH,LB']",
        )
        .unwrap();
        // Profiles supplied as IR can bypass the YAML importer's member check.
        profile.groups[0].proxies.clear();
        let err = OutboundTable::from_profile(&profile).unwrap_err();
        assert!(
            err.to_string()
                .contains("proxy group requires at least one member"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn native_websocket_rejects_early_data() {
        let profile = import_clash_yaml(
            "proxies:\n  - {name: edge, type: vless, server: 127.0.0.1, port: 443, uuid: a1b2c3d4-e5f6-47a8-9b0c-112233445566, tls: true, network: ws, ws-opts: {max-early-data: 512}}\nrules: ['MATCH,edge']",
        )
        .unwrap();
        let err = OutboundTable::from_profile(&profile).unwrap_err();
        assert_eq!(err.path, "proxies[edge].ws-opts.max-early-data");
    }

    #[test]
    fn native_trojan_and_vmess_reject_raw_xhttp_download_overrides() {
        use cn_ir::model::{OutboundSettings, TransportOpts, XhttpDownloadOpts};

        for settings in [
            "type: trojan, password: peer-fixture",
            "type: vmess, uuid: a1b2c3d4-e5f6-47a8-9b0c-112233445566, alterId: 0, cipher: auto",
        ] {
            let mut profile = import_clash_yaml(&format!(
                "proxies:\n  - {{name: edge, {settings}, server: 127.0.0.1, port: 443, tls: true}}\nrules: ['MATCH,edge']"
            ))
            .unwrap();
            let edge = profile
                .nodes
                .iter_mut()
                .find(|node| node.name == "edge")
                .unwrap();
            let transport = match &mut edge.settings {
                OutboundSettings::Trojan { transport, .. }
                | OutboundSettings::Vmess { transport, .. } => transport,
                _ => panic!("expected Trojan or VMess"),
            };
            *transport = TransportOpts::Xhttp {
                path: "/upload".into(),
                host: None,
                mode: "stream-up".into(),
                download: Some(Box::new(XhttpDownloadOpts {
                    path: Some("/download".into()),
                    ..Default::default()
                })),
            };
            let err = OutboundTable::from_profile(&profile).unwrap_err();
            assert_eq!(err.path, "proxies[edge].xhttp-opts.download-settings");
        }
    }

    #[tokio::test]
    async fn websocket_and_httpupgrade_transports_forward_vless_and_trojan_over_tls() {
        timeout(TEST_TIMEOUT, async {
            let chain = issue_localhost_chain("ws-edge.tls.test", [41u8; 32], [42u8; 32]);
            let acceptor = TlsAcceptor::from(chain.server_config());
            let vless_uuid = uuid::Uuid::parse_str("22222222-3333-4444-8555-666666666666").unwrap();
            let vless_uuid_bytes = vless_uuid.into_bytes();

            // 1. VLESS over WSS (`network: ws` + custom Host header)
            let vless_wss_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let vless_wss_port = vless_wss_listener.local_addr().unwrap().port();
            let acc1 = acceptor.clone();
            let vless_wss_task = tokio::spawn(async move {
                let (tcp, _) = vless_wss_listener.accept().await.unwrap();
                let tls = acc1.accept(tcp).await.unwrap();
                let (path, host, ws_stream) = accept_ws_server_once(tls).await.unwrap();
                assert_eq!(path, "/vless-tunnel");
                assert_eq!(host, "cdn.ws-edge.test");
                accept_vless_echo_once(ws_stream, vless_uuid_bytes, &[], b"VLESS-WSS:")
                    .await
                    .unwrap()
            });

            // 2. Trojan over WSS (`network: ws` + TLS)
            let trojan_wss_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let trojan_wss_port = trojan_wss_listener.local_addr().unwrap().port();
            let acc2 = acceptor.clone();
            let trojan_wss_task = tokio::spawn(async move {
                let (tcp, _) = trojan_wss_listener.accept().await.unwrap();
                let tls = acc2.accept(tcp).await.unwrap();
                let (path, _host, mut ws_stream) = accept_ws_server_once(tls).await.unwrap();
                assert_eq!(path, "/trojan-ws");
                let mut cred = [0u8; 58];
                ws_stream.read_exact(&mut cred).await.unwrap();
                let expected_hex = hex::encode(Sha224::digest(b"trojan-ws-pass"));
                assert_eq!(&cred[..56], expected_hex.as_bytes());
                let mut cmd_atyp_len = [0u8; 3];
                ws_stream.read_exact(&mut cmd_atyp_len).await.unwrap();
                assert_eq!(&cmd_atyp_len[..2], &[1, 3]);
                let mut target_host = vec![0u8; usize::from(cmd_atyp_len[2])];
                ws_stream.read_exact(&mut target_host).await.unwrap();
                let _ = ws_stream.read_u16().await.unwrap();
                let mut crlf = [0u8; 2];
                ws_stream.read_exact(&mut crlf).await.unwrap();
                let mut body = Vec::new();
                ws_stream.read_to_end(&mut body).await.unwrap();
                ws_stream.write_all(b"TRJ-WSS:").await.unwrap();
                ws_stream.write_all(&body).await.unwrap();
                let _ = ws_stream.shutdown().await;
                String::from_utf8(target_host).unwrap()
            });

            // 3. VLESS over HTTPUpgrade (Sing-box `httpupgrade`)
            let hup_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let hup_port = hup_listener.local_addr().unwrap().port();
            let hup_task = tokio::spawn(async move {
                let (mut tcp, _) = hup_listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 256];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tcp.read(&mut tmp).await.unwrap();
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8(buf).unwrap();
                assert!(head.starts_with("GET /hup-path HTTP/1.1\r\n"));
                assert!(head.contains("Host: hup.internal.test\r\n"));
                tcp.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await
                    .unwrap();
                accept_vless_echo_once(tcp, vless_uuid_bytes, &[], b"VLESS-HUP:")
                    .await
                    .unwrap()
            });

            let sb_json = format!(
                r#"{{
  "outbounds": [
    {{ "type": "direct", "tag": "DIRECT" }},
    {{ "type": "block", "tag": "REJECT" }},
    {{
      "type": "vless",
      "tag": "vless-wss",
      "server": "127.0.0.1",
      "server_port": {vless_wss_port},
      "uuid": "{vless_uuid}",
      "tls": {{ "enabled": true, "server_name": "ws-edge.tls.test" }},
      "transport": {{ "type": "ws", "path": "/vless-tunnel", "headers": {{ "Host": "cdn.ws-edge.test" }} }}
    }},
    {{
      "type": "trojan",
      "tag": "trojan-wss",
      "server": "127.0.0.1",
      "server_port": {trojan_wss_port},
      "password": "trojan-ws-pass",
      "tls": {{ "enabled": true, "server_name": "ws-edge.tls.test" }},
      "transport": {{ "type": "ws", "path": "/trojan-ws" }}
    }},
    {{
      "type": "vless",
      "tag": "vless-hup",
      "server": "127.0.0.1",
      "server_port": {hup_port},
      "uuid": "{vless_uuid}",
      "transport": {{ "type": "httpupgrade", "path": "/hup-path", "host": "hup.internal.test" }}
    }}
  ],
  "route": {{
    "rules": [
      {{ "domain": ["vwss.target.test"], "outbound": "vless-wss" }},
      {{ "domain": ["twss.target.test"], "outbound": "trojan-wss" }},
      {{ "domain": ["vhup.target.test"], "outbound": "vless-hup" }}
    ],
    "final": "REJECT"
  }}
}}"#
            );
            let ir = cn_ir::singbox::import_singbox_json(&sb_json).unwrap();
            let runtime = ProxyRuntime::from_profile_with_roots(&ir, chain.root_store()).unwrap();
            let server = MixedServer::bind_runtime(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                Arc::clone(&runtime),
                Limits::default(),
            )
            .await
            .unwrap();
            let proxy = server.local_addr().unwrap();
            let (stop, shutdown) = oneshot::channel();
            let proxy_task = tokio::spawn(server.serve(async move {
                let _ = shutdown.await;
            }));

            for (domain, msg, expected) in [
                ("vwss.target.test", b"frame-1".as_slice(), b"VLESS-WSS:frame-1".as_slice()),
                ("twss.target.test", b"frame-2".as_slice(), b"TRJ-WSS:frame-2".as_slice()),
                ("vhup.target.test", b"frame-3".as_slice(), b"VLESS-HUP:frame-3".as_slice()),
            ] {
                let mut c = TcpStream::connect(proxy).await.unwrap();
                let req = format!("CONNECT {domain}:443 HTTP/1.1\r\nHost: {domain}:443\r\n\r\n");
                c.write_all(req.as_bytes()).await.unwrap();
                let mut hdr = [0u8; 39];
                c.read_exact(&mut hdr).await.unwrap();
                assert_eq!(&hdr, b"HTTP/1.1 200 Connection Established\r\n\r\n");
                c.write_all(msg).await.unwrap();
                c.shutdown().await.unwrap();
                let mut out = Vec::new();
                c.read_to_end(&mut out).await.unwrap();
                assert_eq!(out, expected);
            }

            assert_eq!(
                vless_wss_task.await.unwrap(),
                ("vwss.target.test".to_string(), 443)
            );
            assert_eq!(trojan_wss_task.await.unwrap(), "twss.target.test");
            assert_eq!(
                hup_task.await.unwrap(),
                ("vhup.target.test".to_string(), 443)
            );

            stop.send(()).unwrap();
            proxy_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn socks5_udp_associate_relays_shadowsocks_trojan_and_socks5_udp_datagrams() {
        timeout(TEST_TIMEOUT, async {
            let chain = issue_localhost_chain("udp.tls.test", [51u8; 32], [52u8; 32]);
            let acceptor = TlsAcceptor::from(chain.server_config());

            // 1. Shadowsocks AEAD UDP upstream
            let ss_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let ss_udp_port = ss_udp.local_addr().unwrap().port();
            let ss_task = tokio::spawn(async move {
                accept_shadowsocks_udp_echo_once(
                    &ss_udp,
                    ShadowsocksCipher::Aes256Gcm,
                    "ss-udp-pw",
                    b"SSU:",
                )
                .await
                .unwrap()
            });

            // 2. Trojan UDP over TLS upstream (`cmd = 0x03`)
            let trj_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let trj_port = trj_listener.local_addr().unwrap().port();
            let trj_task = tokio::spawn(async move {
                let (tcp, _) = trj_listener.accept().await.unwrap();
                let mut tls = acceptor.accept(tcp).await.unwrap();
                let mut cred = [0u8; 58];
                tls.read_exact(&mut cred).await.unwrap();
                assert_eq!(tls.read_u8().await.unwrap(), 0x03); // UDP ASSOCIATE
                assert_eq!(tls.read_u8().await.unwrap(), 3); // DOMAIN
                let dlen = usize::from(tls.read_u8().await.unwrap());
                let mut dom = vec![0u8; dlen];
                tls.read_exact(&mut dom).await.unwrap();
                let dst_port = tls.read_u16().await.unwrap();
                let mut crlf = [0u8; 2];
                tls.read_exact(&mut crlf).await.unwrap();

                // First packet header
                assert_eq!(tls.read_u8().await.unwrap(), 3);
                let dlen2 = usize::from(tls.read_u8().await.unwrap());
                let mut dom2 = vec![0u8; dlen2 + 2];
                tls.read_exact(&mut dom2).await.unwrap();
                let plen = usize::from(tls.read_u16().await.unwrap());
                tls.read_exact(&mut crlf).await.unwrap();
                let mut payload = vec![0u8; plen];
                tls.read_exact(&mut payload).await.unwrap();

                let mut reply = Vec::new();
                reply.push(3);
                reply.push(dom.len() as u8);
                reply.extend_from_slice(&dom);
                reply.extend_from_slice(&dst_port.to_be_bytes());
                let out_body = [b"TRJU:".as_slice(), payload.as_slice()].concat();
                reply.extend_from_slice(&(out_body.len() as u16).to_be_bytes());
                reply.extend_from_slice(b"\r\n");
                reply.extend_from_slice(&out_body);
                tls.write_all(&reply).await.unwrap();
                let _ = tls.shutdown().await;
                (String::from_utf8(dom).unwrap(), dst_port)
            });

            // 3. SOCKS5 UDP Associate upstream
            let s5_tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let s5_tcp_port = s5_tcp.local_addr().unwrap().port();
            let s5_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let s5_udp_addr = s5_udp.local_addr().unwrap();
            let s5_task = tokio::spawn(async move {
                let (mut ctrl, _) = s5_tcp.accept().await.unwrap();
                let mut greet = [0u8; 3];
                ctrl.read_exact(&mut greet).await.unwrap();
                ctrl.write_all(&[5, 0]).await.unwrap();
                let mut req = [0u8; 10];
                ctrl.read_exact(&mut req).await.unwrap();
                assert_eq!(&req[..3], &[5, 3, 0]);
                let mut rep = vec![5, 0, 0, 1, 127, 0, 0, 1];
                rep.extend_from_slice(&s5_udp_addr.port().to_be_bytes());
                ctrl.write_all(&rep).await.unwrap();

                let mut ubuf = [0u8; 256];
                let (n, upeer) = s5_udp.recv_from(&mut ubuf).await.unwrap();
                assert_eq!(&ubuf[..4], &[0, 0, 0, 3]);
                let hlen = usize::from(ubuf[4]);
                let hdr_end = 5 + hlen + 2;
                let mut out = ubuf[..hdr_end].to_vec();
                out.extend_from_slice(b"S5U:");
                out.extend_from_slice(&ubuf[hdr_end..n]);
                s5_udp.send_to(&out, upeer).await.unwrap();
                let _ = ctrl.read(&mut [0u8; 1]).await;
            });

            let yaml = format!(
                "\
proxies:
  - {{name: ss-u, type: ss, server: 127.0.0.1, port: {ss_udp_port}, cipher: aes-256-gcm, password: ss-udp-pw, udp: true}}
  - {{name: trj-u, type: trojan, server: 127.0.0.1, port: {trj_port}, password: trj-pw, sni: udp.tls.test, udp: true}}
  - {{name: s5-u, type: socks5, server: 127.0.0.1, port: {s5_tcp_port}, udp: true}}
rules:
  - DOMAIN,ss.udp.test,ss-u
  - DOMAIN,trj.udp.test,trj-u
  - DOMAIN,s5.udp.test,s5-u
  - MATCH,REJECT
"
            );
            let ir = import_clash_yaml(&yaml).unwrap();
            let runtime = ProxyRuntime::from_profile_with_roots(&ir, chain.root_store()).unwrap();
            let server = MixedServer::bind_runtime(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                Arc::clone(&runtime),
                Limits::default(),
            )
            .await
            .unwrap();
            let proxy = server.local_addr().unwrap();
            let (stop, shutdown) = oneshot::channel();
            let proxy_task = tokio::spawn(server.serve(async move {
                let _ = shutdown.await;
            }));

            let mut ctrl_client = negotiate(proxy).await;
            ctrl_client
                .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            let mut assoc_rep = [0u8; 10];
            ctrl_client.read_exact(&mut assoc_rep).await.unwrap();
            assert_eq!(&assoc_rep[..4], &[5, 0, 0, 1]);
            let relay_port = u16::from_be_bytes([assoc_rep[8], assoc_rep[9]]);
            let relay_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port));

            let client_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            client_udp.connect(relay_addr).await.unwrap();

            for (domain, body, expected_body) in [
                ("ss.udp.test", b"d1".as_slice(), b"SSU:d1".as_slice()),
                ("trj.udp.test", b"d2".as_slice(), b"TRJU:d2".as_slice()),
                ("s5.udp.test", b"d3".as_slice(), b"S5U:d3".as_slice()),
            ] {
                let mut pkt = vec![0, 0, 0, 3, domain.len() as u8];
                pkt.extend_from_slice(domain.as_bytes());
                pkt.extend_from_slice(&5353u16.to_be_bytes());
                let hdr_len = pkt.len();
                pkt.extend_from_slice(body);
                client_udp.send(&pkt).await.unwrap();

                let mut rbuf = [0u8; 256];
                let n = client_udp.recv(&mut rbuf).await.unwrap();
                assert_eq!(&rbuf[hdr_len..n], expected_body);
            }

            drop(ctrl_client);
            assert_eq!(ss_task.await.unwrap(), ("ss.udp.test".to_string(), 5353));
            assert_eq!(trj_task.await.unwrap(), ("trj.udp.test".to_string(), 5353));
            s5_task.await.unwrap();

            stop.send(()).unwrap();
            proxy_task.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }
}
