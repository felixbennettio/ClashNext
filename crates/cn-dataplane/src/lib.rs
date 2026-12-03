//! A bounded SOCKS5 TCP CONNECT relay with policy groups, telemetry, atomic hot-reload,
//! and native SOCKS5 / HTTP(S) CONNECT / Trojan / Shadowsocks AEAD outbounds.
//!
//! Inbound listeners bind loopback addresses only. `DIRECT` routes remain
//! restricted to loopback destinations (`127.0.0.1`, `::1`, and `localhost`
//! without DNS). Rules targeting a validated proxy node or `Select` /
//! `Fallback` / `UrlTest` group forward the requested literal IP or domain
//! verbatim and never fall back to `DIRECT` unless `DIRECT` is explicitly
//! configured as a group member.

pub mod outbound;
pub mod packet;
pub mod protocols;
pub mod runtime;
pub mod telemetry;
pub mod udp;

use cn_rules::RuleTable;
use outbound::OutboundTable;
use protocols::BoxStream;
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
    net::{TcpListener, TcpStream},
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

pub struct Socks5Server {
    listener: TcpListener,
    runtime: Arc<ProxyRuntime>,
    limits: Limits,
}

impl Socks5Server {
    /// Bind a native loopback address with `DIRECT` (loopback-only) and `REJECT`.
    /// Port zero selects an ephemeral port.
    pub async fn bind(addr: SocketAddr, rules: Arc<RuleTable>, limits: Limits) -> io::Result<Self> {
        Self::bind_with_outbounds(addr, rules, Arc::new(OutboundTable::direct_only()), limits).await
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
        tokio::pin!(shutdown);
        let result = loop {
            tokio::select! {
                biased;
                () = &mut shutdown => break Ok(()),
                _ = sessions.join_next(), if !sessions.is_empty() => {},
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
const NO_AUTH: u8 = 0;
const NO_ACCEPTABLE_METHOD: u8 = 0xff;
const IPV4: u8 = 1;
const DOMAIN: u8 = 3;
const IPV6: u8 = 4;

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

async fn serve_client(
    mut client: TcpStream,
    src_port: u16,
    runtime: Arc<ProxyRuntime>,
    limits: Limits,
) {
    let mut guard = runtime.telemetry().enter_session();
    let opening = handshake(&mut client, src_port, &runtime, &mut guard);
    if let Ok(Ok(Some((mut upstream, _)))) = timeout(limits.handshake_timeout, opening).await {
        let mut counted_client = runtime.telemetry().wrap_client_stream(client);
        // EOF shuts down the opposite write half while the reverse copy continues.
        let _ = copy_bidirectional(&mut counted_client, &mut upstream).await;
    }
}

async fn handshake(
    client: &mut TcpStream,
    src_port: u16,
    runtime: &ProxyRuntime,
    guard: &mut SessionGuard,
) -> io::Result<Option<(BoxStream, Option<SocketAddr>)>> {
    let mut greeting = [0; 2];
    client.read_exact(&mut greeting).await?;
    if greeting[0] != VERSION {
        return Ok(None);
    }
    let mut methods = [0; 255];
    let methods = &mut methods[..usize::from(greeting[1])];
    client.read_exact(methods).await?;
    if !methods.contains(&NO_AUTH) {
        client.write_all(&[VERSION, NO_ACCEPTABLE_METHOD]).await?;
        return Ok(None);
    }
    client.write_all(&[VERSION, NO_AUTH]).await?;

    let upstream = match read_request(client).await? {
        Ok(request) => runtime.connect_request(request, src_port, guard).await,
        Err(reply) => Err(reply),
    };
    match upstream {
        Ok((upstream, local)) => {
            send_reply(client, Reply::Succeeded, local).await?;
            Ok(Some((upstream, local)))
        }
        Err(reply) => {
            send_reply(client, reply, None).await?;
            Ok(None)
        }
    }
}

async fn read_request(client: &mut TcpStream) -> io::Result<Result<Request, Reply>> {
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
    if command != CONNECT {
        return Ok(Err(Reply::CommandNotSupported));
    }
    let Some(host) = host else {
        return Ok(Err(Reply::AddressTypeNotSupported));
    };
    if port == 0 {
        return Ok(Err(Reply::GeneralFailure));
    }
    Ok(Ok(Request { host, port }))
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
        protocols::{accept_shadowsocks_echo_once, ShadowsocksCipher},
        telemetry::FailureKind,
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
            assert!(timeout(Duration::from_millis(50), echo.accept()).await.is_err());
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

    #[test]
    fn profile_compilation_rejects_unsupported_targets_and_options() {
        for (yaml, expected_reason) in [
            (
                "mode: global\nrules: ['MATCH,DIRECT']",
                "proxy requires rule mode",
            ),
            (
                "proxies:\n  - {name: edge, type: socks5, server: example.org, port: 1080}\nrules: ['MATCH,edge']",
                "numeric IP address",
            ),
            (
                "proxies:\n  - {name: edge, type: socks4, server: 127.0.0.1, port: 1080}\nrules: ['MATCH,edge']",
                "only SOCKS5",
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
                "proxies:\n  - {name: edge, type: ssr, server: 127.0.0.1, port: 8388, cipher: aes-256-cfb, password: sec, protocol: origin, obfs: plain}\nrules: ['MATCH,edge']",
                "not supported",
            ),
            (
                "proxies:\n  - {name: edge, type: socks5, server: 127.0.0.1, port: 1080}\nproxy-groups:\n  - {name: LB, type: load-balance, proxies: [edge]}\nrules: ['MATCH,LB']",
                "proxy group type is not supported",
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
    }
}
