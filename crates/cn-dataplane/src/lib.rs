//! A bounded SOCKS5 TCP CONNECT relay with loopback sockets on both ends.
//!
//! Requests require a `DIRECT` decision from the supplied rule table. Native
//! IPv4 and IPv6 loopback literals are supported. The domain form `localhost`
//! (with an optional trailing dot) maps to `127.0.0.1` without DNS. Rules see
//! the requested domain, when present, and the actual destination IP, when
//! known. Process metadata is unavailable.

pub mod packet;
pub mod udp;

use cn_rules::{Decision, Query, RuleTable};
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    sync::Arc,
    time::Duration,
};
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
    rules: Arc<RuleTable>,
    limits: Limits,
}

impl Socks5Server {
    /// Bind a native loopback address. Port zero selects an ephemeral port.
    pub async fn bind(addr: SocketAddr, rules: Arc<RuleTable>, limits: Limits) -> io::Result<Self> {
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
        Ok(Self {
            listener: TcpListener::bind(addr).await?,
            rules,
            limits,
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept clients until `shutdown` resolves or the listener fails.
    /// Closes the listener and cancels all accepted sessions before returning.
    pub async fn serve(self, shutdown: impl Future<Output = ()>) -> io::Result<()> {
        let Self {
            listener,
            rules,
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
                                Arc::clone(&rules),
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
enum Reply {
    Succeeded = 0,
    GeneralFailure = 1,
    NotAllowed = 2,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    CommandNotSupported = 7,
    AddressTypeNotSupported = 8,
}

enum Host {
    Ip(IpAddr),
    Domain(String),
}

struct Request {
    host: Host,
    port: u16,
}

async fn serve_client(mut client: TcpStream, src_port: u16, rules: Arc<RuleTable>, limits: Limits) {
    let opening = handshake(&mut client, src_port, &rules);
    if let Ok(Ok(Some(mut upstream))) = timeout(limits.handshake_timeout, opening).await {
        // EOF shuts down the opposite write half while the reverse copy continues.
        let _ = copy_bidirectional(&mut client, &mut upstream).await;
    }
}

async fn handshake(
    client: &mut TcpStream,
    src_port: u16,
    rules: &RuleTable,
) -> io::Result<Option<TcpStream>> {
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
        Ok(request) => connect(request, src_port, rules).await,
        Err(reply) => Err(reply),
    };
    match upstream {
        Ok(upstream) => {
            send_reply(client, Reply::Succeeded, Some(upstream.local_addr()?)).await?;
            Ok(Some(upstream))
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

async fn connect(request: Request, src_port: u16, rules: &RuleTable) -> Result<TcpStream, Reply> {
    let (domain, destination) = match &request.host {
        Host::Ip(ip) => (None, Some(*ip)),
        Host::Domain(name) => {
            let ip = name
                .strip_suffix('.')
                .unwrap_or(name)
                .eq_ignore_ascii_case("localhost")
                .then_some(IpAddr::V4(Ipv4Addr::LOCALHOST));
            (Some(name.as_str()), ip)
        }
    };
    let decision = rules.evaluate(&Query {
        domain,
        destination,
        dst_port: Some(request.port),
        src_port: Some(src_port),
        network: Some("tcp"),
        ..Query::default()
    });
    if !matches!(decision, Decision::Matched { target: "DIRECT", .. }) {
        return Err(Reply::NotAllowed);
    }
    let ip = destination.ok_or(Reply::HostUnreachable)?;
    if !ip.is_loopback() {
        return Err(Reply::NotAllowed);
    }

    TcpStream::connect(SocketAddr::new(ip, request.port))
        .await
        .map_err(|error| match error.kind() {
            io::ErrorKind::ConnectionRefused => Reply::ConnectionRefused,
            io::ErrorKind::PermissionDenied => Reply::NotAllowed,
            _ => Reply::GeneralFailure,
        })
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
    use cn_ir::model::{RuleSpec, RuleType};
    use tokio::{sync::oneshot, task::JoinHandle};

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
}
