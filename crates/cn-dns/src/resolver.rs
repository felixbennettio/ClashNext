use crate::{
    wire::{self, Action},
    DnsClassifier, DnsRoute, FakeIpAllocator,
};
use hickory_proto::{
    op::{Header, Message, MessageType, OpCode, Query},
    rr::{DNSClass, Name, RData, RecordType},
    serialize::binary::{BinDecodable, BinDecoder},
};
use rustls::{pki_types::ServerName, ClientConfig, RootCertStore};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::TlsConnector;

pub fn webpki_root_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    store
}

pub fn tls_connector_from_roots(roots: RootCertStore) -> io::Result<TlsConnector> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS protocol config"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

#[derive(Clone)]
pub enum UpstreamEndpoint {
    UdpTcp(SocketAddr),
    Tls {
        addr: SocketAddr,
        server_name: ServerName<'static>,
        connector: TlsConnector,
    },
}

impl UpstreamEndpoint {
    pub fn socket_addr(&self) -> SocketAddr {
        match self {
            Self::UdpTcp(addr) | Self::Tls { addr, .. } => *addr,
        }
    }

    /// Parses a numeric UDP/TCP endpoint (`127.0.0.1:53`, `udp://127.0.0.1:53`)
    /// or an encrypted DNS-over-TLS endpoint (`tls://1.1.1.1:853#cloudflare-dns.com`).
    pub fn parse(raw: &str, tls_connector: &TlsConnector) -> io::Result<Self> {
        if let Some(rest) = raw.strip_prefix("tls://") {
            let (addr_part, sni_part) = match rest.split_once('#') {
                Some((a, s)) => (a, Some(s)),
                None => (rest, None),
            };
            let addr = parse_numeric_endpoint(addr_part, 853, "TLS DNS")?;
            let server_name = match sni_part {
                Some(sni) => {
                    if sni.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "empty TLS server name after '#'",
                        ));
                    }
                    ServerName::try_from(sni.to_owned()).map_err(|_| {
                        io::Error::new(io::ErrorKind::InvalidInput, "invalid TLS server name")
                    })?
                }
                None => ServerName::IpAddress(addr.ip().into()),
            };
            return Ok(Self::Tls {
                addr,
                server_name,
                connector: tls_connector.clone(),
            });
        }
        if raw.contains("://") && !raw.starts_with("udp://") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "DNS upstream requires numeric UDP or tls://ip[:port][#sni]",
            ));
        }
        let raw = raw.strip_prefix("udp://").unwrap_or(raw);
        let addr = parse_numeric_endpoint(raw, 53, "UDP DNS")?;
        Ok(Self::UdpTcp(addr))
    }
}

fn parse_numeric_endpoint(raw: &str, default_port: u16, label: &'static str) -> io::Result<SocketAddr> {
    let addr = raw
        .parse::<SocketAddr>()
        .or_else(|_| raw.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, default_port)))
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("{label} upstream requires a numeric IP endpoint"),
            )
        })?;
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid DNS upstream address",
        ));
    }
    Ok(addr)
}

#[derive(Clone, Copy)]
pub struct UdpResolvers {
    pub magic_dns: SocketAddr,
    pub domestic: SocketAddr,
    pub upstream: SocketAddr,
}

impl UdpResolvers {
    pub async fn resolve(
        &self,
        query: &[u8],
        classifier: &DnsClassifier,
        pool: &mut FakeIpAllocator,
        synthesize: bool,
        deadline: Duration,
    ) -> io::Result<Vec<u8>> {
        let request = wire::parse_request(query)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS question"))?;
        match wire::handle_policy(query, &request, classifier, pool, true, |_| synthesize)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS question"))?
        {
            Action::Reply(bytes) => Ok(bytes),
            Action::Forward(route, bytes) => {
                let endpoint = match route {
                    DnsRoute::MagicDns => self.magic_dns,
                    DnsRoute::Domestic => self.domestic,
                    DnsRoute::Upstream => self.upstream,
                };
                timeout(deadline, exchange(endpoint, bytes, &request))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "DNS resolver timed out")
                    })?
            }
        }
    }
}

pub(crate) async fn exchange_endpoint(
    endpoint: &UpstreamEndpoint,
    wire: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    match endpoint {
        UpstreamEndpoint::UdpTcp(addr) => exchange(*addr, wire, request).await,
        UpstreamEndpoint::Tls {
            addr,
            server_name,
            connector,
        } => exchange_tls(*addr, server_name.clone(), connector, wire, request).await,
    }
}

pub(crate) async fn query_first_ip(
    endpoint: &UpstreamEndpoint,
    domain: &str,
    record_type: RecordType,
    query_id: u16,
    deadline: Duration,
) -> io::Result<Option<IpAddr>> {
    let normalized = crate::normalize_domain(domain)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS hostname"))?;
    let fqdn = format!("{normalized}.");
    let name = Name::from_ascii(&fqdn)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS hostname"))?;

    let mut req = Message::new();
    req.set_id(query_id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, record_type));
    let wire = req
        .to_vec()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "cannot encode DNS query"))?;

    let reply_bytes = timeout(deadline, exchange_endpoint(endpoint, &wire, &req))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "DNS resolver timed out"))??;

    let mut decoder = BinDecoder::new(&reply_bytes);
    let msg = Message::read(&mut decoder)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid DNS response"))?;
    for answer in msg.answers() {
        if answer.dns_class() != DNSClass::IN {
            continue;
        }
        match (record_type, answer.data()) {
            (RecordType::A, Some(RData::A(v4))) => return Ok(Some(IpAddr::V4(v4.0))),
            (RecordType::AAAA, Some(RData::AAAA(v6))) => return Ok(Some(IpAddr::V6(v6.0))),
            _ => {}
        }
    }
    Ok(None)
}

pub(crate) async fn exchange(
    endpoint: SocketAddr,
    wire: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let local = match endpoint {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(endpoint).await?;
    socket.send(wire).await?;
    let mut buf = vec![0; 65535];
    loop {
        let n = socket.recv(&mut buf).await?;
        let data = &buf[..n];
        if n < 12 || data[..2] != wire[..2] || data[2] & 0x80 == 0 || data[4..6] != [0, 1] {
            continue;
        }
        // A genuinely truncated datagram need not have a decodable answer section.
        if data[2] & 2 != 0 {
            let mut decoder = BinDecoder::new(data);
            if let Ok(header) = Header::read(&mut decoder) {
                if header.op_code() == request.op_code()
                    && Query::read(&mut decoder).ok().as_ref() == request.queries().first()
                {
                    return exchange_tcp(endpoint, wire, request).await;
                }
            }
        } else if matches_reply(data, request) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

fn matches_reply(bytes: &[u8], request: &Message) -> bool {
    let mut decoder = BinDecoder::new(bytes);
    Message::read(&mut decoder).is_ok_and(|r| {
        decoder.index() == bytes.len()
            && !r.truncated()
            && r.id() == request.id()
            && r.message_type() == MessageType::Response
            && r.op_code() == request.op_code()
            && r.queries() == request.queries()
    })
}

async fn exchange_tcp(
    endpoint: SocketAddr,
    query: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(endpoint).await?;
    exchange_framed_stream(&mut stream, query, request).await
}

async fn exchange_tls(
    endpoint: SocketAddr,
    server_name: ServerName<'static>,
    connector: &TlsConnector,
    query: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let tcp = TcpStream::connect(endpoint).await?;
    let mut tls = connector.connect(server_name, tcp).await?;
    let reply = exchange_framed_stream(&mut tls, query, request).await?;
    let _ = tls.shutdown().await;
    Ok(reply)
}

async fn exchange_framed_stream<S: AsyncReadExt + AsyncWriteExt + Unpin>(
    stream: &mut S,
    query: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let len = u16::try_from(query.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "DNS query exceeds u16"))?;
    stream.write_u16(len).await?;
    stream.write_all(query).await?;
    stream.flush().await?;
    let reply_len = usize::from(stream.read_u16().await?);
    let mut reply = vec![0; reply_len];
    stream.read_exact(&mut reply).await?;
    if !matches_reply(&reply, request) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid framed DNS response",
        ));
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pki::issue_localhost_chain;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    fn query(label: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut b = vec![0xa5, 0x31, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, label.len() as u8];
        b.extend(label);
        b.push(suffix.len() as u8);
        b.extend(suffix);
        b.extend([0, 0, 1, 0, 1]);
        b
    }
    async fn socket() -> UdpSocket {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
    }
    fn pool() -> FakeIpAllocator {
        FakeIpAllocator::new(
            "198.18.0.0/24".parse().unwrap(),
            "fc00::/120".parse().unwrap(),
            4,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn each_route_contacts_only_its_resolver_and_matches_the_question() {
        let sockets = [socket().await, socket().await, socket().await];
        let routes = UdpResolvers {
            magic_dns: sockets[0].local_addr().unwrap(),
            domestic: sockets[1].local_addr().unwrap(),
            upstream: sockets[2].local_addr().unwrap(),
        };
        let classifier = DnsClassifier::new("mesh", ["lan"]).unwrap();
        let mut mappings = pool();
        for (i, suffix) in [b"mesh".as_slice(), b"lan", b"example"]
            .into_iter()
            .enumerate()
        {
            let q = query(b"host", suffix);
            let mut expected = q.clone();
            expected[2] = 0x81;
            expected[3] = 0x83;
            let serve = async {
                let mut buf = [0; 512];
                let (n, addr) = sockets[i].recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], q.as_slice());
                for offset in [0, 13, 2] {
                    let mut wrong = expected.clone();
                    wrong[offset] ^= if offset == 2 { 128 } else { 1 };
                    sockets[i].send_to(&wrong, addr).await.unwrap();
                }
                sockets[i].send_to(&expected, addr).await.unwrap();
            };
            let (r, _) = timeout(Duration::from_secs(3), async {
                tokio::join!(
                    routes.resolve(
                        &q,
                        &classifier,
                        &mut mappings,
                        false,
                        Duration::from_secs(2)
                    ),
                    serve
                )
            })
            .await
            .unwrap();
            assert_eq!(r.unwrap(), expected);
            for s in &sockets {
                assert_eq!(
                    s.try_recv(&mut [0; 16]).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    }

    #[tokio::test]
    async fn private_timeout_is_not_retried_on_another_route() {
        let private = socket().await;
        let other = socket().await;
        let public = socket().await;
        let routes = UdpResolvers {
            magic_dns: private.local_addr().unwrap(),
            domestic: other.local_addr().unwrap(),
            upstream: public.local_addr().unwrap(),
        };
        let q = query(b"host", b"mesh");
        let mut mappings = pool();
        let classifier = DnsClassifier::new("mesh", ["lan"]).unwrap();
        let err = routes
            .resolve(
                &q,
                &classifier,
                &mut mappings,
                true,
                Duration::from_millis(100),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let mut bytes = [0; 256];
        let n = timeout(Duration::from_secs(1), private.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..n], q.as_slice());
        for s in [other, public] {
            assert_eq!(
                s.try_recv(&mut bytes).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[tokio::test]
    async fn dot_tls_upstream_verifies_certificate_and_never_downgrades_to_plaintext() {
        let chain = issue_localhost_chain("dot.internal.test", [11u8; 32], [22u8; 32]);
        let acceptor = TlsAcceptor::from(chain.server_config());
        let tcp_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dot_addr = tcp_listener.local_addr().unwrap();
        let udp_trap = UdpSocket::bind(dot_addr).await.unwrap();

        let server = tokio::spawn(async move {
            // Connection 1: valid CA + matching SNI
            let (conn1, _) = tcp_listener.accept().await.unwrap();
            let mut tls1 = acceptor.accept(conn1).await.unwrap();
            let qlen = usize::from(tls1.read_u16().await.unwrap());
            let mut qbuf = vec![0u8; qlen];
            tls1.read_exact(&mut qbuf).await.unwrap();
            let mut decoder = BinDecoder::new(&qbuf);
            let req = Message::read(&mut decoder).unwrap();
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(true)
                .set_recursion_available(true)
                .add_query(req.queries()[0].clone())
                .add_answer(hickory_proto::rr::Record::from_rdata(
                    req.queries()[0].name().clone(),
                    60,
                    RData::A(hickory_proto::rr::rdata::A(Ipv4Addr::new(203, 0, 113, 42))),
                ));
            let rbytes = resp.to_vec().unwrap();
            tls1.write_u16(rbytes.len() as u16).await.unwrap();
            tls1.write_all(&rbytes).await.unwrap();
            tls1.flush().await.unwrap();
            let _ = tls1.shutdown().await;

            // Connection 2: mismatched SNI must fail handshake
            let (conn2, _) = tcp_listener.accept().await.unwrap();
            let _ = acceptor.accept(conn2).await;
        });

        let connector = tls_connector_from_roots(chain.root_store()).unwrap();
        let ok_ep = UpstreamEndpoint::parse(
            &format!("tls://{dot_addr}#dot.internal.test"),
            &connector,
        )
        .unwrap();
        let ip = query_first_ip(
            &ok_ep,
            "api.example.org",
            RecordType::A,
            0x1234,
            Duration::from_secs(3),
        )
        .await
        .unwrap();
        assert_eq!(ip, Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 42))));

        let bad_ep = UpstreamEndpoint::parse(
            &format!("tls://{dot_addr}#wrong.internal.test"),
            &connector,
        )
        .unwrap();
        assert!(
            query_first_ip(
                &bad_ep,
                "api.example.org",
                RecordType::A,
                0x1235,
                Duration::from_secs(3),
            )
            .await
            .is_err()
        );
        // Zero plaintext UDP downgrade attempts on the same port!
        assert_eq!(
            udp_trap.try_recv(&mut [0u8; 16]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        server.await.unwrap();
    }
}
