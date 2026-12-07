use super::*;
use cn_ir::model::TlsOpts;
use http::{Method, Response};
use quinn::crypto::rustls::QuicServerConfig;
use tokio::{io::AsyncWriteExt, net::UdpSocket as TokioUdpSocket};

const TEST_TIMEOUT: Duration = Duration::from_secs(5);
const TEST_NAME: &str = "peer.example.test";
const AUTH: &str = "peer-test-auth";
const OBFS: &str = "peer-test-salamander";
const DOMAIN_TARGET: TargetAddr<'static> = TargetAddr {
    host: TargetHost::Domain("echo.example.test"),
    port: 53,
};
const DOMAIN_ADDR: &str = "echo.example.test:53";
const IP_ADDR: &str = "[2001:db8::1]:5353";

fn node(peer: SocketAddr, obfs: Option<&str>) -> OutboundNode {
    OutboundNode {
        name: "loopback-hy2".to_string(),
        server: peer.ip().to_string(),
        port: peer.port(),
        tls: Some(TlsOpts {
            enabled: true,
            sni: Some(TEST_NAME.to_string()),
            ..TlsOpts::default()
        }),
        settings: OutboundSettings::Hysteria2 {
            password: AUTH.to_string(),
            obfs_salamander: obfs.map(str::to_string),
            up_mbps: None,
            down_mbps: None,
            port_hopping: None,
            hop_interval_secs: 30,
        },
        ..OutboundNode::direct()
    }
}

fn peer(datagrams: bool) -> (Endpoint, RootCertStore) {
    let chain = cn_dns::test_pki::issue_localhost_chain(TEST_NAME, [1; 32], [2; 32]);
    (peer_with_chain(datagrams, &chain), chain.root_store())
}

fn peer_with_chain(datagrams: bool, chain: &cn_dns::test_pki::TestCertChain) -> Endpoint {
    let mut tls = (*chain.server_config()).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut server =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(datagrams.then_some(256 * 1024));
    server.transport_config(Arc::new(transport));
    Endpoint::server(server, "127.0.0.1:0".parse().unwrap()).unwrap()
}

async fn authenticate(
    endpoint: &Endpoint,
    status: u16,
    udp: Option<&'static str>,
    cc_rx: Option<&'static str>,
    expected_rx: &str,
) -> (
    quinn::Connection,
    h3::server::Connection<h3_quinn::Connection, Bytes>,
) {
    let connection = endpoint.accept().await.unwrap().await.unwrap();
    let mut http3 = h3::server::Connection::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .unwrap();
    let resolver = http3.accept().await.unwrap().unwrap();
    let (request, mut stream) = resolver.resolve_request().await.unwrap();
    assert_eq!(request.method(), Method::POST);
    assert_eq!(request.uri().scheme_str(), Some("https"));
    assert_eq!(request.uri().authority().unwrap().as_str(), "hysteria");
    assert_eq!(request.uri().path_and_query().unwrap().as_str(), "/auth");
    assert!(request.headers()["hysteria-auth"] == AUTH);
    assert_eq!(request.headers()["hysteria-cc-rx"], expected_rx);
    assert!(!request.headers()["hysteria-padding"].is_empty());
    assert!(stream.recv_data().await.unwrap().is_none());
    let mut response = Response::builder().status(status);
    if let Some(udp) = udp {
        response = response.header("hysteria-udp", udp);
    }
    if let Some(cc_rx) = cc_rx {
        response = response.header("hysteria-cc-rx", cc_rx);
    }
    stream
        .send_response(response.body(()).unwrap())
        .await
        .unwrap();
    stream.finish().await.unwrap();
    (connection, http3)
}

async fn accept_tcp(
    connection: &quinn::Connection,
    address: &str,
) -> (quinn::SendStream, quinn::RecvStream) {
    let (send, mut recv) = connection.accept_bi().await.unwrap();
    let mut prefix = [0; 3];
    recv.read_exact(&mut prefix).await.unwrap();
    assert_eq!(prefix, [0x44, 0x01, address.len() as u8]);
    let mut actual = vec![0; address.len()];
    recv.read_exact(&mut actual).await.unwrap();
    assert_eq!(actual, address.as_bytes());
    let padding = recv.read_u16().await.unwrap();
    assert_eq!(padding >> 14, 1);
    let mut padding = vec![0; usize::from(padding & 0x3fff)];
    assert!((64..=319).contains(&padding.len()));
    recv.read_exact(&mut padding).await.unwrap();
    (send, recv)
}

#[tokio::test]
async fn tcp_reuses_authenticated_quic_and_parses_both_reply_statuses() {
    timeout(TEST_TIMEOUT, async {
        let (peer, roots) = peer(true);
        let remote = peer.local_addr().unwrap();
        let upstream = Hysteria2Upstream::from_node(&node(remote, None), &roots).unwrap();
        let server = async {
            let (connection, _http3) =
                authenticate(&peer, 233, Some("true"), Some("auto"), "0").await;
            let (mut send, mut recv) = accept_tcp(&connection, DOMAIN_ADDR).await;
            send.write_all(b"\x00\x02ok\x04junkready").await.unwrap();
            assert_eq!(recv.read_to_end(16).await.unwrap(), b"ping");
            send.write_all(b"pong").await.unwrap();
            send.finish().unwrap();
            let (mut rejected, _recv) = accept_tcp(&connection, DOMAIN_ADDR).await;
            rejected.write_all(b"\x01\x06denied\x00").await.unwrap();
            rejected.finish().unwrap();
            let (mut malformed, _recv) = accept_tcp(&connection, DOMAIN_ADDR).await;
            malformed.write_all(b"\x00\x48\x01").await.unwrap();
            malformed.finish().unwrap();
            connection.closed().await;
        };
        let client = async move {
            let mut first = upstream
                .connect(remote, None, &DOMAIN_TARGET)
                .await
                .unwrap();
            let mut ready = [0; 5];
            first.read_exact(&mut ready).await.unwrap();
            assert_eq!(&ready, b"ready");
            first.write_all(b"ping").await.unwrap();
            first.shutdown().await.unwrap();
            let mut response = Vec::new();
            first.read_to_end(&mut response).await.unwrap();
            assert_eq!(response, b"pong");
            assert_eq!(
                upstream
                    .connect(remote, None, &DOMAIN_TARGET)
                    .await
                    .err()
                    .unwrap()
                    .kind,
                FailureKind::HostUnreachable
            );
            assert_eq!(
                upstream
                    .connect(remote, None, &DOMAIN_TARGET)
                    .await
                    .err()
                    .unwrap()
                    .kind,
                FailureKind::ProtocolError
            );
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn auth_status_headers_and_datagram_negotiation() {
    for (status, udp, cc_rx, datagrams, expected) in [
        (404, None, None, true, FailureKind::AuthenticationFailed),
        (
            200,
            Some("true"),
            Some("0"),
            true,
            FailureKind::AuthenticationFailed,
        ),
        (233, None, Some("0"), true, FailureKind::ProtocolError),
        (233, Some("true"), None, true, FailureKind::ProtocolError),
        (
            233,
            Some("true"),
            Some("18446744073709551616"),
            true,
            FailureKind::ProtocolError,
        ),
        (
            233,
            Some("false"),
            Some("0"),
            true,
            FailureKind::ProtocolError,
        ),
        (
            233,
            Some("true"),
            Some("0"),
            false,
            FailureKind::ProtocolError,
        ),
    ] {
        timeout(TEST_TIMEOUT, async {
            let (peer, roots) = peer(datagrams);
            let remote = peer.local_addr().unwrap();
            let upstream = Hysteria2Upstream::from_node(&node(remote, None), &roots).unwrap();
            let server = async {
                let (connection, _http3) = authenticate(&peer, status, udp, cc_rx, "0").await;
                // The client must not open a tunnel in these cases.
                assert!(connection.accept_bi().await.is_err());
            };
            let client = async move {
                let actual = upstream
                    .open_udp(remote, None, &DOMAIN_TARGET)
                    .await
                    .err()
                    .unwrap();
                assert_eq!(actual.kind, expected);
                if udp == Some("false") || !datagrams {
                    assert_eq!(actual.reply, Reply::CommandNotSupported);
                }
            };
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn requires_trusted_tls_and_matching_server_name() {
    for trust_peer in [false, true] {
        timeout(TEST_TIMEOUT, async {
            let (peer, roots) = peer(true);
            let remote = peer.local_addr().unwrap();
            let mut config = node(remote, None);
            let roots = if trust_peer {
                roots
            } else {
                RootCertStore::empty()
            };
            if trust_peer {
                config.tls.as_mut().unwrap().sni = Some("wrong.example.test".to_string());
            }
            let upstream = Hysteria2Upstream::from_node(&config, &roots).unwrap();
            let server = async {
                assert!(peer.accept().await.unwrap().await.is_err());
            };
            let client = async {
                assert_eq!(
                    upstream
                        .connect(remote, None, &DOMAIN_TARGET)
                        .await
                        .err()
                        .unwrap()
                        .kind,
                    FailureKind::GeneralFailure
                );
            };
            tokio::join!(server, client);
        })
        .await
        .unwrap();
    }
}

fn make_datagram(
    session: [u8; 4],
    packet: u16,
    index: u8,
    count: u8,
    addr: &str,
    data: &[u8],
) -> Bytes {
    assert!(addr.len() < 64);
    let mut wire = Vec::from(session);
    wire.extend_from_slice(&packet.to_be_bytes());
    wire.extend_from_slice(&[index, count, addr.len() as u8]);
    wire.extend_from_slice(addr.as_bytes());
    wire.extend_from_slice(data);
    Bytes::from(wire)
}

async fn relay_datagrams(connection: &quinn::Connection, expected: &[u8]) {
    let mut short_id = None;
    let mut long_id = None;
    let mut packet_id = None;
    let mut fragments = Vec::new();
    loop {
        let wire = connection.read_datagram().await.unwrap();
        let session: [u8; 4] = wire[..4].try_into().unwrap();
        let header_end = 9 + usize::from(wire[8]);
        let addr = std::str::from_utf8(&wire[9..header_end]).unwrap();
        let payload = &wire[header_end..];
        if addr == IP_ADDR {
            assert_eq!(wire[7], 1);
            assert_eq!(payload, b"short");
            assert!(short_id.replace(session).is_none());
        } else {
            assert_eq!(addr, DOMAIN_ADDR);
            assert_eq!(*long_id.get_or_insert(session), session);
            let packet = u16::from_be_bytes(wire[4..6].try_into().unwrap());
            assert_eq!(*packet_id.get_or_insert(packet), packet);
            let count = usize::from(wire[7]);
            assert!(count > 1);
            if fragments.is_empty() {
                fragments.resize(count, None);
            }
            assert_eq!(fragments.len(), count);
            assert!(fragments[usize::from(wire[6])]
                .replace(payload.to_vec())
                .is_none());
        }
        if short_id.is_some() && !fragments.is_empty() && fragments.iter().all(Option::is_some) {
            break;
        }
    }
    let short_id = short_id.unwrap();
    let long_id = long_id.unwrap();
    assert_ne!(short_id, long_id);
    assert_eq!(
        fragments
            .into_iter()
            .flatten()
            .flatten()
            .collect::<Vec<_>>(),
        expected
    );

    for frame in [
        make_datagram(short_id, 0, 0, 1, "[2001:db8::2]:5353", b"wrong source"),
        make_datagram(long_id, 7, 1, 2, "192.0.2.1:53", b"tail"),
        make_datagram(long_id, 7, 1, 2, "192.0.2.1:53", b"tail"),
        make_datagram(short_id, 1, 255, 1, IP_ADDR, b"short reply"),
        make_datagram(long_id, 7, 0, 2, "192.0.2.1:53", b"head-"),
    ] {
        connection.send_datagram_wait(frame).await.unwrap();
    }
}

// An independent Salamander wire peer relays to a plain QUIC endpoint.
async fn salamander_relay(socket: TokioUdpSocket, peer: SocketAddr) {
    use blake2::{
        digest::{Update, VariableOutput},
        Blake2bVar,
    };

    fn transform(packet: &mut [u8]) {
        let (salt, data) = packet.split_at_mut(8);
        let mut hash = Blake2bVar::new(32).unwrap();
        hash.update(&[OBFS.as_bytes(), salt].concat());
        let mut key = [0; 32];
        hash.finalize_variable(&mut key).unwrap();
        for (byte, key) in data.iter_mut().zip(key.into_iter().cycle()) {
            *byte ^= key;
        }
    }

    let mut buf = [0; 65_535];
    let mut client = None;
    let mut serial = 0u64;
    loop {
        let (len, remote) = socket.recv_from(&mut buf[8..]).await.unwrap();
        if remote == peer {
            let Some(client) = client else { continue };
            serial += 1;
            buf[..8].copy_from_slice(&serial.to_be_bytes());
            transform(&mut buf[..8 + len]);
            socket.send_to(&buf[..8 + len], client).await.unwrap();
        } else if len > 8 {
            client = Some(remote);
            transform(&mut buf[8..8 + len]);
            socket.send_to(&buf[16..8 + len], peer).await.unwrap();
        }
    }
}

#[tokio::test]
async fn salamander_udp_fragments_and_demultiplexes_shared_connection() {
    timeout(TEST_TIMEOUT, async {
        let (peer, roots) = peer(true);
        let socket = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let _relay = Task(tokio::spawn(salamander_relay(
            socket,
            peer.local_addr().unwrap(),
        )));
        let mut config = node(addr, Some(OBFS));
        if let OutboundSettings::Hysteria2 {
            up_mbps, down_mbps, ..
        } = &mut config.settings
        {
            *up_mbps = Some(8);
            *down_mbps = Some(16);
        }
        let upstream = Hysteria2Upstream::from_node(&config, &roots).unwrap();
        let long_payload: Vec<u8> = (0..3000).map(|n| (n % 251) as u8).collect();
        let server_payload = long_payload.clone();
        let server = async {
            let (connection, _http3) =
                authenticate(&peer, 233, Some("true"), Some("125000"), "2000000").await;
            relay_datagrams(&connection, &server_payload).await;
            connection.closed().await;
        };
        let client = async move {
            let ip_target = TargetAddr {
                host: TargetHost::Ip("2001:db8::1".parse().unwrap()),
                port: 5353,
            };
            let short = upstream.open_udp(addr, None, &ip_target).await.unwrap();
            let long = upstream.open_udp(addr, None, &DOMAIN_TARGET).await.unwrap();
            short.send(b"short").await.unwrap();
            long.send(&long_payload).await.unwrap();
            assert_eq!(short.recv().await.unwrap(), b"short reply");
            assert_eq!(long.recv().await.unwrap(), b"head-tail");
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[test]
fn requires_unambiguous_decimal_server_rate_or_auto() {
    for invalid in [
        "",
        "-1",
        "+1",
        "1 Mbps",
        " 1",
        "1.0",
        "AUTO",
        "1,2",
        "18446744073709551616",
    ] {
        assert!(parse_server_rx(invalid).is_err());
    }
    assert_eq!(parse_server_rx("auto").unwrap(), None);
    assert_eq!(parse_server_rx("0").unwrap(), Some(0));
    assert_eq!(
        parse_server_rx("18446744073709551615").unwrap(),
        Some(u64::MAX)
    );
    let mut headers = http::HeaderMap::new();
    headers.append("hysteria-cc-rx", HeaderValue::from_static("123"));
    headers.append("hysteria-cc-rx", HeaderValue::from_static("0"));
    assert!(response_header(&headers, "hysteria-cc-rx").is_err());
}

#[test]
fn rejects_unsupported_configuration() {
    let roots = RootCertStore::empty();
    let check = |config: &OutboundNode, suffix: &str| {
        assert!(Hysteria2Upstream::from_node(config, &roots)
            .err()
            .unwrap()
            .path
            .ends_with(suffix));
    };
    let original = node("127.0.0.1:1234".parse().unwrap(), None);
    let mut config = original.clone();
    config.tls.as_mut().unwrap().skip_cert_verify = true;
    check(&config, ".tls.skip-cert-verify");
    config = original.clone();
    config.tls.as_mut().unwrap().enabled = false;
    check(&config, ".tls");
    config = original.clone();
    config.dialer_proxy = Some("OTHER".to_string());
    check(&config, ".dialer-proxy");
    config = original.clone();
    config.server = "bad host:443".to_string();
    check(&config, ".server");
    config = original;
    if let OutboundSettings::Hysteria2 { port_hopping, .. } = &mut config.settings {
        *port_hopping = Some("1234-0".to_string());
    }
    check(&config, ".ports");
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_hysteria2_tcp_and_udp() {
    use crate::cli_test_support::CliProxy;

    timeout(Duration::from_secs(20), async {
        let chain = cn_dns::test_pki::issue_localhost_chain(TEST_NAME, [1; 32], [2; 32]);
        let peer = peer_with_chain(true, &chain);
        let obfs_socket = TokioUdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = obfs_socket.local_addr().unwrap().port();
        let _relay = Task(tokio::spawn(salamander_relay(obfs_socket, peer.local_addr().unwrap())));
        let yaml = format!(
            "proxies:\n  - {{name: edge, type: hysteria2, server: 127.0.0.1, port: {port}, sni: {TEST_NAME}, password: {AUTH}, obfs: salamander, obfs-password: {OBFS}}}\nrules: ['MATCH,edge']\n"
        );
        let (done, finished) = tokio::sync::oneshot::channel();
        let server = async {
            let (connection, _http3) = authenticate(&peer, 233, Some("true"), Some("auto"), "0").await;
            let (mut send, mut recv) = accept_tcp(&connection, DOMAIN_ADDR).await;
            send.write_all(b"\x00\x00\x00").await.unwrap();
            let mut ping = [0; 8];
            recv.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"tcp ping");
            send.write_all(b"tcp pong").await.unwrap();
            send.finish().unwrap();

            let incoming = connection.read_datagram().await.unwrap();
            let request = UdpFragment::decode(incoming.clone()).unwrap();
            assert_eq!(request.address(), DOMAIN_ADDR);
            assert_eq!(request.count, 1);
            assert_eq!(request.payload.as_ref(), b"udp ping");
            let reply = make_datagram(incoming[..4].try_into().unwrap(), 0, 0, 1, DOMAIN_ADDR, b"udp pong");
            connection.send_datagram(reply).unwrap();
            finished.await.unwrap();
        };
        let client = async {
            let proxy = CliProxy::start(&yaml, Some(&chain.ca_der)).await;
            proxy.check_tcp("echo.example.test", 53).await;
            proxy.check_udp("echo.example.test", 53).await;
            done.send(()).unwrap();
        };
        tokio::join!(server, client);
    }).await.unwrap();
}
