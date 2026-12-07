use super::*;
use cn_dns::test_pki::{issue_localhost_chain, TestCertChain};
use http::Response;
use quinn::crypto::rustls::QuicServerConfig;
use std::net::{Ipv4Addr, SocketAddr};

const HOST: &str = "masque.example.test";
const TOKEN: &str = "fixture-token";
const PATH: &str = "/.well-known/masque/udp";
const PING: &[u8] = b"udp ping";
const PONG: &[u8] = b"udp pong";

fn peer(chain: &TestCertChain, datagrams: bool) -> Endpoint {
    let mut tls = (*chain.server_config()).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(datagrams.then_some(128 * 1024));
    config.transport_config(Arc::new(transport));
    Endpoint::server(config, SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap()
}

fn profile(port: u16, token: &str) -> String {
    format!("proxies:\n  - name: edge\n    type: masque\n    server: 127.0.0.1\n    port: {port}\n    endpoint-url: 'https://{HOST}:{port}{PATH}/{{target_host}}/{{target_port}}/'\n    auth-token: {token}\nrules: ['MATCH,edge']\n")
}

type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn accept(
    peer: &Endpoint,
    datagrams: bool,
    expected_target: &str,
    expected_token: &str,
    status: u16,
) -> (quinn::Connection, ServerStream) {
    accept_request(
        peer,
        datagrams,
        Protocol::CONNECT_UDP,
        &format!("{PATH}/{expected_target}/53/"),
        expected_token,
        status,
    )
    .await
}

async fn accept_request(
    peer: &Endpoint,
    datagrams: bool,
    protocol: Protocol,
    expected_path: &str,
    expected_token: &str,
    status: u16,
) -> (quinn::Connection, ServerStream) {
    let conn = peer.accept().await.unwrap().await.unwrap();
    let mut h3: h3::server::Connection<_, Bytes> = h3::server::builder()
        .enable_extended_connect(true)
        .enable_datagram(datagrams)
        .build(h3_quinn::Connection::new(conn.clone()))
        .await
        .unwrap();
    let resolver = h3.accept().await.unwrap().unwrap();
    let (request, mut stream) = resolver.resolve_request().await.unwrap();
    assert_eq!(request.method(), Method::CONNECT);
    assert_eq!(request.extensions().get::<Protocol>(), Some(&protocol));
    assert_eq!(request.uri().scheme_str(), Some("https"));
    assert_eq!(request.uri().host(), Some(HOST));
    assert_eq!(request.uri().path(), expected_path);
    assert_eq!(request.headers()[CAPSULE_PROTOCOL], "?1");
    assert_eq!(
        request.headers()[http::header::PROXY_AUTHORIZATION],
        HeaderValue::from_str(&format!("Bearer {expected_token}")).unwrap()
    );
    stream
        .send_response(
            Response::builder()
                .status(status)
                .header(CAPSULE_PROTOCOL, "?1")
                .body(())
                .unwrap(),
        )
        .await
        .unwrap();
    // The fixture makes one request per connection. Keep the control streams
    // alive while the request and datagrams are exchanged.
    tokio::spawn(async move { while let Ok(Some(_)) = h3.accept().await {} });
    (conn, stream)
}

#[test]
fn target_template_and_varints_preserve_wire_boundaries() {
    let template = "https://masque.example.test/udp/{target_host}/{target_port}/";
    assert!(validate_template(template).is_some());
    for bad in [
        "http://masque.example/udp/{target_host}/{target_port}/",
        "https://private@masque.example/udp/{target_host}/{target_port}/",
        "https://{target_host}/udp/{target_port}/",
        "https://masque.example/{other}/{target_host}/{target_port}/",
    ] {
        assert!(validate_template(bad).is_none());
    }
    for (address, path) in [
        ("127.0.0.1", "/udp/127.0.0.1/53/"),
        ("::1", "/udp/%3A%3A1/53/"),
    ] {
        let target = TargetAddr {
            host: TargetHost::Ip(address.parse().unwrap()),
            port: 53,
        };
        assert_eq!(expand_template(template, target).unwrap().path(), path);
    }
    assert!(expand_template(
        template,
        TargetAddr {
            host: TargetHost::Domain("evil.test/other"),
            port: 53
        }
    )
    .is_none());
    for n in [0, 63, 64, 16_383, 16_384, 1 << 30, (1 << 62) - 1] {
        let mut bytes = Vec::new();
        put_varint(n, &mut bytes).unwrap();
        assert_eq!(get_varint(&bytes), Some((n, bytes.len())));
        assert_eq!(get_varint(&bytes[..bytes.len() - 1]), None);
    }
    assert!(udp_payload(&[1, 0xff]).is_none());
    assert_eq!(udp_payload(&[0]), Some(vec![]));
}

#[tokio::test]
async fn streamed_capsules_and_authentication_status() {
    timeout(Duration::from_secs(12), async {
        let chain = issue_localhost_chain(HOST, [2; 32], [3; 32]);
        let peer = peer(&chain, false);
        let remote = peer.local_addr().unwrap();
        let port = remote.port();
        let server = async {
            let (_conn, mut stream) = accept(&peer, false, "%3A%3A1", TOKEN, 200).await;
            let mut incoming = Vec::new();
            while incoming.len() < 3 + PING.len() {
                let mut chunk = stream.recv_data().await.unwrap().unwrap();
                incoming.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            assert_eq!(&incoming[..3], &[0, 9, 0]);
            assert_eq!(&incoming[3..], PING);
            stream.send_data(Bytes::from_static(&[0])).await.unwrap();
            stream.send_data(Bytes::from_static(&[9, 0])).await.unwrap();
            stream.send_data(Bytes::from_static(PONG)).await.unwrap();
            let (conn, _refused) = accept(&peer, false, "%3A%3A1", "wrong-token", 407).await;
            let _ = conn.closed().await;
        };
        let client = async {
            let target = TargetAddr {
                host: TargetHost::Ip("::1".parse().unwrap()),
                port: 53,
            };
            for (token, accepted) in [(TOKEN, true), ("wrong-token", false)] {
                let config = cn_ir::clash::import_clash_yaml(&profile(port, token)).unwrap();
                let upstream = MasqueUpstream::from_node(
                    config.find_node("edge").unwrap(),
                    &chain.root_store(),
                )
                .unwrap();
                match upstream.open_udp(remote, None, target).await {
                    Ok(session) if accepted => {
                        session.send(PING).await.unwrap();
                        assert_eq!(session.recv().await.unwrap(), PONG);
                    }
                    Err(failure) if !accepted => {
                        assert_eq!(failure.kind, FailureKind::AuthenticationFailed)
                    }
                    _ => panic!("unexpected CONNECT result"),
                }
            }
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires a built cn binary at CLASHNEXT_TEST_CN"]
async fn cli_proxy_forwards_masque_connect_udp() {
    use crate::cli_test_support::CliProxy;

    timeout(Duration::from_secs(20), async {
        let chain = issue_localhost_chain(HOST, [4; 32], [5; 32]);
        let peer = peer(&chain, true);
        let port = peer.local_addr().unwrap().port();
        let config = profile(port, TOKEN);
        let (done, finished) = tokio::sync::oneshot::channel();
        let server = async {
            let (conn, stream) = accept(&peer, true, "localhost", TOKEN, 200).await;
            let flow = stream.id().index();
            let packet = conn.read_datagram().await.unwrap();
            let (received_flow, offset) = get_varint(&packet).unwrap();
            assert_eq!(received_flow, flow);
            assert_eq!(udp_payload(&packet[offset..]).as_deref(), Some(PING));
            for (reply_flow, context, payload) in [
                (flow + 1, 0, b"wrong flow".as_slice()),
                (flow, 1, b"wrong context".as_slice()),
                (flow, 0, PONG),
            ] {
                let mut reply = Vec::new();
                put_varint(reply_flow, &mut reply).unwrap();
                put_varint(context, &mut reply).unwrap();
                reply.extend_from_slice(payload);
                conn.send_datagram(Bytes::from(reply)).unwrap();
            }
            finished.await.unwrap();
        };
        let client = async {
            let proxy = CliProxy::start(&config, Some(&chain.ca_der)).await;
            proxy.check_udp("localhost", 53).await;
            done.send(()).unwrap();
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

mod connect_ip;
