use super::*;
use crate::cli_test_support::CliProxy;
use cn_dns::test_pki::{issue_localhost_chain, TestCertChain};
use quinn::crypto::rustls::QuicServerConfig;
use tokio::io::AsyncReadExt;

const TEST_NAME: &str = "tuic.peer.test";
const UUID: &str = "0af224b0-7e3f-41f3-ad10-288f99956e77";
const PASSWORD: &str = "local-fixture-password";
const TARGET: TargetAddr<'static> = TargetAddr {
    host: TargetHost::Domain("echo.test"),
    port: 53,
};
const TARGET_WIRE: &[u8] = b"\x00	echo.test\x005";

fn peer(chain: &TestCertChain) -> Endpoint {
    let mut tls = (*chain.server_config()).clone();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let config =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap()));
    Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
}

fn yaml(port: u16, mode: &str, password: &str) -> String {
    format!("proxies:\n  - {{name: tuic-edge, type: tuic, server: 127.0.0.1, port: {port}, uuid: {UUID}, password: {password}, udp: true, udp-relay-mode: {mode}, sni: {TEST_NAME}}}\nrules: ['MATCH,tuic-edge']\n")
}

async fn receive_auth(peer: &Endpoint) -> (Connection, bool) {
    let conn = peer.accept().await.unwrap().await.unwrap();
    let mut stream = conn.accept_uni().await.unwrap();
    let auth = stream.read_to_end(50).await.unwrap();
    let uuid = Uuid::parse_str(UUID).unwrap();
    assert_eq!(&auth[..2], &[5, 0]);
    assert_eq!(&auth[2..18], uuid.as_bytes());
    let mut token = [0; 32];
    conn.export_keying_material(&mut token, uuid.as_bytes(), PASSWORD.as_bytes())
        .unwrap();
    (conn, auth[18..] == token)
}

async fn serve_tcp(connection: &Connection) {
    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
    let mut message = [0; 23];
    recv.read_exact(&mut message).await.unwrap();
    assert_eq!(&message[..2], &[5, 1]);
    assert_eq!(&message[2..15], TARGET_WIRE);
    assert_eq!(&message[15..], b"tcp ping");
    send.write_all(b"tcp pong").await.unwrap();
    send.finish().unwrap();
}

async fn next_packet(connection: &Connection, mode: UdpMode) -> Bytes {
    loop {
        let frame = match mode {
            UdpMode::Datagram => connection.read_datagram().await.unwrap(),
            UdpMode::Stream => {
                let mut stream = connection.accept_uni().await.unwrap();
                Bytes::from(stream.read_to_end(65535).await.unwrap())
            }
        };
        if frame.as_ref() != [5, 4] {
            return frame;
        }
    }
}

fn reply_frame(association: &[u8], total: u8, index: u8, address: &[u8], payload: &[u8]) -> Bytes {
    let mut frame = BytesMut::from(&[5, 2][..]);
    frame.extend_from_slice(association);
    frame.extend_from_slice(&[7, 9, total, index]);
    frame.put_u16(payload.len() as u16);
    frame.extend_from_slice(address);
    frame.extend_from_slice(payload);
    frame.freeze()
}

async fn serve_udp(connection: &Connection, mode: UdpMode) {
    let frame = next_packet(connection, mode).await;
    assert_eq!(&frame[..2], &[5, 2]);
    assert_eq!(&frame[6..10], &[1, 0, 0, 8]);
    assert_eq!(&frame[10..23], TARGET_WIRE);
    assert_eq!(&frame[23..], b"udp ping");
    let association = &frame[2..4];
    let responses = [
        reply_frame(
            association,
            1,
            0,
            b"\x01\x7f\x00\x00\x01\x004",
            b"wrong source",
        ),
        reply_frame(association, 2, 1, b"\xff", b"pong"),
        reply_frame(association, 2, 0, TARGET_WIRE, b"udp "),
    ];
    for response in responses {
        match mode {
            UdpMode::Datagram => connection.send_datagram_wait(response).await.unwrap(),
            UdpMode::Stream => send_uni(connection, &response).await.unwrap(),
        }
    }
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_tuic_tcp_and_udp() {
    for (name, mode) in [("native", UdpMode::Datagram), ("quic", UdpMode::Stream)] {
        timeout(Duration::from_secs(25), async {
            let chain = issue_localhost_chain(TEST_NAME, [19; 32], [27; 32]);
            let peer = peer(&chain);
            let config = yaml(peer.local_addr().unwrap().port(), name, PASSWORD);
            let proxy = CliProxy::start(&config, Some(&chain.ca_der)).await;
            let serve = async {
                let (connection, authenticated) = receive_auth(&peer).await;
                assert!(authenticated);
                serve_tcp(&connection).await;
                serve_udp(&connection, mode).await;
                let mut command = connection.accept_uni().await.unwrap();
                let dissociate = command.read_to_end(4).await.unwrap();
                assert_eq!(&dissociate[..2], &[5, 3]);
            };
            let client = async {
                proxy.check_tcp("echo.test", 53).await;
                proxy.check_udp("echo.test", 53).await;
            };
            tokio::join!(serve, client);
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn invalid_password_never_relays_and_unknown_ca_fails_closed() {
    timeout(Duration::from_secs(10), async {
        let chain = issue_localhost_chain(TEST_NAME, [21; 32], [32; 32]);
        let endpoint = peer(&chain);
        let peer_addr = endpoint.local_addr().unwrap();
        let profile =
            cn_ir::clash::import_clash_yaml(&yaml(peer_addr.port(), "native", "bad-password"))
                .unwrap();
        let node = profile.find_node("tuic-edge").unwrap();
        let untrusted = TuicUpstream::from_node(node, &RootCertStore::empty()).unwrap();
        let attempt = async {
            assert!(untrusted.connect(peer_addr, None, TARGET).await.is_err());
        };
        let reject_tls = async {
            assert!(endpoint.accept().await.unwrap().await.is_err());
        };
        tokio::join!(attempt, reject_tls);

        let upstream = TuicUpstream::from_node(node, &chain.root_store()).unwrap();
        let reject_token = async {
            let (connection, authenticated) = receive_auth(&endpoint).await;
            assert!(!authenticated);
            connection.close(1u32.into(), b"authentication failed");
        };
        let connect = async {
            if let Ok(mut stream) = upstream.connect(peer_addr, None, TARGET).await {
                assert!(!matches!(stream.read_u8().await, Ok(_)));
            }
        };
        tokio::join!(reject_token, connect);
    })
    .await
    .unwrap();
}

#[test]
fn address_vectors_and_truncated_packet() {
    let cases = [
        (Address::Domain("echo.test".into(), 53), TARGET_WIRE),
        (
            Address::Ip("192.0.2.1:80".parse().unwrap()),
            &b"\x01\xc0\x00\x02\x01\x00P"[..],
        ),
        (
            Address::Ip("[::1]:443".parse().unwrap()),
            &b"\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x01\xbb"[..],
        ),
    ];
    for (expected, wire) in cases {
        let mut encoded = BytesMut::new();
        expected.encode(&mut encoded);
        assert_eq!(&encoded[..], wire);
        assert_eq!(Address::decode(wire), Some((Some(expected), wire.len())));
        assert!(Address::decode(&wire[..wire.len() - 1]).is_none());
    }
    let packet = reply_frame(&[1, 2], 1, 0, TARGET_WIRE, b"data");
    for len in 0..packet.len() {
        assert!(Fragment::decode(packet.slice(..len)).is_none());
    }
    assert_eq!(Fragment::decode(packet).unwrap().data, &b"data"[..]);
}
