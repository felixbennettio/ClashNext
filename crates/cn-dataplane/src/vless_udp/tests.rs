use super::*;
use crate::cli_test_support::CliProxy;
use std::{
    future::{poll_fn, Future},
    task::Poll,
    time::Duration,
};
use tokio::{net::TcpListener, time::timeout};

const ID: &str = "a2597bca-ffff-4aab-ae86-2a0b93d50caf";
const TARGET: &[u8] = b"\0\x35\x02\x09echo.test";

#[tokio::test]
async fn resumes_partial_frame_after_cancelled_read() {
    let (client, mut peer) = tokio_io::duplex(128);
    let session = VlessUdp::new(Box::new(client), Framing::Fixed);
    peer.write_all(&[0]).await.unwrap();
    {
        let mut read = std::pin::pin!(session.recv());
        poll_fn(|cx| {
            assert!(read.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }
    peer.write_all(b"\x02ok").await.unwrap();
    assert_eq!(session.recv().await.unwrap(), b"ok");
}

#[tokio::test]
async fn xudp_preserves_boundaries_and_rejects_wrong_reply_target() {
    let (client, mut peer) = tokio_io::duplex(256);
    let session = VlessUdp::new(Box::new(client), Framing::Xudp(TARGET.to_vec()));
    for status in [NEW, KEEP] {
        session.send(b"ping").await.unwrap();
        let mut frame = vec![0; 2 + 5 + TARGET.len() + 2 + 4];
        peer.read_exact(&mut frame).await.unwrap();
        assert_eq!(
            &frame[..7],
            &[0, 5 + TARGET.len() as u8, 0, 0, status, DATA, UDP_NETWORK]
        );
        assert_eq!(&frame[7..7 + TARGET.len()], TARGET);
        assert_eq!(&frame[7 + TARGET.len()..], b"\0\x04ping");
    }
    peer.write_all(b"\0\x04\0\0\x04\0\0\x04\0\0\x02\x01\0\x04pong")
        .await
        .unwrap();
    assert_eq!(session.recv().await.unwrap(), b"pong");
    let mut bad = vec![0, (5 + TARGET.len()) as u8, 0, 0, KEEP, DATA, UDP_NETWORK];
    bad.extend_from_slice(TARGET);
    bad[8] = 54;
    peer.write_all(&bad).await.unwrap();
    assert!(session.recv().await.is_err());
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_vless_udp_and_xudp() {
    for xudp in [false, true] {
        timeout(Duration::from_secs(20), async {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let peer = async {
                let (wire, _) = listener.accept().await.unwrap();
                check_udp_peer(wire, xudp).await;
            };
            let client = async {
                let proxy = if xudp {
                    let yaml = format!("proxies:\n  - {{name: edge, type: vless, server: 127.0.0.1, port: {port}, uuid: {ID}, udp: true}}\nrules: ['MATCH,edge']\n");
                    CliProxy::start(&yaml, None).await
                } else {
                    let json = serde_json::json!({
                        "outbounds": [{"type": "vless", "tag": "edge", "server": "127.0.0.1", "server_port": port, "uuid": ID, "packet_encoding": ""}],
                        "route": {"final": "edge"}
                    });
                    CliProxy::start_with_format(&json.to_string(), "singbox", None).await
                };
                proxy.check_udp("echo.test", 53).await;
            };
            tokio::join!(peer, client);
        }).await.unwrap();
    }
}

async fn check_udp_peer(
    mut wire: impl tokio_io::AsyncRead + tokio_io::AsyncWrite + Unpin,
    xudp: bool,
) {
    let mut expected = vec![0];
    expected.extend_from_slice(uuid::Uuid::parse_str(ID).unwrap().as_bytes());
    if xudp {
        expected.extend_from_slice(&[
            0,
            3,
            0,
            (5 + TARGET.len()) as u8,
            0,
            0,
            NEW,
            DATA,
            UDP_NETWORK,
        ]);
    } else {
        expected.extend_from_slice(&[0, 2]);
    }
    expected.extend_from_slice(TARGET);
    expected.extend_from_slice(b"\0\x08udp ping");
    let mut received = vec![0; expected.len()];
    wire.read_exact(&mut received).await.unwrap();
    assert_eq!(received, expected);
    if xudp {
        wire.write_all(b"\0\0\0\x04\0\0\x02\x01").await.unwrap();
    } else {
        wire.write_all(b"\0\0").await.unwrap();
    }
    wire.write_all(b"\0\x08udp pong").await.unwrap();
    wire.shutdown().await.unwrap();
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_vless_xudp_over_grpc() {
    const SNI: &str = "vless-xudp-grpc.peer.test";
    const SERVICE: &str = "VlessXudp";

    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let chain = cn_dns::test_pki::issue_localhost_chain(SNI, [105; 32], [106; 32]);
        let mut tls = chain.server_config().as_ref().clone();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(tls));
        let yaml = format!(
            "proxies:\n  - {{name: edge, type: vless, server: 127.0.0.1, port: {port}, uuid: {ID}, tls: true, servername: {SNI}, udp: true, packet-encoding: xudp, network: grpc, grpc-opts: {{grpc-service-name: {SERVICE}}}}}\nrules: ['MATCH,edge']\n"
        );
        let proxy = CliProxy::start(&yaml, Some(&chain.ca_der)).await;
        let peer = async {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(socket).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let tunnel = crate::grpc::tests::accept_test_tunnel(tls, SNI, SERVICE).await;
            check_udp_peer(tunnel, true).await;
        };
        tokio::join!(peer, proxy.check_udp("echo.test", 53));
    })
    .await
    .expect("VLESS XUDP over gRPC CLI peer deadline");
}

#[tokio::test]
async fn packetaddr_preserves_datagrams_and_checks_the_source() {
    timeout(Duration::from_secs(5), async {
        for (ip, kind) in [("192.0.2.7", 1), ("2001:db8::7", 2)] {
            let target = TargetAddr {
                host: TargetHost::Ip(ip.parse().unwrap()),
                port: 53,
            };
            let prefix = packet_addr_prefix(target).unwrap();
            assert_eq!(prefix[0], kind);
            let (client, mut peer) = tokio_io::duplex(256);
            let session = VlessUdp::new(Box::new(client), Framing::PacketAddr(prefix.clone()));
            session.send(&[]).await.unwrap();
            assert_eq!(peer.read_u16().await.unwrap() as usize, prefix.len());
            let mut wire = vec![0; prefix.len()];
            peer.read_exact(&mut wire).await.unwrap();
            assert_eq!(wire, prefix);

            peer.write_u16((prefix.len() + 3) as u16).await.unwrap();
            peer.write_all(&prefix).await.unwrap();
            peer.write_all(b"yes").await.unwrap();
            assert_eq!(session.recv().await.unwrap(), b"yes");

            *wire.last_mut().unwrap() = 54;
            peer.write_u16(wire.len() as u16).await.unwrap();
            peer.write_all(&wire).await.unwrap();
            assert!(session.recv().await.is_err());
            assert!(session.send(&vec![0; u16::MAX as usize]).await.is_err());
        }
        let domain = TargetAddr {
            host: TargetHost::Domain("echo.test"),
            port: 53,
        };
        assert!(packet_addr_prefix(domain).is_err());
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_vless_packetaddr() {
    use tokio::net::UdpSocket;

    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let yaml = format!("proxies:\n  - {{name: edge, type: vless, server: 127.0.0.1, port: {port}, uuid: {ID}, udp: true, packet-encoding: packetaddr}}\nrules: ['MATCH,edge']\n");
        let peer = async {
            let (mut wire, _) = listener.accept().await.unwrap();
            let mut expected = vec![0];
            expected.extend_from_slice(uuid::Uuid::parse_str(ID).unwrap().as_bytes());
            expected.extend_from_slice(b"\0\x02\0\0\x02\x19sp.packet-addr.v2fly.arpa");
            expected.extend_from_slice(b"\0\x0f\x01\xc0\0\x02\x07\0\x35udp ping");
            let mut received = vec![0; expected.len()];
            wire.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            wire.write_all(b"\0\0\0\x0f\x01\xc0\0\x02\x07\0\x35udp pong").await.unwrap();
        };
        let client = async {
            let proxy = CliProxy::start(&yaml, None).await;
            let (_control, relay) = proxy.request(3, &[1, 0, 0, 0, 0, 0, 0]).await;
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(relay).await.unwrap();
            let request = b"\0\0\0\x01\xc0\0\x02\x07\0\x35udp ping";
            assert_eq!(socket.send(request).await.unwrap(), request.len());
            let mut response = [0; 128];
            let size = socket.recv(&mut response).await.unwrap();
            assert_eq!(&response[..size], b"\0\0\0\x01\xc0\0\x02\x07\0\x35udp pong");
        };
        tokio::join!(peer, client);
    }).await.unwrap();
}
