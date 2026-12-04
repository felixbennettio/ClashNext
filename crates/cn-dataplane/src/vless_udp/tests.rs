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
    let session = VlessUdp::new(Box::new(client), None);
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
    let session = VlessUdp::new(Box::new(client), Some(TARGET.to_vec()));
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
                let (mut wire, _) = listener.accept().await.unwrap();
                let mut expected = vec![0];
                expected.extend_from_slice(uuid::Uuid::parse_str(ID).unwrap().as_bytes());
                if xudp {
                    expected.extend_from_slice(&[0, 3, 0, (5 + TARGET.len()) as u8, 0, 0, NEW, DATA, UDP_NETWORK]);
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
