use super::*;
use crate::cli_test_support::CliProxy;
use cn_dns::test_pki::issue_localhost_chain;
use sha2::{Digest, Sha224};
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use uuid::Uuid;

const UUID: &str = "ce40c885-7e19-4f66-b831-166774342363";
const NAME: &str = "grpc.peer.test";

#[test]
fn message_boundaries_and_limits() {
    let mut decoder = Decoder::default();
    let message = b"\x00\x00\x00\x00\x05\x0a\x03abc";
    assert_eq!(&encode(b"abc")[..], message);
    decoder.frame.extend_from_slice(&message[..3]);
    assert!(decoder.next().unwrap().is_none());
    decoder.frame.extend_from_slice(&message[3..]);
    decoder.frame.extend_from_slice(message);
    assert_eq!(&decoder.next().unwrap().unwrap()[..], b"abc");
    assert_eq!(&decoder.next().unwrap().unwrap()[..], b"abc");
    assert!(decoder.next().unwrap().is_none());
    for malformed in [
        &b"\x01\x00\x00\x00\x00"[..],
        &b"\x00\xff\xff\xff\xff"[..],
        &b"\x00\x00\x00\x00\x02\x0a\x03"[..],
    ] {
        decoder.frame.clear();
        decoder.frame.extend_from_slice(malformed);
        assert_eq!(
            decoder.next().unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

// The test server verifies the HTTP request and fragments reply messages across DATA frames.
// Duplex exposes the decoded body to existing protocol peer fixtures.
pub(crate) async fn accept_test_tunnel<T>(io: T, authority: &str, service: &str) -> DuplexStream
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    accept_test_tunnel_at_path(io, authority, &format!("/{service}/Tun")).await
}

async fn accept_test_tunnel_at_path<T>(io: T, authority: &str, path: &str) -> DuplexStream
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut connection = h2::server::handshake(io).await.unwrap();
    let (request, mut response) = connection.accept().await.unwrap().unwrap();
    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri().path(), path);
    assert_eq!(request.uri().authority().unwrap().as_str(), authority);
    assert_eq!(request.headers()[header::CONTENT_TYPE], "application/grpc");
    assert_eq!(request.headers()[header::TE], "trailers");
    let mut body = request.into_body();
    let (application, wire) = tokio::io::duplex(64 * 1024);
    let (mut from_app, mut to_app) = tokio::io::split(wire);
    tokio::spawn(async move {
        let mut decoder = Decoder::default();
        while let Some(Ok(data)) = body.data().await {
            decoder.frame.extend_from_slice(&data);
            body.flow_control().release_capacity(data.len()).unwrap();
            while let Some(message) = decoder.next().unwrap() {
                if to_app.write_all(&message).await.is_err() {
                    return;
                }
            }
        }
    });
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        let mut count = from_app.read(&mut buf).await.unwrap();
        let Ok(mut sender) = response.send_response(
            http::Response::builder()
                .header(header::CONTENT_TYPE, "application/grpc")
                .body(())
                .unwrap(),
            false,
        ) else {
            return;
        };
        while count != 0 {
            let mut message = encode(&buf[..count]);
            if sender.send_data(message.split_to(3), false).is_err()
                || sender.send_data(message, false).is_err()
            {
                return;
            }
            count = from_app.read(&mut buf).await.unwrap();
        }
        let mut trailers = HeaderMap::new();
        trailers.insert("grpc-status", http::HeaderValue::from_static("0"));
        let _ = sender.send_trailers(trailers);
    });
    tokio::spawn(async move {
        assert!(!matches!(connection.accept().await, Some(Ok(_))));
    });
    application
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_grpc_vless_and_trojan_tcp() {
    cli_grpc_vless_and_trojan_tcp("ClashTunnel", "/ClashTunnel/Tun").await;
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_grpc_clash_custom_path() {
    cli_grpc_vless_and_trojan_tcp("/v1/peer%2Fname/Connect", "/v1/peer%2Fname/Connect").await;
}

async fn cli_grpc_vless_and_trojan_tcp(service_name: &str, path: &str) {
    timeout(Duration::from_secs(20), async {
        let chain = issue_localhost_chain(NAME, [83; 32], [84; 32]);
        let mut tls = chain.server_config().as_ref().clone();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        for protocol in ["vless", "trojan"] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let auth = if protocol == "vless" {
                format!("uuid: {UUID}")
            } else {
                "password: grpc-password".to_owned()
            };
            let yaml = format!(
                "proxies:\n  - {{name: edge, type: {protocol}, server: 127.0.0.1, port: {port}, {auth}, tls: true, sni: {NAME}, network: grpc, grpc-opts: {{grpc-service-name: '{service_name}'}}}}\nrules: ['MATCH,edge']\n"
            );
            let peer = async {
                let (socket, _) = listener.accept().await.unwrap();
                let tls = acceptor.accept(socket).await.unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
                let mut tunnel = accept_test_tunnel_at_path(tls, NAME, path).await;
                let mut expected = if protocol == "vless" {
                    let mut request = vec![0];
                    request.extend_from_slice(Uuid::parse_str(UUID).unwrap().as_bytes());
                    request.extend_from_slice(b"\0\x01\x00\x35\x02\x09echo.test");
                    request
                } else {
                    let mut request = hex::encode(Sha224::digest(b"grpc-password")).into_bytes();
                    request.extend_from_slice(b"\r\n\x01\x03\x09echo.test\x00\x35\r\n");
                    request
                };
                expected.extend_from_slice(b"tcp ping");
                let mut actual = vec![0; expected.len()];
                tunnel.read_exact(&mut actual).await.unwrap();
                assert_eq!(actual, expected);
                if protocol == "vless" {
                    tunnel.write_all(&[0, 0]).await.unwrap();
                }
                tunnel.write_all(b"tcp pong").await.unwrap();
            };
            let cli = async {
                let proxy = CliProxy::start(&yaml, Some(&chain.ca_der)).await;
                proxy.check_tcp("echo.test", 53).await;
            };
            tokio::join!(peer, cli);
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_grpc_trojan_udp() {
    timeout(Duration::from_secs(20), async {
       let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
       let port = listener.local_addr().unwrap().port();
       let chain = issue_localhost_chain(NAME, [83; 32], [84; 32]);
       let mut tls = chain.server_config().as_ref().clone();
       tls.alpn_protocols = vec![b"h2".to_vec()];
       let acceptor = TlsAcceptor::from(Arc::new(tls));
       let yaml = format!("proxies:\n  - {{name: edge, type: trojan, server: 127.0.0.1, port: {port}, password: grpc-password, tls: true, sni: {NAME}, udp: true, network: grpc, grpc-opts: {{grpc-service-name: ClashTunnel}}}}\nrules: ['MATCH,edge']\n");
       let proxy = CliProxy::start(&yaml, Some(&chain.ca_der)).await;
       let peer = async {
           let (socket, _) = listener.accept().await.unwrap();
           let tls = acceptor.accept(socket).await.unwrap();
           assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
           let mut tunnel = accept_test_tunnel(tls, NAME, "ClashTunnel").await;
           let mut expected = hex::encode(Sha224::digest(b"grpc-password")).into_bytes();
           expected.extend_from_slice(b"\r\n\x03\x03\x09echo.test\0\x35\r\n");
           expected.extend_from_slice(b"\x03\x09echo.test\0\x35\0\x08\r\nudp ping");
           let mut actual = vec![0; expected.len()];
           tunnel.read_exact(&mut actual).await.unwrap();
           assert_eq!(actual, expected);
           tunnel.write_all(b"\x03\x09echo.test\0\x35\0\x08\r\nudp pong").await.unwrap();
           tunnel.shutdown().await.unwrap();
       };
       tokio::join!(peer, proxy.check_udp("echo.test", 53));
   })
   .await
   .expect("Trojan over gRPC UDP CLI peer deadline");
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_grpc_vless_with_default_singbox_service() {
    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let chain = issue_localhost_chain(NAME, [83; 32], [84; 32]);
        let mut tls = chain.server_config().as_ref().clone();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let profile = serde_json::json!({
            "outbounds": [{"type": "vless", "tag": "edge", "server": "127.0.0.1",
                "server_port": port, "uuid": UUID, "tls": {"enabled": true, "server_name": NAME},
                "transport": {"type": "grpc"}}],
            "route": {"final": "edge"}
        });
        let cli =
            CliProxy::start_with_format(&profile.to_string(), "singbox", Some(&chain.ca_der)).await;
        let peer = async {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(socket).await.unwrap();
            let mut tunnel = accept_test_tunnel(tls, NAME, "").await;
            let mut expected = vec![0];
            expected.extend_from_slice(Uuid::parse_str(UUID).unwrap().as_bytes());
            expected.extend_from_slice(b"\0\x01\0\x35\x02\x09echo.testtcp ping");
            let mut request = vec![0; expected.len()];
            tunnel.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected);
            tunnel.write_all(b"\0\0tcp pong").await.unwrap();
        };
        tokio::join!(peer, cli.check_tcp("echo.test", 53));
    })
    .await
    .expect("Sing-box gRPC default service CLI deadline");
}
