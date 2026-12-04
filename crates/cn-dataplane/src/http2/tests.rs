use super::*;
use crate::cli_test_support::CliProxy;
use bytes::Bytes;
use cn_dns::test_pki::issue_localhost_chain;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

pub(crate) const SERVER_NAME: &str = "h2.peer.test";
const AUTHORITY: &str = "cover.peer.test:8443";
const PATH: &str = "/proxy/stream";
const UUID: &str = "a2597bca-ffff-4aab-ae86-2a0b93d50caf";

pub(crate) async fn accept_raw_test_tunnel<T>(
    tls: T,
    authority: &str,
    path: &str,
    method: Method,
) -> DuplexStream
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut connection = h2::server::handshake(tls).await.unwrap();
    let (request, mut response) = connection.accept().await.unwrap().unwrap();
    assert_eq!(*request.method(), method);
    assert_eq!(request.uri().scheme_str(), Some("https"));
    assert_eq!(request.uri().authority().unwrap().as_str(), authority);
    assert_eq!(request.uri().path(), path);
    assert_eq!(request.headers()[header::ACCEPT_ENCODING], "identity");
    let mut body = request.into_body();
    let (application, wire) = tokio::io::duplex(32 * 1024);
    let (mut read, mut write) = tokio::io::split(wire);
    tokio::spawn(async move {
        while let Some(Ok(data)) = body.data().await {
            body.flow_control().release_capacity(data.len()).unwrap();
            if write.write_all(&data).await.is_err() {
                return;
            }
        }
        let _ = write.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        let mut count = read.read(&mut buf).await.unwrap();
        let Ok(mut sender) = response.send_response(http::Response::new(()), false) else {
            return;
        };
        while count > 0 {
            if sender
                .send_data(Bytes::copy_from_slice(&buf[..count]), false)
                .is_err()
            {
                return;
            }
            count = read.read(&mut buf).await.unwrap();
        }
        let _ = sender.send_data(Bytes::new(), true);
    });
    tokio::spawn(async move {
        assert!(!matches!(connection.accept().await, Some(Ok(_))));
    });
    application
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_http2_vless_and_half_closes() {
    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let chain = issue_localhost_chain(SERVER_NAME, [85; 32], [86; 32]);
        let mut tls = chain.server_config().as_ref().clone();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let yaml = format!("proxies:\n  - name: edge\n    type: vless\n    server: 127.0.0.1\n    port: {port}\n    uuid: {UUID}\n    tls: true\n    servername: {SERVER_NAME}\n    network: h2\n    h2-opts: {{host: ['{AUTHORITY}'], path: {PATH}}}\nrules: ['MATCH,edge']\n");
        let peer = async {
            let (tcp, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let mut stream = accept_raw_test_tunnel(tls, AUTHORITY, PATH, Method::PUT).await;
            let mut expected = vec![0];
            expected.extend_from_slice(uuid::Uuid::parse_str(UUID).unwrap().as_bytes());
            expected.extend_from_slice(b"\0\x01\0\x35\x02\x09echo.testtcp ping");
            let mut request = Vec::new();
            stream.read_to_end(&mut request).await.unwrap();
            assert_eq!(request, expected);
            stream.write_all(b"\0\0tcp pong").await.unwrap();
            stream.shutdown().await.unwrap();
        };
        let client = async {
            let proxy = CliProxy::start(&yaml, Some(&chain.ca_der)).await;
            let (mut stream, _) = proxy.request(1, b"\x03\x09echo.test\0\x35").await;
            stream.write_all(b"tcp ping").await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"tcp pong");
        };
        tokio::join!(peer, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_http2_trojan_tcp_and_udp() {
    use sha2::{Digest, Sha224};

    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let chain = issue_localhost_chain(SERVER_NAME, [85; 32], [86; 32]);
        let mut tls = chain.server_config().as_ref().clone();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let profile = serde_json::json!({
            "outbounds": [{
                "type": "trojan", "tag": "edge", "server": "127.0.0.1", "server_port": port,
                "password": "h2-peer-password",
                "tls": {"enabled": true, "server_name": SERVER_NAME},
                "transport": {"type": "http", "host": [AUTHORITY], "path": PATH, "method": "PATCH"}
            }],
            "route": {"final": "edge"}
        });
        let proxy =
            CliProxy::start_with_format(&profile.to_string(), "singbox", Some(&chain.ca_der)).await;
        let peer = async {
            for udp in [false, true] {
                let (tcp, _) = listener.accept().await.unwrap();
                let tls = acceptor.accept(tcp).await.unwrap();
                assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
                let mut stream = accept_raw_test_tunnel(tls, AUTHORITY, PATH, Method::PATCH).await;
                let mut expected = hex::encode(Sha224::digest(b"h2-peer-password")).into_bytes();
                expected.extend_from_slice(b"\r\n");
                expected.push(if udp { 3 } else { 1 });
                expected.extend_from_slice(b"\x03\x09echo.test\0\x35\r\n");
                let response: &[u8] = if udp {
                    expected.extend_from_slice(b"\x03\x09echo.test\0\x35\0\x08\r\nudp ping");
                    b"\x03\x09echo.test\0\x35\0\x08\r\nudp pong"
                } else {
                    expected.extend_from_slice(b"tcp ping");
                    b"tcp pong"
                };
                let mut received = vec![0; expected.len()];
                stream.read_exact(&mut received).await.unwrap();
                assert_eq!(received, expected);
                stream.write_all(response).await.unwrap();
                stream.shutdown().await.unwrap();
            }
        };
        let client = async {
            proxy.check_tcp("echo.test", 53).await;
            proxy.check_udp("echo.test", 53).await;
        };
        tokio::join!(peer, client);
    })
    .await
    .expect("Trojan over HTTP/2 CLI peer deadline");
}
