use super::accept_ws_server_once;
use crate::{cli_test_support::CliProxy, protocols::BoxStream};
use cn_dns::test_pki::issue_localhost_chain;
use sha2::{Digest, Sha224};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const SNI: &str = "trojan-upgrade.peer.test";
const HOST: &str = "tunnel.peer.test";
const PATH: &str = "/peer%2Fname?fixture=trojan";
const PASSWORD: &str = "trojan-upgrade-fixture";

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_trojan_websocket_and_httpupgrade() {
    for websocket in [true, false] {
        timeout(Duration::from_secs(20), trojan_upgrade_session(websocket))
            .await
            .expect("Trojan TLS upgrade peer deadline");
    }
}

async fn trojan_upgrade_session(websocket: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let chain = issue_localhost_chain(SNI, [103; 32], [104; 32]);
    let acceptor = TlsAcceptor::from(chain.server_config());
    let proxy = if websocket {
        let yaml = format!(
            "proxies:
  - name: edge
    type: trojan
    server: 127.0.0.1
    port: {port}
    sni: {SNI}
    password: {PASSWORD}
    udp: true
    network: ws
    ws-opts: {{path: '{PATH}', headers: {{Host: {HOST}}}}}
rules: ['MATCH,edge']"
        );
        CliProxy::start(&yaml, Some(&chain.ca_der)).await
    } else {
        let profile = serde_json::json!({
            "outbounds": [{
                "type": "trojan", "tag": "edge", "server": "127.0.0.1", "server_port": port,
                "password": PASSWORD, "tls": {"enabled": true, "server_name": SNI},
                "transport": {"type": "httpupgrade", "path": PATH, "host": HOST,
                    "headers": {"X-Fixture": ["first", "second"]}}
            }],
            "route": {"final": "edge"}
        });
        CliProxy::start_with_format(&profile.to_string(), "singbox", Some(&chain.ca_der)).await
    };

    let peer = async {
        for udp in [false, true] {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            assert_eq!(tls.get_ref().1.server_name(), Some(SNI));
            let mut stream: BoxStream = if websocket {
                let (path, host, ws) = accept_ws_server_once(tls).await.unwrap();
                assert_eq!(path, PATH);
                assert_eq!(host, HOST);
                Box::new(ws)
            } else {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    assert!(request.len() < 4096);
                    request.push(tls.read_u8().await.unwrap());
                }
                let request = std::str::from_utf8(&request).unwrap();
                assert!(request.starts_with(&format!("GET {PATH} HTTP/1.1\r\n")));
                let headers: Vec<_> = request
                    .lines()
                    .skip(1)
                    .map(str::to_ascii_lowercase)
                    .collect();
                for expected in [
                    format!("host: {HOST}"),
                    "connection: upgrade".into(),
                    "upgrade: websocket".into(),
                    "x-fixture: first".into(),
                    "x-fixture: second".into(),
                ] {
                    assert!(headers.contains(&expected));
                }
                assert!(headers
                    .iter()
                    .all(|line| !line.starts_with("sec-websocket-key:")));
                let upgrade = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
                tls.write_all(upgrade).await.unwrap();
                Box::new(tls)
            };
            let mut expected = hex::encode(Sha224::digest(PASSWORD.as_bytes())).into_bytes();
            expected.extend_from_slice(b"\r\n");
            expected.push(if udp { 3 } else { 1 });
            expected.extend_from_slice(b"\x03\x09echo.test\0\x35\r\n");
            let reply: &[u8] = if udp {
                expected.extend_from_slice(b"\x03\x09echo.test\0\x35\0\x08\r\nudp ping");
                b"\x03\x09echo.test\0\x35\0\x08\r\nudp pong"
            } else {
                expected.extend_from_slice(b"tcp ping");
                b"tcp pong"
            };
            let mut request = vec![0; expected.len()];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected);
            stream.write_all(reply).await.unwrap();
            stream.shutdown().await.unwrap();
        }
    };
    let client = async {
        proxy.check_tcp("echo.test", 53).await;
        proxy.check_udp("echo.test", 53).await;
    };
    tokio::join!(peer, client);
}

#[tokio::test]
async fn httpupgrade_rejects_101_without_upgrade_headers() {
    use super::{negotiate_http_upgrade, HttpUpgradeConfig};
    use crate::telemetry::FailureKind;

    timeout(Duration::from_secs(5), async {
        let (client, mut peer) = tokio::io::duplex(1024);
        let request = "GET / HTTP/1.1\r\nHost: tunnel.peer.test\r\n\r\n";
        let config = HttpUpgradeConfig {
            request: request.into(),
        };
        let server = async {
            let mut actual = vec![0; request.len()];
            peer.read_exact(&mut actual).await.unwrap();
            assert_eq!(actual, request.as_bytes());
            peer.write_all(b"HTTP/1.1 101 Switching Protocols\r\n\r\n")
                .await
                .unwrap();
        };
        let (result, ()) = tokio::join!(negotiate_http_upgrade(Box::new(client), &config), server);
        assert!(matches!(result, Err(err) if err.kind == FailureKind::ProtocolError));
    })
    .await
    .unwrap();
}
