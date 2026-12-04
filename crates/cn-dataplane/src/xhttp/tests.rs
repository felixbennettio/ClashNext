use super::*;
use crate::{cli_test_support::CliProxy, http2::tests::accept_raw_test_tunnel};
use cn_dns::test_pki::issue_localhost_chain;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const SNI: &str = "xhttp.peer.test";
const HOST: &str = "cdn.peer.test";
const UUID: &str = "19d7b1e7-9441-44fa-a2bb-c917027b8d9b";

#[test]
fn stream_one_request_has_path_query_and_default_padding() {
    let config = XhttpConfig::new("edge", HOST, "route?source=ci", "stream-one").unwrap();
    let request = config.request().unwrap();
    assert_eq!(request.method(), http::Method::POST);
    assert_eq!(request.uri().path(), "/route/");
    assert_eq!(request.uri().query(), Some("source=ci"));
    assert_eq!(request.headers()[header::CONTENT_TYPE], "application/grpc");
    let referer = request.headers()[header::REFERER].to_str().unwrap();
    let prefix = format!("https://{HOST}/route/?x_padding=");
    let padding = referer.strip_prefix(&prefix).unwrap();
    assert!((100..=1000).contains(&padding.len()));
    assert!(padding.bytes().all(|byte| byte == b'X'));
    assert!(XhttpConfig::new("edge", HOST, "/route", "unknown").is_err());
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_xhttp_stream_one_vless() {
    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let chain = issue_localhost_chain(SNI, [89; 32], [90; 32]);
        let mut tls = chain.server_config().as_ref().clone();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let yaml = format!("proxies:\n  - name: edge\n    type: vless\n    server: 127.0.0.1\n    port: {port}\n    uuid: {UUID}\n    tls: true\n    servername: {SNI}\n    network: xhttp\n    xhttp-opts: {{host: {HOST}, path: /route, mode: stream-one}}\nrules: ['MATCH,edge']\n");
        let peer = async {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(socket).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let mut raw = accept_raw_test_tunnel(tls, HOST, "/route/", http::Method::POST).await;
            let mut expected = vec![0];
            expected.extend_from_slice(uuid::Uuid::parse_str(UUID).unwrap().as_bytes());
            expected.extend_from_slice(b"\0\x01\0\x35\x02\x09echo.testtcp ping");
            let mut received = vec![0; expected.len()];
            raw.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            raw.write_all(b"\0\0tcp pong").await.unwrap();
        };
        let client = async {
            let proxy = CliProxy::start(&yaml, Some(&chain.ca_der)).await;
            proxy.check_tcp("echo.test", 53).await;
        };
        tokio::join!(peer, client);
    }).await.unwrap();
}
