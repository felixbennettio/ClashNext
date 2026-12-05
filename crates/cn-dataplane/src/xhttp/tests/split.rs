use super::*;
use crate::reality::tests::accept_reality_xhttp;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::SocketAddr;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

const UP_SERVER: &str = "up.relay.test";
const DOWN_SERVER: &str = "down.relay.test";
const DOWN_HOST: &str = "download.peer.test";
const DOWN_SNI: &str = "download-tls.peer.test";

#[derive(Clone, Copy)]
enum DownloadKey {
    Inherit,
    Override,
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_xhttp_split_download_vless() {
    for mode in ["stream-up", "auto"] {
        timeout(Duration::from_secs(20), split_download_session(mode, None))
            .await
            .expect("XHTTP split session deadline");
    }
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_xhttp_split_download_vless_reality() {
    for key in [DownloadKey::Inherit, DownloadKey::Override] {
        timeout(Duration::from_secs(20), split_download_session("auto", Some(key)))
            .await
            .expect("REALITY XHTTP split session deadline");
    }
}

fn reality_options(secret: &StaticSecret, indent: &str) -> String {
    let public = URL_SAFE_NO_PAD.encode(PublicKey::from(secret).as_bytes());
    format!("{indent}reality-opts: {{public-key: '{public}', short-id: '1234ab'}}\n")
}

async fn split_download_session(mode: &str, reality: Option<DownloadKey>) {
    let upload = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let download = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up_addr = upload.local_addr().unwrap();
    let down_addr = download.local_addr().unwrap();
    let relay_port = relay.local_addr().unwrap().port();
    let up_port = up_addr.port();
    let down_port = down_addr.port();
    let chain = issue_localhost_chain(SNI, [97; 32], [98; 32]);
    let mut tls = chain.server_config().as_ref().clone();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let upload_key = StaticSecret::from([100; 32]);
    let download_key = StaticSecret::from([101; 32]);
    let upload_options = reality
        .map(|_| reality_options(&upload_key, "    "))
        .unwrap_or_default();
    let download_options = match reality {
        Some(DownloadKey::Override) => reality_options(&download_key, "        "),
        _ => String::new(),
    };
    let download_tls_name = if reality.is_some() { DOWN_SNI } else { "127.0.0.1" };
    let yaml = format!(
        "proxies:
  - {{name: relay, type: socks5, server: 127.0.0.1, port: {relay_port}}}
  - name: edge
    type: vless
    server: {UP_SERVER}
    port: {up_port}
    dialer-proxy: relay
    uuid: {UUID}
    tls: true
    servername: {SNI}
{upload_options}    network: xhttp
    xhttp-opts:
      mode: {mode}
      host: {HOST}
      path: '/up?side=upload'
      download-settings:
        server: {DOWN_SERVER}
        port: {down_port}
        tls: true
        servername: '{download_tls_name}'
        alpn: [h2]
        host: {DOWN_HOST}
        path: '/down?side=download'
        headers: {{x-test-peer: split}}
{download_options}rules: ['MATCH,edge']"
    );
    let roots = reality.is_none().then_some(chain.ca_der.as_slice());
    let proxy = CliProxy::start(&yaml, roots).await;
    let relay_task = tokio::spawn(async move {
        let (up_socket, _) = relay.accept().await.unwrap();
        tokio::join!(serve_detour(up_socket, UP_SERVER, up_addr), async {
            let (down_socket, _) = relay.accept().await.unwrap();
            serve_detour(down_socket, DOWN_SERVER, down_addr).await;
        });
    });
    let peer = async {
        let (mut up, mut down) = match reality {
            Some(key) => {
                let download_secret = match key {
                    DownloadKey::Inherit => &upload_key,
                    DownloadKey::Override => &download_key,
                };
                tokio::join!(
                    accept_h2_reality(&upload, &upload_key, SNI),
                    accept_h2_reality(&download, download_secret, DOWN_SNI),
                )
            }
            None => tokio::join!(
                accept_h2(&upload, &acceptor, Some(SNI)),
                accept_h2(&download, &acceptor, None),
            ),
        };
        let (get, mut reply) = down.accept().await.unwrap().unwrap();
        assert_eq!(get.method(), Method::GET);
        assert!(get.body().is_end_stream());
        assert_eq!(get.uri().authority().unwrap().as_str(), DOWN_HOST);
        assert_eq!(get.uri().query(), Some("side=download"));
        assert_eq!(get.headers()["x-test-peer"], "split");
        let session = get.uri().path().strip_prefix("/down/").unwrap();
        assert_eq!(uuid::Uuid::parse_str(session).unwrap().get_version_num(), 4);
        let down_driver = tokio::spawn(async move {
            assert!(!matches!(down.accept().await, Some(Ok(_))));
        });
        let (requests, mut posts) = mpsc::channel(2);
        let up_driver = tokio::spawn(async move {
            while let Some(Ok(request)) = up.accept().await {
                if requests.send(request).await.is_err() {
                    break;
                }
            }
        });
        let mut expected = vec![0];
        expected.extend_from_slice(uuid::Uuid::parse_str(UUID).unwrap().as_bytes());
        expected.extend_from_slice(b"\0\x01\0\x35\x02\x09echo.testtcp ping");
        let mut received = Vec::new();
        let mut sequence = 0;
        while received.len() < expected.len() {
            let (post, mut response) = posts.recv().await.unwrap();
            assert_eq!(post.method(), Method::POST);
            assert_eq!(post.uri().authority().unwrap().as_str(), HOST);
            assert_eq!(post.uri().query(), Some("side=upload"));
            assert!(!post.headers().contains_key("x-test-peer"));
            if mode == "stream-up" || reality.is_some() {
                assert_eq!(sequence, 0);
                assert_eq!(post.uri().path(), format!("/up/{session}"));
                assert_eq!(post.headers()[header::CONTENT_TYPE], "application/grpc");
            } else {
                assert_eq!(post.uri().path(), format!("/up/{session}/{sequence}"));
                assert!(post.headers().contains_key(header::CONTENT_LENGTH));
            }
            let mut body = post.into_body();
            while let Some(data) = body.data().await {
                let data = data.unwrap();
                body.flow_control().release_capacity(data.len()).unwrap();
                received.extend_from_slice(&data);
                assert!(received.len() <= expected.len());
            }
            response.send_response(http::Response::new(()), true).unwrap();
            sequence += 1;
        }
        assert_eq!(received, expected);
        let mut reply = reply.send_response(http::Response::new(()), false).unwrap();
        reply.send_data(bytes::Bytes::from_static(b"\0\0tcp pong"), true)
            .unwrap();
        (up_driver, down_driver, posts)
    };
    let client = async {
        let (mut socket, _) = proxy.request(1, b"\x03\x09echo.test\0\x35").await;
        socket.write_all(b"tcp ping").await.unwrap();
        socket.shutdown().await.unwrap();
        let mut reply = Vec::new();
        socket.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"tcp pong");
    };
    let ((up_driver, down_driver, _posts), ()) = tokio::join!(peer, client);
    up_driver.abort();
    down_driver.abort();
    relay_task.abort();
}

async fn accept_h2(
    listener: &TcpListener,
    acceptor: &TlsAcceptor,
    sni: Option<&str>,
) -> h2::server::Connection<BoxStream, bytes::Bytes> {
    let (socket, _) = listener.accept().await.unwrap();
    let tls = acceptor.accept(socket).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    assert_eq!(tls.get_ref().1.server_name(), sni);
    h2::server::handshake(Box::new(tls) as BoxStream).await.unwrap()
}

async fn accept_h2_reality(
    listener: &TcpListener,
    secret: &StaticSecret,
    server_name: &str,
) -> h2::server::Connection<BoxStream, bytes::Bytes> {
    let tls = accept_reality_xhttp(listener, secret, server_name, &[b"h2"]).await;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    h2::server::handshake(Box::new(tls) as BoxStream).await.unwrap()
}

async fn serve_detour(mut socket: TcpStream, domain: &str, endpoint: SocketAddr) {
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await.unwrap();
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).await.unwrap();
    let mut header = [0; 5];
    socket.read_exact(&mut header).await.unwrap();
    assert_eq!(header, [5, 1, 0, 3, domain.len() as u8]);
    let mut target = vec![0; domain.len() + 2];
    socket.read_exact(&mut target).await.unwrap();
    assert_eq!(&target[..domain.len()], domain.as_bytes());
    assert_eq!(&target[domain.len()..], &endpoint.port().to_be_bytes());
    let mut upstream = TcpStream::connect(endpoint).await.unwrap();
    socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
    let _ = tokio::io::copy_bidirectional(&mut socket, &mut upstream).await;
}
