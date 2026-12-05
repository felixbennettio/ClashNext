mod split;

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
    let request = config.request(Method::POST, None).unwrap();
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
async fn stream_up_reports_upload_rejection_while_download_is_pending() {
    timeout(Duration::from_secs(5), async {
        let config = XhttpConfig::new("edge", HOST, "/route", "stream-up").unwrap();
        let (client, server) = tokio::io::duplex(4096);
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (_, _download) = connection.accept().await.unwrap().unwrap();
            let (_post, mut upload) = connection.accept().await.unwrap().unwrap();
            upload
                .send_response(
                    http::Response::builder().status(403).body(()).unwrap(),
                    true,
                )
                .unwrap();
            let _ = connection.accept().await;
        });
        let mut stream = config.wrap(Box::new(client)).await.unwrap();
        let mut data = [0; 1];
        let err = stream.read(&mut data).await.unwrap_err();
        assert_eq!(err.to_string(), "HTTP/2 upload rejected by peer");
        drop(stream);
        peer.await.unwrap();
    })
    .await
    .unwrap();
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

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_xhttp_stream_up_vless() {
    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let chain = issue_localhost_chain(SNI, [91; 32], [92; 32]);
        let mut tls = chain.server_config().as_ref().clone();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let yaml = format!("proxies:\n  - name: edge\n    type: vless\n    server: 127.0.0.1\n    port: {port}\n    uuid: {UUID}\n    tls: true\n    servername: {SNI}\n    network: xhttp\n    xhttp-opts: {{host: {HOST}, path: '/route?source=ci', mode: stream-up}}\nrules: ['MATCH,edge']\n");
        let peer = async {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(socket).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let mut connection = h2::server::handshake(tls).await.unwrap();
            let (get, mut download) = connection.accept().await.unwrap().unwrap();
            let (post, mut upload) = connection.accept().await.unwrap().unwrap();
            assert_eq!(get.method(), Method::GET);
            assert!(get.body().is_end_stream());
            assert!(!get.headers().contains_key(header::CONTENT_TYPE));
            assert_eq!(post.method(), Method::POST);
            assert_eq!(post.headers()[header::CONTENT_TYPE], "application/grpc");
            assert_eq!(get.uri(), post.uri());
            assert_eq!(get.uri().authority().unwrap().as_str(), HOST);
            assert_eq!(get.uri().query(), Some("source=ci"));
            let session = get.uri().path().strip_prefix("/route/").unwrap();
            assert_eq!(uuid::Uuid::parse_str(session).unwrap().get_version_num(), 4);
            let driver = tokio::spawn(async move {
                assert!(!matches!(connection.accept().await, Some(Ok(_))));
            });

            let mut padding = upload.send_response(http::Response::new(()), false).unwrap();
            padding.send_data(bytes::Bytes::from_static(b"padding"), true).unwrap();
            let mut body = post.into_body();
            let mut received = Vec::new();
            while let Some(data) = body.data().await {
                let data = data.unwrap();
                body.flow_control().release_capacity(data.len()).unwrap();
                received.extend_from_slice(&data);
                assert!(received.len() <= 64);
            }
            let mut expected = vec![0];
            expected.extend_from_slice(uuid::Uuid::parse_str(UUID).unwrap().as_bytes());
            expected.extend_from_slice(b"\0\x01\0\x35\x02\x09echo.testtcp ping");
            assert_eq!(received, expected);
            let mut reply = download.send_response(http::Response::new(()), false).unwrap();
            reply.send_data(bytes::Bytes::from_static(b"\0\0tcp pong"), true).unwrap();
            driver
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
        let (driver, ()) = tokio::join!(peer, client);
        driver.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_xhttp_packet_up_vless() {
    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let chain = issue_localhost_chain(SNI, [93; 32], [94; 32]);
        let mut tls = chain.server_config().as_ref().clone();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let yaml = format!("proxies:\n  - name: edge\n    type: vless\n    server: 127.0.0.1\n    port: {port}\n    uuid: {UUID}\n    tls: true\n    servername: {SNI}\n    network: xhttp\n    xhttp-opts: {{host: {HOST}, path: '/route?source=ci', mode: auto}}\nrules: ['MATCH,edge']\n");
        let payload = (0..98_765).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        let peer = async {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(socket).await.unwrap();
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let mut connection = h2::server::handshake(tls).await.unwrap();
            let (get, mut download) = connection.accept().await.unwrap().unwrap();
            assert_eq!(get.method(), Method::GET);
            assert!(get.body().is_end_stream());
            assert_eq!(get.uri().authority().unwrap().as_str(), HOST);
            assert_eq!(get.uri().query(), Some("source=ci"));
            let session_path = get.uri().path().to_owned();
            let session = session_path.strip_prefix("/route/").unwrap();
            assert_eq!(uuid::Uuid::parse_str(session).unwrap().get_version_num(), 4);
            let (requests, mut posts) = tokio::sync::mpsc::channel(2);
            let driver = tokio::spawn(async move {
                while let Some(Ok(request)) = connection.accept().await {
                    if requests.send(request).await.is_err() {
                        return;
                    }
                }
            });

            let mut expected = vec![0];
            expected.extend_from_slice(uuid::Uuid::parse_str(UUID).unwrap().as_bytes());
            expected.extend_from_slice(b"\0\x01\0\x35\x02\x09echo.test");
            expected.extend_from_slice(&payload);
            let mut received = Vec::new();
            let mut sequence = 0;
            while received.len() < expected.len() {
                let (post, mut upload) = posts.recv().await.unwrap();
                assert_eq!(post.method(), Method::POST);
                assert_eq!(post.uri().path(), format!("{session_path}/{sequence}"));
                assert_eq!(post.uri().query(), Some("source=ci"));
                assert!(!post.headers().contains_key(header::CONTENT_TYPE));
                let length: usize = post.headers()[header::CONTENT_LENGTH].to_str().unwrap().parse().unwrap();
                assert!((1..=64 * 1024).contains(&length));
                let start = received.len();
                let mut body = post.into_body();
                while let Some(data) = body.data().await {
                    let data = data.unwrap();
                    body.flow_control().release_capacity(data.len()).unwrap();
                    received.extend_from_slice(&data);
                    assert!(received.len() <= expected.len());
                }
                assert_eq!(received.len() - start, length);
                assert_eq!(&received[start..], &expected[start..received.len()]);
                upload.send_response(http::Response::new(()), true).unwrap();
                sequence += 1;
            }
            assert!(sequence >= 2);
            let mut reply = download.send_response(http::Response::new(()), false).unwrap();
            reply.send_data(bytes::Bytes::from_static(b"\0\0tcp pong"), true).unwrap();
            (driver, posts)
        };
        let client = async {
            let proxy = CliProxy::start(&yaml, Some(&chain.ca_der)).await;
            let (mut stream, _) = proxy.request(1, b"\x03\x09echo.test\0\x35").await;
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut reply = Vec::new();
            stream.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"tcp pong");
        };
        let ((driver, _posts), ()) = tokio::join!(peer, client);
        driver.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn packet_up_reports_upload_rejection_while_download_is_pending() {
    timeout(Duration::from_secs(5), async {
        let config = XhttpConfig::new("edge", HOST, "/route", "packet-up").unwrap();
        let (client, server) = tokio::io::duplex(4096);
        let peer = tokio::spawn(async move {
            let mut connection = h2::server::handshake(server).await.unwrap();
            let (_get, _download) = connection.accept().await.unwrap().unwrap();
            let (_post, mut upload) = connection.accept().await.unwrap().unwrap();
            upload
                .send_response(
                    http::Response::builder().status(403).body(()).unwrap(),
                    true,
                )
                .unwrap();
            let _ = connection.accept().await;
        });
        let mut stream = config.wrap(Box::new(client)).await.unwrap();
        stream.write_all(b"request").await.unwrap();
        let mut data = [0; 1];
        let error = stream.read(&mut data).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionAborted);
        drop(stream);
        peer.await.unwrap();
    })
    .await
    .unwrap();
}
