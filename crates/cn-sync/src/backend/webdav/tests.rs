use super::*;
use crate::PREFIX;
use tokio::{io::AsyncWriteExt as _, net::TcpListener};

async fn local_client(listener: &TcpListener) -> WebDavClient {
    let address = listener.local_addr().unwrap();
    WebDavClient::from_url(
        &format!("http://{address}/backups/clashnext.cns1"),
        Some(WebDavAuth::basic("demo", "pass").unwrap()),
        webpki_roots(),
        true,
    )
    .unwrap()
}

#[test]
fn require_https_and_strong_opaque_revisions() {
    assert!(WebDavClient::new("http://127.0.0.1:9000/vault", None).is_err());
    assert!(WebDavClient::new("https://user:secret@example.invalid/vault", None).is_err());
    assert!(WebDavAuth::basic("demo\r\nInjected", "secret").is_err());
    assert!(WebDavAuth::bearer("token\r\nInjected").is_err());
    assert!(WebDavEtag::from_bytes(b"W/\"one\"").is_none());
    assert!(WebDavEtag::from_bytes(b"\"one\",\"two\"").is_none());
    assert_eq!(
        WebDavEtag::from_bytes(b"\"opaque\x80\"")
            .unwrap()
            .as_bytes(),
        b"\"opaque\x80\""
    );
}

#[tokio::test]
async fn first_write_and_conflicting_update_use_distinct_preconditions() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = local_client(&listener).await;
    let payload = b"example-only";
    let password = b"test password";
    let encrypted = encrypt(payload, password).unwrap();
    let recorded = encrypted.clone();
    let server = tokio::spawn(async move {
        for (expected, status) in [
            ("If-None-Match: *", "201 Created"),
            ("If-Match: \"rev-1\"", "412 Precondition Failed"),
        ] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut header = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                header.push_str(&line);
            }
            assert!(header.starts_with("PUT /backups/clashnext.cns1 HTTP/1.1\r\n"));
            assert!(header
                .lines()
                .any(|line| line == "Authorization: Basic ZGVtbzpwYXNz"));
            assert!(header.lines().any(|line| line == expected));
            let mut received = vec![0; recorded.len()];
            socket.read_exact(&mut received).await.unwrap();
            assert_eq!(recorded, received);
            assert!(received.starts_with(PREFIX));
            socket.get_mut().write_all(format!("HTTP/1.1 {status}\r\nETag: \"rev-1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        }
    });
    let etag = client
        .put_vault(&encrypted, WebDavWrite::Create)
        .await
        .unwrap();
    assert_eq!(etag.as_bytes(), b"\"rev-1\"");
    assert!(matches!(
        client
            .put_vault(&encrypted, WebDavWrite::Update(&etag))
            .await,
        Err(SyncError::Conflict)
    ));
    server.await.unwrap();
}

#[tokio::test]
async fn authenticated_download_reads_chunked_and_refuses_a_weak_revision() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = local_client(&listener).await;
    let encrypted = encrypt(b"recoverable", b"test password").unwrap();
    let server = tokio::spawn(async move {
        for tag in ["\"strong\"", "W/\"weak\""] {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut line = String::new();
            loop {
                assert_ne!(socket.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                line.clear();
            }
            let mut response = format!("HTTP/1.1 200 OK\r\nETag: {tag}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:X}\r\n", encrypted.len()).into_bytes();
            response.extend(&encrypted);
            response.extend(b"\r\n0\r\n\r\n");
            socket.get_mut().write_all(&response).await.unwrap();
        }
    });
    let (plaintext, tag) = client.pull_plaintext(b"test password").await.unwrap();
    assert_eq!(plaintext, b"recoverable");
    assert_eq!(tag.as_bytes(), b"\"strong\"");
    assert!(client.get_vault().await.is_err());
    server.await.unwrap();
}
