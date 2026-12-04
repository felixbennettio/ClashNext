use super::*;
use crate::{cli_test_support::CliProxy, protocols::evp_bytes_to_key};
use base64::{engine::general_purpose::STANDARD, Engine};
use cn_dns::test_pki::issue_localhost_chain;
use cn_ir::clash::import_clash_yaml;
use shadowsocks::{
    config::ServerType,
    context::Context as SsContext,
    crypto::CipherKind,
    relay::{tcprelay::ProxyServerStream, Address},
};
use tokio::net::{TcpListener, TcpStream};

const NAME: &str = "shadowtls.peer.test";
const PASSWORD: &str = "controlled-shadowtls-fixture";

fn profile(port: u16, cipher: &str, ss_password: &str) -> String {
    format!(
        "proxies:
  - name: edge
    type: ss
    server: 127.0.0.1
    port: {port}
    cipher: {cipher}
    password: '{ss_password}'
    udp: false
    plugin: shadow-tls
    plugin-opts: {{host: {NAME}, password: {PASSWORD}, version: 3}}
rules: ['MATCH,edge']
"
    )
}

async fn read_tls(s: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut header = [0; 5];
    s.read_exact(&mut header).await?;
    let len = u16::from_be_bytes([header[3], header[4]]) as usize;
    assert!((1..=18432).contains(&len));
    let mut record = header.to_vec();
    record.resize(5 + len, 0);
    s.read_exact(&mut record[5..]).await?;
    Ok(record)
}

// The fixture uses a regular TLS server and independently transforms its record bytes.
async fn peer_handshake(
    mut socket: TcpStream,
    tls: Arc<rustls::ServerConfig>,
    peer_password: &[u8],
) -> io::Result<(TcpStream, [u8; 32])> {
    let client_hello = read_tls(&mut socket).await?;
    assert_eq!(client_hello[0], 22);
    assert_eq!(client_hello[5], 1);
    assert_eq!(client_hello[43], 32);
    let mut signed = client_hello[5..].to_vec();
    let sent = signed[67..71].to_vec();
    signed[67..71].fill(0);
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, PASSWORD.as_bytes());
    assert_eq!(sent, hmac::sign(&key, &signed).as_ref()[..4]);
    let mut peer = rustls::ServerConnection::new(tls).unwrap();
    peer.read_tls(&mut Cursor::new(client_hello))?;
    peer.process_new_packets().map_err(io::Error::other)?;
    let mut random: Option<[u8; 32]> = None;
    let mut mask = [0; 32];
    let mut mac = hmac::Context::with_key(&hmac::Key::new(
        hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        peer_password,
    ));
    loop {
        while peer.wants_write() {
            let mut written = Vec::new();
            peer.write_tls(&mut written)?;
            while !written.is_empty() {
                let len = u16::from_be_bytes([written[3], written[4]]) as usize;
                let packet: Vec<_> = written.drain(..5 + len).collect();
                match packet[0] {
                    22 if packet[5] == 2 => {
                        assert!(random.is_none());
                        let hello_random: [u8; 32] = packet[11..43].try_into().unwrap();
                        random = Some(hello_random);
                        let mut hash = Sha256::new();
                        hash.update(peer_password);
                        hash.update(hello_random);
                        mask.copy_from_slice(&hash.finalize());
                        mac.update(&hello_random);
                        socket.write_all(&packet).await?;
                    }
                    23 => {
                        assert!(random.is_some());
                        let data: Vec<u8> = packet[5..]
                            .iter()
                            .zip(mask.iter().cycle())
                            .map(|(byte, key)| byte ^ key)
                            .collect();
                        mac.update(&data);
                        let tag = mac.clone().sign();
                        let mut encoded = vec![23, 3, 3];
                        encoded.extend_from_slice(&((len + 4) as u16).to_be_bytes());
                        encoded.extend_from_slice(&tag.as_ref()[..4]);
                        encoded.extend_from_slice(&data);
                        // Force the client to handle a record split across socket writes.
                        socket.write_all(&encoded[..3]).await?;
                        socket.write_all(&encoded[3..]).await?;
                    }
                    _ => socket.write_all(&packet).await?,
                }
            }
        }
        if !peer.is_handshaking() {
            return Ok((socket, random.unwrap()));
        }
        peer.read_tls(&mut Cursor::new(read_tls(&mut socket).await?))?;
        peer.process_new_packets().map_err(io::Error::other)?;
    }
}

#[tokio::test]
async fn rejects_untrusted_certificates_and_incorrect_peer_password() {
    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let chain = issue_localhost_chain(NAME, [71; 32], [72; 32]);
        let profile = import_clash_yaml(&profile(port, "aes-128-gcm", "ss-pass")).unwrap();
        let node = profile.find_node("edge").unwrap();
        for (roots, peer_password) in [
            (RootCertStore::empty(), PASSWORD.as_bytes()),
            (chain.root_store(), &b"wrong-peer-password"[..]),
        ] {
            let upstream = ShadowTls::from_plugin(node, &roots).unwrap().unwrap();
            let peer = async {
                let (socket, _) = listener.accept().await.unwrap();
                assert!(peer_handshake(socket, chain.server_config(), peer_password)
                    .await
                    .is_err());
            };
            let client = async {
                let socket = TcpStream::connect(listener.local_addr().unwrap())
                    .await
                    .unwrap();
                assert!(upstream.wrap(Box::new(socket)).await.is_err());
            };
            tokio::join!(peer, client);
        }
    })
    .await
    .expect("ShadowTLS rejection test exceeded deadline");
}

#[tokio::test]
#[ignore = "run with CLASHNEXT_TEST_CN pointing to the built CLI"]
async fn cli_proxy_forwards_shadowtls_shadowsocks_tcp() {
    timeout(Duration::from_secs(25), async {
        for (singbox, cipher, method, password, key_bytes) in [
            (
                false,
                "aes-128-gcm",
                CipherKind::AES_128_GCM,
                "ss-pass".to_owned(),
                evp_bytes_to_key(b"ss-pass", 16),
            ),
            (
                false,
                "2022-blake3-aes-128-gcm",
                CipherKind::AEAD2022_BLAKE3_AES_128_GCM,
                STANDARD.encode([7; 16]),
                vec![7; 16],
            ),
            (
                true,
                "aes-128-gcm",
                CipherKind::AES_128_GCM,
                "ss-pass".to_owned(),
                evp_bytes_to_key(b"ss-pass", 16),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let chain = issue_localhost_chain(NAME, [73; 32], [74; 32]);
            let port = listener.local_addr().unwrap().port();
            let cli = if singbox {
                let config = serde_json::json!({
                    "outbounds": [
                        {"type":"shadowsocks", "tag":"edge", "server":"127.0.0.1",
                         "server_port":port, "method":cipher, "password":password,
                         "network":"tcp", "detour":"carrier"},
                        {"type":"shadowtls", "tag":"carrier", "server":"127.0.0.1",
                         "server_port":port, "version":3, "password":PASSWORD,
                         "tls":{"enabled":true, "server_name":NAME}}
                    ],
                    "route": {"final":"edge"}
                })
                .to_string();
                CliProxy::start_with_format(&config, "singbox", Some(&chain.ca_der)).await
            } else {
                CliProxy::start(&profile(port, cipher, &password), Some(&chain.ca_der)).await
            };
            let peer = async {
                let (socket, _) = listener.accept().await.unwrap();
                let (socket, random) =
                    peer_handshake(socket, chain.server_config(), PASSWORD.as_bytes())
                        .await
                        .unwrap();
                let stream = ShadowStream {
                    stream: Box::new(socket),
                    read: RecordReader::default(),
                    read_auth: RollingTag::new(PASSWORD.as_bytes(), &random, b"C"),
                    handshake_auth: None,
                    write_auth: RollingTag::new(PASSWORD.as_bytes(), &random, b"S"),
                    write_buffer: Vec::new(),
                    write_offset: 0,
                    failed: false,
                };
                let mut ss = ProxyServerStream::from_stream(
                    SsContext::new_shared(ServerType::Server),
                    stream,
                    method,
                    &key_bytes,
                );
                assert_eq!(
                    ss.handshake().await.unwrap(),
                    Address::DomainNameAddress("echo.test".to_owned(), 53)
                );
                let mut ping = [0; 8];
                ss.read_exact(&mut ping).await.unwrap();
                assert_eq!(&ping, b"tcp ping");
                ss.write_all(b"tcp pong").await.unwrap();
                ss.flush().await.unwrap();
            };
            tokio::join!(peer, cli.check_tcp("echo.test", 53));
        }
    })
    .await
    .expect("ShadowTLS CLI fixture exceeded deadline");
}
