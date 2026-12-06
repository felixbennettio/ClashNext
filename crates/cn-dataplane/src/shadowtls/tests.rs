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

async fn read_tls(s: &mut (impl AsyncRead + Unpin)) -> io::Result<Vec<u8>> {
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
                    framing: Framing::V3 {
                        read_auth: RollingTag::new(PASSWORD.as_bytes(), &random, b"C"),
                        handshake_auth: None,
                        write_auth: RollingTag::new(PASSWORD.as_bytes(), &random, b"S"),
                    },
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

// Record the bytes a regular TLS server actually wrote, independently of the
// carrier's record parser. Late TLS 1.3 tickets are outside the first-write MAC.
async fn legacy_peer(
    wire: &mut tokio::io::DuplexStream,
    config: Arc<rustls::ServerConfig>,
) -> io::Result<(rustls::ProtocolVersion, Vec<u8>)> {
    let mut tls = rustls::ServerConnection::new(config).unwrap();
    let mut transcript = Vec::new();
    loop {
        let mut output = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut output)?;
        }
        if tls.is_handshaking() || tls.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_2)
        {
            transcript.extend_from_slice(&output);
        }
        for fragment in output.chunks(103) {
            wire.write_all(fragment).await?;
        }
        if !tls.is_handshaking() {
            return Ok((tls.protocol_version().unwrap(), transcript));
        }
        let record = read_tls(wire).await?;
        let mut input = record.as_slice();
        while !input.is_empty() {
            tls.read_tls(&mut input)?;
            tls.process_new_packets().map_err(io::Error::other)?;
        }
    }
}

#[tokio::test]
async fn legacy_carriers_match_first_write_and_reply_wire_formats() {
    let chain = issue_localhost_chain(NAME, [75; 32], [76; 32]);
    timeout(Duration::from_secs(10), async {
        for (version, standalone) in [(1, false), (2, false), (1, true), (2, true)] {
            let profile = import_clash_yaml(
                &profile(443, "aes-128-gcm", "ss-pass")
                    .replace("version: 3", &format!("version: {version}")),
            )
            .unwrap();
            let node = profile.find_node("edge").unwrap();
            let carrier = if standalone {
                let config = serde_json::json!({"outbounds": [
                    {"type":"shadowsocks", "tag":"edge", "server":"127.0.0.1", "server_port":9,
                     "method":"aes-128-gcm", "password":"ss-pass", "network":"tcp", "detour":"carrier"},
                    {"type":"shadowtls", "tag":"carrier", "server":"127.0.0.1", "server_port":443,
                     "version":version, "password":if version == 1 { "" } else { PASSWORD },
                     "tls":{"enabled":true, "server_name":NAME}}
                ]});
                let profile = cn_ir::singbox::import_singbox_json(&config.to_string()).unwrap();
                ShadowTls::from_node(profile.find_node("carrier").unwrap(), &chain.root_store()).unwrap()
            } else {
                ShadowTls::from_plugin(node, &chain.root_store()).unwrap().unwrap()
            };
            let (client_io, mut peer_io) = tokio::io::duplex(8192);
            let peer = async {
                let (tls_version, transcript) = legacy_peer(&mut peer_io, chain.server_config())
                    .await
                    .unwrap();
                if version == 1 {
                    assert_eq!(tls_version, rustls::ProtocolVersion::TLSv1_2);
                    // This raw reply can share a read with the server's Finished.
                    peer_io.write_all(b"reply").await.unwrap();
                    let mut raw = [0; 11];
                    peer_io.read_exact(&mut raw).await.unwrap();
                    assert_eq!(&raw, b"firstsecond");
                } else {
                    assert_eq!(tls_version, rustls::ProtocolVersion::TLSv1_3);
                    let key =
                        hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, PASSWORD.as_bytes());
                    let first = read_tls(&mut peer_io).await.unwrap();
                    assert_eq!(&first[..5], &[23, 3, 3, 0, 13]);
                    assert_eq!(&first[5..13], &hmac::sign(&key, &transcript).as_ref()[..8]);
                    assert_eq!(&first[13..], b"first");
                    assert_eq!(
                        &read_tls(&mut peer_io).await.unwrap()[..],
                        b"\x17\x03\x03\x00\x06second"
                    );
                    for fragment in b"\x17\x03\x03\x00\x05reply".chunks(2) {
                        peer_io.write_all(fragment).await.unwrap();
                    }
                    peer_io.write_all(&[23, 3, 3, 0, 4, 1]).await.unwrap();
                    peer_io.shutdown().await.unwrap();
                }
            };
            let client = async {
                let mut stream = carrier.wrap(Box::new(client_io)).await.unwrap();
                stream.write_all(b"first").await.unwrap();
                stream.write_all(b"second").await.unwrap();
                stream.flush().await.unwrap();
                let mut reply = [0; 5];
                stream.read_exact(&mut reply[..1]).await.unwrap();
                stream.read_exact(&mut reply[1..]).await.unwrap();
                assert_eq!(&reply, b"reply");
                if version == 2 {
                    assert!(stream.read(&mut reply).await.is_err());
                }
            };
            tokio::join!(client, peer);
        }
    })
    .await
    .expect("legacy wire fixture exceeded deadline");
}

#[tokio::test]
async fn legacy_standalone_requires_verified_handshake_before_handoff() {
    let chain = issue_localhost_chain(NAME, [77; 32], [78; 32]);
    timeout(Duration::from_secs(10), async {
        for version in [1, 2] {
            let profile = import_clash_yaml(&profile(443, "aes-128-gcm", "ss-pass")).unwrap();
            let mut node = profile.find_node("edge").unwrap().clone();
            node.settings = OutboundSettings::ShadowTls {
                version,
                password: if version == 1 {
                    String::new()
                } else {
                    PASSWORD.into()
                },
                handshake_sni: NAME.into(),
            };
            for (roots, name) in [
                (RootCertStore::empty(), NAME),
                (chain.root_store(), "mismatch.test"),
            ] {
                if let OutboundSettings::ShadowTls { handshake_sni, .. } = &mut node.settings {
                    *handshake_sni = name.into();
                }
                let carrier = ShadowTls::from_node(&node, &roots).unwrap();
                let (client_io, mut peer_io) = tokio::io::duplex(8192);
                let (client, peer) = tokio::join!(
                    carrier.wrap(Box::new(client_io)),
                    legacy_peer(&mut peer_io, chain.server_config())
                );
                assert!(client.is_err());
                assert!(peer.is_err());
            }
        }
    })
    .await
    .expect("certificate rejection fixture exceeded deadline");
}

#[test]
fn legacy_plugin_rejects_unrepresentable_options_and_udp() {
    let profile = import_clash_yaml(
        &profile(443, "aes-128-gcm", "ss-pass").replace("version: 3", "version: 2"),
    )
    .unwrap();
    let mut node = profile.find_node("edge").unwrap().clone();
    let roots = RootCertStore::empty();
    node.udp = true;
    assert!(ShadowTls::from_plugin(&node, &roots).is_err());
    node.udp = false;
    let OutboundSettings::Shadowsocks { plugin_opts, .. } = &mut node.settings else {
        unreachable!()
    };
    plugin_opts.insert("skip-cert-verify".into(), "true".into());
    let err = ShadowTls::from_plugin(&node, &roots)
        .err()
        .expect("unrepresentable option");
    assert!(!err.to_string().contains(PASSWORD));
}
