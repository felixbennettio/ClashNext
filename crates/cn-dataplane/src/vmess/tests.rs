use super::*;
use aes::cipher::BlockDecrypt;
use cn_ir::model::TransportOpts;
use ring::hmac;
use std::time::Duration;
use tokio::io::{duplex, AsyncReadExt};
use tokio::time::timeout;

const UUID: &str = "de305d54-75b4-431b-adb2-eb6b9e546014";
const TARGET: TargetAddr<'static> = TargetAddr {
    host: TargetHost::Domain("echo.test"),
    port: 53,
};

fn node(cipher: &str) -> OutboundNode {
    OutboundNode {
        name: "test-vmess".into(),
        server: "127.0.0.1".into(),
        port: 8080,
        settings: OutboundSettings::Vmess {
            uuid: UUID.into(),
            alter_id: 0,
            cipher: cipher.into(),
            transport: TransportOpts::Tcp,
        },
        ..OutboundNode::direct()
    }
}

// RFC 4231 case 1, the IEEE CRC-32 check value, and the FNV-1a 32-bit check value.
#[test]
fn fixed_primitive_vectors() {
    assert_eq!(
        hex::encode(nested_hmac(&[&[0x0b; 20]], &[b"Hi There"])),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(fnv1a(b"hello"), 0x4f9f_2cab);
}

#[test]
fn fixed_aes_chunk_vector() {
    // NIST AES-GCM case with zero 128-bit key, 96-bit nonce, 128-bit plaintext, and empty AAD.
    let keys = SessionKeys {
        key: [0; 16],
        iv: [0; 16],
    };
    let mut codec = ChunkCodec::new(keys, Security::AesGcm).unwrap();
    let mut wire = Vec::new();
    codec.seal(&[0; 16], &mut wire).unwrap();
    assert_eq!(
        hex::encode(&wire[2..34]),
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
    );
}

#[test]
fn fixed_shake_mask_and_padding_vector() {
    // NIST SHAKE128(M=empty) starts with 7f9c 2ba4 e88f 827d.
    let keys = SessionKeys {
        key: [0; 16],
        iv: [0; 16],
    };
    let mut codec = ChunkCodec::new(keys, Security::AesGcm).unwrap();
    codec.mask = Shake128::default().finalize_xof();
    let mut wire = Vec::new();
    codec.seal(&[0; 16], &mut wire).unwrap();
    // Padding is 0x7f9c mod 64 = 28. The masked length is (16 + 16 + 28) xor 0x2ba4.
    assert_eq!(wire.len(), 62);
    assert_eq!(&wire[..2], &[0x2b, 0x98]);
    assert_eq!(codec.mask_word(), 0xe88f);
}

#[test]
fn cipher_configuration_and_addresses() {
    let roots = RootCertStore::empty();
    let mut config = node("auto");
    config.udp = false;
    let vmess = VmessUpstream::from_node(&config, &roots).unwrap();
    assert_eq!(vmess.security, Security::AesGcm);
    assert!(!vmess.supports_udp());
    assert!(VmessUpstream::from_node(&node("aes-128-cfb"), &roots).is_err());
    assert!(VmessUpstream::from_node(&node("zero"), &roots).is_err());
    if let OutboundSettings::Vmess { alter_id, .. } = &mut config.settings {
        *alter_id = 1;
    }
    assert!(VmessUpstream::from_node(&config, &roots).is_err());
    assert_eq!(
        encode_target(&TARGET).unwrap(),
        b"\x00\x35\x02\x09echo.test"
    );
    let ip_target = |ip: &str| TargetAddr {
        host: TargetHost::Ip(ip.parse().unwrap()),
        port: 443,
    };
    assert_eq!(
        hex::encode(encode_target(&ip_target("192.0.2.1")).unwrap()),
        "01bb01c0000201"
    );
    assert_eq!(
        hex::encode(encode_target(&ip_target("2001:db8::1")).unwrap()),
        "01bb0320010db8000000000000000000000001"
    );
}

// Implement the peer KDF with ring's keyed HMAC for the innermost layer.
fn peer_kdf(message: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let Some((key, rest)) = path.split_last() else {
        let root = hmac::Key::new(hmac::HMAC_SHA256, b"VMess AEAD KDF");
        return hmac::sign(&root, message).as_ref().try_into().unwrap();
    };
    let with_pad = |pad| {
        (0..64)
            .map(|i| key.get(i).copied().unwrap_or(0) ^ pad)
            .collect::<Vec<u8>>()
    };
    let inner = peer_kdf(&[with_pad(0x36).as_slice(), message].concat(), rest);
    peer_kdf(&[with_pad(0x5c).as_slice(), &inner].concat(), rest)
}

fn peer_aead(key: &[u8], iv: &[u8], keys: &[&[u8]], nonces: &[&[u8]]) -> (LessSafeKey, Nonce) {
    let key = peer_kdf(key, keys);
    let iv = peer_kdf(iv, nonces);
    (
        LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key[..16]).unwrap()),
        Nonce::try_assume_unique_for_key(&iv[..12]).unwrap(),
    )
}

async fn peer_request(
    stream: &mut (impl AsyncRead + Unpin),
    command: u8,
    security: Security,
) -> (SessionKeys, u8) {
    let mut prefix = [0; 42];
    stream.read_exact(&mut prefix).await.unwrap();
    let auth = &prefix[..16];
    let connection_nonce = &prefix[34..];
    let uuid = Uuid::parse_str(UUID).unwrap();
    let cmd_key = Md5::digest(
        [
            uuid.as_bytes().as_slice(),
            b"c48619fe-8f02-49e0-b9e9-edf763e17e21",
        ]
        .concat(),
    );
    let aes_key = peer_kdf(&cmd_key, &[b"AES Auth ID Encryption"]);
    let mut auth_plain = aes::Block::clone_from_slice(auth);
    Aes128::new_from_slice(&aes_key[..16])
        .unwrap()
        .decrypt_block(&mut auth_plain);
    let timestamp = u64::from_be_bytes(auth_plain[..8].try_into().unwrap());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(now.abs_diff(timestamp) <= 120);
    assert_eq!(&auth_plain[12..], &crc32(&auth_plain[..12]).to_be_bytes());

    let (cipher, nonce) = peer_aead(
        &cmd_key,
        &cmd_key,
        &[b"VMess Header AEAD Key_Length", auth, connection_nonce],
        &[b"VMess Header AEAD Nonce_Length", auth, connection_nonce],
    );
    let mut len = prefix[16..34].to_vec();
    let len = cipher
        .open_in_place(nonce, Aad::from(auth), &mut len)
        .unwrap();
    let len = usize::from(u16::from_be_bytes(len.try_into().unwrap()));
    assert!((55..=70).contains(&len));
    let mut encrypted = vec![0; len + 16];
    stream.read_exact(&mut encrypted).await.unwrap();
    let (cipher, nonce) = peer_aead(
        &cmd_key,
        &cmd_key,
        &[b"VMess Header AEAD Key", auth, connection_nonce],
        &[b"VMess Header AEAD Nonce", auth, connection_nonce],
    );
    let header = cipher
        .open_in_place(nonce, Aad::from(auth), &mut encrypted)
        .unwrap();
    assert_eq!(header[0], 1);
    assert_eq!(
        header[34],
        if security == Security::None {
            0x05
        } else {
            0x0d
        }
    );
    assert_eq!(header[35] & 0x0f, security as u8);
    assert_eq!(&header[36..38], &[0, command]);
    assert_eq!(&header[38..51], b"\x00\x35\x02\x09echo.test");
    assert_eq!(header.len(), 55 + usize::from(header[35] >> 4));
    assert_eq!(&header[len - 4..], &fnv1a(&header[..len - 4]).to_be_bytes());
    (
        SessionKeys {
            iv: header[1..17].try_into().unwrap(),
            key: header[17..33].try_into().unwrap(),
        },
        header[33],
    )
}

fn peer_response(request: SessionKeys, marker: u8, option: u8) -> (SessionKeys, Vec<u8>) {
    let response = SessionKeys {
        key: Sha256::digest(request.key)[..16].try_into().unwrap(),
        iv: Sha256::digest(request.iv)[..16].try_into().unwrap(),
    };
    let mut len = vec![0, 4];
    let mut head = vec![marker, option, 0, 0];
    for (bytes, key, iv) in [
        (
            &mut len,
            b"AEAD Resp Header Len Key".as_slice(),
            b"AEAD Resp Header Len IV".as_slice(),
        ),
        (
            &mut head,
            b"AEAD Resp Header Key".as_slice(),
            b"AEAD Resp Header IV".as_slice(),
        ),
    ] {
        let (cipher, nonce) = peer_aead(&response.key, &response.iv, &[key], &[iv]);
        cipher
            .seal_in_place_append_tag(nonce, Aad::empty(), bytes)
            .unwrap();
    }
    len.extend_from_slice(&head);
    (response, len)
}

async fn peer_read_chunk(stream: &mut (impl AsyncRead + Unpin), codec: &mut ChunkCodec) -> Vec<u8> {
    let pad = codec.padding_len();
    let len = usize::from(stream.read_u16().await.unwrap() ^ codec.mask_word());
    assert!((pad..=16384).contains(&len));
    let mut body = vec![0; len];
    stream.read_exact(&mut body).await.unwrap();
    let plaintext = codec.open(&mut body[..len - pad]).unwrap();
    body.truncate(plaintext);
    body
}

async fn peer_send_chunk(
    stream: &mut (impl AsyncWrite + Unpin),
    codec: &mut ChunkCodec,
    data: &[u8],
) {
    let mut wire = Vec::new();
    codec.seal(data, &mut wire).unwrap();
    stream.write_all(&wire).await.unwrap();
}

#[tokio::test]
async fn paired_tcp_all_modes_with_backpressure_and_half_close() {
    for (name, security) in [
        ("aes-128-gcm", Security::AesGcm),
        ("chacha20-poly1305", Security::ChaCha),
        ("none", Security::None),
    ] {
        let client = VmessUpstream::from_node(&node(name), &RootCertStore::empty()).unwrap();
        let (transport, mut peer) = duplex(73);
        let payload = vec![0x6b; MAX_CHUNK_LEN + 129];
        let server = async {
            let (request, marker) = peer_request(&mut peer, 1, security).await;
            let mut rx = ChunkCodec::new(request, security).unwrap();
            // Wait for application data before writing the response header.
            let mut uploaded = Vec::new();
            loop {
                let chunk = peer_read_chunk(&mut peer, &mut rx).await;
                if chunk.is_empty() {
                    break;
                }
                uploaded.extend_from_slice(&chunk);
            }
            assert_eq!(uploaded, payload);
            let (response, header) = peer_response(request, marker, 0);
            for part in header.chunks(3) {
                peer.write_all(part).await.unwrap();
                tokio::task::yield_now().await;
            }
            let mut tx = ChunkCodec::new(response, security).unwrap();
            peer_send_chunk(&mut peer, &mut tx, b"response").await;
            peer_send_chunk(&mut peer, &mut tx, b" over VMess").await;
            peer_send_chunk(&mut peer, &mut tx, b"").await;
        };
        let dial = async {
            let mut stream = client
                .connect_over_stream(Box::new(transport), &TARGET)
                .await
                .unwrap();
            stream.write_all(&payload).await.unwrap();
            stream.shutdown().await.unwrap();
            let mut received = Vec::new();
            stream.read_to_end(&mut received).await.unwrap();
            assert_eq!(received, b"response over VMess");
        };
        timeout(Duration::from_secs(5), async { tokio::join!(server, dial) })
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn paired_udp_preserves_packets_with_concurrent_send_and_recv() {
    let client =
        VmessUpstream::from_node(&node("chacha20-poly1305"), &RootCertStore::empty()).unwrap();
    let (transport, mut peer) = duplex(73);
    let server = async {
        let security = Security::ChaCha;
        let (request, marker) = peer_request(&mut peer, 2, security).await;
        let (response, header) = peer_response(request, marker, security.options());
        let mut rx = ChunkCodec::new(request, security).unwrap();
        assert_eq!(peer_read_chunk(&mut peer, &mut rx).await, b"one");
        peer.write_all(&header).await.unwrap();
        let mut tx = ChunkCodec::new(response, security).unwrap();
        peer_send_chunk(&mut peer, &mut tx, b"first").await;
        assert_eq!(peer_read_chunk(&mut peer, &mut rx).await, b"two");
        peer_send_chunk(&mut peer, &mut tx, b"second packet").await;
    };
    let dial = async {
        let udp = client
            .open_udp_over_stream(Box::new(transport), &TARGET)
            .await
            .unwrap();
        assert!(udp.send(b"").await.is_err());
        assert!(udp.send(&[0; MAX_CHUNK_LEN + 1]).await.is_err());
        let (received, sent) = tokio::join!(udp.recv(), udp.send(b"one"));
        sent.unwrap();
        assert_eq!(received.unwrap(), b"first");
        let (received, sent) = tokio::join!(udp.recv(), udp.send(b"two"));
        sent.unwrap();
        assert_eq!(received.unwrap(), b"second packet");
    };
    timeout(Duration::from_secs(5), async { tokio::join!(server, dial) })
        .await
        .unwrap();
}

#[tokio::test]
async fn rejects_bad_headers_chunks_and_truncation() {
    let request = SessionKeys {
        key: [0x66; 16],
        iv: [0x55; 16],
    };
    let (response, header) = peer_response(request, 0x42, 0);
    let security = Security::AesGcm;
    let mut chunk = Vec::new();
    ChunkCodec::new(response, security)
        .unwrap()
        .seal(b"secret", &mut chunk)
        .unwrap();
    let mut malformed_length = ChunkCodec::new(response, security).unwrap();
    let _ = malformed_length.padding_len();
    let malformed_length = (u16::MAX ^ malformed_length.mask_word()).to_be_bytes();
    for (mut wire, offset, expected) in [
        (header.clone(), Some(3), io::ErrorKind::InvalidData),
        (header.clone(), Some(21), io::ErrorKind::InvalidData),
        (
            peer_response(request, 0x41, 0).1,
            None,
            io::ErrorKind::InvalidData,
        ),
        (
            peer_response(request, 0x42, 0x80).1,
            None,
            io::ErrorKind::InvalidData,
        ),
        (
            [header.as_slice(), &malformed_length].concat(),
            None,
            io::ErrorKind::InvalidData,
        ),
        (
            [header.as_slice(), &chunk].concat(),
            Some(header.len() + 2),
            io::ErrorKind::InvalidData,
        ),
        (
            [header.as_slice(), &chunk[..chunk.len() - 1]].concat(),
            None,
            io::ErrorKind::UnexpectedEof,
        ),
        (header[..17].to_vec(), None, io::ErrorKind::UnexpectedEof),
        (header.clone(), None, io::ErrorKind::UnexpectedEof),
    ] {
        if let Some(offset) = offset {
            wire[offset] ^= 1;
        }
        let mut input = wire.as_slice();
        let mut reader = FrameReader::new(response, 0x42, security).unwrap();
        assert_eq!(
            poll_fn(|cx| reader.poll_frame(&mut input, cx))
                .await
                .unwrap_err()
                .kind(),
            expected
        );
        assert_eq!(
            poll_fn(|cx| reader.poll_frame(&mut input, cx))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[test]
fn nonce_cursor_never_wraps() {
    let keys = SessionKeys {
        key: [0x12; 16],
        iv: [0x34; 16],
    };
    let mut tx = ChunkCodec::new(keys, Security::ChaCha).unwrap();
    let mut rx = ChunkCodec::new(keys, Security::ChaCha).unwrap();
    tx.next_nonce = u32::from(u16::MAX) - 1;
    rx.next_nonce = tx.next_nonce;
    let mut frame = Vec::new();
    tx.seal(b"last", &mut frame).unwrap();
    let padding = rx.padding_len();
    let masked = u16::from_be_bytes(frame[..2].try_into().unwrap());
    let size = usize::from(masked ^ rx.mask_word());
    assert_eq!(size + 2, frame.len());
    assert_eq!(rx.open(&mut frame[2..2 + size - padding]).unwrap(), 4);
    assert!(tx.seal(b"would consume EOF nonce", &mut frame).is_err());
    tx.seal(b"", &mut frame).unwrap();
    let padding = rx.padding_len();
    let end = frame.len() - padding;
    assert_eq!(rx.open(&mut frame[2..end]).unwrap(), 0);
    assert!(tx.nonce().is_err());
    assert!(rx.nonce().is_err());
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_vmess_tcp_and_udp() {
    use crate::cli_test_support::CliProxy;
    use tokio::net::TcpListener;

    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let yaml = format!(
            "proxies:\n  - {{name: edge, type: vmess, server: 127.0.0.1, port: {port}, uuid: {UUID}, udp: true}}\nrules: ['MATCH,edge']\n"
        );
        let h2_name = crate::http2::tests::SERVER_NAME;
        let chain = cn_dns::test_pki::issue_localhost_chain(h2_name, [87; 32], [88; 32]);
        let mut server_tls = chain.server_config().as_ref().clone();
        server_tls.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(server_tls));
        let server = async {
            let security = Security::AesGcm;
            for protocol in ["tcp", "grpc", "h2"] {
                for (command, ping, pong) in [
                    (TCP, b"tcp ping", b"tcp pong"),
                    (UDP, b"udp ping", b"udp pong"),
                ] {
                    let (socket, _) = listener.accept().await.unwrap();
                    let mut stream: BoxStream = match protocol {
                        "grpc" => Box::new(
                            crate::grpc::tests::accept_test_tunnel(
                                socket,
                                &format!("127.0.0.1:{port}"),
                                "vmess-proxy",
                            )
                            .await,
                        ),
                        "h2" => {
                            let tls = acceptor.accept(socket).await.unwrap();
                            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
                            Box::new(crate::http2::tests::accept_raw_test_tunnel(
                                tls, "www.example.com", "/vmess", http::Method::POST,
                            ).await)
                        }
                        _ => Box::new(socket),
                    };
                    let (request, marker) = peer_request(&mut stream, command, security).await;
                    let (response, header) = peer_response(request, marker, 0);
                    let mut upload = ChunkCodec::new(request, security).unwrap();
                    let mut download = ChunkCodec::new(response, security).unwrap();
                    assert_eq!(peer_read_chunk(&mut stream, &mut upload).await, ping);
                    stream.write_all(&header).await.unwrap();
                    peer_send_chunk(&mut stream, &mut download, pong).await;
                    if command == TCP {
                        peer_send_chunk(&mut stream, &mut download, b"").await;
                    }
                }
            }
        };
        let client = async {
            let proxy = CliProxy::start(&yaml, None).await;
            proxy.check_tcp("echo.test", 53).await;
            proxy.check_udp("echo.test", 53).await;
            let json = serde_json::json!({
                "outbounds": [{"type":"vmess", "tag":"edge", "server":"127.0.0.1",
                    "server_port":port, "uuid":UUID, "security":"aes-128-gcm", "alter_id":0,
                    "transport":{"type":"grpc", "service_name":"vmess-proxy"}}],
                "route": {"final":"edge"}
            }).to_string();
            let proxy = CliProxy::start_with_format(&json, "singbox", None).await;
            proxy.check_tcp("echo.test", 53).await;
            proxy.check_udp("echo.test", 53).await;
            let json = serde_json::json!({
                "outbounds": [{"type": "vmess", "tag": "edge", "server": "127.0.0.1",
                    "server_port": port, "uuid": UUID, "security": "aes-128-gcm",
                    "tls": {"enabled": true, "server_name": h2_name},
                    "transport": {"type": "http", "method": "POST", "path": "/vmess"}}],
                "route": {"final": "edge"}
            }).to_string();
            let proxy = CliProxy::start_with_format(&json, "singbox", Some(&chain.ca_der)).await;
            proxy.check_tcp("echo.test", 53).await;
            proxy.check_udp("echo.test", 53).await;
        };
        tokio::join!(server, client);
    }).await.unwrap();
}
