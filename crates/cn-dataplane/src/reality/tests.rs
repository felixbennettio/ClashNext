use crate::{
    cli_test_support::CliProxy,
    outbound::{TargetAddr, TargetHost},
    protocols::{PrefixedStream, VlessUpstream},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use cn_dns::test_pki::{issue_localhost_chain, TestCertChain};
use cn_ir::clash::import_clash_yaml;
use ring::{
    aead, hkdf, hmac,
    signature::{Ed25519KeyPair, KeyPair},
};
use std::{
    io::{self, ErrorKind},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const SERVER_NAME: &str = "reality.peer.test";
const UUID: &str = "a2597bca-ffff-4aab-ae86-2a0b93d50caf";
const SHORT_ID: &str = "1234ab";
const SERVER_KEY: [u8; 32] = [92; 32];
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const SERVER_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CLIENT_HELLO: usize = 16 * 1024;

fn profile(port: u16, private: &StaticSecret) -> String {
    let public_key = URL_SAFE_NO_PAD.encode(PublicKey::from(private).as_bytes());
    format!(
        "proxies:
  - name: edge
    type: vless
    server: 127.0.0.1
    port: {port}
    uuid: {UUID}
    tls: true
    servername: {SERVER_NAME}
    reality-opts: {{public-key: '{public_key}', short-id: '{SHORT_ID}'}}
rules: ['MATCH,edge']
"
    )
}

async fn capture_client_hello(stream: &mut TcpStream) -> io::Result<(Vec<u8>, Vec<u8>)> {
    let mut records = Vec::new();
    let mut hello = Vec::new();
    for _ in 0..16 {
        let mut header = [0; 5];
        stream.read_exact(&mut header).await?;
        assert_eq!(header[..2], [22, 3], "expected a TLS handshake record");
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        assert!(len > 0 && hello.len() + len <= MAX_CLIENT_HELLO);
        records.extend_from_slice(&header);
        let start = records.len();
        records.resize(start + len, 0);
        stream.read_exact(&mut records[start..]).await?;
        hello.extend_from_slice(&records[start..]);
        if hello.len() >= 4 {
            assert_eq!(hello[0], 1, "expected ClientHello");
            let body_len = u32::from_be_bytes([0, hello[1], hello[2], hello[3]]) as usize;
            let total_len = 4 + body_len;
            assert!((71..=MAX_CLIENT_HELLO).contains(&total_len));
            if hello.len() >= total_len {
                assert_eq!(hello.len(), total_len, "unexpected data after ClientHello");
                return Ok((records, hello));
            }
        }
    }
    panic!("too many TLS records in the fixture ClientHello");
}

fn take<'a>(input: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (bytes, remaining) = input.split_at(len);
    *input = remaining;
    bytes
}

fn take_u16(input: &mut &[u8]) -> u16 {
    u16::from_be_bytes(take(input, 2).try_into().unwrap())
}

fn take_vec16<'a>(input: &mut &'a [u8]) -> &'a [u8] {
    let len = usize::from(take_u16(input));
    take(input, len)
}

fn offered_x25519(mut tail: &[u8]) -> PublicKey {
    let _cipher_suites = take_vec16(&mut tail);
    let compression_len = usize::from(take(&mut tail, 1)[0]);
    let _compression = take(&mut tail, compression_len);
    let mut extensions = take_vec16(&mut tail);
    assert!(tail.is_empty());
    while !extensions.is_empty() {
        let extension_type = take_u16(&mut extensions);
        let mut extension_data = take_vec16(&mut extensions);
        if extension_type == 0x0033 {
            let mut shares = take_vec16(&mut extension_data);
            assert!(extension_data.is_empty());
            while !shares.is_empty() {
                let group = take_u16(&mut shares);
                let share = take_vec16(&mut shares);
                if group == 0x001d {
                    let share: [u8; 32] = share.try_into().expect("32-byte X25519 share");
                    return PublicKey::from(share);
                }
            }
        }
    }
    panic!("ClientHello did not offer an X25519 key share");
}

fn authenticate_hello(mut hello: Vec<u8>, private: &StaticSecret) -> [u8; 32] {
    let random: [u8; 32] = hello[6..38].try_into().unwrap();
    assert_eq!(hello[38], 32, "expected a 32-byte legacy session ID");
    let mut sealed: [u8; 32] = hello[39..71].try_into().unwrap();
    let shared = private.diffie_hellman(&offered_x25519(&hello[71..]));
    assert_ne!(shared.as_bytes(), &[0; 32]);
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]);
    let prk = salt.extract(shared.as_bytes());
    let mut auth_key = [0; 32];
    prk.expand(&[b"REALITY"], hkdf::HKDF_SHA256)
        .unwrap()
        .fill(&mut auth_key)
        .unwrap();

    hello[39..71].fill(0);
    let cipher =
        aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &auth_key).unwrap());
    let nonce = aead::Nonce::assume_unique_for_key(random[20..].try_into().unwrap());
    let payload = cipher
        .open_in_place(nonce, aead::Aad::from(&hello), &mut sealed)
        .expect("Reality session ID authentication");
    assert_eq!(payload.len(), 16);
    assert_ne!(&payload[..3], &[0; 3], "missing Reality version");
    let timestamp = u32::from_be_bytes(payload[4..8].try_into().unwrap());
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        now.abs_diff(u64::from(timestamp)) <= 60,
        "stale Reality timestamp"
    );
    assert_eq!(&payload[8..], &[0x12, 0x34, 0xab, 0, 0, 0, 0, 0]);
    auth_key
}

fn authenticate_certificate(chain: &mut TestCertChain, auth_key: &[u8; 32]) {
    let leaf_key = Ed25519KeyPair::from_pkcs8(&chain.leaf_key_pkcs8_der).unwrap();
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA512, auth_key);
    let tag = hmac::sign(&hmac_key, leaf_key.public_key().as_ref());
    let signature_start = chain.leaf_der.len() - 64;
    assert_eq!(
        chain.leaf_der[signature_start - 3..signature_start],
        [3, 65, 0]
    );
    chain.leaf_der[signature_start..].copy_from_slice(tag.as_ref());
}

#[tokio::test]
#[ignore = "run with CLASHNEXT_TEST_CN pointing to the built CLI"]
async fn cli_proxy_forwards_reality_vless() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private = StaticSecret::from(SERVER_KEY);
    let yaml = profile(listener.local_addr().unwrap().port(), &private);
    let cli = timeout(SERVER_TIMEOUT, CliProxy::start(&yaml, None))
        .await
        .expect("CLI readiness deadline");

    let peer = async {
        let (mut socket, _) = timeout(IO_TIMEOUT, listener.accept())
            .await
            .expect("Reality peer accept deadline")
            .unwrap();
        timeout(SERVER_TIMEOUT, async {
            let (records, hello) = capture_client_hello(&mut socket).await.unwrap();
            let auth_key = authenticate_hello(hello, &private);
            let mut chain = issue_localhost_chain(SERVER_NAME, [93; 32], [94; 32]);
            authenticate_certificate(&mut chain, &auth_key);
            let mut tls = TlsAcceptor::from(chain.server_config())
                .accept(PrefixedStream::new(records, socket))
                .await
                .expect("Reality TLS handshake");
            assert_eq!(
                tls.get_ref().1.protocol_version(),
                Some(rustls::ProtocolVersion::TLSv1_3)
            );
            assert_eq!(tls.get_ref().1.server_name(), Some(SERVER_NAME));

            let mut expected = vec![0];
            expected.extend_from_slice(uuid::Uuid::parse_str(UUID).unwrap().as_bytes());
            expected.extend_from_slice(b"\0\x01\0\x35\x02\x09echo.test");
            let mut request = vec![0; expected.len()];
            tls.read_exact(&mut request).await.unwrap();
            assert_eq!(request, expected, "VLESS TCP request");
            tls.write_all(&[0, 0]).await.unwrap();
            let mut ping = [0; 8];
            tls.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"tcp ping");
            tls.write_all(&ping).await.unwrap();
            tls.shutdown().await.unwrap();
        })
        .await
        .expect("Reality peer session deadline");
    };
    let client = async {
        let (mut socket, _) = timeout(IO_TIMEOUT, cli.request(1, b"\x03\x09echo.test\0\x35"))
            .await
            .expect("SOCKS CONNECT deadline");
        timeout(IO_TIMEOUT, async {
            socket.write_all(b"tcp ping").await.unwrap();
            let mut reply = [0; 8];
            socket.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"tcp ping");
        })
        .await
        .expect("SOCKS echo deadline");
    };
    tokio::join!(peer, client);
}

#[tokio::test]
#[ignore = "run with CLASHNEXT_TEST_CN pointing to the built CLI"]
async fn cli_proxy_forwards_vless_vision_reality_tcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private = StaticSecret::from(SERVER_KEY);
    let yaml = profile(listener.local_addr().unwrap().port(), &private).replace(
        "rules:",
        "    flow: xtls-rprx-vision\n    udp: false\nrules:",
    );
    let cli = CliProxy::start(&yaml, None).await;
    let transport = accept_reality_vision(&listener, &private);
    crate::vision::tests::cli_vision_tcp(
        &cli,
        *uuid::Uuid::parse_str(UUID).unwrap().as_bytes(),
        true,
        transport,
    )
    .await;
}

async fn accept_reality_vision(
    listener: &TcpListener,
    private: &StaticSecret,
) -> tokio_rustls::server::TlsStream<crate::vision::RecordIo> {
    let (mut socket, _) = listener.accept().await.unwrap();
    let (records, hello) = capture_client_hello(&mut socket).await.unwrap();
    let auth_key = authenticate_hello(hello, private);
    let mut chain = issue_localhost_chain(SERVER_NAME, [93; 32], [94; 32]);
    authenticate_certificate(&mut chain, &auth_key);
    let io = crate::vision::RecordIo::new(Box::new(PrefixedStream::new(records, socket)));
    let tls = TlsAcceptor::from(chain.server_config())
        .accept(io)
        .await
        .expect("Reality Vision TLS handshake");
    assert_eq!(tls.get_ref().1.server_name(), Some(SERVER_NAME));
    tls
}

#[tokio::test]
#[ignore = "run with CLASHNEXT_TEST_CN pointing to the built CLI"]
async fn cli_proxy_forwards_vless_vision_reality_xudp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let private = StaticSecret::from(SERVER_KEY);
    let yaml = profile(listener.local_addr().unwrap().port(), &private).replace(
        "rules:",
        "    flow: xtls-rprx-vision\n    udp: true\n    packet-encoding: xudp\nrules:",
    );
    let cli = CliProxy::start(&yaml, None).await;
    let id = *uuid::Uuid::parse_str(UUID).unwrap().as_bytes();
    let transport = accept_reality_vision(&listener, &private);
    crate::vision::tests::cli_vision_xudp(&cli, &listener, id, transport).await;
}

fn xhttp_profile(port: u16, private: &StaticSecret, alpn: &str) -> String {
    profile(port, private).replace(
        "rules:",
        &format!(
            "{alpn}    network: xhttp\n    xhttp-opts: {{host: cdn.peer.test, path: /route, mode: auto}}\nrules:"
        ),
    )
}

pub(crate) async fn accept_reality_xhttp(
    listener: &TcpListener,
    private: &StaticSecret,
    server_name: &str,
    alpn: &[&[u8]],
) -> tokio_rustls::server::TlsStream<PrefixedStream<TcpStream>> {
    let (mut socket, _) = listener.accept().await.unwrap();
    let (records, hello) = capture_client_hello(&mut socket).await.unwrap();
    let auth_key = authenticate_hello(hello, private);
    let mut chain = issue_localhost_chain(server_name, [93; 32], [94; 32]);
    authenticate_certificate(&mut chain, &auth_key);
    let mut config = chain.server_config().as_ref().clone();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    let tls = TlsAcceptor::from(Arc::new(config))
        .accept(PrefixedStream::new(records, socket))
        .await
        .expect("Reality XHTTP TLS handshake");
    assert_eq!(tls.get_ref().1.server_name(), Some(server_name));
    tls
}

#[tokio::test]
#[ignore = "run with CLASHNEXT_TEST_CN pointing to the built CLI"]
async fn cli_proxy_forwards_xhttp_auto_vless_reality() {
    timeout(Duration::from_secs(20), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let private = StaticSecret::from(SERVER_KEY);
        let yaml = xhttp_profile(listener.local_addr().unwrap().port(), &private, "");
        let proxy = CliProxy::start(&yaml, None).await;
        let peer = async {
            let tls = accept_reality_xhttp(&listener, &private, SERVER_NAME, &[b"h2"]).await;
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
            let mut raw = crate::http2::tests::accept_raw_test_tunnel(
                tls,
                "cdn.peer.test",
                "/route/",
                http::Method::POST,
            )
            .await;
            let mut expected = vec![0];
            expected.extend_from_slice(uuid::Uuid::parse_str(UUID).unwrap().as_bytes());
            expected.extend_from_slice(b"\0\x01\0\x35\x02\x09echo.testtcp ping");
            let mut received = vec![0; expected.len()];
            raw.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected);
            raw.write_all(b"\0\0tcp pong").await.unwrap();
        };
        tokio::join!(peer, proxy.check_tcp("echo.test", 53));
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn xhttp_reality_requires_h2_before_application_data() {
    timeout(SERVER_TIMEOUT, async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let private = StaticSecret::from(SERVER_KEY);
        let chain = issue_localhost_chain(SERVER_NAME, [95; 32], [96; 32]);
        let roots = chain.root_store();
        let incompatible = xhttp_profile(address.port(), &private, "    alpn: ['http/1.1']\n");
        let options = import_clash_yaml(&incompatible).unwrap();
        let error = VlessUpstream::from_node(options.find_node("edge").unwrap(), &roots)
            .err()
            .expect("incompatible explicit ALPN must be rejected");
        assert!(error.to_string().contains(".tls.alpn"));

        let yaml = xhttp_profile(address.port(), &private, "    alpn: [h2, 'http/1.1']\n");
        let options = import_clash_yaml(&yaml).unwrap();
        let upstream = VlessUpstream::from_node(options.find_node("edge").unwrap(), &roots).unwrap();
        let peer = async {
            let mut tls =
                accept_reality_xhttp(&listener, &private, SERVER_NAME, &[b"http/1.1"]).await;
            assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
            match tls.read(&mut [0; 1]).await {
                Ok(0) => {}
                Err(err) if peer_closed(&err) => {}
                result => panic!("peer received application data or unexpected error: {result:?}"),
            }
        };
        let client = async {
            let socket = TcpStream::connect(address).await.unwrap();
            let target = TargetAddr {
                host: TargetHost::Domain("echo.test"),
                port: 53,
            };
            assert!(upstream.connect_over_stream(Box::new(socket), None, target).await.is_err());
        };
        tokio::join!(peer, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn ordinary_fallback_certificate_receives_no_vless_data() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let private = StaticSecret::from(SERVER_KEY);
    let yaml = import_clash_yaml(&profile(address.port(), &private)).unwrap();
    let chain = issue_localhost_chain(SERVER_NAME, [95; 32], [96; 32]);
    let upstream =
        VlessUpstream::from_node(yaml.find_node("edge").unwrap(), &chain.root_store()).unwrap();

    let peer = async {
        let (mut socket, _) = timeout(IO_TIMEOUT, listener.accept())
            .await
            .expect("fallback peer accept deadline")
            .unwrap();
        timeout(SERVER_TIMEOUT, async {
            let (records, hello) = capture_client_hello(&mut socket).await.unwrap();
            authenticate_hello(hello, &private);
            let mut tls = match TlsAcceptor::from(chain.server_config())
                .accept(PrefixedStream::new(records, socket))
                .await
            {
                Ok(tls) => tls,
                Err(err) if err.kind() == ErrorKind::InvalidData => return,
                Err(err) if peer_closed(&err) => return,
                Err(err) => panic!("unexpected fallback handshake failure: {err}"),
            };
            match tls.read(&mut [0; 1]).await {
                Ok(0) => {}
                Err(err) if peer_closed(&err) => {}
                result => panic!(
                    "fallback peer received application data or unexpected error: {result:?}"
                ),
            }
        })
        .await
        .expect("fallback peer session deadline");
    };
    let client = async {
        let socket = timeout(IO_TIMEOUT, TcpStream::connect(address))
            .await
            .expect("fallback peer connect deadline")
            .unwrap();
        let target = TargetAddr {
            host: TargetHost::Domain("echo.test"),
            port: 53,
        };
        let result = timeout(
            IO_TIMEOUT,
            upstream.connect_over_stream(Box::new(socket), None, target),
        )
        .await
        .expect("fallback rejection deadline");
        assert!(
            result.is_err(),
            "ordinary TLS certificate opened a VLESS stream"
        );
    };
    tokio::join!(peer, client);
}

fn peer_closed(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        ErrorKind::UnexpectedEof | ErrorKind::ConnectionReset
    )
}
