use super::*;
use crate::{cli_test_support::CliProxy, outbound::TargetHost};
use cn_dns::test_pki::{issue_localhost_chain, TestCertChain};
use cn_ir::clash::import_clash_yaml;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{server::TlsStream, TlsAcceptor};

const NAME: &str = "anytls.peer.test";
const PASSWORD: &str = "loopback-anytls-fixture";
const TARGET: TargetAddr<'static> = TargetAddr {
    host: TargetHost::Domain("echo.test"),
    port: 53,
};
const TARGET_WIRE: &[u8] = b"\x03\x09echo.test\x005";
const CUSTOM_PADDING: &[u8] = b"stop=1
0=19-19";

fn profile(port: u16, password: &str) -> String {
    format!("proxies:
  - {{name: edge, type: anytls, server: 127.0.0.1, port: {port}, password: {password}, sni: {NAME}, udp: true}}
rules: ['MATCH,edge']
")
}

async fn listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

async fn accept(listener: &TcpListener, chain: &TestCertChain) -> io::Result<TlsStream<TcpStream>> {
    TlsAcceptor::from(chain.server_config())
        .accept(listener.accept().await?.0)
        .await
}

async fn authenticate(stream: &mut TlsStream<TcpStream>, padding_len: u16) -> [u8; 32] {
    let mut auth = [0; 32];
    stream.read_exact(&mut auth).await.unwrap();
    assert_eq!(stream.read_u16().await.unwrap(), padding_len);
    let mut padding = vec![1; usize::from(padding_len)];
    stream.read_exact(&mut padding).await.unwrap();
    assert!(padding.iter().all(|&byte| byte == 0));
    auth
}

// The fixture encodes and decodes directly from the published command values.
async fn read_frame(stream: &mut TlsStream<TcpStream>) -> (u8, u32, Vec<u8>) {
    loop {
        let command = stream.read_u8().await.unwrap();
        let id = stream.read_u32().await.unwrap();
        let length = stream.read_u16().await.unwrap();
        let mut payload = vec![0; usize::from(length)];
        stream.read_exact(&mut payload).await.unwrap();
        if command != 0 {
            return (command, id, payload);
        }
    }
}

async fn reply(stream: &mut TlsStream<TcpStream>, cmd: u8, id: u32, payload: &[u8]) {
    let mut header = [0; 7];
    header[0] = cmd;
    header[1..5].copy_from_slice(&id.to_be_bytes());
    header[5..].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    stream.write_all(&header[..3]).await.unwrap();
    stream.flush().await.unwrap();
    stream.write_all(&header[3..]).await.unwrap();
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
}

async fn check_settings(stream: &mut TlsStream<TcpStream>, padding: &[u8]) {
    let (cmd, id, payload) = read_frame(stream).await;
    assert_eq!((cmd, id), (4, 0));
    let settings = std::str::from_utf8(&payload).unwrap();
    assert!(settings.lines().any(|line| line == "v=2"));
    assert!(settings
        .lines()
        .any(|line| line.starts_with("client=clashnext/")));
    assert!(settings
        .lines()
        .any(|line| line == format!("padding-md5={}", hex::encode(Md5::digest(padding)))));
}

async fn tcp_start(stream: &mut TlsStream<TcpStream>, id: u32) {
    assert_eq!(read_frame(stream).await, (1, id, vec![]));
    assert_eq!(read_frame(stream).await, (2, id, TARGET_WIRE.to_vec()));
    reply(stream, 7, id, &[]).await;
}

async fn check_payload(stream: &mut TlsStream<TcpStream>, id: u32, expected: &[u8]) {
    let mut received = Vec::new();
    while received.len() < expected.len() {
        let (command, stream_id, chunk) = read_frame(stream).await;
        assert_eq!((command, stream_id), (2, id));
        received.extend_from_slice(&chunk);
    }
    assert_eq!(received, expected);
}

#[tokio::test]
async fn reuses_tls_session_and_applies_padding_updates_to_new_connections() {
    timeout(Duration::from_secs(15), async {
        let listener = listener().await;
        let addr = listener.local_addr().unwrap();
        let chain = issue_localhost_chain(NAME, [39; 32], [51; 32]);
        let profile = import_clash_yaml(&profile(addr.port(), PASSWORD)).unwrap();
        let upstream =
            AnyTlsUpstream::from_node(profile.find_node("edge").unwrap(), &chain.root_store())
                .unwrap();
        let peer = async {
            let mut peer = accept(&listener, &chain).await.unwrap();
            assert_eq!(
                authenticate(&mut peer, 30).await.as_slice(),
                Sha256::digest(PASSWORD.as_bytes()).as_slice()
            );
            check_settings(&mut peer, DEFAULT_PADDING.as_bytes()).await;
            reply(&mut peer, 6, 0, CUSTOM_PADDING).await;
            reply(&mut peer, 10, 0, b"v=2\n").await;
            tcp_start(&mut peer, 1).await;
            for id in [1, 2] {
                if id == 2 {
                    tcp_start(&mut peer, id).await;
                }
                reply(&mut peer, 8, 17, &[]).await;
                let mut payload = Vec::new();
                let mut heartbeat = false;
                while payload.len() < 4 || !heartbeat {
                    match read_frame(&mut peer).await {
                        (9, 17, bytes) if !heartbeat && bytes.is_empty() => heartbeat = true,
                        (2, stream, bytes) if stream == id => payload.extend_from_slice(&bytes),
                        _ => panic!("unexpected AnyTLS reply"),
                    }
                }
                assert_eq!(payload, b"ping");
                reply(&mut peer, 2, id, b"pong").await;
                if id == 1 {
                    reply(&mut peer, 3, id, &[]).await;
                } else {
                    assert_eq!(read_frame(&mut peer).await, (3, id, vec![]));
                }
            }
            drop(peer);
            let mut peer = accept(&listener, &chain).await.unwrap();
            authenticate(&mut peer, 19).await;
            check_settings(&mut peer, CUSTOM_PADDING).await;
            reply(&mut peer, 10, 0, b"v=2").await;
            tcp_start(&mut peer, 1).await;
            reply(&mut peer, 3, 1, &[]).await;
        };
        let client = async {
            for id in [1, 2] {
                let mut stream = upstream.connect(&[addr], None, TARGET).await.unwrap();
                let mut pong = [0; 4];
                stream.write_all(b"ping").await.unwrap();
                stream.read_exact(&mut pong).await.unwrap();
                assert_eq!(&pong, b"pong");
                if id == 2 {
                    stream.shutdown().await.unwrap();
                }
                assert_eq!(stream.read(&mut pong).await.unwrap(), 0);
            }
            // The observer removes an idle session once it sees transport closure.
            loop {
                if upstream
                    .pool
                    .idle
                    .lock()
                    .iter()
                    .all(|(_, checkout)| checkout.is_closed())
                {
                    break;
                }
                tokio::task::yield_now().await;
            }
            let mut stream = upstream.connect(&[addr], None, TARGET).await.unwrap();
            assert_eq!(stream.read(&mut [0]).await.unwrap(), 0);
        };
        tokio::join!(peer, client);
    })
    .await
    .expect("AnyTLS reuse fixture exceeded deadline");
}

#[tokio::test]
async fn rejects_untrusted_tls_and_bad_auth_or_refused_stream() {
    timeout(Duration::from_secs(15), async {
        let listener = listener().await;
        let addr = listener.local_addr().unwrap();
        let chain = issue_localhost_chain(NAME, [40; 32], [52; 32]);
        let node = |password| import_clash_yaml(&profile(addr.port(), password)).unwrap();
        let untrusted = node(PASSWORD);
        let rejected = node("wrong-password");
        let untrusted = AnyTlsUpstream::from_node(
            untrusted.find_node("edge").unwrap(),
            &RootCertStore::empty(),
        )
        .unwrap();
        let rejected =
            AnyTlsUpstream::from_node(rejected.find_node("edge").unwrap(), &chain.root_store())
                .unwrap();
        let peer = async {
            assert!(accept(&listener, &chain).await.is_err());
            let mut stream = accept(&listener, &chain).await.unwrap();
            assert_eq!(
                authenticate(&mut stream, 30).await.as_slice(),
                Sha256::digest(b"wrong-password").as_slice()
            );
            reply(&mut stream, 5, 0, b"authentication denied").await;
            let mut stream = accept(&listener, &chain).await.unwrap();
            authenticate(&mut stream, 30).await;
            check_settings(&mut stream, DEFAULT_PADDING.as_bytes()).await;
            reply(&mut stream, 10, 0, b"v=2").await;
            assert_eq!(read_frame(&mut stream).await, (1, 1, vec![]));
            assert_eq!(read_frame(&mut stream).await, (2, 1, TARGET_WIRE.to_vec()));
            reply(&mut stream, 7, 1, b"destination denied").await;
        };
        let client = async {
            assert!(untrusted.connect(&[addr], None, TARGET).await.is_err());
            assert!(rejected.connect(&[addr], None, TARGET).await.is_err());
            assert!(rejected.connect(&[addr], None, TARGET).await.is_err());
        };
        tokio::join!(peer, client);
    })
    .await
    .expect("AnyTLS failure fixture exceeded deadline");
}

#[tokio::test]
#[ignore = "run with CLASHNEXT_TEST_CN pointing to the built CLI"]
async fn cli_proxy_forwards_anytls_tcp_and_uot() {
    timeout(Duration::from_secs(20), async {
        let listener = listener().await;
        let chain = issue_localhost_chain(NAME, [41; 32], [53; 32]);
        let proxy = CliProxy::start(
            &profile(listener.local_addr().unwrap().port(), PASSWORD),
            Some(&chain.ca_der),
        )
        .await;
        let peer = async {
            let mut stream = accept(&listener, &chain).await.unwrap();
            assert_eq!(
                authenticate(&mut stream, 30).await.as_slice(),
                Sha256::digest(PASSWORD.as_bytes()).as_slice()
            );
            check_settings(&mut stream, DEFAULT_PADDING.as_bytes()).await;
            reply(&mut stream, 10, 0, b"v=2").await;
            tcp_start(&mut stream, 1).await;
            check_payload(&mut stream, 1, b"tcp ping").await;
            reply(&mut stream, 2, 1, b"tcp pong").await;
            reply(&mut stream, 3, 1, &[]).await;
            assert_eq!(read_frame(&mut stream).await, (1, 2, vec![]));
            assert_eq!(
                read_frame(&mut stream).await,
                (2, 2, b"\x03\x17sp.v2.udp-over-tcp.arpa\x00\x00".to_vec())
            );
            assert_eq!(
                read_frame(&mut stream).await,
                (2, 2, [&[1][..], TARGET_WIRE].concat())
            );
            reply(&mut stream, 7, 2, &[]).await;
            check_payload(&mut stream, 2, b"\x00\x08udp ping").await;
            reply(&mut stream, 2, 2, b"\x00").await;
            reply(&mut stream, 2, 2, b"\x08udp ").await;
            reply(&mut stream, 2, 2, b"pong").await;
            assert_eq!(read_frame(&mut stream).await, (3, 2, vec![]));
        };
        let client = async {
            let (mut tcp, _) = proxy.request(1, TARGET_WIRE).await;
            tcp.write_all(b"tcp ping").await.unwrap();
            let mut response = Vec::new();
            tcp.read_to_end(&mut response).await.unwrap();
            assert_eq!(&response, b"tcp pong");
            proxy.check_udp("echo.test", 53).await;
            // Kill the CLI after both forwarding assertions. Dropping the SOCKS UDP
            // control socket above releases its flow independently of CLI teardown.
        };
        tokio::join!(peer, client);
    })
    .await
    .expect("AnyTLS CLI fixture exceeded deadline");
}
