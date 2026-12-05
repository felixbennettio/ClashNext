use super::*;
use crate::cli_test_support::CliProxy;
use base64::{engine::general_purpose::STANDARD, Engine};
use shadowsocks::{
    config::{ServerUser, ServerUserManager},
    relay::{
        tcprelay::ProxyServerStream,
        udprelay::crypto_io::{decrypt_client_payload, encrypt_server_payload},
    },
};
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};

const TARGET: TargetAddr<'static> = TargetAddr {
    host: TargetHost::Domain("echo.test"),
    port: 53,
};
const METHODS: [&str; 3] = [
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
];

fn yaml(method: &str, port: u16, key: &[u8]) -> String {
    yaml_with_password(method, port, &STANDARD.encode(key))
}

fn yaml_with_password(method: &str, port: u16, key: &str) -> String {
    format!("proxies:\n  - {{name: edge, type: ss, server: 127.0.0.1, port: {port}, cipher: {method}, password: '{key}', udp: true}}\nrules: ['MATCH,edge']\n")
}

#[test]
fn replay_windows_bound_sessions_and_allow_unseen_reordering() {
    let mut state = ReceiveState::default();
    let now = Instant::now();
    assert!(state.accept(1, 10, now));
    assert!(state.accept(1, 9, now));
    assert!(!state.accept(1, 9, now));
    assert!(state.accept(1, 138, now));
    assert!(!state.accept(1, 10, now));
    for id in 2..=MAX_SERVER_SESSIONS as u64 {
        assert!(state.accept(id, 1, now));
    }
    assert!(!state.accept(100, 1, now));
    assert!(state.accept(100, 1, now + SESSION_IDLE));
}

#[tokio::test]
async fn native_tcp_sends_padded_request_for_server_first_protocol() {
    for name in METHODS {
        timeout(Duration::from_secs(5), async {
            let method = cipher_kind(name).unwrap();
            let key = vec![33; method.key_len()];
            let profile = cn_ir::clash::import_clash_yaml(&yaml(name, 443, &key)).unwrap();
            let upstream = Shadowsocks2022Upstream::from_node(
                profile.find_node("edge").unwrap(),
                &rustls::RootCertStore::empty(),
            )
            .unwrap();
            let (client_io, peer_io) = tokio::io::duplex(4096);
            let peer = async {
                let mut stream = ProxyServerStream::from_stream(
                    Context::new_shared(ServerType::Server),
                    peer_io,
                    method,
                    &key,
                );
                assert_eq!(
                    stream.handshake().await.unwrap(),
                    target_address(TARGET).unwrap()
                );
                stream.write_all(b"hello").await.unwrap();
                stream.flush().await.unwrap();
            };
            let client = async {
                let mut stream = upstream
                    .connect_over_stream(Box::new(client_io), TARGET)
                    .await
                    .unwrap();
                let mut greeting = [0; 5];
                stream.read_exact(&mut greeting).await.unwrap();
                assert_eq!(&greeting, b"hello");
            };
            tokio::join!(peer, client);
        })
        .await
        .unwrap();
    }
}

async fn tcp_peer(
    peer: TcpListener,
    method: CipherKind,
    key: &[u8],
    users: Option<Arc<ServerUserManager>>,
) {
    let (stream, _) = peer.accept().await.unwrap();
    let mut stream = ProxyServerStream::from_stream_with_user_manager(
        Context::new_shared(ServerType::Server),
        stream,
        method,
        key,
        users,
    );
    let expected = target_address(TARGET).unwrap();
    assert_eq!(stream.handshake().await.unwrap(), expected);
    let mut ping = [0; 8];
    stream.read_exact(&mut ping).await.unwrap();
    assert_eq!(&ping, b"tcp ping");
    stream.write_all(b"tcp pong").await.unwrap();
    stream.flush().await.unwrap();
}

async fn udp_peer(
    peer: UdpSocket,
    method: CipherKind,
    key: &[u8],
    with_replay: bool,
    identity: Option<(&ServerUserManager, &str)>,
) {
    let context = Context::new(ServerType::Server);
    let expected = target_address(TARGET).unwrap();
    let mut input = [0u8; 8192];
    let (n, client) = peer.recv_from(&mut input).await.unwrap();
    let (len, addr, control) = decrypt_client_payload(
        &context,
        method,
        key,
        &mut input[..n],
        identity.map(|(users, _)| users),
    )
    .unwrap();
    assert_eq!(addr, expected);
    assert_eq!(&input[..len], b"udp ping");
    let mut control = control.unwrap();
    let response_user = control.user.clone();
    assert_eq!(
        response_user.as_deref().map(ServerUser::name),
        identity.map(|(_, name)| name)
    );
    let response_key = response_user.as_deref().map(ServerUser::key).unwrap_or(key);
    control.server_session_id = 42;
    let mut packet = BytesMut::new();
    encrypt_server_payload(
        &context,
        method,
        response_key,
        &expected,
        &control,
        b"udp pong",
        &mut packet,
    );
    peer.send_to(&packet, client).await.unwrap();
    if with_replay {
        peer.send_to(&packet, client).await.unwrap();
        packet.clear();
        control.packet_id += 1;
        encrypt_server_payload(
            &context,
            method,
            response_key,
            &expected,
            &control,
            b"next",
            &mut packet,
        );
        peer.send_to(&packet, client).await.unwrap();
    }
}

#[tokio::test]
async fn native_udp_drops_replayed_authenticated_packets() {
    for name in METHODS {
        timeout(Duration::from_secs(5), async {
            let method = cipher_kind(name).unwrap();
            let key = vec![21; method.key_len()];
            let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let profile = cn_ir::clash::import_clash_yaml(&yaml(
                name,
                peer.local_addr().unwrap().port(),
                &key,
            ))
            .unwrap();
            let upstream = Shadowsocks2022Upstream::from_node(
                profile.find_node("edge").unwrap(),
                &rustls::RootCertStore::empty(),
            )
            .unwrap();
            let flow = upstream.open_udp(TARGET).await.unwrap();
            let client = async {
                flow.send(b"udp ping").await.unwrap();
                assert_eq!(flow.recv().await.unwrap(), b"udp pong");
                assert_eq!(flow.recv().await.unwrap(), b"next");
            };
            tokio::join!(udp_peer(peer, method, &key, true, None), client);
        })
        .await
        .unwrap();
    }
}

async fn bind_tcp_and_udp() -> io::Result<(SocketAddr, TcpListener, UdpSocket)> {
    // Windows can exclude different ephemeral ports for TCP and UDP.
    let mut last_error = None;
    for _ in 0..16 {
        let udp = UdpSocket::bind("127.0.0.1:0").await?;
        let local = udp.local_addr()?;
        match TcpListener::bind(local).await {
            Ok(tcp) => return Ok((local, tcp, udp)),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) =>
            {
                last_error = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_error.expect("at least one bind attempt"))
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_ss2022_tcp_and_udp() {
    for name in METHODS {
        timeout(Duration::from_secs(20), async {
            let method = cipher_kind(name).unwrap();
            let key = vec![21; method.key_len()];
            let (local, tcp, udp) = bind_tcp_and_udp().await.unwrap();
            let config = yaml(name, local.port(), &key);
            let proxy = CliProxy::start(&config, None).await;
            let client = async {
                proxy.check_tcp("echo.test", 53).await;
                proxy.check_udp("echo.test", 53).await;
            };
            tokio::join!(
                tcp_peer(tcp, method, &key, None),
                udp_peer(udp, method, &key, false, None),
                client
            );
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
#[ignore = "requires the built cn binary (desktop CLI workflow)"]
async fn cli_proxy_forwards_ss2022_aes_multi_user() {
    for name in &METHODS[..2] {
        let method = cipher_kind(name).unwrap();
        let server_key = vec![29; method.key_len()];
        let keys = [
            ("first", vec![30; method.key_len()]),
            ("second", vec![31; method.key_len()]),
        ];
        let mut users = ServerUserManager::new();
        for (name, key) in &keys {
            users.add_user(ServerUser::new(*name, key.clone()));
        }
        let users = Arc::new(users);
        for (user, key) in keys {
            timeout(Duration::from_secs(20), async {
                let (local, tcp, udp) = bind_tcp_and_udp().await.unwrap();
                let password =
                    format!("{}:{}", STANDARD.encode(&server_key), STANDARD.encode(&key));
                let profile = yaml_with_password(name, local.port(), &password);
                let proxy = CliProxy::start(&profile, None).await;
                let client = async {
                    proxy.check_tcp("echo.test", 53).await;
                    proxy.check_udp("echo.test", 53).await;
                };
                tokio::join!(
                    tcp_peer(tcp, method, &server_key, Some(Arc::clone(&users))),
                    udp_peer(
                        udp,
                        method,
                        &server_key,
                        false,
                        Some((users.as_ref(), user))
                    ),
                    client,
                );
            })
            .await
            .expect("SS-2022 AES multi-user CLI peer deadline");
        }
    }
}
