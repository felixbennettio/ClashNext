use base64::{engine::general_purpose::STANDARD, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use cn_ir::{clash::import_clash_yaml, wireguard::SplitPeerConfig};
use cn_mesh::{Error, Output, Peer};
use std::{
    net::{Ipv4Addr, UdpSocket},
    time::Duration,
};

fn config(port: u16, id: u8, other: u8) -> SplitPeerConfig {
    let key = STANDARD.encode([id; 32]);
    let public = STANDARD.encode(PublicKey::from(&StaticSecret::from([other; 32])).as_bytes());
    let psk = STANDARD.encode([77; 32]);
    let yaml = format!("proxies:\n- name: lab\n  type: wireguard\n  server: 127.0.0.1\n  port: {port}\n  ip: 10.0.0.{id}\n  allowed-ips: [10.0.0.{other}/32]\n  private-key: {key}\n  public-key: {public}\n  pre-shared-key: {psk}\n  persistent-keepalive: 25");
    let p = import_clash_yaml(&yaml).unwrap();
    SplitPeerConfig::try_from(p.find_node("lab").unwrap()).unwrap()
}

fn configured(local: &UdpSocket, remote: &UdpSocket, id: u8, other: u8) -> Peer {
    let cfg = config(remote.local_addr().unwrap().port(), id, other);
    local.connect(cfg.endpoint).unwrap();
    local
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    Peer::from_split_config(&cfg, u32::from(id)).unwrap()
}

fn transmit(socket: &UdpSocket, output: Output<'_>) {
    let Output::Network(bytes) = output else {
        panic!("expected outbound encrypted datagram")
    };
    assert_eq!(socket.send(bytes).unwrap(), bytes.len());
}
fn receive<'a>(socket: &UdpSocket, peer: &'a mut Peer) -> Output<'a> {
    let mut buf = [0; 2048];
    let (len, addr) = socket.recv_from(&mut buf).unwrap();
    peer.receive(addr.ip(), &buf[..len]).unwrap()
}
fn packet(src: u8, dst: u8, data: [u8; 4]) -> [u8; 32] {
    let mut b = [0; 32];
    b[..4].copy_from_slice(&[0x45, 0, 0, 32]);
    b[8..10].copy_from_slice(&[64, 17]);
    b[12..20].copy_from_slice(&[10, 0, 0, src, 10, 0, 0, dst]);
    let sum: u32 = b[..20]
        .chunks_exact(2)
        .map(|w| u32::from(u16::from_be_bytes([w[0], w[1]])))
        .sum();
    b[10..12].copy_from_slice(&(!((sum + (sum >> 16)) as u16)).to_be_bytes());
    b[20..28].copy_from_slice(&[0, 1, 0, 2, 0, 12, 0, 0]);
    b[28..].copy_from_slice(&data);
    b
}

#[tokio::test]
async fn sessions_restart_on_same_ports_without_stale_packets() {
    use cn_mesh::session::Session;
    use tokio::{net::UdpSocket as Socket, time::timeout};
    timeout(Duration::from_secs(10), async {
        let mut a = Socket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut b = Socket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr_a = a.local_addr().unwrap();
        let addr_b = b.local_addr().unwrap();
        for round in 1..=2 {
            let mut alice = Session::start(&config(addr_b.port(), 11, 29), a, 11)
                .await
                .unwrap();
            let mut bob = Session::start(&config(addr_a.port(), 29, 11), b, 29)
                .await
                .unwrap();
            assert!(alice.try_send(&packet(12, 29, *b"deny")).is_err());
            assert!(alice.try_send(&packet(11, 30, *b"deny")).is_err());
            let ping = packet(11, 29, [round; 4]);
            let pong = packet(29, 11, [round + 2; 4]);
            alice.try_send(&ping).unwrap();
            assert_eq!(bob.recv().await.unwrap(), ping);
            bob.try_send(&pong).unwrap();
            assert_eq!(alice.recv().await.unwrap(), pong);
            alice.stop().await.unwrap();
            bob.stop().await.unwrap();
            a = Socket::bind(addr_a).await.unwrap();
            b = Socket::bind(addr_b).await.unwrap();
        }
    })
    .await
    .expect("bounded handshake, exchange and teardown");
}

#[test]
fn imported_peers_exchange_packets_over_udp() {
    let a = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let b = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let mut alice = configured(&a, &b, 11, 29);
    let mut bob = configured(&b, &a, 29, 11);
    let ping = packet(11, 29, *b"ping");
    let pong = packet(29, 11, *b"pong");
    assert_eq!(
        alice.send(&packet(11, 30, *b"deny")),
        Err(Error::AddressDenied)
    );
    transmit(&a, alice.send(&ping).unwrap());
    transmit(&b, receive(&b, &mut bob));
    transmit(&a, receive(&a, &mut alice));
    assert_eq!(receive(&b, &mut bob), Output::Idle);
    transmit(&a, alice.drain().unwrap());
    assert_eq!(receive(&b, &mut bob), Output::Tunnel(&ping));
    transmit(&b, bob.send(&pong).unwrap());
    assert_eq!(receive(&a, &mut alice), Output::Tunnel(&pong));
}
