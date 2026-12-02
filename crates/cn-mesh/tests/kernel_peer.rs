#![cfg(target_os = "linux")]

use cn_ir::{clash::import_clash_yaml, wireguard::SplitPeerConfig};
use cn_mesh::session::Session;
use std::{env, fs, io::Read, net::Ipv4Addr, path::PathBuf, time::Duration};
use tokio::{net::UdpSocket, time::timeout};

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks_exact(2)
        .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[tokio::test]
#[ignore = "requires the isolated Linux CI WireGuard interface"]
async fn linux_kernel_answers_fresh_echo() {
    let dir = PathBuf::from(env::var_os("CN_WG_FIXTURE").expect("fixture directory"));
    let private = fs::read_to_string(dir.join("client.key")).unwrap();
    let public = fs::read_to_string(dir.join("server.pub")).unwrap();
    let yaml = format!("proxies:\n- name: interop\n  type: wireguard\n  server: 127.0.0.1\n  port: 51820\n  ip: 10.90.0.2\n  allowed-ips: [10.90.0.1/32]\n  private-key: '{}'\n  public-key: '{}'", private.trim(), public.trim());
    let profile = import_clash_yaml(&yaml).unwrap();
    let cfg = SplitPeerConfig::try_from(profile.find_node("interop").unwrap()).unwrap();
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let mut session = Session::start(&cfg, socket, 1).await.unwrap();
    let mut request = [0u8; 44];
    request[..4].copy_from_slice(&[0x45, 0, 0, 44]);
    request[8..10].copy_from_slice(&[64, 1]);
    request[12..16].copy_from_slice(&cfg.interface.octets());
    request[16..20].copy_from_slice(&cfg.route.addr().octets());
    request[20] = 8;
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut request[24..])
        .unwrap();
    let ip_sum = checksum(&request[..20]);
    let icmp_sum = checksum(&request[20..]);
    request[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    request[22..24].copy_from_slice(&icmp_sum.to_be_bytes());
    session.try_send(&request).unwrap();
    let reply = timeout(Duration::from_secs(10), session.recv())
        .await
        .expect("no kernel echo reply")
        .expect("session stopped");
    assert_eq!(reply.len(), request.len());
    assert_eq!(reply[0], 0x45);
    assert_eq!(reply[9], 1);
    assert_eq!(&reply[12..16], &request[16..20]);
    assert_eq!(&reply[16..20], &request[12..16]);
    assert_eq!(&reply[20..22], &[0, 0]);
    assert_eq!(checksum(&reply[20..]), 0);
    assert_eq!(&reply[24..], &request[24..]);
    session.stop().await.unwrap();
}
