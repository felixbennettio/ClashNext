use super::*;
use crate::{
    cli_test_support::CliProxy,
    tun::{encode_udp_reply, IpPacket, QueueDevice},
};
use smoltcp::{
    iface::{Config, Interface, SocketSet},
    socket::tcp,
    time::Instant as StackInstant,
    wire::{HardwareAddress, IpCidr},
};
use std::{net::IpAddr, time::Instant};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    time::interval,
};

const IP_PATH: &str = "/.well-known/masque/ip";

fn profile(port: u16) -> String {
    format!(
        "proxies:
  - name: edge
    type: masque
    server: 127.0.0.1
    port: {port}
    endpoint-url: 'https://{HOST}:{port}{IP_PATH}/{{target}}/{{ipproto}}/'
    connect-ip: true
    auth-token: {TOKEN}
rules: ['MATCH,edge']
"
    )
}

fn octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

async fn send_capsule(stream: &mut ServerStream, kind: u64, body: &[u8]) {
    let mut bytes = Vec::new();
    put_varint(kind, &mut bytes).unwrap();
    put_varint(body.len() as u64, &mut bytes).unwrap();
    stream.send_data(Bytes::from(bytes)).await.unwrap();
    if !body.is_empty() {
        stream
            .send_data(Bytes::copy_from_slice(body))
            .await
            .unwrap();
    }
}

async fn read_data(stream: &mut ServerStream, size: usize) -> Vec<u8> {
    let mut frame = Vec::new();
    while frame.len() < size {
        let mut bytes = stream.recv_data().await.unwrap().unwrap();
        frame.extend_from_slice(&bytes.copy_to_bytes(bytes.remaining()));
    }
    assert_eq!(frame.len(), size);
    frame
}

async fn authorize(stream: &mut ServerStream, local: IpAddr, target: IpAddr, protocol: u8) {
    let address = octets(local);
    let width = address.len();
    let version = if local.is_ipv4() { 4 } else { 6 };
    let prefix = (width * 8) as u8;
    let mut expected = vec![2, (width + 3) as u8, 1, version];
    expected.resize(width + 4, 0);
    expected.push(prefix);
    assert_eq!(read_data(stream, expected.len()).await, expected);
    let mut route = vec![version];
    let target = octets(target);
    route.extend_from_slice(&target);
    route.extend_from_slice(&target);
    route.push(protocol);
    send_capsule(stream, 3, &route).await;
    let mut assignment = vec![1, version];
    assignment.extend_from_slice(&address);
    assignment.push(prefix);
    send_capsule(stream, 1, &assignment).await;
}

#[tokio::test]
async fn connect_ip_checks_ipv6_mtu_source_and_route_withdrawal() {
    timeout(Duration::from_secs(12), async {
        let chain = issue_localhost_chain(HOST, [6; 32], [7; 32]);
        let peer = peer(&chain, false);
        let remote = peer.local_addr().unwrap();
        let port = remote.port();
        let target: SocketAddr = "[2001:db8::53]:53".parse().unwrap();
        let local: IpAddr = "fd00::34".parse().unwrap();
        let (got_reply, responded) = oneshot::channel();
        let server = async {
            let (conn, mut stream) = accept_request(
                &peer,
                false,
                Protocol::CONNECT_IP,
                &format!("{IP_PATH}/2001%3Adb8%3A%3A53/17/"),
                TOKEN,
                200,
            )
            .await;
            authorize(&mut stream, local, target.ip(), 17).await;
            let incoming = read_data(&mut stream, CONNECT_IP_MTU + 4).await;
            assert_eq!(get_varint(&incoming), Some((0, 1)));
            assert_eq!(
                get_varint(&incoming[1..]),
                Some(((CONNECT_IP_MTU + 1) as u64, 2))
            );
            assert_eq!(incoming[3], 0);
            let packet = IpPacket::parse(&incoming[4..]).unwrap();
            assert_eq!(packet.source, local);
            assert_eq!(packet.destination, target.ip());
            assert_eq!(packet.protocol, 17);
            assert_eq!(packet.payload[8..], [0x11; CONNECT_IP_MTU - 48]);
            let source_port = u16::from_be_bytes(packet.payload[..2].try_into().unwrap());
            let client = SocketAddr::new(local, source_port);
            let bad: SocketAddr = "[2001:db8::54]:53".parse().unwrap();
            let wrong_port = SocketAddr::new(local, source_port - 1);
            for (destination, source, payload) in [
                (client, bad, b"spoofed address".as_slice()),
                (wrong_port, target, b"spoofed port".as_slice()),
                (client, target, PONG),
            ] {
                let mut body = vec![0];
                body.extend_from_slice(
                    &encode_udp_reply(destination, source, payload, CONNECT_IP_MTU).unwrap(),
                );
                send_capsule(&mut stream, 0, &body).await;
            }
            responded.await.unwrap();
            send_capsule(&mut stream, 3, &[]).await;
            let _ = conn.closed().await;
        };
        let client = async {
            let config = cn_ir::clash::import_clash_yaml(&profile(port)).unwrap();
            let upstream =
                MasqueUpstream::from_node(config.find_node("edge").unwrap(), &chain.root_store())
                    .unwrap();
            let session = upstream.connect_ip_udp(remote, None, target).await.unwrap();
            assert_eq!(
                session
                    .send(&[0; CONNECT_IP_MTU - 47])
                    .await
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::InvalidInput
            );
            session.send(&[0x11; CONNECT_IP_MTU - 48]).await.unwrap();
            let mut reply = [0; 64];
            let n = session.recv(&mut reply).await.unwrap();
            assert_eq!(&reply[..n], PONG);
            got_reply.send(()).unwrap();
            assert_eq!(
                session.recv(&mut reply).await.unwrap_err().kind(),
                std::io::ErrorKind::BrokenPipe
            );
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires a built cn binary at CLASHNEXT_TEST_CN"]
async fn cli_proxy_forwards_masque_connect_ip_tcp() {
    timeout(Duration::from_secs(20), async {
        let chain = issue_localhost_chain(HOST, [8; 32], [9; 32]);
        let peer = peer(&chain, true);
        let port = peer.local_addr().unwrap().port();
        let target = Ipv4Addr::new(192, 0, 2, 80);
        let local = Ipv4Addr::new(192, 0, 2, 11);
        let (done, mut finished) = oneshot::channel();
        let server = async {
            let (conn, mut stream) = accept_request(
                &peer,
                true,
                Protocol::CONNECT_IP,
                &format!("{IP_PATH}/{target}/6/"),
                TOKEN,
                200,
            )
            .await;
            let flow = stream.id().index();
            authorize(&mut stream, local.into(), target.into(), 6).await;
            let (output, mut packets) = mpsc::channel(16);
            let mut device = QueueDevice {
                mtu: CONNECT_IP_MTU,
                frame: None,
                output,
            };
            let mut iface = Interface::new(
                Config::new(HardwareAddress::Ip),
                &mut device,
                StackInstant::from_millis(0),
            );
            iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(target.into(), 32)).unwrap());
            let buffer = || tcp::SocketBuffer::new(vec![0; 4096]);
            let mut echo = tcp::Socket::new(buffer(), buffer());
            echo.listen(80).unwrap();
            let mut sockets = SocketSet::new(Vec::new());
            let tcp = sockets.add(echo);
            let started = Instant::now();
            let mut tick = interval(Duration::from_millis(10));
            let mut request = Vec::new();
            let mut replied = false;
            loop {
                tokio::select! {
                    biased;
                    completed = &mut finished => { completed.unwrap(); break; }
                    incoming = conn.read_datagram() => {
                        let incoming = incoming.unwrap();
                        let (stream_id, offset) = get_varint(&incoming).unwrap();
                        assert_eq!(stream_id, flow);
                        let packet = udp_payload(&incoming[offset..]).unwrap();
                        let ip = IpPacket::parse(&packet).unwrap();
                        assert_eq!(ip.source, IpAddr::from(local));
                        assert_eq!(ip.destination, IpAddr::from(target));
                        assert_eq!(ip.protocol, 6);
                        device.frame = Some(packet);
                    }
                    _ = tick.tick() => {}
                }
                let now = StackInstant::from_millis(started.elapsed().as_millis() as i64);
                iface.poll(now, &mut device, &mut sockets);
                let echo = sockets.get_mut::<tcp::Socket>(tcp);
                if echo.can_recv() {
                    echo.recv(|bytes| {
                        request.extend_from_slice(bytes);
                        (bytes.len(), ())
                    })
                    .unwrap();
                }
                if request.len() >= 8 && !replied {
                    assert_eq!(request, b"tcp ping");
                    assert_eq!(echo.send_slice(b"tcp pong").unwrap(), 8);
                    replied = true;
                }
                iface.poll(now, &mut device, &mut sockets);
                while let Ok(packet) = packets.try_recv() {
                    let mut frame = Vec::new();
                    put_varint(flow, &mut frame).unwrap();
                    frame.push(0);
                    frame.extend_from_slice(&packet);
                    conn.send_datagram(Bytes::from(frame)).unwrap();
                }
            }
        };
        let client = async {
            let proxy = CliProxy::start(&profile(port), Some(&chain.ca_der)).await;
            let (mut stream, _) = proxy.request(1, &[1, 192, 0, 2, 80, 0, 80]).await;
            stream.write_all(b"tcp ping").await.unwrap();
            let mut reply = [0; 8];
            stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"tcp pong");
            done.send(()).unwrap();
        };
        tokio::join!(server, client);
    })
    .await
    .unwrap();
}
