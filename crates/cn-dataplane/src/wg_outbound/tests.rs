use super::*;
use crate::{
    runtime::ProxyRuntime,
    tun::{encode_udp_reply, QueueError, UserspaceTunEngine},
    Limits, MixedServer,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use cn_ir::clash::import_clash_yaml;
use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    runtime::Handle,
    time::sleep,
};

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 2);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 77, 0, 1);
const PORT: u16 = 8000;
const WAIT: Duration = Duration::from_secs(6);
const MTU: u16 = 1420;

pub(crate) async fn mock_peer(socket: UdpSocket, mut peer: Peer) {
    let (output, mut packets) = mpsc::channel(32);
    let mut device = QueueDevice {
        mtu: usize::from(MTU),
        frame: None,
        output,
    };
    let mut iface = Interface::new(
        Config::new(HardwareAddress::Ip),
        &mut device,
        StackInstant::from_millis(0),
    );
    iface.update_ip_addrs(|addrs| addrs.push(IpCidr::new(SERVER.into(), 32)).unwrap());
    let mut sockets = SocketSet::new(Vec::new());
    let buffer = || tcp::SocketBuffer::new(vec![0; 4096]);
    let mut echo = tcp::Socket::new(buffer(), buffer());
    echo.listen(PORT).unwrap();
    let tcp = sockets.add(echo);
    let buffer = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 4096]);
    let mut echo = udp::Socket::new(buffer(), buffer());
    echo.bind(PORT).unwrap();
    let udp = sockets.add(echo);
    let start = Instant::now();
    let mut tick = interval(Duration::from_millis(10));
    let mut bytes = vec![0; 65508];
    let mut remote = None;
    let mut tcp_payload = Vec::new();
    loop {
        tokio::select! {
            datagram = socket.recv_from(&mut bytes) => {
                let (len, from) = datagram.unwrap();
                if remote.is_some_and(|addr| addr != from) { continue; }
                let received = OwnedOutput::from_peer(peer.receive(from.ip(), &bytes[..len]));
                match received {
                    OwnedOutput::Network(packet) => {
                        remote = Some(from);
                        socket.send_to(&packet, from).await.unwrap();
                    }
                    OwnedOutput::Tunnel(packet) => device.frame = Some(packet),
                    OwnedOutput::Idle => (),
                }
            }
            _ = tick.tick() => (),
        }
        let now = StackInstant::from_millis(start.elapsed().as_millis() as i64);
        iface.poll(now, &mut device, &mut sockets);
        let tcp = sockets.get_mut::<tcp::Socket>(tcp);
        if tcp.can_recv() {
            tcp.recv(|data| {
                tcp_payload.extend_from_slice(data);
                (data.len(), ())
            })
            .unwrap();
        }
        if tcp_payload == b"live TCP probe" && tcp.can_send() {
            assert_eq!(tcp.send_slice(&tcp_payload).unwrap(), tcp_payload.len());
            tcp_payload.clear();
        }
        if tcp.state() == tcp::State::CloseWait && tcp.can_send() {
            assert_eq!(tcp_payload, b"through TCP");
            assert_eq!(tcp.send_slice(&tcp_payload).unwrap(), tcp_payload.len());
            tcp.close();
        }
        let udp = sockets.get_mut::<udp::Socket>(udp);
        if let Ok((payload, remote)) = udp.recv() {
            let payload = payload.to_vec();
            udp.send_slice(&payload, remote).unwrap();
        }
        iface.poll(now, &mut device, &mut sockets);
        if let Some(remote) = remote {
            while let Ok(packet) = packets.try_recv() {
                if let Output::Network(packet) = peer.send(&packet).unwrap() {
                    socket.send_to(packet, remote).await.unwrap();
                }
            }
        }
    }
}

#[tokio::test]
async fn amnezia_outbound_routes_tcp_and_udp_from_one_runtime() {
    timeout(WAIT, async {
        let local: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let endpoint = UdpSocket::bind(local).await.unwrap();
        let endpoint_port = endpoint.local_addr().unwrap().port();
        let loopback = UdpSocket::bind(local).await.unwrap();
        let loopback_address = loopback.local_addr().unwrap();
        let client_key = StaticSecret::from([27; 32]);
        let server_key = StaticSecret::from([42; 32]);
        let client_pub = PublicKey::from(&client_key);
        let server_pub = PublicKey::from(&server_key);
        let direct_task = tokio::spawn(async move {
            let mut data = [0; 64];
            let (len, source) = loopback.recv_from(&mut data).await.unwrap();
            assert_eq!(&data[..len], b"through DIRECT");
            loopback.send_to(b"DIRECT reply", source).await.unwrap();
        });
        let profile = import_clash_yaml(&format!(
            "proxies:
  - name: mesh
    type: wireguard
    server: 127.0.0.1
    port: {endpoint_port}
    private-key: {}
    public-key: {}
    ip: {CLIENT}/32
    allowed-ips: ['{SERVER}/32']
    udp: true
    amnezia-wg-option: {{jc: 3, jmin: 73, jmax: 90, s1: 20, s2: 26, h1: 123456789, h2: 234567890, h3: 345678901, h4: 456789012}}
rules: ['IP-CIDR,{SERVER}/32,mesh,no-resolve','IP-CIDR,127.0.0.1/32,DIRECT,no-resolve','MATCH,REJECT']
",
            STANDARD.encode(client_key.to_bytes()), STANDARD.encode(server_pub.as_bytes()),
        )).unwrap();
        let node = profile.find_node("mesh").expect("Mesh test node");
        let mut server_settings = OutboundPeerConfig::try_from(node).unwrap();
        *server_settings.private_key = server_key.to_bytes();
        server_settings.public_key = *client_pub.as_bytes();
        server_settings.ipv4 = SERVER;
        server_settings.allowed_ips = vec![format!("{CLIENT}/32").parse().unwrap()];
        let server = Peer::from_outbound_config(&server_settings, 2).unwrap();
        let peer_task = tokio::spawn(mock_peer(endpoint, server));
        let runtime = ProxyRuntime::from_profile(&profile).unwrap();
        let ingress = MixedServer::bind_runtime(local, Arc::clone(&runtime), Limits::default()).await.unwrap();
        let ingress_addr = ingress.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let ingress_task = tokio::spawn(ingress.serve(async move { let _ = stopped.await; }));
        let mut tcp = TcpStream::connect(ingress_addr).await.unwrap();
        tcp.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        tcp.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut connect = vec![5, 1, 0, 1];
        connect.extend_from_slice(&SERVER.octets());
        connect.extend_from_slice(&PORT.to_be_bytes());
        tcp.write_all(&connect).await.unwrap();
        let mut accepted = [0; 10];
        tcp.read_exact(&mut accepted).await.unwrap();
        assert_eq!(accepted[1], 0);
        tcp.write_all(b"through TCP").await.unwrap();
        tcp.shutdown().await.unwrap();
        let mut reply = Vec::new();
        tcp.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"through TCP");
        let tun = UserspaceTunEngine::start(runtime, 1500, &Handle::current()).unwrap();
        let source: SocketAddr = "192.0.2.2:52001".parse().unwrap();
        for (destination, payload, expected) in [
            (SocketAddr::from((SERVER, PORT)), &b"through mesh UDP"[..], &b"through mesh UDP"[..]),
            (loopback_address, &b"through DIRECT"[..], &b"DIRECT reply"[..]),
        ] {
            let frame = encode_udp_reply(destination, source, payload, 1500).unwrap();
            tun.send_packet(&frame).unwrap();
            let mut received = [0; 1500];
            let len = loop {
                match tun.recv_packet(&mut received) {
                    Ok(len) => break len,
                    Err(QueueError::Again) => sleep(Duration::from_millis(2)).await,
                    Err(error) => panic!("receive: {error:?}"),
                }
            };
            let reply = crate::packet::Datagram::parse(&received[..len]).unwrap();
            assert_eq!(SocketAddr::V4(reply.source), destination);
            assert_eq!(SocketAddr::V4(reply.destination), source);
            assert_eq!(reply.payload, expected);
        }
        stop.send(()).unwrap();
        ingress_task.await.unwrap().unwrap();
        direct_task.await.unwrap();
        peer_task.abort();
    }).await.expect("WireGuard routing timed out");
}
