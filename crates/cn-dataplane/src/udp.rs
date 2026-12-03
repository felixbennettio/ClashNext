//! Single request/reply UDP exchange for loopback services and userspace L3 IPv4+UDP packet routing.
use crate::{
    packet::{Datagram, PacketError},
    runtime::ProxyRuntime,
    Host, Reply, Request,
};
use cn_rules::{Decision, Query, RuleTable};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

#[derive(Debug)]
pub enum ExchangeError {
    Packet(PacketError),
    Denied,
    Timeout,
    Io(io::Error),
}

pub async fn exchange_loopback(
    frame: &[u8],
    service: SocketAddrV4,
    rules: &RuleTable,
    mtu: u16,
    deadline: Duration,
) -> Result<Vec<u8>, ExchangeError> {
    let d = Datagram::parse(frame).map_err(ExchangeError::Packet)?;
    if frame.len() > usize::from(mtu) {
        return Err(ExchangeError::Packet(PacketError::TooLarge));
    }
    if !service.ip().is_loopback() || service.port() == 0 || d.destination != service {
        return Err(ExchangeError::Denied);
    }
    let decision = rules.evaluate(&Query {
        destination: Some((*service.ip()).into()),
        dst_port: Some(service.port()),
        src_port: Some(d.source.port()),
        network: Some("udp"),
        ..Default::default()
    });
    if !matches!(
        decision,
        Decision::Matched {
            target: "DIRECT",
            ..
        }
    ) {
        return Err(ExchangeError::Denied);
    }
    timeout(deadline, async {
        let sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(ExchangeError::Io)?;
        sock.connect(service).await.map_err(ExchangeError::Io)?;
        sock.send(d.payload).await.map_err(ExchangeError::Io)?;
        // An extra byte distinguishes an oversized/truncated response from an exact fit.
        let mut data = vec![0; usize::from(mtu) - 28 + 1];
        let len = sock.recv(&mut data).await.map_err(ExchangeError::Io)?;
        d.reply(&data[..len], usize::from(mtu))
            .map_err(ExchangeError::Packet)
    })
    .await
    .map_err(|_| ExchangeError::Timeout)?
}

pub async fn exchange_runtime(
    frame: &[u8],
    runtime: &ProxyRuntime,
    mtu: u16,
    deadline: Duration,
) -> Result<Vec<u8>, ExchangeError> {
    let d = Datagram::parse(frame).map_err(ExchangeError::Packet)?;
    if frame.len() > usize::from(mtu) {
        return Err(ExchangeError::Packet(PacketError::TooLarge));
    }
    if d.destination.port() == 0 {
        return Err(ExchangeError::Denied);
    }
    let req = Request {
        host: Host::Ip(IpAddr::V4(*d.destination.ip())),
        port: d.destination.port(),
    };
    let reply_payload = timeout(
        deadline,
        runtime.exchange_udp_datagram(req, d.source.port(), d.payload, deadline),
    )
    .await
    .map_err(|_| ExchangeError::Timeout)?
    .map_err(|reply| match reply {
        Reply::NotAllowed | Reply::CommandNotSupported => ExchangeError::Denied,
        _ => ExchangeError::Io(io::Error::other("UDP upstream exchange failed")),
    })?;
    d.reply(&reply_payload, usize::from(mtu))
        .map_err(ExchangeError::Packet)
}
#[cfg(test)]
mod tests {
    use super::*;
    use cn_ir::clash::import_clash_yaml;
    const WAIT: Duration = Duration::from_secs(3);
    fn table(target: &str) -> RuleTable {
        RuleTable::compile(
            &import_clash_yaml(&format!("rules: ['NETWORK,udp,{target}']"))
                .unwrap()
                .rules,
        )
        .unwrap()
    }
    fn request(service: SocketAddrV4) -> Vec<u8> {
        Datagram {
            source: service,
            destination: "192.0.2.10:55000".parse().unwrap(),
            payload: &[],
        }
        .reply(b"ping", 1500)
        .unwrap()
    }
    async fn listener() -> (UdpSocket, SocketAddrV4) {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, socket.local_addr().unwrap().port());
        (socket, address)
    }
    #[tokio::test]
    async fn forwards_one_datagram_and_reconstructs_reply() {
        let (sock, service) = listener().await;
        let echo = tokio::spawn(async move {
            let mut buf = [0; 16];
            let (n, addr) = sock.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            sock.send_to(b"pong!", addr).await.unwrap();
        });
        let bytes = exchange_loopback(&request(service), service, &table("DIRECT"), 1500, WAIT)
            .await
            .unwrap();
        let reply = Datagram::parse(&bytes).unwrap();
        assert_eq!(reply.source, service);
        assert_eq!(reply.destination, "192.0.2.10:55000".parse().unwrap());
        assert_eq!(reply.payload, b"pong!");
        echo.await.unwrap();
    }
    #[tokio::test]
    async fn denied_route_does_not_send() {
        let (socket, service) = listener().await;
        assert!(matches!(
            exchange_loopback(&request(service), service, &table("REJECT"), 1500, WAIT).await,
            Err(ExchangeError::Denied)
        ));
        assert_eq!(
            socket.try_recv(&mut [0; 1]).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }
    #[tokio::test]
    async fn refuses_truncated_reply() {
        let (sock, service) = listener().await;
        let response = tokio::spawn(async move {
            let (_, addr) = sock.recv_from(&mut [0; 8]).await.unwrap();
            sock.send_to(&[42; 100], addr).await.unwrap();
        });
        assert!(matches!(
            exchange_loopback(&request(service), service, &table("DIRECT"), 32, WAIT).await,
            Err(ExchangeError::Packet(PacketError::TooLarge))
        ));
        response.await.unwrap();
    }
    #[tokio::test]
    async fn routes_fake_ip_l3_datagram_over_shadowsocks_udp_and_reconstructs_reply() {
        use crate::protocols::{accept_shadowsocks_udp_echo_once, ShadowsocksCipher};
        use cn_dns::{
            configured::SharedDns,
            wire::{encode_query, RecordType, ResponseMessage},
        };

        let (ss_sock, ss_addr) = listener().await;
        let ss_task = tokio::spawn(async move {
            accept_shadowsocks_udp_echo_once(
                &ss_sock,
                ShadowsocksCipher::ChaCha20IetfPoly1305,
                "udp-ss-secret",
                b"SSUDP:",
            )
            .await
            .unwrap()
        });

        let yaml = format!(
            "\
dns:
  enable: true
  listen: '127.0.0.1:0'
  enhanced-mode: fake-ip
  nameserver: ['127.0.0.1:5353']
  direct-nameserver: ['127.0.0.1:5353']
proxies:
  - name: ss-udp
    type: ss
    server: 127.0.0.1
    port: {}
    cipher: chacha20-ietf-poly1305
    password: udp-ss-secret
    udp: true
rules:
  - DOMAIN,udp.fakeip.test,ss-udp
  - MATCH,REJECT
",
            ss_addr.port()
        );
        let profile = import_clash_yaml(&yaml).unwrap();
        let dns = SharedDns::from_config(&profile.dns).unwrap();
        // Synthesize a Fake-IPv4 mapping for `udp.fakeip.test` via DNS wire query.
        let q = encode_query(0x1234, "udp.fakeip.test", RecordType::A).unwrap();
        let dns_resp_bytes = dns.handle_wire_query(&q).await.unwrap();
        let parsed_dns = ResponseMessage::parse(&dns_resp_bytes).unwrap();
        let fake_ip = parsed_dns.ipv4_answers()[0];

        let runtime = ProxyRuntime::from_profile_with_dns(&profile, dns).unwrap();
        let fake_dst = SocketAddrV4::new(fake_ip, 9053);
        let tun_src: SocketAddrV4 = "10.0.0.2:54000".parse().unwrap();
        // Construct outbound L3 IPv4+UDP frame from `tun_src` -> `fake_dst`.
        let l3_req = Datagram {
            source: fake_dst,
            destination: tun_src,
            payload: &[],
        }
        .reply(b"hello-l3", 1500)
        .unwrap();

        let l3_reply_bytes = exchange_runtime(&l3_req, &runtime, 1500, WAIT)
            .await
            .unwrap();
        let l3_reply = Datagram::parse(&l3_reply_bytes).unwrap();
        assert_eq!(l3_reply.source, fake_dst);
        assert_eq!(l3_reply.destination, tun_src);
        assert_eq!(l3_reply.payload, b"SSUDP:hello-l3");
        assert_eq!(ss_task.await.unwrap(), ("udp.fakeip.test".to_string(), 9053));
    }
}
