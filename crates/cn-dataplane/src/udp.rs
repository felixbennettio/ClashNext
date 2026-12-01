//! Single request/reply UDP exchange for a configured IPv4 loopback service.
use crate::packet::{Datagram, PacketError};
use cn_rules::{Decision, Query, RuleTable};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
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
}
