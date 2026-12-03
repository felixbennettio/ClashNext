use crate::{
    wire::{self, Action},
    DnsClassifier, DnsRoute, FakeIpAllocator,
};
use hickory_proto::{
    op::{Header, Message, MessageType, Query},
    serialize::binary::{BinDecodable, BinDecoder},
};
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

#[derive(Clone, Copy)]
pub struct UdpResolvers {
    pub magic_dns: SocketAddr,
    pub domestic: SocketAddr,
    pub upstream: SocketAddr,
}

impl UdpResolvers {
    pub async fn resolve(
        &self,
        query: &[u8],
        classifier: &DnsClassifier,
        pool: &mut FakeIpAllocator,
        synthesize: bool,
        deadline: Duration,
    ) -> io::Result<Vec<u8>> {
        let request = wire::parse_request(query).map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS question"))?;
        match wire::handle_policy(query, &request, classifier, pool, true, |_| synthesize)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS question"))?
        {
            Action::Reply(bytes) => Ok(bytes),
            Action::Forward(route, bytes) => {
                let endpoint = match route {
                    DnsRoute::MagicDns => self.magic_dns,
                    DnsRoute::Domestic => self.domestic,
                    DnsRoute::Upstream => self.upstream,
                };
                timeout(deadline, exchange(endpoint, bytes, &request))
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "DNS resolver timed out")
                    })?
            }
        }
    }
}

pub(crate) async fn exchange(endpoint: SocketAddr, wire: &[u8], request: &Message) -> io::Result<Vec<u8>> {
    let local = match endpoint {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    };
    let socket = UdpSocket::bind(local).await?;
    socket.connect(endpoint).await?;
    socket.send(wire).await?;
    let mut buf = vec![0; 65535];
    loop {
        let n = socket.recv(&mut buf).await?;
        let data = &buf[..n];
        if n < 12 || data[..2] != wire[..2] || data[2] & 0x80 == 0 || data[4..6] != [0, 1] {
            continue;
        }
        // A genuinely truncated datagram need not have a decodable answer section.
        if data[2] & 2 != 0 {
            let mut decoder = BinDecoder::new(data);
            if let Ok(header) = Header::read(&mut decoder) {
                if header.op_code() == request.op_code()
                    && Query::read(&mut decoder).ok().as_ref() == request.queries().first()
                {
                    return exchange_tcp(endpoint, wire, request).await;
                }
            }
        } else if matches_reply(data, request) {
            buf.truncate(n);
            return Ok(buf);
        }
    }
}

fn matches_reply(bytes: &[u8], request: &Message) -> bool {
    let mut decoder = BinDecoder::new(bytes);
    Message::read(&mut decoder).is_ok_and(|r| {
        decoder.index() == bytes.len()
            && !r.truncated()
            && r.id() == request.id()
            && r.message_type() == MessageType::Response
            && r.op_code() == request.op_code()
            && r.queries() == request.queries()
    })
}

async fn exchange_tcp(
    endpoint: SocketAddr,
    query: &[u8],
    request: &Message,
) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect(endpoint).await?;
    stream.write_u16(query.len() as u16).await?;
    stream.write_all(query).await?;
    let mut reply = vec![0; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut reply).await?;
    if !matches_reply(&reply, request) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid TCP DNS response",
        ));
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn query(label: &[u8], suffix: &[u8]) -> Vec<u8> {
        let mut b = vec![0xa5, 0x31, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, label.len() as u8];
        b.extend(label);
        b.push(suffix.len() as u8);
        b.extend(suffix);
        b.extend([0, 0, 1, 0, 1]);
        b
    }
    async fn socket() -> UdpSocket {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap()
    }
    fn pool() -> FakeIpAllocator {
        FakeIpAllocator::new(
            "198.18.0.0/24".parse().unwrap(),
            "fc00::/120".parse().unwrap(),
            4,
        )
        .unwrap()
    }
    #[tokio::test]
    async fn each_route_contacts_only_its_resolver_and_matches_the_question() {
        let sockets = [socket().await, socket().await, socket().await];
        let routes = UdpResolvers {
            magic_dns: sockets[0].local_addr().unwrap(),
            domestic: sockets[1].local_addr().unwrap(),
            upstream: sockets[2].local_addr().unwrap(),
        };
        let classifier = DnsClassifier::new("mesh", ["lan"]).unwrap();
        let mut mappings = pool();
        for (i, suffix) in [b"mesh".as_slice(), b"lan", b"example"]
            .into_iter()
            .enumerate()
        {
            let q = query(b"host", suffix);
            let mut expected = q.clone();
            expected[2] = 0x81;
            expected[3] = 0x83;
            let serve = async {
                let mut buf = [0; 512];
                let (n, addr) = sockets[i].recv_from(&mut buf).await.unwrap();
                assert_eq!(&buf[..n], q.as_slice());
                for offset in [0, 13, 2] {
                    let mut wrong = expected.clone();
                    wrong[offset] ^= if offset == 2 { 128 } else { 1 };
                    sockets[i].send_to(&wrong, addr).await.unwrap();
                }
                sockets[i].send_to(&expected, addr).await.unwrap();
            };
            let (r, _) = timeout(Duration::from_secs(3), async {
                tokio::join!(
                    routes.resolve(
                        &q,
                        &classifier,
                        &mut mappings,
                        false,
                        Duration::from_secs(2)
                    ),
                    serve
                )
            })
            .await
            .unwrap();
            assert_eq!(r.unwrap(), expected);
            for s in &sockets {
                assert_eq!(
                    s.try_recv(&mut [0; 16]).unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    }
    #[tokio::test]
    async fn private_timeout_is_not_retried_on_another_route() {
        let private = socket().await;
        let other = socket().await;
        let public = socket().await;
        let routes = UdpResolvers {
            magic_dns: private.local_addr().unwrap(),
            domestic: other.local_addr().unwrap(),
            upstream: public.local_addr().unwrap(),
        };
        let q = query(b"host", b"mesh");
        let mut mappings = pool();
        let classifier = DnsClassifier::new("mesh", ["lan"]).unwrap();
        let err = routes
            .resolve(
                &q,
                &classifier,
                &mut mappings,
                true,
                Duration::from_millis(100),
            )
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        let mut bytes = [0; 256];
        let n = timeout(Duration::from_secs(1), private.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&bytes[..n], q.as_slice());
        for s in [other, public] {
            assert_eq!(
                s.try_recv(&mut bytes).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }
}
