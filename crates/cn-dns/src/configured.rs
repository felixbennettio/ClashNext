use crate::{
    normalize_domain,
    resolver::exchange,
    wire::{self, Action},
    DnsClassifier, DnsRoute, FakeIpAllocator,
};
use cn_ir::model::DnsConfig;
use hickory_proto::op::{Message, MessageType};
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}
fn endpoint(raw: &str) -> io::Result<SocketAddr> {
    let raw = raw.strip_prefix("udp://").unwrap_or(raw);
    let addr = raw
        .parse::<SocketAddr>()
        .or_else(|_| raw.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
        .map_err(|_| invalid("DNS upstream requires a numeric UDP endpoint"))?;
    if addr.port() == 0 || addr.ip().is_unspecified() || addr.ip().is_multicast() {
        return Err(invalid("invalid DNS upstream address"));
    }
    Ok(addr)
}
fn single(raw: &[String]) -> io::Result<SocketAddr> {
    let [s] = raw else {
        return Err(invalid("expected one UDP nameserver per route"));
    };
    endpoint(s)
}

struct Bypass {
    suffix: bool,
    labels: Vec<String>,
}
impl Bypass {
    fn parse(s: &str) -> io::Result<Self> {
        let (suffix, s) = s.strip_prefix("+.").map_or((false, s), |v| (true, v));
        let labels = s
            .trim_end_matches('.')
            .split('.')
            .map(|l| {
                if l == "*" {
                    Ok(l.to_owned())
                } else {
                    normalize_domain(l)
                        .map(|v| v.into_owned())
                        .map_err(|_| invalid("unsupported fake-ip-filter pattern"))
                }
            })
            .collect::<io::Result<Vec<_>>>()?;
        Ok(Self { suffix, labels })
    }
    fn matches(&self, name: &str) -> bool {
        let mut actual = name.trim_end_matches('.').rsplit('.');
        for expected in self.labels.iter().rev() {
            match actual.next() {
                Some(l) if expected == "*" || l.eq_ignore_ascii_case(expected) => (),
                _ => return false,
            }
        }
        self.suffix || actual.next().is_none()
    }
}

pub struct ConfiguredDns {
    listen: SocketAddr,
    magic: Option<SocketAddr>,
    domestic: SocketAddr,
    upstream: SocketAddr,
    classifier: DnsClassifier,
    pool: FakeIpAllocator,
    filters: Vec<Bypass>,
    fake: bool,
    ipv6: bool,
}
impl ConfiguredDns {
    pub fn from_config(c: &DnsConfig) -> io::Result<Self> {
        if !c.enable {
            return Err(invalid("profile DNS is disabled"));
        }
        if !c.hosts.is_empty() {
            return Err(invalid("static hosts are not supported by this listener"));
        }
        let listen: SocketAddr = c
            .listen
            .parse()
            .map_err(|_| invalid("invalid DNS listen address"))?;
        if !listen.ip().is_loopback() {
            return Err(invalid("DNS listener must be loopback"));
        }
        let upstream = single(&c.proxy_nameservers)?;
        let domestic = single(&c.direct_nameservers)?;
        let magic = c.magic_nameserver.as_deref().map(endpoint).transpose()?;
        if [Some(upstream), Some(domestic), magic].contains(&Some(listen)) {
            return Err(invalid("DNS upstream points to listener"));
        }
        let classifier = DnsClassifier::new(&c.tailscale_magic_domain, &c.domestic_suffixes)
            .map_err(|_| invalid("invalid DNS suffix"))?;
        let pool = FakeIpAllocator::new(
            c.fake_ip_range_v4
                .parse()
                .map_err(|_| invalid("invalid IPv4 Fake-IP pool"))?,
            c.fake_ip_range_v6
                .parse()
                .map_err(|_| invalid("invalid IPv6 Fake-IP pool"))?,
            4096,
        )
        .map_err(|_| invalid("invalid Fake-IP capacity"))?;
        let filters = c
            .fake_ip_filter
            .iter()
            .map(|p| Bypass::parse(p))
            .collect::<io::Result<_>>()?;
        Ok(Self {
            listen,
            magic,
            domestic,
            upstream,
            classifier,
            pool,
            filters,
            fake: c.fake_ip_enabled,
            ipv6: c.ipv6,
        })
    }
    pub async fn resolve(&mut self, q: &[u8]) -> io::Result<Vec<u8>> {
        let (prep, request) = self.prepare(q)?;
        prep.finish(q, &request).await
    }
    fn prepare(&mut self, q: &[u8]) -> io::Result<(Prepared, Message)> {
        let request = wire::parse_request(q).map_err(|_| invalid("invalid DNS request"))?;
        let action = wire::handle_policy(q, &request, &self.classifier, &mut self.pool, self.ipv6, |name| {
            self.fake && !self.filters.iter().any(|f| f.matches(name))
        })
        .map_err(|_| invalid("invalid DNS request"))?;
        match action {
            Action::Reply(r) => Ok((Prepared::Reply(r), request)),
            Action::Forward(route, _) => {
                let endpoint = match route {
                    DnsRoute::Upstream => self.upstream,
                    DnsRoute::Domestic => self.domestic,
                    DnsRoute::MagicDns => self
                        .magic
                        .ok_or_else(|| invalid("no MagicDNS resolver configured"))?,
                };
                Ok((Prepared::Forward(endpoint), request))
            }
        }
    }
    pub async fn bind(&self) -> io::Result<UdpSocket> {
        let s = UdpSocket::bind(self.listen).await?;
        if [Some(self.upstream), Some(self.domestic), self.magic].contains(&Some(s.local_addr()?)) {
            return Err(invalid("DNS upstream points to listener"));
        }
        Ok(s)
    }
    pub async fn bind_pair(&self) -> io::Result<(UdpSocket, TcpListener)> {
        let udp = self.bind().await?;
        let tcp = TcpListener::bind(udp.local_addr()?).await?;
        Ok((udp, tcp))
    }

    pub async fn serve(self, udp: UdpSocket, tcp: TcpListener) -> io::Result<()> {
        use std::sync::{Arc, Mutex};
        if !udp.local_addr()?.ip().is_loopback() || udp.local_addr()? != tcp.local_addr()? {
            return Err(invalid("expected matching loopback DNS listeners"));
        }
        let state = Arc::new(Mutex::new(self));
        let udp = Arc::new(udp);
        let mut jobs = JoinSet::new();
        let mut buf = vec![0; 65535];
        loop {
            tokio::select! {
                Some(_) = jobs.join_next(), if !jobs.is_empty() => {},
                packet = udp.recv_from(&mut buf), if jobs.len()<64 => {
                    let (n,client)=packet?;
                    if !client.ip().is_loopback(){continue;}
                    let query=&buf[..n];
                    let prep=state.lock().unwrap().prepare(query);
                    if let Ok((prep,request))=prep {
                        let socket=udp.clone(); let query=query.to_vec();
                        jobs.spawn(async move {
                            let reply=prep.finish(&query, &request).await?;
                            socket.send_to(&udp_reply(&request,reply)?,client).await?;
                            Ok::<_,io::Error>(())
                        });
                    }
                },
                connection = tcp.accept(), if jobs.len()<64 => {
                    let (mut stream,client)=connection?;
                    if !client.ip().is_loopback(){continue;}
                    let state=state.clone();
                    jobs.spawn(async move {
                        timeout(Duration::from_secs(5), async {
                            let n=stream.read_u16().await? as usize;
                            if !(12..=65507).contains(&n){return Err(invalid("invalid DNS frame length"));}
                            let mut query=vec![0;n]; stream.read_exact(&mut query).await?;
                            let (prep, request)=state.lock().unwrap().prepare(&query)?;
                            let reply=prep.finish(&query, &request).await?;
                            write_frame(&mut stream,&reply).await
                        }).await.map_err(|_|io::ErrorKind::TimedOut)?
                    });
                },
            }
        }
    }
}

enum Prepared {
    Reply(Vec<u8>),
    Forward(SocketAddr),
}
impl Prepared {
    async fn finish(self, query: &[u8], request: &Message) -> io::Result<Vec<u8>> {
        match self {
            Self::Reply(r) => Ok(r),
            Self::Forward(endpoint) => timeout(Duration::from_secs(2), exchange(endpoint, query, request))
                .await
                .map_err(|_| io::ErrorKind::TimedOut)?,
        }
    }
}
async fn write_frame(stream: &mut TcpStream, bytes: &[u8]) -> io::Result<()> {
    stream
        .write_u16(u16::try_from(bytes.len()).map_err(|_| invalid("oversized DNS response"))?)
        .await?;
    stream.write_all(bytes).await
}
fn udp_reply(request: &Message, reply: Vec<u8>) -> io::Result<Vec<u8>> {
    let limit = request
        .extensions()
        .as_ref()
        .map_or(512, |e| usize::from(e.max_payload()).clamp(512, 65507));
    if reply.len() <= limit {
        return Ok(reply);
    }
    let mut tc = Message::new();
    tc.set_id(request.id())
        .set_message_type(MessageType::Response)
        .set_truncated(true)
        .set_recursion_desired(request.recursion_desired())
        .set_recursion_available(true)
        .add_query(request.queries()[0].clone());
    tc.to_vec()
        .map_err(|_| invalid("cannot encode truncated answer"))
}
