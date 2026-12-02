use crate::{
    normalize_domain,
    resolver::exchange,
    wire::{self, Action},
    DnsClassifier, DnsRoute, FakeIpAllocator,
};
use cn_ir::model::DnsConfig;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{net::UdpSocket, time::timeout};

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
        let action = wire::handle_policy(q, &self.classifier, &mut self.pool, self.ipv6, |name| {
            self.fake && !self.filters.iter().any(|f| f.matches(name))
        })
        .map_err(|_| invalid("invalid DNS request"))?;
        match action {
            Action::Reply(r) => Ok(r),
            Action::Forward(route, bytes) => {
                let endpoint = match route {
                    DnsRoute::Upstream => self.upstream,
                    DnsRoute::Domestic => self.domestic,
                    DnsRoute::MagicDns => self
                        .magic
                        .ok_or_else(|| invalid("no MagicDNS resolver configured"))?,
                };
                timeout(Duration::from_secs(2), exchange(endpoint, bytes))
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)?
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
    pub async fn serve(mut self, socket: UdpSocket) -> io::Result<()> {
        if !socket.local_addr()?.ip().is_loopback() {
            return Err(invalid("DNS listener must be loopback"));
        }
        let mut buf = vec![0; 65535];
        loop {
            let (n, addr) = socket.recv_from(&mut buf).await?;
            if !addr.ip().is_loopback() {
                continue;
            }
            if let Ok(reply) = self.resolve(&buf[..n]).await {
                socket.send_to(&reply, addr).await?;
            }
        }
    }
}
