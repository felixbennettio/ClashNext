use crate::{
    normalize_domain,
    resolver::{
        exchange_endpoint, query_first_ip, tls_connector_from_roots, webpki_root_store,
        UpstreamEndpoint,
    },
    wire::{self, Action},
    DnsClassifier, DnsRoute, FakeIpAllocator, InvalidDomain, IpFamily,
};
use cn_ir::model::DnsConfig;
use hickory_proto::{
    op::{Message, MessageType, ResponseCode},
    rr::{
        rdata::{A, AAAA},
        DNSClass, RData, Record, RecordType,
    },
};
use parking_lot::Mutex;
use rustls::RootCertStore;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsConnector;

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, reason)
}

fn single(raw: &[String], tls: &TlsConnector) -> io::Result<UpstreamEndpoint> {
    let [s] = raw else {
        return Err(invalid("expected one DNS nameserver per route"));
    };
    UpstreamEndpoint::parse(s, tls)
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
    magic: Option<UpstreamEndpoint>,
    domestic: UpstreamEndpoint,
    upstream: UpstreamEndpoint,
    classifier: DnsClassifier,
    pool: FakeIpAllocator,
    filters: Vec<Bypass>,
    fake: bool,
    ipv6: bool,
}

impl ConfiguredDns {
    pub fn from_config(c: &DnsConfig) -> io::Result<Self> {
        Self::from_config_with_roots(c, webpki_root_store())
    }

    pub fn from_config_with_roots(c: &DnsConfig, roots: RootCertStore) -> io::Result<Self> {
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
        let tls_connector = tls_connector_from_roots(roots)?;
        let upstream = single(&c.proxy_nameservers, &tls_connector)?;
        let domestic = single(&c.direct_nameservers, &tls_connector)?;
        let magic = c
            .magic_nameserver
            .as_deref()
            .map(|raw| UpstreamEndpoint::parse(raw, &tls_connector))
            .transpose()?;
        if [
            Some(upstream.socket_addr()),
            Some(domestic.socket_addr()),
            magic.as_ref().map(UpstreamEndpoint::socket_addr),
        ]
        .contains(&Some(listen))
        {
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

    pub fn into_shared(self) -> SharedDns {
        SharedDns(Arc::new(SharedDnsInner {
            listen: self.listen,
            magic: self.magic,
            domestic: self.domestic,
            upstream: self.upstream,
            classifier: self.classifier,
            pool: Mutex::new(self.pool),
            filters: self.filters,
            fake: self.fake,
            ipv6: self.ipv6,
            next_query_id: AtomicU16::new(1),
            magic_lookup: Mutex::new(None),
        }))
    }

    pub async fn resolve(&mut self, q: &[u8]) -> io::Result<Vec<u8>> {
        let (prep, request) = self.prepare(q)?;
        prep.finish(q, &request).await
    }

    fn prepare(&mut self, q: &[u8]) -> io::Result<(Prepared, Message)> {
        let request = wire::parse_request(q).map_err(|_| invalid("invalid DNS request"))?;
        let filters = &self.filters;
        let fake = self.fake;
        let action = wire::handle_policy(
            q,
            &request,
            &self.classifier,
            &mut self.pool,
            self.ipv6,
            |name| fake && !filters.iter().any(|f| f.matches(name)),
        )
        .map_err(|_| invalid("invalid DNS request"))?;
        match action {
            Action::Reply(r) => Ok((Prepared::Reply(r), request)),
            Action::Forward(route, _) => {
                let endpoint = match route {
                    DnsRoute::Upstream => self.upstream.clone(),
                    DnsRoute::Domestic => self.domestic.clone(),
                    DnsRoute::MagicDns => self
                        .magic
                        .clone()
                        .ok_or_else(|| invalid("no MagicDNS resolver configured"))?,
                };
                Ok((Prepared::Forward(endpoint), request))
            }
        }
    }

    pub async fn bind(&self) -> io::Result<UdpSocket> {
        bind_checked(
            self.listen,
            &self.upstream,
            &self.domestic,
            self.magic.as_ref(),
        )
        .await
    }

    pub async fn bind_pair(&self) -> io::Result<(UdpSocket, TcpListener)> {
        bind_pair_checked(
            self.listen,
            &self.upstream,
            &self.domestic,
            self.magic.as_ref(),
        )
        .await
    }

    pub async fn serve(self, udp: UdpSocket, tcp: TcpListener) -> io::Result<()> {
        self.into_shared().serve(udp, tcp).await
    }
}

/// Returns None outside the owned zone and an empty list for a missing or withdrawn name.
pub type MagicLookup = Arc<dyn Fn(&str) -> Option<Vec<IpAddr>> + Send + Sync>;

struct SharedDnsInner {
    magic_lookup: Mutex<Option<MagicLookup>>,
    listen: SocketAddr,
    magic: Option<UpstreamEndpoint>,
    domestic: UpstreamEndpoint,
    upstream: UpstreamEndpoint,
    classifier: DnsClassifier,
    pool: Mutex<FakeIpAllocator>,
    filters: Vec<Bypass>,
    fake: bool,
    ipv6: bool,
    next_query_id: AtomicU16,
}

#[derive(Clone)]
pub struct SharedDns(Arc<SharedDnsInner>);

impl SharedDns {
    pub fn from_config(c: &DnsConfig) -> io::Result<Self> {
        Ok(ConfiguredDns::from_config(c)?.into_shared())
    }

    pub fn from_config_with_roots(c: &DnsConfig, roots: RootCertStore) -> io::Result<Self> {
        Ok(ConfiguredDns::from_config_with_roots(c, roots)?.into_shared())
    }

    /// Use live local records for an authenticated MagicDNS zone. Never forward a miss.
    pub fn set_magic_lookup(&self, lookup: MagicLookup) {
        *self.0.magic_lookup.lock() = Some(lookup);
    }

    fn magic_addresses(&self, name: &str) -> Option<Vec<IpAddr>> {
        let lookup = self.0.magic_lookup.lock().clone()?;
        lookup(name).or_else(|| {
            (self.0.classifier.classify_suffix(name) == DnsRoute::MagicDns).then(Vec::new)
        })
    }

    /// Looks up the canonical hostname assigned to `ip` in the Fake-IP pool, if any.
    pub fn lookup_fake_ip_domain(&self, ip: IpAddr) -> Option<String> {
        self.0.pool.lock().lookup_domain(ip).map(str::to_owned)
    }

    /// Inspects the canonical hostname assigned to `ip` without mutating LRU recency.
    pub fn peek_fake_ip_domain(&self, ip: IpAddr) -> Option<String> {
        self.0.pool.lock().peek_domain(ip).map(str::to_owned)
    }

    /// Inspects any cached Fake-IP mapping for `domain` (preferring IPv4) without allocating.
    pub fn peek_domain_fake_ip(&self, domain: &str) -> Option<IpAddr> {
        let pool = self.0.pool.lock();
        pool.peek_ip(domain, IpFamily::V4)
            .ok()
            .flatten()
            .or_else(|| pool.peek_ip(domain, IpFamily::V6).ok().flatten())
    }

    /// Allocates or refreshes a Fake-IP mapping in the shared pool.
    pub fn allocate_fake_ip(
        &self,
        domain: &str,
        family: IpFamily,
    ) -> Result<IpAddr, InvalidDomain> {
        self.0.pool.lock().allocate(domain, family)
    }

    /// Returns the total number of active Fake-IPv4 and Fake-IPv6 mappings.
    pub fn fake_ip_count(&self) -> usize {
        let pool = self.0.pool.lock();
        pool.len(IpFamily::V4) + pool.len(IpFamily::V6)
    }

    /// Active mappings and capacity for IPv4 and IPv6, from one live pool snapshot.
    pub fn fake_pool_usage(&self) -> [usize; 4] {
        let pool = self.0.pool.lock();
        [
            pool.len(IpFamily::V4),
            pool.capacity(IpFamily::V4),
            pool.len(IpFamily::V6),
            pool.capacity(IpFamily::V6),
        ]
    }

    /// Releases Fake-IP heap allocations in response to an OS memory-pressure warning.
    pub fn on_memory_warning(&self) -> usize {
        self.0.pool.lock().shrink_on_memory_warning()
    }

    /// Resolves a hostname to a real IP address strictly through the route selected
    /// by [`DnsClassifier`], never falling back across domestic/upstream/MagicDNS routes.
    pub async fn resolve_ip_for_routing(&self, domain: &str) -> io::Result<Option<IpAddr>> {
        let normalized = normalize_domain(domain).map_err(|_| invalid("invalid DNS hostname"))?;
        if let Some(ips) = self.magic_addresses(&normalized) {
            return Ok(ips.into_iter().find(|ip| ip.is_ipv4() || self.0.ipv6));
        }
        let route = self.0.classifier.classify_suffix(&normalized);
        let endpoint = match route {
            DnsRoute::Upstream => &self.0.upstream,
            DnsRoute::Domestic => &self.0.domestic,
            DnsRoute::MagicDns => self
                .0
                .magic
                .as_ref()
                .ok_or_else(|| invalid("no MagicDNS resolver configured"))?,
        };
        let qid_v4 = self.0.next_query_id.fetch_add(1, Ordering::Relaxed);
        if let Some(v4) = query_first_ip(
            endpoint,
            &normalized,
            RecordType::A,
            qid_v4,
            Duration::from_secs(2),
        )
        .await?
        {
            return Ok(Some(v4));
        }
        if self.0.ipv6 {
            let qid_v6 = self.0.next_query_id.fetch_add(1, Ordering::Relaxed);
            if let Some(v6) = query_first_ip(
                endpoint,
                &normalized,
                RecordType::AAAA,
                qid_v6,
                Duration::from_secs(2),
            )
            .await?
            {
                return Ok(Some(v6));
            }
        }
        Ok(None)
    }

    pub async fn bind_pair(&self) -> io::Result<(UdpSocket, TcpListener)> {
        bind_pair_checked(
            self.0.listen,
            &self.0.upstream,
            &self.0.domestic,
            self.0.magic.as_ref(),
        )
        .await
    }

    fn prepare(&self, q: &[u8]) -> io::Result<(Prepared, Message)> {
        let request = wire::parse_request(q).map_err(|_| invalid("invalid DNS request"))?;
        let question = &request.queries()[0];
        let name = question
            .name()
            .to_ascii()
            .trim_end_matches('.')
            .to_ascii_lowercase();
        if let Some(ips) = self.magic_addresses(&name) {
            let mut reply = Message::new();
            reply
                .set_id(request.id())
                .set_message_type(MessageType::Response)
                .set_recursion_desired(request.recursion_desired())
                .set_recursion_available(true)
                .add_query(question.clone());
            if ips.is_empty() {
                reply.set_response_code(ResponseCode::NXDomain);
            }
            for ip in ips {
                let data = match (question.query_class(), question.query_type(), ip) {
                    (DNSClass::IN, RecordType::A, IpAddr::V4(v)) => RData::A(A(v)),
                    (DNSClass::IN, RecordType::AAAA, IpAddr::V6(v)) if self.0.ipv6 => {
                        RData::AAAA(AAAA(v))
                    }
                    _ => continue,
                };
                reply.add_answer(Record::from_rdata(question.name().clone(), 0, data));
            }
            return Ok((
                Prepared::Reply(
                    reply
                        .to_vec()
                        .map_err(|_| invalid("cannot encode MagicDNS response"))?,
                ),
                request,
            ));
        }
        let action = {
            let mut pool = self.0.pool.lock();
            wire::handle_policy(
                q,
                &request,
                &self.0.classifier,
                &mut pool,
                self.0.ipv6,
                |name| self.0.fake && !self.0.filters.iter().any(|f| f.matches(name)),
            )
        }
        .map_err(|_| invalid("invalid DNS request"))?;
        match action {
            Action::Reply(r) => Ok((Prepared::Reply(r), request)),
            Action::Forward(route, _) => {
                let endpoint = match route {
                    DnsRoute::Upstream => self.0.upstream.clone(),
                    DnsRoute::Domestic => self.0.domestic.clone(),
                    DnsRoute::MagicDns => self
                        .0
                        .magic
                        .clone()
                        .ok_or_else(|| invalid("no MagicDNS resolver configured"))?,
                };
                Ok((Prepared::Forward(endpoint), request))
            }
        }
    }

    /// Resolves a DNS message for an in-process transport such as TUN. A UDP
    /// caller supplies its packet payload limit so oversized answers get TC set.
    pub async fn resolve_packet(
        &self,
        query: &[u8],
        udp_limit: Option<usize>,
    ) -> io::Result<Vec<u8>> {
        let (prepared, request) = self.prepare(query)?;
        let reply = prepared.finish(query, &request).await?;
        match udp_limit {
            Some(limit) => udp_reply_with_limit(&request, reply, limit),
            None => Ok(reply),
        }
    }

    pub async fn serve(self, udp: UdpSocket, tcp: TcpListener) -> io::Result<()> {
        if !udp.local_addr()?.ip().is_loopback() || udp.local_addr()? != tcp.local_addr()? {
            return Err(invalid("expected matching loopback DNS listeners"));
        }
        let udp = Arc::new(udp);
        let mut jobs = JoinSet::new();
        let mut buf = vec![0; 65535];
        loop {
            tokio::select! {
                Some(_) = jobs.join_next(), if !jobs.is_empty() => {},
                packet = udp.recv_from(&mut buf), if jobs.len() < 64 => {
                    let (n, client) = packet?;
                    if !client.ip().is_loopback() { continue; }
                    let query = &buf[..n];
                    let prep = self.prepare(query);
                    if let Ok((prep, request)) = prep {
                        let socket = udp.clone();
                        let query = query.to_vec();
                        jobs.spawn(async move {
                            let reply = prep.finish(&query, &request).await?;
                            socket.send_to(&udp_reply(&request, reply)?, client).await?;
                            Ok::<_, io::Error>(())
                        });
                    }
                },
                connection = tcp.accept(), if jobs.len() < 64 => {
                    let (mut stream, client) = connection?;
                    if !client.ip().is_loopback() { continue; }
                    let state = self.clone();
                    jobs.spawn(async move {
                        timeout(Duration::from_secs(5), async {
                            let n = stream.read_u16().await? as usize;
                            if !(12..=65507).contains(&n) {
                                return Err(invalid("invalid DNS frame length"));
                            }
                            let mut query = vec![0; n];
                            stream.read_exact(&mut query).await?;
                            let (prep, request) = state.prepare(&query)?;
                            let reply = prep.finish(&query, &request).await?;
                            write_frame(&mut stream, &reply).await
                        }).await.map_err(|_| io::ErrorKind::TimedOut)?
                    });
                },
            }
        }
    }
}

async fn bind_checked(
    listen: SocketAddr,
    upstream: &UpstreamEndpoint,
    domestic: &UpstreamEndpoint,
    magic: Option<&UpstreamEndpoint>,
) -> io::Result<UdpSocket> {
    let s = UdpSocket::bind(listen).await?;
    let actual = s.local_addr()?;
    if listener_matches_upstream(actual, upstream, domestic, magic) {
        return Err(invalid("DNS upstream points to listener"));
    }
    Ok(s)
}

fn listener_matches_upstream(
    addr: SocketAddr,
    upstream: &UpstreamEndpoint,
    domestic: &UpstreamEndpoint,
    magic: Option<&UpstreamEndpoint>,
) -> bool {
    [
        Some(upstream.socket_addr()),
        Some(domestic.socket_addr()),
        magic.map(UpstreamEndpoint::socket_addr),
    ]
    .contains(&Some(addr))
}

async fn bind_pair_checked(
    listen: SocketAddr,
    upstream: &UpstreamEndpoint,
    domestic: &UpstreamEndpoint,
    magic: Option<&UpstreamEndpoint>,
) -> io::Result<(UdpSocket, TcpListener)> {
    const WSAEACCES: i32 = 10013;
    if listen.port() != 0 {
        let udp = bind_checked(listen, upstream, domestic, magic).await?;
        let tcp = TcpListener::bind(udp.local_addr()?).await?;
        return Ok((udp, tcp));
    }

    // Let TCP choose the port: a UDP ephemeral port can be excluded for TCP on Windows.
    let mut retries = 7;
    loop {
        let tcp = TcpListener::bind(listen).await?;
        let addr = tcp.local_addr()?;
        let overlaps_upstream = listener_matches_upstream(addr, upstream, domestic, magic);
        let udp = if overlaps_upstream {
            Err(invalid("DNS upstream points to listener"))
        } else {
            UdpSocket::bind(addr).await
        };
        match udp {
            Ok(udp) => return Ok((udp, tcp)),
            Err(err)
                if retries > 0
                    && (overlaps_upstream
                        || err.kind() == io::ErrorKind::AddrInUse
                        || (cfg!(windows) && err.raw_os_error() == Some(WSAEACCES))) =>
            {
                retries -= 1;
            }
            Err(err) => return Err(err),
        }
    }
}

enum Prepared {
    Reply(Vec<u8>),
    Forward(UpstreamEndpoint),
}

impl Prepared {
    async fn finish(self, query: &[u8], request: &Message) -> io::Result<Vec<u8>> {
        match self {
            Self::Reply(r) => Ok(r),
            Self::Forward(endpoint) => timeout(
                Duration::from_secs(2),
                exchange_endpoint(&endpoint, query, request),
            )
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
    udp_reply_with_limit(request, reply, 65507)
}

fn udp_reply_with_limit(
    request: &Message,
    reply: Vec<u8>,
    transport_limit: usize,
) -> io::Result<Vec<u8>> {
    let limit = request
        .extensions()
        .as_ref()
        .map_or(512, |e| usize::from(e.max_payload()).clamp(512, 65507))
        .min(transport_limit);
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
    let truncated = tc
        .to_vec()
        .map_err(|_| invalid("cannot encode truncated answer"))?;
    if truncated.len() > limit {
        return Err(invalid("truncated answer exceeds transport limit"));
    }
    Ok(truncated)
}
