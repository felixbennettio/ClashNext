//! Outbound network scope policy, cross-platform VPN socket protection, Happy Eyeballs
//! dual-stack connection racing, and Fake-IP-hardened Bootstrap DNS resolution.

use cn_dns::resolver::{query_ips, tls_connector_from_roots, RecordType, UpstreamEndpoint};
use cn_ir::model::DnsConfig;
use ipnet::{Ipv4Net, Ipv6Net};
use lru::LruCache;
use parking_lot::Mutex;
use rustls::RootCertStore;
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    num::NonZeroUsize,
    pin::Pin,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpSocket, TcpStream, UdpSocket},
    task::JoinSet,
    time::{sleep, timeout},
};

const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(2);
const BOOTSTRAP_CACHE_CAPACITY: usize = 256;
const MIN_TTL_SECS: u64 = 5;
const MAX_TTL_SECS: u64 = 300;
const SYSTEM_FALLBACK_TTL_SECS: u64 = 60;

/// Controls which destination addresses `DIRECT` routes and bootstrap resolution may reach.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum NetworkScope {
    /// Production scope: allows unicast routable destinations while blocking unspecified,
    /// multicast, IPv4 limited broadcast, port 0, and proxy self-listener loops.
    #[default]
    Standard,
    /// Deterministic test sandbox: restricts `DIRECT` egress to loopback (`127.0.0.0/8`, `::1`)
    /// and disables host system DNS fallback.
    LoopbackSandbox,
}

impl NetworkScope {
    fn allows_common(ip: IpAddr, port: u16, listener: Option<SocketAddr>) -> bool {
        if port == 0 {
            return false;
        }
        let ip = ip.to_canonical();
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        if let IpAddr::V4(v4) = ip {
            if v4.is_broadcast() {
                return false;
            }
        }
        if let Some(bound) = listener {
            let bound_ip = bound.ip().to_canonical();
            if bound.port() == port
                && (bound_ip == ip || (bound_ip.is_loopback() && ip.is_loopback()))
            {
                return false;
            }
        }
        true
    }

    /// Checks whether a `DIRECT` route may dial `(ip, port)`.
    pub fn allows_direct_ip(self, ip: IpAddr, port: u16, listener: Option<SocketAddr>) -> bool {
        if !Self::allows_common(ip, port, listener) {
            return false;
        }
        match self {
            Self::Standard => true,
            Self::LoopbackSandbox => ip.to_canonical().is_loopback(),
        }
    }

    /// Checks whether an explicit outbound proxy node may dial `(ip, port)`.
    pub fn allows_upstream_ip(self, ip: IpAddr, port: u16, listener: Option<SocketAddr>) -> bool {
        Self::allows_common(ip, port, listener)
    }
}

/// Callback invoked with the raw OS socket descriptor/handle before binding/connecting
/// an outbound socket so mobile VPN hosts (`VpnService.protect(fd)`) can bypass TUN capture.
pub type SocketProtector = Arc<dyn Fn(u64) -> io::Result<()> + Send + Sync>;

fn raw_tcp_handle(socket: &TcpSocket) -> u64 {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        socket.as_raw_fd() as u64
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        socket.as_raw_socket() as u64
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = socket;
        0
    }
}

fn raw_udp_handle(socket: &std::net::UdpSocket) -> u64 {
    #[cfg(unix)]
    {
        use std::os::fd::AsRawFd;
        socket.as_raw_fd() as u64
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawSocket;
        socket.as_raw_socket() as u64
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = socket;
        0
    }
}

/// Opens a single outbound TCP connection, invoking `protector` before `connect()`.
pub async fn connect_tcp_addr(
    addr: SocketAddr,
    protector: Option<&SocketProtector>,
) -> io::Result<TcpStream> {
    let Some(protect) = protector else {
        return TcpStream::connect(addr).await;
    };
    let socket = match addr {
        SocketAddr::V4(_) => TcpSocket::new_v4()?,
        SocketAddr::V6(_) => TcpSocket::new_v6()?,
    };
    protect(raw_tcp_handle(&socket))?;
    #[cfg(windows)]
    {
        let local = match addr {
            SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
        };
        socket.bind(local)?;
    }
    socket.connect(addr).await
}

/// Interleaves candidate addresses across IPv6 and IPv4 families per RFC 8305 §4,
/// starting with the address family of the first candidate.
pub(crate) fn interleave_dual_stack(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for &addr in addrs {
        match addr {
            SocketAddr::V6(_) if !v6.contains(&addr) => v6.push(addr),
            SocketAddr::V4(_) if !v4.contains(&addr) => v4.push(addr),
            _ => {}
        }
    }
    let prefer_v6 = addrs.first().is_some_and(SocketAddr::is_ipv6);
    let (primary, secondary) = if prefer_v6 { (&v6, &v4) } else { (&v4, &v6) };
    let mut out = Vec::with_capacity(v6.len() + v4.len());
    let mut i = 0usize;
    while i < primary.len() || i < secondary.len() {
        if let Some(&a) = primary.get(i) {
            out.push(a);
        }
        if let Some(&b) = secondary.get(i) {
            out.push(b);
        }
        i += 1;
    }
    out
}

/// Connects to the first responsive candidate using RFC 8305 dual-stack interleaving
/// and a 250ms connection-attempt stagger (`JoinSet`).
pub async fn connect_happy_eyeballs(
    addrs: &[SocketAddr],
    protector: Option<&SocketProtector>,
) -> io::Result<TcpStream> {
    let ordered = interleave_dual_stack(addrs);
    if ordered.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no candidate socket addresses",
        ));
    }
    if ordered.len() == 1 {
        return connect_tcp_addr(ordered[0], protector).await;
    }
    race_happy_eyeballs(ordered, protector.cloned()).await
}

fn race_happy_eyeballs(
    ordered: Vec<SocketAddr>,
    prot_owned: Option<SocketProtector>,
) -> Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>> {
    Box::pin(async move {
        let mut tasks: JoinSet<io::Result<TcpStream>> = JoinSet::new();
        let mut next_idx = 0usize;
        let mut last_err: Option<io::Error> = None;

        let spawn_attempt = |tasks: &mut JoinSet<io::Result<TcpStream>>,
                             addr: SocketAddr,
                             prot: Option<SocketProtector>| {
            tasks.spawn(async move { connect_tcp_addr(addr, prot.as_ref()).await });
        };

        spawn_attempt(&mut tasks, ordered[next_idx], prot_owned.clone());
        next_idx += 1;

        loop {
            if next_idx < ordered.len() {
                if tasks.is_empty() {
                    spawn_attempt(&mut tasks, ordered[next_idx], prot_owned.clone());
                    next_idx += 1;
                    continue;
                }
                tokio::select! {
                    biased;
                    joined = tasks.join_next() => {
                        match joined {
                            Some(Ok(Ok(stream))) => {
                                tasks.abort_all();
                                return Ok(stream);
                            }
                            Some(Ok(Err(err))) => {
                                last_err = Some(err);
                                spawn_attempt(&mut tasks, ordered[next_idx], prot_owned.clone());
                                next_idx += 1;
                            }
                            Some(Err(_)) => {
                                spawn_attempt(&mut tasks, ordered[next_idx], prot_owned.clone());
                                next_idx += 1;
                            }
                            None => {}
                        }
                    }
                    () = sleep(HAPPY_EYEBALLS_DELAY) => {
                        spawn_attempt(&mut tasks, ordered[next_idx], prot_owned.clone());
                        next_idx += 1;
                    }
                }
            } else {
                match tasks.join_next().await {
                    Some(Ok(Ok(stream))) => {
                        tasks.abort_all();
                        return Ok(stream);
                    }
                    Some(Ok(Err(err))) => {
                        last_err = Some(err);
                    }
                    Some(Err(_)) => {}
                    None => break,
                }
            }
        }

        Err(last_err.unwrap_or_else(|| io::Error::other("all connection attempts failed")))
    })
}

/// Binds a non-blocking `std::net::UdpSocket` and applies `protector` before any network I/O.
pub fn bind_protected_std_udp(
    local: SocketAddr,
    protector: Option<&SocketProtector>,
) -> io::Result<std::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(local)?;
    if let Some(protect) = protector {
        protect(raw_udp_handle(&socket))?;
    }
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Binds a Tokio `UdpSocket` protected by `protector`.
pub fn bind_protected_udp(
    local: SocketAddr,
    protector: Option<&SocketProtector>,
) -> io::Result<UdpSocket> {
    let socket = bind_protected_std_udp(local, protector)?;
    UdpSocket::from_std(socket)
}

#[derive(Clone)]
struct CacheEntry {
    ips: Vec<IpAddr>,
    expires_at: Instant,
}

/// Loop-free resolver for proxy server hostnames (`DirectDomain`) and `DIRECT` fallback.
pub struct BootstrapDns {
    hosts: HashMap<String, IpAddr>,
    upstreams: Vec<UpstreamEndpoint>,
    ipv6: bool,
    allow_system_fallback: bool,
    fake_v4: Vec<Ipv4Net>,
    fake_v6: Vec<Ipv6Net>,
    cache: Mutex<LruCache<String, CacheEntry>>,
    next_query_id: AtomicU16,
}

impl BootstrapDns {
    /// Creates an empty bootstrap resolver using system DNS fallback in `Standard` scope.
    pub fn empty() -> Self {
        Self {
            hosts: HashMap::new(),
            upstreams: Vec::new(),
            ipv6: true,
            allow_system_fallback: true,
            fake_v4: vec![Ipv4Net::new(Ipv4Addr::new(198, 18, 0, 0), 15).unwrap()],
            fake_v6: vec![Ipv6Net::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 18).unwrap()],
            cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(BOOTSTRAP_CACHE_CAPACITY).unwrap(),
            )),
            next_query_id: AtomicU16::new(1),
        }
    }

    /// Compiles bootstrap DNS state from `profile.dns` and `roots`.
    /// Non-numeric upstream authorities (such as `https://doh.pub/dns-query`) are ignored so
    /// bootstrap resolution never recurses into proxy domain resolution.
    pub fn from_dns_config(dns: &DnsConfig, roots: &RootCertStore) -> Self {
        let mut fake_v4 = vec![Ipv4Net::new(Ipv4Addr::new(198, 18, 0, 0), 15).unwrap()];
        if let Ok(net) = dns.fake_ip_range_v4.parse::<Ipv4Net>() {
            let trunc = net.trunc();
            if !fake_v4.contains(&trunc) {
                fake_v4.push(trunc);
            }
        }
        let mut fake_v6 =
            vec![Ipv6Net::new(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 18).unwrap()];
        if let Ok(net) = dns.fake_ip_range_v6.parse::<Ipv6Net>() {
            let trunc = net.trunc();
            if !fake_v6.contains(&trunc) {
                fake_v6.push(trunc);
            }
        }

        let default_direct = DnsConfig::default().direct_nameservers;
        let allow_system_fallback =
            dns.direct_nameservers.is_empty() || dns.direct_nameservers == default_direct;

        let mut upstreams = Vec::new();
        if let Ok(connector) = tls_connector_from_roots(roots.clone()) {
            for raw in &dns.direct_nameservers {
                let trimmed = raw.trim();
                if !trimmed.is_empty() {
                    if let Ok(endpoint) = UpstreamEndpoint::parse(trimmed, &connector) {
                        upstreams.push(endpoint);
                    }
                }
            }
        }

        let mut out = Self {
            hosts: HashMap::new(),
            upstreams,
            ipv6: dns.ipv6,
            allow_system_fallback,
            fake_v4,
            fake_v6,
            cache: Mutex::new(LruCache::new(
                NonZeroUsize::new(BOOTSTRAP_CACHE_CAPACITY).unwrap(),
            )),
            next_query_id: AtomicU16::new(1),
        };

        for (raw_host, raw_ip) in &dns.hosts {
            if let (Some(name), Ok(ip)) = (
                normalize_hostname(raw_host),
                raw_ip.trim().parse::<IpAddr>(),
            ) {
                if out.is_usable_ip(ip) {
                    out.hosts.insert(name, ip.to_canonical());
                }
            }
        }

        out
    }

    fn is_usable_ip(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        match ip {
            IpAddr::V4(v4) => {
                !v4.is_broadcast() && !self.fake_v4.iter().any(|net| net.contains(&v4))
            }
            IpAddr::V6(v6) => !self.fake_v6.iter().any(|net| net.contains(&v6)),
        }
    }

    fn next_id(&self) -> u16 {
        let id = self.next_query_id.fetch_add(1, Ordering::Relaxed);
        if id == 0 {
            1
        } else {
            id
        }
    }

    /// Evicts all cached bootstrap DNS entries on OS memory-pressure warnings.
    pub fn shrink_on_memory_warning(&self) -> usize {
        let mut guard = self.cache.lock();
        let evicted = guard.len();
        guard.clear();
        evicted
    }

    /// Resolves `domain` to usable IP addresses without Fake-IP pollution.
    pub fn resolve<'a>(
        &'a self,
        domain: &'a str,
        scope: NetworkScope,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send + 'a>> {
        Box::pin(async move {
            let trimmed = domain.trim();
            let stripped = trimmed.strip_suffix('.').unwrap_or(trimmed);
            if stripped.eq_ignore_ascii_case("localhost") {
                return Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
            }
            let normalized = normalize_hostname(trimmed).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "invalid DNS hostname")
            })?;

            if let Some(&static_ip) = self.hosts.get(&normalized) {
                return Ok(vec![static_ip]);
            }

            {
                let mut guard = self.cache.lock();
                if let Some(entry) = guard.get(&normalized) {
                    if entry.expires_at > Instant::now() {
                        return Ok(entry.ips.clone());
                    }
                    guard.pop(&normalized);
                }
            }

            for endpoint in &self.upstreams {
                if scope == NetworkScope::LoopbackSandbox
                    && !endpoint.socket_addr().ip().is_loopback()
                {
                    continue;
                }
                let qid_a = self.next_id();
                let (res_a, res_aaaa) = if self.ipv6 {
                    let qid_aaaa = self.next_id();
                    let (a, aaaa) = tokio::join!(
                        query_ips(
                            endpoint,
                            &normalized,
                            RecordType::A,
                            qid_a,
                            DNS_QUERY_TIMEOUT
                        ),
                        query_ips(
                            endpoint,
                            &normalized,
                            RecordType::AAAA,
                            qid_aaaa,
                            DNS_QUERY_TIMEOUT
                        ),
                    );
                    (a, Some(aaaa))
                } else {
                    let a = query_ips(
                        endpoint,
                        &normalized,
                        RecordType::A,
                        qid_a,
                        DNS_QUERY_TIMEOUT,
                    )
                    .await;
                    (a, None)
                };

                let mut ips = Vec::new();
                let mut min_ttl: Option<u32> = None;

                if let Some(Ok((v6_list, ttl6))) = res_aaaa {
                    let mut added_v6 = false;
                    for ip in v6_list {
                        let canon = ip.to_canonical();
                        if self.is_usable_ip(canon) && !ips.contains(&canon) {
                            ips.push(canon);
                            added_v6 = true;
                        }
                    }
                    if added_v6 {
                        min_ttl = Some(min_ttl.map_or(ttl6, |cur| cur.min(ttl6)));
                    }
                }

                if let Ok((v4_list, ttl4)) = res_a {
                    let mut added_v4 = false;
                    for ip in v4_list {
                        let canon = ip.to_canonical();
                        if self.is_usable_ip(canon) && !ips.contains(&canon) {
                            ips.push(canon);
                            added_v4 = true;
                        }
                    }
                    if added_v4 {
                        min_ttl = Some(min_ttl.map_or(ttl4, |cur| cur.min(ttl4)));
                    }
                }

                if !ips.is_empty() {
                    let ttl_secs =
                        u64::from(min_ttl.unwrap_or(60)).clamp(MIN_TTL_SECS, MAX_TTL_SECS);
                    self.cache.lock().put(
                        normalized,
                        CacheEntry {
                            ips: ips.clone(),
                            expires_at: Instant::now() + Duration::from_secs(ttl_secs),
                        },
                    );
                    return Ok(ips);
                }
            }

            if scope == NetworkScope::Standard && self.allow_system_fallback {
                let fetched: Vec<SocketAddr> = match timeout(
                    DNS_QUERY_TIMEOUT,
                    tokio::net::lookup_host(format!("{normalized}:443")),
                )
                .await
                {
                    Ok(Ok(iter)) => iter.collect(),
                    _ => Vec::new(),
                };
                let mut ips = Vec::new();
                for sock in fetched {
                    let canon = sock.ip().to_canonical();
                    if (!self.ipv6 && canon.is_ipv6()) || !self.is_usable_ip(canon) {
                        continue;
                    }
                    if !ips.contains(&canon) {
                        ips.push(canon);
                    }
                }
                if !ips.is_empty() {
                    self.cache.lock().put(
                        normalized,
                        CacheEntry {
                            ips: ips.clone(),
                            expires_at: Instant::now()
                                + Duration::from_secs(SYSTEM_FALLBACK_TTL_SECS),
                        },
                    );
                    return Ok(ips);
                }
            }

            Err(io::Error::other("bootstrap DNS resolution failed"))
        })
    }
}

fn normalize_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return None;
    }
    let name = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if name.is_empty() || name.len() > 253 || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }
    Some(name.to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::{
        op::{Message, MessageType},
        rr::{
            rdata::{A, AAAA},
            RData, Record,
        },
        serialize::binary::{BinDecodable, BinDecoder},
    };
    use std::sync::atomic::AtomicUsize;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[test]
    fn network_scope_enforces_sandbox_broadcast_and_self_listener_loops() {
        let listener_v4: SocketAddr = "127.0.0.1:1080".parse().unwrap();
        let pub_v4: IpAddr = "203.0.113.9".parse().unwrap();
        let pub_v6: IpAddr = "2001:db8::9".parse().unwrap();
        let lo_v4: IpAddr = Ipv4Addr::LOCALHOST.into();
        let lo_v6: IpAddr = Ipv6Addr::LOCALHOST.into();

        assert!(NetworkScope::Standard.allows_direct_ip(pub_v4, 443, Some(listener_v4)));
        assert!(NetworkScope::Standard.allows_direct_ip(pub_v6, 443, Some(listener_v4)));
        assert!(NetworkScope::Standard.allows_direct_ip(lo_v4, 8080, Some(listener_v4)));

        assert!(!NetworkScope::LoopbackSandbox.allows_direct_ip(pub_v4, 443, Some(listener_v4)));
        assert!(!NetworkScope::LoopbackSandbox.allows_direct_ip(pub_v6, 443, Some(listener_v4)));
        assert!(NetworkScope::LoopbackSandbox.allows_direct_ip(lo_v4, 8080, Some(listener_v4)));
        assert!(NetworkScope::LoopbackSandbox.allows_direct_ip(lo_v6, 8080, Some(listener_v4)));

        // Upstream proxy peer IPs are permitted outside 127.0.0.0/8 even in LoopbackSandbox.
        assert!(NetworkScope::LoopbackSandbox.allows_upstream_ip(pub_v4, 443, Some(listener_v4)));
        assert!(NetworkScope::LoopbackSandbox.allows_upstream_ip(pub_v6, 443, Some(listener_v4)));

        // Port 0, unspecified, multicast, and broadcast are always denied.
        for scope in [NetworkScope::Standard, NetworkScope::LoopbackSandbox] {
            assert!(!scope.allows_direct_ip(lo_v4, 0, None));
            assert!(!scope.allows_upstream_ip(pub_v4, 0, None));
            assert!(!scope.allows_direct_ip(Ipv4Addr::UNSPECIFIED.into(), 80, None));
            assert!(!scope.allows_direct_ip(Ipv6Addr::UNSPECIFIED.into(), 80, None));
            assert!(!scope.allows_direct_ip("224.0.0.1".parse().unwrap(), 80, None));
            assert!(!scope.allows_direct_ip("ff02::1".parse().unwrap(), 80, None));
            assert!(!scope.allows_direct_ip(Ipv4Addr::BROADCAST.into(), 80, None));
            assert!(!scope.allows_upstream_ip(Ipv4Addr::BROADCAST.into(), 80, None));

            // Self-listener loop protection across both IPv4 and IPv6 loopback.
            assert!(!scope.allows_direct_ip(lo_v4, 1080, Some(listener_v4)));
            assert!(!scope.allows_direct_ip(lo_v6, 1080, Some(listener_v4)));
            assert!(!scope.allows_upstream_ip(lo_v4, 1080, Some(listener_v4)));
            assert!(!scope.allows_upstream_ip(lo_v6, 1080, Some(listener_v4)));
        }
    }

    #[tokio::test]
    async fn socket_protector_invoked_and_denial_fails_closed_before_connect() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let target_addr = listener.local_addr().unwrap();

        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_clone = Arc::clone(&seen);
        let allow_protector: SocketProtector = Arc::new(move |fd| {
            seen_clone.lock().push(fd);
            Ok(())
        });

        let accept_task = tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            conn.write_all(b"ok").await.unwrap();
            listener
        });

        let mut tcp = connect_tcp_addr(target_addr, Some(&allow_protector))
            .await
            .unwrap();
        let mut reply = [0u8; 2];
        tcp.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok");
        drop(tcp);

        let udp = bind_protected_udp(
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Some(&allow_protector),
        )
        .unwrap();
        assert!(udp.local_addr().unwrap().ip().is_loopback());

        let handles = seen.lock().clone();
        assert_eq!(handles.len(), 2);
        #[cfg(any(unix, windows))]
        assert!(handles.iter().all(|&h| h > 0));

        let listener = accept_task.await.unwrap();
        let deny_protector: SocketProtector = Arc::new(|_| {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "vpn protect denied",
            ))
        });
        let err = connect_tcp_addr(target_addr, Some(&deny_protector))
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        assert!(
            timeout(Duration::from_millis(40), listener.accept())
                .await
                .is_err(),
            "denied socket protector must fail closed before TCP SYN"
        );
        assert_eq!(
            bind_protected_udp(
                SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                Some(&deny_protector)
            )
            .unwrap_err()
            .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[tokio::test]
    async fn bootstrap_dns_filters_fake_ip_caches_ttl_and_evicts_on_memory_warning() {
        let dns_sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let dns_addr = dns_sock.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let queries_bg = Arc::clone(&queries);

        let (stop_tx, mut stop_rx) = tokio::sync::oneshot::channel::<()>();
        let dns_task = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                tokio::select! {
                    _ = &mut stop_rx => break,
                    recv = dns_sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = recv else { break };
                        queries_bg.fetch_add(1, Ordering::Relaxed);
                        let mut dec = BinDecoder::new(&buf[..n]);
                        let req = Message::read(&mut dec).unwrap();
                        let q = req.queries()[0].clone();
                        let qname_str = q.name().to_ascii();
                        let mut resp = Message::new();
                        resp.set_id(req.id())
                            .set_message_type(MessageType::Response)
                            .set_recursion_desired(true)
                            .set_recursion_available(true)
                            .add_query(q.clone());
                        if qname_str.eq_ignore_ascii_case("edge.bootstrap.test.") {
                            match q.query_type() {
                                RecordType::A => {
                                    // Poisoned Fake-IP followed by valid routable IP.
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        120,
                                        RData::A(A(Ipv4Addr::new(198, 18, 0, 42))),
                                    ));
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        120,
                                        RData::A(A(Ipv4Addr::new(203, 0, 113, 77))),
                                    ));
                                }
                                RecordType::AAAA => {
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        120,
                                        RData::AAAA(AAAA("fc00::1234".parse().unwrap())),
                                    ));
                                    resp.add_answer(Record::from_rdata(
                                        q.name().clone(),
                                        120,
                                        RData::AAAA(AAAA("2001:db8::77".parse().unwrap())),
                                    ));
                                }
                                _ => {}
                            }
                        } else if qname_str.eq_ignore_ascii_case("fakeonly.bootstrap.test.")
                            && q.query_type() == RecordType::A
                        {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(Ipv4Addr::new(198, 19, 1, 9))),
                            ));
                        }
                        let wire = resp.to_vec().unwrap();
                        dns_sock.send_to(&wire, peer).await.unwrap();
                    }
                }
            }
        });

        let mut cfg = DnsConfig {
            ipv6: true,
            direct_nameservers: vec![
                dns_addr.to_string(),
                "https://doh.pub/dns-query".to_string(),
            ],
            ..DnsConfig::default()
        };
        cfg.hosts
            .insert("Static.Node.Test".to_string(), "198.51.100.8".to_string());
        cfg.hosts
            .insert("Poisoned.Node.Test".to_string(), "198.18.1.2".to_string());

        let bootstrap = BootstrapDns::from_dns_config(&cfg, &RootCertStore::empty());
        assert!(!bootstrap.allow_system_fallback);

        assert_eq!(
            bootstrap
                .resolve("LOCALHOST.", NetworkScope::LoopbackSandbox)
                .await
                .unwrap(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
        assert_eq!(
            bootstrap
                .resolve("static.node.test", NetworkScope::Standard)
                .await
                .unwrap(),
            vec!["198.51.100.8".parse::<IpAddr>().unwrap()]
        );

        // Fake-IP answers are stripped while valid A + AAAA answers are retained.
        let resolved = bootstrap
            .resolve("EDGE.BOOTSTRAP.TEST", NetworkScope::Standard)
            .await
            .unwrap();
        assert_eq!(
            resolved,
            vec![
                "2001:db8::77".parse::<IpAddr>().unwrap(),
                "203.0.113.77".parse::<IpAddr>().unwrap(),
            ]
        );

        // Pure Fake-IP upstream answer fails closed without falling back to system DNS.
        assert!(bootstrap
            .resolve("fakeonly.bootstrap.test", NetworkScope::Standard)
            .await
            .is_err());

        // Shut down the UDP DNS server and prove LRU cache serves unexpired entry.
        let _ = stop_tx.send(());
        dns_task.await.unwrap();
        let before_cached = queries.load(Ordering::Relaxed);
        let cached = bootstrap
            .resolve("edge.bootstrap.test", NetworkScope::Standard)
            .await
            .unwrap();
        assert_eq!(cached, resolved);
        assert_eq!(queries.load(Ordering::Relaxed), before_cached);

        // Memory warning evicts the cache; subsequent lookup fails because DNS server is down.
        assert_eq!(bootstrap.shrink_on_memory_warning(), 1);
        assert!(bootstrap
            .resolve("edge.bootstrap.test", NetworkScope::Standard)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn happy_eyeballs_interleaves_families_and_falls_back_to_healthy_endpoint() {
        let a4_1: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let a4_2: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let a6_1: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(
            interleave_dual_stack(&[a4_1, a4_2, a6_1]),
            vec![a4_1, a6_1, a4_2]
        );

        let closed_probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let closed_addr = closed_probe.local_addr().unwrap();
        drop(closed_probe);

        let live = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let serve = tokio::spawn(async move {
            let (mut conn, _) = live.accept().await.unwrap();
            conn.write_all(b"pong").await.unwrap();
        });

        let mut stream = connect_happy_eyeballs(&[closed_addr, live_addr], None)
            .await
            .unwrap();
        let mut out = [0u8; 4];
        stream.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"pong");
        serve.await.unwrap();
    }
}
