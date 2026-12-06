use parking_lot::Mutex;
use quinn::{
    udp::{RecvMeta, Transmit},
    AsyncUdpSocket, UdpPoller,
};
use ring::rand::{SecureRandom, SystemRandom};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

const MAX_SPEC_BYTES: usize = 4096;
const MAX_PORTS: usize = 4096;

#[derive(Clone, Debug)]
pub(crate) struct PortHopping {
    ports: Arc<[u16]>,
    interval: Duration,
}

impl PortHopping {
    pub(crate) fn parse(
        ports: Option<&str>,
        interval_secs: Option<u32>,
    ) -> Result<Option<Self>, &'static str> {
        let secs = match interval_secs.unwrap_or(0) {
            0 => 10,
            1..=7 => return Err("Hysteria 1 hop-interval must be at least 8 seconds"),
            secs => secs,
        };
        Self::with_interval(ports, secs)
    }

    pub(crate) fn hysteria2(
        ports: Option<&str>,
        interval_secs: u32,
    ) -> Result<Option<Self>, &'static str> {
        let secs = if interval_secs == 0 {
            30
        } else {
            interval_secs.max(5)
        };
        Self::with_interval(ports, secs)
    }

    fn with_interval(ports: Option<&str>, secs: u32) -> Result<Option<Self>, &'static str> {
        let Some(spec) = ports else { return Ok(None) };
        if spec.len() > MAX_SPEC_BYTES {
            return Err("Hysteria ports specification exceeds 4096 bytes");
        }
        fn port(s: &str) -> Result<u16, &'static str> {
            s.parse::<u16>()
                .ok()
                .filter(|&n| n != 0 && s.bytes().all(|b| b.is_ascii_digit()))
                .ok_or("invalid Hysteria port")
        }
        // v1 accepts comma-separated decimal ports and inclusive, reversible ranges.
        let mut ranges = Vec::new();
        for item in spec.split(',') {
            let (a, b) = match item.split_once('-') {
                Some((a, b)) => (port(a)?, port(b)?),
                None => {
                    let n = port(item)?;
                    (n, n)
                }
            };
            ranges.push((a.min(b), a.max(b)));
        }
        ranges.sort_unstable();
        let mut ports = Vec::<u16>::new();
        for (start, end) in ranges {
            // Only expand the previously unseen suffix, including port 65535 safely.
            let first = u32::from(start).max(u32::from(ports.last().copied().unwrap_or(0)) + 1);
            let end = u32::from(end) + 1;
            if ports.len() + end.saturating_sub(first) as usize > MAX_PORTS {
                return Err("Hysteria hopping exceeds 4096 distinct ports");
            }
            ports.extend((first..end).map(|n| n as u16));
        }
        Ok(Some(Self {
            ports: ports.into(),
            interval: Duration::from_secs(u64::from(secs)),
        }))
    }
}

#[derive(Debug)]
struct Route {
    remote: SocketAddr,
    config: PortHopping,
    // Index and time of last rotation. One bound socket receives late replies on any hop.
    current: Mutex<(usize, Instant)>,
}

impl Route {
    fn new(remote: SocketAddr, config: PortHopping, now: Instant) -> io::Result<Self> {
        let index = random_index(config.ports.len())?;
        Ok(Self {
            remote,
            config,
            current: Mutex::new((index, now)),
        })
    }

    fn destination(&self, peer: SocketAddr, now: Instant) -> io::Result<SocketAddr> {
        if peer != self.remote {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected Hysteria peer",
            ));
        }
        let mut current = self.current.lock();
        let n = self.config.ports.len();
        if n > 1 && now.saturating_duration_since(current.1) >= self.config.interval {
            // Choose a different port, even for a two-port configuration.
            let index = (current.0 + 1 + random_index(n - 1)?) % n;
            *current = (index, now);
        }
        let mut addr = peer;
        addr.set_port(self.config.ports[current.0]);
        Ok(addr)
    }

    fn normalize_reply(&self, meta: &mut RecvMeta) {
        let port = meta.addr.port();
        let mut peer = meta.addr;
        peer.set_port(self.remote.port());
        if peer == self.remote && self.config.ports.binary_search(&port).is_ok() {
            meta.addr = self.remote;
        } else {
            // An empty slot yields no QUIC datagrams and preserves batch/GRO alignment.
            meta.len = 0;
            meta.stride = 1;
        }
    }
}

fn random_index(n: usize) -> io::Result<usize> {
    if n == 1 {
        return Ok(0);
    }
    let mut bytes = [0; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("Hysteria hop selection failed"))?;
    Ok((u64::from_ne_bytes(bytes) % n as u64) as usize)
}

#[derive(Debug)]
struct HoppingSocket {
    inner: Arc<dyn AsyncUdpSocket>,
    route: Route,
}

pub(super) fn socket(
    inner: Arc<dyn AsyncUdpSocket>,
    remote: SocketAddr,
    config: PortHopping,
) -> io::Result<Arc<dyn AsyncUdpSocket>> {
    Ok(Arc::new(HoppingSocket {
        inner,
        route: Route::new(remote, config, Instant::now())?,
    }))
}

impl AsyncUdpSocket for HoppingSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        self.inner.try_send(&Transmit {
            destination: self
                .route
                .destination(transmit.destination, Instant::now())?,
            ..*transmit
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let n = std::task::ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for entry in &mut meta[..n] {
            self.route.normalize_reply(entry);
        }
        Poll::Ready(Ok(n))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }
    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }
    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hysteria2_uses_its_own_hop_interval() {
        for (configured, expected) in [(0, 30), (1, 5), (5, 5), (18, 18)] {
            let route = PortHopping::hysteria2(Some("1000-1001"), configured)
                .unwrap()
                .unwrap();
            assert_eq!(route.interval, Duration::from_secs(expected));
            assert_eq!(&*route.ports, &[1000, 1001]);
        }
    }

    #[test]
    fn upstream_grammar_and_limits() {
        let parse = |s| PortHopping::parse(Some(s), None).unwrap().unwrap();
        let config = parse("65535,8003-8000,8001-8005,0443,65534-65535");
        assert_eq!(
            &*config.ports,
            &[443, 8000, 8001, 8002, 8003, 8004, 8005, 65534, 65535]
        );
        assert_eq!(config.interval, Duration::from_secs(10));
        assert_eq!(parse("1-4096,2-4095").ports.len(), MAX_PORTS);
        for spec in [
            "",
            "1,",
            "0",
            "65536",
            "-3",
            "+5",
            "1-2-3",
            "1:3",
            "1, 2",
            "1-4097",
            "1-4096,65535",
        ] {
            assert!(PortHopping::parse(Some(spec), None).is_err(), "{spec}");
        }
        assert!(PortHopping::parse(Some(&"1,".repeat(MAX_SPEC_BYTES)), None).is_err());
        assert!(PortHopping::parse(None, None).unwrap().is_none());
        assert!(PortHopping::parse(Some("1"), Some(7)).is_err());
        assert_eq!(
            PortHopping::parse(Some("1"), Some(0))
                .unwrap()
                .unwrap()
                .interval,
            Duration::from_secs(10)
        );
    }

    #[test]
    fn rotation_and_reply_filter_keep_one_quinn_peer() {
        let config = PortHopping::parse(Some("8443,9443"), Some(8))
            .unwrap()
            .unwrap();
        let remote = "[::1]:443".parse().unwrap();
        let t = Instant::now();
        let route = Route::new(remote, config, t).unwrap();
        let old = route.destination(remote, t).unwrap();
        assert_eq!(
            route
                .destination(remote, t + Duration::from_millis(7999))
                .unwrap(),
            old
        );
        let new = route
            .destination(remote, t + Duration::from_secs(8))
            .unwrap();
        assert_ne!(old, new);
        assert!(route.destination(new, t).is_err());
        for addr in [old, new] {
            let mut meta = RecvMeta {
                addr,
                len: 128,
                stride: 64,
                ..Default::default()
            };
            route.normalize_reply(&mut meta);
            assert_eq!((meta.addr, meta.len, meta.stride), (remote, 128, 64));
        }
        for addr in [remote, "[::2]:8443".parse().unwrap()] {
            let mut meta = RecvMeta {
                addr,
                len: 128,
                stride: 64,
                ..Default::default()
            };
            route.normalize_reply(&mut meta);
            assert_eq!((meta.len, meta.stride), (0, 1));
        }
    }
}
