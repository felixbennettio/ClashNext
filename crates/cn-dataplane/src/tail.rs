//! Ephemeral TS2021 registration and direct-endpoint WireGuard forwarding.
use crate::{
    outbound::{ConfigError, DialFailure, OutboundTable, RouteAction, TargetAddr, TargetHost},
    protocols::BoxStream,
    runtime::{ProxyRuntime, RuntimeError},
    telemetry::FailureKind,
    wg_outbound::{OuterSocket, TunnelUdp, WireGuardOutbound},
    Reply,
};
use boringtun::x25519::{PublicKey, StaticSecret};
use cn_ir::{
    model::{IrProfile, OutboundNode, OutboundSettings},
    wireguard::OutboundPeerConfig,
};
use cn_mesh::{
    tail_control::{self, ControlConfig, ControlSnapshot, ControlUpdates},
    tail_routes::{PublishedPeer, TailRoutes},
};
use cn_rules::{RuleCatalog, RuleTable};
use ipnet::IpNet;
use parking_lot::Mutex;
use ring::rand::{SecureRandom, SystemRandom};
use rustls::RootCertStore;
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
};
use tokio::sync::watch;
use zeroize::Zeroizing;

fn denied() -> DialFailure {
    DialFailure {
        reply: Reply::NotAllowed,
        kind: FailureKind::PermissionDenied,
    }
}

fn key() -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    let mut key = Zeroizing::new([0; 32]);
    SystemRandom::new()
        .fill(&mut *key)
        .map_err(|_| ConfigError::new("tail-control", "key generation failed"))?;
    key[0] &= 248;
    key[31] &= 127;
    key[31] |= 64;
    Ok(key)
}

impl ProxyRuntime {
    /// Starts an ephemeral registration for one routed tailnet, using only a trusted absolute helper path.
    pub fn with_tail_control(
        profile: &IrProfile,
        helper: &Path,
        cnrb: Option<&Path>,
        all_outbounds: bool,
        roots: RootCertStore,
    ) -> Result<Arc<Self>, RuntimeError> {
        Self::with_tail_control_and_catalog(profile, helper, cnrb, None, all_outbounds, roots)
    }

    pub fn with_tail_control_and_catalog(
        profile: &IrProfile,
        helper: &Path,
        cnrb: Option<&Path>,
        catalog: Option<&RuleCatalog>,
        all_outbounds: bool,
        roots: RootCertStore,
    ) -> Result<Arc<Self>, RuntimeError> {
        if !helper.is_absolute() || !helper.is_file() || profile.allow_lan {
            return Err(ConfigError::new(
                "tail-control",
                "expected absolute helper file and loopback listener",
            )
            .into());
        }
        let rules = match cnrb {
            Some(p) => RuleTable::mmap_cnrb(p, true)?,
            None => match catalog {
                Some(cat) => RuleTable::compile_profile(profile, cat)?,
                None => {
                    let default_cat = RuleCatalog::from_profile(profile, None, None, None)?;
                    RuleTable::compile_profile(profile, &default_cat)?
                }
            },
        };
        let mut prepared = None;
        // Validate the complete routing graph before sending any registration credentials.
        let table =
            OutboundTable::compile_profile(profile, all_outbounds || cnrb.is_some(), |node| {
                if !matches!(node.settings, OutboundSettings::Tailscale { .. }) {
                    return crate::outbound::compile_node(node, &roots);
                }
                if prepared.is_some() {
                    return Err(ConfigError::new(
                        "tail-control",
                        "one routed tailnet per runtime is supported",
                    ));
                }
                let (tail, cfg, feed) = Tail::prepare(node, &profile.dns.tailscale_magic_domain)?;
                prepared = Some((cfg, feed));
                Ok(RouteAction::Tail(Arc::new(tail)))
            })?;
        let (cfg, feed) = prepared.ok_or_else(|| {
            ConfigError::new("tail-control", "profile has no routed Tailscale node")
        })?;
        tokio::runtime::Handle::try_current()
            .map_err(|_| ConfigError::new("tail-control", "expected a Tokio runtime"))?;
        let updates = tail_control::connect(helper, cfg)
            .map_err(|_| ConfigError::new("tail-control", "cannot start tail-control helper"))?;
        // Publish the receiver once. All consumers then observe the original control channel directly.
        feed.set(updates)
            .map_err(|_| ConfigError::new("tail-control", "control already active"))?;
        let bootstrap = Arc::new(crate::bootstrap::BootstrapDns::from_dns_config(
            &profile.dns,
            &roots,
        ));
        let runtime = Self::new_with_roots(Arc::new(rules), Arc::new(table), roots);
        runtime.set_bootstrap_dns(bootstrap);
        runtime.set_routing_mode(profile.mode);
        runtime.lock_supervised_outbounds();
        Ok(runtime)
    }
}

type Feed = Arc<std::sync::OnceLock<ControlUpdates>>;
pub(crate) struct Tail {
    feed: Feed,
    key: Zeroizing<[u8; 32]>,
    pub(crate) suffix: String,
    accept_routes: bool,
    exit: Option<String>,
    magic: bool,
    pub(crate) udp: bool,
    owner: watch::Sender<()>,
    cached: Mutex<Option<Generation>>,
}

struct Generation {
    snapshot: Arc<ControlSnapshot>,
    routes: TailRoutes,
    rules: Vec<Rule>,
    peers: HashMap<String, WireGuardOutbound>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    #[serde(rename = "SrcIPs")]
    sources: Vec<String>,
    #[serde(rename = "DstPorts")]
    destinations: Vec<PortGrant>,
    #[serde(default, rename = "IPProto")]
    protocols: Vec<u8>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortGrant {
    #[serde(rename = "IP")]
    ip: String,
    #[serde(rename = "Ports")]
    ports: Ports,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "PascalCase")]
struct Ports {
    first: u16,
    last: u16,
}

fn matches_ip(pattern: &str, ip: IpAddr) -> bool {
    if let Some((first, last)) = pattern.split_once('-') {
        return first
            .parse::<IpAddr>()
            .ok()
            .zip(last.parse::<IpAddr>().ok())
            .is_some_and(|(a, b)| {
                a.is_ipv4() == ip.is_ipv4() && b.is_ipv4() == ip.is_ipv4() && a <= ip && ip <= b
            });
    }
    pattern == "*"
        || pattern.parse::<IpAddr>() == Ok(ip)
        || pattern.parse::<IpNet>().is_ok_and(|net| net.contains(&ip))
}
impl Rule {
    fn permits(&self, local: IpAddr, remote: SocketAddr, proto: u8) -> bool {
        (self.protocols.is_empty() || self.protocols.contains(&proto))
            && self.sources.iter().any(|s| matches_ip(s, local))
            && self.destinations.iter().any(|d| {
                matches_ip(&d.ip, remote.ip())
                    && (d.ports.first..=d.ports.last).contains(&remote.port())
            })
    }
}

impl Tail {
    fn prepare(
        node: &OutboundNode,
        suffix: &str,
    ) -> Result<(Self, ControlConfig, Feed), ConfigError> {
        let error =
            || ConfigError::new("tail-control", "invalid Tailscale node or missing auth-key");
        let OutboundSettings::Tailscale {
            control_url,
            hostname,
            auth_key,
            accept_routes,
            exit_node,
            magic_dns,
        } = &node.settings
        else {
            return Err(error());
        };
        if node.tls.is_some()
            || node.dialer_proxy.is_some()
            || node.interface_name.is_some()
            || node.routing_mark.is_some()
            || node.tfo
            || node.mptcp
            || !node.server.is_empty()
            || node.port != 0
        {
            return Err(error());
        }
        TailRoutes::from_peers([], false, None, Some(suffix)).map_err(|_| error())?;
        let private = key()?;
        let cfg = ControlConfig {
            machine_private: key()?,
            node_public: PublicKey::from(&StaticSecret::from(*private)).to_bytes(),
            control_url: control_url.clone(),
            hostname: hostname.clone(),
            auth_key: Zeroizing::new(
                auth_key
                    .clone()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(error)?,
            ),
            endpoints: vec![],
        };
        let feed = Feed::default();
        Ok((
            Self {
                feed: feed.clone(),
                key: private,
                suffix: suffix.trim_end_matches('.').to_ascii_lowercase(),
                accept_routes: *accept_routes,
                exit: exit_node.clone(),
                magic: *magic_dns,
                udp: node.udp,
                owner: watch::channel(()).0,
                cached: Mutex::default(),
            },
            cfg,
            feed,
        ))
    }

    pub(crate) fn owns_name(&self, name: &str) -> bool {
        in_zone(name, &self.suffix)
    }
    fn generation(
        &self,
        snapshot: Arc<ControlSnapshot>,
        updates: ControlUpdates,
    ) -> Result<Generation, DialFailure> {
        let local = &snapshot.local_addresses;
        let ipv4 = local
            .iter()
            .find_map(|ip| match ip {
                IpAddr::V4(v) if overlay(*ip) => Some(*v),
                _ => None,
            })
            .ok_or_else(denied)?;
        let ipv6 = local.iter().find_map(|ip| match ip {
            IpAddr::V6(v) if overlay(*ip) => Some(*v),
            _ => None,
        });
        let magic = self.magic
            && snapshot.dns_config.get("Proxied").and_then(|v| v.as_bool()) == Some(true);
        let suffix = snapshot
            .local_name
            .trim_end_matches('.')
            .split_once('.')
            .map(|(_, suffix)| suffix)
            .filter(|s| self.owns_name(s) && magic);
        let routes = TailRoutes::from_peers(
            snapshot.peers.iter().map(|p| PublishedPeer {
                id: &p.stable_id,
                dns_name: &p.name,
                addresses: &p.addresses,
                primary_routes: &p.primary_routes,
                exit_ipv4: p
                    .exit_routes
                    .iter()
                    .any(|n| matches!(n, IpNet::V4(_)) && n.prefix_len() == 0),
                exit_ipv6: p
                    .exit_routes
                    .iter()
                    .any(|n| matches!(n, IpNet::V6(_)) && n.prefix_len() == 0),
            }),
            self.accept_routes,
            self.exit.as_deref(),
            suffix,
        )
        .map_err(|_| denied())?;
        let mut peers = HashMap::new();
        for p in &snapshot.peers {
            if p.addresses.iter().any(|ip| local.contains(ip)) {
                return Err(denied());
            }
            let Some(endpoint) = p.endpoints.iter().copied().find(|e| usable_endpoint(*e)) else {
                continue;
            };
            let mut allowed_ips: Vec<IpNet> =
                p.addresses.iter().copied().map(IpNet::from).collect();
            if self.accept_routes {
                allowed_ips.extend(
                    p.primary_routes
                        .iter()
                        .filter(|r| r.prefix_len() != 0)
                        .copied(),
                );
            }
            if self.exit.as_ref() == Some(&p.stable_id) {
                allowed_ips.extend(
                    p.exit_routes
                        .iter()
                        .filter(|r| r.prefix_len() == 0)
                        .copied(),
                );
            }
            if allowed_ips.is_empty() {
                continue;
            }
            let config = OutboundPeerConfig {
                endpoint,
                ipv4,
                ipv6,
                allowed_ips,
                mtu: 1280,
                keepalive_secs: 0,
                private_key: self.key.clone(),
                public_key: p.public_key,
                preshared_key: None,
                reserved: None,
                amnezia: None,
            };
            peers.insert(
                p.stable_id.clone(),
                WireGuardOutbound::controlled(
                    config,
                    self.udp,
                    updates.clone(),
                    self.owner.subscribe(),
                ),
            );
        }
        let rules = snapshot
            .packet_filter
            .iter()
            .filter_map(|value| serde_json::from_value(value.clone()).ok())
            .collect();
        Ok(Generation {
            snapshot,
            routes,
            peers,
            rules,
        })
    }
    fn current<T>(
        &self,
        read: impl FnOnce(&Generation) -> Result<T, DialFailure>,
    ) -> Result<T, DialFailure> {
        let mut cache = self.cached.lock();
        let mut rx = self.feed.get().ok_or_else(denied)?.clone();
        if rx.has_changed().is_err() {
            *cache = None;
            return Err(denied());
        }
        let snapshot = rx.borrow_and_update().clone();
        let Some(snapshot) = snapshot else {
            *cache = None;
            return Err(denied());
        };
        if !cache
            .as_ref()
            .is_some_and(|g| Arc::ptr_eq(&g.snapshot, &snapshot))
        {
            *cache = None;
            *cache = Some(self.generation(snapshot, rx.clone())?);
        }
        let result = read(cache.as_ref().ok_or_else(denied)?);
        if !matches!(rx.has_changed(), Ok(false)) {
            return Err(denied());
        }
        result
    }
    pub(crate) fn addresses(&self, name: &str) -> Vec<IpAddr> {
        self.current(|g| Ok(g.routes.lookup_name(name).unwrap_or_default().to_vec()))
            .unwrap_or_default()
    }
    fn authorize(
        &self,
        target: TargetAddr<'_>,
        proto: u8,
    ) -> Result<(WireGuardOutbound, SocketAddr), DialFailure> {
        if target.port == 0 || (proto == 17 && !self.udp) {
            return Err(denied());
        }
        self.current(|g| {
            let ip = match target.host {
                TargetHost::Ip(ip) => ip.to_canonical(),
                TargetHost::Domain(name) => *g
                    .routes
                    .lookup_name(name)
                    .and_then(|ips| ips.first())
                    .ok_or_else(denied)?,
            };
            let remote = SocketAddr::new(ip, target.port);
            let peer = g
                .routes
                .peer_for(ip)
                .and_then(|id| g.peers.get(id))
                .ok_or_else(denied)?;
            let local = peer.local_ip(remote)?;
            if g.snapshot.local_addresses.contains(&ip)
                || !g.rules.iter().any(|r| r.permits(local, remote, proto))
            {
                return Err(denied());
            }
            Ok((peer.clone(), remote))
        })
    }
    pub(crate) async fn tcp(
        &self,
        target: TargetAddr<'_>,
        routed_ip: Option<IpAddr>,
        protector: Option<&crate::bootstrap::SocketProtector>,
    ) -> Result<BoxStream, DialFailure> {
        let (peer, remote) = self.authorize(target, 6)?;
        if routed_ip.is_some_and(|ip| ip.to_canonical() != remote.ip()) {
            return Err(denied());
        }
        peer.connect_tcp(remote, outer(&peer, protector)).await
    }
    pub(crate) async fn udp(
        &self,
        target: TargetAddr<'_>,
        routed_ip: Option<IpAddr>,
        protector: Option<&crate::bootstrap::SocketProtector>,
    ) -> Result<TunnelUdp, DialFailure> {
        let (peer, remote) = self.authorize(target, 17)?;
        if routed_ip.is_some_and(|ip| ip.to_canonical() != remote.ip()) {
            return Err(denied());
        }
        peer.connect_udp(remote, outer(&peer, protector)).await
    }
}
async fn outer(
    peer: &WireGuardOutbound,
    protector: Option<&crate::bootstrap::SocketProtector>,
) -> Result<(OuterSocket, IpAddr), DialFailure> {
    let endpoint = peer
        .upstream_endpoint()
        .direct_socket_addr()
        .ok_or_else(denied)?;
    crate::runtime::connect_udp(endpoint, protector)
        .await
        .map(|sock| (OuterSocket::direct(sock), endpoint.ip()))
        .map_err(|_| DialFailure::general())
}
pub(crate) fn in_zone(name: &str, suffix: &str) -> bool {
    let normalized = name.trim_end_matches('.').to_ascii_lowercase();
    normalized == suffix
        || normalized
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix.ends_with('.'))
}
pub(crate) fn overlay(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v) => v.octets()[0] == 100 && (64..128).contains(&v.octets()[1]),
        IpAddr::V6(v) => v.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}
fn usable_endpoint(e: SocketAddr) -> bool {
    let ip = e.ip().to_canonical();
    e.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_loopback()
        && !overlay(ip)
        && !matches!(ip,IpAddr::V4(v) if v.is_broadcast() || v.octets()[0]==0)
}

/// smoltcp validates the transport header and checksum. Exclude fragments and
/// extension headers before using ports to identify an authorized flow.
pub(crate) fn packet_tuple(packet: &[u8]) -> Option<(u8, SocketAddr, SocketAddr)> {
    let (proto, src, dst, offset) = match packet.first()? >> 4 {
        4 if packet.len() >= 24
            && packet[0] == 0x45
            && packet[6] & !0x40 == 0
            && packet[7] == 0 =>
        {
            (
                packet[9],
                IpAddr::from(<[u8; 4]>::try_from(&packet[12..16]).ok()?),
                IpAddr::from(<[u8; 4]>::try_from(&packet[16..20]).ok()?),
                20,
            )
        }
        6 if packet.len() >= 44 => (
            packet[6],
            IpAddr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?),
            IpAddr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?),
            40,
        ),
        _ => return None,
    };
    matches!(proto, 6 | 17).then(|| {
        (
            proto,
            SocketAddr::new(
                src,
                u16::from_be_bytes([packet[offset], packet[offset + 1]]),
            ),
            SocketAddr::new(
                dst,
                u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]),
            ),
        )
    })
}

#[cfg(test)]
mod tests;
