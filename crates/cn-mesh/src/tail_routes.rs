//! Routing and MagicDNS indexes built from a complete authenticated netmap.
use ipnet::IpNet;
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

/// The control adapter supplies only verified peer addresses and primary subnet routes.
pub struct PublishedPeer<'a> {
    pub id: &'a str,
    pub dns_name: &'a str,
    pub addresses: &'a [IpAddr],
    pub primary_routes: &'a [IpNet],
    pub exit_ipv4: bool,
    pub exit_ipv6: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum MapError {
    ConflictingRoute,
    DuplicatePeer,
    InvalidName,
    InvalidAddress,
}

#[derive(Default)]
pub struct TailRoutes {
    hosts: HashMap<IpAddr, String>,
    subnets: HashMap<IpNet, String>,
    names: HashMap<String, Vec<IpAddr>>,
    exit_v4: Option<String>,
    exit_v6: Option<String>,
}

fn name_key(fqdn: &str) -> Option<String> {
    let name = fqdn.strip_suffix('.').unwrap_or(fqdn);
    (name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then(|| name.to_ascii_lowercase())
}

fn is_overlay(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [first, second, ..] = ip.octets();
            first == 100 && (64..128).contains(&second)
        }
        IpAddr::V6(ip) => ip.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

impl TailRoutes {
    /// Construct a replacement snapshot. A removed peer, subnet, or exit grant disappears
    /// together with its DNS records when the caller publishes the returned table.
    pub fn from_peers<'a>(
        peers: impl IntoIterator<Item = PublishedPeer<'a>>,
        accept_routes: bool,
        selected_exit: Option<&str>,
        magic_dns_suffix: Option<&str>,
    ) -> Result<Self, MapError> {
        let suffix = magic_dns_suffix
            .map(|s| name_key(s).ok_or(MapError::InvalidName))
            .transpose()?;
        let mut table = Self::default();
        let mut ids = HashSet::new();
        for peer in peers {
            if peer.id.is_empty() || !ids.insert(peer.id) {
                return Err(MapError::DuplicatePeer);
            }
            for &address in peer.addresses {
                if !is_overlay(address) {
                    return Err(MapError::InvalidAddress);
                }
                if table.hosts.insert(address, peer.id.to_owned()).is_some() {
                    return Err(MapError::ConflictingRoute);
                }
            }
            if let Some(suffix) = &suffix {
                if !peer.dns_name.is_empty() {
                    let name = name_key(peer.dns_name).ok_or(MapError::InvalidName)?;
                    if name
                        .strip_suffix(suffix)
                        .is_some_and(|prefix| prefix.ends_with('.'))
                        && table.names.insert(name, peer.addresses.to_vec()).is_some()
                    {
                        return Err(MapError::DuplicatePeer);
                    }
                }
            }
            if accept_routes {
                for route in peer.primary_routes.iter().filter(|r| r.prefix_len() != 0) {
                    if table
                        .subnets
                        .insert(route.trunc(), peer.id.to_owned())
                        .is_some()
                    {
                        return Err(MapError::ConflictingRoute);
                    }
                }
            }
            if selected_exit == Some(peer.id) {
                table.exit_v4 = peer.exit_ipv4.then(|| peer.id.to_owned());
                table.exit_v6 = peer.exit_ipv6.then(|| peer.id.to_owned());
            }
        }
        Ok(table)
    }

    pub fn peer_for(&self, target: IpAddr) -> Option<&str> {
        let target = target.to_canonical();
        if is_overlay(target) {
            return self.hosts.get(&target).map(String::as_str);
        }
        if target.is_unspecified() || target.is_loopback() || target.is_multicast() {
            return None;
        }
        let (bits, exit) = match target {
            IpAddr::V4(ip) if ip.is_broadcast() || ip.is_link_local() => return None,
            IpAddr::V4(_) => (32, &self.exit_v4),
            IpAddr::V6(ip) if ip.segments()[0] & 0xffc0 == 0xfe80 => return None,
            IpAddr::V6(_) => (128, &self.exit_v6),
        };
        for prefix in (1..=bits).rev() {
            let route = IpNet::new(target, prefix).ok()?.trunc();
            if let Some(id) = self.subnets.get(&route) {
                return Some(id);
            }
        }
        exit.as_deref()
    }

    pub fn lookup_name(&self, fqdn: &str) -> Option<&[IpAddr]> {
        self.names.get(&name_key(fqdn)?).map(Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_and_names_follow_control_grants_and_withdrawals() {
        let ips = [
            "100.64.0.7".parse().unwrap(),
            "fd7a:115c:a1e0::7".parse().unwrap(),
        ];
        let routes = ["10.3.0.0/16".parse().unwrap(), "::/0".parse().unwrap()];
        let other = ["10.0.0.0/8".parse().unwrap()];
        let peer = || PublishedPeer {
            id: "peer",
            dns_name: "peer.mesh.ts.net.",
            addresses: &ips,
            primary_routes: &routes,
            exit_ipv4: false,
            exit_ipv6: false,
        };
        let gateway = || PublishedPeer {
            id: "gateway",
            dns_name: "",
            addresses: &[],
            primary_routes: &other,
            exit_ipv4: true,
            exit_ipv6: false,
        };
        let table = TailRoutes::from_peers(
            [peer(), gateway()],
            true,
            Some("gateway"),
            Some("mesh.ts.net"),
        )
        .unwrap();
        let route = |ip: &str| table.peer_for(ip.parse().unwrap());
        assert_eq!(route("100.64.0.7"), Some("peer"));
        assert_eq!(route("100.64.0.8"), None);
        assert_eq!(route("10.3.4.5"), Some("peer"));
        assert_eq!(route("10.4.4.5"), Some("gateway"));
        assert_eq!(route("192.0.2.1"), Some("gateway"));
        assert_eq!(route("2001:db8::1"), None);
        assert_eq!(route("127.0.0.1"), None);
        assert_eq!(table.lookup_name("PEER.mesh.ts.net"), Some(&ips[..]));
        let replaced =
            TailRoutes::from_peers([gateway()], false, None, Some("mesh.ts.net")).unwrap();
        assert_eq!(replaced.lookup_name("peer.mesh.ts.net"), None);
        for ip in ["100.64.0.7", "10.4.4.5", "192.0.2.1"] {
            assert_eq!(replaced.peer_for(ip.parse().unwrap()), None);
        }
    }
}
