//! Validated settings for a single IPv4 host route; no system routes are installed here.
use crate::model::{OutboundNode, OutboundSettings};
use base64::{engine::general_purpose::STANDARD, Engine};
use ipnet::Ipv4Net;
use std::net::{Ipv4Addr, SocketAddrV4};
use thiserror::Error;
use zeroize::Zeroizing;

pub struct SplitPeerConfig {
    pub endpoint: SocketAddrV4,
    pub interface: Ipv4Addr,
    pub route: Ipv4Net,
    pub mtu: u16,
    pub keepalive_secs: u16,
    pub private_key: Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
    pub preshared_key: Option<Zeroizing<[u8; 32]>>,
}

#[derive(Debug, Error, PartialEq, Eq)]
#[error("{0}")]
pub struct ConfigError(&'static str);

fn key(value: &str, field: &'static str) -> Result<Zeroizing<[u8; 32]>, ConfigError> {
    let mut bytes = Zeroizing::new([0; 32]);
    if value.len() != 44
        || STANDARD.decode_slice(value, &mut bytes[..]).ok() != Some(32)
        || bytes.iter().all(|b| *b == 0)
    {
        return Err(ConfigError(field));
    }
    Ok(bytes)
}

fn host_route(value: &str, field: &'static str) -> Result<Ipv4Net, ConfigError> {
    let net: Ipv4Net = value.parse().map_err(|_| ConfigError(field))?;
    if net.prefix_len() != 32 || !net.addr().is_private() {
        return Err(ConfigError(field));
    }
    Ok(net)
}

impl TryFrom<&OutboundNode> for SplitPeerConfig {
    type Error = ConfigError;
    fn try_from(node: &OutboundNode) -> Result<Self, Self::Error> {
        let OutboundSettings::WireGuard {
            private_key,
            peer_public_key,
            preshared_key,
            local_ipv4,
            local_ipv6,
            allowed_ips,
            mtu,
            keepalive_secs,
            reserved,
            amnezia,
        } = &node.settings
        else {
            return Err(ConfigError("expected a WireGuard node"));
        };
        if local_ipv6.is_some()
            || reserved.is_some()
            || amnezia.is_some()
            || node.tls.is_some()
            || node.tfo
            || node.mptcp
            || node.dialer_proxy.is_some()
            || node.interface_name.is_some()
            || node.routing_mark.is_some()
        {
            return Err(ConfigError("unsupported split-tunnel options"));
        }
        let outer: Ipv4Addr = node
            .server
            .parse()
            .map_err(|_| ConfigError("expected fixed IPv4 server"))?;
        if outer.octets()[0] == 0 || outer.octets()[0] >= 224 || node.port == 0 {
            return Err(ConfigError("invalid outer endpoint"));
        }
        let interface = if local_ipv4.contains('/') {
            host_route(local_ipv4, "expected private IPv4 interface /32")?.addr()
        } else {
            local_ipv4
                .parse::<Ipv4Addr>()
                .map_err(|_| ConfigError("invalid IPv4 interface"))?
        };
        if !interface.is_private() {
            return Err(ConfigError("expected private IPv4 interface"));
        }
        let [value] = allowed_ips.as_slice() else {
            return Err(ConfigError("expected exactly one allowed host route"));
        };
        let route = host_route(value, "expected private IPv4 /32 route")?;
        if route.addr() == interface || route.contains(&outer) || interface == outer {
            return Err(ConfigError(
                "endpoint, local address and routed host must be distinct",
            ));
        }
        if !(68..=65475).contains(mtu) {
            return Err(ConfigError("invalid WireGuard MTU"));
        }
        Ok(Self {
            endpoint: SocketAddrV4::new(outer, node.port),
            interface,
            route,
            mtu: *mtu,
            keepalive_secs: *keepalive_secs,
            private_key: key(private_key, "invalid private-key")?,
            public_key: *key(peer_public_key, "invalid public-key")?,
            preshared_key: preshared_key
                .as_deref()
                .map(|s| key(s, "invalid pre-shared-key"))
                .transpose()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clash::import_clash_yaml;
    fn profile(route: &str, extra: &str) -> OutboundNode {
        let routes: Vec<_> = route.split_terminator(',').collect();
        let routes = serde_json::to_string(&routes).unwrap();
        let fixture = format!(
            "proxies:\n  - name: office\n    type: wireguard\n    server: 192.0.2.1\n    port: 51820\n    private-key: {}\n    public-key: {}\n    ip: 10.0.0.2/32\n    allowed-ips: {routes}\n{extra}",
            STANDARD.encode([11; 32]), STANDARD.encode([29; 32])
        );
        import_clash_yaml(&fixture).unwrap().nodes.pop().unwrap()
    }
    #[test]
    fn builds_only_the_requested_host_route() {
        let n = profile("10.0.0.3/32", "    persistent-keepalive: 25\n");
        let c = SplitPeerConfig::try_from(&n).unwrap();
        assert_eq!(c.endpoint.to_string(), "192.0.2.1:51820");
        assert_eq!(c.interface.to_string(), "10.0.0.2");
        assert_eq!(c.route.to_string(), "10.0.0.3/32");
        assert_eq!((c.mtu, c.keepalive_secs), (1420, 25));
        assert_eq!(&c.private_key[..], &[11; 32]);
    }
    #[test]
    fn rejects_unsafe_or_unsupported_routes_after_import() {
        for r in [
            "0.0.0.0/0",
            "10.0.0.0/24",
            "10.0.0.2/32",
            "::1/128",
            "",
            "10.0.0.3/32,10.0.0.4/32",
        ] {
            assert!(SplitPeerConfig::try_from(&profile(r, "")).is_err());
        }
        for extra in [
            "    ipv6: fd00::1/128",
            "    reserved: [1,2,3]",
            "    mtu: 67",
        ] {
            assert!(SplitPeerConfig::try_from(&profile("10.0.0.3/32", extra)).is_err());
        }
        for host in ["vpn.example", "10.0.0.3", "10.0.0.2"] {
            let mut n = profile("10.0.0.3/32", "");
            n.server = host.into();
            assert!(SplitPeerConfig::try_from(&n).is_err());
        }
    }
    #[test]
    fn invalid_secrets_are_not_exposed_in_diagnostics() {
        for invalid in [
            String::from("private-fixture"),
            STANDARD.encode([0; 32]),
            STANDARD.encode([7; 31]),
        ] {
            let n = profile("10.0.0.3/32", &format!("    pre-shared-key: {invalid}"));
            let error = SplitPeerConfig::try_from(&n).err().unwrap();
            assert_eq!(error.to_string(), "invalid pre-shared-key");
            assert!(!format!("{error:?}").contains(&invalid));
        }
    }
}
