//! Validated WireGuard peer settings. No system routes are installed here.
use crate::model::{AmneziaWgOpts, OutboundNode, OutboundSettings};
use base64::{engine::general_purpose::STANDARD, Engine};
use ipnet::{IpNet, Ipv4Net};
use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
};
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

/// Validated settings for a single outbound WireGuard peer.
///
/// `allowed_ips` must be explicit and nonempty. The IR represents an omitted
/// list as empty, so neither case silently grants a default route.
/// The caller handles any `OutboundNode::dialer_proxy`, using the same fixed
/// numeric endpoint with or without a detour.
pub struct OutboundPeerConfig {
    pub endpoint: SocketAddr,
    pub ipv4: Ipv4Addr,
    pub ipv6: Option<Ipv6Addr>,
    pub allowed_ips: Vec<IpNet>,
    pub mtu: u16,
    pub keepalive_secs: u16,
    pub private_key: Zeroizing<[u8; 32]>,
    pub public_key: [u8; 32],
    pub preshared_key: Option<Zeroizing<[u8; 32]>>,
    pub reserved: Option<[u8; 3]>,
    pub amnezia: Option<AmneziaWgOpts>,
}

impl fmt::Debug for OutboundPeerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundPeerConfig").finish_non_exhaustive()
    }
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

fn unicast_v4(addr: Ipv4Addr) -> bool {
    matches!(addr.octets()[0], 1..=223)
}

fn unicast_v6(addr: Ipv6Addr) -> bool {
    !addr.is_unspecified() && !addr.is_multicast() && addr.to_ipv4_mapped().is_none()
}

fn local_addr(value: &str) -> Option<IpAddr> {
    if value.contains('/') {
        // `addr()` preserves the supplied interface host bits.
        value.parse::<IpNet>().ok().map(|net| net.addr())
    } else {
        value.parse().ok()
    }
}

impl TryFrom<&OutboundNode> for OutboundPeerConfig {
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
        if node.tls.is_some()
            || node.tfo
            || node.mptcp
            || node.interface_name.is_some()
            || node.routing_mark.is_some()
        {
            return Err(ConfigError("unsupported WireGuard outbound options"));
        }

        // `server` and `port` are separate fields. Brackets are accepted for IPv6 only.
        let outer = match node
            .server
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        {
            Some(host) => host.parse::<Ipv6Addr>().map(IpAddr::V6),
            None => node.server.parse::<IpAddr>(),
        }
        .map_err(|_| ConfigError("expected a numeric WireGuard server"))?;
        let valid_outer = match outer {
            IpAddr::V4(addr) => unicast_v4(addr),
            // Link-local IPv6 endpoints require a scope ID, which the IR cannot supply.
            IpAddr::V6(addr) => unicast_v6(addr) && (addr.segments()[0] & 0xffc0 != 0xfe80),
        };
        if !valid_outer || node.port == 0 {
            return Err(ConfigError("invalid outer endpoint"));
        }

        let ipv4 = match local_addr(local_ipv4) {
            Some(IpAddr::V4(addr)) if unicast_v4(addr) => addr,
            _ => return Err(ConfigError("invalid IPv4 interface")),
        };
        let ipv6 = local_ipv6
            .as_deref()
            .map(|value| match local_addr(value) {
                Some(IpAddr::V6(addr)) if unicast_v6(addr) => Ok(addr),
                _ => Err(ConfigError("invalid IPv6 interface")),
            })
            .transpose()?;
        let minimum_mtu: u16 = if ipv6.is_some() { 1280 } else { 576 };
        if !(minimum_mtu..=9000).contains(mtu) {
            return Err(ConfigError("invalid WireGuard MTU"));
        }

        if allowed_ips.is_empty() {
            return Err(ConfigError("expected explicit nonempty allowed-ips"));
        }
        let allowed_ips = allowed_ips
            .iter()
            .map(|value| {
                let net = value
                    .parse::<IpNet>()
                    .map_err(|_| ConfigError("invalid allowed-ips CIDR"))?;
                if matches!(net, IpNet::V6(_)) && ipv6.is_none() {
                    return Err(ConfigError("IPv6 allowed-ips require an IPv6 interface"));
                }
                Ok(net.trunc())
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            endpoint: SocketAddr::new(outer, node.port),
            ipv4,
            ipv6,
            allowed_ips,
            mtu: *mtu,
            keepalive_secs: *keepalive_secs,
            private_key: key(private_key, "invalid private-key")?,
            public_key: *key(peer_public_key, "invalid public-key")?,
            preshared_key: preshared_key
                .as_deref()
                .map(|s| key(s, "invalid pre-shared-key"))
                .transpose()?,
            reserved: *reserved,
            amnezia: amnezia.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        clash::import_clash_yaml, export::export_clash_yaml, model::ProtocolKind,
        singbox::export_singbox_json,
    };

    fn yaml(route: Option<&str>, extra: &str) -> String {
        let routes = route.map_or_else(String::new, |route| {
            let items: Vec<_> = route.split_terminator(',').collect();
            format!("    allowed-ips: {}\n", serde_json::to_string(&items).unwrap())
        });
        format!(
            "proxies:\n  - name: office\n    type: wireguard\n    server: 192.0.2.1\n    port: 51820\n    private-key: {}\n    public-key: {}\n    ip: 10.0.0.2/32\n{routes}{extra}",
            STANDARD.encode([11; 32]), STANDARD.encode([29; 32])
        )
    }

    fn profile(route: &str, extra: &str) -> OutboundNode {
        import_clash_yaml(&yaml(Some(route), extra))
            .unwrap()
            .nodes
            .pop()
            .unwrap()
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

    #[test]
    fn outbound_preserves_local_host_addresses_and_requires_a_numeric_server() {
        let fixture = yaml(
            Some("10.42.0.5/16,::/0"),
            &format!(
                "    ipv6: fd00:1234::7/64\n    dialer-proxy: DIRECT\n    udp: true\n    mtu: 1280\n    persistent-keepalive: 25\n    pre-shared-key: {}\n",
                STANDARD.encode([42; 32])
            ),
        )
        .replace("10.0.0.2/32", "10.0.0.2/24")
        .replace("192.0.2.1", "'[2001:db8::1]'");
        let p = import_clash_yaml(&fixture).unwrap();
        let mut node = p.find_node("office").unwrap().clone();
        let cfg = OutboundPeerConfig::try_from(&node).unwrap();
        assert_eq!(cfg.endpoint.to_string(), "[2001:db8::1]:51820");
        assert_eq!(cfg.ipv4.to_string(), "10.0.0.2");
        assert_eq!(cfg.ipv6.unwrap().to_string(), "fd00:1234::7");
        assert_eq!(cfg.allowed_ips[0].to_string(), "10.42.0.0/16");
        assert_eq!(cfg.allowed_ips[1].to_string(), "::/0");
        assert_eq!((cfg.mtu, cfg.keepalive_secs), (1280, 25));
        assert_eq!(*cfg.private_key, [11; 32]);
        assert_eq!(cfg.public_key, [29; 32]);
        assert_eq!(*cfg.preshared_key.unwrap(), [42; 32]);

        for host in ["secret.example", "0.0.0.0", "ff02::1", "fe80::1", "[::]:9"] {
            node.server = host.into();
            let err = OutboundPeerConfig::try_from(&node).unwrap_err();
            assert!(!format!("{err} {err:?}").contains(host));
        }
        node.server = "2001:db8::1".into();
        node.port = 0;
        assert_eq!(
            OutboundPeerConfig::try_from(&node).unwrap_err().to_string(),
            "invalid outer endpoint"
        );
    }

    #[test]
    fn outbound_rejects_invalid_routes_interfaces_and_mtus() {
        for route in [None, Some("")] {
            let p = import_clash_yaml(&yaml(route, "")).unwrap();
            let err = OutboundPeerConfig::try_from(p.find_node("office").unwrap()).unwrap_err();
            assert_eq!(err.to_string(), "expected explicit nonempty allowed-ips");
        }
        for route in ["0.0.0.0/33", "10.0.0.9", "::/0"] {
            assert!(OutboundPeerConfig::try_from(&profile(route, "")).is_err());
        }
        for ipv4 in ["10.0.0.2/33", "10.0.0.2/24/32", "0.0.0.0", "ff02::1"] {
            let fixture = yaml(Some("0.0.0.0/0"), "").replace("10.0.0.2/32", ipv4);
            let p = import_clash_yaml(&fixture).unwrap();
            let err = OutboundPeerConfig::try_from(p.find_node("office").unwrap()).unwrap_err();
            assert_eq!(err.to_string(), "invalid IPv4 interface");
        }
        for ipv6 in ["'::'", "fd00::7/129", "ff02::1", "192.0.2.1/32"] {
            let n = profile("0.0.0.0/0", &format!("    ipv6: {ipv6}\n"));
            let err = OutboundPeerConfig::try_from(&n).unwrap_err();
            assert_eq!(err.to_string(), "invalid IPv6 interface");
        }
        for (mtu, ipv6, valid) in [
            (575, "", false),
            (576, "", true),
            (1279, "    ipv6: fd00::2\n", false),
            (1280, "    ipv6: fd00::2\n", true),
            (9000, "", true),
            (9001, "", false),
        ] {
            let n = profile("0.0.0.0/0", &format!("{ipv6}    mtu: {mtu}\n"));
            assert_eq!(OutboundPeerConfig::try_from(&n).is_ok(), valid);
        }
    }

    #[test]
    fn outbound_rejects_unsupported_options_and_redacts_credentials() {
        let base = profile("0.0.0.0/0", "");
        for update in [
            (|n: &mut OutboundNode| n.tls = Some(Default::default())) as fn(&mut OutboundNode),
            |n| n.tfo = true,
            |n| n.mptcp = true,
            |n| n.interface_name = Some("private-interface".into()),
            |n| n.routing_mark = Some(0),
        ] {
            let mut node = base.clone();
            update(&mut node);
            let err = OutboundPeerConfig::try_from(&node).unwrap_err();
            assert_eq!(err.to_string(), "unsupported WireGuard outbound options");
        }
        let psk = STANDARD.encode([42; 32]);
        let fixture = yaml(Some("0.0.0.0/0"), &format!("    pre-shared-key: {psk}\n"));
        for (field, valid, invalid) in [
            ("private-key", STANDARD.encode([11; 32]), "private-fixture".into()),
            ("public-key", STANDARD.encode([29; 32]), STANDARD.encode([0; 32])),
            ("pre-shared-key", psk, STANDARD.encode([7; 31])),
        ] {
            let invalid_yaml = fixture.replace(
                &format!("{field}: {valid}"),
                &format!("{field}: {invalid}"),
            );
            let p = import_clash_yaml(&invalid_yaml).unwrap();
            let err = OutboundPeerConfig::try_from(p.find_node("office").unwrap()).unwrap_err();
            assert_eq!(err.to_string(), format!("invalid {field}"));
            assert!(!format!("{err} {err:?}").contains(&invalid));
        }
        assert_eq!(
            format!("{:?}", OutboundPeerConfig::try_from(&base).unwrap()),
            "OutboundPeerConfig { .. }"
        );
    }

    const AWG: &str = "    amnezia-wg-option:\n      jc: 3\n      jmin: 25\n      jmax: 70\n      s1: 15\n      s2: 20\n      h1: 101\n      h2: 102\n      h3: 103\n      h4: 104\n";

    #[test]
    fn clash_round_trips_awg_and_warp_and_singbox_rejects_awg() {
        let awg = import_clash_yaml(&yaml(Some("10.0.0.3/32"), AWG)).unwrap();
        let node = awg.find_node("office").unwrap();
        assert_eq!(node.kind(), ProtocolKind::AmneziaWg);
        assert!(SplitPeerConfig::try_from(node).is_err());
        let opts = OutboundPeerConfig::try_from(node).unwrap().amnezia.unwrap();
        assert_eq!((opts.jc, opts.s2, opts.h4), (3, 20, 104));
        let serialized = export_clash_yaml(&awg).unwrap();
        assert!(serialized.contains("amnezia-wg-option:"));
        assert_eq!(import_clash_yaml(&serialized).unwrap().nodes, awg.nodes);
        assert!(export_singbox_json(&awg)
            .unwrap_err()
            .path
            .ends_with(".amnezia"));

        let warp =
            import_clash_yaml(&yaml(Some("0.0.0.0/0"), "    reserved: [1, 0, 255]\n")).unwrap();
        let node = warp.find_node("office").unwrap();
        assert_eq!(node.kind(), ProtocolKind::WireGuard);
        let cfg = OutboundPeerConfig::try_from(node).unwrap();
        assert_eq!(cfg.reserved, Some([1, 0, 255]));
        let serialized = export_clash_yaml(&warp).unwrap();
        assert_eq!(import_clash_yaml(&serialized).unwrap().nodes, warp.nodes);
    }

    #[test]
    fn clash_rejects_unrepresentable_awg_syntax_with_redacted_errors() {
        for extra in [
            AWG.replace("h1: 101", "h1: '101-999'"),
            AWG.replace("      h4: 104\n", ""),
            format!("{AWG}      i1: private-signature\n"),
        ] {
            let err = import_clash_yaml(&yaml(Some("0.0.0.0/0"), &extra)).unwrap_err();
            assert!(err.path.starts_with("proxies[0].amnezia-wg-option"));
            assert!(!format!("{err} {err:?}").contains("private-signature"));
        }
    }
}
