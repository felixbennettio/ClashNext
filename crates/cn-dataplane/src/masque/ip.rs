//! RFC 9484 request scope, address assignment and packet authorization.

use super::{
    get_varint, timed_out, Incoming, MasqueChannel, MasqueUpstream, Protocol, Uri,
    HANDSHAKE_TIMEOUT,
};
use crate::{
    bootstrap::SocketProtector,
    outbound::DialFailure,
    protocols::BoxStream,
    telemetry::FailureKind,
    tun::IpPacket,
    wg_outbound::{IpStack, TunnelUdp},
    Reply,
};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::time::timeout;

const ADDRESS_ASSIGN: u64 = 1;
const ADDRESS_REQUEST: u64 = 2;
const ROUTE_ADVERTISEMENT: u64 = 3;
const REQUEST_ID: u8 = 1;
const MAX_ENTRIES: usize = 64;
pub(crate) const MTU: usize = 1280;
const TCP: u8 = 6;
const UDP: u8 = 17;

impl MasqueUpstream {
    pub(crate) async fn connect_ip_tcp(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: SocketAddr,
    ) -> Result<BoxStream, DialFailure> {
        let tunnel = self.open_ip(remote, protector, target, TCP).await?;
        IpStack::open_masque_tcp(tunnel, target).await
    }

    pub(crate) async fn connect_ip_udp(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: SocketAddr,
    ) -> Result<TunnelUdp, DialFailure> {
        if !self.udp_enabled {
            return Err(denied());
        }
        let tunnel = self.open_ip(remote, protector, target, UDP).await?;
        IpStack::open_masque_udp(tunnel, target).await
    }

    async fn open_ip(
        &self,
        remote: SocketAddr,
        protector: Option<&SocketProtector>,
        target: SocketAddr,
        protocol: u8,
    ) -> Result<ConnectIpTunnel, DialFailure> {
        if !self.connect_ip || target.port() == 0 || !unicast(target.ip()) {
            return Err(denied());
        }
        let uri = expand_uri(&self.template, Some((target.ip(), protocol)))
            .ok_or_else(DialFailure::protocol)?;
        timeout(HANDSHAKE_TIMEOUT, async {
            let channel = self
                .connect(remote, protector, uri, Protocol::CONNECT_IP)
                .await?;
            ConnectIpTunnel::negotiate(channel, target, protocol).await
        })
        .await
        .map_err(|_| timed_out())?
    }
}

pub(super) fn expand_uri(template: &str, scope: Option<(IpAddr, u8)>) -> Option<Uri> {
    if template.len() > 4096
        || template.contains('#')
        || !template.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let (authority, _) = template.strip_prefix("https://")?.split_once('/')?;
    if authority.is_empty() || authority.contains(['@', '{', '}', '?']) {
        return None;
    }
    let (target, protocol) = scope.unwrap_or((Ipv4Addr::new(192, 0, 2, 1).into(), TCP));
    let target = target.to_string().replace(':', "%3A");
    let uri = template
        .replace("{target}", &target)
        .replace("{ipproto}", &protocol.to_string());
    if uri.contains(['{', '}']) {
        return None;
    }
    uri.parse::<Uri>().ok().filter(|uri| uri.host().is_some())
}

pub(crate) struct ConnectIpTunnel {
    channel: MasqueChannel,
    state: RouteState,
    local: IpAddr,
    target: SocketAddr,
    protocol: u8,
}

impl ConnectIpTunnel {
    async fn negotiate(
        channel: MasqueChannel,
        target: SocketAddr,
        protocol: u8,
    ) -> Result<Self, DialFailure> {
        let mut request = vec![REQUEST_ID, if target.is_ipv4() { 4 } else { 6 }];
        let width = if target.is_ipv4() { 4 } else { 16 };
        request.resize(width + 2, 0);
        request.push((width * 8) as u8);
        channel.send_capsule(ADDRESS_REQUEST, &request).await?;

        let mut state = RouteState::default();
        let local = loop {
            if let Incoming::Capsule(kind, body) = channel.recv().await? {
                state.apply(kind, &body)?;
                if let (Some(assignments), Some(routes)) = (&state.assignments, &state.routes) {
                    if !routes
                        .iter()
                        .any(|route| route.allows(target.ip(), protocol))
                    {
                        return Err(denied());
                    }
                    if let Some(local) = assignments
                        .iter()
                        .find_map(|net| local_address(*net, target.ip()))
                    {
                        break local;
                    }
                }
            }
        };
        Ok(Self {
            channel,
            state,
            local,
            target,
            protocol,
        })
    }

    pub(crate) fn local_ip(&self) -> IpAddr {
        self.local
    }

    pub(crate) async fn send(&self, packet: &[u8], local_port: u16) -> Result<(), DialFailure> {
        if !self.matches_packet(packet, local_port, false) {
            return Err(denied());
        }
        self.channel.send_datagram(packet).await
    }

    pub(crate) async fn recv(&mut self, local_port: u16) -> Result<Vec<u8>, DialFailure> {
        loop {
            match self.channel.recv().await? {
                Incoming::Datagram(packet) if self.matches_packet(&packet, local_port, true) => {
                    return Ok(packet)
                }
                Incoming::Datagram(_) => (),
                Incoming::Capsule(kind, body) => {
                    self.state.apply(kind, &body)?;
                    if !self
                        .state
                        .allows(self.local, self.target.ip(), self.protocol)
                    {
                        return Err(denied());
                    }
                }
            }
        }
    }

    fn matches_packet(&self, packet: &[u8], local_port: u16, incoming: bool) -> bool {
        if packet.len() > MTU
            || !self
                .state
                .allows(self.local, self.target.ip(), self.protocol)
        {
            return false;
        }
        let Some(ip) = IpPacket::parse(packet) else {
            return false;
        };
        if ip.protocol != self.protocol || ip.payload.len() < 4 {
            return false;
        }
        // Enforce the complete flow tuple before injecting a packet into the stack.
        if incoming {
            ip.source == self.target.ip()
                && ip.destination == self.local
                && ip.payload[..2] == self.target.port().to_be_bytes()
                && ip.payload[2..4] == local_port.to_be_bytes()
        } else {
            ip.source == self.local
                && ip.destination == self.target.ip()
                && ip.payload[2..4] == self.target.port().to_be_bytes()
                && ip.payload[..2] == local_port.to_be_bytes()
        }
    }
}

#[derive(Default)]
struct RouteState {
    assignments: Option<Vec<IpNet>>,
    routes: Option<Vec<Route>>,
}

impl RouteState {
    fn apply(&mut self, kind: u64, body: &[u8]) -> Result<(), DialFailure> {
        match kind {
            ADDRESS_ASSIGN => {
                self.assignments = Some(parse_assignments(body).ok_or_else(DialFailure::protocol)?)
            }
            ROUTE_ADVERTISEMENT => {
                self.routes = Some(parse_routes(body).ok_or_else(DialFailure::protocol)?)
            }
            _ => (),
        }
        Ok(())
    }

    fn allows(&self, local: IpAddr, remote: IpAddr, protocol: u8) -> bool {
        self.assignments
            .as_ref()
            .is_some_and(|nets| nets.iter().any(|net| net.contains(&local)))
            && self
                .routes
                .as_ref()
                .is_some_and(|routes| routes.iter().any(|route| route.allows(remote, protocol)))
    }
}

struct Route {
    start: IpAddr,
    end: IpAddr,
    protocol: u8,
}

impl Route {
    fn allows(&self, address: IpAddr, protocol: u8) -> bool {
        self.start.is_ipv4() == address.is_ipv4()
            && (self.protocol == 0 || self.protocol == protocol)
            && (self.start..=self.end).contains(&address)
    }
}

fn take_address<'a>(version: u8, body: &mut &'a [u8]) -> Option<IpAddr> {
    let width = match version {
        4 => 4,
        6 => 16,
        _ => return None,
    };
    let (value, remaining) = body.split_at_checked(width)?;
    *body = remaining;
    if version == 4 {
        Some(Ipv4Addr::from(<[u8; 4]>::try_from(value).ok()?).into())
    } else {
        Some(Ipv6Addr::from(<[u8; 16]>::try_from(value).ok()?).into())
    }
}

fn parse_assignments(mut body: &[u8]) -> Option<Vec<IpNet>> {
    let mut assignments = Vec::new();
    while !body.is_empty() {
        let (id, size) = get_varint(body)?;
        if assignments.len() == MAX_ENTRIES || id > u64::from(REQUEST_ID) {
            return None;
        }
        let (&version, remainder) = body[size..].split_first()?;
        body = remainder;
        let address = take_address(version, &mut body)?;
        let (&prefix, remainder) = body.split_first()?;
        body = remainder;
        let net = IpNet::new(address, prefix).ok()?;
        if net.network() != address {
            return None;
        }
        assignments.push(net);
    }
    Some(assignments)
}

fn parse_routes(mut body: &[u8]) -> Option<Vec<Route>> {
    let mut routes: Vec<Route> = Vec::new();
    while let Some((&version, rest)) = body.split_first() {
        if routes.len() == MAX_ENTRIES {
            return None;
        }
        body = rest;
        let start = take_address(version, &mut body)?;
        let end = take_address(version, &mut body)?;
        let (&protocol, remaining) = body.split_first()?;
        body = remaining;
        if start > end {
            return None;
        }
        if let Some(previous) = routes.last() {
            let family = |ip: IpAddr| if ip.is_ipv4() { 4 } else { 6 };
            if (family(previous.end), previous.protocol, previous.end) >= (version, protocol, start)
            {
                return None;
            }
        }
        routes.push(Route {
            start,
            end,
            protocol,
        });
    }
    Some(routes)
}

fn local_address(net: IpNet, target: IpAddr) -> Option<IpAddr> {
    let usable =
        |address: &IpAddr| unicast(*address) && *address != target && !address.is_loopback();
    match net {
        IpNet::V4(net) if target.is_ipv4() => {
            let start = u32::from(net.network()) + u32::from(net.prefix_len() < 31);
            let end = u32::from(net.broadcast()) - u32::from(net.prefix_len() < 31);
            (start..=end)
                .take(2)
                .map(|address| Ipv4Addr::from(address).into())
                .find(usable)
        }
        IpNet::V6(net) if target.is_ipv6() => {
            let start = u128::from(net.network()) + u128::from(net.prefix_len() < 128);
            let end = u128::from(net.broadcast());
            (start..=end)
                .take(2)
                .map(|address| Ipv6Addr::from(address).into())
                .find(usable)
        }
        _ => None,
    }
}

fn unicast(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            !ip.is_broadcast() && !ip.is_multicast() && !ip.is_link_local() && ip.octets()[0] != 0
        }
        IpAddr::V6(ip) => {
            !ip.is_unspecified()
                && !ip.is_multicast()
                && ip.to_ipv4_mapped().is_none()
                && (ip.segments()[0] & 0xffc0) != 0xfe80
        }
    }
}

fn denied() -> DialFailure {
    DialFailure {
        reply: Reply::NotAllowed,
        kind: FailureKind::PermissionDenied,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connect_ip_uses_another_address_when_first_host_is_the_target() {
        for (prefix, target, expected) in [
            ("192.0.2.0/24", "192.0.2.1", "192.0.2.2"),
            ("2001:db8::/64", "2001:db8::1", "2001:db8::2"),
        ] {
            assert_eq!(
                local_address(prefix.parse().unwrap(), target.parse().unwrap()),
                Some(expected.parse().unwrap())
            );
        }
    }
    #[test]
    fn connect_ip_rejects_invalid_assignment_and_route_capsules() {
        assert!(parse_assignments(&[1, 4, 192, 0, 2, 2, 24]).is_none());
        assert!(parse_assignments(&[1, 4, 192, 0, 2, 2]).is_none());
        assert!(parse_assignments(&[1, 4, 192, 0, 2, 2, 33]).is_none());
        let route = [4, 192, 0, 2, 5, 192, 0, 2, 10, TCP];
        let routes = parse_routes(&route).unwrap();
        assert!(routes[0].allows(Ipv4Addr::new(192, 0, 2, 5).into(), TCP));
        assert!(!routes[0].allows(Ipv4Addr::new(192, 0, 2, 5).into(), UDP));
        assert!(!routes[0].allows(Ipv4Addr::new(192, 0, 2, 11).into(), TCP));
        assert!(parse_routes(&route[..9]).is_none());
        assert!(parse_routes(&route.repeat(2)).is_none());
    }
}
