mod obfs;
pub mod session;
pub mod tail_control;
pub mod tail_routes;

use boringtun::{
    noise::{Tunn, TunnResult},
    x25519::{PublicKey, StaticSecret},
};
use ipnet::IpNet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Configuration,
    InvalidPacket,
    AddressDenied,
    Protocol,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Output<'a> {
    Idle,
    Network(&'a [u8]),
    Tunnel(&'a [u8]),
}

pub struct Peer {
    tunnel: Tunn,
    networks: Vec<IpNet>,
    scratch: Vec<u8>,
    mtu: usize,
    envelope: Option<obfs::Envelope>,
    wire: Vec<u8>,
}

impl Peer {
    pub fn new(
        private: StaticSecret,
        remote: PublicKey,
        psk: Option<[u8; 32]>,
        index: u32,
        networks: Vec<IpNet>,
        mtu: u16,
    ) -> Result<Self, Error> {
        Self::with_keepalive(private, remote, psk, index, networks, mtu, None)
    }

    pub fn from_split_config(
        config: &cn_ir::wireguard::SplitPeerConfig,
        index: u32,
    ) -> Result<Self, Error> {
        Self::with_keepalive(
            StaticSecret::from(*config.private_key),
            PublicKey::from(config.public_key),
            config.preshared_key.as_deref().copied(),
            index,
            vec![IpNet::V4(config.route)],
            config.mtu,
            (config.keepalive_secs != 0).then_some(config.keepalive_secs),
        )
    }

    pub fn from_outbound_config(
        config: &cn_ir::wireguard::OutboundPeerConfig,
        index: u32,
    ) -> Result<Self, Error> {
        let private = StaticSecret::from(*config.private_key);
        let local = PublicKey::from(&private);
        let remote = PublicKey::from(config.public_key);
        let envelope = obfs::Envelope::new(
            config.reserved,
            config.amnezia.as_ref(),
            local.as_bytes(),
            remote.as_bytes(),
        )?;
        let mut peer = Self::with_keepalive(
            private,
            remote,
            config.preshared_key.as_deref().copied(),
            index,
            config.allowed_ips.clone(),
            config.mtu,
            (config.keepalive_secs != 0).then_some(config.keepalive_secs),
        )?;
        peer.envelope = envelope;
        Ok(peer)
    }

    /// Returns the datagrams to send before the most recent handshake initiation.
    pub fn take_junk(&mut self) -> Vec<Vec<u8>> {
        self.envelope
            .as_mut()
            .map_or_else(Vec::new, obfs::Envelope::take_junk)
    }

    fn with_keepalive(
        private: StaticSecret,
        remote: PublicKey,
        psk: Option<[u8; 32]>,
        index: u32,
        networks: Vec<IpNet>,
        mtu: u16,
        keepalive: Option<u16>,
    ) -> Result<Self, Error> {
        if index > 0xff_ffff || networks.is_empty() || !(68..=65475).contains(&mtu) {
            return Err(Error::Configuration);
        }
        let tunnel = Tunn::new(private, remote, psk, keepalive, index, None)
            .map_err(|_| Error::Configuration)?;
        Ok(Self {
            tunnel,
            networks,
            scratch: vec![0; 65535],
            mtu: usize::from(mtu),
            envelope: None,
            wire: Vec::new(),
        })
    }
    pub fn send(&mut self, ip: &[u8]) -> Result<Output<'_>, Error> {
        let (_, dst) = endpoints(ip, self.mtu)?;
        if !self.networks.iter().any(|n| n.contains(&dst)) {
            return Err(Error::AddressDenied);
        }
        Self::classify(
            self.tunnel.encapsulate(ip, &mut self.scratch),
            &self.networks,
            self.mtu,
            &mut self.envelope,
            &mut self.wire,
        )
    }
    pub fn receive(&mut self, remote: IpAddr, bytes: &[u8]) -> Result<Output<'_>, Error> {
        if bytes.is_empty() || bytes.len() > 65507 {
            return Err(Error::InvalidPacket);
        }
        let normalized;
        let bytes = match &mut self.envelope {
            Some(envelope) => {
                normalized = envelope.inbound(bytes)?;
                normalized.as_slice()
            }
            None => bytes,
        };
        Self::classify(
            self.tunnel
                .decapsulate(Some(remote), bytes, &mut self.scratch),
            &self.networks,
            self.mtu,
            &mut self.envelope,
            &mut self.wire,
        )
    }
    pub fn drain(&mut self) -> Result<Output<'_>, Error> {
        Self::classify(
            self.tunnel.decapsulate(None, &[], &mut self.scratch),
            &self.networks,
            self.mtu,
            &mut self.envelope,
            &mut self.wire,
        )
    }
    pub fn tick(&mut self) -> Result<Output<'_>, Error> {
        Self::classify(
            self.tunnel.update_timers(&mut self.scratch),
            &self.networks,
            self.mtu,
            &mut self.envelope,
            &mut self.wire,
        )
    }
    fn classify<'a>(
        result: TunnResult<'a>,
        networks: &[IpNet],
        mtu: usize,
        envelope: &mut Option<obfs::Envelope>,
        wire: &'a mut Vec<u8>,
    ) -> Result<Output<'a>, Error> {
        match result {
            TunnResult::Done => Ok(Output::Idle),
            TunnResult::Err(_) => Err(Error::Protocol),
            TunnResult::WriteToNetwork(b) => match envelope {
                Some(envelope) => {
                    *wire = envelope.outbound(b)?;
                    Ok(Output::Network(wire))
                }
                None => Ok(Output::Network(b)),
            },
            TunnResult::WriteToTunnelV4(b, _) | TunnResult::WriteToTunnelV6(b, _) => {
                let (src, _) = endpoints(b, mtu)?;
                if !networks.iter().any(|n| n.contains(&src)) {
                    return Err(Error::AddressDenied);
                }
                Ok(Output::Tunnel(b))
            }
        }
    }
}
fn endpoints(b: &[u8], mtu: usize) -> Result<(IpAddr, IpAddr), Error> {
    if b.len() > mtu {
        return Err(Error::InvalidPacket);
    }
    match b.first().map(|v| v >> 4) {
        Some(4)
            if b.len() >= 20
                && (5..=15).contains(&(b[0] & 15))
                && usize::from(b[0] & 15) * 4 <= b.len()
                && usize::from(u16::from_be_bytes([b[2], b[3]])) == b.len() =>
        {
            let addr = |i: usize| IpAddr::V4(Ipv4Addr::new(b[i], b[i + 1], b[i + 2], b[i + 3]));
            Ok((addr(12), addr(16)))
        }
        Some(6)
            if b.len() >= 40 && usize::from(u16::from_be_bytes([b[4], b[5]])) + 40 == b.len() =>
        {
            let addr =
                |i: usize| IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&b[i..i + 16]).unwrap()));
            Ok((addr(8), addr(24)))
        }
        _ => Err(Error::InvalidPacket),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn wire(output: Output<'_>) -> Vec<u8> {
        match output {
            Output::Network(b) => b.to_vec(),
            _ => panic!("expected network datagram"),
        }
    }
    #[test]
    fn amnezia_peers_authenticate_custom_headers_and_pass_payloads() {
        let a = StaticSecret::from([31; 32]);
        let b = StaticSecret::from([33; 32]);
        let ap = PublicKey::from(&a);
        let bp = PublicKey::from(&b);
        let params = cn_ir::model::AmneziaWgOpts {
            jc: 3,
            jmin: 73,
            jmax: 90,
            s1: 20,
            s2: 26,
            h1: 0x12345671,
            h2: 0x34567892,
            h3: 0x45678913,
            h4: 0x56789124,
        };
        let route_a: IpNet = "10.0.1.2/32".parse().unwrap();
        let route_b: IpNet = "10.0.1.1/32".parse().unwrap();
        let mut sender = Peer::new(a, bp, None, 1, vec![route_a], 1420).unwrap();
        let mut receiver = Peer::new(b, ap, None, 2, vec![route_b], 1420).unwrap();
        let mut standard = Peer::new(
            StaticSecret::from([33; 32]),
            ap,
            None,
            3,
            vec![route_b],
            1420,
        )
        .unwrap();
        sender.envelope =
            obfs::Envelope::new(None, Some(&params), ap.as_bytes(), bp.as_bytes()).unwrap();
        receiver.envelope =
            obfs::Envelope::new(None, Some(&params), bp.as_bytes(), ap.as_bytes()).unwrap();
        let mut ip = [0u8; 32];
        ip[0] = 0x45;
        ip[3] = 32;
        ip[8] = 64;
        ip[9] = 17;
        ip[12..20].copy_from_slice(&[10, 0, 1, 1, 10, 0, 1, 2]);
        ip[24..26].copy_from_slice(&12u16.to_be_bytes());
        ip[28..].copy_from_slice(b"ping");
        let outer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let init = wire(sender.send(&ip).unwrap());
        assert_eq!(&init[20..24], &params.h1.to_le_bytes());
        let junk = sender.take_junk();
        assert_eq!(junk.len(), 3);
        assert!(junk.iter().all(|packet| (73..=90).contains(&packet.len())));
        assert_eq!(standard.receive(outer, &init), Err(Error::Protocol));
        let mut corrupt = init.clone();
        corrupt[80] ^= 1;
        assert_eq!(receiver.receive(outer, &corrupt), Err(Error::Protocol));
        let response = wire(receiver.receive(outer, &init).unwrap());
        assert_eq!(&response[26..30], &params.h2.to_le_bytes());
        let keepalive = wire(sender.receive(outer, &response).unwrap());
        assert_eq!(receiver.receive(outer, &keepalive), Ok(Output::Idle));
        let encrypted = wire(sender.drain().unwrap());
        assert_eq!(&encrypted[..4], &params.h4.to_le_bytes());
        assert_eq!(receiver.receive(outer, &encrypted), Ok(Output::Tunnel(&ip)));
    }

    #[test]
    fn warp_reserved_rewrites_only_the_three_header_bytes() {
        let mut envelope = obfs::Envelope::new(Some([1, 2, 3]), None, &[0; 32], &[0; 32])
            .unwrap()
            .unwrap();
        let mut packet = [0; 32];
        packet[0] = 4;
        packet[31] = 5;
        let tagged = envelope.outbound(&packet).unwrap();
        assert_eq!(&tagged[..4], &[4, 1, 2, 3]);
        assert_eq!(&tagged[4..], &packet[4..]);
        assert_eq!(envelope.inbound(&tagged).unwrap(), packet);
    }

    #[test]
    fn authenticated_packet_must_also_match_peer_network() {
        let a = StaticSecret::from([11; 32]);
        let b = StaticSecret::from([29; 32]);
        let ap = PublicKey::from(&a);
        let bp = PublicKey::from(&b);
        let mut sender =
            Peer::new(a, bp, None, 1, vec!["10.0.0.2/32".parse().unwrap()], 1420).unwrap();
        let mut receiver =
            Peer::new(b, ap, None, 2, vec!["10.0.0.1/32".parse().unwrap()], 1420).unwrap();
        let mut ip = [0u8; 32];
        ip[0] = 0x45;
        ip[3] = 32;
        ip[8] = 64;
        ip[9] = 17;
        ip[12..20].copy_from_slice(&[10, 0, 0, 1, 10, 0, 0, 2]);
        ip[24..26].copy_from_slice(&12u16.to_be_bytes());
        ip[28..].copy_from_slice(b"ping");
        let outer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let init = wire(sender.send(&ip).unwrap());
        let response = wire(receiver.receive(outer, &init).unwrap());
        let keepalive = wire(sender.receive(outer, &response).unwrap());
        assert_eq!(receiver.receive(outer, &keepalive), Ok(Output::Idle));
        let encrypted = wire(sender.drain().unwrap());
        assert_eq!(receiver.receive(outer, &encrypted), Ok(Output::Tunnel(&ip)));
        ip[15] = 3;
        let denied = wire(sender.send(&ip).unwrap());
        assert_eq!(receiver.receive(outer, &denied), Err(Error::AddressDenied));
        ip[19] = 3;
        assert_eq!(sender.send(&ip), Err(Error::AddressDenied));
    }
}
