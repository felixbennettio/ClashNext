pub mod session;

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
        )
    }
    pub fn receive(&mut self, remote: IpAddr, bytes: &[u8]) -> Result<Output<'_>, Error> {
        if bytes.is_empty() || bytes.len() > 65507 {
            return Err(Error::InvalidPacket);
        }
        Self::classify(
            self.tunnel
                .decapsulate(Some(remote), bytes, &mut self.scratch),
            &self.networks,
            self.mtu,
        )
    }
    pub fn drain(&mut self) -> Result<Output<'_>, Error> {
        Self::classify(
            self.tunnel.decapsulate(None, &[], &mut self.scratch),
            &self.networks,
            self.mtu,
        )
    }
    pub fn tick(&mut self) -> Result<Output<'_>, Error> {
        Self::classify(
            self.tunnel.update_timers(&mut self.scratch),
            &self.networks,
            self.mtu,
        )
    }
    fn classify<'a>(
        result: TunnResult<'a>,
        networks: &[IpNet],
        mtu: usize,
    ) -> Result<Output<'a>, Error> {
        match result {
            TunnResult::Done => Ok(Output::Idle),
            TunnResult::Err(_) => Err(Error::Protocol),
            TunnResult::WriteToNetwork(b) => Ok(Output::Network(b)),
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
