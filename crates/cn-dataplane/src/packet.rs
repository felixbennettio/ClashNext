use std::net::{Ipv4Addr, SocketAddrV4};

const IP: usize = 20;
const UDP: usize = 8;

#[derive(Debug, PartialEq, Eq)]
pub enum PacketError {
    Unsupported,
    InvalidLength,
    Fragmented,
    InvalidChecksum,
    TooLarge,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Datagram<'a> {
    pub source: SocketAddrV4,
    pub destination: SocketAddrV4,
    pub payload: &'a [u8],
}

fn words(data: &[u8]) -> u32 {
    let mut pairs = data.chunks_exact(2);
    let sum: u32 = pairs
        .by_ref()
        .map(|p| u32::from(u16::from_be_bytes([p[0], p[1]])))
        .sum();
    sum + pairs.remainder().first().map_or(0, |b| u32::from(*b) << 8)
}

fn checksum(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_checksum(packet: &[u8]) -> u16 {
    let udp = &packet[IP..];
    checksum(words(&packet[12..20]) + 17 + udp.len() as u32 + words(udp))
}

impl<'a> Datagram<'a> {
    pub fn parse(packet: &'a [u8]) -> Result<Self, PacketError> {
        if packet.len() < IP + UDP {
            return Err(PacketError::InvalidLength);
        }
        if packet[0] != 0x45 || packet[9] != 17 {
            return Err(PacketError::Unsupported);
        }
        let word = |i: usize| u16::from_be_bytes([packet[i], packet[i + 1]]);
        if usize::from(word(2)) != packet.len() || usize::from(word(24)) != packet.len() - IP {
            return Err(PacketError::InvalidLength);
        }
        if word(6) & !0x4000 != 0 {
            return Err(PacketError::Fragmented);
        }
        if checksum(words(&packet[..IP])) != 0 || (word(26) != 0 && udp_checksum(packet) != 0) {
            return Err(PacketError::InvalidChecksum);
        }
        let endpoint = |i: usize, port| {
            SocketAddrV4::new(
                Ipv4Addr::new(packet[i], packet[i + 1], packet[i + 2], packet[i + 3]),
                port,
            )
        };
        Ok(Self {
            source: endpoint(12, word(20)),
            destination: endpoint(16, word(22)),
            payload: &packet[IP + UDP..],
        })
    }

    pub fn reply(&self, payload: &[u8], mtu: usize) -> Result<Vec<u8>, PacketError> {
        let len = payload
            .len()
            .checked_add(IP + UDP)
            .filter(|&n| n <= mtu && n <= usize::from(u16::MAX))
            .ok_or(PacketError::TooLarge)?;
        let mut out = vec![0; len];
        out[0] = 0x45;
        out[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        out[6] = 0x40;
        out[8] = 64;
        out[9] = 17;
        out[12..16].copy_from_slice(&self.destination.ip().octets());
        out[16..20].copy_from_slice(&self.source.ip().octets());
        let ip_sum = checksum(words(&out[..IP]));
        out[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        out[20..22].copy_from_slice(&self.destination.port().to_be_bytes());
        out[22..24].copy_from_slice(&self.source.port().to_be_bytes());
        out[24..26].copy_from_slice(&((len - IP) as u16).to_be_bytes());
        out[IP + UDP..].copy_from_slice(payload);
        let sum = udp_checksum(&out);
        out[26..28].copy_from_slice(&(if sum == 0 { u16::MAX } else { sum }).to_be_bytes());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: [u8; 29] = [
        0x45, 0, 0, 29, 0, 0, 0x40, 0, 64, 17, 0x3c, 0xcd, 127, 0, 0, 1, 127, 0, 0, 2, 0, 1, 0, 2,
        0, 9, 0, 0xd6, 1,
    ];

    #[test]
    fn parses_and_replies_to_a_known_odd_length_datagram() {
        let d = Datagram::parse(&FRAME).unwrap();
        assert_eq!(d.source, "127.0.0.1:1".parse().unwrap());
        assert_eq!(d.destination, "127.0.0.2:2".parse().unwrap());
        assert_eq!(d.payload, &[1]);
        let mut expected = FRAME;
        expected.swap(15, 19);
        expected.swap(21, 23);
        assert_eq!(d.reply(&[1], 29).unwrap(), expected);
        assert_eq!(d.reply(&[1], 28), Err(PacketError::TooLarge));
    }

    #[test]
    fn rejects_truncation_fragments_and_corruption() {
        for n in 0..FRAME.len() {
            assert_eq!(
                Datagram::parse(&FRAME[..n]),
                Err(PacketError::InvalidLength)
            );
        }
        for (offset, mask, reason) in [
            (0, 1, PacketError::Unsupported),
            (6, 0x20, PacketError::Fragmented),
            (8, 1, PacketError::InvalidChecksum),
            (24, 1, PacketError::InvalidLength),
            (28, 1, PacketError::InvalidChecksum),
        ] {
            let mut bad = FRAME;
            bad[offset] ^= mask;
            assert_eq!(Datagram::parse(&bad), Err(reason));
        }
    }

    #[test]
    fn distinguishes_absent_checksum_from_computed_zero() {
        let mut input = FRAME;
        input[26..28].fill(0);
        let d = Datagram::parse(&input).unwrap();
        // For this address/port pair and a two-byte payload the folded sum before payload is 0xfe2b.
        let reply = d.reply(&[0x01, 0xd4], 30).unwrap();
        assert_eq!(&reply[26..28], &[0xff, 0xff]);
        assert_eq!(Datagram::parse(&reply).unwrap().payload, &[0x01, 0xd4]);
    }
}
