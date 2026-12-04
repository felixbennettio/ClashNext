//! WireGuard envelopes for fixed AmneziaWG 1.5 headers and WARP reserved bytes.
use crate::Error;
use blake2::{digest::{consts::U16, Mac}, Blake2s256, Blake2sMac, Digest};
use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    XChaCha20Poly1305,
};
use cn_ir::model::AmneziaWgOpts;
use ring::rand::{SecureRandom, SystemRandom};

const INIT_LEN: usize = 148;
const RESPONSE_LEN: usize = 92;
const COOKIE_LEN: usize = 64;
const TRANSPORT_MIN: usize = 32;
const MAX_WIRE: usize = 65507;

pub(crate) enum Envelope {
    Warp([u8; 3]),
    Amnezia(Box<Amnezia>),
}

impl Envelope {
    pub(crate) fn new(
        reserved: Option<[u8; 3]>,
        params: Option<&AmneziaWgOpts>,
        local: &[u8; 32],
        remote: &[u8; 32],
    ) -> Result<Option<Self>, Error> {
        match (reserved, params) {
            (Some(_), Some(_)) => Err(Error::Configuration),
            (Some(reserved), None) => Ok(Some(Self::Warp(reserved))),
            (None, None) => Ok(None),
            (None, Some(params)) => Ok(Some(Self::Amnezia(Box::new(Amnezia::new(
                params, local, remote,
            )?)))),
        }
    }

    pub(crate) fn outbound(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Warp(reserved) => {
                let mut packet = packet.to_vec();
                packet
                    .get_mut(1..4)
                    .ok_or(Error::InvalidPacket)?
                    .copy_from_slice(reserved);
                Ok(packet)
            }
            Self::Amnezia(awg) => awg.outbound(packet),
        }
    }

    pub(crate) fn inbound(&mut self, packet: &[u8]) -> Result<Vec<u8>, Error> {
        match self {
            Self::Warp(_) => {
                let mut packet = packet.to_vec();
                packet.get_mut(1..4).ok_or(Error::InvalidPacket)?.fill(0);
                Ok(packet)
            }
            Self::Amnezia(awg) => awg.inbound(packet),
        }
    }

    pub(crate) fn take_junk(&mut self) -> Vec<Vec<u8>> {
        match self {
            Self::Warp(_) => Vec::new(),
            Self::Amnezia(awg) => std::mem::take(&mut awg.junk),
        }
    }
}

#[derive(Clone, Copy)]
struct HandshakeMac {
    index: u32,
    standard: [u8; 16],
    wire: [u8; 16],
}

struct PublicKeys {
    mac: [u8; 32],
    cookie: [u8; 32],
}

impl PublicKeys {
    fn new(key: &[u8; 32]) -> Self {
        fn hash(label: &[u8], key: &[u8; 32]) -> [u8; 32] {
            Blake2s256::new()
                .chain_update(label)
                .chain_update(key)
                .finalize()
                .into()
        }
        Self {
            mac: hash(b"mac1----", key),
            cookie: hash(b"cookie--", key),
        }
    }
}

pub(crate) struct Amnezia {
    headers: [u32; 4],
    padding: [usize; 4],
    junk_count: usize,
    junk_min: usize,
    junk_max: usize,
    junk: Vec<Vec<u8>>,
    local: PublicKeys,
    remote: PublicKeys,
    sent_mac: Option<HandshakeMac>,
    received_mac: Option<HandshakeMac>,
    received_cookie: Option<[u8; 16]>,
    sent_cookie: Option<[u8; 16]>,
}

impl Amnezia {
    fn new(params: &AmneziaWgOpts, local: &[u8; 32], remote: &[u8; 32]) -> Result<Self, Error> {
        let headers = [params.h1, params.h2, params.h3, params.h4];
        let padding = [usize::from(params.s1), usize::from(params.s2), 0, 0];
        let junk_count = usize::from(params.jc);
        let junk_min = usize::from(params.jmin);
        let junk_max = usize::from(params.jmax);
        if headers
            .iter()
            .enumerate()
            .any(|(i, h)| *h == 0 || headers[..i].contains(h))
            || junk_count > 64
            || (junk_count != 0
                && (junk_min == 0 || junk_min > junk_max || junk_count * junk_max > MAX_WIRE))
            || INIT_LEN + padding[0] > MAX_WIRE
            || RESPONSE_LEN + padding[1] > MAX_WIRE
            || INIT_LEN + padding[0] == RESPONSE_LEN + padding[1]
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            headers,
            padding,
            junk_count,
            junk_min,
            junk_max,
            junk: Vec::new(),
            local: PublicKeys::new(local),
            remote: PublicKeys::new(remote),
            sent_mac: None,
            received_mac: None,
            received_cookie: None,
            sent_cookie: None,
        })
    }

    fn outbound(&mut self, standard: &[u8]) -> Result<Vec<u8>, Error> {
        let kind = word(standard)?
            .checked_sub(1)
            .filter(|kind| *kind < 4)
            .ok_or(Error::InvalidPacket)? as usize;
        if !has_length(kind, standard.len()) {
            return Err(Error::InvalidPacket);
        }
        let pad = self.padding[kind];
        let mut wire = vec![0; pad + standard.len()];
        random(&mut wire[..pad])?;
        let packet = &mut wire[pad..];
        packet.copy_from_slice(standard);
        packet[..4].copy_from_slice(&self.headers[kind].to_le_bytes());
        match kind {
            0 | 1 => {
                let mac1 = packet.len() - 32;
                let mac2 = packet.len() - 16;
                let new_mac = mac(&self.remote.mac, &packet[..mac1]);
                packet[mac1..mac2].copy_from_slice(&new_mac);
                self.sent_mac = Some(HandshakeMac {
                    index: word(&standard[4..])?,
                    standard: standard[mac1..mac2].try_into().expect("MAC1 length"),
                    wire: new_mac,
                });
                if standard[mac2..] != [0; 16] {
                    let cookie = self.received_cookie.ok_or(Error::Protocol)?;
                    verify_mac(&cookie, &standard[..mac2], &standard[mac2..])?;
                    let new_mac2 = mac(&cookie, &packet[..mac2]);
                    packet[mac2..].copy_from_slice(&new_mac2);
                }
            }
            2 => {
                let context = self
                    .received_mac
                    .filter(|ctx| word(&packet[4..]) == Ok(ctx.index))
                    .ok_or(Error::Protocol)?;
                self.sent_cookie = Some(translate_cookie(
                    packet,
                    &self.local.cookie,
                    &context.standard,
                    &context.wire,
                )?);
            }
            _ => (),
        }
        if kind == 0 {
            self.junk = self.junk_packets()?;
        }
        Ok(wire)
    }

    fn inbound(&mut self, wire: &[u8]) -> Result<Vec<u8>, Error> {
        let (kind, body) = self
            .headers
            .iter()
            .enumerate()
            .find_map(|(kind, header)| {
                let data = wire.get(self.padding[kind]..)?;
                (has_length(kind, data.len()) && word(data) == Ok(*header)).then_some((kind, data))
            })
            .ok_or(Error::InvalidPacket)?;
        let mut standard = body.to_vec();
        standard[..4].copy_from_slice(&((kind + 1) as u32).to_le_bytes());
        match kind {
            0 | 1 => {
                let mac1 = body.len() - 32;
                let mac2 = body.len() - 16;
                verify_mac(&self.local.mac, &body[..mac1], &body[mac1..mac2])?;
                let new_mac = mac(&self.local.mac, &standard[..mac1]);
                standard[mac1..mac2].copy_from_slice(&new_mac);
                self.received_mac = Some(HandshakeMac {
                    index: word(&body[4..])?,
                    standard: new_mac,
                    wire: body[mac1..mac2].try_into().expect("MAC1 length"),
                });
                // An unknown cookie is equivalent to no proof of address ownership.
                // BoringTun can issue a fresh challenge if it needs that proof.
                let proof = self
                    .sent_cookie
                    .filter(|cookie| verify_mac(cookie, &body[..mac2], &body[mac2..]).is_ok());
                let new_mac2 = proof.map_or([0; 16], |cookie| mac(&cookie, &standard[..mac2]));
                standard[mac2..].copy_from_slice(&new_mac2);
            }
            2 => {
                let context = self
                    .sent_mac
                    .filter(|ctx| word(&body[4..]) == Ok(ctx.index))
                    .ok_or(Error::Protocol)?;
                self.received_cookie = Some(translate_cookie(
                    &mut standard,
                    &self.remote.cookie,
                    &context.wire,
                    &context.standard,
                )?);
            }
            _ => (),
        }
        Ok(standard)
    }

    fn junk_packets(&self) -> Result<Vec<Vec<u8>>, Error> {
        let mut packets = Vec::with_capacity(self.junk_count);
        for _ in 0..self.junk_count {
            let width = (self.junk_max - self.junk_min + 1) as u32;
            let remainder = u32::MAX - u32::MAX % width;
            let mut bytes = [0; 4];
            let size = loop {
                random(&mut bytes)?;
                let value = u32::from_le_bytes(bytes);
                if value < remainder {
                    break self.junk_min + (value % width) as usize;
                }
            };
            let mut packet = vec![0; size];
            random(&mut packet)?;
            packets.push(packet);
        }
        Ok(packets)
    }
}

fn word(packet: &[u8]) -> Result<u32, Error> {
    let prefix = packet.get(..4).ok_or(Error::InvalidPacket)?;
    Ok(u32::from_le_bytes(prefix.try_into().expect("type length")))
}

fn has_length(kind: usize, len: usize) -> bool {
    match kind {
        0 => len == INIT_LEN,
        1 => len == RESPONSE_LEN,
        2 => len == COOKIE_LEN,
        _ => (TRANSPORT_MIN..=MAX_WIRE).contains(&len),
    }
}

fn keyed_mac(key: &[u8], input: &[u8]) -> Blake2sMac<U16> {
    let mut mac = <Blake2sMac<U16> as Mac>::new_from_slice(key).expect("BLAKE2s key length");
    mac.update(input);
    mac
}

fn mac(key: &[u8], input: &[u8]) -> [u8; 16] {
    keyed_mac(key, input).finalize().into_bytes().into()
}

fn verify_mac(key: &[u8], input: &[u8], expected: &[u8]) -> Result<(), Error> {
    keyed_mac(key, input)
        .verify_slice(expected)
        .map_err(|_| Error::Protocol)
}

// Cookie replies bind to the sender's prior MAC1 as additional authenticated data.
// Re-encrypt for the receiving stack using a fresh nonce after verifying the original tag.
fn translate_cookie(
    packet: &mut [u8],
    key: &[u8; 32],
    from: &[u8; 16],
    to: &[u8; 16],
) -> Result<[u8; 16], Error> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut cookie: [u8; 16] = packet[32..48].try_into().expect("cookie length");
    cipher
        .decrypt_in_place_detached(
            (&packet[8..32]).into(),
            from,
            &mut cookie,
            (&packet[48..64]).into(),
        )
        .map_err(|_| Error::Protocol)?;
    let mut nonce = [0; 24];
    random(&mut nonce)?;
    let mut encrypted = cookie;
    let tag = cipher
        .encrypt_in_place_detached((&nonce).into(), to, &mut encrypted)
        .map_err(|_| Error::Protocol)?;
    packet[8..32].copy_from_slice(&nonce);
    packet[32..48].copy_from_slice(&encrypted);
    packet[48..64].copy_from_slice(&tag);
    Ok(cookie)
}

fn random(bytes: &mut [u8]) -> Result<(), Error> {
    SystemRandom::new().fill(bytes).map_err(|_| Error::Protocol)
}
