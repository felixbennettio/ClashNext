//! Transport parameter compatibility with the v1.3.5 server's QUIC stack.

use quinn::{crypto, ConnectError};
use quinn_proto::{transport_parameters::TransportParameters, Side};
use std::sync::Arc;

pub(super) struct LegacyDatagrams(pub(super) Arc<crypto::rustls::QuicClientConfig>);

// RFC 9221: max_datagram_frame_size. The v1.3.5 server only fragments
// at the advertised limit, so keep it below its QUIC packet payload size.
const MAX_DATAGRAM_FRAME_SIZE: u64 = 0x20;
const LEGACY_MAX_FRAME: u16 = 1150;

impl crypto::ClientConfig for LegacyDatagrams {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        parameters: &TransportParameters,
    ) -> Result<Box<dyn crypto::Session>, ConnectError> {
        let mut encoded = Vec::new();
        parameters.write(&mut encoded);
        let encoded = cap_frame_size(&encoded).ok_or(ConnectError::UnsupportedVersion)?;
        // Decode client parameters from the receiving server's perspective.
        let limited = TransportParameters::read(Side::Server, &mut encoded.as_slice())
            .map_err(|_| ConnectError::UnsupportedVersion)?;
        self.0.clone().start_session(version, server_name, &limited)
    }
}

fn cap_frame_size(mut parameters: &[u8]) -> Option<Vec<u8>> {
    let mut updated = Vec::with_capacity(parameters.len());
    let mut found = false;
    while !parameters.is_empty() {
        let (id, id_size) = varint(parameters)?;
        let (size, size_size) = varint(parameters.get(id_size..)?)?;
        let header = id_size.checked_add(size_size)?;
        let end = header.checked_add(usize::try_from(size).ok()?)?;
        let parameter = parameters.get(..end)?;
        if id == MAX_DATAGRAM_FRAME_SIZE {
            if found {
                return None;
            }
            found = true;
            let (limit, width) = varint(parameter.get(header..)?)?;
            if u64::try_from(width).ok()? != size {
                return None;
            }
            if limit > u64::from(LEGACY_MAX_FRAME) {
                updated.extend_from_slice(&[MAX_DATAGRAM_FRAME_SIZE as u8, 2]);
                updated.extend_from_slice(&(LEGACY_MAX_FRAME | 0x4000).to_be_bytes());
            } else {
                updated.extend_from_slice(parameter);
            }
        } else {
            updated.extend_from_slice(parameter);
        }
        parameters = parameters.get(end..)?;
    }
    found.then_some(updated)
}

fn varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let width = 1usize << (first >> 6);
    let mut value = u64::from(first & 0x3f);
    for &byte in input.get(1..width)? {
        value = (value << 8) | u64::from(byte);
    }
    Some((value, width))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caps_only_the_datagram_transport_parameter() {
        let encoded = [3, 2, 0x44, 0xb0, 0x20, 4, 0x80, 0, 0xff, 0xff, 0x0c, 0];
        let expected = [3, 2, 0x44, 0xb0, 0x20, 2, 0x44, 0x7e, 0x0c, 0];
        let capped = cap_frame_size(&encoded).unwrap();
        assert_eq!(capped, expected);
        assert_eq!(cap_frame_size(&capped).unwrap(), expected);
        assert!(cap_frame_size(&[0x20, 4, 0x80]).is_none());
        assert!(cap_frame_size(&[0x20, 0]).is_none());
    }
}
