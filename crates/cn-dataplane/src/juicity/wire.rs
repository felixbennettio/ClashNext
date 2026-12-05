use super::{DialFailure, JuicityStream, Mutex, RecvStream, SendStream, Session};
use base64::{engine::general_purpose, Engine};
use bytes::{Buf, BytesMut};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        WebPkiServerVerifier,
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

const MAX_PAYLOAD: usize = 65_507;
const READ_CHUNK: usize = 4096;

pub(crate) struct JuicityUdp {
    address: Vec<u8>,
    send: Mutex<Option<SendStream>>,
    recv: Mutex<DatagramReader>,
    _session: Arc<Session>,
}

impl JuicityUdp {
    pub(super) fn new(address: Vec<u8>, stream: JuicityStream) -> Self {
        Self {
            address,
            send: Mutex::new(Some(stream.send)),
            recv: Mutex::new(DatagramReader {
                stream: stream.recv,
                pending: BytesMut::new(),
            }),
            _session: stream._session,
        }
    }

    pub(crate) async fn send(&self, payload: &[u8]) -> Result<(), DialFailure> {
        if payload.len() > MAX_PAYLOAD {
            return Err(DialFailure::protocol());
        }
        let mut frame = Vec::with_capacity(self.address.len() + 2 + payload.len());
        frame.extend_from_slice(&self.address);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        let mut slot = self.send.lock().await;
        // A cancelled partial write takes this stream out of use.
        let mut stream = slot.take().ok_or_else(DialFailure::general)?;
        stream
            .write_all(&frame)
            .await
            .map_err(|_| DialFailure::general())?;
        *slot = Some(stream);
        Ok(())
    }

    pub(crate) async fn recv(&self) -> Result<Vec<u8>, DialFailure> {
        self.recv.lock().await.read(&self.address).await
    }
}

struct DatagramReader {
    stream: RecvStream,
    pending: BytesMut,
}

impl DatagramReader {
    async fn read(&mut self, target: &[u8]) -> Result<Vec<u8>, DialFailure> {
        loop {
            if let Some((address_end, frame_end)) = frame_bounds(&self.pending)? {
                let mut frame = self.pending.split_to(frame_end);
                if matching_source(target, &frame[..address_end]) {
                    frame.advance(address_end + 2);
                    return Ok(frame.to_vec());
                }
                continue;
            }
            let chunk = self
                .stream
                .read_chunk(READ_CHUNK, true)
                .await
                .map_err(|_| DialFailure::general())?
                .ok_or_else(DialFailure::general)?;
            self.pending.extend_from_slice(&chunk.bytes);
        }
    }
}

fn frame_bounds(buf: &[u8]) -> Result<Option<(usize, usize)>, DialFailure> {
    let Some(&kind) = buf.first() else {
        return Ok(None);
    };
    let address_end = match kind {
        1 => 7,
        4 => 19,
        3 => match buf.get(1) {
            None => return Ok(None),
            Some(0) => return Err(DialFailure::protocol()),
            Some(&len) => usize::from(len) + 4,
        },
        _ => return Err(DialFailure::protocol()),
    };
    let Some(size) = buf.get(address_end..address_end + 2) else {
        return Ok(None);
    };
    let len = usize::from(u16::from_be_bytes([size[0], size[1]]));
    if len > MAX_PAYLOAD {
        return Err(DialFailure::protocol());
    }
    let end = address_end + 2 + len;
    Ok((buf.len() >= end).then_some((address_end, end)))
}

fn matching_source(target: &[u8], reply: &[u8]) -> bool {
    if target[target.len() - 2..] != reply[reply.len() - 2..] {
        return false;
    }
    if target == reply {
        return true;
    }
    // On a domain flow the verified peer reports the address it resolved.
    if target[0] == 3 {
        return matches!(reply[0], 1 | 4);
    }
    match (ip_bytes(target), ip_bytes(reply)) {
        (Some(target), Some(reply)) => target == reply,
        _ => false,
    }
}

fn ip_bytes(address: &[u8]) -> Option<&[u8]> {
    const IPV4_MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255];
    match address[0] {
        1 => Some(&address[1..5]),
        4 if address[1..].starts_with(&IPV4_MAPPED_PREFIX) => Some(&address[13..17]),
        4 => Some(&address[1..17]),
        _ => None,
    }
}

pub(super) fn decode_pin(value: &str) -> Option<[u8; 32]> {
    if value.len() == 64 {
        return hex::decode(value).ok()?.try_into().ok();
    }
    [
        &general_purpose::URL_SAFE,
        &general_purpose::STANDARD,
        &general_purpose::URL_SAFE_NO_PAD,
        &general_purpose::STANDARD_NO_PAD,
    ]
    .into_iter()
    .find_map(|engine| engine.decode(value).ok()?.try_into().ok())
}

pub(super) fn client_tls(roots: &RootCertStore, pin: Option<[u8; 32]>) -> Option<ClientConfig> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .ok()?;
    let mut tls = if let Some(pin) = pin {
        let verifier =
            WebPkiServerVerifier::builder_with_provider(Arc::new(roots.clone()), provider)
                .build()
                .ok()?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ChainPin { verifier, pin }))
            .with_no_client_auth()
    } else {
        builder
            .with_root_certificates(roots.clone())
            .with_no_client_auth()
    };
    tls.alpn_protocols = vec![b"h3".to_vec()];
    Some(tls)
}

#[derive(Debug)]
struct ChainPin {
    verifier: Arc<WebPkiServerVerifier>,
    pin: [u8; 32],
}

impl ServerCertVerifier for ChainPin {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self
            .verifier
            .verify_server_cert(leaf, intermediates, name, ocsp, now)?;
        let mut hash = Sha256::digest(leaf.as_ref());
        for cert in intermediates {
            let mut next = Sha256::new();
            next.update(&hash[..]);
            next.update(Sha256::digest(cert.as_ref()));
            hash = next.finalize();
        }
        if hash[..] != self.pin {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier
            .verify_tls12_signature(message, cert, signature)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.verifier
            .verify_tls13_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.verifier.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn juicity_matches_ipv4_mapped_udp_sources() {
        let target = [1, 127, 0, 0, 1, 0, 53];
        let mut mapped = [
            4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1, 0, 53,
        ];
        assert!(matching_source(&target, &mapped));
        mapped[18] = 54;
        assert!(!matching_source(&target, &mapped));
        mapped[18] = 53;
        mapped[16] = 2;
        assert!(!matching_source(&target, &mapped));
    }

    #[test]
    fn juicity_udp_frame_keeps_boundaries_and_checks_source() {
        let frame = [1, 127, 0, 0, 1, 0, 53, 0, 2, 7, 9];
        for size in 0..frame.len() {
            assert!(matches!(frame_bounds(&frame[..size]), Ok(None)));
        }
        assert_eq!(frame_bounds(&frame).unwrap(), Some((7, 11)));
        assert!(frame_bounds(&[3, 0]).is_err());
        assert!(frame_bounds(&[1, 127, 0, 0, 1, 0, 53, 255, 255]).is_err());
        assert!(!matching_source(&frame[..7], &[1, 127, 0, 0, 2, 0, 53]));
        assert!(!matching_source(&frame[..7], &[1, 127, 0, 0, 1, 0, 54]));
        assert!(matching_source(&[3, 1, b'a', 0, 53], &frame[..7]));
    }

    #[test]
    fn juicity_chain_pin_accepts_published_encodings() {
        let pin = [0xfb; 32];
        assert_eq!(decode_pin(&hex::encode(pin)), Some(pin));
        assert_eq!(
            decode_pin(&general_purpose::URL_SAFE.encode(pin)),
            Some(pin)
        );
        assert_eq!(
            decode_pin(&general_purpose::STANDARD.encode(pin)),
            Some(pin)
        );
        assert!(decode_pin("invalid").is_none());
    }
}
