//! REALITY client authentication for a fresh TLS 1.3 connection.

use crate::{
    outbound::{ConfigError, DialFailure},
    protocols::BoxStream,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use boringtun::x25519::{PublicKey, StaticSecret};
use cn_ir::model::TlsOpts;
use parking_lot::Mutex;
use ring::{
    aead, hkdf, hmac,
    rand::{SecureRandom, SystemRandom},
};
use rustls_shadowtls::{
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{
        verify_tls13_signature, ActiveKeyExchange, SharedSecret, SupportedKxGroup,
        WebPkiSupportedAlgorithms,
    },
    pki_types::{CertificateDer, DnsName, ServerName, UnixTime},
    CertificateError, ClientConfig, DigitallySignedStruct, Error, NamedGroup, SignatureScheme,
};
use std::{
    fmt,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::timeout;
use tokio_rustls_reality::TlsConnector;
use x509_cert::{
    certificate::Version,
    der::{
        asn1::{AnyRef, BitStringRef, ObjectIdentifier, UintRef},
        Decode, Reader, Tag, TagMode, TagNumber, Tagged,
    },
    spki::{AlgorithmIdentifierRef, SubjectPublicKeyInfoRef},
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub(crate) struct RealityTls {
    server_name: ServerName<'static>,
    public_key: [u8; 32],
    short_id: [u8; 8],
    alpn: Vec<Vec<u8>>,
    required_alpn: Option<&'static [u8]>,
}

impl RealityTls {
    pub(crate) fn from_opts(
        node_name: &str,
        tls: &TlsOpts,
        required_alpn: Option<&'static [u8]>,
    ) -> Result<Self, ConfigError> {
        let prefix = format!("proxies[{node_name}].tls");
        let error = |field: &str, message: &'static str| {
            ConfigError::new(format!("{prefix}.{field}"), message)
        };
        let reality = tls
            .reality
            .as_ref()
            .ok_or_else(|| error("reality", "missing REALITY options"))?;
        if tls.skip_cert_verify {
            return Err(error("skip-cert-verify", "skip-cert-verify is forbidden"));
        }
        if tls.utls_fingerprint.is_some() || tls.ech_config.is_some() || reality.spider_x.is_some()
        {
            return Err(error(
                "reality",
                "REALITY uTLS fingerprints, ECH, and spider-x are not supported",
            ));
        }
        let server_name = tls
            .sni
            .as_ref()
            .and_then(|name| DnsName::try_from(name.clone()).ok())
            .filter(|name| name.as_ref().parse::<std::net::IpAddr>().is_err())
            .map(ServerName::DnsName)
            .ok_or_else(|| error("sni", "REALITY requires a DNS server name"))?;
        let public_key: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&reality.public_key)
            .ok()
            .and_then(|decoded| decoded.try_into().ok())
            .ok_or_else(|| error("reality.public-key", "invalid REALITY X25519 public key"))?;
        let mut short_id = [0; 8];
        let encoded = &reality.short_id;
        if encoded.len() > 16
            || encoded.len() % 2 != 0
            || hex::decode_to_slice(encoded, &mut short_id[..encoded.len() / 2]).is_err()
        {
            return Err(error(
                "reality.short-id",
                "expected at most eight hexadecimal bytes",
            ));
        }
        if tls
            .alpn
            .iter()
            .any(|protocol| protocol.is_empty() || protocol.len() > 255)
        {
            return Err(error("alpn", "invalid REALITY ALPN"));
        }
        let mut alpn: Vec<_> = tls.alpn.iter().map(|p| p.as_bytes().to_vec()).collect();
        if let Some(required) = required_alpn {
            if alpn.is_empty() {
                alpn.push(required.to_vec());
            } else if !alpn.iter().any(|offered| offered.as_slice() == required) {
                return Err(error("alpn", "REALITY ALPN must include the transport protocol"));
            }
        }
        Ok(Self {
            server_name,
            public_key,
            short_id,
            alpn,
            required_alpn,
        })
    }

    pub(crate) async fn wrap_stream(&self, stream: BoxStream) -> Result<BoxStream, DialFailure> {
        Ok(Box::new(self.connect_io(stream).await?))
    }

    pub(crate) async fn connect_io<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        &self,
        stream: T,
    ) -> Result<tokio_rustls_reality::client::TlsStream<T>, DialFailure> {
        let mut provider = rustls_shadowtls::crypto::ring::default_provider();
        provider.kx_groups = vec![&REALITY_X25519];
        let auth = Arc::new(Mutex::new(None));
        let verifier = RealityVerifier {
            auth: auth.clone(),
            signature_algorithms: provider.signature_verification_algorithms,
        };
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls_shadowtls::version::TLS13])
            .map_err(|_| DialFailure::protocol())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        config.alpn_protocols.clone_from(&self.alpn);
        let public_key = self.public_key;
        let short_id = self.short_id;
        config.set_reality_session_id_sealer(move |key_share, random, hello| {
            let shared = key_share.reality_shared_secret(&public_key)?;
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| reality_error())?;
            let seconds = u32::try_from(now.as_secs()).map_err(|_| reality_error())?;
            let (session_id, verifier_key) =
                seal_session_id(shared.secret_bytes(), random, hello, short_id, seconds)?;
            *auth.lock() = Some(verifier_key);
            Ok(session_id)
        });
        let connector = TlsConnector::from(Arc::new(config));
        let stream = timeout(
            Duration::from_secs(15),
            connector.connect(self.server_name.clone(), stream),
        )
        .await
        .map_err(|_| DialFailure::general())?
        .map_err(|_| DialFailure::protocol())?;
        if self.required_alpn.is_some() && stream.get_ref().1.alpn_protocol() != self.required_alpn {
            return Err(DialFailure::protocol());
        }
        Ok(stream)
    }
}

fn reality_error() -> Error {
    Error::General("REALITY authentication failed".into())
}

struct AuthKeyLength;

impl hkdf::KeyType for AuthKeyLength {
    fn len(&self) -> usize {
        32
    }
}

fn seal_session_id(
    shared_secret: &[u8],
    random: &[u8; 32],
    hello: &[u8],
    short_id: [u8; 8],
    seconds: u32,
) -> Result<([u8; 32], hmac::Key), Error> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA256, &random[..20]);
    let prk = salt.extract(shared_secret);
    let info = [&b"REALITY"[..]];
    let key = prk
        .expand(&info, AuthKeyLength)
        .map_err(|_| reality_error())?;
    let mut auth_key = Zeroizing::new([0; 32]);
    key.fill(auth_key.as_mut()).map_err(|_| reality_error())?;
    let verifier = hmac::Key::new(hmac::HMAC_SHA512, auth_key.as_ref());
    let encryption = aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, auth_key.as_ref())
            .map_err(|_| reality_error())?,
    );
    let mut session_id = [0; 32];
    // Advertise the REALITY client version tuple, then the reserved byte, Unix time, and short ID.
    session_id[..4].copy_from_slice(&[26, 1, 0, 0]);
    session_id[4..8].copy_from_slice(&seconds.to_be_bytes());
    session_id[8..16].copy_from_slice(&short_id);
    let nonce =
        aead::Nonce::try_assume_unique_for_key(&random[20..]).map_err(|_| reality_error())?;
    let tag = encryption
        .seal_in_place_separate_tag(nonce, aead::Aad::from(hello), &mut session_id[..16])
        .map_err(|_| reality_error())?;
    session_id[16..].copy_from_slice(tag.as_ref());
    Ok((session_id, verifier))
}

#[derive(Debug)]
struct RealityX25519;

static REALITY_X25519: RealityX25519 = RealityX25519;

impl SupportedKxGroup for RealityX25519 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = Zeroizing::new([0; 32]);
        SystemRandom::new()
            .fill(seed.as_mut())
            .map_err(|_| reality_error())?;
        let private = StaticSecret::from(*seed);
        let public = PublicKey::from(&private);
        Ok(Box::new(RealityKeyExchange { private, public }))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct RealityKeyExchange {
    private: StaticSecret,
    public: PublicKey,
}

impl ActiveKeyExchange for RealityKeyExchange {
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.reality_shared_secret(peer)
    }

    fn reality_shared_secret(&self, peer: &[u8]) -> Result<SharedSecret, Error> {
        let peer: [u8; 32] = peer.try_into().map_err(|_| reality_error())?;
        let secret = self.private.diffie_hellman(&PublicKey::from(peer));
        if !secret.was_contributory() {
            return Err(reality_error());
        }
        Ok(SharedSecret::from(secret.as_bytes().as_slice()))
    }

    fn pub_key(&self) -> &[u8] {
        self.public.as_bytes()
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

struct RealityVerifier {
    auth: Arc<Mutex<Option<hmac::Key>>>,
    signature_algorithms: WebPkiSupportedAlgorithms,
}

impl fmt::Debug for RealityVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealityVerifier")
    }
}

fn reality_certificate_proof(cert: &[u8]) -> x509_cert::der::Result<(&[u8], &[u8])> {
    AnyRef::from_der(cert)?.sequence(|cert| {
        let (algorithm, spki) = cert.decode::<AnyRef<'_>>()?.sequence(|tbs| {
            let _ = tbs.context_specific::<Version>(TagNumber::N0, TagMode::Explicit)?;
            let _ = tbs.decode::<UintRef<'_>>()?;
            let algorithm = tbs.decode::<AlgorithmIdentifierRef<'_>>()?;
            // REALITY authenticates the ephemeral key via HMAC. Xray's certificate
            // uses year 0001, which the generic DER date type cannot represent.
            for _ in 0..3 {
                let field = tbs.decode::<AnyRef<'_>>()?;
                field.tag().assert_eq(Tag::Sequence)?;
            }
            let spki = tbs.decode::<SubjectPublicKeyInfoRef<'_>>()?;
            while !tbs.is_finished() {
                let _ = tbs.decode::<AnyRef<'_>>()?;
            }
            Ok((algorithm, spki))
        })?;
        let signature_algorithm = cert.decode::<AlgorithmIdentifierRef<'_>>()?;
        let signature = cert.decode::<BitStringRef<'_>>()?;
        let ed25519 = ObjectIdentifier::new_unwrap("1.3.101.112");
        let ed25519 = x509_cert::spki::AlgorithmIdentifier {
            oid: ed25519,
            parameters: None,
        };
        if spki.algorithm != ed25519 || algorithm != ed25519 || signature_algorithm != ed25519 {
            return Err(Tag::Sequence.value_error());
        }
        let public_key = spki
            .subject_public_key
            .as_bytes()
            .filter(|key| key.len() == 32)
            .ok_or_else(|| Tag::BitString.value_error())?;
        let signature = signature
            .as_bytes()
            .ok_or_else(|| Tag::BitString.value_error())?;
        Ok((public_key, signature))
    })
}

impl ServerCertVerifier for RealityVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let invalid = Error::InvalidCertificate(CertificateError::BadSignature);
        let (public_key, signature) =
            reality_certificate_proof(end_entity.as_ref()).map_err(|_| invalid.clone())?;
        let authenticator = self.auth.lock().take().ok_or_else(|| invalid.clone())?;
        hmac::verify(&authenticator, public_key, signature).map_err(|_| invalid)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(reality_error())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if dss.scheme != SignatureScheme::ED25519 {
            return Err(reality_error());
        }
        verify_tls13_signature(message, cert, dss, &self.signature_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.signature_algorithms.supported_schemes()
    }
}

#[cfg(test)]
pub(crate) mod tests;
