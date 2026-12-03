//! Ephemeral Ed25519 X.509 v3 CA + server leaf generator backed by `ring` for local TLS tests.

use ring::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    RootCertStore, ServerConfig,
};
use std::sync::Arc;

pub struct TestCertChain {
    pub ca_der: Vec<u8>,
    pub leaf_der: Vec<u8>,
    pub leaf_key_pkcs8_der: Vec<u8>,
}

impl TestCertChain {
    pub fn root_store(&self) -> RootCertStore {
        let mut store = RootCertStore::empty();
        store
            .add(CertificateDer::from(self.ca_der.clone()))
            .expect("valid generated test CA certificate");
        store
    }

    pub fn server_config(&self) -> Arc<ServerConfig> {
        let cert = CertificateDer::from(self.leaf_der.clone());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.leaf_key_pkcs8_der.clone()));
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("ring protocol versions")
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .expect("valid generated server cert and Ed25519 key");
        Arc::new(cfg)
    }
}

/// Issues a fresh two-certificate X.509 v3 chain (Root CA + end-entity server certificate)
/// valid for `dns_name` and `127.0.0.1`.
pub fn issue_localhost_chain(
    dns_name: &str,
    _ca_tag: [u8; 32],
    _leaf_tag: [u8; 32],
) -> TestCertChain {
    let rng = SystemRandom::new();
    let ca_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("Ed25519 CA keygen");
    let ca_key = Ed25519KeyPair::from_pkcs8(ca_pkcs8.as_ref()).expect("valid CA PKCS#8");
    let leaf_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("Ed25519 leaf keygen");
    let leaf_key = Ed25519KeyPair::from_pkcs8(leaf_pkcs8.as_ref()).expect("valid leaf PKCS#8");

    let alg_ed25519 = der_seq(&[der_oid(&[0x2b, 0x65, 0x70])]);
    let ca_name = rdn_cn("ClashNext Ephemeral Test Root CA");
    let leaf_name = rdn_cn(dns_name);
    let validity = der_seq(&[
        der_tlv(0x17, b"240101000000Z"),
        der_tlv(0x17, b"360101000000Z"),
    ]);

    let ca_spki = der_seq(&[
        alg_ed25519.clone(),
        der_bit_string(ca_key.public_key().as_ref()),
    ]);
    let ca_exts = der_tlv(
        0xa3,
        &der_seq(&[
            // BasicConstraints: critical, cA = TRUE
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x13]),
                der_tlv(0x01, &[0xff]),
                der_octet_string(&der_seq(&[der_tlv(0x01, &[0xff])])),
            ]),
            // KeyUsage: critical, keyCertSign | cRLSign
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x0f]),
                der_tlv(0x01, &[0xff]),
                der_octet_string(&[0x03, 0x02, 0x01, 0x06]),
            ]),
        ]),
    );
    let ca_tbs = der_seq(&[
        der_tlv(0xa0, &der_int_u64(2)),
        der_int_u64(1),
        alg_ed25519.clone(),
        ca_name.clone(),
        validity.clone(),
        ca_name.clone(),
        ca_spki,
        ca_exts,
    ]);
    let ca_sig = ca_key.sign(&ca_tbs);
    let ca_der = der_seq(&[
        ca_tbs,
        alg_ed25519.clone(),
        der_bit_string(ca_sig.as_ref()),
    ]);

    let leaf_spki = der_seq(&[
        alg_ed25519.clone(),
        der_bit_string(leaf_key.public_key().as_ref()),
    ]);
    let san_entries = der_seq(&[
        der_tlv(0x82, dns_name.as_bytes()),
        der_tlv(0x87, &[127, 0, 0, 1]),
    ]);
    let leaf_exts = der_tlv(
        0xa3,
        &der_seq(&[
            // BasicConstraints: critical, cA = FALSE (default omitted)
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x13]),
                der_tlv(0x01, &[0xff]),
                der_octet_string(&der_seq(&[])),
            ]),
            // KeyUsage: critical, digitalSignature
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x0f]),
                der_tlv(0x01, &[0xff]),
                der_octet_string(&[0x03, 0x02, 0x07, 0x80]),
            ]),
            // ExtendedKeyUsage: serverAuth (1.3.6.1.5.5.7.3.1)
            der_seq(&[
                der_oid(&[0x55, 0x1d, 0x25]),
                der_octet_string(&der_seq(&[der_oid(&[
                    0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
                ])])),
            ]),
            // SubjectAltName: dNSName + 127.0.0.1
            der_seq(&[der_oid(&[0x55, 0x1d, 0x11]), der_octet_string(&san_entries)]),
        ]),
    );
    let leaf_tbs = der_seq(&[
        der_tlv(0xa0, &der_int_u64(2)),
        der_int_u64(2),
        alg_ed25519.clone(),
        ca_name,
        validity,
        leaf_name,
        leaf_spki,
        leaf_exts,
    ]);
    let leaf_sig = ca_key.sign(&leaf_tbs);
    let leaf_der = der_seq(&[
        leaf_tbs,
        alg_ed25519,
        der_bit_string(leaf_sig.as_ref()),
    ]);

    TestCertChain {
        ca_der,
        leaf_der,
        leaf_key_pkcs8_der: leaf_pkcs8.as_ref().to_vec(),
    }
}

fn rdn_cn(cn: &str) -> Vec<u8> {
    let attr = der_seq(&[der_oid(&[0x55, 0x04, 0x03]), der_tlv(0x0c, cn.as_bytes())]);
    der_seq(&[der_tlv(0x31, &attr)])
}

fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut body = Vec::with_capacity(total);
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_oid(arc_bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x06, arc_bytes)
}

fn der_octet_string(bytes: &[u8]) -> Vec<u8> {
    der_tlv(0x04, bytes)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_int_u64(value: u64) -> Vec<u8> {
    let be = value.to_be_bytes();
    let first_nonzero = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
    let slice = &be[first_nonzero..];
    let mut body = Vec::with_capacity(slice.len() + 1);
    if slice[0] & 0x80 != 0 {
        body.push(0x00);
    }
    body.extend_from_slice(slice);
    der_tlv(0x02, &body)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(tag);
    if len < 128 {
        out.push(len as u8);
    } else if len <= 255 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        let len_u16 = u16::try_from(len).expect("DER length fits in u16");
        out.push(0x82);
        out.extend_from_slice(&len_u16.to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}
