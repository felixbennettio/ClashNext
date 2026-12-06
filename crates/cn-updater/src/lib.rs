//! Signed rule updates. The caller supplies a trusted 32-byte Ed25519 public key.
//! The manifest is a UTF-8 JSON envelope with `signed` (a JSON object) and
//! `signature` (128 hex digits). Sign the exact UTF-8 bytes of the `signed`
//! value, from its opening brace through its closing brace, including whitespace.
//! Example signed value: `{"version":1,"asset":"rules.cnrb","length":123,"sha256":"…"}`.
//! `length` and `sha256` cover the entire asset, including its CNRB header.

mod source;
mod store;

use anyhow::{ensure, Context, Result};
use cn_rules::{Query, RuleTable};
use ring::{digest, signature};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::path::{Path, PathBuf};

pub use source::Source;
pub use store::{committed_rules_changed, read_committed_rules};

const MAX_MANIFEST: u64 = 64 * 1024;
const MAX_ASSET: u64 = 16 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    #[serde(borrow)]
    signed: &'a RawValue,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    asset: String,
    length: u64,
    sha256: String,
}

fn verify_manifest(bytes: &[u8], key: &[u8; 32]) -> Result<Manifest> {
    let envelope: Envelope<'_> =
        serde_json::from_slice(bytes).context("invalid manifest envelope")?;
    let mut sig = [0; 64];
    hex::decode_to_slice(envelope.signature, &mut sig)
        .context("invalid Ed25519 signature encoding")?;
    let signed = envelope.signed.get();
    signature::UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(signed.as_bytes(), &sig)
        .map_err(|_| anyhow::anyhow!("manifest Ed25519 signature verification failed"))?;
    let manifest: Manifest = serde_json::from_str(signed).context("invalid signed manifest")?;
    ensure!(manifest.version == 1, "unsupported manifest version");
    ensure!(
        manifest.asset.len() <= 128
            && manifest.asset.ends_with(".cnrb")
            && manifest.asset.as_bytes()[0].is_ascii_alphanumeric()
            && manifest
                .asset
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')),
        "asset must be a single relative .cnrb filename"
    );
    ensure!(
        (1..=MAX_ASSET).contains(&manifest.length),
        "signed asset length outside permitted bounds"
    );
    ensure!(
        manifest.sha256.len() == 64 && manifest.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid asset SHA-256"
    );
    Ok(manifest)
}

impl Manifest {
    fn load(&self, bytes: Vec<u8>) -> Result<RuleTable> {
        ensure!(
            bytes.len() as u64 == self.length,
            "signed asset length mismatch"
        );
        let hash = hex::encode(digest::digest(&digest::SHA256, &bytes).as_ref());
        ensure!(
            hash.eq_ignore_ascii_case(&self.sha256),
            "signed asset SHA-256 mismatch"
        );
        let table = RuleTable::from_cnrb_bytes(bytes, true).context("invalid CNRB")?;
        ensure!(
            table.rule_targets().all(|(_, t)| !t.trim().is_empty()),
            "empty CNRB route target"
        );
        Ok(table)
    }
}

fn probe() -> Query<'static> {
    Query {
        domain: Some("cn-update-health.invalid"),
        destination: Some(std::net::Ipv4Addr::new(192, 0, 2, 1).into()),
        dst_port: Some(443),
        network: Some("tcp"),
        ..Query::default()
    }
}

#[derive(Debug, Serialize)]
pub struct Installed {
    pub active_slot: &'static str,
    pub previous_slot: Option<&'static str>,
    pub active_path: PathBuf,
    pub length: u64,
    pub sha256: String,
    pub rule_count: u32,
    pub health_seconds: u64,
}

pub fn parse_public_key(hex_key: &str) -> Result<[u8; 32]> {
    let mut key = [0u8; 32];
    hex::decode_to_slice(hex_key, &mut key).context("public key must be 64 hexadecimal digits")?;
    Ok(key)
}

/// Blocking operation. Use an app-private state directory with one trusted publisher.
/// A successful call includes the full ten-second post-activation health observation.
/// An interrupted activation is rolled back by the next updater holding the lock.
pub fn update_rules(source: Source<'_>, key: &[u8; 32], state_dir: &Path) -> Result<Installed> {
    let store = store::Store::open(state_dir)?;
    let reader = source.reader()?;
    let manifest = verify_manifest(&reader.read(None, MAX_MANIFEST)?, key)?;
    let table = manifest.load(reader.read(Some(&manifest.asset), manifest.length)?)?;
    store.install(&manifest, &table)
}
