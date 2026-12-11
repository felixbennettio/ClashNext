//! Offline, single-file settings for future native/FFI adapters.
//!
//! Give the store a stable, private application directory on a local filesystem.
//! Keep `settings.lock` in place: cooperating writers take its advisory lock
//! and retry `Busy` outside the store if needed. External editors do not take
//! the lock; prefer atomic saves. The revision is checked just before publish,
//! but an editor racing that check can still win or lose the race. Revisions
//! represent file content, not history: restoring identical bytes restores
//! the same revision.
//!
//! Call `observe` after a filesystem hint or on a polling schedule and reconcile
//! the runtime only on `Updated`. A rejected edit does not change the in-memory
//! snapshot. There is no background watcher or runtime side effect here.
//!
//! The file is plaintext and imported profiles may contain credentials. Keep it
//! out of logs and unencrypted cloud sync. Backup encryption and platform key
//! handling are intentionally outside this module.

use crate::MAX_PROFILE_BYTES;
use cn_ir::{
    clash::import_clash_yaml,
    model::{GroupKind, IrProfile, RoutingMode},
    singbox::import_singbox_json,
    surge::import_surge_conf,
};
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;

pub const MANAGED_CONFIG_SCHEMA_VERSION: u32 = 1;
/// On-disk JSON limit, including JSON escaping, formatting and whitespace.
pub const MAX_MANAGED_CONFIG_BYTES: usize = 16 * 1024 * 1024;

const SETTINGS_FILE: &str = "settings.json";
const LOCK_FILE: &str = "settings.lock";
const DUMMY_PROFILE: &str = include_str!("managed_config/dummy.clash.yaml");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    Light,
    Dark,
    #[default]
    System,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ProfileFormat {
    Clash,
    SingBox,
    Surge,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedProfile {
    pub format: ProfileFormat,
    /// Original UTF-8 text, preserved including line endings, comments and
    /// whitespace. JSON escaping does not alter the decoded source.
    pub source_utf8: String,
}

/// Schema v1 of `settings.json`. The profile is required; all preferences
/// default when omitted. Construct with `new` for imports or `default` for the
/// bundled dummy. Persistence always validates deserialized or edited values.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedConfig {
    schema_version: u32,
    pub profile: ManagedProfile,
    #[serde(default)]
    pub appearance: Appearance,
    #[serde(default)]
    pub desired_tunnel_running: bool,
    /// `None` inherits the imported profile's mode.
    #[serde(default)]
    pub routing_mode: Option<RoutingMode>,
    /// Explicit `select` groups in the imported profile, not synthesized
    /// runtime groups. An omitted pick inherits the imported selection.
    #[serde(default)]
    pub manual_group_picks: BTreeMap<String, String>,
}

impl ManagedConfig {
    pub fn new(profile: ManagedProfile) -> Self {
        Self {
            schema_version: MANAGED_CONFIG_SCHEMA_VERSION,
            profile,
            appearance: Appearance::System,
            desired_tunnel_running: false,
            routing_mode: None,
            manual_group_picks: BTreeMap::new(),
        }
    }

    fn effective_profile(&self) -> Result<IrProfile, ManagedConfigError> {
        check_version(self.schema_version)?;
        let input = &self.profile.source_utf8;
        if input.len() > MAX_PROFILE_BYTES {
            return Err(ManagedConfigError::ProfileTooLarge);
        }
        if input.trim().is_empty() {
            return Err(ManagedConfigError::InvalidProfile);
        }
        let mut profile = match self.profile.format {
            ProfileFormat::Clash => import_clash_yaml(input).ok(),
            ProfileFormat::SingBox => import_singbox_json(input).ok(),
            ProfileFormat::Surge => import_surge_conf(input).ok(),
        }
        .ok_or(ManagedConfigError::InvalidProfile)?;
        if let Some(mode) = self.routing_mode {
            profile.mode = mode;
        }
        let mut applied = 0;
        for group in &mut profile.groups {
            if let Some(pick) = self.manual_group_picks.get(&group.name) {
                if group.kind != GroupKind::Select || !group.proxies.contains(pick) {
                    return Err(ManagedConfigError::InvalidGroupPick);
                }
                group.selected = Some(pick.clone());
                applied += 1;
            }
        }
        if applied != self.manual_group_picks.len() {
            return Err(ManagedConfigError::InvalidGroupPick);
        }
        Ok(profile)
    }
}

impl Default for ManagedConfig {
    fn default() -> Self {
        Self::new(ManagedProfile {
            format: ProfileFormat::Clash,
            source_utf8: DUMMY_PROFILE.to_owned(),
        })
    }
}

/// Errors from parsing intentionally omit input strings, which can hold secrets.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ManagedConfigError {
    #[error("managed settings I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("the settings file is missing")]
    Missing,
    #[error("the settings or lock path is not a regular file")]
    NotRegularFile,
    #[error("another managed settings writer holds the lock; retry later")]
    Busy,
    #[error("the settings changed; reload before saving")]
    Conflict,
    #[error("settings JSON exceeds the managed config byte limit")]
    TooLarge,
    #[error("invalid settings JSON envelope (line {line}, column {column})")]
    InvalidEnvelope { line: usize, column: usize },
    #[error("unsupported settings schema version {0}")]
    UnsupportedVersion(u32),
    #[error("the profile source exceeds the profile byte limit")]
    ProfileTooLarge,
    #[error("the profile source is invalid for the specified format")]
    InvalidProfile,
    #[error("a manual selection does not name a member of a profile select group")]
    InvalidGroupPick,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Observation {
    Unchanged,
    Updated,
}

/// A validated settings snapshot. The raw settings retain the imported source;
/// the effective IR applies routing and manual selection overrides offline.
pub struct ManagedConfigSnapshot {
    settings: ManagedConfig,
    profile: IrProfile,
    revision: String,
}

impl ManagedConfigSnapshot {
    pub fn settings(&self) -> &ManagedConfig {
        &self.settings
    }

    pub fn effective_profile(&self) -> &IrProfile {
        &self.profile
    }

    /// Lowercase SHA-256 hex of the exact settings file bytes.
    pub fn revision(&self) -> &str {
        &self.revision
    }

    fn from_bytes(bytes: &[u8], revision: String) -> Result<Self, ManagedConfigError> {
        #[derive(Deserialize)]
        struct Header {
            schema_version: u32,
        }
        let header: Header = serde_json::from_slice(bytes).map_err(json_error)?;
        check_version(header.schema_version)?;
        Self::validated(serde_json::from_slice(bytes).map_err(json_error)?, revision)
    }

    fn validated(settings: ManagedConfig, revision: String) -> Result<Self, ManagedConfigError> {
        let profile = settings.effective_profile()?;
        Ok(Self {
            settings,
            profile,
            revision,
        })
    }
}

/// A single observer/editing session over a shared file. The caller is
/// responsible for serializing access to this handle and applying snapshots.
pub struct ManagedConfigStore {
    dir: PathBuf,
    snapshot: ManagedConfigSnapshot,
}

impl ManagedConfigStore {
    /// Load an existing file without writing anything.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, ManagedConfigError> {
        let dir = fs::canonicalize(dir)?;
        let snapshot = load(&dir.join(SETTINGS_FILE))?.ok_or(ManagedConfigError::Missing)?;
        Ok(Self { dir, snapshot })
    }

    /// Seed the bundled dummy only if the file is absent. An existing file,
    /// even if invalid, is never replaced by initialization.
    pub fn open_or_initialize(dir: impl AsRef<Path>) -> Result<Self, ManagedConfigError> {
        fs::create_dir_all(dir.as_ref())?;
        let dir = fs::canonicalize(dir)?;
        let path = dir.join(SETTINGS_FILE);
        let snapshot = match load(&path)? {
            Some(existing) => existing,
            None => initialize(&dir, &path)?,
        };
        Ok(Self { dir, snapshot })
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(SETTINGS_FILE)
    }

    pub fn snapshot(&self) -> &ManagedConfigSnapshot {
        &self.snapshot
    }

    /// Read by content, not mtime. Missing/unreadable files, malformed JSON,
    /// and invalid profile changes return an error and retain the last valid
    /// snapshot. A later successful observation resumes from that snapshot.
    pub fn observe(&mut self) -> Result<Observation, ManagedConfigError> {
        let bytes = read_config(&self.path())?.ok_or(ManagedConfigError::Missing)?;
        let revision = revision(&bytes);
        if revision == self.snapshot.revision {
            return Ok(Observation::Unchanged);
        }
        self.snapshot = ManagedConfigSnapshot::from_bytes(&bytes, revision)?;
        Ok(Observation::Updated)
    }

    /// Save edited settings based on this session's last snapshot. The revision
    /// must still match the file. Rejection leaves the snapshot intact; no
    /// destination unlink or truncate is used even on Windows. The staged
    /// file is synced, but persistence of the directory entry across power
    /// loss is not guaranteed.
    pub fn save(
        &mut self,
        expected_revision: &str,
        settings: ManagedConfig,
    ) -> Result<&ManagedConfigSnapshot, ManagedConfigError> {
        if expected_revision != self.snapshot.revision {
            return Err(ManagedConfigError::Conflict);
        }
        let _lock = writer_lock(&self.dir)?;
        let bytes = encode(&settings)?;
        let snapshot = ManagedConfigSnapshot::validated(settings, revision(&bytes))?;
        let temp = synced_temp(&self.dir, &bytes)?;
        let path = self.path();
        let current = read_config(&path)?.ok_or(ManagedConfigError::Conflict)?;
        if revision(&current) != expected_revision {
            return Err(ManagedConfigError::Conflict);
        }
        // tempfile uses rename on Unix and MoveFileEx with replacement on Windows.
        temp.persist(path).map_err(|err| err.error)?;
        self.snapshot = snapshot;
        Ok(&self.snapshot)
    }
}

fn check_version(version: u32) -> Result<(), ManagedConfigError> {
    if version != MANAGED_CONFIG_SCHEMA_VERSION {
        return Err(ManagedConfigError::UnsupportedVersion(version));
    }
    Ok(())
}

fn json_error(err: serde_json::Error) -> ManagedConfigError {
    ManagedConfigError::InvalidEnvelope {
        line: err.line(),
        column: err.column(),
    }
}

fn revision(bytes: &[u8]) -> String {
    hex::encode(digest(&SHA256, bytes).as_ref())
}

fn load(path: &Path) -> Result<Option<ManagedConfigSnapshot>, ManagedConfigError> {
    read_config(path)?
        .map(|bytes| ManagedConfigSnapshot::from_bytes(&bytes, revision(&bytes)))
        .transpose()
}

fn initialize(dir: &Path, path: &Path) -> Result<ManagedConfigSnapshot, ManagedConfigError> {
    let _lock = writer_lock(dir)?;
    if let Some(existing) = load(path)? {
        return Ok(existing);
    }
    let settings = ManagedConfig::default();
    let bytes = encode(&settings)?;
    let snapshot = ManagedConfigSnapshot::validated(settings, revision(&bytes))?;
    // Never clobber a file an external editor creates between load and publish.
    match synced_temp(dir, &bytes)?.persist_noclobber(path) {
        Ok(_) => Ok(snapshot),
        Err(err) if err.error.kind() == io::ErrorKind::AlreadyExists => {
            load(path)?.ok_or(ManagedConfigError::Missing)
        }
        Err(err) => Err(err.error.into()),
    }
}

fn synced_temp(dir: &Path, bytes: &[u8]) -> Result<NamedTempFile, ManagedConfigError> {
    let mut temp = tempfile::Builder::new()
        .prefix(".managed-settings-")
        .tempfile_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    Ok(temp)
}

fn writer_lock(dir: &Path) -> Result<File, ManagedConfigError> {
    let path = dir.join(LOCK_FILE);
    check_file(&path)?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    match fs2::FileExt::try_lock_exclusive(&lock) {
        Ok(()) => Ok(lock),
        Err(err) if err.raw_os_error() == fs2::lock_contended_error().raw_os_error() => {
            Err(ManagedConfigError::Busy)
        }
        Err(err) => Err(err.into()),
    }
}

// Reject symlinks and special files at the leaf in ordinary use. The directory
// must be trusted; this is not designed to resist path substitution races.
fn check_file(path: &Path) -> Result<bool, ManagedConfigError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(ManagedConfigError::NotRegularFile),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err.into()),
    }
}

fn read_config(path: &Path) -> Result<Option<Vec<u8>>, ManagedConfigError> {
    if !check_file(path)? {
        return Ok(None);
    }
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.into()),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(ManagedConfigError::NotRegularFile);
    }
    if metadata.len() > MAX_MANAGED_CONFIG_BYTES as u64 {
        return Err(ManagedConfigError::TooLarge);
    }
    read_bounded(file).map(Some)
}

fn read_bounded(reader: impl Read) -> Result<Vec<u8>, ManagedConfigError> {
    // The file may grow after stat; cap the actual read independently.
    let mut bytes = Vec::new();
    reader
        .take(MAX_MANAGED_CONFIG_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MANAGED_CONFIG_BYTES {
        return Err(ManagedConfigError::TooLarge);
    }
    Ok(bytes)
}

fn encode(settings: &ManagedConfig) -> Result<Vec<u8>, ManagedConfigError> {
    if settings.profile.source_utf8.len() > MAX_PROFILE_BYTES {
        return Err(ManagedConfigError::ProfileTooLarge);
    }

    struct Capped(Vec<u8>);
    impl Write for Capped {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            // Reserve one byte for the trailing newline.
            if buf.len() >= MAX_MANAGED_CONFIG_BYTES - self.0.len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "settings too large",
                ));
            }
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut out = Capped(Vec::new());
    serde_json::to_writer_pretty(&mut out, settings).map_err(|err| {
        if err.is_io() {
            ManagedConfigError::TooLarge
        } else {
            json_error(err)
        }
    })?;
    out.0.push(b'\n');
    Ok(out.0)
}

#[cfg(test)]
mod tests;
