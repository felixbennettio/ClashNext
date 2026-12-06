use crate::{probe, source::read_file, Installed, Manifest, MAX_ASSET};
use anyhow::{bail, ensure, Context, Result};
use cn_rules::RuleTable;
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};
use tempfile::NamedTempFile;

const ACTIVE: &str = "active-slot";
const JOURNAL: &str = "pending-previous-slot";
const HEALTH: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot {
    A,
    B,
}

impl Slot {
    fn parse(bytes: &[u8]) -> Result<Self> {
        match bytes {
            b"A" => Ok(Self::A),
            b"B" => Ok(Self::B),
            _ => bail!("invalid slot marker"),
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
    fn path(self, dir: &Path) -> PathBuf {
        dir.join(match self {
            Self::A => "slot-a.cnrb",
            Self::B => "slot-b.cnrb",
        })
    }
}

pub(crate) struct Store<'a> {
    dir: &'a Path,
    // Never unlink the lock file. Another process may already have opened its inode.
    _lock: File,
}

impl<'a> Store<'a> {
    pub(crate) fn open(dir: &'a Path) -> Result<Self> {
        fs::create_dir_all(dir)?;
        ensure!(
            fs::symlink_metadata(dir)?.is_dir(),
            "invalid state directory"
        );
        let lock_path = dir.join("update.lock");
        if let Ok(meta) = fs::symlink_metadata(&lock_path) {
            ensure!(meta.is_file(), "invalid updater lock file");
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)?;
        #[cfg(unix)]
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
            .context("cannot acquire exclusive updater lock")?;
        #[cfg(windows)]
        fs2::FileExt::try_lock_exclusive(&lock).context("cannot acquire exclusive updater lock")?;
        let store = Self { dir, _lock: lock };
        if let Some(journal) = store.marker(JOURNAL)? {
            let previous = if journal == b"-" {
                None
            } else {
                Some(Slot::parse(&journal)?)
            };
            store
                .restore(previous)
                .context("recover interrupted activation")?;
        }
        Ok(store)
    }

    fn marker(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let path = self.dir.join(name);
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
            Ok(_) => Ok(Some(read_file(&path, 1)?)),
        }
    }

    fn active(&self) -> Result<Option<Slot>> {
        self.marker(ACTIVE)?.as_deref().map(Slot::parse).transpose()
    }

    fn sync_dir(&self) -> Result<()> {
        #[cfg(unix)]
        rustix::fs::fsync(File::open(self.dir)?)?;
        Ok(())
    }

    fn replace(&self, dest: &Path, bytes: &[u8]) -> Result<()> {
        let mut tmp = NamedTempFile::new_in(self.dir)?;
        tmp.write_all(bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(dest).map_err(|e| e.error)?;
        self.sync_dir()
    }

    fn remove(&self, name: &str) -> Result<()> {
        match fs::remove_file(self.dir.join(name)) {
            Ok(()) => self.sync_dir(),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn check_previous(&self, slot: Slot) -> Result<()> {
        let bytes = read_file(&slot.path(self.dir), MAX_ASSET)?;
        RuleTable::from_cnrb_bytes(bytes, true).context("previous slot is unreadable")?;
        Ok(())
    }

    fn restore(&self, previous: Option<Slot>) -> Result<()> {
        match previous {
            Some(slot) => {
                self.check_previous(slot)?;
                self.replace(&self.dir.join(ACTIVE), slot.name().as_bytes())?;
            }
            None => self.remove(ACTIVE)?,
        }
        self.remove(JOURNAL)
    }

    fn watch(&self, next: Slot, manifest: &Manifest, reference: &RuleTable) -> Result<()> {
        let q = probe();
        let expected = reference.evaluate(&q);
        let path = next.path(self.dir);
        let deadline = Instant::now() + HEALTH;
        loop {
            // Read through the published selector and the on-disk slot on every sample.
            // Owned bytes avoid a concurrent truncation causing SIGBUS in an mmap probe.
            ensure!(
                self.active()? == Some(next),
                "active slot changed during health check"
            );
            let loaded = manifest.load(read_file(&path, manifest.length)?)?;
            ensure!(
                loaded.evaluate(&q) == expected,
                "active rule evaluation changed"
            );
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(());
            }
            thread::sleep(POLL.min(remaining));
        }
    }

    pub(crate) fn install(&self, manifest: &Manifest, table: &RuleTable) -> Result<Installed> {
        let previous = self.active()?;
        if let Some(slot) = previous {
            self.check_previous(slot)?;
        }
        let next = if previous == Some(Slot::A) {
            Slot::B
        } else {
            Slot::A
        };
        let path = next.path(self.dir);
        self.replace(&path, table.as_cnrb_bytes())
            .context("stage inactive slot")?;
        let previous_name = previous.map(Slot::name);
        self.replace(
            &self.dir.join(JOURNAL),
            previous_name.unwrap_or("-").as_bytes(),
        )?;
        let activate = || -> Result<()> {
            self.replace(&self.dir.join(ACTIVE), next.name().as_bytes())?;
            self.watch(next, manifest, table)?;
            self.remove(JOURNAL)
        };
        if let Err(error) = activate() {
            self.restore(previous)
                .with_context(|| format!("activation failed ({error:#}) and rollback failed"))?;
            return Err(error).context("activation failed and was rolled back");
        }
        Ok(Installed {
            active_slot: next.name(),
            previous_slot: previous_name,
            active_path: path,
            length: manifest.length,
            sha256: manifest.sha256.to_ascii_lowercase(),
            rule_count: table.header().rule_count,
            health_seconds: HEALTH.as_secs(),
        })
    }
}
