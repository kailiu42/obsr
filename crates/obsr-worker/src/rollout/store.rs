//! Durable rollout decisions and their audit history for one worker pool.

use std::{
    collections::BTreeMap,
    fs::{DirBuilder, File, Permissions},
    io::{BufReader, BufWriter, Write as _},
    os::{
        fd::AsRawFd as _,
        unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _},
    },
    path::{Path, PathBuf},
};

use anyhow::{Context as _, ensure};
use rustix::{
    fs::{self as rfs, AtFlags, FlockOperation, Mode as FileMode, OFlags},
    io::Errno,
    process,
};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use super::gate::Evidence;

const LOCK: &str = ".lock";
const SNAPSHOT: &str = "state.json";
const TEMP_PREFIX: &str = ".state-";
const VERSION: u32 = 1;
const PRIVATE: u32 = 0o077;
const FILE_FLAGS: OFlags = OFlags::NOFOLLOW
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

/// The configured decision for an exact group. The pool stop takes precedence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Mode {
    Legacy,
    Compare,
    Native,
}

/// The group decision read under the pool lock, before applying the pool stop.
#[derive(Debug)]
pub(super) struct Decision<'a> {
    pub(super) mode: Mode,
    pub(super) generation: &'a str,
    pub(super) evidence: Option<&'a Evidence>,
}

#[derive(Serialize)]
#[serde(transparent)]
pub(super) struct State {
    snapshot: Snapshot,
    // Its descriptor-relative path must be removed before Store closes the directory.
    #[serde(skip)]
    pending: Option<NamedTempFile>,
    #[serde(skip)]
    store: Store,
    #[serde(skip)]
    persisted_audit_len: usize,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    generation: String,
    stopped: bool,
    groups: BTreeMap<String, Group>,
    audit: Vec<Audit>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
enum Group {
    Legacy {
        generation: String,
    },
    Compare {
        generation: String,
    },
    Native {
        generation: String,
        evidence: Evidence,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Audit {
    Initialize,
    Stop,
    Resume,
    Compare {
        id: String,
        generation: String,
    },
    Promote {
        id: String,
        generation: String,
        evidence: Evidence,
    },
    Rollback {
        id: String,
        generation: String,
    },
}

/// Initializes an empty pool. Existing state is never reset or repaired by initialization.
pub(super) fn initialize(dir: &Path) -> anyhow::Result<()> {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .with_context(|| format!("creating rollout directory {}", dir.display()))?;
    let store = Store::open(dir, OFlags::CREATE)?;
    if store.load()?.is_none() {
        let temporary = store.temporary()?;
        let snapshot = Snapshot {
            version: VERSION,
            generation: generation(&temporary)?,
            stopped: false,
            groups: BTreeMap::new(),
            audit: vec![Audit::Initialize],
        };
        store.save(temporary, &snapshot)?;
    }
    Ok(())
}

/// Reads and optionally changes initialized state under the same exclusive pool lock.
pub(super) fn transact<T>(
    dir: &Path,
    edit: impl FnOnce(&mut State) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    let store = Store::open(dir, OFlags::empty())?;
    let snapshot = store.load()?.context("rollout state is not initialized")?;
    let mut state = State {
        persisted_audit_len: snapshot.audit.len(),
        snapshot,
        pending: None,
        store,
    };
    let result = edit(&mut state)?;
    state.flush()?;
    Ok(result)
}

impl State {
    /// Persists changes before an external effect while retaining the pool lock.
    pub(super) fn flush(&mut self) -> anyhow::Result<()> {
        if self.snapshot.audit.len() != self.persisted_audit_len {
            let temporary = match self.pending.take() {
                Some(temporary) => temporary,
                None => self.store.temporary()?,
            };
            self.store.save(temporary, &self.snapshot)?;
            self.persisted_audit_len = self.snapshot.audit.len();
        }
        Ok(())
    }

    /// Identifies the most recent stop even after the operator resumes the pool.
    pub(super) fn stop_epoch(&self) -> usize {
        self.snapshot
            .audit
            .iter()
            .rposition(|action| matches!(action, Audit::Stop))
            .map_or(0, |index| index + 1)
    }

    /// Whether the pool must refuse new work regardless of the group's configured mode.
    pub(super) fn stopped(&self) -> bool {
        self.snapshot.stopped
    }

    /// Returns the configured decision; dispatch must also consult [`Self::stopped`].
    pub(super) fn read(&self, id: &str) -> Decision<'_> {
        let (mode, generation, evidence) = match self.snapshot.groups.get(id) {
            None => (Mode::Legacy, &self.snapshot.generation, None),
            Some(Group::Legacy { generation }) => (Mode::Legacy, generation, None),
            Some(Group::Compare { generation }) => (Mode::Compare, generation, None),
            Some(Group::Native {
                generation,
                evidence,
            }) => (Mode::Native, generation, Some(evidence)),
        };
        Decision {
            mode,
            generation,
            evidence,
        }
    }

    /// Overrides all group decisions without forgetting their mode or generation.
    pub(super) fn stop(&mut self) {
        if !self.snapshot.stopped {
            self.snapshot.stopped = true;
            self.snapshot.audit.push(Audit::Stop);
        }
    }

    /// Lifts the pool override; group decisions can take effect again.
    pub(super) fn resume(&mut self) {
        if self.snapshot.stopped {
            self.snapshot.stopped = false;
            self.snapshot.audit.push(Audit::Resume);
        }
    }

    /// Arms comparison using the current generation, including after a rollback.
    pub(super) fn compare(&mut self, id: &str) -> anyhow::Result<()> {
        ensure!(!self.stopped(), "rollout pool is stopped");
        let decision = self.read(id);
        match decision.mode {
            Mode::Compare => return Ok(()),
            Mode::Native => anyhow::bail!("roll back native before enabling comparison"),
            Mode::Legacy => {}
        }
        let generation = decision.generation.to_owned();
        self.snapshot.groups.insert(
            id.to_owned(),
            Group::Compare {
                generation: generation.clone(),
            },
        );
        self.snapshot.audit.push(Audit::Compare {
            id: id.to_owned(),
            generation,
        });
        Ok(())
    }

    /// Returns the group to legacy and invalidates evidence from its old generation.
    pub(super) fn rollback(&mut self, id: &str) -> anyhow::Result<()> {
        if self.read(id).mode == Mode::Legacy {
            return Ok(());
        }
        let generation = self.next_generation()?;
        self.snapshot.groups.insert(
            id.to_owned(),
            Group::Legacy {
                generation: generation.clone(),
            },
        );
        self.snapshot.audit.push(Audit::Rollback {
            id: id.to_owned(),
            generation,
        });
        Ok(())
    }

    /// Records independently verified evidence for the still-current comparison.
    pub(super) fn promote(
        &mut self,
        id: &str,
        expected_generation: &str,
        evidence: Evidence,
    ) -> anyhow::Result<()> {
        ensure!(!self.stopped(), "rollout pool is stopped");
        let decision = self.read(id);
        ensure!(
            decision.generation == expected_generation,
            "rollout generation has changed"
        );
        if decision.evidence == Some(&evidence) {
            return Ok(());
        }
        ensure!(
            !self.report_used(&evidence.report_sha256),
            "a report already used for promotion cannot be used again"
        );
        ensure!(
            decision.mode == Mode::Compare,
            "rollout group is not in compare mode"
        );
        let generation = expected_generation.to_owned();
        self.snapshot.groups.insert(
            id.to_owned(),
            Group::Native {
                generation: generation.clone(),
                evidence: evidence.clone(),
            },
        );
        self.snapshot.audit.push(Audit::Promote {
            id: id.to_owned(),
            generation,
            evidence,
        });
        Ok(())
    }

    pub(super) fn report_used(&self, digest: &str) -> bool {
        self.snapshot.audit.iter().any(|entry| {
            matches!(entry, Audit::Promote { evidence, .. } if evidence.report_sha256 == digest)
        })
    }

    fn next_generation(&mut self) -> anyhow::Result<String> {
        loop {
            let temporary = self.store.temporary()?;
            let generation = generation(&temporary)?;
            // The reservation covers concurrent allocations; the history also rules out
            // reusing the name of a reservation that has already been renamed.
            if generation != self.snapshot.generation
                && !self.snapshot.audit.iter().any(|entry| {
                    matches!(entry, Audit::Rollback { generation: prior, .. } if prior == &generation)
                })
            {
                self.pending = Some(temporary);
                return Ok(generation);
            }
        }
    }
}

struct Store {
    directory: File,
    _lock: File,
}

impl Store {
    fn open(dir: &Path, create: OFlags) -> anyhow::Result<Self> {
        let directory = rfs::open(
            dir,
            OFlags::DIRECTORY | OFlags::RDONLY | FILE_FLAGS,
            FileMode::empty(),
        )
        .map(File::from)
        .with_context(|| format!("opening rollout directory {}", dir.display()))?;
        let metadata = directory.metadata()?;
        ensure!(
            metadata.uid() == process::geteuid().as_raw() && metadata.mode() & PRIVATE == 0,
            "rollout directory must be private and owned by the effective user"
        );
        let lock = rfs::openat(
            &directory,
            LOCK,
            OFlags::RDWR | FILE_FLAGS | create,
            FileMode::RUSR | FileMode::WUSR,
        )
        .map(File::from)
        .context("opening rollout lock; initialize the pool before use")?;
        validate_file(&lock).context("validating rollout lock")?;
        rfs::flock(&lock, FlockOperation::LockExclusive).context("acquiring rollout pool lock")?;
        // The lock is permanent. Refuse to use an inode detached while waiting for it.
        let current = rfs::statat(&directory, LOCK, AtFlags::SYMLINK_NOFOLLOW)?;
        let opened = rfs::fstat(&lock)?;
        ensure!(
            current.st_dev == opened.st_dev
                && current.st_ino == opened.st_ino
                && opened.st_nlink == 1,
            "rollout lock was replaced"
        );
        Ok(Self {
            directory,
            _lock: lock,
        })
    }

    fn load(&self) -> anyhow::Result<Option<Snapshot>> {
        let file = match rfs::openat(
            &self.directory,
            SNAPSHOT,
            OFlags::RDONLY | FILE_FLAGS,
            FileMode::empty(),
        ) {
            Ok(file) => File::from(file),
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(error).context("opening rollout state"),
        };
        validate_file(&file).context("validating rollout state")?;
        let snapshot: Snapshot =
            serde_json::from_reader(BufReader::new(file)).context("decoding rollout state")?;
        ensure!(
            snapshot.version == VERSION,
            "unsupported rollout state version"
        );
        Ok(Some(snapshot))
    }

    fn path(&self) -> PathBuf {
        // Keep tempfile creation and rename relative to the same pinned directory as flock.
        PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()))
    }

    fn temporary(&self) -> anyhow::Result<NamedTempFile> {
        tempfile::Builder::new()
            .prefix(TEMP_PREFIX)
            .rand_bytes(32)
            .permissions(Permissions::from_mode(0o600))
            .tempfile_in(self.path())
            .context("creating rollout state temporary file")
    }

    fn save(&self, mut temporary: NamedTempFile, snapshot: &Snapshot) -> anyhow::Result<()> {
        {
            let mut output = BufWriter::new(temporary.as_file_mut());
            serde_json::to_writer(&mut output, snapshot).context("encoding rollout state")?;
            output.flush().context("writing rollout state")?;
        }
        temporary
            .as_file()
            .sync_all()
            .context("syncing rollout state")?;
        temporary
            .persist(self.path().join(SNAPSHOT))
            // Drop the temporary file now, while its directory descriptor is still open.
            .map_err(|error| error.error)
            .context("committing rollout state")?;
        self.directory
            .sync_all()
            .context("syncing rollout directory")
    }
}

fn generation(file: &NamedTempFile) -> anyhow::Result<String> {
    file.path()
        .file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_prefix(TEMP_PREFIX))
        .map(str::to_owned)
        .context("reading rollout generation from temporary filename")
}

fn validate_file(file: &File) -> anyhow::Result<()> {
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == process::geteuid().as_raw()
            && metadata.mode() & PRIVATE == 0,
        "rollout entry must be a private regular file owned by the effective user"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink, sync::Barrier, thread};

    use super::super::gate::WorstP95;
    use super::*;

    const GROUP: &str = "test-group";

    fn private_directory() -> std::io::Result<tempfile::TempDir> {
        tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir()
    }

    #[test]
    fn flushing_admission_does_not_release_the_lock_to_a_pool_stop() -> anyhow::Result<()> {
        let dir = private_directory()?;
        let path = dir.path();
        initialize(path)?;
        transact(path, |state| {
            state.compare(GROUP)?;
            state.flush()?;
            let competing = File::open(path.join(LOCK))?;
            assert_eq!(
                rfs::flock(&competing, FlockOperation::NonBlockingLockExclusive),
                Err(Errno::AGAIN)
            );
            Ok(())
        })?;
        transact(path, |state| {
            assert_eq!(state.read(GROUP).mode, Mode::Compare);
            state.stop();
            Ok(())
        })?;
        transact(path, |state| {
            assert!(state.stopped());
            Ok(())
        })
    }

    #[test]
    fn explicit_initialization_and_rollback_survive_reopening() -> anyhow::Result<()> {
        let dir = private_directory()?;
        let path = dir.path();
        assert!(transact(path, |_| Ok(())).is_err());
        assert!(!path.join(LOCK).exists());
        initialize(path)?;
        let original = transact(path, |state| {
            assert_eq!(state.read(GROUP).mode, Mode::Legacy);
            state.compare(GROUP)?;
            Ok(state.read(GROUP).generation.to_owned())
        })?;

        initialize(path)?;
        let rolled_back = transact(path, |state| {
            assert_eq!(state.read(GROUP).mode, Mode::Compare);
            state.stop();
            state.rollback(GROUP)?;
            Ok(state.read(GROUP).generation.to_owned())
        })?;
        assert_ne!(original, rolled_back);
        transact(path, |state| {
            assert!(state.stopped());
            assert_eq!(state.read(GROUP).mode, Mode::Legacy);
            assert!(state.compare(GROUP).is_err());
            state.rollback(GROUP)?;
            state.resume();
            state.compare(GROUP)?;
            assert_eq!(state.read(GROUP).generation, rolled_back);
            assert_eq!(state.read("another-group").generation, original);
            Ok(())
        })?;

        // An explicit reset cannot accidentally re-enable any earlier evidence.
        fs::remove_file(path.join(SNAPSHOT))?;
        assert!(transact(path, |_| Ok(())).is_err());
        initialize(path)?;
        transact(path, |state| {
            assert_ne!(state.read(GROUP).generation, original);
            assert_ne!(state.read(GROUP).generation, rolled_back);
            assert_eq!(state.read(GROUP).mode, Mode::Legacy);
            Ok(())
        })
    }

    #[test]
    fn concurrent_controls_only_record_one_transition() -> anyhow::Result<()> {
        let dir = private_directory()?;
        let path = dir.path();
        initialize(path)?;
        transact(path, |state| state.compare(GROUP))?;

        let barrier = &Barrier::new(4);
        thread::scope(|scope| -> anyhow::Result<()> {
            let handles = (0..4)
                .map(|_| {
                    scope.spawn(move || {
                        barrier.wait();
                        transact(path, |state| {
                            state.stop();
                            state.rollback(GROUP)?;
                            Ok(state.read(GROUP).generation.to_owned())
                        })
                    })
                })
                .collect::<Vec<_>>();
            let mut generations = Vec::new();
            for handle in handles {
                generations.push(
                    handle
                        .join()
                        .expect("rollout transaction thread panicked")?,
                );
            }
            assert!(generations.windows(2).all(|pair| pair[0] == pair[1]));
            Ok(())
        })?;
        transact(path, |state| {
            assert!(matches!(
                state.snapshot.audit.as_slice(),
                [
                    Audit::Initialize,
                    Audit::Compare { .. },
                    Audit::Stop,
                    Audit::Rollback { .. }
                ]
            ));
            Ok(())
        })
    }

    #[test]
    fn promotion_is_audited_and_cannot_be_replayed_after_rollback() -> anyhow::Result<()> {
        let dir = private_directory()?;
        let path = dir.path();
        initialize(path)?;
        let evidence = Evidence {
            report_sha256: "b".repeat(64),
            valid_pairs: 30,
            jobs: 1,
            baseline_source: "a".repeat(64),
            valid_until: u64::MAX,
            worst_p95: WorstP95 {
                machine: "machine".to_owned(),
                cache: "warm".to_owned(),
                jobs: 1,
                legacy_ms: 10,
                candidate_ms: 9,
            },
        };
        let generation = transact(path, |state| {
            state.compare(GROUP)?;
            let generation = state.read(GROUP).generation.to_owned();
            state.promote(GROUP, &generation, evidence.clone())?;
            Ok(generation)
        })?;

        transact(path, |state| {
            state.promote(GROUP, &generation, evidence.clone())?;
            state.stop();
            assert!(state.stopped());
            assert_eq!(state.read(GROUP).mode, Mode::Native);
            assert_eq!(state.read(GROUP).evidence, Some(&evidence));
            state.rollback(GROUP)?;
            state.resume();
            state.compare(GROUP)
        })?;
        assert!(
            transact(path, |state| state.promote(
                GROUP,
                &generation,
                evidence.clone()
            ))
            .is_err()
        );
        assert!(
            transact(path, |state| {
                let current = state.read(GROUP).generation.to_owned();
                state.promote(GROUP, &current, evidence.clone())
            })
            .is_err()
        );
        transact(path, |state| {
            assert_eq!(state.read(GROUP).mode, Mode::Compare);
            assert!(state.read(GROUP).evidence.is_none());
            let [
                Audit::Initialize,
                Audit::Compare { .. },
                Audit::Promote {
                    evidence: promoted, ..
                },
                Audit::Stop,
                Audit::Rollback { .. },
                Audit::Resume,
                Audit::Compare { .. },
            ] = state.snapshot.audit.as_slice()
            else {
                anyhow::bail!("unexpected rollout audit history");
            };
            assert_eq!(promoted, &evidence);
            Ok(())
        })
    }

    #[test]
    fn failed_edit_does_not_write_state_or_audit() -> anyhow::Result<()> {
        let dir = private_directory()?;
        let path = dir.path();
        initialize(path)?;
        transact(path, |state| state.compare(GROUP))?;
        let snapshot = path.join(SNAPSHOT);
        let before = fs::read(&snapshot)?;
        let inode = fs::metadata(&snapshot)?.ino();
        assert!(
            transact::<()>(path, |state| {
                state.stop();
                state.rollback(GROUP)?;
                anyhow::bail!("cancel transaction");
            })
            .is_err()
        );
        assert_eq!(fs::read(&snapshot)?, before);
        assert_eq!(fs::metadata(&snapshot)?.ino(), inode);
        for entry in fs::read_dir(path)? {
            assert!(
                !entry?
                    .file_name()
                    .to_string_lossy()
                    .starts_with(TEMP_PREFIX)
            );
        }
        transact(path, |state| {
            assert!(!state.stopped());
            assert_eq!(state.read(GROUP).mode, Mode::Compare);
            Ok(())
        })
    }

    #[test]
    fn refuses_writable_or_redirected_state() -> anyhow::Result<()> {
        let dir = private_directory()?;
        let path = dir.path();
        initialize(path)?;
        let snapshot = path.join(SNAPSHOT);
        fs::set_permissions(&snapshot, Permissions::from_mode(0o622))?;
        assert!(transact(path, |_| Ok(())).is_err());
        assert!(initialize(path).is_err());

        fs::set_permissions(&snapshot, Permissions::from_mode(0o600))?;
        let moved = path.join("other-state.json");
        fs::rename(&snapshot, &moved)?;
        symlink(&moved, &snapshot)?;
        assert!(transact(path, |_| Ok(())).is_err());
        assert!(initialize(path).is_err());
        Ok(())
    }
}
