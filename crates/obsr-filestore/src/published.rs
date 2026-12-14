//! Confined access to the publisher's namespace on a shared repository volume.

mod download;
mod lock;
mod path;
mod snapshot;
#[cfg(test)]
mod tests;

use std::{
    fmt,
    io::Read as _,
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
};

use rustix::{
    fs::{self, Dev, Dir, FileType},
    io::Errno,
};
use uuid::Uuid;

use crate::{
    StoreError,
    path::{IDENTITY, PUBLISHED},
    volume::{
        dot_entry, entry_type, new_directory, open_child, open_regular, open_root,
        valid_identity_component,
    },
};

pub use download::{PublishedEntry, PublishedListEntry};
pub use lock::{PrpLock, SnapshotEntry};
pub use path::{PublishedFormat, PublishedKind, PublishedPath};
pub use snapshot::{BuildReader, SealedSnapshot, StagedSnapshot};

const CURRENT: &str = "current";
const TREE: &str = "tree";
const MANIFEST: &str = "manifest.json";
const REPO_MARKER_PREFIX: &str = "obsr-volume-v1\nrepo\n";

/// A canonical snapshot basename containing a positive generation and a random nonce.
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SnapshotName {
    generation: i64,
    name: String,
}

impl SnapshotName {
    /// Creates a randomly named snapshot for a publication generation.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPath`] if the generation is not positive.
    pub fn new(generation: i64) -> Result<Self, StoreError> {
        if generation <= 0 {
            return Err(StoreError::InvalidPath);
        }
        Ok(Self {
            generation,
            name: format!("{generation}-{:016x}", nonce()),
        })
    }

    /// Returns the generation assigned by the publication row.
    pub fn generation(&self) -> i64 {
        self.generation
    }

    /// Returns the validated basename of a sealed snapshot.
    pub fn as_str(&self) -> &str {
        &self.name
    }

    fn staged_name(&self) -> String {
        format!(".{self}.tmp")
    }

    fn parse_generation(name: &str) -> Result<i64, StoreError> {
        let (generation, nonce) = name.split_once('-').ok_or(StoreError::InvalidPath)?;
        if nonce.len() != 16
            || !nonce
                .bytes()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(StoreError::InvalidPath);
        }
        positive_id(generation).ok_or(StoreError::InvalidPath)
    }
}

impl FromStr for SnapshotName {
    type Err = StoreError;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Ok(Self {
            generation: Self::parse_generation(name)?,
            name: name.into(),
        })
    }
}

impl fmt::Display for SnapshotName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A publisher's non-exclusive handle to a marked repository volume.
#[derive(Clone, Debug)]
pub struct PublishArea(Arc<AreaInner>);

#[derive(Debug)]
struct AreaInner {
    root: OwnedFd,
    path: PathBuf,
    shard: String,
    device: Dev,
}

impl PublishArea {
    /// Reads the repository volume marker without taking the primary volume lock.
    ///
    /// # Errors
    ///
    /// Fails if the root or marker is not safely accessible, or the marker is not
    /// a valid repository volume identity. Does not create or modify any files.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let root = open_root(path)?;
        let device = fs::fstat(&root)?.st_dev;
        let mut marker = String::new();
        match open_regular(&root, IDENTITY, device) {
            Ok(file) => file
                .take((REPO_MARKER_PREFIX.len() + 255 + 2) as u64)
                .read_to_string(&mut marker)
                .map_err(|error| {
                    if error.kind() == std::io::ErrorKind::InvalidData {
                        StoreError::InvalidIdentity
                    } else {
                        error.into()
                    }
                })?,
            Err(StoreError::NotFound) => return Err(StoreError::InvalidIdentity),
            Err(error) => return Err(error),
        };
        let shard = marker
            .strip_prefix(REPO_MARKER_PREFIX)
            .and_then(|marker| marker.strip_suffix('\n'))
            .filter(|shard| valid_identity_component(shard))
            .ok_or(StoreError::InvalidIdentity)?
            .to_owned();
        Ok(Self(Arc::new(AreaInner {
            root,
            path: path.into(),
            shard,
            device,
        })))
    }

    /// Returns the shard name from the verified marker.
    pub fn shard_name(&self) -> &str {
        &self.0.shard
    }

    /// Lists the IDs with a publisher directory, completing any interrupted root retirement.
    ///
    /// # Errors
    ///
    /// Fails if the publication namespace or a recognized repository entry is unsafe
    /// or cannot be inspected.
    pub fn repositories(&self) -> Result<Vec<i64>, StoreError> {
        let Some(published) = optional(open_child(&self.0.root, PUBLISHED, self.0.device))? else {
            return Ok(Vec::new());
        };
        let mut ids = Vec::new();
        for entry in Dir::read_from(&published)? {
            let entry = entry?;
            let name = entry.file_name();
            if dot_entry(name) {
                continue;
            }
            let Ok(name) = name.to_str() else {
                continue;
            };
            if let Some(id) = positive_id(name) {
                match optional(entry_type(&published, name, self.0.device))? {
                    Some(FileType::Directory) => ids.push(id),
                    None => {}
                    Some(_) => return Err(StoreError::UnexpectedEntry),
                }
            } else if lock::retired_name(name) {
                lock::reap_retired(&published, name, self.0.device)?;
            }
        }
        ids.sort_unstable();
        Ok(ids)
    }

    /// Opens or creates a publisher directory under `published/<repository_id>/`.
    ///
    /// # Errors
    ///
    /// Fails for nonpositive IDs, unsafe entries, or filesystem errors.
    pub fn repository(&self, repository_id: i64) -> Result<PrpDir, StoreError> {
        let name = repository_name(repository_id)?;
        let published = ensure_directory(&self.0.root, PUBLISHED, self.0.device)?;
        let dir = ensure_directory(&published, &name, self.0.device)?;
        Ok(self.prp_dir(published, dir, name))
    }

    /// Opens an existing publisher directory without creating anything.
    ///
    /// # Errors
    ///
    /// Fails for nonpositive IDs, unsafe entries, or filesystem errors.
    pub fn existing_repository(&self, repository_id: i64) -> Result<Option<PrpDir>, StoreError> {
        let name = repository_name(repository_id)?;
        let Some(published) = optional(open_child(&self.0.root, PUBLISHED, self.0.device))? else {
            return Ok(None);
        };
        let dir = optional(open_child(&published, &name, self.0.device))?;
        Ok(dir.map(|dir| self.prp_dir(published, dir, name)))
    }

    fn prp_dir(&self, published: OwnedFd, dir: OwnedFd, name: String) -> PrpDir {
        PrpDir(Arc::new(PrpInner {
            area: self.clone(),
            published,
            dir,
            name,
        }))
    }
}

/// A publisher directory for one persisted repository ID.
#[derive(Clone, Debug)]
pub struct PrpDir(Arc<PrpInner>);

#[derive(Debug)]
struct PrpInner {
    area: PublishArea,
    published: OwnedFd,
    dir: OwnedFd,
    name: String,
}

impl PrpDir {
    fn device(&self) -> Dev {
        self.0.area.0.device
    }

    fn path(&self) -> PathBuf {
        self.0.area.0.path.join(PUBLISHED).join(&self.0.name)
    }
}

fn repository_name(id: i64) -> Result<String, StoreError> {
    if id <= 0 {
        return Err(StoreError::InvalidPath);
    }
    Ok(id.to_string())
}

fn positive_id(value: &str) -> Option<i64> {
    if value.starts_with('0') || !value.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn nonce() -> u128 {
    let bits = Uuid::new_v4().as_u128();
    // The first 48 and last 16 bits are random, excluding version and variant.
    ((bits >> 80) << 16) | (bits & 0xffff)
}

fn ensure_directory(parent: impl AsFd, name: &str, device: Dev) -> Result<OwnedFd, StoreError> {
    match open_child(&parent, name, device) {
        Err(StoreError::NotFound) => {
            match new_directory(&parent, name) {
                Ok(()) | Err(StoreError::AlreadyExists) => {}
                Err(error) => return Err(error),
            }
            let dir = open_child(&parent, name, device)?;
            fs::fsync(parent)?;
            Ok(dir)
        }
        other => other,
    }
}

fn optional<T>(result: Result<T, StoreError>) -> Result<Option<T>, StoreError> {
    match result {
        Err(StoreError::NotFound) => Ok(None),
        other => other.map(Some),
    }
}

fn read_link(parent: &OwnedFd, name: &str, device: Dev) -> Result<String, StoreError> {
    if entry_type(parent, name, device)? != FileType::Symlink {
        return Err(StoreError::UnexpectedEntry);
    }
    match fs::readlinkat(parent, name, Vec::new()) {
        Ok(target) => target.into_string().map_err(|_| StoreError::InvalidPath),
        Err(Errno::INVAL) => Err(StoreError::UnexpectedEntry),
        Err(error) => Err(error.into()),
    }
}

fn current(parent: &OwnedFd, device: Dev) -> Result<Option<SnapshotName>, StoreError> {
    optional(read_link(parent, CURRENT, device))?
        .map(|name| {
            Ok(SnapshotName {
                generation: SnapshotName::parse_generation(&name)?,
                name,
            })
        })
        .transpose()
}
