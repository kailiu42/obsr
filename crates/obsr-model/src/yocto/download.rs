//! Identity of immutable downloads and their paths in a BitBake mirror.

use std::collections::{BTreeMap, BTreeSet, btree_map::Entry};

use sha2::{Digest as _, Sha256 as Hasher};
use thiserror::Error;

use super::{LayerPath, YoctoDownloadRequirement, YoctoPlanOutput, is_layer_path};
use crate::types::Sha256;

/// Top-level cache namespace reserved for revision-addressed SCM mirrors.
pub const SCM_MIRROR_PREFIX: &str = "obsr-scm";

/// Cache identity for one native BitBake download path.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlannedDownload {
    /// Path relative to the domain's download namespace.
    pub object_path: LayerPath,
    /// Expected content checksum for ordinary downloads, when known.
    pub sha256: Option<Sha256>,
}

/// The plan or object path does not identify an unambiguous download.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("invalid Yocto download object")]
pub struct DownloadObjectError;

/// Whether the native path is a full Git mirror (whose name lacks a revision).
#[must_use]
pub fn is_scm_mirror_name(path: &LayerPath) -> bool {
    is_full_git_name(path.as_str())
}

fn is_full_git_name(path: &str) -> bool {
    !path.contains('/') && path.starts_with("git2_") && path.ends_with(".tar.gz")
}

fn reserved(path: &str) -> bool {
    path.split('/').next() == Some(SCM_MIRROR_PREFIX)
}

/// Returns the native mirror path for a pinned cache object.
///
/// # Errors
///
/// Rejects malformed revision-addressed paths and unversioned full Git mirrors.
pub fn download_mirror_path(object: &LayerPath) -> Result<&str, DownloadObjectError> {
    mirror_path(object.as_str())
}

/// Whether a string can identify a download object with a native destination.
#[must_use]
pub fn download_object_path_is_valid(path: &str) -> bool {
    mirror_path(path).is_ok()
}

pub(super) fn mirror_path(object: &str) -> Result<&str, DownloadObjectError> {
    if !is_layer_path(object) {
        return Err(DownloadObjectError);
    }
    if !reserved(object) {
        return (!is_full_git_name(object))
            .then_some(object)
            .ok_or(DownloadObjectError);
    }
    let (_, suffix) = object.split_once('/').ok_or(DownloadObjectError)?;
    let (digest, name) = suffix.split_once('/').ok_or(DownloadObjectError)?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || name.contains('/')
        || name.starts_with('-')
        || name == SCM_MIRROR_PREFIX
    {
        return Err(DownloadObjectError);
    }
    Ok(name)
}

#[derive(Default)]
struct Constraints<'a> {
    revisions: BTreeSet<(&'a str, &'a str)>,
    sha256: Option<&'a Sha256>,
}

impl YoctoPlanOutput {
    /// Derives one immutable cache object per native path across non-skipped units.
    ///
    /// # Errors
    ///
    /// Rejects invalid constraints, missing revisions on full Git mirrors, and
    /// incompatible requirements for the same native path.
    pub fn download_objects(
        &self,
    ) -> Result<BTreeMap<LayerPath, PlannedDownload>, DownloadObjectError> {
        let mut downloads: BTreeMap<&LayerPath, Constraints<'_>> = BTreeMap::new();
        for unit in &self.units {
            for requirement in &unit.downloads {
                validate_requirement(requirement)?;
                if unit.skip_reason.is_some() {
                    continue;
                }
                let constraints = match downloads.entry(&requirement.filename) {
                    Entry::Vacant(entry) => entry.insert(Constraints::default()),
                    Entry::Occupied(entry) => {
                        if entry.get().revisions.is_empty() != requirement.revisions.is_empty() {
                            return Err(DownloadObjectError);
                        }
                        entry.into_mut()
                    }
                };
                if let Some(sha) = &requirement.sha256 {
                    if constraints.sha256.is_some_and(|previous| previous != sha) {
                        return Err(DownloadObjectError);
                    }
                    constraints.sha256 = Some(sha);
                }
                extend_revisions(constraints, requirement);
            }
        }
        downloads
            .into_iter()
            .map(|(filename, constraints)| {
                let object_path = if constraints.revisions.is_empty() {
                    filename.clone()
                } else {
                    versioned_path(filename, constraints.revisions)?
                };
                Ok((
                    filename.clone(),
                    PlannedDownload {
                        object_path,
                        sha256: constraints.sha256.cloned(),
                    },
                ))
            })
            .collect()
    }
}

fn extend_revisions<'a>(
    constraints: &mut Constraints<'a>,
    requirement: &'a YoctoDownloadRequirement,
) {
    constraints
        .revisions
        .extend(requirement.revisions.iter().map(|revision| {
            (
                revision.revision.as_str(),
                revision.branch.as_deref().unwrap_or(""),
            )
        }));
}

fn validate_requirement(requirement: &YoctoDownloadRequirement) -> Result<(), DownloadObjectError> {
    let filename = requirement.filename.as_str();
    let revisions = &requirement.revisions;
    if reserved(filename)
        || (revisions.is_empty() && is_full_git_name(filename))
        || (!revisions.is_empty() && (filename.contains('/') || requirement.sha256.is_some()))
        || revisions.len() > 64
        || revisions.iter().any(|item| {
            let revision = &item.revision;
            !(1..=128).contains(&revision.len())
                || !revision
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._:+-".contains(&b))
                || item.branch.as_deref().is_some_and(|branch| {
                    !(1..=255).contains(&branch.len())
                        || branch.contains("..")
                        || branch.starts_with('/')
                        || branch.ends_with('/')
                        || branch.chars().any(|c| c.is_control() || c.is_whitespace())
                })
        })
    {
        return Err(DownloadObjectError);
    }
    Ok(())
}

fn versioned_path(
    filename: &LayerPath,
    revisions: BTreeSet<(&str, &str)>,
) -> Result<LayerPath, DownloadObjectError> {
    let mut hash = Hasher::new();
    hash.update(b"obsr-scm-mirror/v1\n");
    hash.update(filename.as_str());
    hash.update(b"\n");
    for (revision, branch) in revisions {
        hash.update(revision);
        hash.update(b"\t");
        hash.update(branch);
        hash.update(b"\n");
    }
    let mut path = String::with_capacity(SCM_MIRROR_PREFIX.len() + 66 + filename.as_str().len());
    path.push_str(SCM_MIRROR_PREFIX);
    path.push('/');
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in hash.finalize() {
        path.push(char::from(HEX[usize::from(byte >> 4)]));
        path.push(char::from(HEX[usize::from(byte & 15)]));
    }
    path.push('/');
    path.push_str(filename.as_str());
    path.try_into().map_err(|_| DownloadObjectError)
}
