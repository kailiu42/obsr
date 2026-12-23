// SPDX-License-Identifier: GPL-2.0-or-later

use std::{
    fs::{self, File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
};

use anyhow::{Result, ensure};
use obsr_proto::builder::v1::IsolationClass;
use rustix::fs::{FallocateFlags, OFlags, fallocate, fcntl_getfl};

use super::{LocalBudget, LocalProfile};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RootStamp {
    pub(crate) key: [u8; 32],
    pub(crate) nonce: [u8; 16],
    pub(crate) root_bytes: u64,
}

impl RootStamp {
    pub(crate) fn encode(self) -> [u8; 56] {
        let mut bytes = [0; 56];
        bytes[..32].copy_from_slice(&self.key);
        bytes[32..48].copy_from_slice(&self.nonce);
        bytes[48..].copy_from_slice(&self.root_bytes.to_le_bytes());
        bytes
    }

    pub(crate) fn decode(bytes: &[u8; 56]) -> Self {
        let mut key = [0; 32];
        let mut nonce = [0; 16];
        let mut size = [0; 8];
        key.copy_from_slice(&bytes[..32]);
        nonce.copy_from_slice(&bytes[32..48]);
        size.copy_from_slice(&bytes[48..]);
        Self {
            key,
            nonce,
            root_bytes: u64::from_le_bytes(size),
        }
    }
}

pub(super) fn nonce() -> Result<[u8; 16]> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[derive(Debug, Clone, Copy)]
pub(super) enum Target<'a> {
    Directory(&'a Path),
    Raw(&'a File),
}

impl Target<'_> {
    fn metadata(self, profile: &LocalProfile) -> Result<Metadata> {
        match self {
            Self::Directory(path) => {
                ensure!(
                    profile.trusted.isolation == IsolationClass::Container && path.is_absolute(),
                    "container root must be an absolute directory"
                );
                let metadata = fs::symlink_metadata(path)?;
                ensure!(metadata.is_dir(), "container root must not be a symlink");
                Ok(metadata)
            }
            Self::Raw(file) => {
                let metadata = file.metadata()?;
                let flags = fcntl_getfl(file)?;
                ensure!(
                    profile.trusted.isolation == IsolationClass::Kvm
                        && metadata.is_file()
                        && flags.intersection(OFlags::ACCMODE) == OFlags::RDWR
                        && !flags.contains(OFlags::APPEND),
                    "KVM root must be a read-write regular file"
                );
                Ok(metadata)
            }
        }
    }
}

/// Exclusive empty target. It must not have been initialized by another operation.
#[derive(Debug)]
pub struct FreshRoot<'a>(pub(super) Target<'a>);

impl<'a> FreshRoot<'a> {
    /// Use an empty caller-owned directory on the configured size-capped filesystem.
    #[must_use]
    pub const fn directory(path: &'a Path) -> Self {
        Self(Target::Directory(path))
    }

    /// Use a new zero-length read-write file. The builder reserves the raw disk.
    #[must_use]
    pub const fn raw(file: &'a File) -> Self {
        Self(Target::Raw(file))
    }

    pub(super) fn prepare(
        &self,
        profile: &LocalProfile,
        budget: LocalBudget,
        key: [u8; 32],
    ) -> Result<RootIdentity> {
        let metadata = self.0.metadata(profile)?;
        match self.0 {
            Target::Directory(path) => ensure!(
                fs::read_dir(path)?.next().transpose()?.is_none(),
                "installation target is not empty"
            ),
            Target::Raw(file) => {
                ensure!(metadata.len() == 0, "installation disk is not empty");
                ensure!(
                    budget.root_bytes.is_multiple_of(512),
                    "installation disk size must be sector aligned"
                );
                fallocate(file, FallocateFlags::empty(), 0, budget.root_bytes)?;
            }
        }
        Ok(RootIdentity {
            stamp: RootStamp {
                key,
                nonce: nonce()?,
                root_bytes: budget.root_bytes,
            },
            profile: profile.fingerprint,
            baseline: [metadata.dev(), metadata.ino()],
        })
    }
}

/// Proof of completed installation and clean shutdown; the caller may now snapshot.
#[derive(Debug)]
pub struct CleanInstall(pub(super) RootIdentity);

impl CleanInstall {
    /// Identity to record with the baseline and its working copies.
    #[must_use]
    pub const fn identity(&self) -> RootIdentity {
        self.0
    }
}

/// Identity persisted by the caller alongside its trusted working-root registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootIdentity {
    pub(super) stamp: RootStamp,
    profile: [u8; 32],
    baseline: [u64; 2],
}

impl RootIdentity {
    /// Encode the identity for trusted local storage, independent of the runner protocol.
    #[must_use]
    pub fn to_bytes(self) -> [u8; 108] {
        let mut bytes = [0; 108];
        bytes[..4].copy_from_slice(b"ORI1");
        bytes[4..60].copy_from_slice(&self.stamp.encode());
        bytes[60..92].copy_from_slice(&self.profile);
        bytes[92..100].copy_from_slice(&self.baseline[0].to_le_bytes());
        bytes[100..108].copy_from_slice(&self.baseline[1].to_le_bytes());
        bytes
    }

    /// Decode one identity from the caller's trusted registry.
    ///
    /// # Errors
    /// Rejects unsupported versions and corrupt lengths.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == 108 && &bytes[..4] == b"ORI1",
            "invalid local root identity"
        );
        Ok(Self {
            stamp: RootStamp::decode(bytes[4..60].try_into()?),
            profile: bytes[60..92].try_into()?,
            baseline: [
                u64::from_le_bytes(bytes[92..100].try_into()?),
                u64::from_le_bytes(bytes[100..108].try_into()?),
            ],
        })
    }
}

/// Exclusive working copy, never the baseline itself.
#[derive(Debug)]
pub struct WorkRoot<'a> {
    pub(super) target: Target<'a>,
    pub(super) identity: RootIdentity,
}

impl<'a> WorkRoot<'a> {
    /// Borrow a caller-owned COW directory with the same filesystem and ID mapping.
    #[must_use]
    pub const fn directory(path: &'a Path, identity: RootIdentity) -> Self {
        Self {
            target: Target::Directory(path),
            identity,
        }
    }

    /// Borrow a caller-owned raw COW image. The host never mounts it.
    #[must_use]
    pub const fn raw(file: &'a File, identity: RootIdentity) -> Self {
        Self {
            target: Target::Raw(file),
            identity,
        }
    }

    pub(super) fn check(&self, profile: &LocalProfile, budget: LocalBudget) -> Result<()> {
        ensure!(
            self.identity.profile == profile.fingerprint
                && self.identity.stamp.root_bytes == budget.root_bytes,
            "working root profile or capacity mismatch"
        );
        let metadata = self.target.metadata(profile)?;
        ensure!(
            [metadata.dev(), metadata.ino()] != self.identity.baseline,
            "refusing a writable session on the clean baseline"
        );
        if let Target::Raw(_) = self.target {
            ensure!(
                metadata.len() == budget.root_bytes,
                "working disk size mismatch"
            );
        }
        Ok(())
    }
}
