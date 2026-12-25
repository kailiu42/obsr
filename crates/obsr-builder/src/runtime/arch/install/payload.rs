// SPDX-License-Identifier: GPL-2.0-or-later

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};

use super::super::package::Member;

pub(super) const MAX_MEMBERS: u32 = 250_000;
const MAX_MEMBER_PATH_BYTES: usize = 32 * 1024 * 1024;
const MOUNT_DIRS: &[&str] = &[
    "dev", "dev/pts", "dev/shm", "proc", "run", "run/lock", "sys",
];
pub(super) const PROTECTED: &[&str] = &[
    "dev",
    "dev/pts",
    "dev/shm",
    "proc",
    "run",
    "run/lock",
    "sys",
    ".obsr",
    ".obsr-installed-root",
    "obsr-build",
    "var/lib/pacman",
    "var/log/pacman.log",
];

#[derive(Default)]
pub(super) struct Inventory {
    entries: BTreeMap<PathBuf, Owners>,
    count: u32,
    bytes: u64,
    path_bytes: usize,
}

#[derive(Default)]
struct Owners {
    leaves: u32,
    directory: bool,
}

pub(super) struct PackageMembers<'a> {
    inventory: &'a mut Inventory,
    install: bool,
    seen: HashMap<PathBuf, bool>,
}

impl Inventory {
    pub(super) fn new(bytes: u64) -> Self {
        Self {
            bytes,
            ..Self::default()
        }
    }

    pub(super) fn package(&mut self, install: bool) -> PackageMembers<'_> {
        PackageMembers {
            inventory: self,
            install,
            seen: HashMap::new(),
        }
    }

    pub(super) fn finish(self, check_running: impl Fn() -> Result<()>) -> Result<()> {
        for (path, owners) in &self.entries {
            check_running()?;
            // libalpm enables ARCHIVE_EXTRACT_SECURE_SYMLINKS. Reject any
            // member below an archived non-directory, rather than depending
            // on extraction order or allowing either parser's alias rules to
            // redirect a native write.
            for parent in path
                .ancestors()
                .skip(1)
                .filter(|path| !path.as_os_str().is_empty())
            {
                ensure!(
                    !self
                        .entries
                        .get(parent)
                        .is_some_and(|owners| owners.leaves != 0),
                    "Arch package payload uses non-directory ancestor {parent:?}"
                );
            }
            ensure!(
                owners.leaves == 0 || (owners.leaves == 1 && !owners.directory),
                "Arch file {path:?} is also claimed by another package"
            );
        }
        Ok(())
    }
}

impl PackageMembers<'_> {
    pub(super) fn visit(&mut self, member: Member<'_>) -> Result<()> {
        let length = member.size;
        ensure!(
            self.inventory.count < MAX_MEMBERS,
            "Arch install payload exceeds member limit"
        );
        self.inventory.count += 1;
        self.inventory.bytes =
            self.inventory.bytes.checked_sub(length).ok_or_else(|| {
                anyhow::anyhow!("Arch install payload exceeds expanded byte limit")
            })?;
        if !self.install {
            return Ok(());
        }
        let path = member.path;
        let directory = member.kind.is_dir();
        let native_name = if directory {
            member
                .raw_path
                .strip_suffix(b"/")
                .unwrap_or(member.raw_path)
        } else {
            member.raw_path
        };
        ensure!(
            !path.as_os_str().is_empty() && native_name == path.as_os_str().as_bytes(),
            "non-canonical Arch archive member {:?}",
            OsStr::from_bytes(member.raw_path)
        );
        ensure!(
            member.kind.is_file()
                || directory
                || member.kind.is_symlink()
                || member.kind.is_hard_link(),
            "unsupported Arch archive member {path:?}"
        );
        ensure!(
            member.kind.is_file() || length == 0,
            "non-empty Arch directory or link {path:?}"
        );
        self.inventory.path_bytes += native_name.len();
        ensure!(
            self.inventory.path_bytes <= MAX_MEMBER_PATH_BYTES,
            "Arch install payload exceeds inventory path byte limit"
        );
        ensure!(
            self.seen
                .insert(path.to_path_buf(), member.kind.is_file())
                .is_none(),
            "duplicate Arch archive member {path:?}"
        );
        if native_name.starts_with(b".") {
            // libalpm reserves every top-level dot name for package database
            // metadata. Only these known regular files may be present.
            ensure!(
                member.kind.is_file()
                    && matches!(
                        native_name,
                        b".PKGINFO" | b".BUILDINFO" | b".MTREE" | b".INSTALL" | b".CHANGELOG"
                    ),
                "unsupported Arch package metadata member {path:?}"
            );
            return Ok(());
        }
        if directory && MOUNT_DIRS.iter().any(|name| path == Path::new(name)) {
            return Ok(());
        }
        // Some packages declare the database directory, but never own a
        // database file; bootstrap leaves creating it to the runtime.
        if directory && path == Path::new(super::DB) {
            return Ok(());
        }
        ensure!(
            !PROTECTED.iter().any(|name| path.starts_with(name))
                && (directory
                    || !PROTECTED
                        .iter()
                        .any(|name| Path::new(name).starts_with(path))),
            "Arch package payload accesses a runtime-owned path {path:?}"
        );
        if member.kind.is_hard_link() {
            let raw = member
                .link
                .ok_or_else(|| anyhow::anyhow!("missing Arch hardlink target"))?;
            let target = Path::new(OsStr::from_bytes(raw));
            ensure!(
                !raw.starts_with(b".")
                    && self
                        .seen
                        .get_key_value(target)
                        .is_some_and(|(path, &regular)| {
                            regular && path.as_os_str().as_bytes() == raw
                        }),
                "Arch hardlink {path:?} does not name an earlier regular file in its package"
            );
        } else if member.kind.is_symlink() {
            ensure!(
                member
                    .link
                    .is_some_and(|target| !target.is_empty() && !target.contains(&0)),
                "Arch symlink {path:?} has an invalid target"
            );
        }
        let owners = self
            .inventory
            .entries
            .entry(path.to_path_buf())
            .or_default();
        if directory {
            owners.directory = true;
        } else {
            owners.leaves += 1;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tar::EntryType;

    fn member(path: &[u8], kind: EntryType) -> Member<'_> {
        Member {
            path: Path::new(OsStr::from_bytes(path)),
            raw_path: path,
            kind,
            link: None,
            size: 0,
        }
    }

    #[test]
    fn rejects_two_package_owners_before_authorizing_bootstrap_overwrites() -> Result<()> {
        let mut inventory = Inventory::new(1024);
        for _ in 0..2 {
            inventory
                .package(true)
                .visit(member(b"usr/bin/tool", EntryType::Regular))?;
        }
        assert!(inventory.finish(|| Ok(())).is_err());
        Ok(())
    }

    #[test]
    fn rejects_writes_below_a_symlink_and_direct_writes_to_runtime_paths() -> Result<()> {
        let mut inventory = Inventory::new(1024);
        let mut package = inventory.package(true);
        assert!(
            package
                .visit(member(b".obsr/objects/7.pkg.tar", EntryType::Regular))
                .is_err()
        );
        package.visit(Member {
            link: Some(b"/run"),
            ..member(b"alias", EntryType::Symlink)
        })?;
        package.visit(member(b"alias/child", EntryType::Regular))?;
        assert!(inventory.finish(|| Ok(())).is_err());
        Ok(())
    }
}
