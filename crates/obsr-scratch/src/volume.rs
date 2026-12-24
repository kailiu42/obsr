// SPDX-License-Identifier: GPL-2.0-or-later
//! Own thick scratch LVs, their bounded devices, and their kubelet publications.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::{self as rfs, AtFlags, FlockOperation, Mode, OFlags};
use rustix::io::Errno;
use rustix::mount::{
    FsMountFlags, FsOpenFlags, MountAttrFlags, MountPropagationFlags, MoveMountFlags, UnmountFlags,
    fsconfig_create_exclusive, fsconfig_set_string, fsmount, fsopen, mount_change, move_mount,
    unmount,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::protocol::{Error, Id, Role};

pub(crate) const BLOCK: u64 = 4096;
const SECTOR: u64 = 512;
const FEATURES: &str = "has_journal,ext_attr,dir_index,filetype,extent,64bit,sparse_super,large_file,huge_file,metadata_csum";
const GEOMETRY_TAG: &str = "obsr_geo_";
const FS_TAG: &str = "obsr_fs_";
const TARGET_TAG: &str = "obsr_target_";
const UNPUBLISHED_TAG: &str = "obsr_unpublished";
const KATA_TAG: &str = "obsr_kata";
const KATA_FORMAT_STARTED_TAG: &str = "obsr_kata_format_started";
const DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::PATH);

/// An offline-calibrated 4 KiB ext4 layout for one advertised grant.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Geometry {
    /// Exact length of the bounded device, in bytes.
    pub length: u64,
    /// Exact `statfs.f_blocks` of the resulting filesystem.
    pub advertised_blocks: u64,
    /// Exact `statfs.f_bavail` immediately after format, including any kernel metadata reserve.
    pub free_blocks: u64,
    /// Exact number of filesystem inodes.
    pub inodes: u64,
    /// Exact number of 4 KiB filesystem blocks in the internal journal.
    pub journal_blocks: u64,
}

impl Geometry {
    /// Return the charged thick LV length, rejecting invalid or overflowing geometry.
    pub fn allocated_bytes(&self, extent: u64) -> Result<u64, Error> {
        let blocks = self.length / BLOCK;
        if self.length == 0
            || !self.length.is_multiple_of(BLOCK)
            || blocks >= 1 << 48
            || self.advertised_blocks == 0
            || self.free_blocks == 0
            || self.free_blocks >= self.advertised_blocks
            || self.inodes < 16
            || self.inodes > u64::from(u32::MAX)
            || !(1024..=10_240_000).contains(&self.journal_blocks)
            || !self.journal_blocks.is_multiple_of(256)
            || self.journal_blocks > blocks / 2
            || self.advertised_blocks >= blocks - self.journal_blocks
        {
            return Err(Error::Geometry);
        }
        let length = align(self.length, extent)?;
        if length > i64::MAX as u64 {
            return Err(Error::Geometry);
        }
        Ok(length)
    }

    fn tag(self) -> String {
        format!(
            "{GEOMETRY_TAG}{}_{}_{}_{}_{}",
            self.length, self.advertised_blocks, self.free_blocks, self.inodes, self.journal_blocks
        )
    }
}

/// Evidence for the bounded device and its calibrated filesystem.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VolumeDevice {
    /// LVM identity of the underlying thick LV.
    pub lv_uuid: String,
    /// Verified ext4 superblock UUID.
    pub fs_uuid: String,
    /// Major number of the bounded device, not of the underlying LV.
    pub major: u32,
    /// Minor number of the bounded device, not of the underlying LV.
    pub minor: u32,
    /// Exact, verified visible device length in bytes.
    pub length: u64,
    /// Verified `statfs.f_blocks` defining the grant in 4 KiB blocks.
    pub advertised_blocks: u64,
    /// Verified empty filesystem baseline in 4 KiB blocks.
    pub free_blocks: u64,
}

impl VolumeDevice {
    /// Return the canonical block node for this verified bounded mapping.
    ///
    /// Use fresh Kata evidence and keep the claim live while using this path:
    /// removal of the mapping permits the kernel to reuse its device number.
    pub fn kata_device_path(&self) -> PathBuf {
        Dev {
            major: self.major,
            minor: self.minor,
        }
        .path()
    }
}

/// One locked view of the dedicated VG and its thick logical volumes.
#[derive(Debug)]
pub struct VolumeInventory {
    /// Allocation unit in bytes.
    pub extent_bytes: u64,
    /// Total physical extent bytes, before any watermark.
    pub total_bytes: u64,
    /// Physical extent bytes not yet allocated to LVs.
    pub physical_free: u64,
    /// Each realized allocation's reservation, role, physical bytes, and recorded layout.
    pub allocations: Vec<(Id, Role, u64, Geometry)>,
}

/// Host-namespace volume manager for one dedicated VG.
///
/// One private root must be shared by every instance managing the VG. Volume
/// operations lock their reservation and role independently of the VG lock.
/// Ownership and publication intent are committed in LVM metadata. Administrators
/// must not mutate the dedicated VG or its device-mapper tables while it is managed
/// by the service.
#[derive(Debug)]
pub struct VolumeStore {
    root: PathBuf,
    kubelet: PathBuf,
    vg_name: String,
    vg_uuid: String,
    mkfs_config: PathBuf,
}

impl VolumeStore {
    /// Use existing root-owned directories, a pinned VG name and UUID, and a
    /// root-owned formatter configuration. All paths must be absolute and
    /// symlink-free. The lock root must not be accessible to unprivileged users.
    pub fn new(
        root: &Path,
        kubelet: &Path,
        vg_name: &str,
        vg_uuid: &str,
        mkfs_config: &Path,
    ) -> Result<Self, Error> {
        if !safe_name(vg_name) || !valid_lvm_uuid(vg_uuid) {
            return Err(Error::Invalid);
        }
        let root_fd = trusted_dir(root)?;
        if rfs::fstat(root_fd).map_err(unavailable)?.st_mode & 0o077 != 0 {
            return Err(Error::Forbidden);
        }
        trusted_dir(kubelet)?;
        let config_parent = mkfs_config.parent().ok_or(Error::Invalid)?;
        let config_name = mkfs_config.file_name().ok_or(Error::Invalid)?;
        let config_fd = rfs::openat(
            trusted_dir(config_parent)?,
            config_name,
            OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(unavailable)?;
        let config = rfs::fstat(config_fd).map_err(unavailable)?;
        verify_owner(&config)?;
        if rfs::FileType::from_raw_mode(config.st_mode) != rfs::FileType::RegularFile {
            return Err(Error::Forbidden);
        }
        Ok(Self {
            root: root.into(),
            kubelet: kubelet.into(),
            vg_name: vg_name.into(),
            vg_uuid: vg_uuid.into(),
            mkfs_config: mkfs_config.into(),
        })
    }

    /// Return the dedicated VG's currently unallocated physical extent bytes.
    pub fn physical_free(&self) -> Result<u64, Error> {
        let transaction = self.lock_vg()?;
        let vg = transaction.vg()?;
        transaction.inventory(vg.extent()?)?;
        vg.bytes_free()
    }

    /// Return the VG allocation unit in bytes.
    pub fn extent_bytes(&self) -> Result<u64, Error> {
        self.lock_vg()?.vg()?.extent()
    }

    /// List owned allocations for reconciliation against durable reservation IDs.
    ///
    /// Any unrecognized or inconsistent LV in the pinned VG fails the inventory.
    pub fn owned_allocations(&self) -> Result<Vec<(Id, Role, u64, Geometry)>, Error> {
        Ok(self.inventory()?.allocations)
    }

    /// Read the VG and all owned LVs together under the VG lock.
    ///
    /// # Errors
    /// Reject unknown allocations and any discrepancy in the VG's accounting.
    pub fn inventory(&self) -> Result<VolumeInventory, Error> {
        let transaction = self.lock_vg()?;
        let vg = transaction.vg()?;
        let extent_bytes = vg.extent()?;
        let total_bytes = vg.bytes_total()?;
        let physical_free = vg.bytes_free()?;
        let volumes = transaction.inventory(extent_bytes)?;
        let mut allocations = Vec::with_capacity(volumes.len());
        let mut accounted = physical_free;
        for (name, lv) in volumes {
            let (id, role) = identify(&name)?;
            let bytes = decimal(&lv.lv_size)?;
            accounted = accounted.checked_add(bytes).ok_or(Error::Unavailable)?;
            allocations.push((id, role, bytes, lv.geometry()?));
        }
        if accounted != total_bytes {
            return Err(Error::Unavailable);
        }
        Ok(VolumeInventory {
            extent_bytes,
            total_bytes,
            physical_free,
            allocations,
        })
    }

    /// Provision, measure, and publish a volume at an authenticated kubelet target.
    ///
    /// After publication intent is recorded, a retry can verify an existing
    /// mount but cannot mount or format that LV again.
    pub fn publish(
        &self,
        id: Id,
        role: Role,
        geometry: &Geometry,
        target: &Path,
    ) -> Result<VolumeDevice, Error> {
        self.with_volume(id, role, Some(target), |transaction, name| {
            transaction.publish(name, geometry, target, PublicationMode::Userns)
        })
    }

    /// Verify current publication without formatting, mounting, or changing LVM metadata.
    pub fn verify_published(
        &self,
        id: Id,
        role: Role,
        geometry: &Geometry,
        target: &Path,
    ) -> Result<VolumeDevice, Error> {
        self.with_volume(id, role, Some(target), |transaction, name| {
            transaction.verify(name, geometry, target, PublicationMode::Userns)
        })
    }

    /// Unmount only the recorded target and detach the verified bounded device.
    ///
    /// No lazy unmount, deferred removal, or force removal is permitted.
    pub fn unpublish(&self, id: Id, role: Role, target: &Path) -> Result<(), Error> {
        self.with_volume(id, role, Some(target), |transaction, name| {
            transaction.unpublish(name, target)
        })
    }

    /// Publish a root-only reference to a measured Kata disk, not a host mount.
    ///
    /// An interrupted format or publication cannot be resumed by mounting the
    /// device again. If the reference was not committed, revoke and erase the LV.
    ///
    /// # Errors
    /// Reject a foreign target, mismatched mapping, or incomplete publication.
    pub fn publish_kata(
        &self,
        id: Id,
        role: Role,
        geometry: &Geometry,
        target: &Path,
    ) -> Result<VolumeDevice, Error> {
        self.with_volume(id, role, Some(target), |transaction, name| {
            transaction.publish(name, geometry, target, PublicationMode::Kata)
        })
    }

    /// Verify a Kata publication and its bounded disk without mounting either.
    ///
    /// # Errors
    /// Reject a missing reference, incorrect disk identity, or host mount.
    pub fn verify_kata(
        &self,
        id: Id,
        role: Role,
        geometry: &Geometry,
        target: &Path,
    ) -> Result<VolumeDevice, Error> {
        self.with_volume(id, role, Some(target), |transaction, name| {
            transaction.verify(name, geometry, target, PublicationMode::Kata)
        })
    }

    /// Revoke a Kata reference and detach its disk after the sandbox is fenced.
    ///
    /// # Errors
    /// Reject any open backend, holder, host mount, or conflicting target.
    pub fn unpublish_kata(&self, id: Id, role: Role, target: &Path) -> Result<(), Error> {
        self.with_volume(id, role, Some(target), |transaction, name| {
            transaction.unpublish_kata(name, target)
        })
    }

    /// Wipe an unexposed or verified-unpublished LV in full before removing it.
    ///
    /// A busy device, unknown metadata, or identity mismatch leaves capacity
    /// charged. A retry may repeat the wipe but cannot erase a foreign device.
    pub fn erase(&self, id: Id, role: Role) -> Result<(), Error> {
        self.with_volume(id, role, None, |transaction, name| transaction.erase(name))
    }

    fn lock_directory(&self) -> Result<LockDirectory, Error> {
        let dir = trusted_dir(&self.root)?;
        let stat = verify_private_dir(&dir)?;
        Ok(LockDirectory {
            dir,
            owner: stat.st_uid,
        })
    }

    // Lock order is volume, then target, then VG. Inventory never waits on a
    // volume or target. Every volume operation starts with a fresh VG snapshot,
    // including after a previous process died while its LVM command ran.
    fn with_volume<T>(
        &self,
        id: Id,
        role: Role,
        target: Option<&Path>,
        run: impl FnOnce(&Transaction<'_>, &str) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let name = volume_name(id, role);
        let locks = self.lock_directory()?;
        locks.with_lock(&name, |lock| {
            let transaction = Transaction { store: self, lock };
            if let Some(target) = target {
                transaction.target_parts(target)?;
                // Different roles must not race to publish to or remove the
                // same target, even if their callers supply conflicting paths.
                let key = format!("target_{}", target_digest(target));
                locks.with_lock(&key, |_target_lock| run(&transaction, &name))
            } else {
                run(&transaction, &name)
            }
        })
    }

    fn lock_vg(&self) -> Result<VgTransaction<'_>, Error> {
        let lock = self.lock_directory()?.lock("volume.lock")?;
        Ok(VgTransaction { store: self, lock })
    }

    fn lookup(&self, name: &str) -> Result<(u64, Option<Lv>), Error> {
        let vg = self.lock_vg()?;
        let extent = vg.vg()?.extent()?;
        Ok((extent, vg.lv(name, extent)?))
    }
}

struct LockDirectory {
    dir: OwnedFd,
    owner: u32,
}

impl LockDirectory {
    fn open(&self, name: &str, flags: OFlags) -> Result<OwnedFd, Error> {
        rfs::openat(
            &self.dir,
            name,
            flags | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(unavailable)
    }

    fn validate(&self, lock: &OwnedFd) -> Result<rfs::Stat, Error> {
        let metadata = rfs::fstat(lock).map_err(unavailable)?;
        if metadata.st_uid != self.owner
            || metadata.st_nlink > 1
            || metadata.st_mode & 0o077 != 0
            || rfs::FileType::from_raw_mode(metadata.st_mode) != rfs::FileType::RegularFile
        {
            return Err(Error::Forbidden);
        }
        Ok(metadata)
    }

    fn is_current(&self, name: &str, open: &rfs::Stat) -> Result<bool, Error> {
        match rfs::statat(&self.dir, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(named) => Ok(named.st_dev == open.st_dev && named.st_ino == open.st_ino),
            Err(Errno::NOENT) => Ok(false),
            Err(error) => Err(unavailable(error)),
        }
    }

    fn lock(&self, name: &str) -> Result<OwnedFd, Error> {
        loop {
            let lock = self.open(name, OFlags::CREATE)?;
            let metadata = self.validate(&lock)?;
            rfs::flock(&lock, FlockOperation::LockExclusive).map_err(unavailable)?;
            // A waiter may have opened this inode before idle cleanup.
            // It must not use a detached lock, even if flock succeeds.
            if self.is_current(name, &metadata)? {
                return Ok(lock);
            }
        }
    }

    fn with_lock<T>(
        &self,
        name: &str,
        run: impl FnOnce(OwnedFd) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let result = run(self.lock(name)?);
        self.remove_idle(name);
        result
    }

    fn remove_idle(&self, name: &str) {
        // Reacquire through a new description. A contender or a surviving
        // subprocess may still hold the old lock. Waiters that opened this
        // inode but have not acquired the lock must recheck its name.
        if let Ok(lock) = self.open(name, OFlags::empty())
            && let Ok(metadata) = self.validate(&lock)
            && rfs::flock(&lock, FlockOperation::NonBlockingLockExclusive).is_ok()
            && self.is_current(name, &metadata) == Ok(true)
        {
            let _ = rfs::unlinkat(&self.dir, name, AtFlags::empty());
        }
    }
}

struct Transaction<'a> {
    store: &'a VolumeStore,
    lock: OwnedFd,
}

struct VgTransaction<'a> {
    store: &'a VolumeStore,
    lock: OwnedFd,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PublicationMode {
    Userns,
    Kata,
}

impl Transaction<'_> {
    fn publish(
        &self,
        name: &str,
        geometry: &Geometry,
        target: &Path,
        mode: PublicationMode,
    ) -> Result<VolumeDevice, Error> {
        let (extent, existing) = self.store.lookup(name)?;
        let length = geometry.allocated_bytes(extent)?;
        let target_digest = target_digest(target);
        let target_tag = format!("{TARGET_TAG}{target_digest}");
        let lv = match existing {
            Some(lv) => lv,
            None => {
                if mode == PublicationMode::Kata {
                    let leaf = self.empty_target(target)?;
                    verify_private_dir(&leaf)?;
                } else {
                    self.empty_target(target)?;
                }
                if self.dm(name)?.is_some() {
                    return Err(Error::Conflict);
                }
                self.store
                    .lock_vg()?
                    .allocate(name, &geometry.tag(), extent, length, mode)?
            }
        };
        lv.check_mode(mode)?;
        lv.check_geometry(geometry, length)?;
        if lv.publication()?.is_some() {
            let evidence = self.published(name, &lv, geometry, target, mode)?;
            if mode == PublicationMode::Kata {
                let (parent, leaf) = self.target(target)?.ok_or(Error::Conflict)?;
                sync_dir(&leaf)?;
                sync_dir(&parent)?;
            }
            return Ok(evidence);
        }

        if lv.has(KATA_FORMAT_STARTED_TAG) {
            return Err(Error::Conflict);
        }
        let leaf = self.empty_target(target)?;
        if mode == PublicationMode::Kata {
            verify_private_dir(&leaf)?;
        }
        let (lv, backing) = self.activate(name, lv, extent)?;
        self.remove_mapping(name, &lv, backing)?;
        self.zero(backing, length)?;
        self.create_mapping(name, &lv, backing)?;
        let map = self
            .mapping(name, &lv, backing)?
            .ok_or(Error::Unavailable)?;
        let mapped = map.device;
        if mode == PublicationMode::Kata {
            self.check_kata_devices(&lv, backing, &map)?;
            if map.opens != 0 {
                return Err(Error::Conflict);
            }
            // A crashed formatter or measurement is ambiguous. Do not try it twice.
            self.store
                .lock_vg()?
                .change(&lv, &["--addtag", KATA_FORMAT_STARTED_TAG])?;
        } else {
            self.check_length(mapped, geometry.length)?;
        }
        let uuid = Uuid::new_v4().to_string();
        self.format(mapped, geometry, &uuid)?;
        self.check_superblock(mapped, geometry, &uuid)?;
        let mount = detached_mount(mapped)?;
        verify_statfs(&mount, mapped, geometry, true)?;
        let userns_mount = match mode {
            PublicationMode::Userns => Some(mount),
            PublicationMode::Kata => {
                drop(mount);
                let current = self.mapping(name, &lv, backing)?.ok_or(Error::Conflict)?;
                if current.device != mapped || current.opens != 0 {
                    return Err(Error::Conflict);
                }
                None
            }
        };
        self.recheck_empty_target(target, &leaf)?;

        // A missing target after this commit is not permission to mount again.
        let fs_tag = format!("{FS_TAG}{uuid}");
        let current = {
            let vg = self.store.lock_vg()?;
            vg.change(&lv, &["--addtag", &fs_tag, "--addtag", &target_tag])?;
            vg.lv(name, extent)?.ok_or(Error::Unavailable)?
        };
        if current.lv_uuid != lv.lv_uuid
            || current.device()? != backing
            || current.publication()? != Some((target_digest.as_str(), uuid.as_str()))
        {
            return Err(Error::Conflict);
        }
        current.check_mode(mode)?;
        self.recheck_empty_target(target, &leaf)?;
        if let Some(mount) = userns_mount {
            move_mount(
                &mount,
                "",
                &leaf,
                "",
                MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_T_EMPTY_PATH,
            )
            .map_err(unavailable)?;
            make_private(&mount)?;
        } else {
            let marker = kata_marker(&current, &target_digest, &uuid);
            self.create_kata_reference(target, &leaf, &marker)?;
        }
        self.published(name, &current, geometry, target, mode)
    }

    fn verify(
        &self,
        name: &str,
        geometry: &Geometry,
        target: &Path,
        mode: PublicationMode,
    ) -> Result<VolumeDevice, Error> {
        let (extent, lv) = self.store.lookup(name)?;
        let length = geometry.allocated_bytes(extent)?;
        let lv = lv.ok_or(Error::Conflict)?;
        lv.check_mode(mode)?;
        lv.check_geometry(geometry, length)?;
        self.published(name, &lv, geometry, target, mode)
    }

    fn unpublish(&self, name: &str, target: &Path) -> Result<(), Error> {
        let (_, lv) = self.store.lookup(name)?;
        let Some(lv) = lv else {
            return self.absent(name, target);
        };
        lv.check_mode(PublicationMode::Userns)?;
        self.target(target)?;
        let Some((expected_target, _)) = lv.publication()? else {
            if mount_info(target)?.is_some() {
                return Err(Error::Conflict);
            }
            if self.dm(name)?.is_some() {
                self.remove_mapping(name, &lv, lv.device()?)?;
            }
            return self.remove_target(target);
        };
        if expected_target != target_digest(target) {
            return Err(Error::Conflict);
        }
        let mapping = if self.dm(name)?.is_some() {
            self.mapping(name, &lv, lv.device()?)?
        } else {
            None
        };
        if let Some(mounted) = mount_info(target)? {
            let mapped = mapping.as_ref().ok_or(Error::Conflict)?.device;
            if lv.has(UNPUBLISHED_TAG) {
                return Err(Error::Conflict);
            }
            let (parent, leaf) = self.target(target)?.ok_or(Error::Conflict)?;
            verify_mount(&mounted, &leaf, mapped)?;
            // Do not retain the mount itself while asking the kernel to unmount it.
            drop(leaf);
            unmount(fd_path(&parent).join("mount"), UnmountFlags::NOFOLLOW).map_err(unavailable)?;
        }
        if mount_info(target)?.is_some() {
            return Err(Error::Conflict);
        }
        if mapping.is_some() {
            self.remove_mapping(name, &lv, lv.device()?)?;
        }
        self.remove_target(target)?;
        if !lv.has(UNPUBLISHED_TAG) {
            self.store
                .lock_vg()?
                .change(&lv, &["--addtag", UNPUBLISHED_TAG])?;
        }
        Ok(())
    }

    fn unpublish_kata(&self, name: &str, target: &Path) -> Result<(), Error> {
        let (_, lv) = self.store.lookup(name)?;
        let Some(lv) = lv else {
            return self.absent(name, target);
        };
        lv.check_mode(PublicationMode::Kata)?;
        let marker = match lv.publication()? {
            Some((digest, uuid)) if digest == target_digest(target) => {
                Some(kata_marker(&lv, digest, uuid))
            }
            Some(_) => return Err(Error::Conflict),
            None => None,
        };
        let dirs = self.target(target)?;
        let present = if let Some((parent, leaf)) = &dirs {
            Self::kata_reference(target, parent, leaf, marker.as_deref())?
        } else {
            if mount_info(target)?.is_some() {
                return Err(Error::Conflict);
            }
            false
        };
        if present && lv.has(UNPUBLISHED_TAG) {
            return Err(Error::Conflict);
        }

        if let Some(map) = self.dm(name)? {
            let backing = lv.device()?;
            if map.opens != 0 {
                return Err(Error::Conflict);
            }
            if marker.is_some() {
                self.check_mapping(name, &lv, backing, &map)?;
                self.check_kata_devices(&lv, backing, &map)?;
            }
            // This is a non-deferred kernel removal, not just an open-count
            // check. An intervening block-device opener must make it fail.
            self.remove_mapping(name, &lv, backing)?;
        }
        if lv.lv_attr.as_bytes()[4] == b'a' {
            self.check_kata_idle_backing(&lv, lv.device()?)?;
        }
        if let Some((parent, leaf)) = dirs {
            if present {
                let marker = marker.as_deref().ok_or(Error::Conflict)?;
                rfs::unlinkat(&leaf, marker, AtFlags::empty()).map_err(path_error)?;
                sync_dir(&leaf)?;
            }
            rfs::unlinkat(&parent, "mount", AtFlags::REMOVEDIR).map_err(path_error)?;
            sync_dir(&parent)?;
        } else if let Some(parent) = self.target_parent(target)? {
            // A previous unpublish may have unlinked the leaf before syncing it.
            sync_dir(&parent)?;
        }
        if marker.is_some() && !lv.has(UNPUBLISHED_TAG) {
            self.store
                .lock_vg()?
                .change(&lv, &["--addtag", UNPUBLISHED_TAG])?;
        }
        Ok(())
    }

    fn erase(&self, name: &str) -> Result<(), Error> {
        let (extent, lv) = self.store.lookup(name)?;
        let Some(lv) = lv else {
            return if self.dm(name)?.is_none() {
                Ok(())
            } else {
                Err(Error::Conflict)
            };
        };
        if lv.publication()?.is_some() && !lv.has(UNPUBLISHED_TAG) {
            return Err(Error::Conflict);
        }
        let (lv, backing) = self.activate(name, lv, extent)?;
        self.remove_mapping(name, &lv, backing)?;
        if lv.has(KATA_TAG) {
            self.check_kata_idle_backing(&lv, backing)?;
        }
        self.zero(backing, decimal(&lv.lv_size)?)?;
        self.store.lock_vg()?.remove(name, &lv, extent)?;
        if self.dm(name)?.is_some() {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

impl VgTransaction<'_> {
    // Implicit LVM wiping and activation are disabled while holding the VG lock.
    fn allocate(
        &self,
        name: &str,
        tag: &str,
        extent: u64,
        length: u64,
        mode: PublicationMode,
    ) -> Result<Lv, Error> {
        let vg = self.vg()?;
        if vg.extent()? != extent {
            return Err(Error::Conflict);
        }
        if self.lv(name, extent)?.is_some() {
            return Err(Error::Conflict);
        }
        if vg.bytes_free()? < length {
            return Err(Error::Capacity);
        }
        let extents = (length / extent).to_string();
        let kata_tag = (mode == PublicationMode::Kata)
            .then_some(["--addtag", KATA_TAG])
            .into_iter()
            .flatten();
        self.lvm(
            [
                "lvcreate",
                "--yes",
                "--type",
                "linear",
                "--activate",
                "n",
                "--zero",
                "n",
                "--wipesignatures",
                "n",
                "--extents",
                &extents,
                "--name",
                name,
                "--addtag",
                name,
                "--addtag",
                tag,
            ]
            .into_iter()
            .chain(kata_tag)
            .chain([self.store.vg_name.as_str()]),
        )?;
        self.lv(name, extent)?.ok_or(Error::Unavailable)
    }

    fn remove(&self, name: &str, lv: &Lv, extent: u64) -> Result<(), Error> {
        self.change(lv, &["--activate", "n"])?;
        self.lvm(["lvremove", "--yes", "--select", &self.selector(lv)])?;
        if self.lv(name, extent)?.is_some() {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn lvm<'a>(&self, args: impl IntoIterator<Item = &'a str>) -> Result<String, Error> {
        locked_output(&self.lock, command("/usr/sbin/lvm").args(args))
    }

    fn vg(&self) -> Result<Vg, Error> {
        let rows = report::<Vg>(
            self.lvm([
                "vgs",
                "--reportformat",
                "json",
                "--units",
                "b",
                "--nosuffix",
                "--options",
                "vg_name,vg_uuid,vg_attr,vg_extent_size,vg_extent_count,vg_free_count",
                "--select",
                &format!("vg_name={}", self.store.vg_name),
            ])?,
            "vg",
        )?;
        let [vg]: [Vg; 1] = rows.try_into().map_err(unavailable)?;
        if vg.vg_name != self.store.vg_name
            || vg.vg_uuid != self.store.vg_uuid
            || !matches!(vg.vg_attr.as_bytes(), [b'w', _, b'-', b'-', _, b'-'])
            || vg.bytes_free()? > vg.bytes_total()?
        {
            return Err(Error::Conflict);
        }
        Ok(vg)
    }

    fn lv(&self, name: &str, extent: u64) -> Result<Option<Lv>, Error> {
        Ok(self.inventory(extent)?.remove(name))
    }

    fn inventory(&self, extent: u64) -> Result<std::collections::BTreeMap<String, Lv>, Error> {
        let rows = report::<Lv>(
            self.lvm([
                "lvs", "--all", "--segments", "--reportformat", "json", "--units", "b",
                "--nosuffix", "--options",
                "vg_uuid,lv_name,lv_uuid,lv_attr,lv_size,lv_tags,lv_kernel_major,lv_kernel_minor,segtype",
                "--select", &format!("vg_uuid={}", self.store.vg_uuid),
            ])?,
            "seg",
        )?;
        let mut found = std::collections::BTreeMap::new();
        for row in rows {
            if identify(&row.lv_name).is_err()
                || row.vg_uuid != self.store.vg_uuid
                || !valid_lvm_uuid(&row.lv_uuid)
                || !row.has(&row.lv_name)
                || row.lv_tags.split(',').any(|tag| {
                    tag != row.lv_name
                        && tag != UNPUBLISHED_TAG
                        && tag != KATA_TAG
                        && tag != KATA_FORMAT_STARTED_TAG
                        && ![GEOMETRY_TAG, FS_TAG, TARGET_TAG]
                            .into_iter()
                            .any(|prefix| tag.starts_with(prefix))
                })
                || row.segtype != "linear"
                || !matches!(
                    row.lv_attr.as_bytes(),
                    [b'-', b'w', _, _, b'a' | b'-', _, b'-', b'-', b'-', b'-']
                )
                || decimal(&row.lv_size)? == 0
                || row.geometry()?.allocated_bytes(extent)? != decimal(&row.lv_size)?
            {
                return Err(Error::Conflict);
            }
            row.publication()?;
            match found.entry(row.lv_name.clone()) {
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(row);
                }
                std::collections::btree_map::Entry::Occupied(entry) => {
                    if entry.get() != &row {
                        return Err(Error::Conflict);
                    }
                }
            }
        }
        Ok(found)
    }

    fn selector(&self, lv: &Lv) -> String {
        format!("vg_uuid={}&&lv_uuid={}", self.store.vg_uuid, lv.lv_uuid)
    }

    fn change(&self, lv: &Lv, args: &[&str]) -> Result<(), Error> {
        let selector = self.selector(lv);
        self.lvm(
            ["lvchange", "--select", selector.as_str()]
                .into_iter()
                .chain(args.iter().copied()),
        )?;
        Ok(())
    }
}

impl Transaction<'_> {
    fn activate(&self, name: &str, lv: Lv, extent: u64) -> Result<(Lv, Dev), Error> {
        let lv = if lv.lv_attr.as_bytes()[4] == b'a' {
            lv
        } else {
            let vg = self.store.lock_vg()?;
            vg.change(&lv, &["--activate", "y", "--activationmode", "complete"])?;
            let active = vg.lv(name, extent)?.ok_or(Error::Unavailable)?;
            if active.lv_uuid != lv.lv_uuid || active.lv_tags != lv.lv_tags {
                return Err(Error::Conflict);
            }
            active
        };
        let device = lv.device()?;
        self.check_backing(device, &lv)?;
        self.check_length(device, decimal(&lv.lv_size)?)?;
        Ok((lv, device))
    }

    fn check_backing(&self, device: Dev, lv: &Lv) -> Result<Dm, Error> {
        let expected = format!(
            "LVM-{}{}",
            self.store.vg_uuid.replace('-', ""),
            lv.lv_uuid.replace('-', "")
        );
        let map = self
            .dm_devices()?
            .into_iter()
            .find(|map| map.device == device)
            .ok_or(Error::Conflict)?;
        if map.uuid != expected || map.attr != "L--w" {
            return Err(Error::Conflict);
        }
        Ok(map)
    }

    fn check_kata_devices(&self, lv: &Lv, backing: Dev, map: &Dm) -> Result<(), Error> {
        self.check_length(backing, decimal(&lv.lv_size)?)?;
        self.check_length(map.device, lv.geometry()?.length)?;
        backing.check_holders(Some(map.device))?;
        map.device.check_holders(None)?;
        check_not_mounted(&[backing, map.device])
    }

    fn check_kata_idle_backing(&self, lv: &Lv, backing: Dev) -> Result<(), Error> {
        if self.check_backing(backing, lv)?.opens != 0 {
            return Err(Error::Conflict);
        }
        backing.check_holders(None)?;
        check_not_mounted(&[backing])
    }

    fn dm(&self, name: &str) -> Result<Option<Dm>, Error> {
        Ok(self.dm_devices()?.into_iter().find(|dm| dm.name == name))
    }

    fn mapping(&self, name: &str, lv: &Lv, backing: Dev) -> Result<Option<Dm>, Error> {
        let Some(map) = self.dm(name)? else {
            return Ok(None);
        };
        self.check_mapping(name, lv, backing, &map)?;
        Ok(Some(map))
    }

    fn check_mapping(&self, name: &str, lv: &Lv, backing: Dev, map: &Dm) -> Result<(), Error> {
        self.check_backing(backing, lv)?;
        if map.uuid != mapping_uuid(lv) || map.attr != "L--w" || map.device == backing {
            return Err(Error::Conflict);
        }
        self.check_table(name, backing, lv.geometry()?.length, false)
    }

    fn create_mapping(&self, name: &str, lv: &Lv, backing: Dev) -> Result<(), Error> {
        self.output(command("/usr/sbin/dmsetup").args([
            "create",
            name,
            "--uuid",
            &mapping_uuid(lv),
            "--table",
            &linear_table(backing, lv.geometry()?.length),
        ]))?;
        Ok(())
    }

    fn remove_mapping(&self, name: &str, lv: &Lv, backing: Dev) -> Result<(), Error> {
        let Some(map) = self.dm(name)? else {
            return Ok(());
        };
        self.check_backing(backing, lv)?;
        if map.uuid != mapping_uuid(lv) || map.device == backing {
            return Err(Error::Conflict);
        }
        if lv.publication()?.is_none() {
            // dmsetup create is multiple ioctls. If interrupted before resume,
            // the tagged but never-exposed device may have an inactive table.
            let [live, inactive, _, _] = map.attr.as_bytes() else {
                return Err(Error::Conflict);
            };
            let length = lv.geometry()?.length;
            if *live == b'L' {
                self.check_table(name, backing, length, false)?;
            }
            if *inactive == b'I' {
                self.check_table(name, backing, length, true)?;
            }
        } else {
            if map.attr != "L--w" {
                return Err(Error::Conflict);
            }
            self.check_table(name, backing, lv.geometry()?.length, false)?;
        }
        self.output(command("/usr/sbin/dmsetup").args(["remove", name]))?;
        if self.dm(name)?.is_some() {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn format(&self, device: Dev, geometry: &Geometry, uuid: &str) -> Result<(), Error> {
        self.output(
            command("/usr/sbin/mke2fs")
                .env("MKE2FS_CONFIG", &self.store.mkfs_config)
                .args([
                    "-q",
                    "-t",
                    "ext4",
                    "-F",
                    "-b",
                    "4096",
                    "-g",
                    "32768",
                    "-I",
                    "256",
                    "-m",
                    "0",
                    "-O",
                    &format!("none,{FEATURES}"),
                    "-e",
                    "remount-ro",
                    "-E",
                    "nodiscard,lazy_itable_init=0,lazy_journal_init=0",
                    "-N",
                    &geometry.inodes.to_string(),
                    "-J",
                    &format!("size={}", geometry.journal_blocks / 256),
                    "-U",
                    uuid,
                    "--",
                ])
                .arg(device.path())
                .arg((geometry.length / BLOCK).to_string()),
        )?;
        Ok(())
    }

    fn target_parts<'a>(&self, target: &'a Path) -> Result<[&'a OsStr; 6], Error> {
        let relative = target
            .strip_prefix(&self.store.kubelet)
            .map_err(|_| Error::Forbidden)?;
        let mut parts = relative.components();
        let mut values = [OsStr::new(""); 6];
        for part in &mut values {
            let Some(Component::Normal(name)) = parts.next() else {
                return Err(Error::Forbidden);
            };
            *part = name;
        }
        if parts.next().is_some()
            || values[0] != "pods"
            || !values[1].to_str().is_some_and(safe_name)
            || values[2] != "volumes"
            || values[3] != "kubernetes.io~csi"
            || !values[4].to_str().is_some_and(safe_name)
            || values[5] != "mount"
            || values
                .iter()
                .fold(self.store.kubelet.clone(), |path, part| path.join(part))
                .as_os_str()
                != target.as_os_str()
        {
            return Err(Error::Forbidden);
        }
        Ok(values)
    }

    fn target_parent(&self, target: &Path) -> Result<Option<OwnedFd>, Error> {
        let parts = self.target_parts(target)?;
        let mut parent = trusted_dir(&self.store.kubelet)?;
        for part in &parts[..5] {
            match rfs::openat(&parent, *part, DIR, Mode::empty()) {
                Ok(child) => {
                    verify_owner(&rfs::fstat(&child).map_err(unavailable)?)?;
                    parent = child;
                }
                Err(Errno::NOENT) => return Ok(None),
                Err(error) => return Err(path_error(error)),
            }
        }
        Ok(Some(parent))
    }

    fn target(&self, target: &Path) -> Result<Option<(OwnedFd, OwnedFd)>, Error> {
        let Some(parent) = self.target_parent(target)? else {
            return Ok(None);
        };
        match rfs::openat(&parent, "mount", DIR, Mode::empty()) {
            Ok(leaf) => Ok(Some((parent, leaf))),
            Err(Errno::NOENT) => Ok(None),
            Err(error) => Err(path_error(error)),
        }
    }

    fn empty_target(&self, target: &Path) -> Result<OwnedFd, Error> {
        let parent = self.target_parent(target)?.ok_or(Error::Unavailable)?;
        // Kubelet creates only the parent; never create any of its ancestors.
        match rfs::mkdirat(&parent, "mount", Mode::RUSR | Mode::WUSR | Mode::XUSR) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(error) => return Err(path_error(error)),
        }
        let leaf = rfs::openat(&parent, "mount", DIR, Mode::empty()).map_err(path_error)?;
        let stat = rfs::fstat(&leaf).map_err(unavailable)?;
        verify_owner(&stat)?;
        if stat.st_dev != rfs::fstat(&parent).map_err(unavailable)?.st_dev {
            return Err(Error::Conflict);
        }
        self.recheck_empty_target(target, &leaf)?;
        Ok(leaf)
    }

    fn recheck_empty_target(&self, target: &Path, leaf: &OwnedFd) -> Result<(), Error> {
        if mount_info(target)?.is_some()
            || fs::read_link(fd_path(leaf)).map_err(unavailable)? != target
            || fs::read_dir(fd_path(leaf))
                .map_err(unavailable)?
                .next()
                .is_some()
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn remove_target(&self, target: &Path) -> Result<(), Error> {
        let Some((parent, leaf)) = self.target(target)? else {
            return Ok(());
        };
        verify_owner(&rfs::fstat(leaf).map_err(unavailable)?)?;
        match rfs::unlinkat(parent, "mount", AtFlags::REMOVEDIR) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(error) => Err(path_error(error)),
        }
    }

    fn absent(&self, name: &str, target: &Path) -> Result<(), Error> {
        if self.dm(name)?.is_some() || mount_info(target)?.is_some() {
            return Err(Error::Conflict);
        }
        self.remove_target(target)
    }

    fn create_kata_reference(
        &self,
        target: &Path,
        leaf: &OwnedFd,
        marker: &str,
    ) -> Result<(), Error> {
        let parent = self.target_parent(target)?.ok_or(Error::Conflict)?;
        verify_private_dir(leaf)?;
        // The zero-length marker is installed atomically; it never contains a
        // host path or a bearer credential and cannot be partially written.
        let file = rfs::openat(
            leaf,
            marker,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR,
        )
        .map_err(path_error)?;
        rfs::fsync(&file).map_err(unavailable)?;
        sync_dir(leaf)?;
        sync_dir(&parent)
    }

    fn kata_reference(
        target: &Path,
        parent: &OwnedFd,
        leaf: &OwnedFd,
        marker: Option<&str>,
    ) -> Result<bool, Error> {
        let stat = verify_private_dir(leaf)?;
        if fs::read_link(fd_path(leaf)).map_err(unavailable)? != target
            || stat.st_dev != rfs::fstat(parent).map_err(unavailable)?.st_dev
            || mount_info(target)?.is_some()
        {
            return Err(Error::Conflict);
        }
        let mut entries = fs::read_dir(fd_path(leaf)).map_err(unavailable)?;
        let Some(entry) = entries.next() else {
            return Ok(false);
        };
        let marker = marker.ok_or(Error::Conflict)?;
        if entry.map_err(unavailable)?.file_name() != marker || entries.next().is_some() {
            return Err(Error::Conflict);
        }
        let proof = rfs::statat(leaf, marker, AtFlags::SYMLINK_NOFOLLOW).map_err(path_error)?;
        if rfs::FileType::from_raw_mode(proof.st_mode) != rfs::FileType::RegularFile
            || proof.st_uid != 0
            || proof.st_mode & 0o7777 != 0o400
            || proof.st_nlink != 1
            || proof.st_size != 0
            || proof.st_dev != stat.st_dev
            || mount_info(&target.join(marker))?.is_some()
        {
            return Err(Error::Conflict);
        }
        Ok(true)
    }

    fn published(
        &self,
        name: &str,
        lv: &Lv,
        geometry: &Geometry,
        target: &Path,
        mode: PublicationMode,
    ) -> Result<VolumeDevice, Error> {
        let (expected_target, uuid) = lv.publication()?.ok_or(Error::Conflict)?;
        if lv.has(UNPUBLISHED_TAG) || expected_target != target_digest(target) {
            return Err(Error::Conflict);
        }
        let backing = lv.device()?;
        let map = self.mapping(name, lv, backing)?.ok_or(Error::Conflict)?;
        let mapped = map.device;
        let (parent, leaf) = self.target(target)?.ok_or(Error::Conflict)?;
        match mode {
            PublicationMode::Userns => {
                let mounted = mount_info(target)?.ok_or(Error::Conflict)?;
                verify_mount(&mounted, &leaf, mapped)?;
                if !mounted.private || !mounted.nodev_rw {
                    return Err(Error::Conflict);
                }
                self.check_length(mapped, geometry.length)?;
                self.check_superblock(mapped, geometry, uuid)?;
                verify_statfs(&leaf, mapped, geometry, false)?;
            }
            PublicationMode::Kata => {
                let marker = kata_marker(lv, expected_target, uuid);
                if !Self::kata_reference(target, &parent, &leaf, Some(&marker))? {
                    return Err(Error::Conflict);
                }
                self.check_kata_devices(lv, backing, &map)?;
                self.check_superblock(mapped, geometry, uuid)?;
            }
        }
        Ok(VolumeDevice {
            lv_uuid: lv.lv_uuid.clone(),
            fs_uuid: uuid.into(),
            major: mapped.major,
            minor: mapped.minor,
            length: geometry.length,
            advertised_blocks: geometry.advertised_blocks,
            free_blocks: geometry.free_blocks,
        })
    }
}

#[derive(Deserialize)]
struct Vg {
    vg_name: String,
    vg_uuid: String,
    vg_attr: String,
    vg_extent_size: String,
    vg_extent_count: String,
    vg_free_count: String,
}

impl Vg {
    fn extent(&self) -> Result<u64, Error> {
        let extent = decimal(&self.vg_extent_size)?;
        if extent == 0 || !extent.is_multiple_of(SECTOR) {
            return Err(Error::Geometry);
        }
        Ok(extent)
    }

    fn bytes_total(&self) -> Result<u64, Error> {
        decimal(&self.vg_extent_count)?
            .checked_mul(self.extent()?)
            .ok_or(Error::Geometry)
    }

    fn bytes_free(&self) -> Result<u64, Error> {
        decimal(&self.vg_free_count)?
            .checked_mul(self.extent()?)
            .ok_or(Error::Geometry)
    }
}

#[derive(Deserialize, Eq, PartialEq)]
struct Lv {
    vg_uuid: String,
    lv_name: String,
    lv_uuid: String,
    lv_attr: String,
    lv_size: String,
    lv_tags: String,
    lv_kernel_major: String,
    lv_kernel_minor: String,
    segtype: String,
}

impl Lv {
    fn has(&self, tag: &str) -> bool {
        self.lv_tags.split(',').any(|candidate| candidate == tag)
    }

    fn check_mode(&self, mode: PublicationMode) -> Result<(), Error> {
        if self.has(KATA_TAG) != (mode == PublicationMode::Kata) {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn tag_value(&self, prefix: &str) -> Result<Option<&str>, Error> {
        let mut values = self
            .lv_tags
            .split(',')
            .filter_map(|tag| tag.strip_prefix(prefix));
        let value = values.next();
        if values.next().is_some() {
            return Err(Error::Conflict);
        }
        Ok(value)
    }

    fn geometry(&self) -> Result<Geometry, Error> {
        let mut values = self
            .tag_value(GEOMETRY_TAG)?
            .ok_or(Error::Conflict)?
            .split('_');
        let mut next = || decimal(values.next().ok_or(Error::Conflict)?);
        let geometry = Geometry {
            length: next()?,
            advertised_blocks: next()?,
            free_blocks: next()?,
            inodes: next()?,
            journal_blocks: next()?,
        };
        if values.next().is_some() {
            return Err(Error::Conflict);
        }
        Ok(geometry)
    }

    fn check_geometry(&self, geometry: &Geometry, allocated: u64) -> Result<(), Error> {
        if &self.geometry()? != geometry || decimal(&self.lv_size)? != allocated {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    fn publication(&self) -> Result<Option<(&str, &str)>, Error> {
        let kata = self.has(KATA_TAG);
        let started = self.has(KATA_FORMAT_STARTED_TAG);
        if started && !kata {
            return Err(Error::Conflict);
        }
        match (self.tag_value(TARGET_TAG)?, self.tag_value(FS_TAG)?) {
            (None, None) if !self.has(UNPUBLISHED_TAG) => Ok(None),
            (Some(target), Some(uuid))
                if (!kata || started)
                    && target.len() == 64
                    && target
                        .bytes()
                        .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
                    && Uuid::parse_str(uuid).is_ok_and(|value| value.to_string() == uuid) =>
            {
                Ok(Some((target, uuid)))
            }
            _ => Err(Error::Conflict),
        }
    }

    fn device(&self) -> Result<Dev, Error> {
        if self.lv_attr.as_bytes()[4] != b'a' {
            return Err(Error::Conflict);
        }
        Ok(Dev {
            major: self.lv_kernel_major.parse().map_err(unavailable)?,
            minor: self.lv_kernel_minor.parse().map_err(unavailable)?,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Dev {
    major: u32,
    minor: u32,
}

impl Dev {
    fn from_raw(dev: rfs::Dev) -> Self {
        Self {
            major: rfs::major(dev),
            minor: rfs::minor(dev),
        }
    }

    fn parse(encoded: &str) -> Result<Self, Error> {
        let (major, minor) = encoded.split_once(':').ok_or(Error::Unavailable)?;
        Ok(Self {
            major: major.parse().map_err(unavailable)?,
            minor: minor.parse().map_err(unavailable)?,
        })
    }

    fn path(self) -> PathBuf {
        format!("/dev/dm-{}", self.minor).into()
    }

    fn check_holders(self, expected: Option<Self>) -> Result<(), Error> {
        let mut holders = fs::read_dir(format!(
            "/sys/dev/block/{}:{}/holders",
            self.major, self.minor
        ))
        .map_err(unavailable)?;
        let holder = holders.next().transpose().map_err(unavailable)?;
        match (holder, expected) {
            (None, None) => Ok(()),
            (Some(holder), Some(expected))
                if holder.file_name() == format!("dm-{}", expected.minor).as_str()
                    && holders.next().is_none() =>
            {
                Ok(())
            }
            _ => Err(Error::Conflict),
        }
    }

    fn verify(self, stat: &rfs::Stat) -> Result<(), Error> {
        if rfs::FileType::from_raw_mode(stat.st_mode) != rfs::FileType::BlockDevice
            || Self::from_raw(stat.st_rdev) != self
        {
            return Err(Error::Conflict);
        }
        // Standard udev policy permits trusted host disk group access.
        if stat.st_uid != 0 || stat.st_mode & 0o007 != 0 {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
}

struct Dm {
    name: String,
    uuid: String,
    device: Dev,
    attr: String,
    opens: u64,
}

impl Transaction<'_> {
    fn dm_devices(&self) -> Result<Vec<Dm>, Error> {
        let rows = self.output(command("/usr/sbin/dmsetup").args([
            "info",
            "-c",
            "--noheadings",
            "--separator",
            "|",
            "-o",
            "name,uuid,major,minor,attr,open",
        ]))?;
        rows.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && *line != "No devices found")
            .map(|line| {
                let mut parts = line.split('|').map(str::trim);
                let mut next = || parts.next().ok_or(Error::Unavailable);
                let name = next()?.into();
                let uuid = next()?.into();
                let major = next()?.parse().map_err(unavailable)?;
                let minor = next()?.parse().map_err(unavailable)?;
                let attr = next()?.into();
                let opens = next()?.parse().map_err(unavailable)?;
                if parts.next().is_some() {
                    return Err(Error::Unavailable);
                }
                Ok(Dm {
                    name,
                    uuid,
                    device: Dev { major, minor },
                    attr,
                    opens,
                })
            })
            .collect()
    }
}

fn check_not_mounted(devices: &[Dev]) -> Result<(), Error> {
    let data = fs::read("/proc/self/mountinfo").map_err(unavailable)?;
    for line in data
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let dev = line
            .split(|&byte| byte == b' ')
            .nth(2)
            .ok_or(Error::Unavailable)?;
        let dev = Dev::parse(std::str::from_utf8(dev).map_err(unavailable)?)?;
        if devices.contains(&dev) {
            return Err(Error::Conflict);
        }
    }
    Ok(())
}

struct Mounted {
    device: Dev,
    ext4_root: bool,
    nodev_rw: bool,
    private: bool,
}

fn mount_info(path: &Path) -> Result<Option<Mounted>, Error> {
    // Linux escapes spaces, tabs, newlines and backslashes in mountinfo.
    let mut encoded = Vec::new();
    for &byte in path.as_os_str().as_encoded_bytes() {
        match byte {
            b' ' => encoded.extend_from_slice(b"\\040"),
            b'\t' => encoded.extend_from_slice(b"\\011"),
            b'\n' => encoded.extend_from_slice(b"\\012"),
            b'\\' => encoded.extend_from_slice(b"\\134"),
            _ => encoded.push(byte),
        }
    }
    let data = fs::read("/proc/self/mountinfo").map_err(unavailable)?;
    let mut found = None;
    for line in data
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let mut parts = line.split(|&byte| byte == b' ');
        let (Some(dev), Some(root), Some(target), Some(opts)) =
            (parts.nth(2), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::Unavailable);
        };
        if target != encoded {
            continue;
        }
        let mut private = true;
        loop {
            match parts.next().ok_or(Error::Unavailable)? {
                b"-" => break,
                part if part.starts_with(b"shared:") || part.starts_with(b"master:") => {
                    private = false;
                }
                _ => {}
            }
        }
        let ext4_root = root == b"/" && parts.next() == Some(b"ext4".as_slice());
        let options = opts.split(|&byte| byte == b',');
        let nodev_rw = options.clone().any(|option| option == b"nodev")
            && options.clone().any(|option| option == b"rw")
            && !options
                .clone()
                .any(|option| option == b"nosuid" || option == b"noexec");
        let device = Dev::parse(std::str::from_utf8(dev).map_err(unavailable)?)?;
        if found
            .replace(Mounted {
                device,
                ext4_root,
                nodev_rw,
                private,
            })
            .is_some()
        {
            return Err(Error::Conflict);
        }
    }
    Ok(found)
}

fn detached_mount(device: Dev) -> Result<OwnedFd, Error> {
    let ctx = fsopen("ext4", FsOpenFlags::FSOPEN_CLOEXEC).map_err(unavailable)?;
    fsconfig_set_string(&ctx, "source", device.path()).map_err(unavailable)?;
    fsconfig_create_exclusive(&ctx).map_err(unavailable)?;
    fsmount(
        &ctx,
        FsMountFlags::FSMOUNT_CLOEXEC,
        MountAttrFlags::MOUNT_ATTR_NODEV,
    )
    .map_err(unavailable)
}

fn make_private(mount: &OwnedFd) -> Result<(), Error> {
    mount_change(fd_path(mount), MountPropagationFlags::PRIVATE).map_err(unavailable)
}

fn verify_mount(mounted: &Mounted, fd: &OwnedFd, device: Dev) -> Result<(), Error> {
    if mounted.device != device
        || !mounted.ext4_root
        || device != Dev::from_raw(rfs::fstat(fd).map_err(unavailable)?.st_dev)
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

fn verify_statfs(fd: &OwnedFd, device: Dev, geometry: &Geometry, empty: bool) -> Result<(), Error> {
    let stat = rfs::fstatfs(fd).map_err(unavailable)?;
    if Dev::from_raw(rfs::fstat(fd).map_err(unavailable)?.st_dev) != device
        || stat.f_type != 0xEF53
        || stat.f_frsize != 4096
        || stat.f_bsize != 4096
        || stat.f_blocks != geometry.advertised_blocks
        || stat.f_files != geometry.inodes
        || stat.f_bfree > stat.f_blocks
        || stat.f_bavail > stat.f_bfree
        || (empty && stat.f_bavail != geometry.free_blocks)
    {
        return Err(Error::Geometry);
    }
    Ok(())
}

impl Transaction<'_> {
    fn check_superblock(&self, device: Dev, geometry: &Geometry, uuid: &str) -> Result<(), Error> {
        let mut cmd = command("/usr/sbin/dumpe2fs");
        let data = self.output(cmd.arg("-h").arg(device.path()))?;
        let field = |key: &str| {
            data.lines()
                .filter_map(|line| line.split_once(':'))
                .find_map(|(name, value)| (name == key).then(|| value.trim()))
                .ok_or(Error::Geometry)
        };
        let features = field("Filesystem features")?;
        let required = FEATURES.split(',');
        if field("Filesystem UUID")? != uuid
            || decimal(field("Block count")?)? != geometry.length / BLOCK
            || decimal(field("Reserved block count")?)? != 0
            || decimal(field("Block size")?)? != BLOCK
            || decimal(field("Inode count")?)? != geometry.inodes
            || decimal(field("Inode size")?)? != 256
            || decimal(field("Total journal blocks")?)? != geometry.journal_blocks
            || !required
                .clone()
                .all(|required| features.split_ascii_whitespace().any(|f| f == required))
            || features.split_ascii_whitespace().any(|present| {
                present != "needs_recovery" && !required.clone().any(|required| required == present)
            })
        {
            return Err(Error::Geometry);
        }
        Ok(())
    }

    fn check_length(&self, device: Dev, expected: u64) -> Result<(), Error> {
        let path = device.path();
        device.verify(&rfs::lstat(&path).map_err(unavailable)?)?;
        let actual = self.output(command("/usr/sbin/blockdev").arg("--getsize64").arg(&path))?;
        if decimal(actual.trim())? != expected {
            return Err(Error::Geometry);
        }
        Ok(())
    }

    fn zero(&self, device: Dev, length: u64) -> Result<(), Error> {
        self.check_length(device, length)?;
        // Exclusive open prevents writes to a mounted/claimed block device. Write
        // the entire LV, including the extent-rounded tail never visible to a pod.
        let fd = rfs::open(
            device.path(),
            OFlags::WRONLY | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(unavailable)?;
        device.verify(&rfs::fstat(&fd).map_err(unavailable)?)?;
        let mut file = File::from(fd);
        let zeros = vec![0; 1024 * 1024];
        let mut remaining = length;
        while remaining != 0 {
            let count = remaining.min(zeros.len() as u64) as usize;
            file.write_all(&zeros[..count]).map_err(unavailable)?;
            remaining -= count as u64;
        }
        file.sync_all().map_err(unavailable)
    }
}

fn trusted_dir(path: &Path) -> Result<OwnedFd, Error> {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return Err(Error::Invalid);
    }
    let mut fd = rfs::open("/", DIR, Mode::empty()).map_err(unavailable)?;
    for part in components {
        let Component::Normal(part) = part else {
            return Err(Error::Forbidden);
        };
        fd = rfs::openat(&fd, part, DIR, Mode::empty()).map_err(path_error)?;
        verify_owner(&rfs::fstat(&fd).map_err(unavailable)?)?;
    }
    Ok(fd)
}

fn verify_owner(stat: &rfs::Stat) -> Result<(), Error> {
    if stat.st_uid != 0 || stat.st_mode & 0o022 != 0 {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn verify_private_dir(dir: &OwnedFd) -> Result<rfs::Stat, Error> {
    let stat = rfs::fstat(dir).map_err(unavailable)?;
    verify_owner(&stat)?;
    if stat.st_mode & 0o077 != 0 {
        return Err(Error::Forbidden);
    }
    Ok(stat)
}

fn sync_dir(dir: &OwnedFd) -> Result<(), Error> {
    let fd = rfs::openat(
        dir,
        ".",
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::RDONLY,
        Mode::empty(),
    )
    .map_err(path_error)?;
    rfs::fsync(&fd).map_err(unavailable)
}

fn fd_path(fd: &OwnedFd) -> PathBuf {
    format!("/proc/self/fd/{}", fd.as_raw_fd()).into()
}

fn command(program: &str) -> Command {
    let mut command = Command::new(program);
    command
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/sbin:/usr/bin");
    command
}

impl Transaction<'_> {
    fn output(&self, command: &mut Command) -> Result<String, Error> {
        locked_output(&self.lock, command)
    }
}

fn locked_output(lock: &OwnedFd, command: &mut Command) -> Result<String, Error> {
    // Transfer the same open file description to the child on stdin. Even
    // after a daemon crash the lock remains held until the command exits.
    // The empty root-only lock file supplies EOF to unexpected prompts.
    let lock = lock.try_clone().map_err(unavailable)?;
    let result = command
        .stdin(Stdio::from(lock))
        .output()
        .map_err(unavailable)?;
    if !result.status.success() {
        return Err(Error::Unavailable);
    }
    String::from_utf8(result.stdout).map_err(unavailable)
}

fn report<T: serde::de::DeserializeOwned>(data: String, section: &str) -> Result<Vec<T>, Error> {
    #[derive(Deserialize)]
    struct Report<T> {
        report: Vec<std::collections::BTreeMap<String, Vec<T>>>,
    }
    let report = serde_json::from_str::<Report<T>>(&data).map_err(unavailable)?;
    let [mut report]: [_; 1] = report.report.try_into().map_err(unavailable)?;
    report.remove(section).ok_or(Error::Unavailable)
}

fn volume_name(id: Id, role: Role) -> String {
    let role = match role {
        Role::D => 'd',
        Role::I => 'i',
        Role::A => 'a',
    };
    format!("obsr_{id}_{role}")
}

fn identify(name: &str) -> Result<(Id, Role), Error> {
    let (id, role) = name
        .strip_prefix("obsr_")
        .and_then(|name| name.split_once('_'))
        .ok_or(Error::Conflict)?;
    let id = id.parse().map_err(|_| Error::Conflict)?;
    let role = match role {
        "d" => Role::D,
        "i" => Role::I,
        "a" => Role::A,
        _ => return Err(Error::Conflict),
    };
    Ok((id, role))
}

fn target_digest(target: &Path) -> String {
    hex::encode(Sha256::digest(target.as_os_str().as_encoded_bytes()))
}

fn kata_marker(lv: &Lv, target_digest: &str, fs_uuid: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(lv.lv_uuid.as_bytes());
    hash.update(target_digest.as_bytes());
    hash.update(fs_uuid.as_bytes());
    format!(".obsr-kata-{}", hex::encode(hash.finalize()))
}

fn mapping_uuid(lv: &Lv) -> String {
    format!("OBSR-SCRATCH-{}", lv.lv_uuid)
}

fn linear_table(backing: Dev, length: u64) -> String {
    format!(
        "0 {} linear {}:{} 0",
        length / SECTOR,
        backing.major,
        backing.minor
    )
}

impl Transaction<'_> {
    fn check_table(
        &self,
        name: &str,
        backing: Dev,
        length: u64,
        inactive: bool,
    ) -> Result<(), Error> {
        let mut command = command("/usr/sbin/dmsetup");
        command.args(["table", name]);
        if inactive {
            command.arg("--inactive");
        }
        let table = self.output(&mut command)?;
        if !table
            .split_ascii_whitespace()
            .eq(linear_table(backing, length).split_ascii_whitespace())
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

fn align(length: u64, extent: u64) -> Result<u64, Error> {
    if extent == 0 || !extent.is_multiple_of(SECTOR) {
        return Err(Error::Geometry);
    }
    length
        .div_ceil(extent)
        .checked_mul(extent)
        .ok_or(Error::Geometry)
}

fn decimal(value: &str) -> Result<u64, Error> {
    let (integer, fraction) = value.split_once('.').unwrap_or((value, "0"));
    if integer.is_empty()
        || !integer.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.is_empty()
        || !fraction.bytes().all(|byte| byte == b'0')
    {
        return Err(Error::Geometry);
    }
    integer.parse().map_err(|_| Error::Geometry)
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 127
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
}

fn valid_lvm_uuid(uuid: &str) -> bool {
    uuid.split('-')
        .map(|part| {
            (
                part.len(),
                part.bytes().all(|byte| byte.is_ascii_alphanumeric()),
            )
        })
        .eq([6, 4, 4, 4, 4, 4, 6].into_iter().map(|len| (len, true)))
}

fn path_error(error: Errno) -> Error {
    match error {
        Errno::LOOP | Errno::NOTDIR | Errno::ACCESS => Error::Forbidden,
        _ => Error::Unavailable,
    }
}

fn unavailable<T>(_: T) -> Error {
    Error::Unavailable
}

#[cfg(test)]
mod tests {
    use rustix::fs::{self as rfs, FlockOperation, Mode, OFlags};
    use rustix::io::Errno;

    use super::{
        DIR, FS_TAG, Geometry, KATA_FORMAT_STARTED_TAG, KATA_TAG, LockDirectory, Lv,
        PublicationMode, TARGET_TAG, UNPUBLISHED_TAG, align, volume_name,
    };
    use crate::protocol::{Error, Id, Role};

    #[test]
    fn held_role_lock_does_not_block_other_volumes() -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let dir = rfs::open(root.path(), DIR, Mode::empty())?;
        let locks = LockDirectory {
            owner: rfs::fstat(&dir)?.st_uid,
            dir,
        };
        let attempt: Id = "00000000000000000000000000000001".parse()?;
        let another: Id = "00000000000000000000000000000002".parse()?;
        let name = volume_name(attempt, Role::D);
        let held = locks.lock(&name)?;
        let waiter = locks.open(&name, OFlags::empty())?;
        let before = locks.validate(&waiter)?;

        assert_eq!(
            rfs::flock(&waiter, FlockOperation::NonBlockingLockExclusive),
            Err(Errno::AGAIN)
        );
        for unrelated in [
            volume_name(attempt, Role::A),
            volume_name(another, Role::D),
            "volume.lock".to_owned(),
        ] {
            let lock = locks.open(&unrelated, OFlags::CREATE)?;
            rfs::flock(&lock, FlockOperation::NonBlockingLockExclusive)?;
        }

        let inherited = held.try_clone()?;
        drop(held);
        locks.remove_idle(&name);
        assert!(locks.is_current(&name, &before)?);
        drop(inherited);
        locks.remove_idle(&name);
        rfs::flock(&waiter, FlockOperation::NonBlockingLockExclusive)?;
        let replacement = locks.lock(&name)?;
        assert!(!locks.is_current(&name, &before)?);
        assert!(locks.is_current(&name, &locks.validate(&replacement)?)?);
        Ok(())
    }

    #[test]
    fn extent_rounding_does_not_change_advertised_blocks() {
        let geometry = Geometry {
            length: 1029 * 1024 * 1024,
            advertised_blocks: 262_144,
            free_blocks: 262_140,
            inodes: 2048,
            journal_blocks: 1024,
        };
        assert_eq!(
            geometry.allocated_bytes(4 * 1024 * 1024).ok(),
            Some(1032 * 1024 * 1024)
        );
        assert_eq!(geometry.advertised_blocks * 4096, 1024 * 1024 * 1024);
        let invalid = Geometry {
            length: geometry.length + 1,
            ..geometry
        };
        assert!(matches!(
            invalid.allocated_bytes(4 * 1024 * 1024),
            Err(Error::Geometry)
        ));
    }

    #[test]
    fn extent_rounding_rejects_overflow_and_misalignment() {
        assert!(matches!(align(u64::MAX, 512), Err(Error::Geometry)));
        assert!(matches!(align(4096, 4095), Err(Error::Geometry)));
    }

    #[test]
    fn kata_publication_intent_cannot_be_interpreted_as_a_userns_mount() {
        let target = "a".repeat(64);
        let uuid = "57328391-e36b-413d-9aab-8bde666e3e30";
        let mut lv = Lv {
            vg_uuid: String::new(),
            lv_name: String::new(),
            lv_uuid: String::new(),
            lv_attr: String::new(),
            lv_size: String::new(),
            lv_tags: format!("{KATA_TAG},{KATA_FORMAT_STARTED_TAG}"),
            lv_kernel_major: String::new(),
            lv_kernel_minor: String::new(),
            segtype: String::new(),
        };
        assert!(matches!(lv.publication(), Ok(None)));
        assert!(matches!(
            lv.check_mode(PublicationMode::Userns),
            Err(Error::Conflict)
        ));

        lv.lv_tags = format!("{KATA_TAG},{FS_TAG}{uuid},{TARGET_TAG}{target}");
        assert!(matches!(lv.publication(), Err(Error::Conflict)));
        lv.lv_tags.push(',');
        lv.lv_tags.push_str(KATA_FORMAT_STARTED_TAG);
        assert_eq!(
            lv.publication().ok().flatten(),
            Some((target.as_str(), uuid))
        );
        lv.lv_tags.push(',');
        lv.lv_tags.push_str(UNPUBLISHED_TAG);
        assert_eq!(
            lv.publication().ok().flatten(),
            Some((target.as_str(), uuid))
        );
    }
}
