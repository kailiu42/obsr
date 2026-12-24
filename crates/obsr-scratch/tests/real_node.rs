// SPDX-License-Identifier: GPL-2.0-or-later
//! Destructive acceptance probe for a disposable, explicitly configured node VG.
//!
//! Run the ignored `real_node_ext4_hard_limit` test only on an isolated host.
//! Set `OBSR_SCRATCH_TEST_VG`, `OBSR_SCRATCH_TEST_VG_UUID`,
//! `OBSR_SCRATCH_TEST_ROOT`, `OBSR_SCRATCH_TEST_KUBELET`, and
//! `OBSR_SCRATCH_TEST_MKFS_CONFIG` to the test installation. The test binary and
//! its mount paths must be reachable by uid 65534. Supply
//! `OBSR_SCRATCH_TEST_GEOMETRIES` as two arrays of offline-calibrated integers
//! `[length, advertised_blocks, free_blocks, inodes, journal_blocks]` in
//! increasing advertised size (1 GiB, 2 GiB). No worker credentials are used.

#![cfg(target_os = "linux")]

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;

use obsr_scratch::protocol::{Error, Id, Role};
use obsr_scratch::volume::{Geometry, VolumeDevice, VolumeStore};
use rustix::fs::{OFlags, statfs};
use rustix::io::Errno;

const BLOCK: u64 = 4096;
const MIB: usize = 1024 * 1024;
const PROBE_PHASE: &str = "OBSR_SCRATCH_UNPRIVILEGED_PROBE_PHASE";
const FILL_FILE: &str = "probe/payload";

#[test]
#[ignore = "requires root, Linux >= 6.6 and a disposable dedicated LVM test node"]
fn real_node_ext4_hard_limit() -> Result<(), Box<dyn std::error::Error>> {
    if let Ok(phase) = std::env::var(PROBE_PHASE) {
        return unprivileged_probe(&phase);
    }
    let kubelet = PathBuf::from(std::env::var("OBSR_SCRATCH_TEST_KUBELET")?);
    let store = VolumeStore::new(
        Path::new(&std::env::var("OBSR_SCRATCH_TEST_ROOT")?),
        &kubelet,
        &std::env::var("OBSR_SCRATCH_TEST_VG")?,
        &std::env::var("OBSR_SCRATCH_TEST_VG_UUID")?,
        Path::new(&std::env::var("OBSR_SCRATCH_TEST_MKFS_CONFIG")?),
    )?;
    let fixtures: [[u64; 5]; 2] =
        serde_json::from_str(&std::env::var("OBSR_SCRATCH_TEST_GEOMETRIES")?)?;
    let [small, large] = fixtures.map(
        |[
            length,
            advertised_blocks,
            free_blocks,
            inodes,
            journal_blocks,
        ]| Geometry {
            length,
            advertised_blocks,
            free_blocks,
            inodes,
            journal_blocks,
        },
    );
    assert_eq!(small.advertised_blocks * BLOCK, 1 << 30);
    assert_eq!(large.advertised_blocks * BLOCK, 2 << 30);
    assert!(
        store.owned_allocations()?.is_empty(),
        "test VG must be empty"
    );
    let initial_free = store.physical_free()?;
    let extent = store.extent_bytes()?;
    assert_eq!(
        (Geometry {
            length: small.length + 1,
            ..small
        })
        .allocated_bytes(extent),
        Err(Error::Geometry),
    );

    let first = ProbeVolume::new(&store, &kubelet)?;
    let second = ProbeVolume::new(&store, &kubelet)?;
    let left = first.publish(&small)?;
    let right = second.publish(&large)?;
    assert_ne!(left.lv_uuid, right.lv_uuid);
    assert_ne!(left.fs_uuid, right.fs_uuid);
    assert_ne!((left.major, left.minor), (right.major, right.minor));
    let charged = small.allocated_bytes(extent)? + large.allocated_bytes(extent)?;
    assert_eq!(store.physical_free()?, initial_free - charged);
    assert_eq!(store.erase(first.id, Role::D), Err(Error::Conflict));

    first.run("fill")?;
    assert_eq!(
        store.verify_published(first.id, Role::D, &small, &first.target)?,
        left
    );
    second.run("write")?;
    second.run("fill")?;
    assert_eq!(
        store.verify_published(second.id, Role::D, &large, &second.target)?,
        right
    );
    first.run("recover")?;
    second.run("recover")?;

    first.unpublish()?;
    first.unpublish()?;
    assert_eq!(store.physical_free()?, initial_free - charged);
    assert_eq!(
        store.publish(first.id, Role::D, &small, &first.target),
        Err(Error::Conflict)
    );
    first.erase()?;
    first.erase()?;
    second.unpublish()?;
    second.erase()?;
    assert_eq!(store.physical_free()?, initial_free);
    Ok(())
}

struct ProbeVolume<'a> {
    store: &'a VolumeStore,
    id: Id,
    pod: PathBuf,
    target: PathBuf,
}

impl<'a> ProbeVolume<'a> {
    fn new(store: &'a VolumeStore, kubelet: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let pod = kubelet.join("pods").join(uuid::Uuid::new_v4().to_string());
        fs::create_dir_all(kubelet.join("pods"))?;
        fs::create_dir(&pod)?;
        let target = pod.join("volumes/kubernetes.io~csi/scratch-volume/mount");
        fs::create_dir_all(target.parent().ok_or("missing target parent")?)?;
        Ok(Self {
            store,
            id: Id::new_random(),
            pod,
            target,
        })
    }

    fn publish(&self, geometry: &Geometry) -> Result<VolumeDevice, Box<dyn std::error::Error>> {
        let device = self
            .store
            .publish(self.id, Role::D, geometry, &self.target)?;
        let stats = statfs(&self.target)?;
        assert_eq!(stats.f_bavail, geometry.free_blocks);
        assert_eq!(stats.f_blocks, geometry.advertised_blocks);
        let work = self.target.join("probe");
        fs::create_dir(&work)?;
        rustix::fs::chown(
            &work,
            Some(rustix::process::Uid::from_raw(65_534)),
            Some(rustix::process::Gid::from_raw(65_534)),
        )?;
        fs::set_permissions(work, fs::Permissions::from_mode(0o700))?;
        Ok(device)
    }

    fn run(&self, phase: &str) -> Result<(), Box<dyn std::error::Error>> {
        let status = Command::new(std::env::current_exe()?)
            .current_dir(&self.target)
            .env_clear()
            .env(PROBE_PHASE, phase)
            .args([
                "--ignored",
                "--exact",
                "--nocapture",
                "real_node_ext4_hard_limit",
            ])
            .uid(65_534)
            .gid(65_534)
            .status()?;
        assert!(status.success(), "{phase} probe exited {status}");
        Ok(())
    }

    fn unpublish(&self) -> Result<(), Error> {
        self.store.unpublish(self.id, Role::D, &self.target)
    }

    fn erase(&self) -> Result<(), Error> {
        self.store.erase(self.id, Role::D)
    }
}

impl Drop for ProbeVolume<'_> {
    fn drop(&mut self) {
        if let Err(error) = self.unpublish().and_then(|()| self.erase()) {
            eprintln!(
                "cleanup frozen for {} at {}: {error}",
                self.id,
                self.target.display()
            );
            return;
        }
        // Never descend recursively: failure to detach must not touch mounted files.
        for path in self.target.ancestors().take_while(|path| *path != self.pod) {
            let _ = fs::remove_dir(path);
        }
        let _ = fs::remove_dir(&self.pod);
    }
}

fn unprivileged_probe(phase: &str) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(rustix::process::geteuid().as_raw(), 65_534);
    let dsync = |options: &mut OpenOptions| {
        options
            .write(true)
            .custom_flags(OFlags::DSYNC.bits() as i32);
    };
    match phase {
        "write" | "recover" => {
            let mut options = OpenOptions::new();
            dsync(&mut options);
            if phase == "recover" {
                let mut existing = options.append(true).open(FILL_FILE)?;
                expect_enospc(existing.write(&[0x5a; BLOCK as usize]))?;
                drop(existing);
                fs::remove_file(FILL_FILE)?;
            }
            let mut options = OpenOptions::new();
            dsync(&mut options);
            let mut probe = options.create_new(true).open(FILL_FILE)?;
            probe.write_all(&[0x5a; BLOCK as usize])?;
            probe.sync_all()?;
            fs::remove_file(FILL_FILE)?;
        }
        "fill" => {
            let start = Instant::now();
            let initial = statfs(".")?.f_bavail;
            let mut options = OpenOptions::new();
            dsync(&mut options);
            let mut file = options.create_new(true).open(FILL_FILE)?;
            let data = vec![0x5a; MIB];
            let mut written = 0;
            for chunk in [&data[..], &data[..BLOCK as usize]] {
                loop {
                    match file.write(chunk) {
                        Ok(bytes) if bytes != 0 => written += bytes as u64,
                        result => {
                            expect_enospc(result)?;
                            eprintln!(
                                "ENOSPC at {written} bytes ({})",
                                start.elapsed().as_secs_f64()
                            );
                            break;
                        }
                    }
                }
            }
            file.sync_all()?;
            let metadata = file.metadata()?;
            let final_free = statfs(".")?.f_bavail;
            assert_eq!(metadata.len(), written);
            assert!(
                metadata.blocks() * 512 >= written,
                "payload must not be sparse"
            );
            assert!(
                written <= initial * BLOCK,
                "exceeded calibrated usable capacity"
            );
            assert!(
                initial * BLOCK - written <= 4 * MIB as u64,
                "premature ENOSPC"
            );
            assert_eq!(
                final_free, 0,
                "ENOSPC without exhausting available data blocks"
            );
            expect_enospc(file.write(&data[..BLOCK as usize]))?;
            eprintln!(
                "fsync and repeat ENOSPC verified; st_blocks={}",
                metadata.blocks()
            );
        }
        _ => return Err("unknown probe phase".into()),
    }
    Ok(())
}

fn expect_enospc(result: io::Result<usize>) -> io::Result<()> {
    match result {
        Err(error) if error.raw_os_error() == Some(Errno::NOSPC.raw_os_error()) => Ok(()),
        Err(error) => Err(error),
        Ok(bytes) => Err(io::Error::other(format!(
            "expected ENOSPC, wrote {bytes} bytes"
        ))),
    }
}
