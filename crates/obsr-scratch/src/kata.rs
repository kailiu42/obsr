//! Persistent VM identity and disk evidence for the dedicated Kata runtime.

use std::{
    collections::BTreeSet,
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

use rustix::{
    fs::{major, minor},
    process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::protocol::{Bytes, Error, Role};

/// Private endpoint shared only by the pinned host adapter and node service.
pub const SOCKET: &str = "/run/obsr-scratch-kata/shim.sock";

/// A process identity persisted with the attempt's boot identifier.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Process {
    pid: u32,
    start_time: u64,
}

/// The immutable holder of an attempt's disks, recorded before first exposure.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Session {
    /// Containerd sandbox ID.
    pub sandbox_id: String,
    /// Socket peer that owns this sandbox.
    pub shim: Process,
    /// QEMU process that can hold the mapped disks.
    pub vm: Process,
    /// All disks authorized for this sandbox.
    pub claims: BTreeSet<Role>,
    /// Latest Unix second when the shim can consume the observed release.
    pub start_deadline: Option<u64>,
}

/// The additional fields in worker evidence for a Kata disk only.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    /// Containerd sandbox ID.
    #[serde(rename = "sandboxID")]
    pub sandbox_id: String,
    /// Serial of the virtio disk, observed in QEMU and the guest.
    pub serial: String,
    /// Path in the stopped build container.
    pub guest_path: PathBuf,
    /// Actual virtio disk length measured by the guest.
    pub guest_device_bytes: Bytes,
}

/// Role names used on the private shim protocol.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiskRole {
    /// Build workspace.
    Work,
    /// Fetched inputs.
    Input,
    /// Staged outputs.
    Output,
}

impl From<DiskRole> for Role {
    fn from(value: DiskRole) -> Self {
        match value {
            DiskRole::Work => Self::D,
            DiskRole::Input => Self::I,
            DiskRole::Output => Self::A,
        }
    }
}

/// One observation of the stopped container's mounts and their live QEMU backends.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    /// Volume role.
    pub role: DiskRole,
    /// Exact published source path.
    pub target: PathBuf,
    /// Raw backend reported by QMP.
    pub device: PathBuf,
    /// Virtio serial reported by QOM.
    pub serial: String,
    /// Backend length reported by QMP.
    pub device_bytes: u64,
    /// Serial reported by the guest.
    pub guest_serial: String,
    /// Actual ext4 UUID reported by the guest.
    pub guest_fs_uuid: String,
    /// Block-device length reported by the guest.
    pub guest_device_bytes: u64,
    /// Total allocatable ext4 bytes reported by the guest.
    pub guest_usable_bytes: u64,
    /// Mount ID from the stopped build container's mount namespace.
    pub guest_mount_id: u64,
    /// Destination in the stopped build container.
    pub guest_path: PathBuf,
    /// Whether the stopped container's mount is read-only.
    pub guest_read_only: bool,
}

/// A request from the authenticated host shim, not the guest or workload.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    /// Record attachment intent before exposing the raw path to the shim.
    Claim {
        /// Actual CRI Pod UID.
        pod_uid: String,
        /// Published source.
        target: PathBuf,
        /// Role associated with the destination.
        role: DiskRole,
        /// Actual CRI sandbox ID.
        sandbox_id: String,
        /// Live QEMU process ID.
        qemu_pid: u32,
    },
    /// Publish evidence and wait for worker release, without consuming it.
    Gate(Observation),
    /// Re-observe evidence and consume the one-time grant before starting build.
    Start(Observation),
}

/// Identity and all three role observations for a build or preflight.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    /// Actual CRI Pod UID.
    pub pod_uid: String,
    /// Actual CRI sandbox ID.
    pub sandbox_id: String,
    /// Live QEMU process ID.
    pub qemu_pid: u32,
    /// One observation per role, in any order.
    pub mounts: [Mount; 3],
}

/// Disk parameters obtained exclusively from the authenticated ledger and mapping.
#[derive(Debug, Serialize)]
pub struct Disk {
    /// Canonical bounded device node. Never returned to a workload.
    pub device: PathBuf,
    /// Stable serial derived from the reservation's LVM identity.
    pub serial: String,
    /// Expected ext4 UUID.
    pub fs_uuid: String,
    /// Bounded length in bytes.
    pub device_bytes: u64,
    /// Filesystem allocatable bytes.
    pub usable_bytes: u64,
}

/// Produce an 80-bit serial that fits the virtio-blk identifier.
pub fn serial(lv_uuid: &str) -> String {
    hex::encode(&Sha256::digest(lv_uuid)[..10])
}

/// Require the exact containerd identifier representation.
pub fn valid_sandbox(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Process {
    /// Identify a live host process and its process start time.
    ///
    /// # Errors
    /// Returns an error for absent, exited, or unidentifiable processes.
    pub fn identify(pid: u32) -> Result<Self, Error> {
        status(pid)?
            .map(|(process, _)| process)
            .ok_or(Error::Conflict)
    }

    /// Identify a live QEMU child of the Unix-socket peer.
    ///
    /// # Errors
    /// Rejects foreign processes or an ambiguous process identity.
    pub fn qemu(pid: u32, shim: Self) -> Result<Self, Error> {
        let (process, parent) = status(pid)?.ok_or(Error::Conflict)?;
        let exe = fs::read_link(format!("/proc/{pid}/exe")).map_err(|_| Error::Unavailable)?;
        if parent != shim.pid
            || !shim.is_alive()?
            || !process.is_alive()?
            || !exe
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("qemu-system-"))
        {
            return Err(Error::Conflict);
        }
        Ok(process)
    }

    /// Test for the recorded process, not a later owner of its PID.
    ///
    /// # Errors
    /// Returns an error if procfs is unreadable or malformed.
    pub fn is_alive(self) -> Result<bool, Error> {
        Ok(status(self.pid)?.is_some_and(|(live, _)| live == self))
    }

    /// Kill the recorded process through a pidfd; never signal a reused PID.
    ///
    /// # Errors
    /// Returns an error if the caller cannot verify or signal the VM.
    pub fn fence(self) -> Result<(), Error> {
        let pid = checked_pid(self.pid)?;
        let fd = match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::SRCH) => return Ok(()),
            Err(_) => return Err(Error::Unavailable),
        };
        if self.is_alive()? {
            match pidfd_send_signal(&fd, Signal::KILL) {
                Ok(()) | Err(rustix::io::Errno::SRCH) => {}
                Err(_) => return Err(Error::Unavailable),
            }
        }
        Ok(())
    }

    /// Independently observe that this QEMU process holds every expected block backend.
    ///
    /// # Errors
    /// Rejects a dead VM, missing backend, unreadable procfs, or PID reuse.
    pub fn holds(self, mut expected: BTreeSet<(u32, u32)>) -> Result<(), Error> {
        if !self.is_alive()? {
            return Err(Error::Conflict);
        }
        let fds = fs::read_dir(format!("/proc/{}/fd", self.pid)).map_err(|_| Error::Unavailable)?;
        for entry in fds {
            let path = entry.map_err(|_| Error::Unavailable)?.path();
            let meta = match fs::metadata(path) {
                Ok(meta) => meta,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => return Err(Error::Unavailable),
            };
            if meta.file_type().is_block_device() {
                expected.remove(&(major(meta.rdev()), minor(meta.rdev())));
                if expected.is_empty() {
                    break;
                }
            }
        }
        if !expected.is_empty() || !self.is_alive()? {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

fn checked_pid(pid: u32) -> Result<Pid, Error> {
    i32::try_from(pid)
        .ok()
        .filter(|&pid| pid > 1)
        .and_then(Pid::from_raw)
        .ok_or(Error::Invalid)
}

fn status(pid: u32) -> Result<Option<(Process, u32)>, Error> {
    checked_pid(pid)?;
    let stat = match fs::read_to_string(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Error::Unavailable),
    };
    let (_, fields) = stat.rsplit_once(") ").ok_or(Error::Unavailable)?;
    let mut fields = fields.split_ascii_whitespace();
    if matches!(fields.next().ok_or(Error::Unavailable)?, "Z" | "X" | "x") {
        return Ok(None);
    }
    let parent = fields
        .next()
        .and_then(|field| field.parse().ok())
        .ok_or(Error::Unavailable)?;
    let start_time = fields
        .nth(17)
        .and_then(|field| field.parse().ok())
        .ok_or(Error::Unavailable)?;
    Ok(Some((Process { pid, start_time }, parent)))
}

impl Mount {
    /// Join a trusted QMP/agent observation with the independently resolved disk.
    ///
    /// # Errors
    /// Rejects a substituted disk, mount, role, path, mode or geometry.
    pub fn verify(&self, disk: &Disk, target: &Path, read_only: bool) -> Result<(), Error> {
        let role = Role::from(self.role);
        if self.target != target
            || self.device != disk.device
            || self.serial != disk.serial
            || self.guest_serial != disk.serial
            || self.guest_fs_uuid != disk.fs_uuid
            || self.device_bytes != disk.device_bytes
            || self.guest_device_bytes != disk.device_bytes
            || self.guest_usable_bytes != disk.usable_bytes
            || self.guest_mount_id == 0
            || self.guest_path != Path::new(role.destination())
            || self.guest_read_only != read_only
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
