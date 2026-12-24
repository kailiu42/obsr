//! Durable state transitions for reservations on a single dedicated node.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

use crate::{
    gate::GateRequest,
    kata,
    protocol::{Bytes, Error, Id, Release, Reserve, Role},
    volume::{BLOCK, Geometry},
};

/// State communicated to the worker; an erased record remains a replay tombstone.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum Phase {
    /// Capacity is charged, but no Pod is bound.
    Reserved,
    /// The first eligible Pod is bound.
    Bound,
    /// The actual runtime mount evidence is available.
    Published,
    /// A worker authorized this immutable mount mapping.
    ReleasedForRun,
    /// No new start; capacity stays charged pending safe teardown.
    Revoking,
    /// All volumes were reclaimed.
    Erased,
}

/// A write-ahead intent for a single kubelet target.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Target {
    /// CSI volume ID, supplied by kubelet.
    pub volume_id: String,
    /// Canonical host path verified by the CSI adapter.
    pub path: PathBuf,
}

/// Role-specific evidence tied to both kernel mount identity and device identity.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Evidence {
    /// Reservation identifier.
    #[serde(rename = "reservationID")]
    pub reservation_id: Id,
    /// Attempt identifier.
    pub attempt_nonce: Id,
    /// Registered Job UID.
    #[serde(rename = "jobUID")]
    pub job_uid: String,
    /// Bound Pod UID.
    #[serde(rename = "podUID")]
    pub pod_uid: String,
    /// Kubernetes node identity.
    #[serde(rename = "nodeUID")]
    pub node_uid: String,
    /// Linux boot identity.
    #[serde(rename = "bootID")]
    pub boot_id: String,
    /// Approved isolation profile.
    pub profile_digest: String,
    /// Volume role and canonical position in evidence.
    pub role: Role,
    /// LVM identity.
    #[serde(rename = "lvUUID")]
    pub lv_uuid: String,
    /// ext4 identity.
    #[serde(rename = "fsUUID")]
    pub fs_uuid: String,
    /// Device mapping size.
    pub length: Bytes,
    /// Total allocatable bytes.
    pub bytes: Bytes,
    /// ext4 block size (4 KiB).
    pub block_size: Bytes,
    /// Empty-volume free-block baseline, measured during provisioning.
    pub free_blocks: Bytes,
    /// Inode count in the calibrated profile.
    pub inodes: Bytes,
    /// Journal blocks in the calibrated profile.
    pub journal_blocks: Bytes,
    /// Host ext4 passed to the user namespace via a private idmapped mount.
    pub mount_mode: String,
    /// Kernel mount ID in the container mount namespace.
    #[serde(rename = "mountID")]
    pub mount_id: Bytes,
    /// Device major number of the bounded mapping.
    pub major: Bytes,
    /// Device minor number of the bounded mapping.
    pub minor: Bytes,
    /// Per-container read-only state.
    pub read_only: bool,
    /// Valid until this Unix second at most.
    pub expiry: Bytes,
    /// QEMU and guest disk identity; absent from userns evidence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kata: Option<kata::Evidence>,
}

/// Durable evidence that a role has been materialized and measured on the host.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Device {
    /// LVM UUID of the role's thick logical volume.
    pub lv_uuid: String,
    /// UUID of the newly formatted ext4 filesystem.
    pub fs_uuid: String,
    /// Bound device mapper major number.
    pub major: u32,
    /// Bound device mapper minor number.
    pub minor: u32,
    /// Mapped length, excluding LVM extent padding.
    pub length: u64,
    /// Empty allocatable block count.
    pub free_blocks: u64,
}

/// The VG and exact per-role layout committed before any storage operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    vg_uuid: String,
    extent_bytes: u64,
    geometry: [Geometry; 3],
}

impl Allocation {
    /// Pin the VG identity, extent size, and the D/I/A geometry in that order.
    ///
    /// # Errors
    /// Reject a missing VG identity or an invalid or overflowing allocation.
    pub fn new(vg_uuid: &str, extent_bytes: u64, geometry: [Geometry; 3]) -> Result<Self, Error> {
        let allocation = Self {
            vg_uuid: vg_uuid.to_owned(),
            extent_bytes,
            geometry,
        };
        allocation.charge()?;
        Ok(allocation)
    }

    /// Return the exact committed filesystem layout for a role.
    pub fn geometry(&self, role: Role) -> Geometry {
        self.geometry[match role {
            Role::D => 0,
            Role::I => 1,
            Role::A => 2,
        }]
    }

    /// Return the full charge, independent of how many LVs exist.
    ///
    /// # Errors
    /// Reject an invalid or overflowing allocation.
    pub fn charge(&self) -> Result<u64, Error> {
        if self.vg_uuid.is_empty() {
            return Err(Error::Geometry);
        }
        Role::ALL.into_iter().try_fold(0_u64, |sum, role| {
            sum.checked_add(self.role_charge(role)?)
                .ok_or(Error::Geometry)
        })
    }

    /// Return this role's aligned physical extent bytes.
    ///
    /// # Errors
    /// Reject geometry that cannot be allocated at the committed extent size.
    pub fn role_charge(&self, role: Role) -> Result<u64, Error> {
        self.geometry(role).allocated_bytes(self.extent_bytes)
    }

    fn validate_request(&self, request: &Reserve) -> Result<(), Error> {
        for role in Role::ALL {
            let advertised = self.geometry(role).advertised_blocks;
            if advertised.checked_mul(BLOCK) != Some(request.bytes(role)) {
                return Err(Error::Geometry);
            }
        }
        Ok(())
    }
}

/// Persistent authorization state and per-role volume intents.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Attempt {
    /// Reserve parameters are immutable.
    pub request: Reserve,
    /// Current lifecycle state.
    pub phase: Phase,
    /// Job UID observed through the Kubernetes API.
    pub job_uid: Option<String>,
    /// The first actual, admitted Pod UID and name.
    pub pod: Option<(String, String)>,
    /// Boot in which this reservation was created.
    pub boot_id: String,
    /// The complete layout charged until all three roles have been erased.
    pub allocation: Allocation,
    /// Write-ahead publish intents, including possible partial operations.
    pub targets: BTreeMap<Role, Target>,
    /// Successfully published host devices.
    pub devices: BTreeMap<Role, Device>,
    /// Actual runtime mount evidence, in D/I/A order.
    pub evidence: Vec<Evidence>,
    /// Set exactly once when complete currently valid evidence arrives.
    pub revision: Option<Id>,
    /// Set durably on use, before any affirmative acknowledgement to runc.
    pub consumed: bool,
    /// Actual runtime process and mounts observed before a permit was issued.
    pub gate: Option<GateRequest>,
    /// The dedicated VM and its attachment intents, before any disk is exposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kata: Option<kata::Session>,
}

impl Attempt {
    /// Reject a record which can no longer be used to start or mount a Pod.
    pub fn eligible(&self, now: u64, boot_id: &str) -> Result<(), Error> {
        if self.request.expiry.0 <= now {
            return Err(Error::Expired);
        }
        if self.boot_id != boot_id || matches!(self.phase, Phase::Revoking | Phase::Erased) {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    /// Durably bind the first Pod and reserve each CSI target before issuing storage I/O.
    ///
    /// # Errors
    /// Reject a replaced Pod, renamed target or an attempt that cannot publish.
    pub fn bind(&mut self, role: Role, pod: (String, String), target: Target) -> Result<(), Error> {
        if !matches!(self.phase, Phase::Reserved | Phase::Bound)
            || self.job_uid.is_none()
            || self.pod.as_ref().is_some_and(|current| *current != pod)
            || self
                .targets
                .get(&role)
                .is_some_and(|current| *current != target)
        {
            return Err(Error::Conflict);
        }
        self.pod.get_or_insert(pod);
        self.targets.entry(role).or_insert(target);
        self.phase = Phase::Bound;
        Ok(())
    }

    /// Authorize a single start against the existing evidence; identical retries are harmless.
    ///
    /// # Errors
    /// Reject stale or missing evidence, expired attempts and revoked authorization.
    pub fn release(&mut self, release: &Release, now: u64, boot: &str) -> Result<(), Error> {
        self.eligible(now, boot)?;
        check_release(self, release)?;
        if !self.consumed {
            self.check_start_deadline(now)?;
        }
        match self.phase {
            Phase::Published => {
                self.phase = Phase::ReleasedForRun;
                Ok(())
            }
            Phase::ReleasedForRun => Ok(()),
            _ => Err(Error::Conflict),
        }
    }

    /// Record the sole grant to exec; the caller must first re-observe the actual runtime mounts.
    ///
    /// # Errors
    /// Reject a revoked, expired, stale or already consumed grant.
    pub fn consume(&mut self, revision: Id, now: u64, boot: &str) -> Result<(), Error> {
        self.eligible(now, boot)?;
        if self.phase != Phase::ReleasedForRun || self.revision != Some(revision) || self.consumed {
            return Err(Error::Conflict);
        }
        self.check_start_deadline(now)?;
        self.consumed = true;
        Ok(())
    }

    fn check_start_deadline(&self, now: u64) -> Result<(), Error> {
        if self.kata.as_ref().is_some_and(|session| {
            session
                .start_deadline
                .is_none_or(|deadline| deadline <= now)
        }) {
            return Err(Error::Expired);
        }
        Ok(())
    }
}

/// Process-owned, fsync-backed ledger; callers serialize it with storage operations.
#[derive(Debug)]
pub struct Ledger {
    path: PathBuf,
    _writer: File,
    attempts: BTreeMap<Id, Attempt>,
    failed: bool,
}

impl Ledger {
    /// Open a pre-provisioned private state directory and take the exclusive writer lock.
    ///
    /// # Errors
    /// Fail closed if another writer owns the state, or durable state cannot be read.
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        let meta = path.symlink_metadata()?;
        anyhow::ensure!(
            meta.is_dir()
                && meta.uid() == rustix::process::geteuid().as_raw()
                && meta.mode() & 0o777 == 0o700,
            "scratch state must be a private owner-operated directory",
        );
        let writer = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path.join("writer.lock"))?;
        writer.try_lock()?;
        let mut attempts = BTreeMap::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if entry.path().extension().is_some_and(|ext| ext == "json") {
                let filename = entry.file_name();
                let id = filename
                    .to_str()
                    .and_then(|name| name.strip_suffix(".json"))
                    .ok_or(Error::Unavailable)?
                    .parse()?;
                let record: Attempt = serde_json::from_reader(File::open(entry.path())?)?;
                record.allocation.charge()?;
                record.allocation.validate_request(&record.request)?;
                attempts.insert(id, record);
            }
        }
        Ok(Self {
            path: path.to_owned(),
            _writer: writer,
            attempts,
            failed: false,
        })
    }

    /// Iterate over durable attempts, including unreclaimed ones and replay tombstones.
    ///
    /// # Errors
    /// Reject queries following an ambiguous persistent I/O result.
    pub fn attempts(&self) -> Result<&BTreeMap<Id, Attempt>, Error> {
        if self.failed {
            return Err(Error::Unavailable);
        }
        Ok(&self.attempts)
    }

    /// Read a record or return the same code as a foreign reservation.
    ///
    /// # Errors
    /// Returns `Forbidden` for an unknown ID or `Unavailable` after an I/O failure.
    pub fn get(&self, id: Id) -> Result<&Attempt, Error> {
        self.attempts()?.get(&id).ok_or(Error::Forbidden)
    }

    /// Reconcile the configured layout and realized LVs against all live allocation intents.
    ///
    /// A not-yet-provisioned role remains fully charged, as does a partly erased attempt.
    ///
    /// # Errors
    /// Reject changed storage configuration, unexpected LVs, or mismatched physical layouts.
    pub fn validate_storage(
        &self,
        vg_uuid: &str,
        extent: u64,
        geometry: &BTreeMap<u64, Geometry>,
        realized: &[(Id, Role, u64, Geometry)],
    ) -> Result<(), Error> {
        let attempts = self.attempts()?;
        let mut present = BTreeSet::new();
        for &(id, role, bytes, actual_geometry) in realized {
            let record = attempts.get(&id).ok_or(Error::Unavailable)?;
            if record.phase == Phase::Erased
                || !record.targets.contains_key(&role)
                || record.allocation.geometry(role) != actual_geometry
                || record.allocation.role_charge(role)? != bytes
                || !present.insert((id, role))
            {
                return Err(Error::Unavailable);
            }
        }
        for (&id, record) in attempts {
            if record.phase == Phase::Erased {
                continue;
            }
            let allocation = &record.allocation;
            if allocation.vg_uuid != vg_uuid || allocation.extent_bytes != extent {
                return Err(Error::Unavailable);
            }
            for role in Role::ALL {
                if geometry.get(&record.request.bytes(role)) != Some(&allocation.geometry(role))
                    || (record.phase != Phase::Revoking
                        && record.devices.contains_key(&role)
                        && !present.contains(&(id, role)))
                {
                    return Err(Error::Unavailable);
                }
            }
        }
        Ok(())
    }

    fn persist(&mut self, id: Id) -> Result<(), Error> {
        let result = (|| -> anyhow::Result<()> {
            let mut temp = tempfile::Builder::new()
                .prefix(".pending-")
                .tempfile_in(&self.path)?;
            serde_json::to_writer(temp.as_file_mut(), &self.attempts[&id])?;
            temp.flush()?;
            temp.as_file().sync_all()?;
            temp.persist(self.path.join(format!("{id}.json")))?;
            File::open(&self.path)?.sync_all()?;
            Ok(())
        })();
        if let Err(error) = result {
            self.failed = true;
            eprintln!("scratch ledger write failed: {error}");
            return Err(Error::Unavailable);
        }
        Ok(())
    }

    /// Reserve the three-role charge as one transaction, preserving nonce replay semantics.
    ///
    /// # Errors
    /// Reject changed idempotency parameters, expired new requests and insufficient capacity.
    pub fn reserve(
        &mut self,
        request: Reserve,
        boot_id: &str,
        now: u64,
        allocation: Allocation,
        capacity: u64,
    ) -> Result<Id, Error> {
        let mut reserved = 0_u64;
        for (&id, attempt) in self.attempts()? {
            if attempt.request.namespace == request.namespace
                && attempt.request.owner == request.owner
                && attempt.request.attempt_nonce == request.attempt_nonce
            {
                return if attempt.request == request
                    && (attempt.phase == Phase::Erased || attempt.allocation == allocation)
                {
                    Ok(id)
                } else {
                    Err(Error::Conflict)
                };
            }
            if attempt.phase != Phase::Erased {
                reserved = reserved
                    .checked_add(attempt.allocation.charge()?)
                    .ok_or(Error::Capacity)?;
            }
        }
        if request.expiry.0 <= now {
            return Err(Error::Expired);
        }
        allocation.validate_request(&request)?;
        let charge = allocation.charge()?;
        if reserved.checked_add(charge).ok_or(Error::Capacity)? > capacity {
            return Err(Error::Capacity);
        }
        let id = Id::new_random();
        self.attempts.insert(
            id,
            Attempt {
                request,
                phase: Phase::Reserved,
                job_uid: None,
                pod: None,
                boot_id: boot_id.to_owned(),
                allocation,
                targets: BTreeMap::new(),
                devices: BTreeMap::new(),
                evidence: Vec::new(),
                revision: None,
                consumed: false,
                gate: None,
                kata: None,
            },
        );
        self.persist(id)?;
        Ok(id)
    }

    /// Apply a checked transition and sync its durable outcome before acknowledging it.
    ///
    /// The transition must check all preconditions before modifying the record.
    ///
    /// # Errors
    /// Returns a transition failure or `Unavailable` if the change cannot be synced.
    pub fn change<T>(
        &mut self,
        id: Id,
        transition: impl FnOnce(&mut Attempt) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.get(id)?;
        let record = self.attempts.get_mut(&id).ok_or(Error::Forbidden)?;
        let value = transition(record)?;
        self.persist(id)?;
        Ok(value)
    }
}

fn check_release(record: &Attempt, release: &Release) -> Result<(), Error> {
    if record.job_uid.as_deref() != Some(&release.job_uid)
        || record.pod.as_ref().map(|pod| &pod.0) != Some(&release.pod_uid)
        || record.request.attempt_nonce != release.attempt_nonce
        || record.revision != Some(release.evidence_revision)
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Read the system clock in seconds, failing closed if it predates the Unix epoch.
pub fn now() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| Error::Unavailable)
}
