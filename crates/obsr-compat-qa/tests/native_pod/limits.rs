//! Projection checks for native scratch geometry and paired filesystem pressure.

use std::{
    collections::{BTreeSet, HashSet},
    io::Write,
    process::{Command, Stdio},
};

use anyhow::{Context as _, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::{Geometry, Lock, Runtime, sha256};

const GIB: u64 = 1 << 30;
const BLOCK: u64 = 4096;
const FIRST_DELETE_BYTES: u64 = 1 << 20;
const ENOSPC: u64 = 28;
const ROLES: [&str; 3] = ["D", "I", "A"];
const MOUNTS: [&str; 3] = ["/work", "/input", "/output"];
const DISK_NAMES: [&str; 3] = ["work", "input", "staging"];
type Device = [u32; 2];
type IdMap = [u32; 3];

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Request {
    namespace: String,
    owner: String,
    job_name: String,
    nonce: String,
    node_uid: String,
    runtime_class: String,
    profile: String,
    expiry: u64,
    grants: [u64; 3],
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Scope {
    node_uid: String,
    boot_id: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReleaseBody {
    nonce: String,
    job_uid: String,
    pod_uid: String,
    revision: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Release {
    at_ms: u64,
    status: u16,
    code: Option<String>,
    body: ReleaseBody,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    namespace: String,
    owner: String,
    name: String,
    uid: String,
    runtime_class: String,
    node_name: String,
    registered_uid: String,
    register_status: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pod {
    namespace: String,
    uid: String,
    controller_job_uid: String,
    node_name: String,
    scope: Scope,
    runtime_class: String,
    image: String,
    csi_reservation_ids: [String; 3],
    pending: PodSample,
    running: [PodSample; 2],
    succeeded: PodSample,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PodSample {
    at_ms: u64,
    phase: String,
    restart_count: u32,
    exit_code: Option<i32>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Status {
    at_ms: u64,
    http_status: u16,
    phase: String,
    job_uid: String,
    pod_uid: String,
    revision: Option<String>,
    consumed: bool,
    roles: usize,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GateRole {
    role: String,
    reservation_id: String,
    scope: Scope,
    profile: String,
    expiry: u64,
    nonce: String,
    job_uid: String,
    pod_uid: String,
    bytes: u64,
    block_size: u64,
    length: u64,
    free_blocks: u64,
    inodes: u64,
    journal_blocks: u64,
    device: Device,
    lv_uuid: String,
    fs_uuid: String,
    mount_id: u64,
    read_only: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HostDisk {
    bounded_path: String,
    device: Device,
    length: u64,
    lv_uuid: String,
    fs_uuid: String,
    block_size: u64,
    inodes: u64,
    journal_blocks: u64,
    ext4_mounts: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Statfs {
    path: String,
    fs_type: String,
    block_size: u64,
    blocks: u64,
    available_blocks: u64,
    total_inodes: u64,
    free_inodes: u64,
    read_only: bool,
    device: Device,
    mount_id: u64,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[expect(
    clippy::large_enum_variant,
    reason = "six attachments per replay; inline storage avoids boxing each Kata attachment"
)]
enum Attachment {
    Userns {
        mount_namespace: u64,
        host_mount_namespace: u64,
        user_namespace: u64,
        host_user_namespace: u64,
        process_uid_map: IdMap,
        process_gid_map: IdMap,
        mount_uid_map: IdMap,
        mount_gid_map: IdMap,
        statmount_id: u64,
        legacy_mount_id: u64,
        mount_root: String,
        propagation: String,
        child_mounts: u64,
    },
    Kata {
        sandbox_id: String,
        qemu_sandbox_id: String,
        raw_node: String,
        raw_file_child: String,
        backend_node: String,
        raw_driver: String,
        backend_driver: String,
        backend_path: String,
        backend_device: Device,
        raw_length: u64,
        backend_length: u64,
        frontends: u64,
        backing_depth: u64,
        backend_read_only: bool,
        lv_uuid_sha256: String,
        gate_serial: String,
        qemu_serial: String,
        guest_serial: String,
        guest_path: String,
        guest_device: Device,
        guest_fs_uuid: String,
        gate_guest_length: u64,
        guest_length: u64,
        guest_mounts: u64,
        shared_fs_exports: u64,
    },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Volume {
    gate: GateRole,
    host: HostDisk,
    statfs: Statfs,
    attachment: Attachment,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Full {
    at_ms: u64,
    errno: u64,
    write_size: u64,
    size_bytes: u64,
    allocated_bytes: u64,
    available_blocks: u64,
    fsync_exit: i32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Delete {
    at_ms: u64,
    available_blocks: u64,
    released_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteRead {
    at_ms: u64,
    size_bytes: u64,
    allocated_bytes: u64,
    reread_bytes: u64,
    fsync_exit: i32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Neighbor {
    at_ms: u64,
    sequence: u64,
    size_bytes: u64,
    allocated_bytes: u64,
    reread_bytes: u64,
    fsync_exit: i32,
    available_blocks: u64,
    full_write: Option<FullWrite>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FullWrite {
    at_ms: u64,
    errno: u64,
    write_size: u64,
    written_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pressure {
    token: String,
    start_ms: u64,
    write_flags: String,
    large_write_size: u64,
    small_write_size: u64,
    first_enospc: Full,
    first_delete: Delete,
    rewrite: WriteRead,
    second_enospc: Full,
    neighbor: Vec<Neighbor>,
    second_delete: Delete,
    done_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Attempt {
    request: Request,
    requested_ms: u64,
    reserve_status: u16,
    reservation_id: String,
    job: Job,
    pod: Pod,
    published: Status,
    release: Release,
    consumed: Status,
    volumes: [Volume; 3],
    pressure: Pressure,
    expired: Status,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PoolSample {
    at_ms: u64,
    scope: Scope,
    vg_uuid: String,
    extent_bytes: u64,
    free_extents: u64,
    watermark_bytes: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Health {
    from_ms: u64,
    to_ms: u64,
    scope: Scope,
    io_errors: u64,
    oom_kills: u64,
    evictions: u64,
    pool_exhaustions: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HardLimit {
    attempts: [Attempt; 2],
    pool: [PoolSample; 3],
    health: Health,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    pool: PoolSample,
    active_reservations: BTreeSet<String>,
    scratch_lvs: BTreeSet<String>,
    bounded_devices: BTreeSet<Device>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Unaligned {
    request: Request,
    requested_ms: u64,
    replied_ms: u64,
    status: u16,
    body: ErrorBody,
    before: Inventory,
    after: Inventory,
    allocation_events: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorBody {
    code: String,
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn nonempty(value: &str) -> bool {
    !value.is_empty() && !value.bytes().any(|b| b.is_ascii_whitespace())
}

fn lv_digest(uuid: &str) -> Result<String> {
    ensure!(
        !uuid.is_empty()
            && uuid.len() <= 64
            && uuid.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "invalid LV UUID"
    );
    let mut command = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .context("start sha256sum for LV UUID")?;
    let written = command
        .stdin
        .take()
        .context("missing sha256sum stdin")?
        .write_all(uuid.as_bytes());
    let output = command.wait_with_output()?;
    written?;
    ensure!(output.status.success(), "sha256sum failed for LV UUID");
    let digest = std::str::from_utf8(&output.stdout)?
        .split_whitespace()
        .next()
        .context("empty LV UUID digest")?;
    sha256(digest)?;
    Ok(digest.to_owned())
}

fn scope(lock: &Lock, at: &Scope) -> Result<()> {
    ensure!(
        at.node_uid == lock.node_uid && at.boot_id == lock.boot_id,
        "capture is from the wrong node or boot"
    );
    Ok(())
}

fn request(lock: &Lock, request: &Request, at_ms: u64, grants: [u64; 3]) -> Result<u64> {
    let runtime = match lock.runtime {
        Runtime::Userns => "obsr-scratch-userns",
        Runtime::Kata => "obsr-scratch-kata",
        Runtime::Kind => bail!("real filesystem measurements cannot be supplied for Kind"),
    };
    let expiry_ms = request
        .expiry
        .checked_mul(1000)
        .context("expiry overflow")?;
    ensure!(
        request.runtime_class == runtime
            && request.node_uid == lock.node_uid
            && request.profile == lock.profile
            && nonempty(&request.namespace)
            && nonempty(&request.owner)
            && nonempty(&request.job_name)
            && hex(&request.nonce, 32)
            && request.grants == grants
            && at_ms > 0
            && at_ms < expiry_ms,
        "reservation request differs from the node, profile, runtime or grant lock, or was expired"
    );
    Ok(expiry_ms)
}

fn pool(lock: &Lock, sample: &PoolSample) -> Result<()> {
    scope(lock, &sample.scope)?;
    let free_bytes = sample
        .free_extents
        .checked_mul(sample.extent_bytes)
        .context("VG free bytes overflow")?;
    ensure!(
        nonempty(&sample.vg_uuid)
            && sample.extent_bytes >= BLOCK
            && sample.extent_bytes.is_multiple_of(BLOCK)
            && free_bytes > sample.watermark_bytes,
        "scratch pool is at/below its watermark or missing extent geometry"
    );
    Ok(())
}

fn same_pool(a: &PoolSample, b: &PoolSample) -> bool {
    a.vg_uuid == b.vg_uuid
        && a.extent_bytes == b.extent_bytes
        && a.watermark_bytes == b.watermark_bytes
}

fn unaligned(lock: &Lock, obs: &Unaligned) -> Result<()> {
    let expiry = request(lock, &obs.request, obs.requested_ms, [GIB + 1, GIB, GIB])?;
    let before = &obs.before;
    let after = &obs.after;
    pool(lock, &before.pool)?;
    pool(lock, &after.pool)?;
    ensure!(
        before.pool.at_ms < obs.requested_ms
            && obs.requested_ms <= obs.replied_ms
            && obs.replied_ms < expiry
            && obs.replied_ms < after.pool.at_ms
            && obs.status == 422
            && obs.body.code == "geometry",
        "unaligned request did not return a live 422 geometry response"
    );
    ensure!(
        same_pool(&before.pool, &after.pool)
            && before.pool.free_extents == after.pool.free_extents
            && before.active_reservations == after.active_reservations
            && before.scratch_lvs == after.scratch_lvs
            && before.bounded_devices == after.bounded_devices
            && obs.allocation_events == 0,
        "unaligned request changed allocation inventory or created an allocation intent"
    );
    Ok(())
}

fn pod_sample(sample: &PodSample, phase: &str, exit_code: Option<i32>) -> bool {
    sample.phase == phase && sample.restart_count == 0 && sample.exit_code == exit_code
}

fn binding(lock: &Lock, attempt: &Attempt, grant: u64) -> Result<()> {
    let expiry = request(lock, &attempt.request, attempt.requested_ms, [grant; 3])?;
    let request = &attempt.request;
    let job = &attempt.job;
    let pod = &attempt.pod;
    let published = &attempt.published;
    let release = &attempt.release;
    let consumed = &attempt.consumed;
    let expired = &attempt.expired;
    scope(lock, &pod.scope)?;
    ensure!(
        attempt.reserve_status == 200
            && hex(&attempt.reservation_id, 32)
            && job.namespace == request.namespace
            && job.owner == request.owner
            && job.name == request.job_name
            && job.runtime_class == request.runtime_class
            && nonempty(&job.uid)
            && nonempty(&job.node_name)
            && job.registered_uid == job.uid
            && job.register_status == 204
            && nonempty(&pod.uid)
            && pod.uid != job.uid
            && pod.namespace == job.namespace
            && pod.controller_job_uid == job.uid
            && pod.node_name == job.node_name
            && pod.runtime_class == job.runtime_class
            && pod.image == lock.image
            && pod
                .csi_reservation_ids
                .iter()
                .all(|id| id == &attempt.reservation_id),
        "reservation, registered Job and bound Pod identities do not agree"
    );
    ensure!(
        [published, consumed, expired]
            .into_iter()
            .all(|s| s.http_status == 200 && s.job_uid == job.uid && s.pod_uid == pod.uid),
        "broker status is not tied to the registered Job and bound Pod"
    );
    ensure!(
        published.phase == "Published"
            && !published.consumed
            && published.roles == 3
            && published.revision.as_deref() == Some(release.body.revision.as_str())
            && hex(&release.body.revision, 32)
            && release.body.job_uid == job.uid
            && release.body.pod_uid == pod.uid
            && release.body.nonce == request.nonce
            && release.status == 204
            && release.code.is_none()
            && consumed.phase == "ReleasedForRun"
            && consumed.consumed
            && consumed.roles == 3
            && consumed.revision == published.revision,
        "expected a published revision and its exact release, consumed once by the bound Pod"
    );
    ensure!(
        pod_sample(&pod.pending, "Pending", None)
            && pod
                .running
                .iter()
                .all(|sample| pod_sample(sample, "Running", None))
            && pod_sample(&pod.succeeded, "Succeeded", Some(0))
            && attempt.requested_ms < pod.pending.at_ms
            && pod.pending.at_ms <= published.at_ms
            && published.at_ms <= release.at_ms
            && release.at_ms <= attempt.pressure.start_ms
            && release.at_ms < consumed.at_ms
            && consumed.at_ms < pod.succeeded.at_ms
            && release.at_ms < pod.running[0].at_ms
            && pod.running[0].at_ms < pod.running[1].at_ms
            && pod.running[1].at_ms < pod.succeeded.at_ms
            && attempt.pressure.done_ms <= pod.succeeded.at_ms
            && pod.succeeded.at_ms < expiry,
        "Pod did not stay gated before its live release and complete without restarting before expiry"
    );
    ensure!(
        expired.at_ms >= expiry
            && matches!(expired.phase.as_str(), "Revoking" | "Erased")
            && expired.revision.is_none()
            && expired.roles == 0,
        "expired reservation still exposed usable release evidence"
    );
    Ok(())
}

fn idmap(map: IdMap) -> bool {
    let [inside, outside, length] = map;
    inside == 0 && outside > 0 && length > 399 && outside.checked_add(length).is_some()
}

fn attachment(runtime: Runtime, volume: &Volume, index: usize, read_only: bool) -> Result<()> {
    let host = &volume.host;
    let fs = &volume.statfs;
    match (&volume.attachment, runtime) {
        (
            Attachment::Userns {
                mount_namespace,
                host_mount_namespace,
                user_namespace,
                host_user_namespace,
                process_uid_map,
                process_gid_map,
                mount_uid_map,
                mount_gid_map,
                statmount_id,
                legacy_mount_id,
                mount_root,
                propagation,
                child_mounts,
            },
            Runtime::Userns,
        ) => {
            ensure!(
                *host_mount_namespace != 0
                    && *host_user_namespace != 0
                    && *mount_namespace != 0
                    && *user_namespace != 0
                    && mount_namespace != host_mount_namespace
                    && user_namespace != host_user_namespace
                    && idmap(*process_uid_map)
                    && idmap(*process_gid_map)
                    && process_uid_map == mount_uid_map
                    && process_gid_map == mount_gid_map
                    && *statmount_id == volume.gate.mount_id
                    && *legacy_mount_id == fs.mount_id
                    && mount_root == "/"
                    && propagation == "private"
                    && *child_mounts == 0
                    && host.ext4_mounts == 1
                    && fs.device == host.device,
                "userns mount does not match the private, idmapped bounded ext4 device"
            );
            Ok(())
        }
        (
            Attachment::Kata {
                sandbox_id,
                qemu_sandbox_id,
                raw_node,
                raw_file_child,
                backend_node,
                raw_driver,
                backend_driver,
                backend_path,
                backend_device,
                raw_length,
                backend_length,
                frontends,
                backing_depth,
                backend_read_only,
                lv_uuid_sha256,
                gate_serial,
                qemu_serial,
                guest_serial,
                guest_path,
                guest_device,
                guest_fs_uuid,
                gate_guest_length,
                guest_length,
                guest_mounts,
                shared_fs_exports,
            },
            Runtime::Kata,
        ) => {
            let digest = lv_digest(&host.lv_uuid)?;
            ensure!(
                lv_uuid_sha256 == &digest && gate_serial == &digest[..20],
                "Kata serial or full digest is not derived from the actual LV UUID"
            );
            let raw = format!("obsr-scratch-{}", DISK_NAMES[index]);
            ensure!(
                hex(sandbox_id, 64)
                    && sandbox_id == qemu_sandbox_id
                    && raw_node == &raw
                    && raw_file_child == backend_node
                    && backend_node == &format!("{raw}-host")
                    && raw_driver == "raw"
                    && backend_driver == "host_device"
                    && backend_path == &host.bounded_path
                    && backend_device == &host.device
                    && *raw_length == host.length
                    && *backend_length == host.length
                    && *frontends == 1
                    && *backing_depth == 0
                    && *backend_read_only == read_only
                    && gate_serial == qemu_serial
                    && qemu_serial == guest_serial
                    && guest_path == MOUNTS[index]
                    && guest_device == &fs.device
                    && guest_fs_uuid == &host.fs_uuid
                    && fs.mount_id == volume.gate.mount_id
                    && *gate_guest_length == host.length
                    && *guest_length == host.length
                    && *guest_mounts == 1
                    && host.ext4_mounts == 0
                    && *shared_fs_exports == 0,
                "Kata did not attach exactly one bounded raw block device and mount it only in the guest"
            );
            Ok(())
        }
        _ => bail!("attachment geometry differs from the locked runtime"),
    }
}

#[derive(Default)]
struct DiskIdentities<'a> {
    lvs: HashSet<&'a str>,
    filesystems: HashSet<&'a str>,
    host_devices: HashSet<Device>,
    host_paths: HashSet<&'a str>,
    serials: HashSet<&'a str>,
    kata_sandboxes: HashSet<&'a str>,
    userns_mount_namespaces: HashSet<u64>,
    userns_user_namespaces: HashSet<u64>,
}

fn geometry<'a>(
    lock: &Lock,
    attempt: &'a Attempt,
    grant: u64,
    ids: &mut DiskIdentities<'a>,
) -> Result<()> {
    let g = lock
        .geometry
        .get(&grant)
        .context("missing locked geometry for grant")?;
    let mut guest_devices = HashSet::new();
    let mut guest_mounts = HashSet::new();
    let mut sandbox = None;
    let mut namespace = None;
    for (index, volume) in attempt.volumes.iter().enumerate() {
        let role = ROLES[index];
        let read_only = role == "I" && lock.runtime == Runtime::Kata;
        let gate = &volume.gate;
        let host = &volume.host;
        let fs = &volume.statfs;
        scope(lock, &gate.scope)?;
        ensure!(
            gate.role == role
                && gate.reservation_id == attempt.reservation_id
                && gate.profile == attempt.request.profile
                && gate.expiry == attempt.request.expiry
                && gate.nonce == attempt.request.nonce
                && gate.job_uid == attempt.job.uid
                && gate.pod_uid == attempt.pod.uid
                && gate.bytes == grant
                && gate.read_only == read_only,
            "published {role} identity or mount mode differs from the live reservation"
        );
        ensure!(
            g.length > grant
                && g.length.is_multiple_of(BLOCK)
                && g.free_blocks > 0
                && g.free_blocks < grant / BLOCK
                && g.inodes > 0
                && g.journal_blocks > 0
                && gate.block_size == BLOCK
                && gate.length == g.length
                && gate.free_blocks == g.free_blocks
                && gate.inodes == g.inodes
                && gate.journal_blocks == g.journal_blocks
                && host.block_size == BLOCK
                && host.length == g.length
                && host.inodes == g.inodes
                && host.journal_blocks == g.journal_blocks
                && fs.fs_type == "ext4"
                && fs.block_size == BLOCK
                && fs.blocks.checked_mul(fs.block_size) == Some(grant)
                && fs.available_blocks == g.free_blocks
                && fs.total_inodes == g.inodes
                && (1..=g.inodes).contains(&fs.free_inodes)
                && fs.path == MOUNTS[index]
                && fs.read_only == read_only,
            "{role} host device, ext4 superblock or statfs geometry differs from the lock"
        );
        ensure!(
            gate.lv_uuid == host.lv_uuid
                && gate.fs_uuid == host.fs_uuid
                && gate.device == host.device
                && gate.mount_id != 0
                && fs.mount_id != 0
                && host.device[0] != 0
                && fs.device[0] != 0
                && nonempty(&host.lv_uuid)
                && nonempty(&host.fs_uuid)
                && host.bounded_path.starts_with("/dev/")
                && nonempty(&host.bounded_path)
                && ids.lvs.insert(host.lv_uuid.as_str())
                && ids.filesystems.insert(host.fs_uuid.as_str())
                && ids.host_devices.insert(host.device)
                && ids.host_paths.insert(host.bounded_path.as_str())
                && guest_mounts.insert(fs.mount_id)
                && guest_devices.insert(fs.device),
            "{role} host or workload scratch device/mount identity differs or is shared"
        );
        attachment(lock.runtime, volume, index, read_only)
            .with_context(|| format!("{role} attachment"))?;
        match &volume.attachment {
            Attachment::Kata {
                sandbox_id,
                gate_serial,
                ..
            } => ensure!(
                *sandbox.get_or_insert(sandbox_id.as_str()) == sandbox_id.as_str()
                    && ids.serials.insert(gate_serial.as_str()),
                "roles use different Kata sandboxes or share a disk serial"
            ),
            Attachment::Userns {
                mount_namespace,
                user_namespace,
                process_uid_map,
                process_gid_map,
                ..
            } => {
                let identity = (
                    *mount_namespace,
                    *user_namespace,
                    *process_uid_map,
                    *process_gid_map,
                );
                ensure!(
                    *namespace.get_or_insert(identity) == identity,
                    "roles are not mounted in the same Pod mount and user namespaces"
                );
            }
        }
    }
    if let Some(sandbox) = sandbox {
        ensure!(
            ids.kata_sandboxes.insert(sandbox),
            "paired Pods share a sandbox"
        );
    }
    if let Some((mount_namespace, user_namespace, _, _)) = namespace {
        ensure!(
            ids.userns_mount_namespaces.insert(mount_namespace)
                && ids.userns_user_namespaces.insert(user_namespace),
            "paired Pods share a mount or user namespace"
        );
    }
    Ok(())
}

fn one_block(size: u64, allocated: u64, reread: u64, fsync_exit: i32) -> bool {
    size == BLOCK && allocated == BLOCK && reread == BLOCK && fsync_exit == 0
}

impl Pressure {
    fn validate(&self, g: &Geometry, grant: u64) -> Result<()> {
        let initial = g
            .free_blocks
            .checked_mul(BLOCK)
            .context("free bytes overflow")?;
        // The first round reserves a 1 MiB file for the delete/rewrite check.
        // The second round retains only the 4 KiB replacement during its fill.
        for (full, occupied) in [
            (&self.first_enospc, FIRST_DELETE_BYTES),
            (&self.second_enospc, BLOCK),
        ] {
            let capacity = initial
                .checked_sub(occupied)
                .context("reserved writer exceeds D space")?;
            // The remaining small slack accounts for ext4 extent metadata.
            let floor = capacity - capacity / 100;
            ensure!(
                full.errno == ENOSPC
                    && full.write_size == BLOCK
                    && full.fsync_exit == 0
                    && full.size_bytes >= floor
                    && full.size_bytes <= full.allocated_bytes
                    && full.size_bytes.is_multiple_of(BLOCK)
                    && full.allocated_bytes.is_multiple_of(BLOCK)
                    && full.allocated_bytes <= capacity
                    && full.allocated_bytes < grant
                    && full.available_blocks == 0,
                "expected POSIX ENOSPC near the exact limit with measured non-sparse allocation"
            );
        }
        let rewrite = &self.rewrite;
        ensure!(
            hex(&self.token, 32)
                && self.write_flags == "O_DSYNC"
                && self.large_write_size == FIRST_DELETE_BYTES
                && self.small_write_size == BLOCK
                && self.start_ms < self.first_enospc.at_ms
                && self.first_enospc.at_ms <= self.first_delete.at_ms
                && self.first_delete.at_ms <= rewrite.at_ms
                && rewrite.at_ms < self.second_enospc.at_ms
                && self.second_enospc.at_ms < self.second_delete.at_ms
                && self.second_delete.at_ms <= self.done_ms
                && one_block(
                    rewrite.size_bytes,
                    rewrite.allocated_bytes,
                    rewrite.reread_bytes,
                    rewrite.fsync_exit
                )
                && self.second_enospc.size_bytes > self.first_enospc.size_bytes,
            "D did not complete the delete/fsync/rewrite/refill sequence"
        );
        ensure!(
            self.first_delete.released_bytes == FIRST_DELETE_BYTES
                && self.first_delete.available_blocks >= FIRST_DELETE_BYTES / BLOCK
                && self.first_delete.available_blocks < g.free_blocks
                && self.second_delete.released_bytes == self.second_enospc.size_bytes + BLOCK
                && (g.free_blocks - g.free_blocks / 100..=g.free_blocks)
                    .contains(&self.second_delete.available_blocks),
            "deleting the pressure files did not restore D's available blocks"
        );
        let mut last = self.second_enospc.at_ms;
        for (i, sample) in self.neighbor.iter().enumerate() {
            if let Some(write) = &sample.full_write {
                ensure!(
                    (last..=sample.at_ms).contains(&write.at_ms)
                        && write.errno == ENOSPC
                        && write.write_size == BLOCK
                        && write.written_bytes == 0,
                    "repeated D write did not return synchronous ENOSPC"
                );
            }
            ensure!(
                sample.at_ms >= self.second_enospc.at_ms
                    && (i == 0 || sample.at_ms > last)
                    && sample.at_ms < self.second_delete.at_ms
                    && sample.sequence == i as u64 + 1
                    && sample.available_blocks == 0
                    && one_block(
                        sample.size_bytes,
                        sample.allocated_bytes,
                        sample.reread_bytes,
                        sample.fsync_exit
                    ),
                "neighbor A did not make a new fsynced, rereadable write while its D was full"
            );
            last = sample.at_ms;
        }
        Ok(())
    }

    fn writes_between(&self, from: u64, to: u64) -> usize {
        self.neighbor
            .iter()
            .filter(|sample| from < sample.at_ms && sample.at_ms < to)
            .count()
    }
}

fn hard_limit(lock: &Lock, obs: &HardLimit) -> Result<()> {
    let mut ids = DiskIdentities::default();
    for (i, attempt) in obs.attempts.iter().enumerate() {
        let grant = if i == 0 { GIB } else { 2 * GIB };
        binding(lock, attempt, grant).with_context(|| format!("{grant}-byte attempt binding"))?;
        geometry(lock, attempt, grant, &mut ids)
            .with_context(|| format!("{grant}-byte geometry"))?;
        let g = lock.geometry.get(&grant).context("missing D geometry")?;
        attempt
            .pressure
            .validate(g, grant)
            .with_context(|| format!("{grant}-byte pressure"))?;
        let [before, after] = &attempt.pod.running;
        let running = |at| before.at_ms < at && at < after.at_ms;
        ensure!(
            running(attempt.pressure.second_enospc.at_ms)
                || attempt
                    .pressure
                    .neighbor
                    .iter()
                    .filter_map(|sample| sample.full_write.as_ref())
                    .any(|write| running(write.at_ms)),
            "{grant}-byte Pod Running samples do not bracket a second or repeated D ENOSPC"
        );
    }
    let [a, b] = &obs.attempts;
    ensure!(
        a.job.node_name == b.job.node_name
            && a.reservation_id != b.reservation_id
            && a.request.nonce != b.request.nonce
            && a.job.uid != b.job.uid
            && a.job.name != b.job.name
            && a.pod.uid != b.pod.uid
            && a.release.body.revision != b.release.body.revision
            && a.pressure.token != b.pressure.token,
        "pressure attempts are not distinct Pods on the same reserved node"
    );
    let from = obs
        .attempts
        .iter()
        .map(|p| {
            p.pressure
                .second_enospc
                .at_ms
                .max(p.pod.running[0].at_ms)
                .max(p.consumed.at_ms)
        })
        .max()
        .context("missing overlap start")?;
    let to = obs
        .attempts
        .iter()
        .map(|p| p.pressure.second_delete.at_ms.min(p.pod.running[1].at_ms))
        .min()
        .context("missing overlap end")?;
    ensure!(
        from < to
            && a.pressure.writes_between(from, to) >= 2
            && b.pressure.writes_between(from, to) >= 2,
        "both independently bound Pods must continue A writes during measured overlapping D exhaustion"
    );
    let [before, during, after] = &obs.pool;
    for sample in &obs.pool {
        pool(lock, sample)?;
        ensure!(
            same_pool(before, sample),
            "VG changed during paired pressure"
        );
    }
    ensure!(
        before.at_ms <= a.requested_ms.min(b.requested_ms)
            && from < during.at_ms
            && during.at_ms < to
            && after.at_ms >= a.pod.succeeded.at_ms.max(b.pod.succeeded.at_ms),
        "pool samples do not bracket the attempts and simultaneous exhaustion"
    );
    let health = &obs.health;
    scope(lock, &health.scope)?;
    ensure!(
        health.from_ms <= before.at_ms
            && health.to_ms >= after.at_ms
            && health.io_errors == 0
            && health.oom_kills == 0
            && health.evictions == 0
            && health.pool_exhaustions == 0,
        "paired pressure had an I/O/OOM/eviction/capacity failure or incomplete diagnostics"
    );
    Ok(())
}

/// Validate normalized observations against the pre-run lock for one limit case.
pub(super) fn check(case: &str, lock: &Lock, observation: Value) -> Result<()> {
    match case {
        "hard_limit" => hard_limit(
            lock,
            &serde_json::from_value(observation).context("hard_limit observations")?,
        ),
        "unaligned" => unaligned(
            lock,
            &serde_json::from_value(observation).context("unaligned observations")?,
        ),
        _ => bail!("unknown limit evidence case: {case}"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::*;

    fn calibration(grant: u64) -> Geometry {
        Geometry {
            length: grant + 32 * FIRST_DELETE_BYTES,
            free_blocks: grant / BLOCK - 512,
            inodes: 2_048,
            journal_blocks: 4_096,
        }
    }

    fn lock(runtime: Runtime) -> Lock {
        Lock {
            schema: 1,
            run_id: "pressure-qa".into(),
            runtime,
            profile: format!("sha256:{}", "1".repeat(64)),
            worker_profile: None,
            fixture_sha256: "2".repeat(64),
            rpm_sha256: None,
            image: format!("registry.example/pressure@sha256:{}", "3".repeat(64)),
            worker_image: None,
            rpm_inspector_profile: None,
            rpm_inspector_image: None,
            versions: BTreeMap::new(),
            node_uid: "b769a344-b0b2-4405-97f5-86b094704897".into(),
            boot_id: "fea260a5-2a67-4cbd-8074-a9232c10be24".into(),
            geometry: [(GIB, calibration(GIB)), (2 * GIB, calibration(2 * GIB))].into(),
        }
    }

    fn scope_json(lock: &Lock) -> Value {
        json!({"node_uid": lock.node_uid, "boot_id": lock.boot_id})
    }

    fn request_json(lock: &Lock, grants: [u64; 3], attempt: u32) -> Value {
        let runtime_class = if lock.runtime == Runtime::Kata {
            "obsr-scratch-kata"
        } else {
            "obsr-scratch-userns"
        };
        json!({
            "namespace": "obsr-scratch-builds", "owner": "qa", "job_name": format!("pressure-{attempt}"),
            "nonce": format!("{attempt:032x}"), "node_uid": lock.node_uid, "runtime_class": runtime_class,
            "profile": lock.profile, "expiry": 2, "grants": grants
        })
    }

    fn volumes_json(lock: &Lock, lease: &Value, grant: u64, attempt: u32) -> [Value; 3] {
        let g = calibration(grant);
        std::array::from_fn(|index| {
            let disk = attempt * 10 + index as u32;
            let host_device = [253, disk];
            let fs_uuid = format!("031f1832-6ad8-4492-a499-{disk:012x}");
            let lv_uuid = format!("lvm-volume-{disk}");
            let bounded_path = format!("/dev/dm-{disk}");
            let mount_id = u64::from(disk) + 100;
            let kata = lock.runtime == Runtime::Kata;
            let ro = kata && index == 1;
            let guest_device = if kata { [254, disk] } else { host_device };
            let gate_mount_id = if kata { mount_id } else { mount_id + (1 << 32) };
            let attachment = if kata {
                let digest = lv_digest(&lv_uuid).expect("hash the test LV UUID");
                let serial = &digest[..20];
                let sandbox = format!("{attempt:064x}");
                let raw = format!("obsr-scratch-{}", DISK_NAMES[index]);
                let backend = format!("{raw}-host");
                json!({
                    "kind": "kata", "sandbox_id": sandbox, "qemu_sandbox_id": sandbox,
                    "raw_node": raw, "raw_file_child": backend, "backend_node": backend,
                    "raw_driver": "raw", "backend_driver": "host_device",
                    "backend_path": bounded_path, "backend_device": host_device,
                    "raw_length": g.length, "backend_length": g.length, "frontends": 1,
                    "backing_depth": 0, "backend_read_only": ro, "lv_uuid_sha256": digest,
                    "gate_serial": serial, "qemu_serial": serial, "guest_serial": serial,
                    "guest_path": MOUNTS[index], "guest_device": guest_device, "guest_fs_uuid": fs_uuid,
                    "gate_guest_length": g.length, "guest_length": g.length,
                    "guest_mounts": 1, "shared_fs_exports": 0
                })
            } else {
                let map = [0, attempt * 65536, 65536];
                json!({
                    "kind": "userns", "mount_namespace": 300 + attempt, "host_mount_namespace": 1,
                    "user_namespace": 200 + attempt, "host_user_namespace": 2,
                    "process_uid_map": map, "process_gid_map": map,
                    "mount_uid_map": map, "mount_gid_map": map, "statmount_id": gate_mount_id,
                    "legacy_mount_id": mount_id, "mount_root": "/", "propagation": "private",
                    "child_mounts": 0
                })
            };
            json!({
                "gate": {
                    "role": ROLES[index], "reservation_id": format!("{:032x}", attempt + 10),
                    "scope": scope_json(lock), "profile": lock.profile, "expiry": 2,
                    "nonce": lease["nonce"], "job_uid": lease["job_uid"], "pod_uid": lease["pod_uid"],
                    "bytes": grant, "block_size": BLOCK, "length": g.length,
                    "free_blocks": g.free_blocks, "inodes": g.inodes, "journal_blocks": g.journal_blocks,
                    "device": host_device, "lv_uuid": lv_uuid, "fs_uuid": fs_uuid,
                    "mount_id": gate_mount_id, "read_only": ro
                },
                "host": {
                    "bounded_path": bounded_path, "device": host_device, "length": g.length,
                    "lv_uuid": lv_uuid, "fs_uuid": fs_uuid, "block_size": BLOCK,
                    "inodes": g.inodes, "journal_blocks": g.journal_blocks, "ext4_mounts": if kata { 0 } else { 1 }
                },
                "statfs": {
                    "path": MOUNTS[index], "fs_type": "ext4", "block_size": BLOCK,
                    "blocks": grant / BLOCK, "available_blocks": g.free_blocks,
                    "total_inodes": g.inodes, "free_inodes": g.inodes - 11, "read_only": ro,
                    "device": guest_device, "mount_id": mount_id
                },
                "attachment": attachment
            })
        })
    }

    fn pressure_json(grant: u64, attempt: u32) -> Value {
        let g = calibration(grant);
        let full = |at_ms: u64, size: u64| {
            json!({
                "at_ms": at_ms, "errno": ENOSPC, "write_size": BLOCK, "size_bytes": size,
                "allocated_bytes": size, "available_blocks": 0, "fsync_exit": 0
            })
        };
        let check = |at_ms: u64, sequence: u64| {
            json!({
                "at_ms": at_ms, "sequence": sequence, "size_bytes": BLOCK, "allocated_bytes": BLOCK,
                "reread_bytes": BLOCK, "fsync_exit": 0, "available_blocks": 0,
                "full_write": {"at_ms": at_ms - 1, "errno": ENOSPC,
                    "write_size": BLOCK, "written_bytes": 0}
            })
        };
        let second = (g.free_blocks - 1) * BLOCK;
        json!({
            "token": format!("{:032x}", attempt + 20), "start_ms": 200,
            "write_flags": "O_DSYNC", "large_write_size": FIRST_DELETE_BYTES, "small_write_size": BLOCK,
            "first_enospc": full(300, g.free_blocks * BLOCK - FIRST_DELETE_BYTES),
            "first_delete": {"at_ms": 310, "available_blocks": FIRST_DELETE_BYTES / BLOCK, "released_bytes": FIRST_DELETE_BYTES},
            "rewrite": {"at_ms": 320, "size_bytes": BLOCK, "allocated_bytes": BLOCK, "reread_bytes": BLOCK, "fsync_exit": 0},
            "second_enospc": full(400, second),
            "neighbor": [check(500, 1), check(600, 2)],
            "second_delete": {"at_ms": 1000, "available_blocks": g.free_blocks, "released_bytes": second + BLOCK},
            "done_ms": 1001
        })
    }

    fn attempt_json(lock: &Lock, grant: u64, serial: u32) -> Value {
        let request = request_json(lock, [grant; 3], serial);
        let reservation = format!("{:032x}", serial + 10);
        let lease = json!({
            "nonce": request["nonce"], "job_uid": format!("job-{serial}"), "pod_uid": format!("pod-{serial}"),
            "revision": format!("{:032x}", serial + 30)
        });
        let status = |at_ms, phase, consumed, roles, revision: &Value| {
            json!({
                "at_ms": at_ms, "http_status": 200, "phase": phase, "job_uid": lease["job_uid"],
                "pod_uid": lease["pod_uid"], "revision": revision, "consumed": consumed, "roles": roles
            })
        };
        let pod = |at_ms, phase, exit_code| {
            json!({
                "at_ms": at_ms, "phase": phase, "exit_code": exit_code, "restart_count": 0
            })
        };
        let csi_reservation_ids = [&reservation; 3];
        json!({
            "request": request, "requested_ms": 100, "reserve_status": 200, "reservation_id": reservation,
            "job": {
                "namespace": request["namespace"], "owner": request["owner"], "name": request["job_name"],
                "uid": lease["job_uid"], "runtime_class": request["runtime_class"], "node_name": "scratch-1",
                "registered_uid": lease["job_uid"], "register_status": 204
            },
            "pod": {
                "namespace": request["namespace"], "uid": lease["pod_uid"], "controller_job_uid": lease["job_uid"],
                "node_name": "scratch-1", "scope": scope_json(lock), "runtime_class": request["runtime_class"],
                "image": lock.image, "csi_reservation_ids": csi_reservation_ids,
                "pending": pod(140, "Pending", None), "running": [pod(260, "Running", None), pod(950, "Running", None)],
                "succeeded": pod(1050, "Succeeded", Some(0))
            },
            "published": status(150, "Published", false, 3, &lease["revision"]),
            "release": {"at_ms": 170, "status": 204, "code": null, "body": lease},
            "consumed": status(250, "ReleasedForRun", true, 3, &lease["revision"]),
            "volumes": volumes_json(lock, &lease, grant, serial),
            "pressure": pressure_json(grant, serial),
            "expired": status(2000, "Erased", true, 0, &Value::Null)
        })
    }

    fn pool_json(lock: &Lock, at_ms: u64) -> Value {
        json!({
            "at_ms": at_ms, "scope": scope_json(lock), "vg_uuid": "disposable-vg",
            "extent_bytes": 4 * FIRST_DELETE_BYTES, "free_extents": 2048, "watermark_bytes": GIB
        })
    }

    fn paired_json(lock: &Lock) -> Value {
        json!({
            "attempts": [attempt_json(lock, GIB, 1), attempt_json(lock, 2 * GIB, 2)],
            "pool": [pool_json(lock, 90), pool_json(lock, 550), pool_json(lock, 1100)],
            "health": {
                "from_ms": 80, "to_ms": 1200, "scope": scope_json(lock), "io_errors": 0,
                "oom_kills": 0, "evictions": 0, "pool_exhaustions": 0
            }
        })
    }

    fn unaligned_json(lock: &Lock) -> Value {
        let inventory = |at_ms| {
            json!({
                "pool": pool_json(lock, at_ms), "active_reservations": [], "scratch_lvs": [], "bounded_devices": []
            })
        };
        json!({
            "request": request_json(lock, [GIB + 1, GIB, GIB], 1), "requested_ms": 100, "replied_ms": 110,
            "status": 422, "body": {"code": "geometry"}, "before": inventory(90), "after": inventory(120),
            "allocation_events": 0
        })
    }

    fn rejected(case: &str, lock: &Lock, obs: Value, context: &str) {
        let error = check(case, lock, obs).expect_err("contradictory evidence must fail");
        assert!(
            format!("{error:#}").contains(context),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn green_paired_userns_and_kata_limits() -> Result<()> {
        for runtime in [Runtime::Userns, Runtime::Kata] {
            let lock = lock(runtime);
            check("hard_limit", &lock, paired_json(&lock))?;
        }
        Ok(())
    }

    #[test]
    fn negative_release_revision_drift() {
        let lock = lock(Runtime::Userns);
        let mut obs = paired_json(&lock);
        obs["attempts"][0]["release"]["body"]["revision"] = json!("c".repeat(32));
        rejected("hard_limit", &lock, obs, "published revision");
    }

    #[test]
    fn negative_kata_extent_rounded_backend() {
        let lock = lock(Runtime::Kata);
        let mut obs = paired_json(&lock);
        obs["attempts"][0]["volumes"][2]["attachment"]["backend_length"] =
            json!(calibration(GIB).length + FIRST_DELETE_BYTES);
        rejected("hard_limit", &lock, obs, "bounded raw block device");
    }

    #[test]
    fn negative_kata_serial_tuple_from_another_lv() {
        let lock = lock(Runtime::Kata);
        let mut obs = paired_json(&lock);
        let other = obs["attempts"][0]["volumes"][1]["attachment"].clone();
        let current = &mut obs["attempts"][0]["volumes"][0]["attachment"];
        for key in [
            "lv_uuid_sha256",
            "gate_serial",
            "qemu_serial",
            "guest_serial",
        ] {
            current[key] = other[key].clone();
        }
        rejected(
            "hard_limit",
            &lock,
            obs,
            "not derived from the actual LV UUID",
        );
    }

    #[test]
    fn running_after_refill_requires_a_later_refused_write() -> Result<()> {
        let lock = lock(Runtime::Userns);
        let mut obs = paired_json(&lock);
        obs["attempts"][0]["pod"]["running"][0]["at_ms"] = json!(450);
        check("hard_limit", &lock, obs.clone())?;
        let neighbors = &mut obs["attempts"][0]["pressure"]["neighbor"];
        neighbors[0]["full_write"] = Value::Null;
        neighbors[1]["full_write"] = Value::Null;
        rejected("hard_limit", &lock, obs, "do not bracket");
        Ok(())
    }

    #[test]
    fn negative_partial_write_is_not_a_refusal() {
        let lock = lock(Runtime::Userns);
        let mut obs = paired_json(&lock);
        obs["attempts"][0]["pressure"]["neighbor"][0]["full_write"]["written_bytes"] = json!(1);
        rejected(
            "hard_limit",
            &lock,
            obs,
            "did not return synchronous ENOSPC",
        );
    }

    #[test]
    fn negative_userns_shared_mount() {
        let lock = lock(Runtime::Userns);
        let mut obs = paired_json(&lock);
        obs["attempts"][0]["volumes"][1]["attachment"]["propagation"] = json!("shared");
        rejected("hard_limit", &lock, obs, "private, idmapped");
    }

    #[test]
    fn negative_sparse_or_unsynced_pressure() {
        let lock = lock(Runtime::Userns);
        let mut sparse = paired_json(&lock);
        sparse["attempts"][1]["pressure"]["second_enospc"]["allocated_bytes"] = json!(GIB);
        rejected("hard_limit", &lock, sparse, "non-sparse allocation");
        let mut unsynced = paired_json(&lock);
        unsynced["attempts"][1]["pressure"]["rewrite"]["fsync_exit"] = json!(5);
        rejected("hard_limit", &lock, unsynced, "delete/fsync/rewrite/refill");
    }

    #[test]
    fn negative_separate_full_holds_are_not_overlap() {
        let lock = lock(Runtime::Userns);
        let mut obs = paired_json(&lock);
        obs["attempts"][1]["pressure"]["second_enospc"]["at_ms"] = json!(650);
        obs["attempts"][1]["pressure"]["neighbor"][0]["at_ms"] = json!(700);
        obs["attempts"][1]["pressure"]["neighbor"][1]["at_ms"] = json!(800);
        obs["attempts"][1]["pressure"]["neighbor"][0]["full_write"]["at_ms"] = json!(699);
        obs["attempts"][1]["pressure"]["neighbor"][1]["full_write"]["at_ms"] = json!(799);
        rejected("hard_limit", &lock, obs, "overlapping D exhaustion");
    }

    #[test]
    fn green_unaligned_without_allocation() -> Result<()> {
        let lock = lock(Runtime::Userns);
        check("unaligned", &lock, unaligned_json(&lock))
    }

    #[test]
    fn negative_unaligned_transient_or_retained_allocation() {
        let lock = lock(Runtime::Kata);
        let mut transient = unaligned_json(&lock);
        transient["allocation_events"] = json!(1);
        rejected("unaligned", &lock, transient, "allocation inventory");
        let mut retained = unaligned_json(&lock);
        retained["after"]["pool"]["free_extents"] = json!(2047);
        rejected("unaligned", &lock, retained, "allocation inventory");
    }
}
