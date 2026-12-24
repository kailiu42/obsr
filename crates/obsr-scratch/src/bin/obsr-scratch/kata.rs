//! Dedicated, root-only shim protocol, backed by the existing worker release ledger.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use obsr_scratch::{
    admission::{self, KATA_RUNTIME},
    kata::{self, Disk, Observation, Process, Request, Session},
    ledger::{self, Attempt, Device, Evidence, Phase},
    protocol::{Bytes, Error, Id, Role},
    volume::VolumeDevice,
};
use serde::Serialize;
use serde_json::Value;
use tokio::time;

use super::{Node, device, uid};

const START_SECONDS: u64 = 35;

#[derive(Serialize)]
pub(super) struct Reply {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    volume: Option<Disk>,
}

pub(super) async fn handle(node: &Arc<Node>, pid: u32, input: &[u8]) -> Reply {
    let result = dispatch(node, pid, input).await;
    match result {
        Ok(volume) => Reply { ok: true, volume },
        Err(error) => {
            eprintln!("scratch Kata request denied: {error}");
            Reply {
                ok: false,
                volume: None,
            }
        }
    }
}

async fn dispatch(node: &Arc<Node>, pid: u32, input: &[u8]) -> Result<Option<Disk>, Error> {
    let request = serde_json::from_slice::<Request>(input).map_err(|_| Error::Invalid)?;
    let shim = Process::identify(pid)?;
    match request {
        Request::Claim {
            pod_uid,
            target,
            role,
            sandbox_id,
            qemu_pid,
        } => {
            let id = bound_id(node, &pod_uid)?;
            let vm = Process::qemu(qemu_pid, shim)?;
            let node = Arc::clone(node);
            blocking(move || claim(&node, id, role.into(), &target, sandbox_id, shim, vm))
                .await
                .map(Some)
        }
        Request::Gate(observation) => {
            let (id, vm) = authenticate(node, &observation, shim)?;
            let result = gate(node, id, vm, observation).await;
            if result.is_err() {
                node.revoke(id)?;
            }
            result.map(|()| None)
        }
        Request::Start(observation) => {
            let (id, vm) = authenticate(node, &observation, shim)?;
            let result = start(node, id, vm, observation).await;
            if result.is_err() {
                node.revoke(id)?;
            }
            result.map(|()| None)
        }
    }
}

async fn blocking<T: Send + 'static>(
    operation: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    tokio::task::spawn_blocking(operation)
        .await
        .map_err(|_| Error::Unavailable)?
}

fn bound_id(node: &Node, pod_uid: &str) -> Result<Id, Error> {
    let db = node.lock()?;
    let now = ledger::now()?;
    let mut candidates = db.attempts()?.iter().filter(|(_, a)| {
        a.request.runtime == KATA_RUNTIME
            && a.pod.as_ref().is_some_and(|(uid, _)| uid == pod_uid)
            && a.eligible(now, &node.boot).is_ok()
    });
    let (&id, _) = candidates.next().ok_or(Error::Conflict)?;
    if candidates.next().is_some() {
        return Err(Error::Conflict);
    }
    Ok(id)
}

fn claim(
    node: &Node,
    id: Id,
    role: Role,
    target: &Path,
    sandbox_id: String,
    shim: Process,
    vm: Process,
) -> Result<Disk, Error> {
    if !kata::valid_sandbox(&sandbox_id) {
        return Err(Error::Invalid);
    }
    let lock = node.state.attempt_io(id)?;
    let _io = lock.lock().map_err(|_| Error::Unavailable)?;
    let (geometry, expected, usable_bytes) = {
        let db = node.lock()?;
        let a = db.get(id)?;
        a.eligible(ledger::now()?, &node.boot)?;
        if a.targets.get(&role).is_none_or(|t| t.path != target) {
            return Err(Error::Conflict);
        }
        (
            a.allocation.geometry(role),
            a.devices.get(&role).ok_or(Error::Conflict)?.clone(),
            a.request.bytes(role),
        )
    };
    let observed = node.volume.verify_kata(id, role, &geometry, target)?;
    let resolved = resolved_disk(observed, &expected, usable_bytes)?;
    let mut db = node.lock()?;
    if db.attempts()?.iter().any(|(&other_id, other)| {
        other_id != id
            && other.phase != Phase::Erased
            && other.boot_id == node.boot
            && other
                .kata
                .as_ref()
                .is_some_and(|s| s.sandbox_id == sandbox_id || s.vm == vm)
    }) {
        return Err(Error::Conflict);
    }
    db.change(id, |a| {
        a.eligible(ledger::now()?, &node.boot)?;
        if !vm.is_alive()? || !shim.is_alive()? {
            return Err(Error::Conflict);
        }
        let session = match &mut a.kata {
            Some(s) if s.sandbox_id == sandbox_id && s.shim == shim && s.vm == vm => s,
            Some(_) => return Err(Error::Conflict),
            None if a.phase == Phase::Bound => a.kata.insert(Session {
                sandbox_id,
                shim,
                vm,
                claims: BTreeSet::new(),
                start_deadline: None,
            }),
            None => return Err(Error::Conflict),
        };
        if a.phase != Phase::Bound && !session.claims.contains(&role) {
            return Err(Error::Conflict);
        }
        session.claims.insert(role);
        Ok(())
    })?;
    Ok(resolved)
}

fn resolved_disk(observed: VolumeDevice, expected: &Device, bytes: u64) -> Result<Disk, Error> {
    let path = observed.kata_device_path();
    let observed = device(observed);
    if observed != *expected {
        return Err(Error::Conflict);
    }
    Ok(Disk {
        device: path,
        serial: kata::serial(&observed.lv_uuid),
        fs_uuid: observed.fs_uuid,
        device_bytes: observed.length,
        usable_bytes: bytes,
    })
}

fn authenticate(
    node: &Node,
    observation: &Observation,
    shim: Process,
) -> Result<(Id, Process), Error> {
    let id = bound_id(node, &observation.pod_uid)?;
    let vm = Process::qemu(observation.qemu_pid, shim)?;
    let db = node.lock()?;
    let a = db.get(id)?;
    let session = a.kata.as_ref().ok_or(Error::Conflict)?;
    if session.shim != shim || session.vm != vm || session.sandbox_id != observation.sandbox_id {
        return Err(Error::Conflict);
    }
    Ok((id, vm))
}

async fn check_pod(node: &Node, id: Id, expected_uid: &str) -> Result<(), Error> {
    let (namespace, name) = {
        let db = node.lock()?;
        let a = db.get(id)?;
        let (pod_uid, name) = a.pod.as_ref().ok_or(Error::Conflict)?;
        if pod_uid != expected_uid {
            return Err(Error::Conflict);
        }
        (a.request.namespace.clone(), name.clone())
    };
    let pod = node
        .kube
        .pod(&namespace, &name)
        .await?
        .ok_or(Error::Conflict)?;
    if uid(&pod) != Some(expected_uid)
        || pod.pointer("/metadata/deletionTimestamp").is_some()
        || matches!(
            pod.pointer("/status/phase").and_then(Value::as_str),
            Some("Failed" | "Succeeded")
        )
    {
        return Err(Error::Conflict);
    }
    let role = Role::D;
    let volume_name = pod
        .pointer("/spec/volumes")
        .and_then(Value::as_array)
        .and_then(|volumes| {
            volumes.iter().find(|volume| {
                volume.pointer("/csi/driver").and_then(Value::as_str) == Some(super::DRIVER)
                    && volume
                        .pointer("/csi/volumeAttributes/role")
                        .and_then(Value::as_str)
                        == Some("D")
            })
        })
        .and_then(|v| v.get("name"))
        .and_then(Value::as_str)
        .ok_or(Error::Conflict)?;
    admission::validate_published(node, &node.admission, &pod, id, role, volume_name)
        .await
        .map(|_| ())
}

async fn gate(
    node: &Arc<Node>,
    id: Id,
    vm: Process,
    observation: Observation,
) -> Result<(), Error> {
    time::timeout(Duration::from_secs(START_SECONDS), async {
        check_pod(node, id, &observation.pod_uid).await?;
        let revision = {
            let node = Arc::clone(node);
            blocking(move || {
                let lock = node.state.attempt_io(id)?;
                let _io = lock.lock().map_err(|_| Error::Unavailable)?;
                let evidence = verify(&node, id, vm, &observation)?;
                node.lock()?.change(id, |a| {
                    let now = ledger::now()?;
                    a.eligible(now, &node.boot)?;
                    if a.phase != Phase::Bound || a.revision.is_some() {
                        return Err(Error::Conflict);
                    }
                    let session = a.kata.as_mut().ok_or(Error::Conflict)?;
                    session.start_deadline =
                        Some(now.checked_add(START_SECONDS).ok_or(Error::Invalid)?);
                    let revision = Id::new_random();
                    a.evidence = evidence;
                    a.revision = Some(revision);
                    a.phase = Phase::Published;
                    Ok(revision)
                })
            })
            .await?
        };
        loop {
            {
                let db = node.lock()?;
                let a = db.get(id)?;
                let now = ledger::now()?;
                a.eligible(now, &node.boot)?;
                if a.revision != Some(revision) || a.consumed {
                    return Err(Error::Conflict);
                }
                if a.phase == Phase::ReleasedForRun {
                    return Ok(());
                }
            }
            time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| Error::Expired)?
}

async fn start(
    node: &Arc<Node>,
    id: Id,
    vm: Process,
    observation: Observation,
) -> Result<(), Error> {
    time::timeout(
        Duration::from_secs(3),
        check_pod(node, id, &observation.pod_uid),
    )
    .await
    .map_err(|_| Error::Expired)??;
    let node = Arc::clone(node);
    blocking(move || {
        let lock = node.state.attempt_io(id)?;
        let _io = lock.lock().map_err(|_| Error::Unavailable)?;
        let evidence = verify(&node, id, vm, &observation)?;
        node.lock()?.change(id, |a| {
            let now = ledger::now()?;
            if a.evidence != evidence {
                return Err(Error::Conflict);
            }
            a.consume(a.revision.ok_or(Error::Conflict)?, now, &node.boot)
        })
    })
    .await
}

fn verify(
    node: &Node,
    id: Id,
    vm: Process,
    observation: &Observation,
) -> Result<Vec<Evidence>, Error> {
    let (job_uid, request, geometry, targets) = {
        let db = node.lock()?;
        let a = db.get(id)?;
        a.eligible(ledger::now()?, &node.boot)?;
        let session = a.kata.as_ref().ok_or(Error::Conflict)?;
        if session.vm != vm || Role::ALL.iter().any(|role| !session.claims.contains(role)) {
            return Err(Error::Conflict);
        }
        (
            a.job_uid.clone().ok_or(Error::Conflict)?,
            a.request.clone(),
            a.allocation.clone(),
            targets(a)?,
        )
    };
    let mut mounts = BTreeMap::new();
    let mut fds = BTreeSet::new();
    let mut mount_ids = BTreeSet::new();
    for mount in &observation.mounts {
        let role = Role::from(mount.role);
        let (target, expected) = targets.get(&role).ok_or(Error::Conflict)?;
        let g = geometry.geometry(role);
        let volume = node.volume.verify_kata(id, role, &g, target)?;
        let resolved = resolved_disk(volume, expected, request.bytes(role))?;
        mount.verify(&resolved, target, role == Role::I)?;
        if mounts.contains_key(&role)
            || !fds.insert((expected.major, expected.minor))
            || !mount_ids.insert(mount.guest_mount_id)
        {
            return Err(Error::Conflict);
        }
        mounts.insert(
            role,
            Evidence {
                reservation_id: id,
                attempt_nonce: request.attempt_nonce,
                job_uid: job_uid.clone(),
                pod_uid: observation.pod_uid.clone(),
                node_uid: node.node_uid.clone(),
                boot_id: node.boot.clone(),
                profile_digest: request.profile_digest.clone(),
                role,
                lv_uuid: expected.lv_uuid.clone(),
                fs_uuid: resolved.fs_uuid,
                length: Bytes(resolved.device_bytes),
                bytes: Bytes(resolved.usable_bytes),
                block_size: Bytes(4096),
                free_blocks: Bytes(expected.free_blocks),
                inodes: Bytes(g.inodes),
                journal_blocks: Bytes(g.journal_blocks),
                mount_mode: "kata_virtio_blk".into(),
                mount_id: Bytes(mount.guest_mount_id),
                major: Bytes(u64::from(expected.major)),
                minor: Bytes(u64::from(expected.minor)),
                read_only: mount.guest_read_only,
                expiry: request.expiry,
                kata: Some(kata::Evidence {
                    sandbox_id: observation.sandbox_id.clone(),
                    serial: resolved.serial,
                    guest_path: mount.guest_path.clone(),
                    guest_device_bytes: Bytes(mount.guest_device_bytes),
                }),
            },
        );
    }
    vm.holds(fds)?;
    Ok(mounts.into_values().collect())
}

fn targets(a: &Attempt) -> Result<BTreeMap<Role, (PathBuf, Device)>, Error> {
    Role::ALL
        .into_iter()
        .map(|role| {
            let target = a.targets.get(&role).ok_or(Error::Conflict)?;
            let device = a.devices.get(&role).ok_or(Error::Conflict)?;
            Ok((role, (target.path.clone(), device.clone())))
        })
        .collect()
}

pub(super) fn session_lost(shim: Process, vm: Process, consumed: bool) -> bool {
    match vm.is_alive() {
        Ok(true) => !matches!(shim.is_alive(), Ok(true)),
        // Kubelet can report successful teardown after the consumed VM exits.
        Ok(false) => !consumed,
        Err(_) => true,
    }
}

pub(super) fn mapping_lost(node: &Node, id: Id) -> Result<bool, Error> {
    let (vm, targets, allocation, request) = {
        let db = node.lock()?;
        let a = db.get(id)?;
        let session = a.kata.as_ref().ok_or(Error::Conflict)?;
        (
            session.vm,
            targets(a)?,
            a.allocation.clone(),
            a.request.clone(),
        )
    };
    if matches!(vm.is_alive(), Ok(false)) {
        // Kubelet can observe clean completion after QEMU has already exited.
        return Ok(false);
    }
    let checked = targets
        .into_iter()
        .try_fold(BTreeSet::new(), |mut disks, (role, (target, expected))| {
            let g = allocation.geometry(role);
            let observed = node.volume.verify_kata(id, role, &g, &target)?;
            resolved_disk(observed, &expected, request.bytes(role))?;
            disks.insert((expected.major, expected.minor));
            Ok(disks)
        })
        .and_then(|disks| vm.holds(disks));
    Ok(checked.is_err() && !matches!(vm.is_alive(), Ok(false)))
}
