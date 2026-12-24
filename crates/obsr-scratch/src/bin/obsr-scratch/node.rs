use std::{
    collections::BTreeMap,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard, TryLockError, Weak},
    time::Duration,
};

use anyhow::{Context, Result};
use axum::{
    Extension, Json, Router,
    extract::{Path as RoutePath, State, rejection::JsonRejection},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use obsr_scratch::{
    admission::{self, Access, KATA_RUNTIME, Reservation, USERNS_RUNTIME},
    csi::{self, CsiBackend, Publish, Unpublish},
    gate::{self, GateCommand, GateReply, GateRequest, MountStage},
    kata,
    ledger::{self, Allocation, Attempt, Device, Evidence, Ledger, Phase, Target},
    protocol::{Bytes, Error, Id, RegisterJob, Release, Reserve, Role, valid_digest},
    volume::{Geometry, VolumeStore},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
    sync::{Semaphore, mpsc},
    time,
};

use super::transport::{self, Kube, KubeConfig, Peer, Tls};

#[path = "kata.rs"]
mod kata_node;

const DRIVER: &str = csi::DRIVER_NAME;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Identity {
    Worker { namespace: String, owner: String },
    Admission,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Config {
    enabled: bool,
    tls: Tls,
    kube: KubeConfig,
    node_name: String,
    #[serde(rename = "nodeUID")]
    node_uid: String,
    runtime: String,
    state_dir: PathBuf,
    volume_root: PathBuf,
    kubelet_root: PathBuf,
    vg_name: String,
    #[serde(rename = "vgUUID")]
    vg_uuid: String,
    mkfs_config: PathBuf,
    watermark_bytes: u64,
    geometry: BTreeMap<u64, Calibrated>,
    admission: admission::Config,
    gate_socket: PathBuf,
    driver_socket: PathBuf,
    registration_socket: PathBuf,
    kubelet_endpoint: PathBuf,
    peers: BTreeMap<String, Identity>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Calibrated {
    length: u64,
    free_blocks: u64,
    inodes: u64,
    journal_blocks: u64,
    advertised_blocks: u64,
}

struct Node {
    state: StateStore,
    volume: VolumeStore,
    vg_uuid: String,
    geometry: BTreeMap<u64, Geometry>,
    admission: admission::Config,
    peers: BTreeMap<String, Identity>,
    kube: Kube,
    node_name: String,
    node_uid: String,
    boot: String,
    watermark: u64,
    runtime: String,
}

struct StateStore {
    ledger: Mutex<Ledger>,
    attempts_io: Mutex<BTreeMap<Id, Weak<Mutex<()>>>>,
    // Keep an inventory snapshot consistent with ledger capacity refunds.
    // No preparation, wipe, or mount verification holds this lock.
    capacity: Mutex<()>,
}

impl StateStore {
    fn new(ledger: Ledger) -> Self {
        Self {
            ledger: Mutex::new(ledger),
            attempts_io: Mutex::default(),
            capacity: Mutex::default(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Ledger>, Error> {
        self.ledger.lock().map_err(|_| Error::Unavailable)
    }

    fn attempt_io(&self, id: Id) -> Result<Arc<Mutex<()>>, Error> {
        let mut locks = self.attempts_io.lock().map_err(|_| Error::Unavailable)?;
        if let Some(lock) = locks.get(&id).and_then(Weak::upgrade) {
            return Ok(lock);
        }
        locks.retain(|_, lock| lock.strong_count() != 0);
        let lock = Arc::new(Mutex::new(()));
        locks.insert(id, Arc::downgrade(&lock));
        Ok(lock)
    }

    fn capacity(&self) -> Result<MutexGuard<'_, ()>, Error> {
        self.capacity.lock().map_err(|_| Error::Unavailable)
    }

    fn mapping_lost(
        &self,
        id: Id,
        inspect: impl FnOnce() -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        let lock = self.attempt_io(id)?;
        // Do not stall the reconciliation loop on CSI I/O, even for the
        // same attempt. Process liveness is checked independently.
        let _io = match lock.try_lock() {
            Ok(guard) => guard,
            Err(TryLockError::WouldBlock) => return Ok(false),
            Err(TryLockError::Poisoned(_)) => return Err(Error::Unavailable),
        };
        inspect()
    }

    fn erase(
        &self,
        id: Id,
        boot: &str,
        mut erase_role: impl FnMut(Role, &Path) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let lock = self.attempt_io(id)?;
        let _io = lock.lock().map_err(|_| Error::Unavailable)?;
        let (targets, fence) = {
            let db = self.lock()?;
            let a = db.get(id)?;
            if a.phase != Phase::Revoking {
                return Ok(());
            }
            (a.targets.clone(), Fence::for_attempt(a, boot))
        };
        if !fence.stopped()? {
            return Err(Error::Conflict);
        }
        for (role, target) in targets {
            erase_role(role, &target.path)?;
        }
        let _capacity = self.capacity()?;
        self.lock()?.change(id, |a| {
            a.phase = Phase::Erased;
            Ok(())
        })
    }

    fn reconcile_attempt(
        &self,
        id: Id,
        boot: &str,
        pod: Option<(String, String)>,
        observed: PodState,
        inspect_kata: impl FnOnce() -> Result<bool, Error>,
    ) -> Result<bool, Error> {
        let (gate, kata) = {
            let db = self.lock()?;
            let a = db.get(id)?;
            if a.pod != pod || a.phase == Phase::Erased {
                return Ok(false);
            }
            let gate = a
                .gate
                .as_ref()
                .filter(|_| a.consumed && a.phase == Phase::ReleasedForRun)
                .cloned();
            let kata = a
                .kata
                .as_ref()
                .filter(|_| {
                    a.boot_id == boot
                        && matches!(
                            a.phase,
                            Phase::Bound | Phase::Published | Phase::ReleasedForRun
                        )
                })
                .map(|s| (s.shim, s.vm, a.consumed, a.revision.is_some()));
            (gate, kata)
        };
        let lost = if let Some((shim, vm, consumed, published)) = kata {
            kata_node::session_lost(shim, vm, consumed)
                || (published && self.mapping_lost(id, inspect_kata)?)
        } else {
            gate.as_ref()
                .is_some_and(|request| match gate::is_alive(request) {
                    Ok(true) => {
                        gate::validate_mounts(request, MountStage::Running).is_err()
                            && !matches!(gate::is_alive(request), Ok(false))
                    }
                    Ok(false) => false,
                    Err(_) => true,
                })
        };
        let fence = {
            let mut db = self.lock()?;
            let a = db.get(id)?;
            if a.pod != pod || a.phase == Phase::Erased {
                return Ok(false);
            }
            let now = ledger::now()?;
            let start_expired = !a.consumed
                && a.kata
                    .as_ref()
                    .is_some_and(|s| s.start_deadline.is_some_and(|deadline| deadline <= now));
            let invalid = a.eligible(now, boot).is_err()
                || matches!(observed, PodState::Failed)
                || (matches!(observed, PodState::Missing) && a.pod.is_some())
                || lost
                || start_expired;
            invalid
                .then(|| mark_revoking(&mut db, id, boot))
                .transpose()?
        };
        let Some(fence) = fence else {
            return Ok(false);
        };
        fence.kill()?;
        Ok(matches!(
            observed,
            PodState::Missing | PodState::Succeeded | PodState::Failed
        ))
    }

    fn publish(
        &self,
        id: Id,
        role: Role,
        target: Target,
        binding: (String, String),
        boot: &str,
        provision: impl FnOnce(Geometry, &Path, Option<&Device>) -> Result<Device, Error>,
    ) -> Result<(), Error> {
        let lock = self.attempt_io(id)?;
        let _io = lock.lock().map_err(|_| Error::Unavailable)?;
        let (geometry, existing) = {
            let mut db = self.lock()?;
            let a = db.get(id)?;
            a.eligible(ledger::now()?, boot)?;
            if a.job_uid.is_none()
                || a.pod.as_ref().is_some_and(|current| *current != binding)
                || a.targets
                    .get(&role)
                    .is_some_and(|current| *current != target)
            {
                return Err(Error::Conflict);
            }
            let geometry = a.allocation.geometry(role);
            let existing = a.devices.get(&role).cloned();
            if existing.is_none() {
                db.change(id, |record| {
                    record.bind(role, binding.clone(), target.clone())
                })?;
            }
            (geometry, existing)
        };
        let observed = provision(geometry, &target.path, existing.as_ref());
        let mut db = self.lock()?;
        let a = db.get(id)?;
        a.eligible(ledger::now()?, boot)?;
        if a.pod.as_ref() != Some(&binding) || a.targets.get(&role) != Some(&target) {
            return Err(Error::Conflict);
        }
        if let Some(existing) = existing {
            if observed.is_ok_and(|observed| observed == existing) {
                return Ok(());
            }
            let fence = mark_revoking(&mut db, id, boot)?;
            drop(db);
            fence.kill()?;
            return Err(Error::Conflict);
        }
        let observed = observed?;
        db.change(id, |a| {
            a.devices.insert(role, observed);
            Ok(())
        })
    }
}

pub(super) async fn run(config: Config) -> Result<()> {
    anyhow::ensure!(
        config.enabled && matches!(config.runtime.as_str(), USERNS_RUNTIME | KATA_RUNTIME),
        "dedicated scratch runtime is not enabled"
    );
    let gate_path = if config.runtime == KATA_RUNTIME {
        kata::SOCKET
    } else {
        "/run/obsr-scratch/gate.sock"
    };
    anyhow::ensure!(
        config.gate_socket == Path::new(gate_path),
        "gate socket must match the pinned runtime"
    );
    let geometry = config
        .geometry
        .into_iter()
        .map(|(bytes, g)| {
            anyhow::ensure!(
                bytes != 0
                    && g.advertised_blocks.checked_mul(4096) == Some(bytes)
                    && g.length > bytes
                    && g.length.is_multiple_of(4096)
                    && g.free_blocks > 0
                    && g.free_blocks <= g.advertised_blocks
                    && g.inodes != 0
                    && g.journal_blocks != 0,
                "invalid calibrated geometry for {bytes}"
            );
            Ok((
                bytes,
                Geometry {
                    length: g.length,
                    free_blocks: g.free_blocks,
                    inodes: g.inodes,
                    journal_blocks: g.journal_blocks,
                    advertised_blocks: g.advertised_blocks,
                },
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    anyhow::ensure!(
        !geometry.is_empty() && config.watermark_bytes != 0,
        "missing geometry or VG watermark"
    );
    let kube = Kube::new(config.kube)?;
    let current_node = kube.node(&config.node_name).await?;
    anyhow::ensure!(
        uid(&current_node) == Some(&config.node_uid),
        "configured Node UID mismatch"
    );
    let volume = VolumeStore::new(
        &config.volume_root,
        &config.kubelet_root,
        &config.vg_name,
        &config.vg_uuid,
        &config.mkfs_config,
    )?;
    let ledger = Ledger::open(&config.state_dir)?;
    anyhow::ensure!(
        ledger
            .attempts()?
            .values()
            .all(|a| a.phase == Phase::Erased || a.request.runtime == config.runtime),
        "scratch runtime does not match existing reservations"
    );
    let inventory = volume.inventory()?;
    for entry in geometry.values() {
        entry.allocated_bytes(inventory.extent_bytes)?;
    }
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    anyhow::ensure!(!boot.is_empty(), "missing boot identity");
    ledger.validate_storage(
        &config.vg_uuid,
        inventory.extent_bytes,
        &geometry,
        &inventory.allocations,
    )?;
    let node = Arc::new(Node {
        state: StateStore::new(ledger),
        volume,
        vg_uuid: config.vg_uuid,
        geometry,
        admission: config.admission,
        peers: config.peers,
        kube,
        node_name: config.node_name,
        node_uid: config.node_uid,
        boot,
        watermark: config.watermark_bytes,
        runtime: config.runtime,
    });
    let csi_config = csi::Config {
        driver_name: DRIVER.into(),
        node_id: node.node_uid.clone(),
        kubelet_root: config.kubelet_root,
        driver_socket: config.driver_socket,
        registration_socket: config.registration_socket,
        kubelet_endpoint: config.kubelet_endpoint,
    };
    let router = Router::new()
        .route("/v1/reservations", post(reserve))
        .route("/v1/reservations/{id}", get(status).delete(revoke))
        .route("/v1/reservations/{id}/job", put(register))
        .route("/v1/reservations/{id}/release", post(release))
        .with_state(Arc::clone(&node));
    let (garbage, pending) = mpsc::channel(1);
    tokio::select! {
        result = transport::serve(config.tls, router) => result,
        result = csi::serve(csi_config, Backend(Arc::clone(&node)), std::future::pending()) =>
            result.map_err(|error| anyhow::anyhow!("{error}")),
        result = serve_runtime(config.gate_socket, Arc::clone(&node)) => result,
        result = reconcile(Arc::clone(&node), garbage) => result,
        result = erase_revoked(node, pending) => result,
    }
}

impl Node {
    fn unpublish(&self, id: Id, role: Role, target: &Path) -> Result<(), Error> {
        if self.runtime == KATA_RUNTIME {
            self.volume.unpublish_kata(id, role, target)
        } else {
            self.volume.unpublish(id, role, target)
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, Ledger>, Error> {
        self.state.lock()
    }

    fn identity(&self, peer: &Peer) -> Result<&Identity, Error> {
        peer.0
            .as_deref()
            .and_then(|uri| self.peers.get(uri))
            .ok_or(Error::Forbidden)
    }

    async fn checked_node(&self) -> Result<Value, Error> {
        let node = self.kube.node(&self.node_name).await?;
        let ready = node
            .pointer("/status/conditions")
            .and_then(Value::as_array)
            .is_some_and(|conditions| {
                conditions
                    .iter()
                    .any(|c| c["type"] == "Ready" && c["status"] == "True")
            });
        if uid(&node) != Some(&self.node_uid)
            || node
                .pointer("/status/nodeInfo/bootID")
                .and_then(Value::as_str)
                != Some(self.boot.as_str())
            || node.pointer("/metadata/deletionTimestamp").is_some()
            || !ready
        {
            return Err(Error::Unavailable);
        }
        Ok(node)
    }

    fn revoke(&self, id: Id) -> Result<(), Error> {
        let fence = {
            let mut db = self.lock()?;
            mark_revoking(&mut db, id, &self.boot)?
        };
        fence.kill()
    }
}

#[derive(Default)]
struct Fence {
    gate: Option<GateRequest>,
    vm: Option<kata::Process>,
}

impl Fence {
    fn for_attempt(a: &Attempt, boot: &str) -> Self {
        if a.boot_id != boot {
            return Self::default();
        }
        Self {
            gate: a.gate.clone(),
            vm: a.kata.as_ref().map(|session| session.vm),
        }
    }

    fn kill(&self) -> Result<(), Error> {
        if let Some(gate) = &self.gate {
            gate::kill(gate).map_err(|_| Error::Unavailable)?;
        }
        if let Some(vm) = self.vm {
            vm.fence()?;
        }
        Ok(())
    }

    fn stopped(&self) -> Result<bool, Error> {
        if let Some(gate) = &self.gate {
            return gate::is_alive(gate)
                .map(|live| !live)
                .map_err(|_| Error::Unavailable);
        }
        self.vm
            .map_or(Ok(true), |vm| vm.is_alive().map(|live| !live))
    }
}

fn mark_revoking(db: &mut Ledger, id: Id, boot: &str) -> Result<Fence, Error> {
    match db.get(id)?.phase {
        Phase::Erased => return Ok(Fence::default()),
        Phase::Revoking => {}
        _ => db.change(id, |record| {
            record.phase = Phase::Revoking;
            Ok(())
        })?,
    }
    Ok(Fence::for_attempt(db.get(id)?, boot))
}

impl Access for Node {
    async fn lookup(&self, id: Id) -> Result<Reservation, Error> {
        let db = self.lock()?;
        let record = db.get(id)?;
        record.eligible(ledger::now()?, &self.boot)?;
        Ok(Reservation {
            request: record.request.clone(),
            job_uid: record.job_uid.clone(),
        })
    }

    async fn get_job(&self, namespace: &str, name: &str) -> Result<Value, Error> {
        self.kube.job(namespace, name).await
    }

    async fn get_node(&self, uid: &str) -> Result<Value, Error> {
        if self.node_uid != uid {
            return Err(Error::Forbidden);
        }
        self.checked_node().await
    }
}

fn uid(value: &Value) -> Option<&str> {
    value.pointer("/metadata/uid").and_then(Value::as_str)
}

fn authorize(identity: &Identity, request: &Reserve) -> Result<(), Error> {
    match identity {
        Identity::Worker { namespace, owner }
            if *namespace == request.namespace && *owner == request.owner =>
        {
            Ok(())
        }
        _ => Err(Error::Forbidden),
    }
}

fn allocation(
    geometry: &BTreeMap<u64, Geometry>,
    request: &Reserve,
    vg_uuid: &str,
    extent: u64,
) -> Result<Allocation, Error> {
    let role = |role| {
        geometry
            .get(&request.bytes(role))
            .copied()
            .ok_or(Error::Geometry)
    };
    Allocation::new(
        vg_uuid,
        extent,
        [role(Role::D)?, role(Role::I)?, role(Role::A)?],
    )
}

struct ApiError(Error);

impl From<Error> for ApiError {
    fn from(error: Error) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = self.0.wire();
        (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            Json(json!({ "code": code })),
        )
            .into_response()
    }
}

fn json_body<T>(body: Result<Json<T>, JsonRejection>) -> Result<T, Error> {
    body.map(|json| json.0).map_err(|_| Error::Invalid)
}

async fn reserve(
    State(node): State<Arc<Node>>,
    Extension(peer): Extension<Peer>,
    body: Result<Json<Reserve>, JsonRejection>,
) -> Result<Json<Value>, ApiError> {
    let request = json_body(body)?;
    authorize(node.identity(&peer)?, &request)?;
    if request.node_uid != node.node_uid
        || request.runtime != node.runtime
        || !valid_digest(&request.profile_digest)
        || request.job_name.is_empty()
        || node
            .admission
            .profiles
            .get(&node.runtime)
            .is_none_or(|p| p.digest != request.profile_digest)
    {
        return Err(Error::Invalid.into());
    }
    node.checked_node().await?;
    let id = tokio::task::spawn_blocking(move || {
        let _capacity = node.state.capacity()?;
        let inventory = node.volume.inventory()?;
        let allocation = allocation(
            &node.geometry,
            &request,
            &node.vg_uuid,
            inventory.extent_bytes,
        )?;
        let mut db = node.lock()?;
        db.validate_storage(
            &node.vg_uuid,
            inventory.extent_bytes,
            &node.geometry,
            &inventory.allocations,
        )?;
        db.reserve(
            request,
            &node.boot,
            ledger::now()?,
            allocation,
            inventory.total_bytes.saturating_sub(node.watermark),
        )
    })
    .await
    .map_err(|_| Error::Unavailable)??;
    Ok(Json(json!({"reservationID": id})))
}

async fn status(
    State(node): State<Arc<Node>>,
    Extension(peer): Extension<Peer>,
    RoutePath(id): RoutePath<String>,
) -> Result<Json<Value>, ApiError> {
    let identity = node.identity(&peer)?;
    let db = node.lock()?;
    let record = db.get(id.parse()?)?;
    match identity {
        Identity::Worker { .. } => authorize(identity, &record.request)?,
        Identity::Admission => {
            record.eligible(ledger::now()?, &node.boot)?;
            return Ok(Json(
                json!({ "request": record.request, "jobUID": record.job_uid }),
            ));
        }
    }
    let active = record.eligible(ledger::now()?, &node.boot).is_ok();
    Ok(Json(json!({
        "status": if active || record.phase == Phase::Erased { record.phase } else { Phase::Revoking },
        "jobUID": record.job_uid,
        "podUID": record.pod.as_ref().map(|pod| &pod.0),
        "evidenceRevision": record.revision.filter(|_| active),
        "consumed": record.consumed,
        "evidence": if active { record.evidence.as_slice() } else { &[] },
    })))
}

async fn register(
    State(node): State<Arc<Node>>,
    Extension(peer): Extension<Peer>,
    RoutePath(id): RoutePath<String>,
    body: Result<Json<RegisterJob>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let identity = node.identity(&peer)?;
    let id = id.parse()?;
    let request = json_body(body)?;
    let reservation = {
        let db = node.lock()?;
        let record = db.get(id)?;
        authorize(identity, &record.request)?;
        record.eligible(ledger::now()?, &node.boot)?;
        Reservation {
            request: record.request.clone(),
            job_uid: record.job_uid.clone(),
        }
    };
    let job = node
        .get_job(
            &reservation.request.namespace,
            &reservation.request.job_name,
        )
        .await?;
    let k8s_node = node.checked_node().await?;
    if uid(&job) != Some(&request.job_uid) {
        return Err(Error::Conflict.into());
    }
    admission::validate_job_object(&node.admission, &job, &reservation, &k8s_node, id)?;
    node.lock()?.change(id, |record| {
        record.eligible(ledger::now()?, &node.boot)?;
        match &record.job_uid {
            Some(existing) if *existing != request.job_uid => Err(Error::Conflict),
            Some(_) => Ok(()),
            None => {
                record.job_uid = Some(request.job_uid);
                Ok(())
            }
        }
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn release(
    State(node): State<Arc<Node>>,
    Extension(peer): Extension<Peer>,
    RoutePath(id): RoutePath<String>,
    body: Result<Json<Release>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let identity = node.identity(&peer)?;
    let release = json_body(body)?;
    node.lock()?.change(id.parse()?, |record| {
        authorize(identity, &record.request)?;
        record.release(&release, ledger::now()?, &node.boot)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

async fn revoke(
    State(node): State<Arc<Node>>,
    Extension(peer): Extension<Peer>,
    RoutePath(id): RoutePath<String>,
) -> Result<StatusCode, ApiError> {
    let identity = node.identity(&peer)?;
    let id = id.parse()?;
    let fence = {
        let mut db = node.lock()?;
        authorize(identity, &db.get(id)?.request)?;
        mark_revoking(&mut db, id, &node.boot)?
    };
    fence.kill()?;
    Ok(StatusCode::NO_CONTENT)
}

struct Backend(Arc<Node>);

#[tonic::async_trait]
impl CsiBackend for Backend {
    async fn publish(&self, request: Publish) -> Result<(), Error> {
        let node = Arc::clone(&self.0);
        if request.read_only {
            return Err(Error::Invalid);
        }
        let pod = node
            .kube
            .pod(&request.pod.namespace, &request.pod.name)
            .await?
            .ok_or(Error::Conflict)?;
        if uid(&pod) != Some(&request.pod.uid)
            || pod.pointer("/metadata/deletionTimestamp").is_some()
            || pod
                .pointer("/spec/serviceAccountName")
                .and_then(Value::as_str)
                != Some(request.pod.service_account.as_str())
        {
            return Err(Error::Conflict);
        }
        let id = request.reservation_id;
        admission::validate_published(
            &*node,
            &node.admission,
            &pod,
            id,
            request.role,
            &request.volume_name,
        )
        .await?;
        tokio::task::spawn_blocking(move || {
            let role = request.role;
            let target = Target {
                volume_id: request.volume_id,
                path: request.target_path,
            };
            let binding = (request.pod.uid, request.pod.name);
            node.state.publish(
                id,
                role,
                target,
                binding,
                &node.boot,
                |geometry, path, existing| {
                    if node.runtime == KATA_RUNTIME {
                        if existing.is_some() {
                            node.volume.verify_kata(id, role, &geometry, path)
                        } else {
                            node.volume.publish_kata(id, role, &geometry, path)
                        }
                    } else if existing.is_some() {
                        node.volume.verify_published(id, role, &geometry, path)
                    } else {
                        node.volume.publish(id, role, &geometry, path)
                    }
                    .map(device)
                },
            )
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }

    async fn unpublish(&self, request: Unpublish) -> Result<(), Error> {
        let node = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || {
            let db = node.lock()?;
            let binding = db
                .attempts()?
                .iter()
                .filter(|(_, record)| record.phase != Phase::Erased)
                .find_map(|(&id, a)| {
                    a.targets
                        .iter()
                        .find(|(_, t)| t.path == request.target_path)
                        .map(|(&role, t)| (id, role, t.volume_id == request.volume_id))
                });
            let Some((id, role, true)) = binding else {
                return if binding.is_none() {
                    Ok(())
                } else {
                    Err(Error::Conflict)
                };
            };
            // Kubelet removes mounts after normal container exit, potentially before posting
            // Succeeded. Preserve historical evidence for result verification in that case.
            // A stopped process cannot use its already consumed start grant again.
            let attempt = db.get(id)?;
            let completed_gate = (attempt.consumed
                && attempt.eligible(ledger::now()?, &node.boot).is_ok())
            .then(|| Fence::for_attempt(attempt, &node.boot));
            drop(db);
            let finished = completed_gate
                .as_ref()
                .is_some_and(|fence| matches!(fence.stopped(), Ok(true)));
            if !finished {
                node.revoke(id)?;
            }
            let lock = node.state.attempt_io(id)?;
            let _io = lock.lock().map_err(|_| Error::Unavailable)?;
            {
                let db = node.lock()?;
                let attempt = db.get(id)?;
                if attempt.phase == Phase::Erased {
                    return Ok(());
                }
                if node.runtime == KATA_RUNTIME
                    && !Fence::for_attempt(attempt, &node.boot).stopped()?
                {
                    return Err(Error::Conflict);
                }
            }
            node.unpublish(id, role, &request.target_path)
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }
}

fn device(source: obsr_scratch::volume::VolumeDevice) -> Device {
    Device {
        lv_uuid: source.lv_uuid,
        fs_uuid: source.fs_uuid,
        length: source.length,
        major: source.major,
        minor: source.minor,
        free_blocks: source.free_blocks,
    }
}

async fn serve_runtime(socket: PathBuf, node: Arc<Node>) -> Result<()> {
    let parent = socket
        .parent()
        .context("gate socket parent")?
        .symlink_metadata()?;
    anyhow::ensure!(
        parent.is_dir() && parent.uid() == 0 && parent.mode() & 0o777 == 0o700,
        "gate socket requires a root-only 0700 parent"
    );
    match socket.symlink_metadata() {
        Ok(meta) if meta.uid() == 0 && meta.file_type().is_socket() => {
            std::fs::remove_file(&socket)?
        }
        Ok(_) => anyhow::bail!("invalid gate socket"),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let listener = UnixListener::bind(&socket)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))?;
    let slots = Arc::new(Semaphore::new(128));
    loop {
        let (io, _) = listener.accept().await?;
        let peer = io.peer_cred()?;
        if peer.uid() != 0 {
            continue;
        }
        let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let node = Arc::clone(&node);
        tokio::spawn(async move {
            let _slot = slot;
            let (reader, mut writer) = io.into_split();
            let mut request = Vec::new();
            let mut reader = BufReader::new(reader).take(16 * 1024);
            let read = time::timeout(
                Duration::from_secs(2),
                reader.read_until(b'\n', &mut request),
            )
            .await;
            if !matches!(read, Ok(Ok(_))) || request.last() != Some(&b'\n') {
                return;
            }
            if node.runtime == KATA_RUNTIME {
                if let Some(pid) = peer.pid().and_then(|p| u32::try_from(p).ok()) {
                    let reply = kata_node::handle(&node, pid, &request).await;
                    if let Ok(mut body) = serde_json::to_vec(&reply) {
                        body.push(b'\n');
                        let _ =
                            time::timeout(Duration::from_secs(1), writer.write_all(&body)).await;
                    }
                }
                return;
            }
            let Ok(command) = serde_json::from_slice::<GateCommand>(&request) else {
                return;
            };
            let result = match command.stage {
                MountStage::Creating => run_gate(&node, command.request).await,
                MountStage::Running => consume_gate(&node, &command.request).await,
            };
            let allowed = result.is_ok();
            if let Ok(mut reply) = serde_json::to_vec(&GateReply { allowed }) {
                reply.push(b'\n');
                let _ = time::timeout(Duration::from_secs(1), writer.write_all(&reply)).await;
            }
        });
    }
}

async fn run_gate(node: &Arc<Node>, request: GateRequest) -> Result<(), Error> {
    let pod = node
        .kube
        .pod(&request.namespace, &request.pod_name)
        .await?
        .ok_or(Error::Conflict)?;
    if uid(&pod) != Some(&request.pod_uid) || pod.pointer("/metadata/deletionTimestamp").is_some() {
        return Err(Error::Conflict);
    }
    if !matches!(request.container_name.as_str(), "build" | "preflight")
        || !["/spec/containers", "/spec/initContainers"]
            .into_iter()
            .filter_map(|path| pod.pointer(path).and_then(Value::as_array))
            .flatten()
            .any(|container| {
                container.get("name").and_then(Value::as_str)
                    == Some(request.container_name.as_str())
            })
    {
        return Err(Error::Conflict);
    }
    let volume = scratch_volume(&pod)?;
    let id = volume
        .pointer("/csi/volumeAttributes/reservationID")
        .and_then(Value::as_str)
        .ok_or(Error::Conflict)?
        .parse()?;
    let role = volume
        .pointer("/csi/volumeAttributes/role")
        .and_then(Value::as_str)
        .ok_or(Error::Conflict)?
        .parse()?;
    let name = volume
        .get("name")
        .and_then(Value::as_str)
        .ok_or(Error::Conflict)?;
    admission::validate_published(&**node, &node.admission, &pod, id, role, name).await?;
    gate::validate_mounts(&request, MountStage::Creating).map_err(|_| Error::Conflict)?;
    let revision = node.lock()?.change(id, |a| {
        a.eligible(ledger::now()?, &node.boot)?;
        if a.phase != Phase::Bound
            || a.gate.is_some()
            || request.boot_id != node.boot
            || !a
                .pod
                .as_ref()
                .is_some_and(|(uid, name)| *uid == request.pod_uid && *name == request.pod_name)
        {
            return Err(Error::Conflict);
        }
        let job_uid = a.job_uid.as_ref().ok_or(Error::Conflict)?;
        let evidence = request
            .mounts
            .iter()
            .zip(Role::ALL)
            .map(|(mount, role)| {
                let device = a.devices.get(&role).ok_or(Error::Conflict)?;
                let bytes = a.request.bytes(role);
                let g = a.allocation.geometry(role);
                if mount.role != role
                    || mount.major != device.major
                    || mount.minor != device.minor
                    || mount.block_size != 4096
                    || mount.blocks.checked_mul(4096) != Some(bytes)
                    || mount.readonly != (role == Role::I && request.container_name != "preflight")
                {
                    return Err(Error::Conflict);
                }
                Ok(Evidence {
                    reservation_id: id,
                    attempt_nonce: a.request.attempt_nonce,
                    job_uid: job_uid.clone(),
                    pod_uid: request.pod_uid.clone(),
                    node_uid: node.node_uid.clone(),
                    boot_id: node.boot.clone(),
                    profile_digest: a.request.profile_digest.clone(),
                    role,
                    lv_uuid: device.lv_uuid.clone(),
                    fs_uuid: device.fs_uuid.clone(),
                    length: Bytes(device.length),
                    bytes: Bytes(bytes),
                    block_size: Bytes(4096),
                    free_blocks: Bytes(device.free_blocks),
                    inodes: Bytes(g.inodes),
                    journal_blocks: Bytes(g.journal_blocks),
                    mount_mode: "userns-idmapped-ext4".into(),
                    mount_id: Bytes(mount.mount_id),
                    major: Bytes(u64::from(mount.major)),
                    minor: Bytes(u64::from(mount.minor)),
                    read_only: mount.readonly,
                    expiry: a.request.expiry,
                    kata: None,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let revision = Id::new_random();
        a.evidence = evidence;
        a.revision = Some(revision);
        a.gate = Some(request);
        a.phase = Phase::Published;
        Ok(revision)
    })?;
    let deadline = time::Instant::now() + Duration::from_secs(35);
    loop {
        let ready = {
            let db = node.lock()?;
            let a = db.get(id)?;
            a.eligible(ledger::now()?, &node.boot)?;
            if a.phase == Phase::ReleasedForRun && a.revision == Some(revision) && !a.consumed {
                Some(a.gate.clone().ok_or(Error::Conflict)?)
            } else {
                None
            }
        };
        if time::Instant::now() >= deadline {
            node.revoke(id)?;
            return Err(Error::Expired);
        }
        if let Some(request) = ready {
            if gate::validate_mounts(&request, MountStage::Creating).is_err() {
                node.revoke(id)?;
                return Err(Error::Conflict);
            }
            let db = node.lock()?;
            let a = db.get(id)?;
            a.eligible(ledger::now()?, &node.boot)?;
            return Ok(());
        }
        time::sleep(Duration::from_millis(100)).await;
    }
}

fn scratch_volume(pod: &Value) -> Result<&Value, Error> {
    pod.pointer("/spec/volumes")
        .and_then(Value::as_array)
        .and_then(|volumes| {
            volumes
                .iter()
                .find(|v| v.pointer("/csi/driver").and_then(Value::as_str) == Some(DRIVER))
        })
        .ok_or(Error::Conflict)
}

async fn consume_gate(node: &Node, request: &GateRequest) -> Result<(), Error> {
    let pod = node
        .kube
        .pod(&request.namespace, &request.pod_name)
        .await?
        .ok_or(Error::Conflict)?;
    if uid(&pod) != Some(&request.pod_uid) || pod.pointer("/metadata/deletionTimestamp").is_some() {
        return Err(Error::Conflict);
    }
    node.checked_node().await?;
    let id = scratch_volume(&pod)?
        .pointer("/csi/volumeAttributes/reservationID")
        .and_then(Value::as_str)
        .ok_or(Error::Conflict)?
        .parse()?;
    gate::validate_mounts(request, MountStage::Running).map_err(|_| Error::Conflict)?;
    let mut db = node.lock()?;
    let record = db.get(id)?;
    if record.gate.as_ref() != Some(request) {
        return Err(Error::Conflict);
    }
    let revision = record.revision.ok_or(Error::Conflict)?;
    db.change(id, |record| {
        record.consume(revision, ledger::now()?, &node.boot)
    })
}

async fn reconcile(node: Arc<Node>, garbage: mpsc::Sender<Vec<Id>>) -> Result<()> {
    let mut tick = time::interval(Duration::from_secs(2));
    loop {
        tick.tick().await;
        let ids: Vec<_> = {
            let db = node.lock()?;
            db.attempts()?
                .iter()
                .filter_map(|(&id, a)| (a.phase != Phase::Erased).then_some(id))
                .collect()
        };
        let mut reclaim = Vec::new();
        for id in ids {
            let node = Arc::clone(&node);
            let (namespace, pod) = {
                let db = node.lock()?;
                let a = db.get(id)?;
                (a.request.namespace.clone(), a.pod.clone())
            };
            let observed = match &pod {
                Some((pod_uid, name)) => match node.kube.pod(&namespace, name).await {
                    Ok(pod) if pod.as_ref().and_then(uid) == Some(pod_uid) => {
                        match pod
                            .as_ref()
                            .and_then(|p| p.pointer("/status/phase"))
                            .and_then(Value::as_str)
                        {
                            Some("Succeeded") => PodState::Succeeded,
                            Some("Failed") => PodState::Failed,
                            _ => PodState::Present,
                        }
                    }
                    Ok(_) => PodState::Missing,
                    Err(_) => PodState::Unknown,
                },
                None => PodState::Missing,
            };
            let result = tokio::task::spawn_blocking(move || {
                node.state
                    .reconcile_attempt(id, &node.boot, pod, observed, || {
                        kata_node::mapping_lost(&node, id)
                    })
            })
            .await?;
            match result {
                Ok(true) => reclaim.push(id),
                Ok(false) => {}
                Err(error) => eprintln!("scratch reconciliation deferred for {id}: {error}"),
            }
        }
        if !reclaim.is_empty() {
            // A busy eraser already has work; the next inventory pass will retry.
            let _ = garbage.try_send(reclaim);
        }
    }
}

async fn erase_revoked(node: Arc<Node>, mut pending: mpsc::Receiver<Vec<Id>>) -> Result<()> {
    while let Some(ids) = pending.recv().await {
        let node = Arc::clone(&node);
        tokio::task::spawn_blocking(move || {
            for id in ids {
                if let Err(error) = erase_one(&node, id) {
                    eprintln!("scratch erasure deferred for {id}: {error}");
                }
            }
        })
        .await?;
    }
    Ok(())
}

fn erase_one(node: &Node, id: Id) -> Result<(), Error> {
    node.state.erase(id, &node.boot, |role, target| {
        node.unpublish(id, role, target)?;
        node.volume.erase(id, role)
    })
}

enum PodState {
    Present,
    Succeeded,
    Failed,
    Missing,
    Unknown,
}

#[cfg(test)]
mod tests {
    use super::{Geometry, Identity, PodState, StateStore, allocation, authorize, mark_revoking};
    use obsr_scratch::{
        admission::KATA_RUNTIME,
        kata::{Process, Session},
        ledger::{Device, Ledger, Phase, Target, now},
        protocol::{Error, Release, Reserve, Role},
    };
    use std::{
        collections::{BTreeMap, BTreeSet},
        os::unix::fs::PermissionsExt as _,
        process::{Child, Command},
        sync::mpsc,
        thread,
        time::Duration,
    };

    const FIRST: &str = include_str!("../../../tests/vectors/v1/reserve-1g.json");
    const SECOND: &str = include_str!("../../../tests/vectors/v1/reserve-2g.json");
    const UNALIGNED: &str = include_str!("../../../tests/vectors/v1/reserve-unaligned.json");
    const RELEASE: &str = include_str!("../../../tests/vectors/v1/release.json");
    const VG_UUID: &str = "abcdef-abcd-abcd-abcd-abcd-abcd-abcdef";

    const GIB: u64 = 1 << 30;
    const EXTENT: u64 = 4 << 20;

    fn geometry() -> BTreeMap<u64, Geometry> {
        [GIB, 2 * GIB]
            .into_iter()
            .map(|bytes| {
                (
                    bytes,
                    Geometry {
                        length: bytes + 5 * EXTENT + 4096,
                        advertised_blocks: bytes / 4096,
                        free_blocks: bytes / 4096 - 10,
                        inodes: 8192,
                        journal_blocks: 1024,
                    },
                )
            })
            .collect()
    }

    struct Sleeper(Child);

    impl Sleeper {
        fn spawn() -> anyhow::Result<Self> {
            Ok(Self(Command::new("sleep").arg("60").spawn()?))
        }
    }

    impl Drop for Sleeper {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn restarted_node_fences_bound_vm_with_only_input_claimed() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
        let mut shim = Sleeper::spawn()?;
        let mut vm = Sleeper::spawn()?;
        let mut db = Ledger::open(root.path())?;
        let mut request: Reserve = serde_json::from_str(FIRST)?;
        request.runtime = KATA_RUNTIME.into();
        let geometry = geometry();
        let layout = allocation(&geometry, &request, VG_UUID, EXTENT)?;
        let other: Reserve = serde_json::from_str(SECOND)?;
        let other_layout = allocation(&geometry, &other, VG_UUID, EXTENT)?;
        let capacity = other_layout.charge()?;
        let id = db.reserve(request, "boot", now()?, layout, capacity)?;
        let pod = ("pod-uid".into(), "pod-name".into());
        let target = Target {
            volume_id: "input-handle".into(),
            path: "/kubelet/pod/input".into(),
        };
        let vm_identity = Process::identify(vm.0.id())?;
        let shim_identity = Process::identify(shim.0.id())?;
        db.change(id, |a| {
            a.job_uid = Some("job-uid".into());
            a.bind(Role::I, pod.clone(), target.clone())?;
            a.kata = Some(Session {
                sandbox_id: "a".repeat(64),
                shim: shim_identity,
                vm: vm_identity,
                claims: BTreeSet::from([Role::I]),
                start_deadline: None,
            });
            Ok(())
        })?;
        drop(db);
        shim.0.kill()?;
        shim.0.wait()?;

        let state = StateStore::new(Ledger::open(root.path())?);
        assert!(vm_identity.is_alive()?);
        assert_eq!(state.lock()?.get(id)?.phase, Phase::Bound);
        assert!(!state.reconcile_attempt(
            id,
            "boot",
            Some(pod.clone()),
            PodState::Present,
            || { panic!("a single-disk claim must not require three-disk evidence") }
        )?);
        assert_eq!(state.lock()?.get(id)?.phase, Phase::Revoking);
        assert!(!vm.0.wait()?.success());
        assert!(!vm_identity.is_alive()?);
        assert_eq!(
            state.lock()?.reserve(
                other.clone(),
                "boot",
                now()?,
                other_layout.clone(),
                capacity
            ),
            Err(Error::Capacity)
        );
        assert!(
            state.reconcile_attempt(id, "boot", Some(pod), PodState::Missing, || {
                panic!("a revoking attempt must not verify publication")
            })?
        );
        assert_eq!(
            state.erase(id, "boot", |_, _| Err(Error::Conflict)),
            Err(Error::Conflict)
        );
        assert_eq!(state.lock()?.get(id)?.phase, Phase::Revoking);
        state.erase(id, "boot", |role, path| {
            assert_eq!((role, path), (Role::I, target.path.as_path()));
            Ok(())
        })?;
        assert_ne!(
            state
                .lock()?
                .reserve(other, "boot", now()?, other_layout, capacity)?,
            id
        );
        Ok(())
    }

    #[test]
    fn a_blocked_erase_does_not_delay_another_kata_gate_or_mapping_check() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
        let state = StateStore::new(Ledger::open(root.path())?);
        let release: Release = serde_json::from_str(RELEASE)?;
        let identity = Process::identify(std::process::id())?;
        let geometry = geometry();
        let pod = (release.pod_uid.clone(), "ready-pod".into());
        let (ready, erasing) = {
            let mut db = state.lock()?;
            let mut reserve = |wire| -> anyhow::Result<_> {
                let mut request: Reserve = serde_json::from_str(wire)?;
                request.runtime = KATA_RUNTIME.into();
                let layout = allocation(&geometry, &request, VG_UUID, EXTENT)?;
                Ok(db.reserve(request, "boot", now()?, layout, 10 * GIB)?)
            };
            let ready = reserve(FIRST)?;
            let erasing = reserve(SECOND)?;
            db.change(ready, |a| {
                a.job_uid = Some(release.job_uid.clone());
                a.pod = Some(pod.clone());
                a.revision = Some(release.evidence_revision);
                a.phase = Phase::Published;
                a.kata = Some(Session {
                    sandbox_id: "b".repeat(64),
                    shim: identity,
                    vm: identity,
                    claims: BTreeSet::from(Role::ALL),
                    start_deadline: Some(now()? + 30),
                });
                Ok(())
            })?;
            db.change(erasing, |a| {
                a.job_uid = Some("other-job".into());
                a.bind(
                    Role::D,
                    ("other-pod".into(), "erasing-pod".into()),
                    Target {
                        volume_id: "disk".into(),
                        path: "/kubelet/erasing/work".into(),
                    },
                )?;
                a.phase = Phase::Revoking;
                Ok(())
            })?;
            (ready, erasing)
        };
        thread::scope(|scope| -> anyhow::Result<()> {
            let (entered, entered_rx) = mpsc::channel();
            let (resume, resume_rx) = mpsc::channel();
            let (finished, finished_rx) = mpsc::channel();
            let state = &state;
            let wipe = scope.spawn(move || {
                state.erase(erasing, "boot", |_, _| {
                    entered.send(()).map_err(|_| Error::Unavailable)?;
                    resume_rx.recv().map_err(|_| Error::Unavailable)
                })
            });
            entered_rx.recv_timeout(Duration::from_secs(2))?;
            let gate = scope.spawn(move || {
                let result = (|| -> Result<(), Error> {
                    state
                        .lock()?
                        .change(ready, |a| a.release(&release, now()?, "boot"))?;
                    {
                        let lock = state.attempt_io(ready)?;
                        let _io = lock.lock().map_err(|_| Error::Unavailable)?;
                        state.lock()?.change(ready, |a| {
                            a.consume(release.evidence_revision, now()?, "boot")
                        })?;
                    }
                    let mut checked = false;
                    assert!(!state.reconcile_attempt(
                        ready,
                        "boot",
                        Some(pod),
                        PodState::Present,
                        || {
                            checked = true;
                            Ok(false)
                        }
                    )?);
                    assert!(checked, "another attempt's wipe hid a running mapping");
                    assert_eq!(state.lock()?.get(erasing)?.phase, Phase::Revoking);
                    Ok(())
                })();
                let _ = finished.send(result);
            });
            let result = finished_rx.recv_timeout(Duration::from_secs(2));
            resume.send(())?;
            wipe.join()
                .map_err(|_| anyhow::anyhow!("wipe worker panicked"))??;
            gate.join()
                .map_err(|_| anyhow::anyhow!("gate worker panicked"))?;
            result??;
            assert!(state.lock()?.get(ready)?.consumed);
            assert_eq!(state.lock()?.get(erasing)?.phase, Phase::Erased);
            Ok(())
        })
    }

    #[test]
    fn charge_uses_only_calibrated_grants_and_includes_each_extent_tail() -> anyhow::Result<()> {
        let geometry = geometry();
        assert_eq!(
            allocation(&geometry, &serde_json::from_str(FIRST)?, VG_UUID, EXTENT)?.charge(),
            Ok(3 * GIB + 18 * EXTENT)
        );
        assert_eq!(
            allocation(&geometry, &serde_json::from_str(SECOND)?, VG_UUID, EXTENT)?.charge(),
            Ok(4 * GIB + 18 * EXTENT)
        );
        assert_eq!(
            allocation(
                &geometry,
                &serde_json::from_str(UNALIGNED)?,
                VG_UUID,
                EXTENT
            ),
            Err(Error::Geometry)
        );
        Ok(())
    }

    #[test]
    fn suspended_publish_does_not_delay_authorization_and_cannot_resurrect() -> anyhow::Result<()> {
        let root = tempfile::tempdir()?;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
        let state = StateStore::new(Ledger::open(root.path())?);
        let ready: Reserve = serde_json::from_str(FIRST)?;
        let publishing: Reserve = serde_json::from_str(SECOND)?;
        let release: Release = serde_json::from_str(RELEASE)?;
        let geometry = geometry();
        let time = now()?;
        let (ready, publishing) = {
            let mut db = state.lock()?;
            let mut reserve = |request: Reserve| {
                let allocation = allocation(&geometry, &request, VG_UUID, EXTENT)?;
                db.reserve(request, "boot", time, allocation, 10 * GIB)
            };
            let ready = reserve(ready)?;
            let publishing = reserve(publishing)?;
            db.change(ready, |a| {
                a.job_uid = Some(release.job_uid.clone());
                a.pod = Some((release.pod_uid.clone(), "ready-pod".into()));
                a.revision = Some(release.evidence_revision);
                a.phase = Phase::Published;
                Ok(())
            })?;
            db.change(publishing, |a| {
                a.job_uid = Some("other-job".into());
                Ok(())
            })?;
            (ready, publishing)
        };
        let target = Target {
            volume_id: "handle".into(),
            path: "/kubelet/other-pod/work".into(),
        };
        thread::scope(|scope| -> anyhow::Result<()> {
            let (entered, entered_rx) = mpsc::channel();
            let (resume, resume_rx) = mpsc::channel();
            let (finished, finished_rx) = mpsc::channel();
            let state = &state;
            let target = &target;
            let volume_work = scope.spawn(move || {
                state.publish(
                    publishing,
                    Role::D,
                    target.clone(),
                    ("other-pod-uid".into(), "other-pod".into()),
                    "boot",
                    |g, _, _| {
                        entered.send(()).map_err(|_| Error::Unavailable)?;
                        resume_rx.recv().map_err(|_| Error::Unavailable)?;
                        Ok(Device {
                            lv_uuid: "lv".into(),
                            fs_uuid: "fs".into(),
                            major: 251,
                            minor: 1,
                            length: g.length,
                            free_blocks: g.free_blocks,
                        })
                    },
                )
            });
            entered_rx.recv_timeout(Duration::from_secs(5))?;
            let authorization = scope.spawn(move || {
                let result = || -> Result<(), Error> {
                    let mut db = state.lock()?;
                    if db.get(publishing)?.targets.get(&Role::D) != Some(target) {
                        return Err(Error::Conflict);
                    }
                    mark_revoking(&mut db, publishing, "boot")?;
                    db.change(ready, |a| a.release(&release, now()?, "boot"))?;
                    db.change(ready, |a| {
                        a.consume(release.evidence_revision, now()?, "boot")
                    })?;
                    Ok(())
                }();
                finished.send(result)
            });
            let result = finished_rx.recv_timeout(Duration::from_secs(5));
            resume.send(())?;
            let operation = volume_work
                .join()
                .map_err(|_| anyhow::anyhow!("storage worker panicked"))?;
            authorization
                .join()
                .map_err(|_| anyhow::anyhow!("authorization worker panicked"))??;
            result??;
            assert_eq!(operation, Err(Error::Conflict));
            let db = state.lock()?;
            assert_eq!(db.get(publishing)?.phase, Phase::Revoking);
            assert!(!db.get(publishing)?.devices.contains_key(&Role::D));
            assert!(db.get(ready)?.consumed);
            Ok(())
        })
    }

    #[test]
    fn worker_authority_requires_matching_namespace_and_owner() -> anyhow::Result<()> {
        let request: Reserve = serde_json::from_str(FIRST)?;
        let worker = |namespace: &str, owner: &str| Identity::Worker {
            namespace: namespace.into(),
            owner: owner.into(),
        };
        assert_eq!(authorize(&worker("builds", "worker-a"), &request), Ok(()));
        assert_eq!(
            authorize(&worker("builds", "worker-b"), &request),
            Err(Error::Forbidden)
        );
        assert_eq!(
            authorize(&worker("other", "worker-a"), &request),
            Err(Error::Forbidden)
        );
        assert_eq!(
            authorize(&Identity::Admission, &request),
            Err(Error::Forbidden)
        );
        Ok(())
    }
}
