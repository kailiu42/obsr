use std::{
    collections::BTreeMap,
    os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, MutexGuard},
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
    admission::{self, Access, Reservation},
    csi::{self, CsiBackend, Publish, Unpublish},
    gate::{self, GateCommand, GateReply, GateRequest, MountStage},
    ledger::{self, Device, Evidence, Ledger, Phase, Target},
    protocol::{Bytes, Error, Id, RegisterJob, Release, Reserve, Role, valid_digest},
    volume::{Geometry, VolumeStore},
};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixListener,
    sync::Semaphore,
    time,
};

use super::transport::{self, Kube, KubeConfig, Peer, Tls};

const DRIVER: &str = csi::DRIVER_NAME;
const RUNTIME: &str = "obsr-scratch-userns";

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
    ledger: Mutex<Ledger>,
    volume: VolumeStore,
    geometry: BTreeMap<u64, Geometry>,
    admission: admission::Config,
    peers: BTreeMap<String, Identity>,
    kube: Kube,
    node_name: String,
    node_uid: String,
    boot: String,
    watermark: u64,
}

pub(super) async fn run(config: Config) -> Result<()> {
    anyhow::ensure!(
        config.enabled && config.runtime == RUNTIME,
        "userns scratch is not enabled"
    );
    anyhow::ensure!(
        config.gate_socket == Path::new("/run/obsr-scratch/gate.sock"),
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
    let extent = volume.extent_bytes()?;
    for entry in geometry.values() {
        entry.allocated_bytes(extent)?;
    }
    let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned();
    anyhow::ensure!(!boot.is_empty(), "missing boot identity");
    let node = Arc::new(Node {
        ledger: Mutex::new(Ledger::open(&config.state_dir)?),
        volume,
        geometry,
        admission: config.admission,
        peers: config.peers,
        kube,
        node_name: config.node_name,
        node_uid: config.node_uid,
        boot,
        watermark: config.watermark_bytes,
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
    tokio::select! {
        result = transport::serve(config.tls, router) => result,
        result = csi::serve(csi_config, Backend(Arc::clone(&node)), std::future::pending()) =>
            result.map_err(|error| anyhow::anyhow!("{error}")),
        result = serve_gate(config.gate_socket, Arc::clone(&node)) => result,
        result = reconcile(node) => result,
    }
}

impl Node {
    fn lock(&self) -> Result<MutexGuard<'_, Ledger>, Error> {
        self.ledger.lock().map_err(|_| Error::Unavailable)
    }

    fn identity(&self, peer: &Peer) -> Result<&Identity, Error> {
        peer.0
            .as_deref()
            .and_then(|uri| self.peers.get(uri))
            .ok_or(Error::Forbidden)
    }

    fn geometry(&self, bytes: u64) -> Result<&Geometry, Error> {
        self.geometry.get(&bytes).ok_or(Error::Geometry)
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

    fn revoke(&self, db: &mut Ledger, id: Id) -> Result<(), Error> {
        if !matches!(db.get(id)?.phase, Phase::Revoking | Phase::Erased) {
            db.change(id, |record| {
                record.phase = Phase::Revoking;
                Ok(())
            })?;
        }
        if let Some(gate) = &db.get(id)?.gate
            && gate.boot_id == self.boot
        {
            gate::kill(gate).map_err(|_| Error::Unavailable)?;
        }
        Ok(())
    }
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

fn charge(
    geometry: &BTreeMap<u64, Geometry>,
    request: &Reserve,
    extent: u64,
) -> Result<u64, Error> {
    Role::ALL.into_iter().try_fold(0_u64, |sum, role| {
        let entry = geometry.get(&request.bytes(role)).ok_or(Error::Geometry)?;
        sum.checked_add(entry.allocated_bytes(extent)?)
            .ok_or(Error::Geometry)
    })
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
        || request.runtime != RUNTIME
        || !valid_digest(&request.profile_digest)
        || request.job_name.is_empty()
        || node
            .admission
            .profiles
            .get(RUNTIME)
            .is_none_or(|p| p.digest != request.profile_digest)
    {
        return Err(Error::Invalid.into());
    }
    node.checked_node().await?;
    let id = tokio::task::spawn_blocking(move || {
        let mut db = node.lock()?;
        let extent = node.volume.extent_bytes()?;
        let charge = charge(&node.geometry, &request, extent)?;
        let total = node.volume.total_bytes()?;
        // The difference between reserved and realized bytes has not yet been deducted by LVM.
        let mut realized = 0_u64;
        for (id, role, bytes) in node.volume.owned_allocations()? {
            let record = db.get(id).map_err(|_| Error::Unavailable)?;
            if record.phase == Phase::Erased || !record.targets.contains_key(&role) {
                return Err(Error::Unavailable);
            }
            realized = realized.checked_add(bytes).ok_or(Error::Unavailable)?;
        }
        let free = node.volume.physical_free()?;
        if free.checked_add(realized) != Some(total) {
            return Err(Error::Unavailable);
        }
        db.reserve(
            request,
            &node.boot,
            ledger::now()?,
            charge,
            total.saturating_sub(node.watermark),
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
    let mut db = node.lock()?;
    authorize(identity, &db.get(id)?.request)?;
    node.revoke(&mut db, id)?;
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
            let mut db = node.lock()?;
            let role = request.role;
            let target = Target {
                volume_id: request.volume_id,
                path: request.target_path,
            };
            let binding = (request.pod.uid, request.pod.name);
            let a = db.get(id)?;
            a.eligible(ledger::now()?, &node.boot)?;
            if a.job_uid.is_none()
                || a.pod.as_ref().is_some_and(|current| *current != binding)
                || a.targets
                    .get(&role)
                    .is_some_and(|existing| *existing != target)
            {
                return Err(Error::Conflict);
            }
            if let Some(previous) = a.devices.get(&role) {
                let fresh = node.volume.verify_published(
                    id,
                    role,
                    node.geometry(a.request.bytes(role))?,
                    &target.path,
                );
                if fresh.is_ok_and(|fresh| device(fresh) == *previous) {
                    return Ok(());
                }
                node.revoke(&mut db, id)?;
                return Err(Error::Conflict);
            }
            db.change(id, |record| record.bind(role, binding, target))?;
            let a = db.get(id)?;
            let geometry = node.geometry(a.request.bytes(role))?;
            let fresh = node
                .volume
                .publish(id, role, geometry, &a.targets[&role].path)?;
            db.change(id, |a| {
                a.devices.insert(role, device(fresh));
                Ok(())
            })
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }

    async fn unpublish(&self, request: Unpublish) -> Result<(), Error> {
        let node = Arc::clone(&self.0);
        tokio::task::spawn_blocking(move || {
            let mut db = node.lock()?;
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
            let finished = attempt.consumed
                && attempt.eligible(ledger::now()?, &node.boot).is_ok()
                && attempt
                    .gate
                    .as_ref()
                    .is_some_and(|g| matches!(gate::is_alive(g), Ok(false)));
            if !finished {
                node.revoke(&mut db, id)?;
            }
            node.volume.unpublish(id, role, &request.target_path)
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

async fn serve_gate(socket: PathBuf, node: Arc<Node>) -> Result<()> {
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
        if io.peer_cred()?.uid() != 0 {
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
                let g = node.geometry(bytes)?;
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
        {
            let mut db = node.lock()?;
            let a = db.get(id)?;
            a.eligible(ledger::now()?, &node.boot)?;
            if a.phase == Phase::ReleasedForRun && a.revision == Some(revision) && !a.consumed {
                let request = a.gate.as_ref().ok_or(Error::Conflict)?;
                if gate::validate_mounts(request, MountStage::Creating).is_err() {
                    node.revoke(&mut db, id)?;
                    return Err(Error::Conflict);
                }
                return Ok(());
            }
            if time::Instant::now() >= deadline {
                node.revoke(&mut db, id)?;
                return Err(Error::Expired);
            }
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
    let mut db = node.lock()?;
    let record = db.get(id)?;
    if record.gate.as_ref() != Some(request) {
        return Err(Error::Conflict);
    }
    let revision = record.revision.ok_or(Error::Conflict)?;
    gate::validate_mounts(request, MountStage::Running).map_err(|_| Error::Conflict)?;
    db.change(id, |record| {
        record.consume(revision, ledger::now()?, &node.boot)
    })
}

async fn reconcile(node: Arc<Node>) -> Result<()> {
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
            let result = tokio::task::spawn_blocking(move || -> Result<(), Error> {
                let mut db = node.lock()?;
                let a = db.get(id)?;
                if a.pod != pod || a.phase == Phase::Erased {
                    return Ok(());
                }
                let invalid = a.eligible(ledger::now()?, &node.boot).is_err()
                    || matches!(observed, PodState::Failed)
                    || (matches!(observed, PodState::Missing) && a.pod.is_some())
                    || a.consumed
                        && a.gate.as_ref().is_none_or(|request| {
                            match gate::is_alive(request) {
                                // During the create→start hand-off one of the two trusted views must exist.
                                Ok(true) => {
                                    gate::validate_mounts(request, MountStage::Running).is_err()
                                        && gate::validate_mounts(request, MountStage::Creating)
                                            .is_err()
                                }
                                Ok(false) => false,
                                Err(_) => true,
                            }
                        });
                if invalid {
                    node.revoke(&mut db, id)?;
                }
                let a = db.get(id)?;
                if a.phase != Phase::Revoking
                    || !matches!(
                        observed,
                        PodState::Missing | PodState::Succeeded | PodState::Failed
                    )
                    || a.gate.as_ref().is_some_and(|g| {
                        g.boot_id == node.boot && !matches!(gate::is_alive(g), Ok(false))
                    })
                {
                    return Ok(());
                }
                for (&role, target) in &a.targets {
                    node.volume.unpublish(id, role, &target.path)?;
                    node.volume.erase(id, role)?;
                }
                db.change(id, |a| {
                    a.phase = Phase::Erased;
                    Ok(())
                })
            })
            .await?;
            if let Err(error) = result {
                eprintln!("scratch reconciliation deferred for {id}: {error}");
            }
        }
    }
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
    use super::{Geometry, Identity, authorize, charge};
    use obsr_scratch::protocol::{Error, Reserve};
    use std::collections::BTreeMap;

    const FIRST: &str = include_str!("../../../tests/vectors/v1/reserve-1g.json");
    const SECOND: &str = include_str!("../../../tests/vectors/v1/reserve-2g.json");
    const UNALIGNED: &str = include_str!("../../../tests/vectors/v1/reserve-unaligned.json");

    #[test]
    fn charge_uses_only_calibrated_grants_and_includes_each_extent_tail() -> anyhow::Result<()> {
        let gib = 1_u64 << 30;
        let extent = 4_u64 << 20;
        let geometry: BTreeMap<_, _> = [gib, 2 * gib]
            .into_iter()
            .map(|bytes| {
                (
                    bytes,
                    Geometry {
                        length: bytes + 5 * extent + 4096,
                        advertised_blocks: bytes / 4096,
                        free_blocks: bytes / 4096 - 10,
                        inodes: 8192,
                        journal_blocks: 1024,
                    },
                )
            })
            .collect();
        assert_eq!(
            charge(&geometry, &serde_json::from_str(FIRST)?, extent),
            Ok(3 * gib + 18 * extent)
        );
        assert_eq!(
            charge(&geometry, &serde_json::from_str(SECOND)?, extent),
            Ok(4 * gib + 18 * extent)
        );
        assert_eq!(
            charge(&geometry, &serde_json::from_str(UNALIGNED)?, extent),
            Err(Error::Geometry)
        );
        Ok(())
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
