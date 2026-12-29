//! The dedicated node's mTLS control API and the controller's independent gate checks.

use std::{
    collections::BTreeMap,
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use obsr_proto::worker::v1::ResourceGrant;
use obsr_scratch::{
    admission::{KATA_RUNTIME, USERNS_RUNTIME},
    gate, kata,
    ledger::{Evidence, Phase},
    protocol::{Bytes, Error, Id, Release, Reserve, Role, valid_digest},
};
use reqwest::{Certificate, Client, Identity, Method, StatusCode, redirect};
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::{Value, json};
use url::{Host, Url};

use super::{Kubernetes, dns_label, state, uid};

// The admission marker identifies the native engine, not the recipe format.
pub(crate) const CAPABILITY: &str = "native-rpm";
pub(super) const NAMESPACE: &str = "obsr-scratch-builds";
const API: &str = "/v1/reservations";
const RECORD: &str = "scratch.json";
const BLOCK: u64 = 4096;
const MAX_RESPONSE: usize = 16 * 1024;

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct NativePod {
    pub(super) runtime: String,
    pub(super) profile_digest: String,
    pub(super) node_name: String,
    pub(super) node_uid: String,
    pub(super) broker_url: String,
    pub(super) ca: PathBuf,
    pub(super) identity: PathBuf,
    cpu_request_millis: u64,
    cpu_limit_millis: u64,
    memory_bytes: u64,
    pub(super) input_bytes: u64,
    pub(super) output_bytes: u64,
    preflight_bytes: u64,
    #[serde(deserialize_with = "geometry_map")]
    #[schemars(with = "BTreeMap<String, NativeGeometry>")]
    geometry: BTreeMap<u64, NativeGeometry>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
struct NativeGeometry {
    length: u64,
    free_blocks: u64,
    inodes: u64,
    journal_blocks: u64,
}

fn geometry_map<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<u64, NativeGeometry>, D::Error> {
    use std::fmt;

    struct GeometryVisitor;

    impl<'de> de::Visitor<'de> for GeometryVisitor {
        type Value = BTreeMap<u64, NativeGeometry>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("scratch geometry keyed by canonical allocatable byte count")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
            let mut entries = BTreeMap::new();
            while let Some((key, value)) = map.next_entry::<String, NativeGeometry>()? {
                let bytes: u64 = key.parse().map_err(de::Error::custom)?;
                if bytes.to_string() != key || entries.insert(bytes, value).is_some() {
                    return Err(de::Error::custom(
                        "invalid or duplicate scratch geometry size",
                    ));
                }
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(GeometryVisitor)
}

impl NativePod {
    fn endpoint(&self) -> Result<Url> {
        let endpoint = Url::parse(&self.broker_url).context("invalid scratch node endpoint")?;
        let private = |ip: Ipv4Addr| ip.is_private();
        ensure!(
            endpoint.scheme() == "https"
                && matches!(endpoint.host(), Some(Host::Ipv4(ip)) if private(ip))
                && endpoint.port() == Some(9443)
                && endpoint.path() == "/"
                && endpoint.username().is_empty()
                && endpoint.password().is_none()
                && endpoint.query().is_none()
                && endpoint.fragment().is_none(),
            "scratch requires a dedicated private IPv4 HTTPS origin on port 9443"
        );
        Ok(endpoint)
    }

    pub(super) fn validate(&self) -> Result<()> {
        self.endpoint()?;
        ensure!(
            matches!(self.runtime.as_str(), USERNS_RUNTIME | KATA_RUNTIME)
                && self.node_name.len() <= 253
                && self.node_name.split('.').all(dns_label)
                && uuid_like(&self.node_uid)
                && valid_digest(&self.profile_digest)
                && self.ca.is_absolute()
                && self.identity.is_absolute()
                && self.cpu_request_millis > 0
                && self.cpu_request_millis <= self.cpu_limit_millis
                && self.cpu_limit_millis <= u64::MAX / 1000
                && (1..=i64::MAX as u64).contains(&self.memory_bytes)
                && [self.input_bytes, self.output_bytes, self.preflight_bytes]
                    .iter()
                    .all(|size| self.geometry.contains_key(size))
                && self.geometry.iter().all(|(&bytes, g)| {
                    bytes != 0
                        && bytes.is_multiple_of(BLOCK)
                        && g.length > bytes
                        && g.length <= i64::MAX as u64
                        && g.length.is_multiple_of(BLOCK)
                        && g.free_blocks != 0
                        && g.free_blocks <= bytes / BLOCK
                        && g.inodes != 0
                        && g.journal_blocks != 0
                }),
            "invalid native scratch pin, resources or geometry"
        );
        ensure!(
            self.geometry[&self.input_bytes]
                .length
                .checked_add(self.geometry[&self.output_bytes].length)
                .and_then(|fixed| fixed.checked_add(
                    self.geometry
                        .iter()
                        .map(|(&bytes, g)| g.length - bytes)
                        .max()
                        .unwrap_or_default(),
                ))
                .is_some_and(|overhead| overhead < i64::MAX as u64),
            "scratch disk overhead is not representable"
        );
        Ok(())
    }

    pub(crate) fn accepts(&self, grant: &ResourceGrant) -> bool {
        grant.charged.is_some_and(|charge| {
            charge.cpu_millis == self.cpu_request_millis
                && grant.cpu_limit_millis == self.cpu_limit_millis
                && charge.memory_bytes == self.memory_bytes
                && self.geometry.contains_key(&charge.disk_bytes)
        })
    }

    pub(super) fn boot<'a>(&self, node: &'a Value) -> Result<&'a str> {
        ensure!(
            node["metadata"]["name"] == self.node_name
                && uid(node)? == self.node_uid
                && node["metadata"]["deletionTimestamp"].is_null()
                && node["status"]["conditions"]
                    .as_array()
                    .is_some_and(|conditions| {
                        conditions
                            .iter()
                            .any(|c| c["type"] == "Ready" && c["status"] == "True")
                    }),
            "scratch node does not match the ready pinned Node"
        );
        node["status"]["nodeInfo"]["bootID"]
            .as_str()
            .filter(|id| uuid_like(id))
            .context("invalid scratch Node boot ID")
    }

    fn fixed_disk_length(&self) -> u64 {
        self.geometry[&self.input_bytes].length + self.geometry[&self.output_bytes].length
    }

    /// Return the largest certified D whose full D, I and A lengths fit the disk budget after E.
    pub(crate) fn advertised_disk(&self, remaining: u64) -> u64 {
        let workspace = remaining.saturating_sub(self.fixed_disk_length());
        self.geometry
            .iter()
            .rev()
            .find_map(|(&bytes, geometry)| (geometry.length <= workspace).then_some(bytes))
            .unwrap_or_default()
    }

    pub(crate) fn disk_overhead(&self, workspace: Option<u64>) -> u64 {
        let excess = workspace.map_or_else(
            || {
                self.geometry
                    .iter()
                    .map(|(&bytes, geometry)| geometry.length - bytes)
                    .max()
                    .unwrap_or_default()
            },
            |bytes| self.geometry[&bytes].length - bytes,
        );
        self.fixed_disk_length() + excess
    }

    pub(super) fn plan(
        &self,
        cfg: &Kubernetes,
        job_name: String,
        workspace: Option<u64>,
        expiry: u64,
    ) -> Attempt {
        let (d, i, a) = workspace.map_or(
            (
                self.preflight_bytes,
                self.preflight_bytes,
                self.preflight_bytes,
            ),
            |disk| (disk, self.input_bytes, self.output_bytes),
        );
        Attempt {
            endpoint: self.broker_url.clone(),
            node_name: self.node_name.clone(),
            request: Reserve {
                namespace: cfg.namespace.clone(),
                owner: cfg.owner.clone(),
                job_name,
                attempt_nonce: Id::new_random(),
                node_uid: self.node_uid.clone(),
                runtime: self.runtime.clone(),
                profile_digest: self.profile_digest.clone(),
                d: Bytes(d),
                i: Bytes(i),
                a: Bytes(a),
                expiry: Bytes(expiry),
            },
            id: None,
            job_uid: None,
            release: None,
        }
    }

    pub(super) fn matches(&self, cfg: &Kubernetes, attempt: &Attempt, job: &str) -> bool {
        let request = &attempt.request;
        attempt.endpoint == self.broker_url
            && attempt.node_name == self.node_name
            && request.namespace == cfg.namespace
            && request.owner == cfg.owner
            && request.job_name == job
            && request.node_uid == self.node_uid
            && request.runtime == self.runtime
            && request.profile_digest == self.profile_digest
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    endpoint: String,
    node_name: String,
    pub(super) request: Reserve,
    pub(super) id: Option<Id>,
    pub(super) job_uid: Option<String>,
    pub(super) release: Option<Release>,
}

impl Attempt {
    pub(super) fn load(root: &Path) -> Result<Option<Self>> {
        state::read_optional(root, RECORD)?
            .map(|bytes| serde_json::from_slice(&bytes).context("invalid durable scratch attempt"))
            .transpose()
    }

    pub(super) fn save(&self, root: &Path) -> Result<()> {
        state::atomic(root, RECORD, &serde_json::to_vec(self)?)
    }

    pub(super) fn clear(root: &Path) -> Result<()> {
        fs::remove_file(root.join(RECORD))?;
        fs::File::open(root)?.sync_all()?;
        Ok(())
    }

    pub(super) fn id(&self) -> Result<Id> {
        self.id.context("scratch reservation not durably recorded")
    }

    pub(super) fn owns_job(&self, job: &Value) -> Result<bool> {
        if self
            .job_uid
            .as_deref()
            .is_some_and(|known| job["metadata"]["uid"] != known)
        {
            return Ok(false);
        }
        let reservation = self.id()?.to_string();
        let volumes = job["spec"]["template"]["spec"]["volumes"].as_array();
        Ok(
            job["spec"]["template"]["spec"]["runtimeClassName"] == self.request.runtime
                && volumes.is_some_and(|volumes| {
                    Role::ALL.into_iter().all(|role| {
                        volumes
                            .iter()
                            .filter(|volume| {
                                let csi = &volume["csi"];
                                csi["driver"] == obsr_scratch::csi::DRIVER_NAME
                                    && csi["volumeAttributes"]["reservationID"] == reservation
                                    && csi["volumeAttributes"]["role"] == role.to_string()
                            })
                            .count()
                            == 1
                    })
                }),
        )
    }
}

pub(super) struct Scratch {
    client: Client,
    endpoint: Url,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reserved {
    #[serde(rename = "reservationID")]
    id: Id,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorBody {
    code: Error,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Status {
    status: Phase,
    #[serde(rename = "jobUID", deserialize_with = "Deserialize::deserialize")]
    job_uid: Option<String>,
    #[serde(rename = "podUID", deserialize_with = "Deserialize::deserialize")]
    pod_uid: Option<String>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    evidence_revision: Option<Id>,
    pub(super) consumed: bool,
    evidence: Vec<Evidence>,
}

impl Scratch {
    #[cfg(test)]
    pub(super) fn fixture(client: Client, endpoint: Url) -> Self {
        Self { client, endpoint }
    }

    pub(super) fn new(config: &NativePod) -> Result<Self> {
        let cp = |path| fs::read(path).context("reading dedicated scratch TLS credentials");
        let roots = Certificate::from_pem_bundle(&cp(&config.ca)?)?;
        ensure!(!roots.is_empty(), "missing dedicated scratch TLS roots");
        let identity = Identity::from_pem(&cp(&config.identity)?)
            .context("invalid dedicated scratch mTLS identity")?;
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .tls_certs_only(roots)
            .identity(identity)
            .build()?;
        Ok(Self {
            client,
            endpoint: config.endpoint()?,
        })
    }

    async fn request<B: Serialize + ?Sized>(
        &self,
        method: Method,
        path: &str,
        body: Option<&B>,
        expected: StatusCode,
    ) -> Result<Vec<u8>> {
        let mut url = self.endpoint.clone();
        url.set_path(path);
        let mut request = self.client.request(method, url);
        if let Some(body) = body {
            request = request.json(body);
        }
        let mut response = request
            .send()
            .await
            .context("scratch node request failed")?;
        let status = response.status();
        if status == StatusCode::NO_CONTENT && status == expected {
            return Ok(Vec::new());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                chunk.len() <= MAX_RESPONSE - bytes.len(),
                "oversized scratch response"
            );
            bytes.extend_from_slice(&chunk);
        }
        if status != expected {
            let error: ErrorBody =
                serde_json::from_slice(&bytes).context("unexpected scratch node response")?;
            ensure!(
                status.as_u16() == error.code.wire().0,
                "inconsistent scratch node error"
            );
            return Err(error.code.into());
        }
        Ok(bytes)
    }

    pub(super) async fn reserve(&self, request: &Reserve) -> Result<Id> {
        let body = self
            .request(Method::POST, API, Some(request), StatusCode::OK)
            .await?;
        Ok(serde_json::from_slice::<Reserved>(&body)?.id)
    }

    pub(super) async fn register(&self, id: Id, uid: &str) -> Result<()> {
        self.request(
            Method::PUT,
            &format!("{API}/{id}/job"),
            Some(&json!({"jobUID": uid})),
            StatusCode::NO_CONTENT,
        )
        .await?;
        Ok(())
    }

    pub(super) async fn status(&self, id: Id) -> Result<Status> {
        let response = self
            .request::<()>(Method::GET, &format!("{API}/{id}"), None, StatusCode::OK)
            .await?;
        Ok(serde_json::from_slice(&response)?)
    }

    pub(super) async fn release(&self, id: Id, release: &Release) -> Result<()> {
        self.request(
            Method::POST,
            &format!("{API}/{id}/release"),
            Some(release),
            StatusCode::NO_CONTENT,
        )
        .await?;
        Ok(())
    }

    pub(super) async fn revoke(&self, id: Id) -> Result<()> {
        self.request::<()>(
            Method::DELETE,
            &format!("{API}/{id}"),
            None,
            StatusCode::NO_CONTENT,
        )
        .await?;
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("scratch geometry does not match the certified layout for role {0}")]
pub(super) struct GeometryMismatch(Role);

impl Status {
    pub(super) fn erased(&self) -> bool {
        self.status == Phase::Erased
    }

    pub(super) fn verify(
        &self,
        config: &NativePod,
        attempt: &Attempt,
        pod: &Value,
        boot: &str,
        now: u64,
    ) -> Result<Option<Release>> {
        let expected = &attempt.request;
        let job_uid = attempt
            .job_uid
            .as_deref()
            .context("missing registered Job UID")?;
        let pod_uid = uid(pod)?;
        ensure!(
            now < expected.expiry.0
                && self.job_uid.as_deref() == Some(job_uid)
                && self.pod_uid.as_deref().is_none_or(|uid| uid == pod_uid),
            "scratch status expired or has the wrong Job or Pod UID"
        );
        if matches!(self.status, Phase::Reserved | Phase::Bound) {
            ensure!(
                self.evidence_revision.is_none()
                    && self.evidence.is_empty()
                    && !self.consumed
                    && attempt.release.is_none()
                    && (self.status == Phase::Reserved) == self.pod_uid.is_none(),
                "inconsistent pending scratch status"
            );
            return Ok(None);
        }
        ensure!(
            matches!(self.status, Phase::Published | Phase::ReleasedForRun)
                && (self.status != Phase::Published || !self.consumed)
                && (self.status != Phase::ReleasedForRun || attempt.release.is_some())
                && self.pod_uid.as_deref() == Some(pod_uid)
                && pod["spec"]["nodeName"] == config.node_name
                && pod["spec"]["runtimeClassName"] == config.runtime
                && pod["metadata"]["deletionTimestamp"].is_null()
                && self.evidence.len() == Role::ALL.len(),
            "scratch release lacks a live pinned Pod and complete mount evidence"
        );
        let evidence_revision = self
            .evidence_revision
            .context("missing scratch evidence revision")?;
        ensure!(
            attempt.release.as_ref().is_none_or(|previous| {
                previous.job_uid == job_uid
                    && previous.pod_uid == pod_uid
                    && previous.attempt_nonce == expected.attempt_nonce
                    && previous.evidence_revision == evidence_revision
            }),
            "scratch evidence revision changed"
        );
        let id = attempt.id()?;
        let is_kata = config.runtime == KATA_RUNTIME;
        let container = if expected.job_name == super::PREFLIGHT_JOB {
            "preflight"
        } else {
            "build"
        };
        let mut mismatched_role = None;
        for (index, role) in Role::ALL.into_iter().enumerate() {
            let e = &self.evidence[index];
            let bytes = expected.bytes(role);
            let geometry = config
                .geometry
                .get(&bytes)
                .context("uncertified scratch geometry")?;
            ensure!(
                e.role == role
                    && e.reservation_id == id
                    && e.attempt_nonce == expected.attempt_nonce
                    && e.job_uid == job_uid
                    && e.pod_uid == pod_uid
                    && e.node_uid == expected.node_uid
                    && e.boot_id == boot
                    && e.profile_digest == expected.profile_digest
                    && e.expiry == expected.expiry
                    && e.read_only
                        == (if is_kata {
                            role == Role::I
                        } else {
                            gate::readonly(container, role)
                        })
                    && e.mount_id.0 != 0
                    && (1..=u64::from(u32::MAX)).contains(&e.major.0)
                    && e.minor.0 <= u64::from(u32::MAX)
                    && lvm_uuid(&e.lv_uuid)
                    && uuid_like(&e.fs_uuid)
                    && self.evidence[..index].iter().all(|other| {
                        other.lv_uuid != e.lv_uuid
                            && other.fs_uuid != e.fs_uuid
                            && (other.major, other.minor) != (e.major, e.minor)
                            && other.mount_id != e.mount_id
                    }),
                "invalid scratch mount evidence for role {role}"
            );
            if is_kata {
                let disk = e.kata.as_ref().context("missing Kata disk evidence")?;
                ensure!(
                    e.mount_mode == "kata_virtio_blk"
                        && gate::valid_container_id(&disk.sandbox_id)
                        && disk.serial == kata::serial(&e.lv_uuid)
                        && disk.guest_path == Path::new(role.destination())
                        && self.evidence[..index].iter().all(|other| other
                            .kata
                            .as_ref()
                            .is_some_and(|prior| {
                                prior.sandbox_id == disk.sandbox_id && prior.serial != disk.serial
                            })),
                    "invalid Kata disk evidence for role {role}"
                );
            } else {
                ensure!(
                    e.mount_mode == "userns-idmapped-ext4" && e.kata.is_none(),
                    "invalid userns mount evidence for role {role}"
                );
            }
            if e.block_size.0 != BLOCK
                || e.bytes.0 != bytes
                || e.length.0 != geometry.length
                || e.free_blocks.0 != geometry.free_blocks
                || e.inodes.0 != geometry.inodes
                || e.journal_blocks.0 != geometry.journal_blocks
                || e.kata
                    .as_ref()
                    .is_some_and(|disk| disk.guest_device_bytes != e.length)
            {
                mismatched_role.get_or_insert(role);
            }
        }
        // Only a complete, attempt-bound observation can quarantine a profile.
        if let Some(role) = mismatched_role {
            return Err(GeometryMismatch(role).into());
        }
        if self.status == Phase::ReleasedForRun {
            return Ok(None);
        }
        let statuses = if container == "preflight" {
            "containerStatuses"
        } else {
            "initContainerStatuses"
        };
        ensure!(
            pod["status"]["phase"] == "Pending"
                && pod["status"][statuses].as_array().is_none_or(|statuses| {
                    statuses.iter().all(|status| {
                        status["name"] != container
                            || (status["state"]["running"].is_null()
                                && status["state"]["terminated"].is_null()
                                && status["lastState"]["terminated"].is_null())
                    })
                }),
            "scratch Pod ran before release"
        );
        Ok(Some(Release {
            job_uid: job_uid.to_owned(),
            pod_uid: pod_uid.to_owned(),
            attempt_nonce: expected.attempt_nonce,
            evidence_revision,
        }))
    }
}

fn uuid_like(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, byte)| match i {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

fn lvm_uuid(id: &str) -> bool {
    id.len() == 38
        && id.bytes().enumerate().all(|(i, byte)| match i {
            6 | 11 | 16 | 21 | 26 | 31 => byte == b'-',
            _ => byte.is_ascii_alphanumeric(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: &str = include_str!("../../../obsr-scratch/tests/vectors/v1/reserve-1g.json");
    const SECOND: &str = include_str!("../../../obsr-scratch/tests/vectors/v1/reserve-2g.json");
    const UNALIGNED: &str =
        include_str!("../../../obsr-scratch/tests/vectors/v1/reserve-unaligned.json");
    const RELEASE: &str = include_str!("../../../obsr-scratch/tests/vectors/v1/release.json");
    const DISKS: &str = include_str!("../../../obsr-scratch/tests/vectors/v1/kata-gate.json");
    const BOOT: &str = "59acfedc-0890-4a1f-99e2-eb23ab5cdc3f";

    #[test]
    fn platform_vectors_have_the_exact_v1_wire_shape() -> Result<()> {
        for (text, bytes) in [
            (FIRST, 1 << 30),
            (SECOND, 2 << 30),
            (UNALIGNED, (1 << 30) + 1),
        ] {
            let request: Reserve = serde_json::from_str(text)?;
            assert_eq!(request.d.0, bytes);
            let body: Value = serde_json::from_str(text)?;
            assert_eq!(serde_json::to_value(&request)?, body);
            for (key, invalid) in [
                ("D", json!(bytes)),
                ("I", json!("01073741824")),
                ("expiry", json!("+2000000000")),
                (
                    "attemptNonce",
                    json!(request.attempt_nonce.to_string().to_uppercase()),
                ),
                ("nodeUid", json!("unknownField")),
            ] {
                let mut bad = body.clone();
                bad[key] = invalid;
                assert!(
                    serde_json::from_value::<Reserve>(bad).is_err(),
                    "{key} accepted"
                );
            }
        }
        let release: Release = serde_json::from_str(RELEASE)?;
        let body: Value = serde_json::from_str(RELEASE)?;
        assert_eq!(serde_json::to_value(&release)?, body);
        let mut unknown = body;
        unknown["evidence"] = json!([]);
        assert!(serde_json::from_value::<Release>(unknown).is_err());
        Ok(())
    }

    #[test]
    fn verifies_both_runtime_profiles_and_rejects_missing_or_stale_evidence() -> Result<()> {
        let disk_vector: Value = serde_json::from_str(DISKS)?;
        let mounts = disk_vector["mounts"]
            .as_array()
            .context("missing shared disk vector")?;
        let expected_release: Release = serde_json::from_str(RELEASE)?;
        for runtime in [USERNS_RUNTIME, KATA_RUNTIME] {
            let mut request: Reserve = serde_json::from_str(FIRST)?;
            request.runtime = runtime.to_owned();
            let config = NativePod {
                runtime: request.runtime.clone(),
                profile_digest: request.profile_digest.clone(),
                node_name: "native-node".into(),
                node_uid: request.node_uid.clone(),
                broker_url: "https://10.0.0.1:9443".into(),
                ca: "/ca.pem".into(),
                identity: "/identity.pem".into(),
                cpu_request_millis: 500,
                cpu_limit_millis: 1000,
                memory_bytes: 512 << 20,
                input_bytes: request.i.0,
                output_bytes: request.a.0,
                preflight_bytes: request.i.0,
                geometry: BTreeMap::from([(
                    request.d.0,
                    NativeGeometry {
                        length: 1107296256,
                        free_blocks: 200000,
                        inodes: 65536,
                        journal_blocks: 16384,
                    },
                )]),
            };
            let id: Id = "11111111111111111111111111111111".parse()?;
            let job_uid = expected_release.job_uid.clone();
            let pod_uid = &expected_release.pod_uid;
            let attempt = Attempt {
                endpoint: config.broker_url.clone(),
                node_name: config.node_name.clone(),
                request,
                id: Some(id),
                job_uid: Some(job_uid.clone()),
                release: None,
            };
            let pod = json!({
                "metadata": {"uid": pod_uid},
                "spec": {"nodeName": config.node_name, "runtimeClassName": config.runtime},
                "status": {"phase": "Pending"}
            });
            let mut evidence = Vec::new();
            for (index, role) in Role::ALL.into_iter().enumerate() {
                let mount = &mounts[index];
                let lv = format!("AIx2a{index}-kK2J-CrCi-OvCQ-LNWJ-C2Ru-C8Of5O");
                let mut entry = json!({
                    "reservationID":id, "attemptNonce":attempt.request.attempt_nonce, "jobUID":job_uid,
                    "podUID":pod_uid, "nodeUID":attempt.request.node_uid, "bootID":BOOT,
                    "profileDigest":attempt.request.profile_digest, "role":role,
                    "lvUUID":lv, "fsUUID":mount["guest_fs_uuid"],
                    "length":"1107296256", "bytes":attempt.request.d, "blockSize":"4096",
                    "freeBlocks":"200000", "inodes":"65536", "journalBlocks":"16384",
                    "mountMode":"userns-idmapped-ext4", "mountID":(202+index).to_string(),
                    "major":"253", "minor":(11+index).to_string(), "readOnly":role == Role::I,
                    "expiry":attempt.request.expiry
                });
                if runtime == KATA_RUNTIME {
                    entry["mountMode"] = json!("kata_virtio_blk");
                    entry["kata"] = json!({
                        "sandboxID":disk_vector["sandbox_id"], "serial":kata::serial(&lv),
                        "guestPath":mount["guest_path"], "guestDeviceBytes":"1107296256"
                    });
                }
                evidence.push(entry);
            }
            let body = json!({
                "status":"Published", "jobUID":job_uid, "podUID":pod_uid,
                "evidenceRevision":expected_release.evidence_revision, "consumed":false,
                "evidence":evidence
            });
            let verify = |value: Value, pod: &Value, boot: &str, time: u64, attempt: &Attempt| {
                serde_json::from_value::<Status>(value)?.verify(&config, attempt, pod, boot, time)
            };
            let now = attempt.request.expiry.0 - 1;
            assert_eq!(
                verify(body.clone(), &pod, BOOT, now, &attempt)?,
                Some(expected_release.clone())
            );
            let mut pending = body.clone();
            pending["status"] = json!("Bound");
            pending["evidenceRevision"] = Value::Null;
            pending["evidence"] = json!([]);
            assert!(verify(pending, &pod, BOOT, now, &attempt)?.is_none());
            let mut mismatched = body.clone();
            mismatched["evidence"][0]["length"] = json!("1107292160");
            let error = verify(mismatched, &pod, BOOT, now, &attempt).unwrap_err();
            assert!(matches!(
                error.downcast_ref(),
                Some(GeometryMismatch(Role::D))
            ));
            assert!(verify(body.clone(), &pod, "rebooted-node", now, &attempt).is_err());
            assert!(verify(body.clone(), &pod, BOOT, now + 1, &attempt).is_err());
            let mut running = pod.clone();
            running["status"]["initContainerStatuses"] =
                json!([{"name":"build","state":{"running":{}}}]);
            assert!(verify(body.clone(), &running, BOOT, now, &attempt).is_err());
            for (path, bad) in [
                ("/evidence", json!([])),
                ("/consumed", json!(true)),
                ("/evidenceRevision", Value::Null),
                ("/podUID", json!("different-pod")),
                ("/status", json!("Revoking")),
                ("/evidence/1/readOnly", json!(false)),
                ("/evidence/2/mountID", json!("202")),
                ("/evidence/2/minor", json!("11")),
            ] {
                let mut stale = body.clone();
                *stale.pointer_mut(path).context("invalid test pointer")? = bad;
                assert!(
                    verify(stale, &pod, BOOT, now, &attempt).is_err(),
                    "{runtime} accepted {path}"
                );
            }
            let mut released = body;
            released["status"] = json!("ReleasedForRun");
            released["consumed"] = json!(true);
            assert!(verify(released.clone(), &pod, BOOT, now, &attempt).is_err());
            let mut attempt = attempt;
            attempt.release = Some(expected_release.clone());
            assert!(verify(released.clone(), &pod, BOOT, now, &attempt)?.is_none());
            released["evidenceRevision"] = json!("22222222222222222222222222222222");
            assert!(verify(released, &pod, BOOT, now, &attempt).is_err());
        }
        Ok(())
    }
}
