//! Public build metadata and live component status.

use std::borrow::Cow;

use axum::{Json, extract::State};
use obsr_backend::{WorkerComponent, WorkerComponentStatus};
use obsr_db::build::workers::is_component_version;
use obsr_model::types::KNOWN_ARCHS;
use serde::Serialize;
use time::{UtcOffset, format_description::well_known::Rfc3339};
use tokio::time::timeout_at;
use utoipa::ToSchema;

use crate::{
    app::AppState,
    architecture_readiness::{self, ArchitectureReadiness},
    component::{CRATES, GIT_COMMIT, VERSION, WORKSPACE_CRATES},
    components::{ProbeFailure, ProbeStatus, Report, Target},
    ui::COMPONENTS_PATH,
};

#[derive(Debug, Serialize, ToSchema)]
pub(in crate::ui) struct ComponentStatusResponse {
    /// The API, control plane targets by public ID, then registered workers.
    components: Vec<Component>,
    /// Groups for which no status could be collected.
    errors: Vec<ComponentGroupError>,
    /// Readiness for recognized architectures, or null if the inventory is unavailable.
    architecture_readiness: Option<Vec<ArchitectureReadiness>>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum ComponentGroupError {
    ControlPlaneUnconfigured,
    WorkersUnavailable,
}

#[derive(Debug, Serialize, ToSchema)]
struct Component {
    /// A display ID. Worker IDs are snapshot-local and may change between requests.
    #[schema(value_type = String)]
    id: Cow<'static, str>,
    name: &'static str,
    role: ComponentRole,
    status: ComponentStatus,
    #[schema(required = true, value_type = Option<String>)]
    version: Option<Cow<'static, str>>,
    /// Twelve lowercase hexadecimal digits, when available.
    #[schema(required = true, value_type = Option<String>, pattern = "^[0-9a-f]{12}$")]
    git_commit: Option<Cow<'static, str>>,
    crates: Vec<ComponentCrate>,
    #[schema(required = true)]
    reason: Option<ComponentFailure>,
    /// Worker only: recognized host architecture, or null if unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    host_arch: Option<Option<&'static str>>,
    /// Worker only: advertised build slots.
    #[serde(skip_serializing_if = "Option::is_none")]
    slots: Option<u32>,
    /// Worker only: last heartbeat (UTC), or null if unavailable.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>, format = DateTime)]
    last_seen_at: Option<Option<String>>,
}

#[derive(Debug, Serialize, ToSchema)]
struct ComponentCrate {
    #[schema(value_type = String)]
    name: Cow<'static, str>,
    #[schema(value_type = String)]
    version: Cow<'static, str>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum ComponentRole {
    Api,
    ControlPlane,
    Worker,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum ComponentStatus {
    Running,
    Healthy,
    Degraded,
    Unreachable,
    Online,
    Offline,
    Unknown,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
enum ComponentFailure {
    Timeout,
    Unavailable,
    InvalidResponse,
}

impl Component {
    fn api() -> Self {
        Self {
            id: "api".into(),
            name: "API",
            role: ComponentRole::Api,
            status: ComponentStatus::Running,
            version: is_public_version(VERSION).then(|| VERSION.into()),
            git_commit: Some(GIT_COMMIT.into()),
            crates: CRATES
                .iter()
                .filter(|&&(_, version)| is_public_version(version))
                .map(|&(name, version)| ComponentCrate {
                    name: name.into(),
                    version: version.into(),
                })
                .collect(),
            reason: None,
            host_arch: None,
            slots: None,
            last_seen_at: None,
        }
    }

    fn control_plane(target: &Target, report: Result<Report, ProbeFailure>) -> Self {
        let (status, version, git_commit, crates, reason) = match report {
            Ok(report) => (
                match report.status {
                    ProbeStatus::Healthy => ComponentStatus::Healthy,
                    ProbeStatus::Degraded => ComponentStatus::Degraded,
                },
                version(report.version),
                commit(report.git_commit),
                workspace_crates(
                    report
                        .crates
                        .into_iter()
                        .map(|entry| (entry.name, entry.version)),
                ),
                None,
            ),
            Err(failure) => (
                ComponentStatus::Unreachable,
                None,
                None,
                Vec::new(),
                Some(match failure {
                    ProbeFailure::Timeout => ComponentFailure::Timeout,
                    ProbeFailure::Unavailable => ComponentFailure::Unavailable,
                    ProbeFailure::InvalidResponse => ComponentFailure::InvalidResponse,
                }),
            ),
        };
        Self {
            id: target.id.clone().into(),
            name: target.name(),
            role: ComponentRole::ControlPlane,
            status,
            version,
            git_commit,
            crates,
            reason,
            host_arch: None,
            slots: None,
            last_seen_at: None,
        }
    }

    fn worker(index: usize, worker: WorkerComponent) -> Self {
        Self {
            id: format!("worker-{}", index + 1).into(),
            name: "Worker",
            role: ComponentRole::Worker,
            status: match worker.status {
                WorkerComponentStatus::Online => ComponentStatus::Online,
                WorkerComponentStatus::Offline => ComponentStatus::Offline,
                WorkerComponentStatus::Unknown => ComponentStatus::Unknown,
            },
            version: version(worker.version),
            git_commit: commit(worker.git_commit),
            crates: workspace_crates(
                worker
                    .crates
                    .into_iter()
                    .map(|entry| (entry.name, entry.version)),
            ),
            reason: None,
            host_arch: Some(
                KNOWN_ARCHS
                    .iter()
                    .copied()
                    .find(|&name| name == worker.host_arch.as_str()),
            ),
            slots: Some(worker.slots),
            last_seen_at: Some(
                worker
                    .last_seen_at
                    .and_then(|seen| seen.to_offset(UtcOffset::UTC).format(&Rfc3339).ok()),
            ),
        }
    }
}

fn version(value: Option<String>) -> Option<Cow<'static, str>> {
    value.filter(|v| is_public_version(v)).map(Cow::Owned)
}

fn is_public_version(version: &str) -> bool {
    if !is_component_version(version) {
        return false;
    }
    // SemVer rules already exclude IPv6 punctuation, but allow dotted IPv4
    // addresses in prerelease and build labels, even next to letters.
    for part in version.split(|c: char| !c.is_ascii_digit() && c != '.') {
        let mut octets = 0;
        for octet in part.split('.') {
            if octet.len() <= 3 && octet.parse::<u8>().is_ok() {
                octets += 1;
                if octets == 4 {
                    return false;
                }
            } else {
                octets = 0;
            }
        }
    }
    true
}

fn commit(value: Option<String>) -> Option<Cow<'static, str>> {
    value
        .filter(|v| v.len() == 12 && v.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .map(Cow::Owned)
}

fn workspace_crates(entries: impl Iterator<Item = (String, String)>) -> Vec<ComponentCrate> {
    entries
        .filter_map(|(name, version)| {
            let index = WORKSPACE_CRATES.binary_search(&name.as_str()).ok()?;
            is_public_version(&version).then(|| ComponentCrate {
                name: WORKSPACE_CRATES[index].into(),
                version: version.into(),
            })
        })
        .collect()
}

/// Read live status and public build metadata for this instance.
#[utoipa::path(
    get,
    path = COMPONENTS_PATH,
    operation_id = "getComponents",
    security(()),
    responses((status = 200, description = "Component status, including partial failures", body = ComponentStatusResponse))
)]
pub(in crate::ui) async fn get_components(
    State(state): State<AppState>,
) -> Json<ComponentStatusResponse> {
    let deadline = architecture_readiness::status_deadline();
    let probes = state
        .component_probes
        .as_deref()
        .filter(|probes| !probes.is_empty());
    let (control_plane, workers, inventory, snapshot) = tokio::join!(
        async {
            match probes {
                Some(probes) => probes.collect(deadline).await,
                None => Vec::new(),
            }
        },
        architecture_readiness::worker_components(&state, deadline),
        architecture_readiness::inventory(&state, deadline),
        async {
            let backend = state.workers.as_deref()?;
            timeout_at(deadline, backend.worker_status())
                .await
                .ok()?
                .ok()
        },
    );
    let architecture_readiness = inventory
        .summarize(
            &state.scheduler_arches,
            workers.as_deref(),
            snapshot.as_ref(),
        )
        .map(|mut rows| {
            rows.retain(|row| KNOWN_ARCHS.contains(&row.arch.as_str()));
            rows
        });
    let mut errors = Vec::new();
    if probes.is_none() {
        errors.push(ComponentGroupError::ControlPlaneUnconfigured);
    }
    let workers = workers.unwrap_or_else(|| {
        errors.push(ComponentGroupError::WorkersUnavailable);
        Vec::new()
    });
    let mut components = Vec::with_capacity(1 + control_plane.len() + workers.len());
    components.push(Component::api());
    components.extend(
        control_plane
            .into_iter()
            .map(|(target, report)| Component::control_plane(target, report)),
    );
    components.extend(
        workers
            .into_iter()
            .enumerate()
            .map(|(index, worker)| Component::worker(index, worker)),
    );
    Json(ComponentStatusResponse {
        components,
        errors,
        architecture_readiness,
    })
}
