use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::Arc;

use axum::http::StatusCode;
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_backend::{
    LogSelect,
    yocto::{PlanGraph, SigDiffs, YoctoArtifacts},
};
use obsr_db::{
    build::{Target, jobs::JobAttempt},
    yocto::{
        projects,
        results::{self, YoctoResultState, YoctoStoredUnit},
        views::{
            self, ConsumerCursor, HistoryProvenance, PlanRef, PlanView, UnitAttemptStatus,
            UnitHistoryRow, WaveCursor, WaveFilter,
        },
    },
};
use obsr_model::{
    scm::CommitSha,
    types::{Arch, MultibuildName, PackageCode, PackageName, ProjectName, Prpa, RepoName, Sha256},
    yocto::{LayerPath, YoctoCause, YoctoChangeOrigin, YoctoDirectCause, YoctoRole},
};
use serde::{Deserialize, Serialize};
use sqlx::{PgConnection, PgTransaction};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use utoipa::{IntoParams, ToSchema};

use super::{PlanScope, require_role};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, LockMode, PackageRead, ProjectScope, Subject},
    build::{
        access::yocto_backend,
        yocto::{LatestSuccess, LogSelection, Selection, Success, Wave, pending_log},
    },
    error::ApiError,
    source::{
        invalid,
        yocto::{ReferenceAccess, ReferenceMemo, read_snapshot, references_forbidden},
    },
};

const DEFAULT_PAGE_LIMIT: u32 = 100;
const MAX_PAGE_LIMIT: u32 = 500;
const CONSUMER_SCAN_BATCH: u32 = 500;
const SUMMARY_LIMIT: u32 = 50;

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = YoctoPlanPhase)]
pub(crate) enum Phase {
    Idle,
    Resolving,
    Planning,
    Failed,
}

impl Phase {
    pub(crate) const fn as_str(&self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Resolving => "resolving",
            Self::Planning => "planning",
            Self::Failed => "failed",
        }
    }
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoInstalledPlan)]
pub(crate) struct InstalledPlan {
    pub(crate) id: i64,
    pub(crate) generation: i64,
    #[schema(format = DateTime)]
    pub(crate) created_at: String,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoTargetPlan)]
pub(crate) struct TargetPlan {
    pub(crate) repository: String,
    pub(crate) arch: String,
    pub(crate) requested_generation: i64,
    pub(crate) installed: Option<InstalledPlan>,
    pub(crate) phase: Phase,
    pub(crate) state: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoPlanSource)]
struct ContextSource {
    project: String,
    commit: String,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoPlanContext)]
struct Context {
    digest: String,
    release: String,
    executor_image: String,
    bitbake: ContextSource,
    layers: Vec<ContextSource>,
    machine: String,
    distro: String,
    targets: Vec<String>,
    config_rev: i64,
    autorev: BTreeMap<String, String>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoPlanFailure)]
struct Failure {
    code: &'static str,
    message: &'static str,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoPlanRootGroup)]
struct RootGroup {
    root_unit: Option<String>,
    affected: u64,
    origin: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoPlanDetail)]
pub(crate) struct PlanDetail {
    id: i64,
    generation: i64,
    #[schema(format = DateTime)]
    created_at: String,
    context: Context,
    failure: Option<Failure>,
    status_counts: Option<BTreeMap<String, u64>>,
    root_groups: Vec<RootGroup>,
    waves: Vec<Wave>,
}

#[derive(Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct UnitQuery {
    /// Filter by package status code.
    #[param(value_type = Option<String>)]
    status: Option<PackageCode>,
    /// Filter by the root unit named in the attribution.
    #[param(value_type = Option<String>)]
    root: Option<MultibuildName>,
    /// Return units strictly after this unit name.
    #[param(value_type = Option<String>)]
    cursor: Option<MultibuildName>,
    #[param(minimum = 1, maximum = 500, default = 100)]
    limit: Option<u32>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoPlanUnit)]
struct UnitRow {
    unit: String,
    pn: String,
    layer: String,
    status: Option<String>,
    root_unit: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoUnitPage)]
pub(crate) struct UnitPage {
    units: Vec<UnitRow>,
    next_cursor: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoUnitReason)]
pub(crate) struct Reason {
    /// Immediate changes in the order recorded by the plan.
    pub(crate) direct: Vec<DirectCause>,
    pub(crate) root_unit: Option<String>,
    pub(crate) origin: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[schema(as = YoctoDirectCause)]
pub(crate) enum DirectCause {
    Variable {
        name: String,
    },
    File {
        #[schema(value_type = String)]
        layer: ProjectName,
        #[schema(value_type = String)]
        path: LayerPath,
    },
    Dependency {
        #[schema(value_type = String)]
        unit: MultibuildName,
    },
}

impl From<YoctoDirectCause> for DirectCause {
    fn from(cause: YoctoDirectCause) -> Self {
        match cause {
            YoctoDirectCause::Variable { name } => Self::Variable { name },
            YoctoDirectCause::File { layer, path } => Self::File { layer, path },
            YoctoDirectCause::Dependency { unit } => Self::Dependency { unit },
        }
    }
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoUnitAppend)]
pub(crate) struct Append {
    pub(crate) layer: String,
    pub(crate) path: String,
    pub(crate) commit: String,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoUnitNeighbors)]
struct Neighbors {
    count: usize,
    units: Vec<String>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoUnitDetail)]
pub(crate) struct UnitDetail {
    unit: String,
    pn: String,
    layer: String,
    commit: String,
    recipe_path: String,
    pub(crate) appends: Vec<Append>,
    signature: String,
    last_success_signature: Option<String>,
    status: Option<String>,
    pub(crate) reason: Option<Reason>,
    dependencies: Option<Neighbors>,
    reverse_dependencies: Option<Neighbors>,
    sigdiff_tasks: Option<Vec<String>>,
}

#[derive(Clone, Copy, Default, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
#[schema(as = YoctoGraphDirection)]
pub(crate) enum GraphDirection {
    Deps,
    Rdeps,
    #[default]
    Both,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct GraphQuery {
    /// Defaults to traversing both dependencies and reverse dependencies.
    #[param(inline)]
    direction: Option<GraphDirection>,
    /// Distance from the center. Larger values are clamped to the server limit.
    #[param(default = 1, minimum = 0)]
    depth: Option<usize>,
    /// Node cap, including the center, bounded by the server's configured limit.
    #[param(minimum = 1)]
    max_nodes: Option<usize>,
}

#[derive(PartialEq, Eq, Serialize, ToSchema)]
#[schema(as = YoctoGraphEdge)]
struct GraphEdge {
    /// Unit that depends on `to`.
    from: String,
    /// Unit needed by `from`.
    to: String,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoGraph)]
pub(crate) struct Graph {
    nodes: Vec<String>,
    edges: Vec<GraphEdge>,
    truncated: bool,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoSigDiff)]
pub(crate) struct SigDiff {
    pub(crate) text: String,
    /// Original number of bytes in the diff before truncation and decoding.
    pub(crate) bytes: u64,
    pub(crate) truncated: bool,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub(crate) struct CompositionQuery {
    /// Opaque continuation returned by the previous page.
    cursor: Option<String>,
    #[param(minimum = 1, maximum = 500, default = 100)]
    limit: Option<u32>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoComposition)]
struct Composition {
    project: String,
    repository: String,
    arch: String,
    unit: String,
    status: Option<String>,
}

#[derive(Serialize, ToSchema)]
#[schema(as = YoctoCompositionPage)]
pub(crate) struct CompositionPage {
    compositions: Vec<Composition>,
    total: u64,
    next_cursor: Option<String>,
}

pub(crate) async fn list(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    scope: &PlanScope,
) -> Result<Vec<TargetPlan>, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let mut memo = ReferenceMemo::default();
    let id = authorize_composition(&mut tx, &actor, &mut memo, project).await?;
    let targets = views::targets(&mut tx, id, scope.repository.as_ref(), scope.arch.as_ref())
        .await
        .map_err(ApiError::internal)?;
    let mut result = Vec::with_capacity(targets.len());
    for target in targets {
        let installed = if let Some(summary) = &target.installed {
            authorized_plan(&mut tx, &actor, &mut memo, &target.target, PlanRef::Current).await?;
            Some(InstalledPlan {
                id: summary.id,
                generation: summary.generation,
                created_at: timestamp(summary.created_at)?,
            })
        } else {
            None
        };
        let phase = if target.active_plan.is_some() {
            Phase::Planning
        } else if target.active_resolve.is_some() {
            Phase::Resolving
        } else if target.installed.is_some_and(|summary| summary.failed) {
            Phase::Failed
        } else {
            Phase::Idle
        };
        result.push(TargetPlan {
            repository: target.repository.to_string(),
            arch: target.target.arch.to_string(),
            phase,
            requested_generation: target.requested_generation,
            state: target
                .prpa
                .filter(|prpa| prpa.plan_id == installed.as_ref().map(|plan| plan.id))
                .map(|prpa| prpa.state.to_string()),
            installed,
        });
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(result)
}

pub(crate) async fn detail(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    repository: &RepoName,
    arch: &Arch,
    plan: Option<i64>,
) -> Result<PlanDetail, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let mut memo = ReferenceMemo::default();
    let id = authorize_composition(&mut tx, &actor, &mut memo, project).await?;
    let selection = select_plan(&mut tx, &actor, &mut memo, id, repository, arch, plan).await?;
    let waves = visible_waves(&mut tx, &actor, &mut memo, &selection).await?;
    let plan = selection.plan;
    let groups = views::root_groups(&mut tx, plan.id, SUMMARY_LIMIT)
        .await
        .map_err(ApiError::internal)?;
    tx.commit().await.map_err(ApiError::internal)?;
    let context = plan.context;
    Ok(PlanDetail {
        id: plan.id,
        generation: plan.generation,
        created_at: timestamp(plan.created_at)?,
        context: Context {
            digest: context.digest.to_string(),
            release: context.release.to_string(),
            executor_image: context.executor_image,
            bitbake: ContextSource {
                project: context.bitbake.project.to_string(),
                commit: context.bitbake.commit.to_string(),
            },
            layers: context
                .layers
                .into_iter()
                .map(|layer| ContextSource {
                    project: layer.project.to_string(),
                    commit: layer.commit.to_string(),
                })
                .collect(),
            machine: context.machine,
            distro: context.distro,
            targets: context.targets,
            config_rev: context.config_rev,
            autorev: context
                .revisions
                .into_iter()
                .map(|(pn, commit)| (pn, commit.to_string()))
                .collect(),
        },
        failure: plan.failure.as_ref().map(failure),
        status_counts: plan.status_counts.map(|counts| {
            counts
                .into_iter()
                .map(|(code, n)| (code.to_string(), n))
                .collect()
        }),
        root_groups: groups
            .into_iter()
            .map(|group| RootGroup {
                root_unit: group.root_unit.map(|root| root.to_string()),
                affected: group.affected,
                origin: group.origin.as_ref().map(origin),
            })
            .collect(),
        waves,
    })
}

pub(crate) async fn units(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    repository: &RepoName,
    arch: &Arch,
    query: UnitQuery,
) -> Result<UnitPage, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let plan = target_plan(&mut tx, &actor, project, repository, arch, None).await?;
    let limit = page_limit(query.limit)?;
    let filter = views::UnitFilter {
        status: query.status,
        root: query.root,
        after: query.cursor,
        limit: limit + 1,
    };
    let mut rows = views::units(&mut tx, plan.id, &filter)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(unknown_plan)?;
    tx.commit().await.map_err(ApiError::internal)?;
    let next_cursor = if rows.len() > limit as usize {
        rows.pop();
        rows.last().map(|row| row.unit.to_string())
    } else {
        None
    };
    Ok(UnitPage {
        units: rows
            .into_iter()
            .map(|row| UnitRow {
                unit: row.unit.to_string(),
                pn: row.pn,
                layer: row.layer.to_string(),
                status: row.status.map(|status| status.code.to_string()),
                root_unit: row.root_unit.map(|root| root.to_string()),
            })
            .collect(),
        next_cursor,
    })
}

pub(crate) async fn unit(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    repository: &RepoName,
    arch: &Arch,
    name: &MultibuildName,
) -> Result<UnitDetail, ApiError> {
    let (plan, row) = load_unit(state, principal, project, repository, arch, name).await?;
    let mut detail = unit_detail(&plan.context, row)?;
    if let (Some(cache), Some(blob)) = (&state.yocto_artifacts, &plan.blob_sha256) {
        let (graph, diffs) = tokio::join!(
            cache.plan_graph(plan.domain_id, blob),
            load_diffs(cache, &plan, blob),
        );
        if let Ok(graph) = graph
            && graph.unit(name.as_str()).is_some()
        {
            detail.dependencies = Some(neighbors(graph.dependencies(name.as_str())));
            detail.reverse_dependencies =
                Some(neighbors(graph.reverse_dependencies(name.as_str())));
        }
        if let Ok(diffs) = diffs {
            detail.sigdiff_tasks = Some(
                diffs
                    .iter()
                    .flat_map(|archive| archive.tasks(name.as_str()))
                    .filter(|task| valid_diff_task(task))
                    .map(str::to_owned)
                    .collect(),
            );
        }
    }
    Ok(detail)
}

/// The DB-backed subset used by XML `why`; no artifact fetch is needed.
pub(crate) async fn unit_attribution(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    repository: &RepoName,
    arch: &Arch,
    name: &MultibuildName,
) -> Result<UnitDetail, ApiError> {
    let (plan, row) = load_unit(state, principal, project, repository, arch, name).await?;
    unit_detail(&plan.context, row)
}

pub(crate) async fn graph(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    repository: &RepoName,
    arch: &Arch,
    name: &MultibuildName,
    query: GraphQuery,
) -> Result<Graph, ApiError> {
    let (plan, _) = load_unit(state, principal, project, repository, arch, name).await?;
    if query.max_nodes == Some(0) {
        return Err(invalid("max_nodes"));
    }
    let (cache, blob) = artifact_source(state, &plan)?;
    let graph = cache
        .plan_graph(plan.domain_id, blob)
        .await
        .map_err(|_| cache_unavailable())?;
    let root = graph.unit(name.as_str()).ok_or_else(cache_unavailable)?;
    let depth = query.depth.unwrap_or(1).min(state.yocto_graph_depth);
    let cap = query
        .max_nodes
        .unwrap_or(state.yocto_graph_nodes)
        .min(state.yocto_graph_nodes);
    let direction = query.direction.unwrap_or_default();
    Ok(expand(root.name.as_str(), depth, cap, |name| {
        graph_neighbors(&graph, name, direction)
    }))
}

pub(crate) async fn sigdiff(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    repository: &RepoName,
    arch: &Arch,
    name: &MultibuildName,
    task: &str,
) -> Result<SigDiff, ApiError> {
    let (plan, _) = load_unit(state, principal, project, repository, arch, name).await?;
    if !valid_diff_task(task) {
        return Err(invalid("task"));
    }
    let (cache, blob) = artifact_source(state, &plan)?;
    let archive = load_diffs(cache, &plan, blob)
        .await?
        .ok_or_else(unknown_diff)?;
    let diff = archive.get(name.as_str(), task).ok_or_else(unknown_diff)?;
    Ok(diff_preview(
        &diff.bytes,
        diff.size,
        state.yocto_sigdiff_max_bytes,
    ))
}

pub(crate) async fn compositions(
    state: &AppState,
    principal: &Principal,
    layer: &ProjectName,
    package: &PackageName,
    query: CompositionQuery,
) -> Result<CompositionPage, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    match actor.package_read(&mut tx, layer, package).await? {
        PackageRead::Hidden => return Err(Denial::UnknownProject(layer.clone()).into()),
        PackageRead::Absent => {
            return Err(Denial::UnknownPackage {
                project: layer.clone(),
                package: package.clone(),
            }
            .into());
        }
        PackageRead::Denied => return Err(Denial::SourceAccess.into()),
        PackageRead::Readable(_) => {}
    }
    let layer_id = actor.project_snapshot(&mut tx, layer).await?.id();
    require_role(&mut tx, layer_id, YoctoRole::Layer).await?;
    let limit = page_limit(query.limit)? as usize;
    let cursor = query.cursor.as_deref().map(decode_cursor).transpose()?;
    let mut after = None;
    let mut memo = ReferenceMemo::default();
    let mut plan_access = None;
    let mut compositions = Vec::new();
    let mut total = 0;
    let mut last_visible = None;
    let mut has_more = false;
    loop {
        let batch = views::layer_consumers(
            &mut tx,
            layer_id,
            package,
            after.as_ref(),
            CONSUMER_SCAN_BATCH,
        )
        .await
        .map_err(ApiError::internal)?;
        let done = batch.len() < CONSUMER_SCAN_BATCH as usize;
        if !done {
            after = batch.last().map(views::LayerConsumer::cursor);
        }
        for row in batch {
            // The raw scan groups rows by target, including across batch boundaries.
            let allowed =
                if let Some((_, allowed)) = plan_access.filter(|(id, _)| *id == row.plan_id) {
                    allowed
                } else {
                    let allowed = consumer_visible(&mut tx, &actor, &mut memo, &row).await?;
                    plan_access = Some((row.plan_id, allowed));
                    allowed
                };
            if !allowed {
                continue;
            }
            total += 1;
            if let Some(cursor) = &cursor
                && consumer_key(row.repository_id, &row.arch, &row.unit)
                    <= consumer_key(cursor.repository_id, &cursor.arch, &cursor.unit)
            {
                continue;
            }
            if compositions.len() == limit {
                has_more = true;
                continue;
            }
            if compositions.len() + 1 == limit {
                last_visible = Some(row.cursor());
            }
            compositions.push(Composition {
                project: row.project.to_string(),
                repository: row.repository.to_string(),
                arch: row.arch.to_string(),
                unit: row.unit.to_string(),
                status: row.status.map(|status| status.code.to_string()),
            });
        }
        if done {
            break;
        }
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(CompositionPage {
        compositions,
        total,
        next_cursor: if has_more {
            last_visible.as_ref().map(encode_cursor).transpose()?
        } else {
            None
        },
    })
}

async fn authorize_composition(
    conn: &mut PgConnection,
    actor: &Subject,
    memo: &mut ReferenceMemo,
    project: &ProjectName,
) -> Result<i64, ApiError> {
    let id = match memo.access(conn, actor, project).await? {
        ReferenceAccess::Readable(id) => id,
        ReferenceAccess::Missing | ReferenceAccess::Hidden => {
            return Err(ApiError::new(
                StatusCode::NOT_FOUND,
                "unknown_project",
                "Project not found",
            ));
        }
        ReferenceAccess::Protected => return Err(Denial::SourceAccess.into()),
    };
    require_role(conn, id, YoctoRole::Composition).await?;
    if !memo.current(conn, actor, id).await? {
        return Err(references_forbidden());
    }
    Ok(id)
}

async fn target_plan(
    conn: &mut PgConnection,
    actor: &Subject,
    project: &ProjectName,
    repository: &RepoName,
    arch: &Arch,
    plan: Option<i64>,
) -> Result<PlanView, ApiError> {
    let mut memo = ReferenceMemo::default();
    let id = authorize_composition(conn, actor, &mut memo, project).await?;
    Ok(
        select_plan(conn, actor, &mut memo, id, repository, arch, plan)
            .await?
            .plan,
    )
}

async fn select_plan(
    conn: &mut PgConnection,
    actor: &Subject,
    memo: &mut ReferenceMemo,
    id: i64,
    repository: &RepoName,
    arch: &Arch,
    plan: Option<i64>,
) -> Result<Selection, ApiError> {
    let selection = match plan {
        Some(id) if id > 0 => PlanRef::Id(id),
        Some(_) => return Err(invalid("plan")),
        None => PlanRef::Current,
    };
    let target = views::targets(conn, id, Some(repository), Some(arch))
        .await
        .map_err(ApiError::internal)?
        .pop()
        .ok_or_else(unknown_plan)?;
    let plan = authorized_plan(conn, actor, memo, &target.target, selection).await?;
    Ok(Selection {
        project_id: id,
        target: target.target,
        plan,
    })
}

async fn composition_scope<'actor>(
    conn: &mut PgConnection,
    actor: &'actor Subject,
    memo: &mut ReferenceMemo,
    project: &ProjectName,
) -> Result<Option<ProjectScope<'actor>>, ApiError> {
    let scope = actor.project_snapshot(conn, project).await?;
    let id = scope.id();
    let role = projects::by_project(conn, id)
        .await
        .map_err(crate::source::yocto::project_error)?;
    if !role.is_some_and(|settings| settings.role == YoctoRole::Composition) {
        return Ok(None);
    }
    scope.source_access()?;
    if !memo.current(conn, actor, id).await? {
        return Err(references_forbidden());
    }
    Ok(Some(scope))
}

#[derive(Clone, Copy)]
pub(crate) enum BuildAccess {
    Read,
    Download,
}

pub(crate) async fn build_snapshot(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    plan: Option<i64>,
    name: Option<&MultibuildName>,
    access: BuildAccess,
) -> Result<Option<(PgTransaction<'static>, Subject, Selection)>, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let mut memo = ReferenceMemo::default();
    let Some(scope) = composition_scope(&mut tx, &actor, &mut memo, prpa.project()).await? else {
        return Ok(None);
    };
    if matches!(access, BuildAccess::Download) {
        scope.download_binaries(Some(prpa.repository()), Some(prpa.arch()))?;
    }
    let selected = select_plan(
        &mut tx,
        &actor,
        &mut memo,
        scope.id(),
        prpa.repository(),
        prpa.arch(),
        plan,
    )
    .await?;
    if let Some(name) = name {
        require_unit(&mut tx, selected.plan.id, name).await?;
    }
    Ok(Some((tx, actor, selected)))
}

async fn require_unit(
    conn: &mut PgConnection,
    plan: i64,
    name: &MultibuildName,
) -> Result<views::UnitDetail, ApiError> {
    views::unit(conn, plan, name)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(unknown_unit)
}

fn unknown_unit() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "unknown_unit", "Unit not found")
}

pub(crate) async fn authorize_build_control(
    conn: &mut PgConnection,
    actor: &Subject,
    project: &ProjectName,
    repositories: &[RepoName],
    arches: &[Arch],
    packages: &[MultibuildName],
) -> Result<bool, ApiError> {
    let mut memo = ReferenceMemo::default();
    let Some(scope) = composition_scope(conn, actor, &mut memo, project).await? else {
        return Ok(false);
    };
    let authorized = scope.modify(LockMode::Enforce)?;
    let targets = scoped_targets(conn, authorized.target().id, repositories, arches).await?;
    let mut pending: HashSet<_> = packages.iter().collect();
    for target in targets
        .into_iter()
        .filter(|target| target.installed.is_some())
    {
        let plan =
            authorized_plan(conn, actor, &mut memo, &target.target, PlanRef::Current).await?;
        let mut found = Vec::new();
        for &unit in &pending {
            if views::unit(conn, plan.id, unit)
                .await
                .map_err(ApiError::internal)?
                .is_some()
            {
                found.push(unit);
            }
        }
        for unit in found {
            pending.remove(unit);
        }
    }
    if !pending.is_empty() {
        return Err(unknown_unit());
    }
    Ok(true)
}

async fn scoped_targets(
    conn: &mut PgConnection,
    project_id: i64,
    repositories: &[RepoName],
    arches: &[Arch],
) -> Result<Vec<views::TargetStatus>, ApiError> {
    let repository = match repositories {
        [one] => Some(one),
        _ => None,
    };
    let arch = match arches {
        [one] => Some(one),
        _ => None,
    };
    let mut targets = views::targets(conn, project_id, repository, arch)
        .await
        .map_err(ApiError::internal)?;
    targets.retain(|row| {
        (repositories.is_empty() || repositories.contains(&row.repository))
            && (arches.is_empty() || arches.contains(&row.target.arch))
    });
    Ok(targets)
}

pub(crate) async fn build_result_targets(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    repositories: &[RepoName],
    arches: &[Arch],
) -> Result<Option<(PgTransaction<'static>, Vec<views::TargetStatus>)>, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let mut memo = ReferenceMemo::default();
    let Some(scope) = composition_scope(&mut tx, &actor, &mut memo, project).await? else {
        return Ok(None);
    };
    let targets = scoped_targets(&mut tx, scope.id(), repositories, arches).await?;
    for row in &targets {
        if row.installed.is_some() {
            authorized_plan(&mut tx, &actor, &mut memo, &row.target, PlanRef::Current).await?;
        }
        if let Some(id) = row.prpa.as_ref().and_then(|status| status.plan_id)
            && row.installed.as_ref().is_none_or(|plan| plan.id != id)
        {
            authorized_plan(&mut tx, &actor, &mut memo, &row.target, PlanRef::Id(id)).await?;
        }
    }
    Ok(Some((tx, targets)))
}

pub(crate) async fn build_latest_success(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    name: &MultibuildName,
) -> Result<Option<LatestSuccess>, ApiError> {
    let Some((tx, _, selection)) = build_snapshot(
        state,
        principal,
        prpa,
        None,
        Some(name),
        BuildAccess::Download,
    )
    .await?
    else {
        return Ok(None);
    };
    tx.commit().await.map_err(ApiError::internal)?;
    let result = published_attempt(state, principal, prpa, name, &selection).await?;
    Ok(Some(LatestSuccess { result }))
}

pub(crate) async fn build_log_selection(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    name: &MultibuildName,
    which: LogSelect,
) -> Result<Option<LogSelection>, ApiError> {
    let Some((mut tx, actor, selection)) = build_snapshot(
        state,
        principal,
        prpa,
        None,
        Some(name),
        BuildAccess::Download,
    )
    .await?
    else {
        return Ok(None);
    };
    let mut pending = None;
    if which == LogSelect::Last {
        pending = pending_log(&mut tx, &selection, name).await?;
        if let Some(row) = recorded_unit(&mut tx, &selection.target, name).await? {
            if row.result.state == YoctoResultState::Succeeded {
                authorized_attempt(&mut tx, &actor, &selection, name, row.job).await?;
            } else {
                authorize_recorded_plan(&mut tx, &actor, &selection, row.plan_id).await?;
            }
            tx.commit().await.map_err(ApiError::internal)?;
            return Ok(Some(LogSelection {
                archived: Some(row.job),
                pending,
            }));
        }
    }
    tx.commit().await.map_err(ApiError::internal)?;
    let archived = published_attempt(state, principal, prpa, name, &selection)
        .await?
        .map(|success| success.job);
    Ok(Some(LogSelection { archived, pending }))
}

/// Distribution history must not expose a composition's batch jobs as units.
pub(crate) async fn is_composition(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
) -> Result<bool, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let composition = composition_scope(&mut tx, &actor, &mut ReferenceMemo::default(), project)
        .await?
        .is_some();
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(composition)
}

/// Authorize the exact historical unit, not the current result for its name.
pub(crate) async fn authorize_unit_attempt_log(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    unit: &MultibuildName,
    job: JobAttempt,
) -> Result<bool, ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let mut memo = ReferenceMemo::default();
    let Some(scope) = composition_scope(&mut tx, &actor, &mut memo, prpa.project()).await? else {
        return Ok(false);
    };
    scope.download_binaries(Some(prpa.repository()), Some(prpa.arch()))?;
    let id = scope.id();
    let target = views::targets(&mut tx, id, Some(prpa.repository()), Some(prpa.arch()))
        .await
        .map_err(ApiError::internal)?
        .pop()
        .ok_or_else(ApiError::missing)?
        .target;
    let record = views::unit_attempt_history(&mut tx, id, &target, unit, job)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(ApiError::missing)?;
    match (record.status, record.provenance.as_ref()) {
        (_, Some(proof)) => {
            if !history_visible(&mut tx, &actor, &mut memo, Some(proof)).await? {
                return Err(references_forbidden());
            }
        }
        (UnitAttemptStatus::Succeeded, None) => return Err(ApiError::missing()),
        (UnitAttemptStatus::Finished, None) => {
            authorized_plan(
                &mut tx,
                &actor,
                &mut memo,
                &target,
                PlanRef::Id(record.plan_id),
            )
            .await?;
        }
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(true)
}

async fn recorded_unit(
    conn: &mut PgConnection,
    target: &Target,
    unit: &MultibuildName,
) -> Result<Option<YoctoStoredUnit>, ApiError> {
    Ok(results::unit_results(conn, target)
        .await
        .map_err(ApiError::internal)?
        .into_iter()
        .find(|row| &row.result.unit == unit))
}

async fn published_attempt(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    name: &MultibuildName,
    previous: &Selection,
) -> Result<Option<Success>, ApiError> {
    // RepoStore can resolve the published attempt after reconciled results are
    // replaced. Do not hold a PG connection across this routed HTTP request.
    let Some(job) = yocto_backend(state)?
        .yocto_success_attempt(prpa, name)
        .await?
    else {
        return Ok(None);
    };
    let (mut tx, actor, selection) = build_snapshot(
        state,
        principal,
        prpa,
        None,
        Some(name),
        BuildAccess::Download,
    )
    .await?
    .filter(|(_, _, selected)| {
        selected.project_id == previous.project_id && selected.target == previous.target
    })
    .ok_or_else(ApiError::missing)?;
    let success = authorized_attempt(&mut tx, &actor, &selection, name, job).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(Some(success))
}

async fn authorized_attempt(
    conn: &mut PgConnection,
    actor: &Subject,
    selection: &Selection,
    name: &MultibuildName,
    job: JobAttempt,
) -> Result<Success, ApiError> {
    let proof =
        views::unit_attempt_history(conn, selection.project_id, &selection.target, name, job)
            .await
            .map_err(ApiError::internal)?
            .and_then(|row| row.provenance)
            .ok_or_else(references_forbidden)?;
    if !history_visible(conn, actor, &mut ReferenceMemo::default(), Some(&proof)).await? {
        return Err(references_forbidden());
    }
    Ok(Success {
        job,
        finished_at: proof.finished_at,
    })
}

async fn authorize_recorded_plan(
    conn: &mut PgConnection,
    actor: &Subject,
    selection: &Selection,
    plan: i64,
) -> Result<(), ApiError> {
    if plan != selection.plan.id {
        authorized_plan(
            conn,
            actor,
            &mut ReferenceMemo::default(),
            &selection.target,
            PlanRef::Id(plan),
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn build_history(
    state: &AppState,
    principal: &Principal,
    prpa: &Prpa,
    name: &MultibuildName,
    limit: Option<usize>,
) -> Result<Option<Vec<UnitHistoryRow>>, ApiError> {
    let Some((mut tx, actor, selected)) =
        build_snapshot(state, principal, prpa, None, Some(name), BuildAccess::Read).await?
    else {
        return Ok(None);
    };
    let mut memo = ReferenceMemo::default();
    let mut history = Vec::new();
    let mut after = None;
    let limit = limit.unwrap_or(usize::MAX);
    while history.len() < limit {
        let batch = (limit - history.len()).min(SUMMARY_LIMIT as usize) as u32;
        let rows = views::unit_history(
            &mut tx,
            selected.project_id,
            &selected.target,
            name,
            after.as_ref(),
            batch,
        )
        .await
        .map_err(ApiError::internal)?;
        after = rows.last().map(UnitHistoryRow::cursor);
        let done = rows.len() < batch as usize;
        for row in rows {
            if history_visible(&mut tx, &actor, &mut memo, row.provenance.as_ref()).await? {
                history.push(row);
            }
        }
        if done {
            break;
        }
    }
    tx.commit().await.map_err(ApiError::internal)?;
    Ok(Some(history))
}

async fn history_visible(
    conn: &mut PgConnection,
    actor: &Subject,
    memo: &mut ReferenceMemo,
    proof: Option<&HistoryProvenance>,
) -> Result<bool, ApiError> {
    let Some(sources) = proof.and_then(|proof| proof.sources.as_ref()) else {
        return Ok(false);
    };
    for source in [&sources.bitbake, &sources.core]
        .into_iter()
        .chain(&sources.layers)
    {
        if !matches!(memo.access(conn, actor, &source.project).await?, ReferenceAccess::Readable(id) if id == source.project_id)
            || !memo
                .frozen(conn, actor, &source.project, source.snapshot_id)
                .await?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn visible_waves(
    conn: &mut PgConnection,
    actor: &Subject,
    memo: &mut ReferenceMemo,
    selected: &Selection,
) -> Result<Vec<Wave>, ApiError> {
    let mut filter = WaveFilter {
        after: Some(WaveCursor {
            generation: selected.plan.generation,
            plan_id: selected.plan.id.saturating_add(1),
        }),
        limit: SUMMARY_LIMIT,
    };
    let mut waves = Vec::new();
    loop {
        let rows = views::plan_waves(conn, selected.project_id, &selected.target, &filter)
            .await
            .map_err(ApiError::internal)?;
        let done = rows.len() < filter.limit as usize;
        filter.after = rows.last().map(|row| row.cursor);
        for row in rows {
            if row.cursor.plan_id != selected.plan.id {
                let Some(plan) =
                    views::plan(conn, &selected.target, PlanRef::Id(row.cursor.plan_id))
                        .await
                        .map_err(ApiError::internal)?
                else {
                    continue;
                };
                if !frozen_visible(conn, actor, memo, &plan.context).await? {
                    continue;
                }
            }
            waves.push(Wave::load(conn, selected, row).await?);
        }
        if done {
            return Ok(waves);
        }
    }
}

async fn authorized_plan(
    conn: &mut PgConnection,
    actor: &Subject,
    memo: &mut ReferenceMemo,
    target: &Target,
    selection: PlanRef,
) -> Result<PlanView, ApiError> {
    let plan = views::plan(conn, target, selection)
        .await
        .map_err(ApiError::internal)?
        .ok_or_else(unknown_plan)?;
    if !frozen_visible(conn, actor, memo, &plan.context).await? {
        return Err(references_forbidden());
    }
    Ok(plan)
}

async fn frozen_visible(
    conn: &mut PgConnection,
    actor: &Subject,
    memo: &mut ReferenceMemo,
    context: &views::PlanContext,
) -> Result<bool, ApiError> {
    let bitbake = &context.bitbake;
    let core = &context.core_snapshot;
    let sources = [
        (&bitbake.project, bitbake.snapshot_id),
        (&core.project, core.snapshot_id),
    ];
    for (name, snapshot) in sources.into_iter().chain(
        context
            .layers
            .iter()
            .map(|layer| (&layer.project, layer.snapshot_id)),
    ) {
        if !memo.frozen(conn, actor, name, snapshot).await? {
            return Ok(false);
        }
    }
    // The explicit report name also identifies a project and must not expose a second
    // identity. Scheduler contexts use the owner of the bundled snapshot for both.
    if let Some(project) = &context.core_project
        && project != &core.project
        && !memo.frozen(conn, actor, project, core.snapshot_id).await?
    {
        return Ok(false);
    }
    Ok(true)
}

async fn load_unit(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    repository: &RepoName,
    arch: &Arch,
    name: &MultibuildName,
) -> Result<(PlanView, views::UnitDetail), ApiError> {
    let (mut tx, actor) = read_snapshot(state, principal).await?;
    let plan = target_plan(&mut tx, &actor, project, repository, arch, None).await?;
    let row = require_unit(&mut tx, plan.id, name).await?;
    tx.commit().await.map_err(ApiError::internal)?;
    Ok((plan, row))
}

async fn consumer_visible(
    conn: &mut PgConnection,
    actor: &Subject,
    memo: &mut ReferenceMemo,
    row: &views::LayerConsumer,
) -> Result<bool, ApiError> {
    if !matches!(memo.access(conn, actor, &row.project).await?, ReferenceAccess::Readable(id) if id == row.project_id)
        || !memo.current(conn, actor, row.project_id).await?
    {
        return Ok(false);
    }
    let target = Target {
        repository_id: row.repository_id,
        arch: row.arch.clone(),
    };
    let Some(plan) = views::plan(conn, &target, PlanRef::Current)
        .await
        .map_err(ApiError::internal)?
        .filter(|plan| plan.id == row.plan_id)
    else {
        return Ok(false);
    };
    frozen_visible(conn, actor, memo, &plan.context).await
}

fn unit_detail(
    context: &views::PlanContext,
    row: views::UnitDetail,
) -> Result<UnitDetail, ApiError> {
    let commit = layer_commit(context, &row.layer)?;
    let reason = row.reason.map(|reason| {
        let YoctoCause {
            direct,
            root_unit,
            origin: source,
        } = reason;
        Reason {
            direct: direct.into_iter().map(DirectCause::from).collect(),
            root_unit: root_unit.map(|root| root.to_string()),
            origin: source.as_ref().map(origin),
        }
    });
    let appends = row
        .appends
        .into_iter()
        .map(|append| {
            Ok(Append {
                commit: layer_commit(context, &append.layer)?.to_string(),
                layer: append.layer.to_string(),
                path: append.path.to_string(),
            })
        })
        .collect::<Result<_, ApiError>>()?;
    Ok(UnitDetail {
        unit: row.unit.to_string(),
        pn: row.pn,
        layer: row.layer.to_string(),
        commit: commit.to_string(),
        recipe_path: row.recipe_path.to_string(),
        appends,
        signature: row.signature.to_string(),
        last_success_signature: row.last_success_signature.map(|digest| digest.to_string()),
        status: row.status.map(|status| status.code.to_string()),
        reason,
        dependencies: None,
        reverse_dependencies: None,
        sigdiff_tasks: None,
    })
}

fn layer_commit<'a>(
    context: &'a views::PlanContext,
    layer: &ProjectName,
) -> Result<&'a CommitSha, ApiError> {
    if layer == &context.core_snapshot.project
        || context.core_project.as_ref() == Some(layer)
        || (context.core_project.is_none() && layer.as_str() == "obsr:oe-core")
    {
        return Ok(&context.core_snapshot.commit);
    }
    context
        .layers
        .iter()
        .find(|source| &source.project == layer)
        .map(|source| &source.commit)
        .ok_or_else(|| ApiError::internal("Yocto unit layer absent from plan context"))
}

fn failure(value: &serde_json::Value) -> Failure {
    // Runner diagnostics can contain private URLs or local configuration. Preserve
    // recognized codes without publishing the untrusted raw code or message.
    let (code, message) = match value.get("code").and_then(serde_json::Value::as_str) {
        Some("missing_provider") => ("missing_provider", "BitBake could not find a provider"),
        Some("missing_target") => ("missing_target", "BitBake could not resolve a target"),
        _ => ("planning_failed", "BitBake planning failed"),
    };
    Failure { code, message }
}

fn origin(origin: &YoctoChangeOrigin) -> String {
    match origin {
        YoctoChangeOrigin::LayerCommit { layer, commit } => format!("{layer}@{commit}"),
        YoctoChangeOrigin::Autorev { pn, revision } => format!("{pn}@{revision}"),
    }
}

fn timestamp(time: OffsetDateTime) -> Result<String, ApiError> {
    time.format(&Rfc3339).map_err(ApiError::internal)
}

fn page_limit(limit: Option<u32>) -> Result<u32, ApiError> {
    let limit = limit.unwrap_or(DEFAULT_PAGE_LIMIT);
    if (1..=MAX_PAGE_LIMIT).contains(&limit) {
        Ok(limit)
    } else {
        Err(invalid("limit"))
    }
}

fn consumer_key<'a>(
    repository: i64,
    arch: &'a Arch,
    unit: &'a MultibuildName,
) -> (i64, &'a str, &'a str) {
    (repository, arch.as_str(), unit.as_str())
}

fn encode_cursor(cursor: &ConsumerCursor) -> Result<String, ApiError> {
    let bytes = serde_json::to_vec(&consumer_key(
        cursor.repository_id,
        &cursor.arch,
        &cursor.unit,
    ))
    .map_err(ApiError::internal)?;
    Ok(BASE64_URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_cursor(encoded: &str) -> Result<ConsumerCursor, ApiError> {
    if encoded.len() > 1024 {
        return Err(invalid("cursor"));
    }
    let bytes = BASE64_URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| invalid("cursor"))?;
    let (repository_id, arch, unit): (i64, Arch, MultibuildName) =
        serde_json::from_slice(&bytes).map_err(|_| invalid("cursor"))?;
    if repository_id <= 0 {
        return Err(invalid("cursor"));
    }
    Ok(ConsumerCursor {
        repository_id,
        arch,
        unit,
    })
}

fn artifact_source<'a>(
    state: &'a AppState,
    plan: &'a PlanView,
) -> Result<(&'a YoctoArtifacts, &'a Sha256), ApiError> {
    let cache = state
        .yocto_artifacts
        .as_deref()
        .ok_or_else(cache_unavailable)?;
    let blob = plan.blob_sha256.as_ref().ok_or_else(cache_unavailable)?;
    Ok((cache, blob))
}

async fn load_diffs(
    cache: &YoctoArtifacts,
    plan: &PlanView,
    blob: &Sha256,
) -> Result<Option<Arc<SigDiffs>>, ApiError> {
    let Some(digest) = plan
        .stats
        .get("attribution")
        .and_then(|stats| stats.get("diff_sha256"))
        .filter(|digest| !digest.is_null())
    else {
        return Ok(None);
    };
    let digest: Sha256 = digest
        .as_str()
        .and_then(|value| value.parse().ok())
        .ok_or_else(cache_unavailable)?;
    cache
        .sigdiffs(plan.domain_id, blob, &digest)
        .await
        .map(Some)
        .map_err(|_| cache_unavailable())
}

fn valid_diff_task(task: &str) -> bool {
    // The archive's 255-byte file-name limit includes the `.diff` suffix.
    task.len() <= 250
        && task.strip_prefix("do_").is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

fn diff_preview(raw: &[u8], bytes: u64, limit: usize) -> SigDiff {
    let mut text = String::with_capacity(raw.len().min(limit));
    let mut truncated = (raw.len() as u64) < bytes;
    for chunk in raw.utf8_chunks() {
        let valid = chunk.valid();
        let remaining = limit - text.len();
        if valid.len() > remaining {
            text.push_str(&valid[..valid.floor_char_boundary(remaining)]);
            truncated = true;
            break;
        }
        text.push_str(valid);
        if !chunk.invalid().is_empty() {
            if limit - text.len() < '\u{fffd}'.len_utf8() {
                truncated = true;
                break;
            }
            text.push('\u{fffd}');
        }
    }
    SigDiff {
        text,
        bytes,
        truncated,
    }
}

fn neighbors<'a>(items: impl Iterator<Item = &'a str>) -> Neighbors {
    let mut result = Neighbors {
        count: 0,
        units: Vec::new(),
    };
    for item in items {
        if result.count < SUMMARY_LIMIT as usize {
            result.units.push(item.to_owned());
        }
        result.count += 1;
    }
    result
}

fn graph_neighbors<'a>(
    graph: &'a PlanGraph,
    name: &'a str,
    direction: GraphDirection,
) -> impl Iterator<Item = (&'a str, bool)> {
    let outgoing = (!matches!(direction, GraphDirection::Rdeps))
        .then(|| graph.dependencies(name))
        .into_iter()
        .flatten()
        .map(|neighbor| (neighbor, true));
    let incoming = (!matches!(direction, GraphDirection::Deps))
        .then(|| graph.reverse_dependencies(name))
        .into_iter()
        .flatten()
        .map(|neighbor| (neighbor, false));
    outgoing.chain(incoming)
}

fn expand<'a, I: Iterator<Item = (&'a str, bool)>>(
    root: &'a str,
    depth: usize,
    cap: usize,
    neighbors: impl Fn(&'a str) -> I,
) -> Graph {
    let mut seen = HashSet::from([root]);
    let mut pending = VecDeque::from([(root, 0)]);
    let mut nodes = vec![root.to_owned()];
    let mut edges = BTreeSet::new();
    let mut truncated = false;
    while let Some((node, level)) = pending.pop_front() {
        for (neighbor, outgoing) in neighbors(node) {
            if !seen.contains(neighbor) {
                if level == depth || seen.len() == cap {
                    truncated = true;
                    continue;
                }
                seen.insert(neighbor);
                nodes.push(neighbor.to_owned());
                pending.push_back((neighbor, level + 1));
            }
            edges.insert(if outgoing {
                (node, neighbor)
            } else {
                (neighbor, node)
            });
        }
    }
    Graph {
        nodes,
        edges: edges
            .into_iter()
            .map(|(from, to)| GraphEdge {
                from: from.to_owned(),
                to: to.to_owned(),
            })
            .collect(),
        truncated,
    }
}

fn unknown_plan() -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, "unknown_plan", "Plan not found")
}

fn unknown_diff() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "unknown_sigdiff",
        "Signature difference not found",
    )
}

fn cache_unavailable() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "yocto_cache_unavailable",
        "Yocto artifact cache is unavailable",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn links(name: &str) -> impl Iterator<Item = (&'static str, bool)> {
        let links: &'static [(&'static str, bool)] = match name {
            "a" => &[("b", true), ("c", false)],
            "b" => &[("c", true), ("a", false)],
            "c" => &[("a", true), ("b", false)],
            _ => &[],
        };
        links.iter().copied()
    }

    #[test]
    fn bounded_graph_keeps_edges_oriented_and_deduplicates_cycles() {
        let graph = expand("a", 1, 3, links);
        assert_eq!(graph.nodes, ["a", "b", "c"]);
        assert_eq!(
            graph
                .edges
                .iter()
                .map(|edge| (edge.from.as_str(), edge.to.as_str()))
                .collect::<Vec<_>>(),
            [("a", "b"), ("b", "c"), ("c", "a")]
        );
        assert!(!graph.truncated);
    }

    #[test]
    fn bounded_graph_reports_omitted_neighbors_at_depth_or_node_cap() {
        for (depth, cap, nodes, edges) in [(0, 3, 1, 0), (2, 2, 2, 1)] {
            let graph = expand("a", depth, cap, links);
            assert_eq!(graph.nodes.len(), nodes);
            assert_eq!(graph.edges.len(), edges);
            assert!(graph.truncated);
        }
    }

    #[test]
    fn diff_preview_limits_lossy_text_without_splitting_characters() {
        let raw = b"\xff\xc3\xa9!";
        let preview = diff_preview(raw, 4, 4);
        assert_eq!(preview.text, "\u{fffd}");
        assert_eq!(preview.bytes, 4);
        assert!(preview.truncated);

        let preview = diff_preview(raw, 4, 6);
        assert_eq!(preview.text, "\u{fffd}é!");
        assert!(!preview.truncated);

        let preview = diff_preview(b"prefix", 8, 6);
        assert_eq!(preview.text, "prefix");
        assert_eq!(preview.bytes, 8);
        assert!(preview.truncated);
    }
}
