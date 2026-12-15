//! Attempt-fenced input and result transport for source service runners.

mod cpio;
mod staging;

use axum::body::Body;
use axum::extract::rejection::{JsonRejection, PathRejection, QueryRejection};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use obsr_db::lease::Attempt;
use obsr_db::source::packages::{PackageRepository, PgPackages};
use obsr_db::source::projects::{PgProjects, ProjectRepository};
use obsr_db::source::revisions::{
    PgSources, PseudoEntry, SourceError, SourceRepository, TreeEntry,
};
use obsr_db::source::services::{
    self as db, AttemptIdentity, CheckedAttempt, Failure, Outcome, Receipt, RunSelector, RunState,
    ServiceError, ServiceRun,
};
use obsr_model::service::{ServicePlan, ServiceRunId};
use obsr_model::types::{FileName, SrcMd5};
use obsr_storage_client::routes::{
    SERVICE_ARCHIVE_PATH, SERVICE_FINISH_PATH, SERVICE_MANIFEST_PATH, SERVICE_UPLOAD_PATH,
};
use obsr_storage_client::server::auth::RunnerCaller;
use obsr_storage_client::server::response::ApiError;
use obsr_storage_client::v1::services::{
    MAX_SERVICE_JSON_BYTES, ServiceFailure, ServiceFinishOutcome, ServiceFinishRequest,
    ServiceInput, ServiceManifest,
};
use sqlx::PgConnection;

use super::SrcstoreState;
use super::plan::service_input_key;
use super::routes::{invalid_path, package_dir, store_error};
use super::state::{database_error, not_found};

pub(super) use staging::recover_staging;

type RunnerPath = Result<Path<(ServiceRunId, i64, i32)>, PathRejection>;
type UploadPath = Result<Path<(ServiceRunId, i64, i32, usize, FileName)>, PathRejection>;
type InputQuery = Result<Query<ServiceInput>, QueryRejection>;

pub(super) fn router() -> Router<SrcstoreState> {
    Router::new()
        .route(SERVICE_MANIFEST_PATH, get(manifest))
        .route(SERVICE_ARCHIVE_PATH, get(archive))
        .route(SERVICE_UPLOAD_PATH, put(upload))
        .route(
            SERVICE_FINISH_PATH,
            post(finish).layer(DefaultBodyLimit::max(MAX_SERVICE_JSON_BYTES)),
        )
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct Key {
    run: ServiceRunId,
    task: i64,
    attempt: i32,
}

impl Key {
    fn from_path(path: RunnerPath) -> Result<Self, ApiError> {
        let Path((run, task, attempt)) = path.map_err(invalid_path)?;
        Self::new(run, task, attempt).ok_or_else(|| bad_request("invalid service attempt path"))
    }

    fn new(run: ServiceRunId, task: i64, attempt: i32) -> Option<Self> {
        (task > 0 && attempt > 0).then_some(Self { run, task, attempt })
    }

    fn identity(self, owner: &str) -> AttemptIdentity<'_> {
        AttemptIdentity {
            run_id: self.run,
            task_id: self.task,
            attempt: Attempt::new(self.attempt),
            owner,
        }
    }

    fn receipt<'a>(self, owner: &'a str, input: &'a ServiceInput) -> Receipt<'a> {
        Receipt {
            run_id: self.run,
            task_id: self.task,
            attempt: Attempt::new(self.attempt),
            owner,
            mark: &input.mark,
            plan_digest: &input.plan_digest,
        }
    }
}

async fn manifest(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: RunnerPath,
) -> Result<Response, ApiError> {
    let key = Key::from_path(path)?;
    let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
    let checked = check(&state, &mut conn, key, caller.owner()).await?;
    let frozen = frozen(&mut conn, key, checked.package_id).await?;
    drop(conn);
    let response = ServiceManifest {
        input: frozen.input,
        project: checked.project,
        package: checked.package,
        rev: checked.rev,
        plan: frozen.plan,
    };
    Ok(no_store(Json(response)))
}

async fn archive(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: RunnerPath,
    query: InputQuery,
) -> Result<Response, ApiError> {
    let key = Key::from_path(path)?;
    let input = input_query(query)?;
    let (package, current, old) = {
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        let checked = check(&state, &mut conn, key, caller.owner()).await?;
        let frozen = frozen(&mut conn, key, checked.package_id).await?;
        match_input(&frozen.input, &input)?;
        require_policy(&state, &frozen.plan)?;
        let original = read_tree(&mut conn, checked.package_id, &frozen.input.srcmd5).await?;
        frozen.require_link_input(&original)?;
        let (current, mut old) = if let Some(digest) = &frozen.input.lsrcmd5 {
            let mut linked = read_tree(&mut conn, checked.package_id, digest).await?;
            linked.retain(|entry| !is_generated(entry.name()));
            let old = original
                .into_iter()
                .filter(|entry| entry.name().starts_with("_service:"))
                .collect();
            (linked, old)
        } else {
            (original, Vec::new())
        };
        if let Some(digest) = frozen.old {
            old.extend(read_tree(&mut conn, checked.package_id, &digest).await?);
        }
        (checked.package, current, old)
    };
    Ok(no_store(cpio::response(
        state.volume().clone(),
        package,
        current,
        old,
    )?))
}

async fn upload(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: UploadPath,
    query: InputQuery,
    body: Body,
) -> Result<Response, ApiError> {
    let Path((run, task, attempt, step, name)) = path.map_err(invalid_path)?;
    let key =
        Key::new(run, task, attempt).ok_or_else(|| bad_request("invalid service attempt path"))?;
    let input = input_query(query)?;
    let target = {
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        let checked = check(&state, &mut conn, key, caller.owner()).await?;
        let frozen = frozen(&mut conn, key, checked.package_id).await?;
        match_input(&frozen.input, &input)?;
        require_policy(&state, &frozen.plan)?;
        staging::target(&frozen.plan, step, &name)?
    };
    let mut writer = state.volume().writer().await.map_err(store_error)?;
    staging::write_body(&mut writer, body, state.policy().limits().output_bytes).await?;
    // A disconnected client must not drop the attempt gate while the
    // filestore completes a publication it already started.
    let output = tokio::spawn(async move {
        let stage = staging::Stage::new(&state, key);
        let _guard = stage.lock().await;
        {
            let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
            check(&state, &mut conn, key, caller.owner()).await?;
        }
        stage
            .upload(caller.owner(), target, step, name, writer)
            .await
    })
    .await
    .map_err(|error| store_error(error.into()))??;
    Ok(no_store((StatusCode::CREATED, Json(output))))
}

async fn finish(
    caller: RunnerCaller,
    State(state): State<SrcstoreState>,
    path: RunnerPath,
    request: Result<Json<ServiceFinishRequest>, JsonRejection>,
) -> Result<StatusCode, ApiError> {
    let key = Key::from_path(path)?;
    let Json(request) = request.map_err(|error| {
        ApiError::new(
            error.status(),
            "invalid_service_receipt",
            "invalid source service receipt",
        )
    })?;
    let stage = staging::Stage::new(&state, key);
    let _guard = stage.lock().await;
    let (frozen, live, original) = {
        let mut conn = state.db().pool().acquire().await.map_err(database_error)?;
        let attempt = db::check_attempt(&mut conn, key.identity(caller.owner())).await;
        let (frozen, package_id, live) = match attempt {
            Ok(checked) => {
                require_shard(&state, &checked)?;
                if checked.project != request.project || checked.package != request.package {
                    return Err(conflict());
                }
                (
                    frozen(&mut conn, key, checked.package_id).await?,
                    checked.package_id,
                    true,
                )
            }
            Err(ServiceError::LeaseLost) => {
                // Only the database can authenticate a replay. Before passing
                // the receipt to it, bind its target to this shard and the
                // original package incarnation without using the new HEAD.
                let project = state.require_owner(
                    PgProjects
                        .get_by_name(&mut conn, &request.project)
                        .await
                        .map_err(database_error)?,
                )?;
                let package = PgPackages
                    .get_by_name(&mut conn, project.id, &request.package)
                    .await
                    .map_err(database_error)?
                    .ok_or_else(|| service_error(ServiceError::NotFound))?;
                let frozen = frozen(&mut conn, key, package.id).await?;
                if frozen.state == RunState::Running {
                    return Err(service_error(ServiceError::LeaseLost));
                }
                (frozen, package.id, false)
            }
            Err(error) => return Err(service_error(error)),
        };
        match_input(&frozen.input, &request.input)?;
        let original = if matches!(&request.outcome, ServiceFinishOutcome::Succeeded { .. }) {
            read_tree(&mut conn, package_id, &frozen.input.srcmd5).await?
        } else {
            Vec::new()
        };
        (frozen, live, original)
    };

    let entries;
    let outcome = match request.outcome {
        ServiceFinishOutcome::Succeeded { files } => {
            if live {
                require_policy(&state, &frozen.plan)?;
            } else if frozen.state != RunState::Succeeded {
                return Err(service_error(ServiceError::LeaseLost));
            }
            frozen.require_link_input(&original)?;
            let limits = if live {
                *state.policy().limits()
            } else {
                // An installation policy change cannot invalidate a receipt
                // already committed under the previous policy.
                obsr_config::sections::SourceServiceLimits::default()
            };
            let outputs = staging::Outputs::new(&frozen.plan, &limits, files)?;
            if live {
                stage
                    .promote(&package_dir(&request.package)?, &outputs)
                    .await?;
            }
            entries = result_tree(&frozen.input, original, outputs);
            Outcome::Success(&entries)
        }
        ServiceFinishOutcome::Failed { reason } => Outcome::Failure(match reason {
            ServiceFailure::Infrastructure => Failure::Infrastructure,
            ServiceFailure::InvalidInput => Failure::InvalidInput,
            ServiceFailure::Policy => Failure::Policy,
            ServiceFailure::Verification => Failure::Verification,
            ServiceFailure::Limit => Failure::Limit,
        }),
    };
    let mut tx = state.db().pool().begin().await.map_err(database_error)?;
    db::finish(
        &mut tx,
        key.receipt(caller.owner(), &request.input),
        outcome,
    )
    .await
    .map_err(service_error)?;
    tx.commit().await.map_err(database_error)?;
    stage.discard().await;
    Ok(StatusCode::NO_CONTENT)
}

async fn check(
    state: &SrcstoreState,
    conn: &mut PgConnection,
    key: Key,
    owner: &str,
) -> Result<CheckedAttempt, ApiError> {
    let checked = db::check_attempt(conn, key.identity(owner))
        .await
        .map_err(service_error)?;
    require_shard(state, &checked)?;
    Ok(checked)
}

fn require_shard(state: &SrcstoreState, checked: &CheckedAttempt) -> Result<(), ApiError> {
    if checked.src_shard_id != state.shard().id.0 {
        return Err(ApiError::new(
            StatusCode::MISDIRECTED_REQUEST,
            "misdirected",
            "project belongs to a different source shard",
        ));
    }
    Ok(())
}

struct Frozen {
    plan: ServicePlan,
    state: RunState,
    input: ServiceInput,
    old: Option<SrcMd5>,
}

impl Frozen {
    fn require_link_input(&self, original: &[TreeEntry]) -> Result<(), ApiError> {
        if self.input.lsrcmd5.is_none() && original.iter().any(|entry| entry.name() == "_link") {
            return Err(ApiError::new(
                StatusCode::UNPROCESSABLE_ENTITY,
                "linked_input_unavailable",
                "source service run has no frozen linked input",
            ));
        }
        Ok(())
    }
}

async fn frozen(conn: &mut PgConnection, key: Key, package_id: i64) -> Result<Frozen, ApiError> {
    let run = db::get(conn, RunSelector::Id(key.run))
        .await
        .map_err(service_error)?
        .filter(|run| run.package_id == package_id)
        .ok_or_else(|| service_error(ServiceError::NotFound))?;
    let companion = PgSources
        .get_tree(conn, package_id, &service_input_key(&run.mark))
        .await
        .map_err(database_error)?;
    let lsrcmd5 = companion
        .as_deref()
        .and_then(|entries| digest(entries, PseudoEntry::LxService));
    let old = companion
        .as_deref()
        .and_then(|entries| digest(entries, PseudoEntry::LService));
    let ServiceRun {
        srcmd5,
        mark,
        plan_digest,
        plan,
        state,
        ..
    } = run;
    let input = ServiceInput {
        srcmd5,
        mark,
        plan_digest,
        lsrcmd5,
    };
    Ok(Frozen {
        plan,
        state,
        input,
        old,
    })
}

async fn read_tree(
    conn: &mut PgConnection,
    package_id: i64,
    digest: &SrcMd5,
) -> Result<Vec<TreeEntry>, ApiError> {
    PgSources
        .get_tree(conn, package_id, digest)
        .await
        .map_err(database_error)?
        .ok_or_else(|| service_error(ServiceError::NotFound))
}

fn digest(entries: &[TreeEntry], kind: PseudoEntry) -> Option<SrcMd5> {
    entries.iter().find_map(|entry| match entry {
        TreeEntry::Pseudo { kind: actual, md5 } if *actual == kind => Some(md5.clone().into()),
        _ => None,
    })
}

fn result_tree(
    input: &ServiceInput,
    mut original: Vec<TreeEntry>,
    outputs: staging::Outputs,
) -> Vec<TreeEntry> {
    original.retain(|entry| !is_generated(entry.name()));
    original.extend(outputs.into_entries());
    crate::manifest::seal_service_tree(&mut original, &input.srcmd5, input.lsrcmd5.as_ref());
    original
}

fn is_generated(name: &str) -> bool {
    name.starts_with("_service:") || name.starts_with("_service_") || name == "_serviceerror"
}

fn input_query(query: InputQuery) -> Result<ServiceInput, ApiError> {
    query
        .map(|Query(input)| input)
        .map_err(|_| bad_request("invalid source service input"))
}

fn match_input(expected: &ServiceInput, requested: &ServiceInput) -> Result<(), ApiError> {
    if expected != requested {
        return Err(conflict());
    }
    Ok(())
}

fn require_policy(state: &SrcstoreState, plan: &ServicePlan) -> Result<(), ApiError> {
    state
        .policy()
        .select_server_steps(plan)
        .map(|_| ())
        .map_err(|_| {
            ApiError::new(
                StatusCode::FORBIDDEN,
                "service_policy",
                "source service plan is disallowed",
            )
        })
}

fn no_store(response: impl IntoResponse) -> Response {
    ([(header::CACHE_CONTROL, "no-store")], response).into_response()
}

fn bad_request(message: &'static str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, "invalid_service_request", message)
}

fn conflict() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "service_conflict",
        "source service input or receipt does not match",
    )
}

fn service_error(error: ServiceError) -> ApiError {
    match error {
        ServiceError::NotFound => not_found("service_not_found", "source service target not found"),
        ServiceError::Conflict
        | ServiceError::Source(
            SourceError::Md5Collision
            | SourceError::TreeMismatch
            | SourceError::DuplicateEntry
            | SourceError::BlobSizeMismatch,
        ) => conflict(),
        ServiceError::LeaseLost => ApiError::new(
            StatusCode::CONFLICT,
            "lease_lost",
            "source service attempt no longer owns its lease",
        ),
        error => database_error(error),
    }
}
