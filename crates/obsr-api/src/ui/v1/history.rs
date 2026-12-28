//! Successful builds and settled jobs over browser-visible target/package pairs.

use std::{
    collections::{HashMap, hash_map::Entry},
    num::NonZeroU32,
};

use axum::{
    Extension, Json,
    extract::{
        Path, Query, State,
        rejection::{PathRejection, QueryRejection},
    },
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use obsr_db::{
    build::history::{
        HistoryFilter, HistoryKey, HistoryRow, HistoryScopeEntry, HistoryView, history_candidates,
        history_page,
    },
    source::projects::{PgProjects, ProjectError, ProjectRepository as _},
};
use obsr_model::types::{
    Arch, BuildOutcome, MultibuildName, PackageName, ProjectName, Prpa, RepoName,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use utoipa::{IntoParams, ToSchema};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, ProjectScope, Subject},
    build::{access::source_package, target},
    error::ApiError,
    source::{invalid, yocto_plan},
    ui::{UiError, problem::Problem},
};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 100;
const CURSOR_VERSION: u8 = 1;
const NANOS_PER_MICRO: i128 = 1_000;

pub(in crate::ui) fn router() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(build_history))
        .routes(routes!(job_history))
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
#[serde(deny_unknown_fields)]
struct HistoryQuery {
    /// Exact repository name.
    #[param(value_type = Option<String>)]
    repository: Option<RepoName>,
    /// Exact architecture.
    #[param(value_type = Option<String>)]
    arch: Option<Arch>,
    #[param(ignore)]
    package: Option<MultibuildName>,
    /// Inclusive finish time (RFC 3339).
    #[param(format = DateTime)]
    since: Option<String>,
    /// Exclusive finish time (RFC 3339).
    #[param(format = DateTime)]
    before: Option<String>,
    /// Exact build outcome.
    #[param(value_type = Option<String>)]
    code: Option<BuildOutcome>,
    /// Inclusive minimum elapsed whole seconds.
    #[param(minimum = 0)]
    min_duration: Option<i64>,
    /// Inclusive maximum elapsed whole seconds.
    #[param(minimum = 0)]
    max_duration: Option<i64>,
    /// Exact worker ID.
    worker: Option<String>,
    /// Literal substring of the scheduling reason.
    reason: Option<String>,
    #[param(minimum = 1, maximum = 100, default = 50)]
    limit: Option<u32>,
    /// Continuation from the previous page with the same filters and visible scope.
    cursor: Option<String>,
}

impl HistoryQuery {
    fn filter<'a>(
        &'a self,
        package: Option<&'a MultibuildName>,
    ) -> Result<HistoryFilter<'a>, ApiError> {
        if package.is_some() && self.package.is_some() {
            return Err(invalid("package"));
        }
        let since = time_bound(self.since.as_deref(), "since")?;
        let before = time_bound(self.before.as_deref(), "before")?;
        if matches!(since.zip(before), Some((since, before)) if since > before) {
            return Err(invalid("since/before"));
        }
        if self.min_duration.is_some_and(|value| value < 0)
            || self.max_duration.is_some_and(|value| value < 0)
            || matches!(self.min_duration.zip(self.max_duration), Some((min, max)) if min > max)
        {
            return Err(invalid("min_duration/max_duration"));
        }
        for (name, value) in [("worker", &self.worker), ("reason", &self.reason)] {
            if value.as_ref().is_some_and(|value| value.contains('\0')) {
                return Err(invalid(name));
            }
        }
        Ok(HistoryFilter {
            repository: self.repository.as_ref(),
            arch: self.arch.as_ref(),
            package: package.or(self.package.as_ref()),
            since,
            before,
            outcome: self.code.as_ref(),
            min_duration_seconds: self.min_duration,
            max_duration_seconds: self.max_duration,
            worker: self.worker.as_deref(),
            reason: self.reason.as_deref(),
        })
    }

    fn limit(&self) -> Result<NonZeroU32, ApiError> {
        NonZeroU32::new(self.limit.unwrap_or(DEFAULT_LIMIT))
            .filter(|limit| limit.get() <= MAX_LIMIT)
            .ok_or_else(|| invalid("limit"))
    }
}

fn time_bound(value: Option<&str>, parameter: &str) -> Result<Option<OffsetDateTime>, ApiError> {
    value
        .map(|value| {
            let parsed = OffsetDateTime::parse(value, &Rfc3339).map_err(|_| invalid(parameter))?;
            // Both >= since and < before need the first representable instant at or above the bound.
            let nanos = parsed.unix_timestamp_nanos();
            let rounded = nanos + (-nanos).rem_euclid(NANOS_PER_MICRO);
            OffsetDateTime::from_unix_timestamp_nanos(rounded).map_err(|_| invalid(parameter))
        })
        .transpose()
}

#[derive(Serialize, ToSchema)]
struct BuildHistoryPage {
    items: Vec<BuildHistoryItem>,
    #[schema(required)]
    next_cursor: Option<String>,
}

#[derive(Clone, Serialize, ToSchema)]
struct BuildHistoryTarget {
    #[schema(value_type = String)]
    project: ProjectName,
    #[schema(value_type = String)]
    repository: RepoName,
    #[schema(value_type = String)]
    arch: Arch,
}

/// Route identifiers for the exact archived attempt. The archive may have expired.
#[derive(Serialize, ToSchema)]
struct AttemptLogLocator {
    #[serde(flatten)]
    target: BuildHistoryTarget,
    #[schema(value_type = String)]
    package: MultibuildName,
    job_id: i64,
    attempt: i32,
}

#[derive(Serialize, ToSchema)]
struct BuildHistoryItem {
    target: BuildHistoryTarget,
    #[schema(value_type = String)]
    package: MultibuildName,
    #[schema(value_type = String)]
    base_package: PackageName,
    #[schema(required)]
    flavor: Option<String>,
    job_id: i64,
    attempt: i32,
    versrel: String,
    bcnt: i32,
    #[schema(required)]
    rev: Option<String>,
    srcmd5: String,
    #[schema(required, format = DateTime)]
    started_at: Option<String>,
    #[schema(format = DateTime)]
    finished_at: String,
    #[schema(required)]
    duration_seconds: Option<i64>,
    code: String,
    #[schema(required)]
    worker: Option<String>,
    #[schema(required)]
    reason: Option<String>,
    #[schema(required)]
    failure_reason: Option<String>,
    #[schema(required)]
    log: Option<AttemptLogLocator>,
}

impl BuildHistoryItem {
    fn new(row: HistoryRow, pairs: &[AuthorizedPair]) -> Result<Self, ApiError> {
        let package = MultibuildName::try_from(row.package_name).map_err(ApiError::internal)?;
        let base_package = source_package(&package)?;
        let flavor = package
            .as_str()
            .strip_prefix(base_package.as_str())
            .and_then(|suffix| suffix.strip_prefix(':'))
            .map(str::to_owned);
        let prpa = Prpa::new(
            row.project_name.try_into().map_err(ApiError::internal)?,
            row.repository_name.try_into().map_err(ApiError::internal)?,
            row.arch.try_into().map_err(ApiError::internal)?,
        );
        let log_allowed = valid_attempt(row.job_id, row.attempt)
            && pairs
                .binary_search_by(|pair| pair.key().cmp(&(&prpa, &package)))
                .is_ok_and(|index| pairs[index].can_read_log);
        let (project, repository, arch) = prpa.into_parts();
        let target = BuildHistoryTarget {
            project,
            repository,
            arch,
        };
        let log = log_allowed.then(|| AttemptLogLocator {
            target: target.clone(),
            package: package.clone(),
            job_id: row.job_id,
            attempt: row.attempt,
        });
        Ok(Self {
            target,
            package,
            base_package,
            flavor,
            job_id: row.job_id,
            attempt: row.attempt,
            versrel: row.versrel,
            bcnt: row.bcnt,
            rev: row.rev,
            srcmd5: row.srcmd5,
            started_at: row.started_at.map(timestamp).transpose()?,
            finished_at: timestamp(row.finished_at)?,
            duration_seconds: row.duration_seconds,
            code: row.code,
            worker: row.worker_id,
            reason: row.reason,
            failure_reason: row.failure_reason,
            log,
        })
    }
}

fn timestamp(value: OffsetDateTime) -> Result<String, ApiError> {
    value
        .to_offset(UtcOffset::UTC)
        .format(&Rfc3339)
        .map_err(ApiError::internal)
}

/// List successful builds of the exact package or build flavor, newest first.
#[utoipa::path(
    get, path = "/ui-api/v1/projects/{project}/packages/{package}/build-history",
    operation_id = "listBuildHistory",
    params(("project" = String, Path), ("package" = String, Path), HistoryQuery),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = BuildHistoryPage),
        (status = 400, description = "Invalid path, history filters or cursor", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "A required composition source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project or source package not visible", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn build_history(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(ProjectName, MultibuildName)>, PathRejection>,
    query: Result<Query<HistoryQuery>, QueryRejection>,
) -> Result<Json<BuildHistoryPage>, UiError> {
    let Path((project, package)) = path.map_err(|_| invalid("path"))?;
    Ok(Json(
        read(&state, &principal, &project, Some(&package), query).await?,
    ))
}

/// List settled jobs across visible targets and packages, newest first.
#[utoipa::path(
    get, path = "/ui-api/v1/projects/{project}/job-history",
    operation_id = "listJobHistory",
    params(("project" = String, Path),
        ("package" = Option<String>, Query, description = "Exact package name, including any build flavor"),
        HistoryQuery
    ),
    security((), ("sessionCookie" = [])),
    responses(
        (status = 200, body = BuildHistoryPage),
        (status = 400, description = "Invalid path, history filters or cursor", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 403, description = "A required composition source or reference is not readable", body = Problem<'_>, content_type = "application/problem+json"),
        (status = 404, description = "Project not visible", body = Problem<'_>, content_type = "application/problem+json")
    )
)]
async fn job_history(
    State(state): State<AppState>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<ProjectName>, PathRejection>,
    query: Result<Query<HistoryQuery>, QueryRejection>,
) -> Result<Json<BuildHistoryPage>, UiError> {
    let Path(project) = path.map_err(|_| invalid("path"))?;
    Ok(Json(read(&state, &principal, &project, None, query).await?))
}

async fn read(
    state: &AppState,
    principal: &Principal,
    project: &ProjectName,
    package: Option<&MultibuildName>,
    query: Result<Query<HistoryQuery>, QueryRejection>,
) -> Result<BuildHistoryPage, ApiError> {
    let subject = state.authz.subject(principal).await?;
    let project_scope = state.authz.project(&subject, project).await?;
    let composition = yocto_plan::is_composition(state, principal, project).await?;
    let Query(query) = query.map_err(|_| invalid("query"))?;
    let filter = query.filter(package)?;
    let limit = query.limit()?;
    let view = if package.is_some() {
        HistoryView::Successful
    } else {
        HistoryView::Settled
    };
    // Bind to the reader and project, not to which authorized pairs happen
    // to have history today. Every page resolves and authorizes pairs anew.
    let bind_cursor =
        || cursor_binding(view, project, project_scope.id(), subject.user_id(), filter);
    // The composition ledger is not the distribution ledger. Batch jobs must not
    // be presented as an individual unit's history.
    let pairs = if composition {
        Vec::new()
    } else {
        authorized_pairs(state, &subject, project, &project_scope, package, filter).await?
    };
    let scope: Vec<_> = pairs.iter().map(AuthorizedPair::key).collect();
    let mut binding = None;
    let after = if let Some(cursor) = query.cursor.as_deref() {
        let expected = bind_cursor()?;
        let key = decode_cursor(cursor, &expected)?;
        binding = Some(expected);
        Some(key)
    } else {
        None
    };
    if scope.is_empty() {
        return Ok(BuildHistoryPage {
            items: Vec::new(),
            next_cursor: None,
        });
    }
    let page = {
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        history_page(&mut conn, &scope, view, filter, after, limit)
            .await
            .map_err(ApiError::internal)?
    };
    let next_cursor = page
        .next_key
        .map(|key| {
            let binding = match binding {
                Some(binding) => binding,
                None => bind_cursor()?,
            };
            encode_cursor(key, &binding)
        })
        .transpose()?;
    let items = page
        .items
        .into_iter()
        .map(|row| BuildHistoryItem::new(row, &pairs))
        .collect::<Result<_, _>>()?;
    Ok(BuildHistoryPage { items, next_cursor })
}

struct AuthorizedPair {
    target: Prpa,
    package: MultibuildName,
    can_read_log: bool,
}

impl AuthorizedPair {
    fn key(&self) -> HistoryScopeEntry<'_> {
        (&self.target, &self.package)
    }
}

async fn authorized_pairs(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
    project_scope: &ProjectScope<'_>,
    path_package: Option<&MultibuildName>,
    filter: HistoryFilter<'_>,
) -> Result<Vec<AuthorizedPair>, ApiError> {
    let (pairs, meta) = {
        let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
        let pairs = history_candidates(&mut conn, project)
            .await
            .map_err(ApiError::internal)?;
        let meta = PgProjects
            .load_meta(&mut conn, project_scope.id())
            .await
            .map_err(|error| match error {
                ProjectError::NotFound => Denial::UnknownProject(project.clone()).into(),
                other => ApiError::internal(other),
            })?;
        (pairs, meta)
    };
    let mut allowed_sources = HashMap::new();
    if let Some(package) = path_package {
        let source = source_package(package)?;
        let scope = state.authz.package(subject, project, &source).await?;
        match scope.source_access() {
            Ok(()) => {}
            Err(Denial::SourceAccess) => {
                return Err(Denial::UnknownPackage {
                    project: project.clone(),
                    package: source,
                }
                .into());
            }
            Err(error) => return Err(error.into()),
        }
        allowed_sources.insert(source, Some(scope));
    }
    let mut authorized = Vec::new();
    for (prpa, package) in pairs {
        if filter
            .repository
            .is_some_and(|name| name != prpa.repository())
            || filter.arch.is_some_and(|arch| arch != prpa.arch())
            || filter.package.is_some_and(|name| name != &package)
            || target::check(&meta, &prpa).is_err()
        {
            continue;
        }
        match project_scope.download_binaries(Some(prpa.repository()), Some(prpa.arch())) {
            Ok(()) => {}
            Err(Denial::BinaryDownload) => continue,
            Err(error) => return Err(error.into()),
        }
        let Ok(source) = source_package(&package) else {
            // Retained identifiers need not resolve to a valid current source.
            continue;
        };
        let scope = match allowed_sources.entry(source) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let scope = match state.authz.package(subject, project, entry.key()).await {
                    Ok(scope) => match scope.source_access() {
                        Ok(()) => Some(scope),
                        Err(Denial::SourceAccess) => None,
                        Err(error) => return Err(error.into()),
                    },
                    Err(Denial::UnknownPackage { .. }) => None,
                    Err(error) => return Err(error.into()),
                };
                entry.insert(scope)
            }
        };
        let Some(scope) = scope else { continue };
        let can_read_log = match scope.download_binaries(Some(prpa.repository()), Some(prpa.arch()))
        {
            Ok(()) => true,
            Err(Denial::BinaryDownload) => false,
            Err(error) => return Err(error.into()),
        };
        authorized.push(AuthorizedPair {
            target: prpa,
            package,
            can_read_log,
        });
    }
    authorized.sort_unstable_by(|left, right| left.key().cmp(&right.key()));
    Ok(authorized)
}

fn valid_attempt(job_id: i64, attempt: i32) -> bool {
    job_id > 0 && attempt >= 0
}

fn cursor_binding(
    view: HistoryView,
    project: &ProjectName,
    project_id: i64,
    user_id: Option<i64>,
    filter: HistoryFilter<'_>,
) -> Result<String, ApiError> {
    let context = (
        view == HistoryView::Successful,
        project,
        project_id,
        user_id,
        filter.repository,
        filter.arch,
        filter.package,
        filter.since.map(OffsetDateTime::unix_timestamp_nanos),
        filter.before.map(OffsetDateTime::unix_timestamp_nanos),
        filter.outcome,
        filter.min_duration_seconds,
        filter.max_duration_seconds,
        filter.worker,
        filter.reason,
    );
    let bytes = serde_json::to_vec(&context).map_err(ApiError::internal)?;
    Ok(URL_SAFE_NO_PAD.encode(Sha256::digest(bytes)))
}

fn encode_cursor(key: HistoryKey, binding: &str) -> Result<String, ApiError> {
    let nanos = key.finished_at.unix_timestamp_nanos();
    let cursor = (
        CURSOR_VERSION,
        cursor_checksum(binding, nanos, key.job_id, key.attempt),
        nanos,
        key.job_id,
        key.attempt,
    );
    let bytes = serde_json::to_vec(&cursor).map_err(ApiError::internal)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn decode_cursor(cursor: &str, expected: &str) -> Result<HistoryKey, ApiError> {
    if cursor.len() > 256 {
        return Err(invalid("cursor"));
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(cursor)
        .map_err(|_| invalid("cursor"))?;
    let (version, checksum, nanos, job_id, attempt): (u8, &str, i128, i64, i32) =
        serde_json::from_slice(&bytes).map_err(|_| invalid("cursor"))?;
    if version != CURSOR_VERSION
        || checksum != cursor_checksum(expected, nanos, job_id, attempt)
        || nanos % NANOS_PER_MICRO != 0
        || !valid_attempt(job_id, attempt)
    {
        return Err(invalid("cursor"));
    }
    let finished_at =
        OffsetDateTime::from_unix_timestamp_nanos(nanos).map_err(|_| invalid("cursor"))?;
    // A cursor only supplies an exclusive boundary, never permission to read a pair.
    Ok(HistoryKey {
        finished_at,
        job_id,
        attempt,
    })
}

fn cursor_checksum(binding: &str, nanos: i128, job_id: i64, attempt: i32) -> String {
    let mut hash = Sha256::new();
    hash.update(binding);
    hash.update(nanos.to_be_bytes());
    hash.update(job_id.to_be_bytes());
    hash.update(attempt.to_be_bytes());
    URL_SAFE_NO_PAD.encode(hash.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_preserves_precision_and_is_bound_to_filters_project_and_reader() {
        let project = "Core".parse().expect("project");
        let binding = cursor_binding(
            HistoryView::Settled,
            &project,
            1,
            Some(2),
            HistoryFilter::default(),
        )
        .expect("binding");
        let key = HistoryKey {
            finished_at: OffsetDateTime::from_unix_timestamp_nanos(1_777_123_456_123_457_000)
                .expect("finish time"),
            job_id: 42,
            attempt: 2,
        };
        let cursor = encode_cursor(key, &binding).expect("cursor");
        assert_eq!(decode_cursor(&cursor, &binding).expect("same scope"), key);
        let payload = URL_SAFE_NO_PAD.decode(&cursor).expect("cursor payload");
        let mut fields: serde_json::Value = serde_json::from_slice(&payload).expect("cursor JSON");
        fields[3] = 43.into();
        let changed = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&fields).expect("changed payload"));
        assert!(decode_cursor(&changed, &binding).is_err());

        let filter = HistoryFilter {
            reason: Some("_%"),
            ..HistoryFilter::default()
        };
        for (project_id, user_id, filter) in [
            (1, Some(2), filter),
            (3, Some(2), HistoryFilter::default()),
            (1, Some(3), HistoryFilter::default()),
            (1, None, HistoryFilter::default()),
        ] {
            let other = cursor_binding(HistoryView::Settled, &project, project_id, user_id, filter)
                .expect("binding");
            assert!(decode_cursor(&cursor, &other).is_err());
        }
    }

    #[test]
    fn equal_time_offsets_and_submicrosecond_bounds_normalize_to_database_precision() {
        let utc = time_bound(Some("1969-12-31T23:59:59.999999001Z"), "since").expect("timestamp");
        let offset = time_bound(Some("1970-01-01T01:00:00+01:00"), "since").expect("timestamp");
        assert_eq!(utc, Some(OffsetDateTime::UNIX_EPOCH));
        assert_eq!(utc, offset);
    }
}
