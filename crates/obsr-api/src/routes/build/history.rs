use std::cmp::Reverse;
use std::collections::BTreeSet;

use axum::{
    Extension,
    extract::{Path, RawQuery, State, rejection::PathRejection},
    http::StatusCode,
    response::Response,
};
use obsr_db::build::{
    Target,
    history::{self, JobHistoryFilter, JobHistoryRow, PackageHistoryRow},
    resolve_target,
};
use obsr_db::source::projects::{PgProjects, ProjectError, ProjectRepository};
use obsr_model::{
    types::{Arch, BuildOutcome, MultibuildName, NameError, ProjectName, Prpa, RepoName},
    xml::{
        WireValue,
        history::{BuildHistory, BuildHistoryEntry, JobHistList, JobHistoryEntry},
    },
};
use sqlx::PgConnection;
use time::OffsetDateTime;

use super::query::{Query, check_combinations};
use crate::{
    app::AppState,
    auth::Principal,
    authz::{Denial, Subject},
    build::{access::source_package, target, yocto},
    error::ApiError,
    source::invalid,
    xml::backend_response,
};

const DEFAULT_LIMIT: u32 = 100;

pub(crate) async fn package(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    Extension(principal): Extension<Principal>,
    path: Result<Path<(ProjectName, RepoName, Arch, MultibuildName)>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path((project, repository, arch, package)) = path.map_err(|_| invalid("path"))?;
    let prpa = Prpa::new(project, repository, arch);
    let limit = Query::parse(raw.as_deref(), &["limit"], &[], &[])
        .and_then(|query| limit(&query))
        .map(|limit| limit.unwrap_or(DEFAULT_LIMIT));
    // Authorization precedes reporting query errors on both package paths.
    if let Some(rows) = yocto::history(
        &state,
        &principal,
        &prpa,
        &package,
        Some(limit.as_ref().map_or(0, |&limit| limit as usize)),
    )
    .await?
    {
        limit?;
        let entries = rows
            .into_iter()
            .rev()
            .map(|row| {
                Ok(BuildHistoryEntry {
                    versrel: row.recipe_version,
                    time: row
                        .provenance
                        .map(|proof| unix_time(proof.finished_at))
                        .transpose()?,
                    ..BuildHistoryEntry::default()
                })
            })
            .collect::<Result<_, ApiError>>()?;
        return backend_response(&BuildHistory { entries });
    }
    let id = state
        .authz
        .package(&subject, prpa.project(), &source_package(&package)?)
        .await?
        .project()
        .id();
    let limit = limit?;
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let target = configured_target(&mut conn, id, &prpa).await?;
    let rows = history::package_history(&mut conn, &target, &package, limit)
        .await
        .map_err(ApiError::internal)?;
    drop(conn);
    let entries = rows
        .into_iter()
        .rev()
        .map(package_entry)
        .collect::<Result<_, _>>()?;
    backend_response(&BuildHistory { entries })
}

pub(crate) async fn jobs(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<(ProjectName, RepoName, Arch)>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path((project, repository, arch)) = path.map_err(|_| invalid("path"))?;
    let id = state.authz.project(&subject, &project).await?.id();
    let filters = JobFilters::parse(raw.as_deref())?;
    let prpa = Prpa::new(project, repository, arch);
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    configured_target(&mut conn, id, &prpa).await?;
    let rows = filters.read(&mut conn, &prpa).await?;
    drop(conn);
    let rows = rows.into_iter();
    let entry = |row| job_entry(row, None);
    let jobs = if filters.lastfailures {
        rows.map(entry).collect::<Result<_, _>>()
    } else {
        rows.rev().map(entry).collect()
    }?;
    backend_response(&JobHistList { jobs })
}

pub(crate) async fn project_jobs(
    State(state): State<AppState>,
    Extension(subject): Extension<Subject>,
    path: Result<Path<ProjectName>, PathRejection>,
    RawQuery(raw): RawQuery,
) -> Result<Response, ApiError> {
    let Path(project) = path.map_err(|_| invalid("path"))?;
    let scope = state.authz.project(&subject, &project).await?;
    let filters = JobFilters::parse(raw.as_deref())?;
    let packages = filters
        .packages
        .iter()
        .map(source_package)
        .collect::<Result<BTreeSet<_>, _>>()?;
    for package in packages {
        state.authz.package(&subject, &project, &package).await?;
    }
    let mut conn = state.pool.acquire().await.map_err(ApiError::internal)?;
    let meta = PgProjects
        .load_meta(&mut conn, scope.id())
        .await
        .map_err(|err| match err {
            ProjectError::NotFound => Denial::UnknownProject(project.clone()).into(),
            other => ApiError::internal(other),
        })?;
    let mut rows = Vec::new();
    for repo in &meta.children.repositories {
        for arch in &repo.architectures {
            let prpa = Prpa::new(project.clone(), repo.name.clone(), arch.clone());
            rows.extend(
                filters
                    .read(&mut conn, &prpa)
                    .await?
                    .into_iter()
                    .map(|row| (row, &repo.name, arch)),
            );
        }
    }
    drop(conn);
    if filters.lastfailures {
        // OBS sorts whole seconds, keeping metadata and per-target order for ties.
        rows.sort_by_key(|(row, _, _)| row.finished_at.unix_timestamp());
    } else {
        rows.sort_unstable_by_key(|(row, _, _)| job_order(row));
    }
    let skip = filters
        .limit
        .map_or(0, |limit| rows.len().saturating_sub(limit as usize));
    let jobs = rows
        .into_iter()
        .skip(skip)
        .map(|(row, repo, arch)| job_entry(row, Some((repo, arch))))
        .collect::<Result<_, _>>()?;
    backend_response(&JobHistList { jobs })
}

async fn configured_target(
    conn: &mut PgConnection,
    id: i64,
    prpa: &Prpa,
) -> Result<Target, ApiError> {
    if let Some(target) = resolve_target(conn, prpa)
        .await
        .map_err(ApiError::internal)?
    {
        return Ok(target);
    }
    let meta = PgProjects
        .load_meta(conn, id)
        .await
        .map_err(|error| match error {
            ProjectError::NotFound => Denial::UnknownProject(prpa.project().clone()).into(),
            other => ApiError::internal(other),
        })?;
    target::check(&meta, prpa).map_err(|missing| missing.backend(prpa))?;
    // The target appeared between the lookup and the metadata read.
    Err(ApiError::new(
        StatusCode::NOT_FOUND,
        "not_found",
        format!("unknown build target '{prpa}'"),
    ))
}

struct JobFilters {
    packages: Vec<MultibuildName>,
    outcomes: Vec<BuildOutcome>,
    lastfailures: bool,
    limit: Option<u32>,
    since: Option<OffsetDateTime>,
    before: Option<OffsetDateTime>,
}

impl JobFilters {
    fn parse(raw: Option<&str>) -> Result<Self, ApiError> {
        let query = Query::parse(
            raw,
            &["limit", "endtime_start", "endtime_end"],
            &["package", "code"],
            &[],
        )?;
        let (lastfailures, codes) = match query.many("code") {
            [code] if code == "lastfailures" => (true, BTreeSet::new()),
            codes => (false, codes.iter().map(String::as_str).collect()),
        };
        let names: BTreeSet<_> = query.many("package").iter().map(String::as_str).collect();
        check_combinations("package/code", &[names.len(), codes.len()])?;
        let packages = names
            .into_iter()
            .map(|name| name.parse().map_err(|_| invalid("package")))
            .collect::<Result<_, _>>()?;
        Ok(Self {
            packages,
            outcomes: codes.into_iter().map(BuildOutcome::from).collect(),
            lastfailures,
            limit: limit(&query)?,
            since: time_bound(&query, "endtime_start", 0)?,
            before: time_bound(&query, "endtime_end", 1)?,
        })
    }

    async fn read(
        &self,
        conn: &mut PgConnection,
        prpa: &Prpa,
    ) -> Result<Vec<JobHistoryRow>, ApiError> {
        if self.lastfailures {
            let packages = (!self.packages.is_empty()).then_some(self.packages.as_slice());
            return history::last_failures(conn, prpa, packages)
                .await
                .map_err(ApiError::internal);
        }

        // Take the newest `limit` across the disjoint package/code pairs, not per pair.
        let limit = self.limit.unwrap_or(DEFAULT_LIMIT);
        let time_filter = JobHistoryFilter {
            since: self.since,
            before: self.before,
            ..JobHistoryFilter::default()
        };
        if self.packages.len() <= 1 && self.outcomes.len() <= 1 {
            let filter = JobHistoryFilter {
                package: self.packages.first(),
                outcome: self.outcomes.first(),
                ..time_filter
            };
            return history::job_history(conn, prpa, filter, limit)
                .await
                .map_err(ApiError::internal);
        }
        let mut rows = Vec::new();
        let packages = self
            .packages
            .iter()
            .map(Some)
            .chain(self.packages.is_empty().then_some(None));
        for package in packages {
            let outcomes = self
                .outcomes
                .iter()
                .map(Some)
                .chain(self.outcomes.is_empty().then_some(None));
            for outcome in outcomes {
                let filter = JobHistoryFilter {
                    package,
                    outcome,
                    ..time_filter
                };
                rows.extend(
                    history::job_history(conn, prpa, filter, limit)
                        .await
                        .map_err(ApiError::internal)?,
                );
            }
        }
        rows.sort_unstable_by_key(|row| Reverse(job_order(row)));
        rows.truncate(limit as usize);
        Ok(rows)
    }
}

fn limit(query: &Query) -> Result<Option<u32>, ApiError> {
    // OBS treats the zero limit as omitted, including for the project-wide merge.
    Ok(number::<u32>(query, "limit")?.filter(|limit| *limit != 0))
}

fn time_bound(
    query: &Query,
    parameter: &str,
    advance: i64,
) -> Result<Option<OffsetDateTime>, ApiError> {
    number::<i64>(query, parameter)?
        .map(|stamp| {
            // OBS bounds apply to whole seconds; PostgreSQL's upper bound is exclusive.
            let stamp = stamp
                .checked_add(advance)
                .ok_or_else(|| invalid(parameter))?;
            OffsetDateTime::from_unix_timestamp(stamp).map_err(|_| invalid(parameter))
        })
        .transpose()
}

fn number<T: std::str::FromStr>(query: &Query, parameter: &str) -> Result<Option<T>, ApiError> {
    query
        .one(parameter)
        .map(|value| {
            if !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(invalid(parameter));
            }
            value.parse().map_err(|_| invalid(parameter))
        })
        .transpose()
}

fn job_order(row: &JobHistoryRow) -> (OffsetDateTime, i64, i32) {
    (row.finished_at, row.job_id, row.attempt)
}

fn package_entry(row: PackageHistoryRow) -> Result<BuildHistoryEntry, ApiError> {
    Ok(BuildHistoryEntry {
        rev: row.rev.map(wire_value).transpose()?,
        srcmd5: Some(wire_value(row.srcmd5)?),
        versrel: Some(row.versrel),
        build_count: Some(WireValue::Value(
            u64::try_from(row.bcnt).map_err(ApiError::internal)?,
        )),
        time: Some(unix_time(row.finished_at)?),
        duration: row
            .duration_seconds
            .map(u64::try_from)
            .transpose()
            .map_err(ApiError::internal)?,
    })
}

fn job_entry(
    row: JobHistoryRow,
    target: Option<(&RepoName, &Arch)>,
) -> Result<JobHistoryEntry, ApiError> {
    let (repository, arch) = target
        .map(|(repo, arch)| (Some(repo.clone()), Some(arch.clone())))
        .unwrap_or_default();
    Ok(JobHistoryEntry {
        repository,
        arch,
        package: row.package_name.try_into().map_err(ApiError::internal)?,
        rev: row.rev.map(wire_value).transpose()?,
        srcmd5: Some(wire_value(row.srcmd5)?),
        versrel: Some(row.versrel),
        build_count: Some(WireValue::Value(
            u64::try_from(row.bcnt).map_err(ApiError::internal)?,
        )),
        ready_time: Some(WireValue::Value(unix_time(row.ready_at)?)),
        start_time: row
            .started_at
            .map(unix_time)
            .transpose()?
            .map(WireValue::Value),
        end_time: Some(WireValue::Value(unix_time(row.finished_at)?)),
        code: row.code.into(),
        uri: None,
        worker_id: row.worker_id,
        host_arch: row.host_arch.map(wire_value).transpose()?,
        reason: row.reason,
        verifymd5: row
            .verifymd5
            .map(TryInto::try_into)
            .transpose()
            .map_err(ApiError::internal)?,
    })
}

fn wire_value<T: TryFrom<String, Error = NameError>>(
    text: String,
) -> Result<WireValue<T>, ApiError> {
    if text.is_empty() {
        Ok(WireValue::Empty)
    } else {
        text.try_into()
            .map(WireValue::Value)
            .map_err(ApiError::internal)
    }
}

fn unix_time(stamp: OffsetDateTime) -> Result<u64, ApiError> {
    u64::try_from(stamp.unix_timestamp()).map_err(ApiError::internal)
}
