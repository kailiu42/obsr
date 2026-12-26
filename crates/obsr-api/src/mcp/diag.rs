//! Internal diagnostic adapters. Keep backend provenance and only project safe evidence.

use std::{borrow::Cow, str::FromStr, time::Duration};

use axum::http::StatusCode;
use base64::prelude::{BASE64_URL_SAFE_NO_PAD, Engine as _};
use obsr_backend::diagnostics::v1::{
    DaemonHealth, DaemonRole, DiagnosticError, Diagnostics, DispatcherFilter, Explain,
    FailureLogState, MetricComponent, MetricWindow, Snapshot, Source, SourceState, StorageFilter,
    StorageKind,
};
use obsr_db::build::{
    diagnostic_queue::QueueFilter, diagnostics::SchedulerReason, jobs::JobAttempt,
};
use obsr_model::types::{Arch, Attempt, JobId, MultibuildName, ProjectName, Prpa, Rev};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};
use tokio::time::{Instant, timeout};

use super::{Params, ops::DiagnosticAdapter};
use crate::{
    app::{AppState, DiagnosticsBackend},
    authz::{Denial, Subject},
    build::access::source_package,
    components::{PROBE_TIMEOUT, ProbeFailure, Report, Target},
};

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_PAGE: usize = 100;
const INVALID: StatusCode = StatusCode::BAD_REQUEST;
const MISSING: StatusCode = StatusCode::NOT_FOUND;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

type Response = (StatusCode, Value, Option<String>);

enum Read<'a> {
    SchedulerQueues(Arch),
    Explain(Prpa, MultibuildName, Rev),
    DispatcherQueue(Dispatch<'a>, Option<JobId>),
    Workers(Dispatch<'a>, Option<&'a str>),
    Daemons(Option<DaemonRole>),
    Storage(StorageFilter, Option<i64>),
    Failures(JobAttempt, u64, Option<&'a str>),
    Metrics(MetricComponent, MetricWindow),
}

struct Dispatch<'a> {
    arch: Option<Arch>,
    pool: Option<&'a str>,
    job_id: Option<JobId>,
}

impl<'a> Dispatch<'a> {
    fn parse(params: &'a Params) -> Result<Self, StatusCode> {
        let pool = get(params, "pool");
        if pool.is_some_and(|pool| {
            pool.is_empty() || pool.len() > 128 || pool.chars().any(char::is_control)
        }) {
            return Err(INVALID);
        }
        Ok(Self {
            arch: optional(get(params, "arch"))?,
            pool,
            job_id: optional_positive(get(params, "job_id"))?.map(JobId::new),
        })
    }

    fn filter(&self) -> DispatcherFilter<'_> {
        DispatcherFilter {
            arch: self.arch.as_ref(),
            pool: self.pool,
            job_id: self.job_id,
        }
    }
}

impl<'a> Read<'a> {
    fn parse(
        action: DiagnosticAdapter,
        params: &'a Params,
        boundary: Option<&'a str>,
    ) -> Result<Self, StatusCode> {
        use DiagnosticAdapter::*;
        let param = |key| get(params, key);
        match action {
            SchedulerQueues if boundary.is_none() => {
                Ok(Self::SchedulerQueues(required(param("arch"))?))
            }
            SchedulerExplain if boundary.is_none() => Ok(Self::Explain(
                Prpa::new(
                    required(param("project"))?,
                    required(param("repository"))?,
                    required(param("arch"))?,
                ),
                required(param("package"))?,
                Rev::new(decimal(param("rev").ok_or(INVALID)?)?),
            )),
            DispatcherQueue => Ok(Self::DispatcherQueue(
                Dispatch::parse(params)?,
                optional_positive(boundary)?.map(JobId::new),
            )),
            Workers => {
                if boundary.is_some_and(|id| id.is_empty() || id.len() > 128 || id.contains('\0')) {
                    return Err(INVALID);
                }
                Ok(Self::Workers(Dispatch::parse(params)?, boundary))
            }
            Daemons if boundary.is_none() => Ok(Self::Daemons(wire_enum(param("role"))?)),
            Storage => Ok(Self::Storage(
                StorageFilter {
                    kind: wire_enum(param("kind"))?,
                    shard_id: optional_positive(param("shard"))?,
                },
                optional_positive(boundary)?,
            )),
            Failures => {
                let job = JobAttempt {
                    id: JobId::new(positive(param("job_id").ok_or(INVALID)?)?),
                    attempt: positive_attempt(param("attempt").ok_or(INVALID)?)?,
                };
                let offset = param("offset").map(decimal).transpose()?.unwrap_or(0);
                let offset = boundary.map(decimal).transpose()?.unwrap_or(offset);
                let search = param("q").map(marker_label).transpose()?;
                Ok(Self::Failures(job, offset, search))
            }
            Metrics if boundary.is_none() => Ok(Self::Metrics(
                wire_enum(param("component"))?.ok_or(INVALID)?,
                wire_enum(param("window"))?.ok_or(INVALID)?,
            )),
            _ => Err(INVALID),
        }
    }

    fn primary_source(&self) -> &'static str {
        match self {
            Self::SchedulerQueues(_) => "scheduler_heartbeat",
            Self::Explain(..) | Self::Failures(..) => "postgresql",
            Self::DispatcherQueue(..) => "dispatcher_queue",
            Self::Workers(..) => "worker_registry",
            Self::Daemons(_) => "daemon_heartbeat",
            Self::Storage(..) => "shard_registration",
            Self::Metrics(..) => "prometheus",
        }
    }
}

pub(super) async fn fetch(
    state: &AppState,
    subject: &Subject,
    action: DiagnosticAdapter,
    params: &Params,
    limit: usize,
    boundary: Option<&str>,
    trace_id: &str,
) -> Result<Response, StatusCode> {
    subject.require_admin().map_err(|_| StatusCode::FORBIDDEN)?;
    if !(1..=MAX_PAGE).contains(&limit) {
        return Err(INVALID);
    }
    let read = Read::parse(action, params, boundary)?;
    let primary = read.primary_source();
    let Some(backend) = state.diagnostics_backend.as_deref() else {
        return unavailable(primary);
    };
    let mut diag = Diagnostics::new(
        &backend.builds,
        state.diagnostics_buildinfo.as_deref(),
        trace_id,
    );
    if let Some(metrics) = state.diag_metrics.as_deref() {
        diag = diag.with_metrics(metrics);
    }
    match execute(state, subject, backend, &diag, read, limit as u32).await {
        Err(UNAVAILABLE) => unavailable(primary),
        result => result,
    }
}

async fn execute(
    state: &AppState,
    subject: &Subject,
    backend: &DiagnosticsBackend,
    diag: &Diagnostics<'_>,
    read: Read<'_>,
    limit: u32,
) -> Result<Response, StatusCode> {
    match read {
        Read::SchedulerQueues(arch) => {
            let reports = probes(state, |role| role == DaemonRole::Scheduler).await;
            let ages = reports
                .into_iter()
                .filter_map(|(_, report)| report.ok()?.scheduler_queue_age)
                .collect::<Vec<_>>();
            let snapshot = diag.scheduler_queues(&arch, &ages).await.map_err(status)?;
            let ready = snapshot.sources.iter().any(|source| {
                source.name == "scheduler_heartbeat" && source.state != SourceState::Unavailable
            });
            respond(snapshot, ready, None)
        }
        Read::Explain(target, package, rev) => {
            let source_package = source_package(&package).map_err(|_| INVALID)?;
            let visible = timeout(LOOKUP_TIMEOUT, async {
                let mut conn = state.pool.acquire().await.map_err(|_| UNAVAILABLE)?;
                subject
                    .readable_package(&mut conn, target.project(), &source_package)
                    .await
                    .map_err(|_| UNAVAILABLE)
            })
            .await
            .map_err(|_| UNAVAILABLE)??;
            visible.ok_or(MISSING)?;
            let snapshot = diag.explain(&target, &package, rev).await.map_err(status)?;
            let projection = explain_result(&snapshot.data);
            response(
                snapshot.as_of,
                &snapshot.sources,
                snapshot.partial,
                projection,
                true,
                None,
            )
        }
        Read::DispatcherQueue(filter, after) => {
            let mut snapshot = diag
                .dispatcher_queue(filter.filter(), after, limit)
                .await
                .map_err(status)?;
            if filter.job_id.is_some()
                && let Some(row) = snapshot.data.jobs.first()
            {
                check_project(state, subject, &row.project).await?;
            }
            for row in &mut snapshot.data.jobs {
                row.pool = row.pool.as_deref().map(|value| alias("pool", value));
                row.worker_id = row.worker_id.as_deref().map(|value| alias("worker", value));
                row.ready_at = utc(row.ready_at);
                row.lease_expires_at = row.lease_expires_at.map(utc);
                safe_identifier(&mut row.repository, "repository")?;
                safe_identifier(&mut row.arch, "arch")?;
            }
            let next = snapshot.next_cursor.map(|id| id.to_string());
            respond(snapshot, true, next)
        }
        Read::Workers(filter, after) => {
            if let Some(job_id) = filter.job_id {
                // The worker projection does not include the assignment's
                // project. Resolve it using the same filters as the backend.
                let query = QueueFilter {
                    arch: filter.arch.as_ref(),
                    pool: filter.pool,
                    job_id: Some(job_id),
                };
                let page = timeout(
                    LOOKUP_TIMEOUT,
                    backend.jobs.diagnostic_queue(query, None, 1),
                )
                .await
                .map_err(|_| UNAVAILABLE)?
                .map_err(|_| UNAVAILABLE)?;
                if let Some(job) = page.jobs.first() {
                    check_project(state, subject, job.prpa.project()).await?;
                }
            }
            let mut snapshot = diag
                .workers(filter.filter(), after, limit)
                .await
                .map_err(status)?;
            for row in &mut snapshot.data {
                row.worker_id = alias("worker", &row.worker_id);
                row.pool = alias("pool", &row.pool);
                row.disabled_at = row.disabled_at.map(utc);
                row.last_seen_at = row.last_seen_at.map(utc);
                safe_identifier(&mut row.host_arch, "arch")?;
                for arch in &mut row.build_arches {
                    safe_identifier(arch, "arch")?;
                }
            }
            let next = snapshot.next_cursor.take();
            respond(snapshot, true, next)
        }
        Read::Daemons(role) => {
            let reports = probes(state, |observed| role.is_none_or(|role| role == observed)).await;
            let role_probes = reports
                .iter()
                .filter_map(|(target, report)| {
                    Some(Report::role_probe(
                        target.daemon_role()?,
                        report.as_ref().ok(),
                    ))
                })
                .collect::<Vec<_>>();
            let mut snapshot = diag.daemons(role, &role_probes).await;
            let ready = daemon_ready(&snapshot.sources, &snapshot.data);
            for group in snapshot
                .data
                .iter_mut()
                .filter_map(|row| row.heartbeats.as_mut())
                .flatten()
            {
                if let Some(arch) = &mut group.arch {
                    safe_identifier(arch, "arch")?;
                }
                group.source.observed_at = group.source.observed_at.map(utc);
            }
            respond(snapshot, ready, None)
        }
        Read::Storage(filter, after) => {
            let reports = probes(state, |role| match filter.kind {
                Some(StorageKind::Source) => role == DaemonRole::Srcstore,
                Some(StorageKind::Repository) => role == DaemonRole::Repostore,
                None => matches!(role, DaemonRole::Srcstore | DaemonRole::Repostore),
            })
            .await;
            let volumes = reports
                .into_iter()
                .filter_map(|(_, report)| report.ok()?.storage_volume)
                .collect::<Vec<_>>();
            let mut snapshot = diag
                .storage(filter, after, limit, &volumes)
                .await
                .map_err(status)?;
            for row in &mut snapshot.data {
                row.source.observed_at = row.source.observed_at.map(utc);
            }
            let next = snapshot.next_cursor.map(|id| id.to_string());
            respond(snapshot, true, next)
        }
        Read::Failures(job, offset, search) => {
            let evidence = timeout(LOOKUP_TIMEOUT, backend.jobs.diagnostic_attempt(job))
                .await
                .map_err(|_| UNAVAILABLE)?
                .map_err(|_| UNAVAILABLE)?
                .ok_or(MISSING)?;
            check_project(state, subject, evidence.prpa.project()).await?;
            let mut snapshot = diag.failures(job, offset, search).await.map_err(status)?;
            let limit = limit as usize;
            if snapshot.data.markers.len() > limit {
                snapshot.data.markers.truncate(limit);
                let offset = snapshot.data.markers[limit - 1].end_offset;
                snapshot.data.scanned_to = offset;
                snapshot.data.state = FailureLogState::More;
                snapshot.next_cursor = Some(offset);
            }
            let next = snapshot.next_cursor.map(|offset| offset.to_string());
            respond(snapshot, true, next)
        }
        Read::Metrics(component, window) => {
            let snapshot = diag.metrics(component, window).await;
            let ready = snapshot
                .sources
                .iter()
                .any(|source| source.state != SourceState::Unavailable);
            respond(snapshot, ready, None)
        }
    }
}

async fn check_project(
    state: &AppState,
    subject: &Subject,
    project: &ProjectName,
) -> Result<(), StatusCode> {
    timeout(LOOKUP_TIMEOUT, async {
        let mut conn = state.pool.acquire().await.map_err(|_| UNAVAILABLE)?;
        subject
            .project_snapshot(&mut conn, project)
            .await
            .map(drop)
            .map_err(|error| match error {
                Denial::Unavailable => UNAVAILABLE,
                _ => MISSING,
            })
    })
    .await
    .map_err(|_| UNAVAILABLE)?
}

async fn probes(
    state: &AppState,
    matches_role: impl Fn(DaemonRole) -> bool,
) -> Vec<(&Target, Result<Report, ProbeFailure>)> {
    match &state.component_probes {
        Some(probes) => {
            probes
                .collect_matching(Instant::now() + PROBE_TIMEOUT, |target| {
                    target.daemon_role().is_some_and(&matches_role)
                })
                .await
        }
        None => Vec::new(),
    }
}

fn daemon_ready(sources: &[Source], roles: &[DaemonHealth]) -> bool {
    // The backend reports internal_status as unavailable when *any* probe fails.
    // A successful probe still makes this a useful partial response.
    sources
        .iter()
        .any(|source| source.name == "daemon_heartbeat" && source.state != SourceState::Unavailable)
        || roles.iter().any(|role| {
            role.status_probes
                .is_some_and(|probes| probes.healthy > 0 || probes.degraded > 0)
        })
}

fn status(error: DiagnosticError) -> StatusCode {
    match error {
        DiagnosticError::InvalidInput => INVALID,
        DiagnosticError::NotFound => MISSING,
        _ => UNAVAILABLE,
    }
}

fn utc(value: OffsetDateTime) -> OffsetDateTime {
    value.to_offset(UtcOffset::UTC)
}

pub(super) fn timestamp(value: OffsetDateTime) -> Result<String, StatusCode> {
    utc(value)
        .format(&Rfc3339)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn respond<T: Serialize, C>(
    snapshot: Snapshot<T, C>,
    available: bool,
    next: Option<String>,
) -> Result<Response, StatusCode> {
    response(
        snapshot.as_of,
        &snapshot.sources,
        snapshot.partial,
        snapshot.data,
        available,
        next,
    )
}

fn response(
    as_of: OffsetDateTime,
    sources: &[Source],
    partial: bool,
    result: impl Serialize,
    available: bool,
    next: Option<String>,
) -> Result<Response, StatusCode> {
    let result = serde_json::to_value(result).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let sources = sources
        .iter()
        .map(|source| {
            Ok(json!({
                "name": source.name,
                "state": source.state,
                "observed_at": source.observed_at.map(timestamp).transpose()?,
            }))
        })
        .collect::<Result<Vec<_>, StatusCode>>()?;
    Ok((
        if available {
            StatusCode::OK
        } else {
            UNAVAILABLE
        },
        json!({"as_of": timestamp(as_of)?, "sources": sources, "partial": partial, "result": result}),
        next,
    ))
}

pub(super) fn unavailable(source: &str) -> Result<Response, StatusCode> {
    Ok((
        UNAVAILABLE,
        json!({
            "as_of": timestamp(OffsetDateTime::now_utc())?,
            "sources": [{"name": source, "observed_at": null, "state": SourceState::Unavailable}],
            "partial": true,
            "result": null,
        }),
        None,
    ))
}

fn explain_result(explain: &Explain) -> Value {
    let reasons = explain
        .reasons
        .iter()
        .filter_map(reason_result)
        .collect::<Vec<_>>();
    json!({
        "rev": explain.rev,
        "input_version": explain.input_version,
        "result_code": explain.result_code,
        "epoch": explain.epoch,
        "truncated": explain.truncated || reasons.len() != explain.reasons.len(),
        "reasons": reasons,
        "job": explain.job,
        "current_buildinfo": explain.current_buildinfo,
    })
}

fn reason_result(reason: &SchedulerReason) -> Option<Value> {
    match reason {
        SchedulerReason::BlockedBy {
            repository_id,
            package,
        } => Some(json!({
            "kind": "blocked_by",
            "repository_id": repository_id,
            "package": package,
        })),
        SchedulerReason::MissingProvider {
            capability,
            constraint,
        } => Some(json!({
            "kind": "missing_provider",
            "capability": dependency_text(capability, "capability", 200),
            "constraint": constraint.as_deref().map(|value| dependency_text(value, "constraint", 128)),
        })),
        _ => None,
    }
}

// Package-controlled evidence must pass the RFC-0007 allowlist or be aliased.
// Keep the wire grammar aligned with obsr-mcp's independent validation.
fn dependency_text<'a>(value: &'a str, kind: &str, max: usize) -> Cow<'a, str> {
    if !value.is_empty()
        && value.len() <= max
        && !value.contains("//")
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b" ._+-~^:/(),<>=!*".contains(&byte))
    {
        Cow::Borrowed(value)
    } else {
        Cow::Owned(alias(kind, value))
    }
}

fn alias(kind: &str, value: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(kind);
    digest.update([0]);
    digest.update(value);
    let mut alias = String::with_capacity(kind.len() + 44);
    alias.push_str(kind);
    alias.push('-');
    BASE64_URL_SAFE_NO_PAD.encode_string(digest.finalize(), &mut alias);
    alias
}

// Architecture and repository names have broader compatibility grammars than
// ordinary OBS project/package identifiers. Do not echo address-like names.
fn safe_identifier<T: AsRef<str> + FromStr>(name: &mut T, kind: &str) -> Result<(), StatusCode> {
    let value = name.as_ref();
    if !value
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._-+".contains(&byte))
    {
        *name = alias(kind, value)
            .parse()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    Ok(())
}

fn get<'a>(params: &'a Params, key: &str) -> Option<&'a str> {
    params.get(key).map(String::as_str)
}

fn required<T: FromStr>(value: Option<&str>) -> Result<T, StatusCode> {
    optional(value)?.ok_or(INVALID)
}

fn optional<T: FromStr>(value: Option<&str>) -> Result<Option<T>, StatusCode> {
    value
        .map(|raw| raw.parse().map_err(|_| INVALID))
        .transpose()
}

fn wire_enum<T: DeserializeOwned>(value: Option<&str>) -> Result<Option<T>, StatusCode> {
    value
        .map(|raw| {
            T::deserialize(serde::de::value::StrDeserializer::<serde::de::value::Error>::new(raw))
                .map_err(|_| INVALID)
        })
        .transpose()
}

fn decimal<T: FromStr>(value: &str) -> Result<T, StatusCode> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(INVALID);
    }
    value.parse().map_err(|_| INVALID)
}

fn positive(value: &str) -> Result<i64, StatusCode> {
    let id = decimal(value)?;
    (id > 0).then_some(id).ok_or(INVALID)
}

fn positive_attempt(value: &str) -> Result<Attempt, StatusCode> {
    let attempt: i32 = decimal(value)?;
    if attempt == 0 {
        return Err(INVALID);
    }
    Ok(Attempt::new(attempt as u32))
}

fn optional_positive(value: Option<&str>) -> Result<Option<i64>, StatusCode> {
    value.map(positive).transpose()
}

fn marker_label(value: &str) -> Result<&str, StatusCode> {
    match value {
        "rpm_script_exit"
        | "compiler_error"
        | "linker_error"
        | "command_failed"
        | "out_of_memory"
        | "no_space"
        | "error"
        | "%prep"
        | "%generate_buildrequires"
        | "%build"
        | "%install"
        | "%check"
        | "%clean" => Ok(value),
        _ => Err(INVALID),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use obsr_model::types::RepoName;

    #[test]
    fn failure_filters_are_bounded_and_cursor_takes_precedence_over_start() {
        let mut params = Params::from([
            ("job_id".into(), "12".into()),
            ("attempt".into(), "2".into()),
            ("offset".into(), "10".into()),
            ("q".into(), "%build".into()),
        ]);
        assert!(matches!(
            Read::parse(DiagnosticAdapter::Failures, &params, Some("30")),
            Ok(Read::Failures(job, 30, Some("%build"))) if job.id.get() == 12 && job.attempt.get() == 2
        ));
        for value in ["signed-url-secret", "failed", "%b", "OOM", ""] {
            params.insert("q".into(), value.into());
            assert!(matches!(
                Read::parse(DiagnosticAdapter::Failures, &params, None),
                Err(INVALID)
            ));
        }
        params.remove("q");
        for value in ["0", "-1", "+1", "2147483648"] {
            params.insert("attempt".into(), value.into());
            assert!(matches!(
                Read::parse(DiagnosticAdapter::Failures, &params, None),
                Err(INVALID)
            ));
        }
    }

    #[test]
    fn metrics_filters_are_enums_not_expressions() {
        let mut params = Params::from([
            ("component".into(), "queue".into()),
            ("window".into(), "15m".into()),
        ]);
        assert!(matches!(
            Read::parse(DiagnosticAdapter::Metrics, &params, None),
            Ok(Read::Metrics(
                MetricComponent::Queue,
                MetricWindow::FifteenMinutes
            ))
        ));
        params.insert("window".into(), "15m) or up".into());
        assert!(matches!(
            Read::parse(DiagnosticAdapter::Metrics, &params, None),
            Err(INVALID)
        ));
    }

    #[test]
    fn unsafe_identifiers_become_distinct_stable_aliases() {
        let raw = "person@example.org";
        let mut repo: RepoName = raw.parse().unwrap();
        safe_identifier(&mut repo, "repository").unwrap();
        assert_eq!(repo.as_str(), alias("repository", raw));
        assert!(!repo.as_str().contains(raw));
        assert_ne!(alias("worker", raw), alias("pool", raw));
        let mut arch: Arch = "x86_64".parse().unwrap();
        safe_identifier(&mut arch, "arch").unwrap();
        assert_eq!(arch.as_str(), "x86_64");
    }

    #[test]
    fn missing_provider_retains_allowed_dependency_evidence() {
        let reason = SchedulerReason::MissingProvider {
            capability: "absent".into(),
            constraint: Some(">= 2".into()),
        };
        assert_eq!(
            reason_result(&reason),
            Some(json!({"kind": "missing_provider", "capability": "absent", "constraint": ">= 2"}))
        );
        for value in [
            "perl(Foo::Bar)",
            "/usr/bin/perl",
            "libfoo.so.1()(64bit)",
            "(a or b)",
            ":any >= 1",
            &"a".repeat(200),
        ] {
            let reason = SchedulerReason::MissingProvider {
                capability: value.into(),
                constraint: None,
            };
            assert_eq!(
                reason_result(&reason),
                Some(json!({"kind": "missing_provider", "capability": value, "constraint": null}))
            );
        }
        assert_eq!(
            dependency_text(&"1".repeat(128), "constraint", 128),
            "1".repeat(128)
        );
    }

    #[test]
    fn missing_provider_aliases_unsafe_dependency_evidence() {
        let raw = "https://example.org?signature=secret";
        let reason = SchedulerReason::MissingProvider {
            capability: raw.into(),
            constraint: Some(raw.into()),
        };
        assert_eq!(
            reason_result(&reason),
            Some(json!({
                "kind": "missing_provider",
                "capability": alias("capability", raw),
                "constraint": alias("constraint", raw),
            }))
        );
        for value in [
            "",
            "https://example.org",
            "pkg?a",
            "a&b",
            "a@b",
            "a%b",
            "a'b",
            "a\"b",
            "a\\b",
            "a\nb",
            "café",
            &"a".repeat(201),
        ] {
            assert_eq!(
                dependency_text(value, "capability", 200),
                alias("capability", value)
            );
        }
        let long_constraint = "1".repeat(129);
        assert_eq!(
            dependency_text(&long_constraint, "constraint", 128),
            alias("constraint", &long_constraint)
        );
        assert_ne!(
            alias("capability", raw).split_once('-').unwrap().1,
            alias("constraint", raw).split_once('-').unwrap().1
        );
    }

    #[test]
    fn unavailable_provenance_preserves_unknown_evidence() {
        let (status, body, next) = unavailable("prometheus").unwrap();
        assert_eq!(status, UNAVAILABLE);
        assert!(next.is_none());
        assert!(
            body["as_of"]
                .as_str()
                .is_some_and(|date| date.ends_with('Z'))
        );
        assert_eq!(
            body["sources"][0],
            json!({
                "name": "prometheus", "state": "unavailable", "observed_at": null,
            })
        );
        assert_eq!(body["partial"], true);
        assert!(body["result"].is_null());
    }
}
