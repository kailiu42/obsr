//! Database reads for target discovery, scheduling, and dispatch scoring.

use std::collections::BTreeMap;

use obsr_model::types::{
    Arch, BlockMode, BuildOutcome, JobId, LinkedBuildMode, MultibuildName, PackageName,
    ProjectKind, ProjectName, Prp, RebuildMode, RepoName, Rev, SrcMd5, VRev, WaitReason,
};
use obsr_model::yocto::YoctoRole;
use sqlx::PgConnection;
use time::OffsetDateTime;

use super::jobs::{BuildJobState, CancelMode, JobAttempt, from_db_attempt};
use super::{BuildError, Target};
use crate::source::meta::{self, FlagSpec, MetaError, RepositoryPathKind};
use crate::source::prjconf::{
    PgProjectConfigs, ProjectConfigError, ProjectConfigRepository, ProjectConfigRevision,
};
use crate::source::projects::LinkRevisionMode;

/// Reads the PostgreSQL wall clock used for `build_meta.updated_at`, even inside a transaction.
///
/// # Errors
/// Returns a [`BuildError`] if the clock query fails.
pub async fn database_time(conn: &mut PgConnection) -> Result<OffsetDateTime, BuildError> {
    Ok(sqlx::query_scalar!(r#"SELECT clock_timestamp() AS "now!""#)
        .fetch_one(conn)
        .await?)
}

/// One live repository configured for the scheduler's architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SchedulingTarget {
    /// Durable repository and scheduler architecture.
    pub target: Target,
    /// Durable identity of the owning project.
    pub project_id: i64,
    /// Name of the owning project.
    pub project: ProjectName,
    /// Maintenance classification of the project.
    pub project_kind: ProjectKind,
    /// Installed Yocto role of the project, if any.
    pub yocto_role: Option<YoctoRole>,
    /// Repository storage shard of the owning project.
    pub repo_shard_id: i64,
    /// Name of the repository within the project.
    pub repository: RepoName,
    /// How far source changes propagate rebuilds.
    pub rebuild: Option<RebuildMode>,
    /// Which unfinished dependencies block builds.
    pub block: Option<BlockMode>,
    /// Which packages inherited via project links are built.
    pub linked_build: Option<LinkedBuildMode>,
    /// Repository paths and host systems, preserving declaration order within each kind.
    pub paths: Vec<SchedulingPath>,
    /// All configured architectures in declaration order.
    pub architectures: Vec<Arch>,
}

/// A repository dependency, including its durable identity even if it is not schedulable.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SchedulingPath {
    /// How the repository uses the dependency.
    pub kind: RepositoryPathKind,
    /// Durable ID of the referenced repository.
    pub repository_id: i64,
    /// Name of the referenced project and repository.
    pub target: Prp,
}

/// Source and configuration inputs needed to schedule packages from one project.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProjectBuildInputs {
    /// Durable identity of the project.
    pub project_id: i64,
    /// Name of the project.
    pub project: ProjectName,
    /// Maintenance classification of the project.
    pub project_kind: ProjectKind,
    /// Source storage shard of the project.
    pub src_shard_id: i64,
    /// Whether the project itself has an SCM source registration.
    pub project_scmsync: bool,
    /// Linked projects in declaration order.
    pub links: Vec<SchedulingProjectLink>,
    /// Latest configuration revision; empty content records a deletion.
    pub prjconf: Option<ProjectConfigRevision>,
    /// Unevaluated project-level scheduling flags in declaration order.
    pub flags: Vec<FlagSpec>,
    /// Live source packages in package ID order.
    pub packages: Vec<PackageBuildInput>,
}

/// A declared project link with the stable identity of the referenced project.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SchedulingProjectLink {
    /// Durable identity of the referenced project.
    pub project_id: i64,
    /// Name of the referenced project.
    pub project: ProjectName,
    /// How revisions from the referenced project are inherited.
    pub vrevmode: LinkRevisionMode,
}

/// A live package and the inputs for scheduling its latest source.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackageBuildInput {
    /// Durable identity of the package.
    pub package_id: i64,
    /// Case-sensitive package name within this project.
    pub package: PackageName,
    /// Latest committed revision, absent for a package without source history.
    pub revision: Option<PackageBuildRevision>,
    /// Pending or failed update of this package's own SCM source, if stale.
    pub source_update: Option<SourceUpdateState>,
    /// Unevaluated package-level scheduling flags in declaration order.
    pub flags: Vec<FlagSpec>,
}

/// The status of an outstanding update to a package's SCM source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceUpdateState {
    /// The update is queued or running.
    Pending,
    /// The update failed.
    Failed,
}

/// The latest committed source revision of a package.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PackageBuildRevision {
    /// Revision number within the package.
    pub rev: Rev,
    /// Per-version check-in identifier, if recorded.
    pub vrev: Option<VRev>,
    /// Unexpanded source tree checksum.
    pub srcmd5: SrcMd5,
    /// Source package version, if recorded.
    pub version: Option<String>,
    /// Timestamp of the source revision.
    pub time: OffsetDateTime,
    /// Whether the unexpanded tree contains a `_link` declaration file.
    pub has_link: bool,
}

/// One job that has not yet reached a terminal state for a build target.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct TargetJob {
    /// Durable job identity and current attempt.
    pub job: JobAttempt,
    /// Source package, including its build flavor if applicable.
    pub package_name: MultibuildName,
    /// Current state in the dispatch and import pipeline.
    pub state: BuildJobState,
    /// Why no worker matched this job, if it is still scheduled and has been classified.
    pub wait_reason: Option<WaitReason>,
    /// Seconds until the first eligible worker's exclusion expires, if all are cooling down.
    pub badhost_wait_seconds: Option<i64>,
    /// Source checksum selected for the build.
    pub srcmd5: SrcMd5,
    /// OBS backend job name.
    pub job_name: String,
    /// Outstanding cancellation request, if any.
    pub cancel_mode: Option<CancelMode>,
    /// Worker identity recorded on the job, if any.
    pub worker_id: Option<String>,
    /// Time the job became ready for dispatch.
    pub ready_at: OffsetDateTime,
    /// Committed build outcome, if any.
    pub result: Option<BuildOutcome>,
}

/// The dispatcher's classification of why no worker can run a scheduled job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitDiagnostic {
    /// No worker meets the architecture, policy, or capacity requirements.
    Other(WaitReason),
    /// Every eligible worker has an active bad-host exclusion, keyed by worker ID and generation.
    Badhost(BTreeMap<String, i64>),
}

impl From<WaitReason> for WaitDiagnostic {
    fn from(reason: WaitReason) -> Self {
        Self::Other(reason)
    }
}

/// A queued job and the inputs needed to recompute its dispatch priority.
#[derive(Debug, Clone, PartialEq)]
#[non_exhaustive]
pub struct ScoringJob {
    /// Durable job identity.
    pub id: JobId,
    /// Destination repository.
    pub repository_id: i64,
    /// Project that owns the destination repository.
    pub project_id: i64,
    /// Time the job became ready for dispatch.
    pub ready_at: OffsetDateTime,
    /// Human-readable scheduling reason, if recorded.
    pub reason: Option<String>,
    /// Current priority; jobs with higher scores dispatch first.
    pub dispatch_score: f64,
}

/// Timing from an imported build attempt for dispatch load accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RecentBuild {
    /// Historical project and repository names, even if removed since the attempt.
    pub prp: Prp,
    /// Time the worker started the build, if recorded.
    pub started_at: Option<OffsetDateTime>,
    /// Time the attempt finished.
    pub finished_at: OffsetDateTime,
}

/// Lists the live repositories configured for `arch` in repository ID order.
///
/// A dependency path remains visible if its destination is not configured for
/// `arch` or its owning project is deleted. Call this within a
/// `REPEATABLE READ READ ONLY` transaction when a consistent snapshot is needed.
///
/// # Errors
///
/// Returns an error if a query fails or a stored identifier or setting is invalid.
pub async fn list_scheduling_targets(
    conn: &mut PgConnection,
    arch: &Arch,
) -> Result<Vec<SchedulingTarget>, BuildError> {
    let targets = sqlx::query!(
        r#"SELECT repo.id AS repository_id, repo.name AS repository, repo.rebuild, repo.block,
                  repo.linkedbuild, project.id AS project_id, project.name AS project,
                  project.kind AS project_kind, project.repo_shard_id, yocto.role AS "yocto_role?",
                  ARRAY(SELECT arch FROM repository_architectures
                        WHERE repository_id = repo.id ORDER BY position) AS "architectures!"
           FROM repository_architectures ra
           JOIN repositories repo ON repo.id = ra.repository_id
           JOIN projects project ON project.id = repo.project_id
           LEFT JOIN yocto_projects yocto ON yocto.project_id = project.id
           WHERE ra.arch = $1 AND project.deleted_at IS NULL
           ORDER BY repo.id"#,
        arch.as_str(),
    )
    .fetch_all(&mut *conn)
    .await?;
    if targets.is_empty() {
        return Ok(Vec::new());
    }

    let repository_ids: Vec<_> = targets.iter().map(|row| row.repository_id).collect();
    let mut paths = sqlx::query!(
        "SELECT path.repository_id, path.kind, path.target_repository_id,
                project.name AS target_project, repo.name AS target_repository
         FROM repository_paths path
         JOIN repositories repo ON repo.id = path.target_repository_id
         JOIN projects project ON project.id = repo.project_id
         WHERE path.repository_id = ANY($1)
         ORDER BY path.repository_id, path.kind DESC, path.position",
        &repository_ids,
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .peekable();

    targets
        .into_iter()
        .map(|row| {
            let mut target_paths = Vec::new();
            while let Some(path) = paths.next_if(|path| path.repository_id == row.repository_id) {
                target_paths.push(SchedulingPath {
                    kind: RepositoryPathKind::from_wire(path.kind).map_err(meta_error)?,
                    repository_id: path.target_repository_id,
                    target: Prp::new(
                        path.target_project.try_into()?,
                        path.target_repository.try_into()?,
                    ),
                });
            }
            Ok(SchedulingTarget {
                target: Target {
                    repository_id: row.repository_id,
                    arch: arch.clone(),
                },
                project_id: row.project_id,
                project: row.project.try_into()?,
                project_kind: serde_json::from_value(row.project_kind.into())?,
                yocto_role: row
                    .yocto_role
                    .as_deref()
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| BuildError::InvalidInput)?,
                repo_shard_id: row.repo_shard_id,
                repository: row.repository.try_into()?,
                rebuild: row
                    .rebuild
                    .map(|value| serde_json::from_value(value.into()))
                    .transpose()?,
                block: row
                    .block
                    .map(|value| serde_json::from_value(value.into()))
                    .transpose()?,
                linked_build: row
                    .linkedbuild
                    .map(|value| serde_json::from_value(value.into()))
                    .transpose()?,
                paths: target_paths,
                architectures: row
                    .architectures
                    .into_iter()
                    .map(Arch::try_from)
                    .collect::<Result<_, _>>()?,
            })
        })
        .collect()
}

/// Reads the source and configuration snapshot of a live project in bulk.
///
/// Returns `None` for a missing or deleted project. Call this within a
/// `REPEATABLE READ READ ONLY` transaction when a consistent snapshot is needed.
///
/// # Errors
///
/// Returns an error if a query fails or stored configuration or metadata is invalid.
pub async fn load_project_build_inputs(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<Option<ProjectBuildInputs>, BuildError> {
    let Some(project) = sqlx::query!(
        r#"SELECT project.name, project.kind, project.src_shard_id,
                  EXISTS (
                      SELECT FROM scm_sources source
                      WHERE source.project_id = project.id AND source.package_id IS NULL
                  ) AS "project_scmsync!"
           FROM projects project WHERE project.id = $1 AND project.deleted_at IS NULL"#,
        project_id,
    )
    .fetch_optional(&mut *conn)
    .await?
    else {
        return Ok(None);
    };

    let links = load_project_links(conn, project_id).await?;
    let prjconf =
        PgProjectConfigs
            .get(conn, project_id, None)
            .await
            .map_err(|error| match error {
                ProjectConfigError::Database(error) => BuildError::Database(error),
                ProjectConfigError::InvalidStoredValue(error) => BuildError::Name(error),
                other => sqlx::Error::Decode(Box::new(other)).into(),
            })?;
    let (flags, packages) = load_packages_and_flags(conn, project_id).await?;

    Ok(Some(ProjectBuildInputs {
        project_id,
        project: project.name.try_into()?,
        project_kind: serde_json::from_value(project.kind.into())?,
        src_shard_id: project.src_shard_id,
        project_scmsync: project.project_scmsync,
        links,
        prjconf,
        flags,
        packages,
    }))
}

/// Explicit check rules at the project and package layers, in stored order.
#[derive(Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckRules {
    /// Rules of the project owning the build target.
    pub project: Vec<FlagSpec>,
    /// Rules of the source package (the parent for a multibuild target).
    pub package: Vec<FlagSpec>,
}

/// Reads both check rule layers from one PostgreSQL statement snapshot.
///
/// Use the enqueue transaction's connection. Pass the resolved source package
/// ID, even if it belongs to a linked project, or `None` for project rules
/// alone. Missing or deleted owners contribute no rules.
///
/// # Errors
///
/// Returns an error if the query fails or a stored rule is invalid.
pub async fn load_check_rules(
    conn: &mut PgConnection,
    project_id: i64,
    source_package_id: Option<i64>,
) -> Result<CheckRules, BuildError> {
    let rows = sqlx::query!(
        r#"SELECT kind AS "kind!", state AS "state!", repository, arch, package AS "package!" FROM (
               SELECT flag.kind, flag.state, flag.repository, flag.arch, flag.position,
                      false AS package
               FROM flags flag
               JOIN projects project ON project.id = flag.project_id
               WHERE flag.project_id = $1 AND flag.package_id IS NULL
                 AND flag.kind = 'check' AND project.deleted_at IS NULL
               UNION ALL
               SELECT flag.kind, flag.state, flag.repository, flag.arch, flag.position,
                      true AS package
               FROM packages source
               JOIN projects project ON project.id = source.project_id
               JOIN flags flag ON flag.package_id = source.id AND flag.project_id = project.id
               WHERE source.id = $2 AND flag.kind = 'check'
                 AND source.deleted_at IS NULL AND project.deleted_at IS NULL
           ) rules ORDER BY package, position"#,
        project_id,
        source_package_id,
    )
    .fetch_all(conn)
    .await?;

    let mut rules = CheckRules::default();
    for row in rows {
        let flag =
            meta::decode_flag(row.kind, row.state, row.repository, row.arch).map_err(meta_error)?;
        if row.package {
            rules.package.push(flag);
        } else {
            rules.project.push(flag);
        }
    }
    Ok(rules)
}

/// Reads explicit package-level `Publish` and `SourceAccess` rules in stored position order.
///
/// Returns `None` for a missing or deleted project. Packages without matching rules
/// are omitted, so a live project can return an empty map. The read uses one
/// statement on the supplied connection and sees its uncommitted changes.
///
/// # Errors
///
/// Returns an error if the query fails or a stored package name or rule is invalid.
pub async fn load_package_publication_flags(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<Option<BTreeMap<PackageName, Vec<FlagSpec>>>, BuildError> {
    let rows = sqlx::query!(
        r#"SELECT rules.name AS "package?", rules.kind AS "kind?",
                  rules.state AS "state?", rules.repository, rules.arch
           FROM projects project
           LEFT JOIN (
               SELECT package.project_id, package.name, flag.kind, flag.state,
                      flag.repository, flag.arch, flag.position
               FROM packages package
               JOIN flags flag ON flag.project_id = package.project_id AND flag.package_id = package.id
               WHERE package.deleted_at IS NULL AND flag.kind IN ('publish', 'sourceaccess')
           ) rules ON rules.project_id = project.id
           WHERE project.id = $1 AND project.deleted_at IS NULL
           ORDER BY rules.name, rules.position"#,
        project_id,
    )
    .fetch_all(conn)
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }

    let mut packages = BTreeMap::<_, Vec<_>>::new();
    for row in rows {
        // Only the unmatched row of a live project lacks these three fields.
        if let (Some(package), Some(kind), Some(state)) = (row.package, row.kind, row.state) {
            let (package, flag) =
                decode_package_publication_flag(package, kind, state, row.repository, row.arch)?;
            packages.entry(package).or_default().push(flag);
        }
    }
    Ok(Some(packages))
}

fn decode_package_publication_flag(
    package: String,
    kind: String,
    state: String,
    repository: Option<String>,
    arch: Option<String>,
) -> Result<(PackageName, FlagSpec), BuildError> {
    Ok((
        package.try_into()?,
        meta::decode_flag(kind, state, repository, arch).map_err(meta_error)?,
    ))
}

async fn load_project_links(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<Vec<SchedulingProjectLink>, BuildError> {
    sqlx::query!(
        "SELECT link.linked_project_id, project.name, link.vrevmode
         FROM project_links link
         JOIN projects project ON project.id = link.linked_project_id
         WHERE link.project_id = $1 ORDER BY link.position",
        project_id,
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(|row| {
        Ok(SchedulingProjectLink {
            project_id: row.linked_project_id,
            project: row.name.try_into()?,
            vrevmode: match row.vrevmode.as_str() {
                "standard" => LinkRevisionMode::Standard,
                "unextend" => LinkRevisionMode::Unextend,
                "extend" => LinkRevisionMode::Extend,
                _ => return Err(BuildError::InvalidInput),
            },
        })
    })
    .collect()
}

async fn load_packages_and_flags(
    conn: &mut PgConnection,
    project_id: i64,
) -> Result<(Vec<FlagSpec>, Vec<PackageBuildInput>), BuildError> {
    let packages = sqlx::query!(
        r#"SELECT package.id, package.name, latest.rev AS "rev?", latest.vrev,
                  latest.srcmd5 AS "srcmd5?", latest.version, latest.time AS "time?",
                  source.state AS "source_state?",
                  EXISTS (
                      SELECT FROM source_tree_entries
                      WHERE package_id = package.id AND srcmd5 = latest.srcmd5 AND name = '_link'
                  ) AS "has_link!"
           FROM packages package
           LEFT JOIN scm_sources source ON source.project_id = package.project_id
               AND source.package_id = package.id AND source.stale
           LEFT JOIN LATERAL (
               SELECT rev, vrev, srcmd5, version, time FROM source_revisions
               WHERE package_id = package.id ORDER BY rev DESC LIMIT 1
           ) latest ON true
           WHERE package.project_id = $1 AND package.deleted_at IS NULL
           ORDER BY package.id"#,
        project_id,
    )
    .fetch_all(&mut *conn)
    .await?;

    let package_ids: Vec<_> = packages.iter().map(|row| row.id).collect();
    let mut flags = sqlx::query!(
        "SELECT package_id, kind, state, repository, arch FROM flags
         WHERE project_id = $1 AND (package_id IS NULL OR package_id = ANY($2))
           AND kind IN ('build', 'lock', 'useforbuild', 'publish', 'debuginfo')
         ORDER BY package_id NULLS FIRST, position",
        project_id,
        &package_ids,
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .peekable();

    let mut project_flags = Vec::new();
    while let Some(flag) = flags.next_if(|flag| flag.package_id.is_none()) {
        project_flags.push(
            meta::decode_flag(flag.kind, flag.state, flag.repository, flag.arch)
                .map_err(meta_error)?,
        );
    }

    let packages = packages
        .into_iter()
        .map(|row| {
            let mut package_flags = Vec::new();
            while let Some(flag) = flags.next_if(|flag| flag.package_id == Some(row.id)) {
                package_flags.push(
                    meta::decode_flag(flag.kind, flag.state, flag.repository, flag.arch)
                        .map_err(meta_error)?,
                );
            }
            let revision = row
                .rev
                .zip(row.srcmd5)
                .zip(row.time)
                .map(
                    |((rev, srcmd5), time)| -> Result<PackageBuildRevision, BuildError> {
                        Ok(PackageBuildRevision {
                            rev: Rev::new(rev.cast_unsigned()),
                            vrev: row.vrev.map(VRev::from),
                            srcmd5: srcmd5.try_into()?,
                            version: row.version,
                            time,
                            has_link: row.has_link,
                        })
                    },
                )
                .transpose()?;
            Ok(PackageBuildInput {
                package_id: row.id,
                package: row.name.try_into()?,
                revision,
                source_update: match row.source_state.as_deref() {
                    Some("pending" | "running") => Some(SourceUpdateState::Pending),
                    Some("failed") => Some(SourceUpdateState::Failed),
                    _ => None,
                },
                flags: package_flags,
            })
        })
        .collect::<Result<_, BuildError>>()?;
    Ok((project_flags, packages))
}

fn meta_error(error: MetaError) -> BuildError {
    match error {
        MetaError::InvalidName(error) => BuildError::Name(error),
        MetaError::InvalidSetting(error) => BuildError::Encoding(error),
        other => sqlx::Error::Decode(Box::new(other)).into(),
    }
}

/// Lists scheduled, dispatched, building, signing, and finished package jobs for a target.
///
/// # Errors
///
/// Returns an error if the query fails or a stored job value is invalid.
pub async fn list_target_jobs(
    conn: &mut PgConnection,
    target: &Target,
) -> Result<Vec<TargetJob>, BuildError> {
    sqlx::query!(
        "SELECT id, attempt, package_name, state, srcmd5, job_name, cancel_mode, worker_id,
                ready_at, result, CASE WHEN state = 'scheduled' THEN wait_reason END AS wait_reason,
                CASE WHEN state = 'scheduled' AND badhost_wait_workers IS NOT NULL
                     THEN badhost_wait_seconds(
                         badhosts, badhost_generations, badhost_wait_workers, badhost_wait_checked_at
                     ) END AS badhost_wait_seconds
         FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND kind = 'package'
           AND state IN ('scheduled', 'dispatched', 'building', 'signing', 'finished')
         ORDER BY package_name, id",
        target.repository_id,
        target.arch.as_str(),
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(|row| {
        Ok(TargetJob {
            job: from_db_attempt(row.id, row.attempt)?,
            package_name: row.package_name.try_into()?,
            state: BuildJobState::parse(&row.state)?,
            wait_reason: row
                .wait_reason
                .as_deref()
                .and_then(|reason| reason.parse().ok()),
            badhost_wait_seconds: row.badhost_wait_seconds,
            srcmd5: row.srcmd5.try_into()?,
            job_name: row.job_name,
            cancel_mode: row
                .cancel_mode
                .as_deref()
                .map(CancelMode::parse)
                .transpose()?,
            worker_id: row.worker_id,
            ready_at: row.ready_at,
            result: row.result.map(BuildOutcome::from),
        })
    })
    .collect()
}

/// Lists package jobs awaiting dispatch on `arch`, with their current scores.
///
/// # Errors
///
/// Returns a database error if the query fails.
pub async fn list_scheduled_for_scoring(
    conn: &mut PgConnection,
    arch: &Arch,
) -> Result<Vec<ScoringJob>, BuildError> {
    Ok(sqlx::query!(
        "SELECT job.id, job.repository_id, repo.project_id, job.ready_at, job.reason,
                job.dispatch_score
         FROM build_jobs job
         JOIN repositories repo ON repo.id = job.repository_id
         WHERE job.arch = $1 AND job.kind = 'package' AND job.state = 'scheduled'
         ORDER BY job.dispatch_score DESC, job.id",
        arch.as_str(),
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(|row| ScoringJob {
        id: JobId::new(row.id),
        repository_id: row.repository_id,
        project_id: row.project_id,
        ready_at: row.ready_at,
        reason: row.reason,
        dispatch_score: row.dispatch_score,
    })
    .collect())
}

/// Lists historical attempts on `arch` that finished at or after `since`.
///
/// Attempts without a recorded start are returned with `started_at: None`.
///
/// # Errors
///
/// Returns an error if the query fails or a stored project or repository name is invalid.
pub async fn recent_builds(
    conn: &mut PgConnection,
    arch: &Arch,
    since: OffsetDateTime,
) -> Result<Vec<RecentBuild>, BuildError> {
    sqlx::query!(
        "SELECT project_name, repository_name, started_at, finished_at
         FROM build_job_history
         WHERE arch = $1 AND finished_at >= $2
         ORDER BY finished_at, job_id, attempt",
        arch.as_str(),
        since,
    )
    .fetch_all(conn)
    .await?
    .into_iter()
    .map(|row| {
        Ok(RecentBuild {
            prp: Prp::new(
                row.project_name.try_into()?,
                row.repository_name.try_into()?,
            ),
            started_at: row.started_at,
            finished_at: row.finished_at,
        })
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::{BuildError, decode_package_publication_flag};

    #[test]
    fn publication_flags_reject_invalid_stored_names() {
        for (package, repository) in [("", None), ("pkg", Some(String::new()))] {
            let result = decode_package_publication_flag(
                package.into(),
                "publish".into(),
                "enable".into(),
                repository,
                None,
            );
            assert!(
                matches!(result, Err(BuildError::Name(_))),
                "expected a stored name error for package {package:?}, got {result:?}"
            );
        }
    }

    #[test]
    fn publication_flags_reject_invalid_stored_state() {
        let result = decode_package_publication_flag(
            "pkg".into(),
            "sourceaccess".into(),
            "invalid".into(),
            None,
            None,
        );
        assert!(
            matches!(result, Err(BuildError::Encoding(_))),
            "expected a stored setting error, got {result:?}"
        );
    }
}
