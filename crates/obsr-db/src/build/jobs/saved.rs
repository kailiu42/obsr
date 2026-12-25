use obsr_model::types::{Attempt, MultibuildName, Rev, RevSpec, SrcMd5};
use sqlx::PgConnection;

use super::{BuildError, BuildJobState, JobAttempt, Target, from_db_attempt, producer_base_name};

/// Which saved job of one package incarnation to read.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum SavedBuildInfoSelector<'a> {
    /// The newest saved job by job ID.
    Latest,
    /// The newest job with exactly this source checksum.
    SrcMd5(&'a SrcMd5),
    /// The newest job with exactly this stored revision number.
    Revision(Rev),
    /// One job and an attempt in `1..=current`, or zero while the current attempt is zero.
    /// Every attempt of the same job shares its buildinfo.
    Attempt(JobAttempt),
}

/// Persisted buildinfo and source metadata from a single job snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SavedBuildInfo {
    /// The selected attempt, or the current attempt for non-attempt selectors.
    pub job: JobAttempt,
    /// The current attempt of the job.
    pub current_attempt: Attempt,
    /// The current state of the job, not the state of a historical attempt.
    pub state: BuildJobState,
    /// The bound source package incarnation.
    pub package_id: i64,
    /// The source checksum or Git object ID used to build.
    pub srcmd5: SrcMd5,
    /// The verification checksum or Git object ID, if stored.
    pub verifymd5: Option<SrcMd5>,
    /// The stored source revision, if present.
    pub rev: Option<RevSpec>,
    /// The combined package version and release.
    pub versrel: String,
    /// The build counter within this version and release.
    pub bcnt: i32,
    /// The original worker XML, without reserialization.
    pub buildinfo: String,
}

pub(super) async fn saved_buildinfo(
    connection: &mut PgConnection,
    target: &Target,
    package_id: i64,
    package: &MultibuildName,
    selector: SavedBuildInfoSelector<'_>,
) -> Result<Option<SavedBuildInfo>, BuildError> {
    let (srcmd5, revision, job_id, attempt) = match selector {
        SavedBuildInfoSelector::Latest => (None, None, None, None),
        SavedBuildInfoSelector::SrcMd5(srcmd5) => (Some(srcmd5.as_str()), None, None, None),
        SavedBuildInfoSelector::Revision(rev) => (None, Some(rev.to_string()), None, None),
        SavedBuildInfoSelector::Attempt(job) => {
            let Ok(attempt) = i32::try_from(job.attempt.get()) else {
                return Ok(None);
            };
            (None, None, Some(job.id.get()), Some(attempt))
        }
    };

    let row = sqlx::query!(
        r#"SELECT j.id, j.attempt, j.state, p.package_id, j.srcmd5, j.verifymd5, j.rev,
                  j.versrel, j.bcnt, j.buildinfo AS "buildinfo!"
           FROM build_job_producers p
           JOIN build_jobs j ON j.id = p.job_id
           JOIN packages k ON k.id = p.package_id AND k.deleted_at IS NULL AND k.name = $5
           JOIN repositories r ON r.id = j.repository_id
           JOIN projects pr ON pr.id = r.project_id AND pr.deleted_at IS NULL
           WHERE p.package_id = $1 AND j.repository_id = $2 AND j.arch = $3
             AND j.package_name = $4 AND j.kind = 'package'
             AND ($6::text IS NULL OR j.srcmd5 = $6)
             AND ($7::text IS NULL OR j.rev = $7)
             AND ($8::bigint IS NULL OR (j.id = $8 AND (
                 $9::integer BETWEEN 1 AND j.attempt OR ($9 = 0 AND j.attempt = 0)
             )))
           ORDER BY j.id DESC LIMIT 1"#,
        package_id,
        target.repository_id,
        target.arch.as_str(),
        package.as_str(),
        producer_base_name(package),
        srcmd5,
        revision.as_deref(),
        job_id,
        attempt,
    )
    .fetch_optional(connection)
    .await?;

    row.map(|row| {
        let current = from_db_attempt(row.id, row.attempt)?;
        let job = match selector {
            SavedBuildInfoSelector::Attempt(job) => job,
            _ => current,
        };
        Ok(SavedBuildInfo {
            job,
            current_attempt: current.attempt,
            state: BuildJobState::parse(&row.state)?,
            package_id: row.package_id,
            srcmd5: row.srcmd5.try_into()?,
            verifymd5: row.verifymd5.map(SrcMd5::try_from).transpose()?,
            rev: row.rev.map(RevSpec::try_from).transpose()?,
            versrel: row.versrel,
            bcnt: row.bcnt,
            buildinfo: row.buildinfo,
        })
    })
    .transpose()
}
