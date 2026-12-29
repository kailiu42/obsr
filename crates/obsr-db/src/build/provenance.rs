//! Durable file-level evidence of a build's original source owner.

use obsr_model::types::{MultibuildName, Sha256};
use sqlx::{PgConnection, PgTransaction};

use super::binaries::{BinaryFile, BinaryOrigin};
use super::jobs::{JobAttempt, from_db_attempt};
use super::{BuildError, Target};

/// File facts supplied by a sealed snapshot or a current result index.
#[derive(Debug, Clone, Copy)]
pub struct BinaryEvidence<'a> {
    /// Immutable ID assigned by the result index, not a filename or a package ID.
    pub binary_id: i64,
    /// Stable repository ID and build architecture, not the RPM's own architecture.
    pub target: &'a Target,
    /// The full producer, including its flavor.
    pub producer: &'a MultibuildName,
    /// Digest of the final file bytes, after any signing.
    pub sha256: &'a Sha256,
    /// Length of the final file in bytes.
    pub size: u64,
    /// Recorded build attempt, if the manifest format carries one.
    pub job: Option<JobAttempt>,
}

/// Result of matching one file against the evidence captured at import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProvenanceMatch {
    /// Every supplied fact matches. This is not a check of current permissions or visibility.
    Verified {
        /// Original base source package ID, even if that package has since been deleted.
        package_id: i64,
        /// The winning build attempt, not the signer's attempt.
        job: JobAttempt,
    },
    /// No evidence was ever recorded for this binary ID.
    Missing,
    /// This ID has evidence, but one or more facts conflict.
    Mismatch,
}

/// Read immutable provenance for direct build outputs.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgBinaryProvenance;

impl PgBinaryProvenance {
    /// Verifies a batch in input order, including repeated IDs with different file facts.
    ///
    /// Verify main files, signatures and references separately. Require the same
    /// source package ID and build attempt for files that form one artifact. Never
    /// use a current name, file or job as a fallback for missing evidence.
    ///
    /// # Errors
    ///
    /// Returns a database error if the evidence cannot be read.
    pub async fn verify(
        &self,
        connection: &mut PgConnection,
        evidence: &[BinaryEvidence<'_>],
    ) -> Result<Vec<ProvenanceMatch>, BuildError> {
        if evidence.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<_> = evidence.iter().map(|file| file.binary_id).collect();
        let rows = sqlx::query!(
            r#"SELECT requested.position AS "position!", p.repository_id, p.arch, p.producer,
                      p.package_id, p.job_id, p.job_attempt, p.sha256, p.size
               FROM unnest($1::bigint[]) WITH ORDINALITY AS requested(id, position)
               JOIN binary_provenance p ON p.binary_id = requested.id"#,
            &ids,
        )
        .fetch_all(connection)
        .await?;
        let mut matches = vec![ProvenanceMatch::Missing; evidence.len()];
        for row in rows {
            let index =
                usize::try_from(row.position - 1).expect("position came from the input array");
            let file = &evidence[index];
            let job = from_db_attempt(row.job_id, row.job_attempt)?;
            matches[index] = if row.repository_id == file.target.repository_id
                && row.arch == file.target.arch.as_str()
                && row.producer == file.producer.as_str()
                && row.sha256 == file.sha256.as_str()
                && u64::try_from(row.size) == Ok(file.size)
                && file.job.is_none_or(|expected| expected == job)
            {
                ProvenanceMatch::Verified {
                    package_id: row.package_id,
                    job,
                }
            } else {
                ProvenanceMatch::Mismatch
            };
        }
        Ok(matches)
    }
}

pub(super) async fn record_files(
    tx: &mut PgTransaction<'_>,
    job: JobAttempt,
    files: &[BinaryFile],
) -> Result<(), BuildError> {
    let expected_origin = BinaryOrigin::Job {
        id: job.id,
        attempt: job.attempt,
    };
    let mut names = Vec::with_capacity(files.len());
    let mut digests = Vec::with_capacity(files.len());
    let mut sizes = Vec::with_capacity(files.len());
    for file in files {
        if file.origin != expected_origin {
            return Err(BuildError::Conflict);
        }
        names.push(file.filename.as_str());
        digests.push(file.sha256.as_str());
        sizes.push(i64::try_from(file.size).map_err(|_| BuildError::InvalidInput)?);
    }
    // The importer holds the job and has replaced this result in this transaction.
    // Read coordinates and evidence from those actual rows, not from staging names.
    let complete = sqlx::query_scalar!(
        r#"WITH source AS (
               SELECT j.repository_id, j.arch, j.package_name, j.id, j.attempt, p.package_id
               FROM build_jobs j JOIN build_job_producers p ON p.job_id = j.id
               WHERE j.id = $1
           ), current_files AS MATERIALIZED (
               SELECT b.id AS binary_id, b.repository_id, b.arch, b.package_name AS producer,
                      s.package_id, b.job_id, b.job_attempt, b.sha256, b.size, b.filename,
                      s.id AS expected_job, s.attempt AS expected_attempt
               FROM source s JOIN binaries b ON (b.repository_id, b.arch, b.package_name)
                                               = (s.repository_id, s.arch, s.package_name)
               FOR SHARE OF b
           ), matched AS (
               SELECT b.binary_id, b.repository_id, b.arch, b.producer, b.package_id,
                      b.job_id, b.job_attempt, b.sha256, b.size
               FROM current_files b JOIN unnest($2::text[], $3::text[], $4::bigint[])
                   AS f(filename, sha256, size) USING (filename, sha256, size)
               WHERE (b.job_id, b.job_attempt) = (b.expected_job, b.expected_attempt)
           ), inserted AS (
               INSERT INTO binary_provenance
                   (binary_id, repository_id, arch, producer, package_id, job_id, job_attempt, sha256, size)
               SELECT * FROM matched
               ON CONFLICT (binary_id) DO NOTHING
               RETURNING binary_id
           )
           SELECT (
               (SELECT count(*) FROM current_files) = cardinality($2)
               AND (SELECT count(*) FROM inserted) +
                   (SELECT count(DISTINCT m.binary_id) FROM matched m
                    JOIN binary_provenance p USING (binary_id)
                    WHERE (p.repository_id, p.arch, p.producer, p.package_id, p.job_id,
                           p.job_attempt, p.sha256, p.size)
                        = (m.repository_id, m.arch, m.producer, m.package_id, m.job_id,
                           m.job_attempt, m.sha256, m.size))
                   = cardinality($2)
           ) AS "complete!""#,
        job.id.get(),
        &names as _,
        &digests as _,
        &sizes,
    )
    .fetch_one(&mut **tx)
    .await?;
    if !complete {
        return Err(BuildError::Conflict);
    }
    Ok(())
}

/// Freeze the verified files of the selected private receipts, using the actual
/// installed row identities. The SCC writer lock serializes index replacements.
pub(super) async fn record_promoted_files(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    jobs: &[i64],
) -> Result<(), BuildError> {
    let complete: bool = sqlx::query_scalar(
        "WITH source AS MATERIALIZED (
             SELECT job_id, attempt, member, package_id
             FROM scc_private_receipt
             WHERE repository_id = $1 AND arch = $2 AND job_id = ANY($3)
         ), expected AS MATERIALIZED (
             SELECT s.member, s.job_id, s.attempt, f.filename, f.sha256, f.size
             FROM source s JOIN scc_private_receipt_file f USING (job_id)
         ), installed AS MATERIALIZED (
             SELECT b.id AS binary_id, b.repository_id, b.arch, b.package_name AS producer,
                    s.package_id, b.job_id, b.job_attempt, b.sha256, b.size, b.filename
             FROM source s JOIN binaries b ON b.package_name = s.member
             WHERE b.repository_id = $1 AND b.arch = $2
             FOR SHARE OF b
         ), matched AS MATERIALIZED (
             SELECT b.binary_id, b.repository_id, b.arch, b.producer, b.package_id,
                    b.job_id, b.job_attempt, b.sha256, b.size
             FROM installed b JOIN expected e
               ON (b.producer, b.job_id, b.job_attempt, b.filename, b.sha256, b.size)
                = (e.member, e.job_id, e.attempt, e.filename, e.sha256, e.size)
         ), inserted AS (
             INSERT INTO binary_provenance
                 (binary_id, repository_id, arch, producer, package_id, job_id, job_attempt, sha256, size)
             SELECT * FROM matched
             ON CONFLICT (binary_id) DO NOTHING
             RETURNING binary_id
         )
         SELECT (SELECT count(*) FROM installed) = (SELECT count(*) FROM expected)
            AND (SELECT count(*) FROM inserted) +
                (SELECT count(*) FROM matched m JOIN binary_provenance p USING (binary_id)
                 WHERE (p.repository_id, p.arch, p.producer, p.package_id, p.job_id,
                        p.job_attempt, p.sha256, p.size)
                     = (m.repository_id, m.arch, m.producer, m.package_id, m.job_id,
                        m.job_attempt, m.sha256, m.size))
                = (SELECT count(*) FROM expected)",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(jobs)
    .fetch_one(&mut **tx)
    .await?;
    if !complete {
        return Err(BuildError::Conflict);
    }
    Ok(())
}
