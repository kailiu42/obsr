//! Private file receipts and the installation check at the publication boundary.

use std::collections::HashMap;

use obsr_model::scc::{Generation, ViewRevision};
use obsr_model::types::{MultibuildName, Sha256};
use sqlx::{PgConnection, PgTransaction, types::Json};

use super::{SccError, ledger::RunVersion};
use crate::build::{
    Target,
    binaries::{BinaryFile, BinaryOrigin},
    jobs::{JobAttempt, ResultFile},
    provenance,
};
use crate::sign::{SignedFormat, SignedOutputs};

/// One member's complete replacement index, installed in the promotion transaction.
#[derive(Debug, Clone, Copy)]
pub struct PromotionInstall<'a> {
    /// Full producer name, including any multibuild flavor.
    pub member: &'a MultibuildName,
    /// Latest artifact-producing attempt; later unchanged results do not replace it.
    pub job: JobAttempt,
}

#[derive(sqlx::FromRow)]
struct ReceiptSource {
    manifest: Json<Vec<ResultFile>>,
    sign_attempt: Option<i32>,
    key_fingerprint: Option<String>,
    signed_outputs: Option<Json<SignedOutputs>>,
}

pub(in crate::build) async fn record_receipt(
    tx: &mut PgTransaction<'_>,
    run: RunVersion,
    job: (i64, i32),
    candidate: ViewRevision,
    files: &[BinaryFile],
) -> Result<(), SccError> {
    // The caller already holds the target writer lock and the exact committed
    // job. Bind the original owner, never a lookup of the current package name.
    let source: ReceiptSource = sqlx::query_as(
        "WITH source AS MATERIALIZED (
             SELECT j.id, j.repository_id, j.arch, j.package_name, j.manifest, p.package_id
             FROM build_jobs j JOIN build_job_producers p ON p.job_id = j.id
             JOIN scc_slot s ON (s.job_id, s.repository_id, s.arch, s.member)
                              = (j.id, j.repository_id, j.arch, j.package_name)
             JOIN scc_member m ON (m.repository_id, m.arch, m.generation, m.member)
                                = (s.repository_id, s.arch, s.generation, s.member)
             JOIN scc_candidate_owner c ON (c.repository_id, c.arch, c.generation, c.run_id)
                                         = (m.repository_id, m.arch, m.generation, m.run_id)
             WHERE j.id = $1 AND j.attempt = $2 AND m.generation = $3
                 AND m.run_id = $4 AND c.revision = $5
             FOR SHARE OF p
         ), receipt AS (
             INSERT INTO scc_private_receipt
                 (job_id, repository_id, arch, generation, member, attempt, package_id,
                  origin_run_id, authorized_run_id, candidate_revision)
             SELECT id, repository_id, arch, $3, package_name, $2, package_id, $4, $4, $5
             FROM source
             RETURNING job_id
         )
         SELECT s.manifest, t.attempt AS sign_attempt, t.key_fingerprint, t.signed_outputs
         FROM receipt r JOIN source s ON s.id = r.job_id
         LEFT JOIN sign_tasks t ON t.job_id = r.job_id AND t.job_attempt = $2
                               AND t.state = 'succeeded'",
    )
    .bind(job.0)
    .bind(job.1)
    .bind(run.generation.0)
    .bind(run.id)
    .bind(candidate.0)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(SccError::InvalidInput)?;

    let job = crate::build::jobs::from_db_attempt(job.0, job.1)?;
    source.validate(job, files)?;
    if !files.is_empty() {
        let mut names = Vec::with_capacity(files.len());
        let mut digests = Vec::with_capacity(files.len());
        let mut sizes = Vec::with_capacity(files.len());
        for file in files {
            names.push(file.filename.as_str());
            digests.push(file.sha256.as_str());
            sizes.push(i64::try_from(file.size).map_err(|_| SccError::InvalidInput)?);
        }
        sqlx::query(
            "INSERT INTO scc_private_receipt_file (job_id, filename, sha256, size)
             SELECT $1, f.* FROM unnest($2::text[], $3::text[], $4::bigint[]) AS f",
        )
        .bind(job.id.get())
        .bind(&names)
        .bind(&digests)
        .bind(&sizes)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

fn basename(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

impl ReceiptSource {
    fn validate(&self, job: JobAttempt, files: &[BinaryFile]) -> Result<(), SccError> {
        let manifest = &self.manifest.0;
        let mut expected: HashMap<&str, Option<(&Sha256, u64)>> =
            HashMap::with_capacity(manifest.len());
        // The embedded signer replaces RPM/Debian bytes in place and does not
        // carry a separate output manifest. The importer measures those final files.
        let embedded = self.sign_attempt.is_some()
            && self.key_fingerprint.is_some()
            && self.signed_outputs.is_none();
        for file in manifest {
            let name = basename(&file.name);
            let in_place = embedded
                && [".rpm", ".deb", ".ddeb", ".dsc"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix));
            if expected
                .insert(name, (!in_place).then_some((&file.sha256, file.size)))
                .is_some()
                || name
                    .strip_suffix(".sig")
                    .and_then(SignedFormat::for_name)
                    .is_some()
            {
                return Err(SccError::InvalidInput);
            }
        }
        expected.retain(|name, _| !name.starts_with('.') && !matches!(*name, "logfile" | "meta"));
        if let Some(Json(outputs)) = &self.signed_outputs {
            if self.key_fingerprint.is_none() {
                return Err(SccError::InvalidInput);
            }
            outputs
                .validate(manifest, self.sign_attempt.ok_or(SccError::InvalidInput)?)
                .map_err(|_| SccError::InvalidInput)?;
            for file in &outputs.files {
                let name = basename(&file.name);
                let old = expected.insert(name, Some((&file.sha256, file.size)));
                if name.starts_with('.') || (old.is_some() != (outputs.format == SignedFormat::Apk))
                {
                    return Err(SccError::InvalidInput);
                }
            }
        } else if SignedOutputs::requires_signing(manifest) {
            return Err(SccError::InvalidInput);
        }

        if expected.len() != files.len() {
            return Err(SccError::InvalidInput);
        }
        let origin = BinaryOrigin::Job {
            id: job.id,
            attempt: job.attempt,
        };
        for file in files {
            if file.origin != origin {
                return Err(SccError::InvalidInput);
            }
            let facts = expected
                .remove(file.filename.as_str())
                .ok_or(SccError::InvalidInput)?;
            if facts.is_some_and(|facts| facts != (&file.sha256, file.size)) {
                return Err(SccError::InvalidInput);
            }
        }
        Ok(())
    }
}

/// Transfers authorization after reconcile replaces membership under the target writer lock.
pub(super) async fn carry_members(
    connection: &mut PgConnection,
    target: &Target,
    generation: Generation,
    old_members: &[(String, i64)],
) -> Result<(), SccError> {
    let mut members = Vec::with_capacity(old_members.len());
    let mut runs = Vec::with_capacity(old_members.len());
    for (member, run) in old_members {
        members.push(member.as_str());
        runs.push(*run);
    }
    // Match receipts through the ledger slots rather than trusting the member
    // or authorization copied into a receipt. Require the successor's current
    // candidate, not the receipt's historical candidate, to belong to it.
    let valid: bool = sqlx::query_scalar(
        "WITH previous AS (
             SELECT * FROM unnest($4::text[], $5::bigint[]) AS p(member, run_id)
         ), handover AS MATERIALIZED (
             SELECT s.job_id,
                 CASE WHEN (r.repository_id, r.arch, r.generation, r.member, r.authorized_run_id)
                         = (s.repository_id, s.arch, s.generation, s.member, p.run_id)
                      THEN c.run_id END AS run_id
             FROM previous p
             JOIN scc_slot s ON s.member = p.member
             JOIN scc_private_receipt r ON r.job_id = s.job_id
             LEFT JOIN scc_member m ON (m.repository_id, m.arch, m.generation, m.member)
                                     = (s.repository_id, s.arch, s.generation, s.member)
             LEFT JOIN scc_run n ON (n.repository_id, n.arch, n.generation, n.id)
                                  = (m.repository_id, m.arch, m.generation, m.run_id)
                                  AND n.state = 'running'
             LEFT JOIN scc_candidate_owner c
                 ON (c.repository_id, c.arch, c.generation, c.run_id, c.revision)
                  = (n.repository_id, n.arch, n.generation, n.id, n.candidate_view)
             WHERE (s.repository_id, s.arch, s.generation) = ($1, $2, $3)
         ), validated AS (
             SELECT NOT EXISTS (SELECT FROM handover WHERE run_id IS NULL) AS ok
         ), updated AS (
             UPDATE scc_private_receipt r SET authorized_run_id = h.run_id
             FROM handover h WHERE r.job_id = h.job_id AND (SELECT ok FROM validated)
         )
         SELECT ok FROM validated",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .bind(generation.0)
    .bind(&members)
    .bind(&runs)
    .fetch_one(connection)
    .await?;
    if !valid {
        return Err(SccError::InvalidInput);
    }
    Ok(())
}

pub(super) async fn verify_installs(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    run: RunVersion,
    installs: &[PromotionInstall<'_>],
) -> Result<(), SccError> {
    let mut members = Vec::with_capacity(installs.len());
    let mut jobs = Vec::with_capacity(installs.len());
    let mut attempts = Vec::with_capacity(installs.len());
    for install in installs {
        let attempt =
            i32::try_from(install.job.attempt.get()).map_err(|_| SccError::InvalidInput)?;
        members.push(install.member.as_str());
        jobs.push(install.job.id.get());
        attempts.push(attempt);
    }
    let valid: bool = sqlx::query_scalar(
        "WITH slots AS MATERIALIZED (
             SELECT s.member, s.wave, s.job_id, s.promotion_no_files
             FROM scc_member m JOIN scc_slot s USING (repository_id, arch, generation, member)
             WHERE m.run_id = $1
         ), requested AS MATERIALIZED (
             SELECT * FROM unnest($2::text[], $3::bigint[], $4::integer[]) AS i(member, job_id, attempt)
         ), latest AS MATERIALIZED (
             SELECT DISTINCT ON (s.member) s.member, s.wave, r.job_id, r.attempt, r.authorized_run_id
             FROM slots s JOIN scc_private_receipt r USING (job_id, member)
             ORDER BY s.member, s.wave DESC
         )
         SELECT (SELECT count(*) = count(DISTINCT member) FROM requested)
            AND NOT EXISTS (
                SELECT FROM slots s LEFT JOIN latest l USING (member)
                WHERE NOT s.promotion_no_files AND (l.wave IS NULL OR s.wave > l.wave)
            )
            AND NOT EXISTS (
                SELECT FROM latest l FULL JOIN requested i USING (member)
                WHERE (l.job_id, l.attempt, l.authorized_run_id) IS DISTINCT FROM
                      (i.job_id, i.attempt, $1)
            )
            AND NOT EXISTS (
                SELECT FROM slots s JOIN binaries b ON b.job_id = s.job_id
                LEFT JOIN requested i ON (i.member, i.job_id, i.attempt)
                                       = (b.package_name, b.job_id, b.job_attempt)
                WHERE b.repository_id = $5 AND b.arch = $6 AND i.job_id IS NULL
            )",
    )
    .bind(run.id)
    .bind(&members)
    .bind(&jobs)
    .bind(&attempts)
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(&mut **tx)
    .await?;
    if !valid {
        return Err(SccError::InvalidInput);
    }
    if !jobs.is_empty() {
        provenance::record_promoted_files(tx, target, &jobs).await?;
    }
    Ok(())
}
