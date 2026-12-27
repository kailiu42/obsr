//! Fenced, transactional handoff from the repository importer to PostgreSQL.

use std::collections::BTreeSet;

use obsr_model::scm::CommitSha;
use obsr_model::types::{LeaseId, ProjectName, Sha256};
use obsr_model::yocto::{
    LayerPath, YoctoBuildArtifact, YoctoBuildOutput, YoctoSchemaVersion, YoctoUnitStatus,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::types::Json;
use sqlx::{Acquire as _, PgConnection, PgTransaction};

use super::submission::Submission;
use super::{
    LockedJob, YoctoAppliedUnit, YoctoJobUnit, YoctoResultState, YoctoStoredUnit, job_units,
    lock_job, lock_target, record_settlement, settlement, unit_results, write_results,
};
use crate::build::jobs::JobAttempt;
use crate::build::{BuildError, Target};
use crate::events::{self, NewEvent};

/// References to a trusted, installed plan. A failed plan has no graph blob.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct YoctoImportPlan {
    /// Durable plan identity.
    pub id: i64,
    /// Planning context identity.
    pub context_id: i64,
    /// Digest of the immutable context used to plan.
    pub context_digest: Sha256,
    /// Digest of the validated plan graph in cachestore.
    pub blob_sha256: Option<Sha256>,
    /// Durable planning error, when no graph was installed.
    pub failure: Option<Value>,
}

/// State sampled under the target and job locks for the import decision.
#[derive(Debug)]
#[non_exhaustive]
pub struct YoctoImportView {
    /// The plan whose graph and expected signatures authorized the job.
    pub pinned_plan: YoctoImportPlan,
    /// The actual current plan, including a failure; never falls back to an older plan.
    pub current_plan: Option<YoctoImportPlan>,
    /// The job's complete pinned membership.
    pub members: Vec<YoctoJobUnit>,
    /// Latest results, retained successes and latest result job IDs for the entire target.
    pub unit_results: Vec<YoctoStoredUnit>,
}

/// The outcome of checking a committed attempt for import.
pub enum YoctoImportStart<'a> {
    /// This exact submission has already been imported, with no new writes.
    Replay,
    /// A new import, holding the target and job locks until the decision is applied.
    Pending(Box<YoctoImportHandle<'a>>),
}

/// An import decision bound to the transaction that read its input.
#[must_use = "apply the decision or drop the handle to roll back the import savepoint"]
pub struct YoctoImportHandle<'a> {
    tx: PgTransaction<'a>,
    target: &'a Target,
    repo_shard_id: i64,
    job: JobAttempt,
    attempt: i32,
    lease: i64,
    report: Submission<'a>,
    view: YoctoImportView,
}

/// Check the finished attempt under the target → job lock order.
///
/// Call in a READ COMMITTED transaction before taking any job row lock. Replay
/// compares the whole report, ignoring unit and artifact order, without reading
/// retained plans. For a new import, use the view to validate the pinned graph
/// and compute which units to adopt against the current graph. A failed current
/// plan can be settled with no adopted results, not with the older graph.
///
/// # Errors
///
/// Returns a fencing error for the wrong route, attempt or committed lease,
/// or an error for a conflicting replay, invalid report, missing pinned plan
/// or database failure.
pub async fn begin_import<'a>(
    tx: &'a mut PgTransaction<'_>,
    repo_shard_id: i64,
    target: &'a Target,
    job: JobAttempt,
    lease: LeaseId,
    output: &'a YoctoBuildOutput,
) -> Result<YoctoImportStart<'a>, BuildError> {
    let lease = i64::try_from(lease.get()).map_err(|_| BuildError::Fenced)?;
    let mut tx = tx.begin().await?;
    lock_target(&mut tx, target).await?;
    let row = lock_import_job(&mut tx, repo_shard_id, target, job, lease).await?;
    let report = Submission::new(output);
    if let Some(receipt) = settlement(&mut tx, job.id).await? {
        if receipt.attempt == row.attempt
            && receipt.lease_id == Some(lease)
            && let Some(saved) = receipt.submission
            && let Ok(report) = &report
            && saved.0 == serde_json::to_value(report)?
        {
            tx.commit().await?;
            return Ok(YoctoImportStart::Replay);
        }
        return Err(BuildError::Conflict);
    }
    if row.state != "finished" {
        return Err(BuildError::InvalidTransition);
    }
    let report = report?;
    let members = job_units(&mut tx, job.id).await?;
    if !report.matches_members(&members) || !report.artifacts_have_successful_owners() {
        return Err(BuildError::InvalidInput);
    }
    let pinned_id = row.task_spec.0.plan_id;
    let current_id: Option<i64> = sqlx::query_scalar(
        "SELECT current_plan_id FROM yocto_targets WHERE repository_id = $1 AND arch = $2",
    )
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_one(&mut *tx)
    .await?;
    let pinned_plan = read_plan(&mut tx, target, pinned_id).await?;
    let current_plan = match current_id {
        // Both references describe the same immutable plan when still current.
        Some(id) if id == pinned_id => Some(pinned_plan.clone()),
        Some(id) => Some(read_plan(&mut tx, target, id).await?),
        None => None,
    };
    let unit_results = unit_results(&mut tx, target).await?;
    Ok(YoctoImportStart::Pending(Box::new(YoctoImportHandle {
        tx,
        target,
        repo_shard_id,
        job,
        attempt: row.attempt,
        lease,
        report,
        view: YoctoImportView {
            pinned_plan,
            current_plan,
            members,
            unit_results,
        },
    })))
}

/// Tell volume recovery whether a particular batch committed its PostgreSQL import.
///
/// Use READ COMMITTED and call before taking any job row lock. The target lock
/// waits for in-flight imports and remains held until the caller ends its
/// transaction. A committed batch can be recovered after its job was purged.
/// When there is no commit marker, lock and verify the live job before
/// returning `false`; a lost receipt is not proof of import.
///
/// # Errors
///
/// Returns an error for the wrong route, attempt or committed lease, or if
/// PostgreSQL could not read the receipt.
pub async fn import_committed(
    tx: &mut PgTransaction<'_>,
    repo_shard_id: i64,
    target: &Target,
    job: JobAttempt,
    lease: LeaseId,
) -> Result<bool, BuildError> {
    let lease = i64::try_from(lease.get()).map_err(|_| BuildError::Fenced)?;
    let attempt = i32::try_from(job.attempt.get()).map_err(|_| BuildError::Fenced)?;
    let mut recovery = tx.begin().await?;
    lock_target(&mut recovery, target).await?;
    let committed = sqlx::query_scalar::<_, bool>(
        "SELECT attempt = $2 AND lease_id = $3 AND repo_shard_id = $4
                AND repository_id = $5 AND arch = $6
         FROM yocto_import_commits WHERE job_id = $1",
    )
    .bind(job.id.get())
    .bind(attempt)
    .bind(lease)
    .bind(repo_shard_id)
    .bind(target.repository_id)
    .bind(target.arch.as_str())
    .fetch_optional(&mut *recovery)
    .await?;
    match committed {
        Some(false) => return Err(BuildError::Fenced),
        None => {
            lock_import_job(&mut recovery, repo_shard_id, target, job, lease).await?;
        }
        Some(true) => {}
    }
    recovery.commit().await?;
    Ok(committed == Some(true))
}

async fn lock_import_job(
    tx: &mut PgTransaction<'_>,
    repo_shard_id: i64,
    target: &Target,
    job: JobAttempt,
    lease: i64,
) -> Result<LockedJob, BuildError> {
    let row = lock_job(tx, target, job).await?;
    if row.repo_shard_id != repo_shard_id || row.committed_lease_id != Some(lease) {
        return Err(BuildError::Fenced);
    }
    Ok(row)
}

async fn read_plan(
    conn: &mut PgConnection,
    target: &Target,
    id: i64,
) -> Result<YoctoImportPlan, BuildError> {
    let (context_id, context_digest, blob, failure): (i64, String, Option<String>, Option<Value>) =
        sqlx::query_as(
            "SELECT p.context_id, c.digest, p.blob_sha256, p.failure
             FROM yocto_plans p JOIN yocto_contexts c ON c.id = p.context_id
             WHERE p.id = $1 AND p.repository_id = $2 AND p.arch = $3",
        )
        .bind(id)
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .fetch_optional(conn)
        .await?
        .ok_or(BuildError::Conflict)?;
    Ok(YoctoImportPlan {
        id,
        context_id,
        context_digest: context_digest.parse()?,
        blob_sha256: blob.map(|digest| digest.parse()).transpose()?,
        failure,
    })
}

impl YoctoImportHandle<'_> {
    /// Read the trusted inputs for graph validation and reconciliation.
    #[must_use]
    pub fn view(&self) -> &YoctoImportView {
        &self.view
    }

    /// Write the caller's decisions, including an empty adoption, atomically.
    ///
    /// The caller owns graph policy (including blocker evaluation) and must
    /// verify artifact contents against their claims. Only `Succeeded` updates
    /// the last confirmed signature. `Finished` retains the claimed outputs for
    /// later confirmation. The outer transaction still controls durability.
    ///
    /// # Errors
    ///
    /// Rejects unauthorized units or artifacts, a newer unit result, and
    /// database failures. An error rolls back this entire import savepoint.
    pub async fn apply(
        mut self: Box<Self>,
        units: &[YoctoAppliedUnit],
        artifacts: &[YoctoBuildArtifact],
    ) -> Result<(), BuildError> {
        self.validate(units, artifacts)?;
        let submission = serde_json::to_value(&self.report)?;
        let tx = &mut self.tx;
        let plan_id = self.view.pinned_plan.id;
        write_results(tx, self.target, self.job, self.attempt, plan_id, units).await?;
        if !units.is_empty() {
            write_history(
                tx,
                self.target,
                self.job,
                self.attempt,
                &self.view.pinned_plan,
                units,
            )
            .await?;
            write_artifacts(tx, self.job, self.attempt, artifacts).await?;
            for unit in units {
                let payload = json!({
                    "repository_id": self.target.repository_id,
                    "arch": self.target.arch,
                    "job_id": self.job.id.get(),
                    "attempt": self.attempt,
                    "unit": unit.unit,
                    "status": unit.state.as_str(),
                });
                events::append(
                    tx,
                    &NewEvent {
                        kind: "yocto.unit_settled",
                        version: 1,
                        payload: &payload,
                    },
                )
                .await?;
            }
        }
        sqlx::query(
            "UPDATE build_jobs SET state = 'done', updated_at = clock_timestamp() WHERE id = $1",
        )
        .bind(self.job.id.get())
        .execute(&mut **tx)
        .await?;
        record_settlement(
            tx,
            self.target,
            self.job.id,
            self.attempt,
            plan_id,
            Some((self.lease, submission)),
        )
        .await?;
        sqlx::query(
            "INSERT INTO yocto_import_commits
                 (job_id, attempt, lease_id, repo_shard_id, repository_id, arch)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(self.job.id.get())
        .bind(self.attempt)
        .bind(self.lease)
        .bind(self.repo_shard_id)
        .bind(self.target.repository_id)
        .bind(self.target.arch.as_str())
        .execute(&mut **tx)
        .await?;
        self.tx.commit().await?;
        Ok(())
    }

    fn validate(
        &self,
        units: &[YoctoAppliedUnit],
        artifacts: &[YoctoBuildArtifact],
    ) -> Result<(), BuildError> {
        if !units.is_empty()
            && self
                .view
                .current_plan
                .as_ref()
                .is_none_or(|plan| plan.blob_sha256.is_none())
        {
            return Err(BuildError::Conflict);
        }
        let mut seen = BTreeSet::new();
        let mut successful = BTreeSet::new();
        for unit in units {
            let name = unit.unit.as_str();
            let Some(report) = self.report.units.get(name) else {
                return Err(BuildError::InvalidInput);
            };
            if !seen.insert(name) || !matches_report(unit, &report.status) {
                return Err(BuildError::InvalidInput);
            }
            if let Ok(index) = self
                .view
                .unit_results
                .binary_search_by(|row| row.result.unit.as_str().cmp(name))
            {
                let latest = self.view.unit_results[index].job;
                if (latest.id.get(), latest.attempt.get())
                    > (self.job.id.get(), self.job.attempt.get())
                {
                    return Err(BuildError::Conflict);
                }
            }
            if matches!(
                unit.state,
                YoctoResultState::Succeeded | YoctoResultState::Finished
            ) {
                successful.insert(name);
            }
        }
        let mut paths = BTreeSet::new();
        if artifacts.iter().any(|artifact| {
            let path = artifact.path.as_str();
            !successful.contains(artifact.unit.as_str())
                || self.report.artifacts.get(path).copied() != Some(artifact)
                || !paths.insert(path)
        }) || self.report.artifacts.values().any(|claim| {
            successful.contains(claim.unit.as_str()) && !paths.contains(claim.path.as_str())
        }) {
            return Err(BuildError::InvalidInput);
        }
        Ok(())
    }
}

fn matches_report(unit: &YoctoAppliedUnit, status: &YoctoUnitStatus) -> bool {
    match (unit.state, status) {
        (
            YoctoResultState::Succeeded | YoctoResultState::Finished,
            YoctoUnitStatus::Succeeded { actual_signature },
        ) => unit.actual_signature.as_ref() == Some(actual_signature),
        (
            YoctoResultState::Failed,
            YoctoUnitStatus::Failed {
                actual_signature, ..
            },
        ) => &unit.actual_signature == actual_signature,
        (YoctoResultState::Failed | YoctoResultState::Blocked, YoctoUnitStatus::Blocked { .. }) => {
            unit.actual_signature.is_none()
        }
        _ => false,
    }
}

// Parse only the pinned fields needed for source proof and indexed versions.
// This transient SQL input is never stored as history.
#[derive(Deserialize, Serialize)]
struct PinnedSources {
    schema_version: YoctoSchemaVersion,
    bitbake: PinnedSource,
    core_snapshot: PinnedSource,
    core_project: Option<ProjectName>,
    layers: Vec<PinnedSource>,
}

#[derive(Deserialize, Serialize)]
struct PinnedSource {
    project: ProjectName,
    snapshot_id: i64,
    commit: CommitSha,
    subdir: Option<LayerPath>,
}

impl PinnedSources {
    fn from_inputs(inputs: &Value) -> Option<Self> {
        let sources = Self::deserialize(inputs).ok()?;
        // Scheduler ingest uses the override as the recipe's report name, or
        // obsr:oe-core when absent. An explicit alias for a different owner
        // is not authorization proof, and ambiguous layers cannot give a
        // recipe version.
        if sources
            .core_project
            .as_ref()
            .is_some_and(|project| project != &sources.core_snapshot.project)
        {
            return None;
        }
        let core = sources
            .core_project
            .as_ref()
            .map_or("obsr:oe-core", ProjectName::as_str);
        let mut projects = BTreeSet::from([core]);
        sources
            .layers
            .iter()
            .all(|layer| projects.insert(layer.project.as_str()))
            .then_some(sources)
    }
}

async fn write_history(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    job: JobAttempt,
    attempt: i32,
    pinned_plan: &YoctoImportPlan,
    units: &[YoctoAppliedUnit],
) -> Result<(), BuildError> {
    let inputs: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object(
             'schema_version', inputs->'schema_version', 'config_rev', inputs->'config_rev',
             'bitbake', inputs->'bitbake', 'core_project', inputs->'core_project',
             'core_snapshot', inputs->'core_snapshot', 'layers', inputs->'layers')
         FROM yocto_contexts WHERE id = $1",
    )
    .bind(pinned_plan.context_id)
    .fetch_one(&mut **tx)
    .await?;
    let config_rev = inputs["config_rev"].as_i64().filter(|rev| *rev > 0);
    let sources = PinnedSources::from_inputs(&inputs);
    let plan_digest = pinned_plan
        .blob_sha256
        .as_ref()
        .ok_or(BuildError::Conflict)?;
    sqlx::query(include_str!("write_history.sql"))
        .bind(target.repository_id)
        .bind(target.arch.as_str())
        .bind(job.id.get())
        .bind(attempt)
        .bind(
            units
                .iter()
                .map(|unit| unit.unit.as_str())
                .collect::<Vec<_>>(),
        )
        .bind(pinned_plan.id)
        .bind(sources.map(Json))
        .bind(plan_digest.as_str())
        .bind(config_rev)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn write_artifacts(
    tx: &mut PgTransaction<'_>,
    job: JobAttempt,
    attempt: i32,
    artifacts: &[YoctoBuildArtifact],
) -> Result<(), BuildError> {
    if artifacts.is_empty() {
        return Ok(());
    }
    let mut units = Vec::with_capacity(artifacts.len());
    let mut paths = Vec::with_capacity(artifacts.len());
    let mut digests = Vec::with_capacity(artifacts.len());
    let mut sizes = Vec::with_capacity(artifacts.len());
    for artifact in artifacts {
        units.push(artifact.unit.as_str());
        paths.push(artifact.path.as_str());
        digests.push(artifact.sha256.as_str());
        sizes.push(i64::try_from(artifact.size).map_err(|_| BuildError::InvalidInput)?);
    }
    sqlx::query(
        "INSERT INTO yocto_import_artifacts (job_id, attempt, unit, path, sha256, size)
         SELECT $1, $2, unit, path, digest, size
         FROM unnest($3::text[], $4::text[], $5::text[], $6::bigint[]) AS output(unit, path, digest, size)",
    )
    .bind(job.id.get())
    .bind(attempt)
    .bind(units)
    .bind(paths)
    .bind(digests)
    .bind(sizes)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pinned_source_proof_cannot_hide_an_alias_or_choose_between_duplicate_layers() {
        let commit = "a".repeat(40);
        let layer = json!({"project": "Extra", "snapshot_id": 3, "commit": commit});
        let mut inputs = json!({
            "schema_version": 1,
            "bitbake": {"project": "BitBake", "snapshot_id": 1, "commit": commit},
            "core_snapshot": {"project": "obsr:oe-core", "snapshot_id": 2, "commit": commit},
            "core_project": "obsr:oe-core",
            "layers": [layer]
        });
        assert!(PinnedSources::from_inputs(&inputs).is_some());

        inputs["core_project"] = json!("OtherCore");
        assert!(PinnedSources::from_inputs(&inputs).is_none());

        inputs["core_project"] = Value::Null;
        inputs["layers"] = json!([layer, {"project": "Extra", "snapshot_id": 4, "commit": commit}]);
        assert!(PinnedSources::from_inputs(&inputs).is_none());
    }
}
