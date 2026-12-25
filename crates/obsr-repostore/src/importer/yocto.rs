//! Import a committed composition attempt without involving the solver index.

pub(super) mod journal;
mod plan;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result};
use futures_util::TryStreamExt as _;
use obsr_db::build::jobs::{BuildJobState, FinishedYoctoImport, PgBuildJobs};
use obsr_db::build::{BuildError, Target, describe_target};
use obsr_db::yocto::projects;
use obsr_db::yocto::results::{
    self, YoctoAppliedUnit, YoctoImportPlan, YoctoImportStart, YoctoImportView, YoctoResultState,
};
use obsr_filestore::layout::RepoLayout;
use obsr_filestore::{ObjectReader, StoreError};
use obsr_model::types::MultibuildName;
use obsr_model::yocto::{YoctoBuildArtifact, YoctoBuildOutput, YoctoUnitStatus};
use obsr_proto::dataplane::validate_result_name;
use obsr_storage_client::v1::{CommitRequest, MAX_RESULT_FILES};
use obsr_yocto::impact::History;
use obsr_yocto::plan::PlanGraph;
use obsr_yocto::result::{self, AttemptKey, Code, Current, Delivery, PinnedJob, Settlement};
use serde::Deserialize;

use crate::state::RepostoreState;
use crate::upload::{ManifestError, read_manifest};

use self::journal::{Action, Journal, Package};

const PAGE: u32 = 32;
const MAX_LOG_INDEX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
struct Invalid(&'static str);

pub(super) async fn import_one(state: &RepostoreState) -> Result<bool> {
    discover(state, async |target, reference| {
        let domain = {
            let mut conn = state.db.pool().acquire().await?;
            let target = describe_target(&mut conn, target)
                .await?
                .context("Yocto import target is no longer registered")?;
            projects::by_project(&mut conn, target.project_id)
                .await?
                .and_then(|project| project.domain_id)
                .context("Yocto import target has no cache trust domain")?
        };
        plan::load(state, domain, reference).await
    })
    .await
}

#[cfg(test)]
pub(crate) async fn import_one_with(
    state: &RepostoreState,
    load: impl AsyncFn(&YoctoImportPlan) -> Result<PlanGraph>,
) -> Result<bool> {
    discover(state, async |_, reference| load(reference).await).await
}

async fn discover(
    state: &RepostoreState,
    load: impl AsyncFn(&Target, &YoctoImportPlan) -> Result<PlanGraph>,
) -> Result<bool> {
    let mut after = None;
    let mut failure = None;
    loop {
        let batch = {
            let mut conn = state.db.pool().acquire().await?;
            PgBuildJobs
                .finished_yocto_imports(&mut conn, state.shard.id.0, after, PAGE)
                .await?
        };
        let count = batch.len();
        for candidate in batch {
            after = Some(candidate.job.id);
            let Ok(_import) = state.import_lock(&candidate.target).try_lock_owned() else {
                continue;
            };
            match import(state, &candidate, &load).await {
                Ok(true) => return Ok(true),
                Ok(false) => {}
                Err(error) => {
                    tracing::warn!(job = %candidate.job.id, %error, "Yocto import deferred");
                    failure = Some(error);
                }
            }
        }
        if count < PAGE as usize {
            return failure.map_or(Ok(false), Err);
        }
    }
}

async fn import(
    state: &RepostoreState,
    candidate: &FinishedYoctoImport,
    load: &impl AsyncFn(&Target, &YoctoImportPlan) -> Result<PlanGraph>,
) -> Result<bool> {
    let job = candidate.job;
    let lease = candidate.committed_lease_id;
    let target = &candidate.target;
    super::recovery::repair_target(state, target).await?;
    let journal = Journal::new(target, job, lease)?;
    let lock = state.attempt_lock(job.id, job.attempt);
    let prepared = {
        let _attempt = lock.read().await;
        let live = {
            let mut conn = state.db.pool().acquire().await?;
            PgBuildJobs.yocto_job(&mut conn, job.id).await?
        };
        if !live.is_some_and(|live| {
            live.job == job
                && live.state == BuildJobState::Finished
                && live.committed_lease_id == Some(lease)
                && live.repo_shard_id == state.shard.id.0
                && live.target == *target
        }) {
            return Ok(false);
        }
        prepare(state, candidate, &journal).await
    };
    let result = match prepared {
        Ok(output) => settle(state, candidate, &journal, &output, load).await,
        Err(error) => Err(error),
    };
    match result {
        Err(error) if error.is::<Invalid>() => {
            // Discard staged work before marking the attempt terminal, so a
            // crash cannot strand an uncommitted journal after job cleanup.
            journal.discard(&state.volume).await?;
            let mut tx = state.db.pool().begin().await?;
            results::reject_import(&mut tx, target, job, lease, &error.to_string()).await?;
            tx.commit().await?;
        }
        Err(error) => return Err(error),
        Ok(()) => {}
    }
    let _attempt = lock.write().await;
    state
        .volume
        .remove_tree(&RepoLayout::job_attempt(job.id, job.attempt)?)
        .await?;
    Ok(true)
}

async fn prepare(
    state: &RepostoreState,
    candidate: &FinishedYoctoImport,
    journal: &Journal,
) -> Result<YoctoBuildOutput> {
    let job = candidate.job;
    let volume = &state.volume;
    let CommitRequest {
        lease_id,
        files,
        yocto_output,
        ..
    } = read_manifest(volume, &RepoLayout::job_manifest(job.id, job.attempt)?)
        .await
        .map_err(|error| match error {
            ManifestError::Storage(error) => sealed_error(error),
            ManifestError::Json(_) | ManifestError::Oversized => {
                Invalid("invalid sealed Yocto manifest").into()
            }
        })?;
    if lease_id != candidate.committed_lease_id {
        return Err(BuildError::Fenced.into());
    }
    let output = yocto_output.ok_or(Invalid("missing Yocto output"))?;
    let root = RepoLayout::job_files(job.id, job.attempt)?;
    let staged = volume
        .list_tree(&root, MAX_RESULT_FILES)
        .await
        .map_err(sealed_error)?;
    let mut claims = BTreeMap::new();
    let mut members = BTreeMap::new();
    for unit in &output.units {
        if members.insert(&unit.unit, &unit.status).is_some() {
            return Err(Invalid("duplicate Yocto result unit").into());
        }
    }
    for artifact in &output.artifacts {
        let name = artifact.path.as_str();
        let raw_wic = name
            .as_bytes()
            .last_chunk::<4>()
            .is_some_and(|ext| ext.eq_ignore_ascii_case(b".wic"));
        if validate_result_name(name).is_err()
            || matches!(
                name.split('/').next(),
                Some("meta" | "logfile" | ".job" | ".success-job" | ".success-transfer")
            )
            || raw_wic
            || !matches!(
                members.get(&artifact.unit),
                Some(YoctoUnitStatus::Succeeded { .. })
            )
            || claims.insert(name, artifact).is_some()
        {
            return Err(Invalid("invalid Yocto artifact path or owner").into());
        }
    }
    if files.len() != staged.len() || files.len() > MAX_RESULT_FILES {
        return Err(Invalid("sealed Yocto files do not match manifest").into());
    }
    let mut meta = None;
    let mut logfile = None;
    let mut total = 0u64;
    for (file, staged) in files.iter().zip(staged) {
        if file.name != staged || validate_result_name(&file.name).is_err() {
            return Err(Invalid("sealed Yocto files do not match manifest").into());
        }
        total = total
            .checked_add(file.size)
            .filter(|&size| size <= state.max_object_bytes)
            .ok_or(Invalid("sealed Yocto files exceed attempt size limit"))?;
        let path = RepoLayout::job_file(job.id, job.attempt, &file.name)?;
        let reader = volume.open_object(&path).await.map_err(sealed_error)?;
        if reader.len() != file.size {
            return Err(Invalid("sealed Yocto file changed size").into());
        }
        let (reader, digest) = reader.sha256().await?;
        let mut hex_digest = [0; 64];
        hex::encode_to_slice(digest, &mut hex_digest)?;
        if hex_digest != file.sha256.as_str().as_bytes() {
            return Err(Invalid("sealed Yocto file changed digest").into());
        }
        match file.name.as_str() {
            "meta" => meta = Some(read_log_index(reader).await?),
            "logfile" => logfile = Some(file.size),
            name => {
                let artifact = claims
                    .remove(name)
                    .ok_or(Invalid("unclaimed Yocto artifact"))?;
                if artifact.size != file.size || artifact.sha256 != file.sha256 {
                    return Err(Invalid("Yocto artifact claim does not match its file").into());
                }
                // The attempt read guard excludes changes to this sealed input.
                journal
                    .stage_artifact(volume, &path, &artifact.unit, &artifact.path)
                    .await?;
            }
        }
    }
    if !claims.is_empty() {
        return Err(Invalid("claimed Yocto artifact is missing").into());
    }
    let length = logfile.ok_or(Invalid("missing Yocto logfile"))?;
    if let Some(index) = meta {
        let path = root.join("logfile")?;
        for entry in index.validate(length, &members)? {
            let input = volume.open_object(&path).await.map_err(sealed_error)?;
            journal
                .stage_log(volume, input, entry.offset, entry.size, &entry.unit)
                .await?;
        }
    }
    Ok(output)
}

fn sealed_error(error: StoreError) -> anyhow::Error {
    match error {
        StoreError::NotFound | StoreError::UnexpectedEntry | StoreError::ObjectTooLarge => {
            Invalid("invalid sealed Yocto object").into()
        }
        error => error.into(),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogIndex {
    version: u32,
    logs: Vec<LogEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LogEntry {
    unit: MultibuildName,
    offset: u64,
    size: u64,
}

impl LogIndex {
    fn validate(
        mut self,
        length: u64,
        members: &BTreeMap<&MultibuildName, &YoctoUnitStatus>,
    ) -> Result<Vec<LogEntry>, Invalid> {
        if self.version != 1 || self.logs.len() > members.len() {
            return Err(Invalid("unsupported Yocto log index or too many entries"));
        }
        self.logs.sort_unstable_by_key(|entry| entry.offset);
        let mut units = BTreeSet::new();
        let mut end = 0;
        for entry in &self.logs {
            if entry.size == 0
                || entry.offset < end
                || !members.contains_key(&entry.unit)
                || !units.insert(&entry.unit)
            {
                return Err(Invalid("invalid Yocto log range or owner"));
            }
            end = entry
                .offset
                .checked_add(entry.size)
                .filter(|&end| end <= length)
                .ok_or(Invalid("Yocto log range exceeds logfile"))?;
        }
        Ok(self.logs)
    }
}

async fn read_log_index(reader: ObjectReader) -> Result<LogIndex> {
    let len = reader.len();
    if len > MAX_LOG_INDEX_BYTES {
        return Err(Invalid("Yocto log index exceeds size limit").into());
    }
    let bytes = reader
        .range(0, len)
        .await?
        .try_fold(
            Vec::with_capacity(len as usize),
            async |mut bytes, chunk| {
                bytes.extend_from_slice(&chunk);
                Ok(bytes)
            },
        )
        .await?;
    serde_json::from_slice(&bytes).map_err(|_| Invalid("invalid Yocto log index").into())
}

async fn settle(
    state: &RepostoreState,
    candidate: &FinishedYoctoImport,
    journal: &Journal,
    output: &YoctoBuildOutput,
    load: &impl AsyncFn(&Target, &YoctoImportPlan) -> Result<PlanGraph>,
) -> Result<()> {
    let target = &candidate.target;
    let mut tx = state.db.pool().begin().await?;
    let handle = match results::begin_import(
        &mut tx,
        state.shard.id.0,
        target,
        candidate.job,
        candidate.committed_lease_id,
        output,
    )
    .await
    .map_err(|error| match error {
        BuildError::InvalidInput => {
            Invalid("Yocto report does not match committed membership").into()
        }
        error => anyhow::Error::from(error),
    })? {
        YoctoImportStart::Pending(handle) => handle,
        YoctoImportStart::Replay => {
            journal.discard(&state.volume).await?;
            return Ok(());
        }
    };
    let view = handle.view();
    let pinned = load(target, &view.pinned_plan).await?;
    let current = match view.current_plan.as_ref() {
        Some(reference) if reference.failure.is_none() && reference.id != view.pinned_plan.id => {
            Some(load(target, reference).await?)
        }
        _ => None,
    };
    let current = view
        .current_plan
        .as_ref()
        .filter(|reference| reference.failure.is_none())
        .map(|_| current.as_ref().unwrap_or(&pinned));
    let key = AttemptKey {
        job_id: candidate.job.id.get(),
        attempt: candidate.job.attempt.get(),
    };
    let (units, artifacts, packages) = decide(view, key, &pinned, current, output)?;
    journal
        .record(&state.volume, state.shard.id.0, &packages)
        .await?;
    handle.apply(&units, &artifacts).await?;
    let _view = state.view_lock(target).write_owned().await;
    state.mark_unsettled(target);
    tx.commit().await?;
    journal.publish(state, target, &packages).await?;
    journal.discard(&state.volume).await?;
    state.mark_settled(target);
    Ok(())
}

type Decision = (Vec<YoctoAppliedUnit>, Vec<YoctoBuildArtifact>, Vec<Package>);

fn decide(
    view: &YoctoImportView,
    key: AttemptKey,
    pinned: &PlanGraph,
    current: Option<&PlanGraph>,
    output: &YoctoBuildOutput,
) -> Result<Decision> {
    let expected = view
        .members
        .iter()
        .map(|unit| (unit.unit.clone(), unit.expected_signature.clone()))
        .collect();
    let mut latest_jobs = BTreeMap::new();
    let mut history = BTreeMap::new();
    for unit in &view.unit_results {
        let result = &unit.result;
        latest_jobs.insert(result.unit.clone(), unit.job.id.get());
        history.insert(
            result.unit.clone(),
            History {
                last_success: unit.last_success_signature.clone(),
                actual_success: if result.state == YoctoResultState::Finished {
                    result.actual_signature.clone()
                } else {
                    None
                },
                failed: (result.state == YoctoResultState::Failed).then(|| {
                    result
                        .actual_signature
                        .as_ref()
                        .unwrap_or(&unit.expected_signature)
                        .clone()
                }),
            },
        );
    }
    let settlement = result::settle(
        PinnedJob {
            key,
            plan_id: view.pinned_plan.id,
            plan: pinned,
            expected: &expected,
        },
        Current {
            plan_id: view
                .current_plan
                .as_ref()
                .map_or(0, |reference| reference.id),
            plan: current,
            latest_jobs: &latest_jobs,
            history: &history,
        },
        key,
        Delivery::Unsettled,
        output,
    )
    .map_err(|_| Invalid("Yocto result does not match pinned plan"))?;
    let Settlement::Apply { units, artifacts } = settlement else {
        anyhow::bail!("unexpected Yocto replay after DB fencing");
    };
    let mut applied = Vec::with_capacity(units.len());
    let mut packages = Vec::with_capacity(units.len());
    for (name, unit) in units {
        let (state, action) = match unit.status.code {
            Code::Succeeded => (YoctoResultState::Succeeded, Action::Success),
            Code::Finished => (YoctoResultState::Finished, Action::Retain),
            Code::Failed => (YoctoResultState::Failed, Action::Failure),
            Code::Blocked => (YoctoResultState::Blocked, Action::Failure),
            _ => anyhow::bail!("unexpected Yocto settlement status"),
        };
        applied.push(YoctoAppliedUnit {
            unit: name.clone(),
            state,
            actual_signature: unit.actual_signature.cloned(),
            details: unit.status.details,
        });
        packages.push(Package {
            name: name.clone(),
            action,
        });
    }
    Ok((
        applied,
        artifacts.into_values().cloned().collect(),
        packages,
    ))
}

#[cfg(test)]
mod tests {
    use super::{LogIndex, MultibuildName, YoctoUnitStatus};
    use std::collections::BTreeMap;

    #[test]
    fn log_index_checks_ownership_and_byte_intervals() -> anyhow::Result<()> {
        let a: MultibuildName = "a".parse()?;
        let b: MultibuildName = "b".parse()?;
        let failed = YoctoUnitStatus::Failed {
            actual_signature: None,
            details: None,
        };
        let members = BTreeMap::from([(&a, &failed), (&b, &failed)]);
        let index: LogIndex = serde_json::from_str(
            r#"{"version":1,"logs":[{"unit":"b","offset":2,"size":3},{"unit":"a","offset":0,"size":2}]}"#,
        )?;
        let entries = index.validate(5, &members)?;
        assert_eq!(
            (&entries[0].unit, entries[0].offset, entries[0].size),
            (&a, 0, 2)
        );
        assert_eq!(
            (&entries[1].unit, entries[1].offset, entries[1].size),
            (&b, 2, 3)
        );
        for logs in [
            r#"[{"unit":"a","offset":0,"size":3},{"unit":"b","offset":2,"size":3}]"#,
            r#"[{"unit":"a","offset":0,"size":2},{"unit":"a","offset":2,"size":3}]"#,
            r#"[{"unit":"other","offset":0,"size":2}]"#,
            r#"[{"unit":"a","offset":5,"size":1}]"#,
            r#"[{"unit":"b","offset":4,"size":0}]"#,
            r#"[{"unit":"b","offset":3,"size":18446744073709551615}]"#,
        ] {
            let index: LogIndex =
                serde_json::from_str(&format!("{{\"version\":1,\"logs\":{logs}}}",))?;
            assert!(index.validate(5, &members).is_err(), "{logs}");
        }
        Ok(())
    }
}
