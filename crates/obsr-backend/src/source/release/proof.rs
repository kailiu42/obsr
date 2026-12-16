//! In-snapshot checks for the exact current result files selected by a release.

use std::collections::{BTreeMap, BTreeSet};

use obsr_db::build::Target;
use obsr_db::build::binaries::{Binary, BinaryOrigin, BinaryRepository, PgBinaries};
use obsr_db::build::history::{JobHistoryFilter, job_history};
use obsr_db::build::jobs::{BuildJobRepository, BuildJobState, JobAttempt, PgBuildJobs};
use obsr_db::build::provenance::{BinaryEvidence, PgBinaryProvenance, ProvenanceMatch};
use obsr_db::build::success_meta::{PgSuccessMeta, SuccessMetaRepository};
use obsr_db::build::transfers::{
    EvidenceFile, FileEvidence, InputFile, PgTransfers, TransferInput,
};
use obsr_model::types::{BuildOutcome, MultibuildName, Producer, Prpa};
use obsr_source::srcstore::release::ReleaseSourcePreview;
use obsr_storage_client::v1::transfer::TransferView;
use obsr_storage_client::{ShardId, StorageClient};
use sqlx::PgConnection;

use super::{SourceErrorKind, SourceServiceError, stale};

const MAX_EVIDENCE_FILES: usize = 1024;

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ViewKey {
    shard: i64,
    target: Prpa,
    producer: MultibuildName,
}

impl ViewKey {
    pub(super) fn new(shard: i64, target: Prpa, producer: MultibuildName) -> Self {
        Self {
            shard,
            target,
            producer,
        }
    }
}

pub(super) enum Views {
    Discover(BTreeSet<ViewKey>),
    Resolved(BTreeMap<ViewKey, Option<TransferView>>),
}

impl Default for Views {
    fn default() -> Self {
        Self::Discover(BTreeSet::new())
    }
}

impl Views {
    pub(super) fn needs_storage(&self) -> bool {
        matches!(self, Self::Discover(pending) if !pending.is_empty())
    }

    pub(super) async fn resolve(self, storage: &StorageClient) -> Result<Self, SourceServiceError> {
        let Self::Discover(pending) = self else {
            return Ok(self);
        };
        let mut views = BTreeMap::new();
        for key in pending {
            let view = storage
                .transfer_view(ShardId(key.shard), &key.target, &key.producer)
                .await?;
            views.insert(key, view);
        }
        Ok(Self::Resolved(views))
    }
}

pub(super) async fn resolve(
    conn: &mut PgConnection,
    source: &ReleaseSourcePreview,
    target: Target,
    scope: ViewKey,
    views: &mut Views,
) -> Result<TransferInput, SourceServiceError> {
    let generation = PgBinaries
        .full_generation(conn, &target)
        .await
        .map_err(SourceServiceError::internal)?;
    let files = PgBinaries
        .list_package(conn, &target, &Producer::Package(scope.producer.clone()))
        .await
        .map_err(SourceServiceError::internal)?;
    if generation <= 0 || files.is_empty() {
        return Err(not_built());
    }
    if !direct(conn, source, &target, &scope, &files).await? {
        if source.effective_srcmd5 != source.raw_srcmd5 {
            // A previously released result can only attest its self-contained
            // destination snapshot, not a newly expanded service or source link.
            return Err(not_built());
        }
        match views {
            Views::Resolved(views) => {
                let view = views.get(&scope).ok_or_else(stale)?.ok_or_else(not_built)?;
                verify_transfer(conn, source, &target, &scope.producer, view, &files).await?;
            }
            Views::Discover(pending) => {
                pending.insert(ViewKey::new(
                    scope.shard,
                    scope.target,
                    scope.producer.clone(),
                ));
            }
        }
    }
    Ok(TransferInput {
        package_id: source.package_id,
        revision_id: source.revision_id,
        repository_id: target.repository_id,
        arch: target.arch,
        producer: scope.producer,
        generation,
        files: files
            .into_iter()
            .map(|binary| InputFile {
                binary_id: binary.id,
                filename: binary.file.filename,
                sha256: binary.file.sha256,
            })
            .collect(),
        selection: source.selection.clone(),
    })
}

async fn direct(
    conn: &mut PgConnection,
    source: &ReleaseSourcePreview,
    target: &Target,
    scope: &ViewKey,
    files: &[Binary],
) -> Result<bool, SourceServiceError> {
    let Some(attempt) = files.first().and_then(job) else {
        return Ok(false);
    };
    if files.iter().any(|file| job(file) != Some(attempt)) {
        return Ok(false);
    }
    let success = PgSuccessMeta
        .get_many(conn, target, std::slice::from_ref(&scope.producer))
        .await
        .map_err(SourceServiceError::internal)?;
    if success.get(&scope.producer).is_some_and(|row| {
        let meta = &row.metadata;
        meta.job_id != attempt.id
            || meta.job_attempt != attempt.attempt
            || meta.srcmd5 != source.effective_srcmd5
    }) {
        return Ok(false);
    }
    let location = PgBuildJobs
        .locate(conn, attempt.id)
        .await
        .map_err(SourceServiceError::internal)?;
    if location.is_none_or(|job| {
        job.state != BuildJobState::Done
            || job.job != attempt
            || job.target != *target
            || job.package_name != scope.producer
    }) {
        return Ok(false);
    }
    let history = job_history(
        conn,
        &scope.target,
        JobHistoryFilter {
            package: Some(&scope.producer),
            outcome: Some(&BuildOutcome::Succeeded),
            ..JobHistoryFilter::default()
        },
        1,
    )
    .await?;
    let revision = source.rev.to_string();
    if history.first().is_none_or(|row| {
        row.job_id != attempt.id.get()
            || u32::try_from(row.attempt) != Ok(attempt.attempt.get())
            || row.rev.as_deref() != Some(revision.as_str())
            || row.srcmd5 != source.effective_srcmd5.as_str()
            || row
                .verifymd5
                .as_deref()
                .is_some_and(|digest| digest != source.content_srcmd5.as_str())
    }) {
        return Ok(false);
    }
    let evidence: Vec<_> = files
        .iter()
        .map(|binary| BinaryEvidence {
            binary_id: binary.id,
            target,
            producer: &scope.producer,
            sha256: &binary.file.sha256,
            size: binary.file.size,
            job: Some(attempt),
        })
        .collect();
    let matches = PgBinaryProvenance
        .verify(conn, &evidence)
        .await
        .map_err(SourceServiceError::internal)?;
    Ok(matches.len() == files.len()
        && matches.into_iter().all(|proof| {
            proof
                == ProvenanceMatch::Verified {
                    package_id: source.package_id,
                    job: attempt,
                }
        }))
}

async fn verify_transfer(
    conn: &mut PgConnection,
    source: &ReleaseSourcePreview,
    target: &Target,
    producer: &MultibuildName,
    view: TransferView,
    files: &[Binary],
) -> Result<(), SourceServiceError> {
    for batch in files.chunks(MAX_EVIDENCE_FILES) {
        let facts: Vec<_> = batch
            .iter()
            .map(|binary| EvidenceFile {
                binary_id: binary.id,
                filename: &binary.file.filename,
                sha256: &binary.file.sha256,
                size: binary.file.size,
                job: job(binary),
            })
            .collect();
        let evidence = PgTransfers
            .target_evidence(conn, target, producer, view.generation, &facts)
            .await
            .map_err(SourceServiceError::internal)?;
        if evidence.files.len() != facts.len() || !evidence.files.into_iter().all(|file| matches!(
            file,
            FileEvidence::Verified(proof)
                if proof.package_id == source.package_id && proof.revision_id == source.revision_id
                    && proof.receipt.transfer_id == view.transfer_id && proof.receipt.attempt == view.attempt
        )) {
            return Err(not_built());
        }
    }
    Ok(())
}

fn job(binary: &Binary) -> Option<JobAttempt> {
    match binary.file.origin {
        BinaryOrigin::Job { id, attempt } => Some(JobAttempt { id, attempt }),
        BinaryOrigin::Upload => None,
    }
}

fn not_built() -> SourceServiceError {
    SourceServiceError::new(
        SourceErrorKind::Conflict,
        "release_source_not_built",
        "no verified successful build result matches this source revision",
    )
}
