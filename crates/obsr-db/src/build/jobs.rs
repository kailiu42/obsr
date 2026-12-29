//! Durable build jobs, worker lease fencing, and shard-local import claims.

use std::collections::HashSet;
use std::future::Future;
use std::num::NonZeroU32;
use std::time::Duration;

use obsr_model::events::{BuildCancelledV1, EventPayload};
use obsr_model::types::{
    Arch, Attempt, BuildOutcome, EffectivePolicy, FailureResolution, GrantRecord, JobId, LeaseId,
    Md5, MultibuildName, Prpa, ResourceProfile, ResourceTelemetry, ResourceVector, RetryState,
    RevSpec, Sha256, SrcMd5,
};
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use sqlx::postgres::PgTransaction;
use sqlx::types::Json;
use time::OffsetDateTime;

use super::binaries::BinaryFile;
use super::meta::meta_md5;
use super::reservations::{self, WorkerReservation};
use super::{
    BuildError, ReaperEpoch, SchedulerEpoch, Target, badhost, history, policies, profiles,
    provenance, telemetry,
};
use crate::dispatch::DispatchQueue;
use crate::error::constraint;
use crate::events::{self, NewEvent};
use crate::lease::{Attempt as QueueAttempt, Claim};
use crate::pool::{self, Db};
use crate::sign::{SignedFormat, SignedOutputs};
use crate::transitions::StateMachine;
use crate::wakeup::{self, Topic};

mod check;
mod reads;
mod retry;
mod saved;
mod sysrq;
mod waiting;
mod yocto;
pub use check::{CheckFormat, FrozenCheck};
pub use reads::{
    ActiveJob, BuildingJob, ControlJob, DispatchInputs, ExpiredLease, QueueStats, WorkerGrants,
    control_jobs, lock_control_job, yocto_control_jobs,
};
pub use retry::RetryContext;
pub use saved::{SavedBuildInfo, SavedBuildInfoSelector};
pub use sysrq::{SysrqHint, notify_sysrq};
pub use waiting::WaitingJob;
pub use yocto::{FinishedYoctoImport, NewYoctoBuildJob, YoctoBuildJob, YoctoCommit};
pub use yocto::{
    WaitingYoctoJob, YoctoAssignmentView, YoctoClaim, YoctoDomainCaps, YoctoDomainRef,
    YoctoPricedCandidate,
};

const MATCH_BATCH: i64 = 64;
const MATCH_BUDGET: i64 = 4_096;

/// Exclude the assigned worker generation for 15 minutes after accepting its bad-host result.
pub const BADHOST_PENALTY: Duration = Duration::from_secs(15 * 60);

/// State of a job in the scheduler, dispatcher, signing, or import pipeline.
///
/// When changing the transition table, update PostgreSQL's
/// `check_build_jobs_transition()` in a forward migration in the same PR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BuildJobState {
    /// Ready for dispatch.
    Scheduled,
    /// Assigned to a worker.
    Dispatched,
    /// A worker has started building.
    Building,
    /// The result awaits signing.
    Signing,
    /// The result awaits import.
    Finished,
    /// The result has been imported.
    Done,
    /// The job was cancelled.
    Cancelled,
    /// The job failed without an importable result.
    Failed,
}

impl BuildJobState {
    pub(super) fn parse(value: &str) -> Result<Self, BuildError> {
        Self::from_db_str(value).ok_or(BuildError::InvalidInput)
    }
}

impl StateMachine for BuildJobState {
    const MACHINE: &'static str = "build_jobs";
    const STATES: &'static [Self] = &[
        Self::Scheduled,
        Self::Dispatched,
        Self::Building,
        Self::Signing,
        Self::Finished,
        Self::Done,
        Self::Cancelled,
        Self::Failed,
    ];
    const INITIAL: &'static [Self] = &[Self::Scheduled];
    const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Scheduled, Self::Dispatched),
        (Self::Scheduled, Self::Cancelled),
        (Self::Scheduled, Self::Failed),
        (Self::Dispatched, Self::Building),
        (Self::Dispatched, Self::Scheduled),
        (Self::Dispatched, Self::Signing),
        (Self::Dispatched, Self::Finished),
        (Self::Dispatched, Self::Cancelled),
        (Self::Building, Self::Scheduled),
        (Self::Building, Self::Signing),
        (Self::Building, Self::Finished),
        (Self::Building, Self::Cancelled),
        (Self::Signing, Self::Finished),
        (Self::Signing, Self::Cancelled),
        // Only a settled, same-attempt pesign handoff can take this edge.
        (Self::Signing, Self::Scheduled),
        (Self::Finished, Self::Done),
        (Self::Finished, Self::Cancelled),
        (Self::Finished, Self::Failed),
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Dispatched => "dispatched",
            Self::Building => "building",
            Self::Signing => "signing",
            Self::Finished => "finished",
            Self::Done => "done",
            Self::Cancelled => "cancelled",
            Self::Failed => "failed",
        }
    }
}

/// Scheduler input for a new job, including the exact XML to send to the worker.
#[derive(Debug, Clone, Copy)]
pub struct NewBuildJob<'data> {
    /// Build destination.
    pub target: &'data Target,
    /// Source package, with its flavor if applicable.
    pub package_name: &'data MultibuildName,
    /// OBS backend job name.
    pub job_name: &'data str,
    /// Source checksum or Git object ID.
    pub srcmd5: &'data SrcMd5,
    /// Checksum or Git object ID for verification, if different.
    pub verifymd5: Option<&'data SrcMd5>,
    /// Source revision used to build.
    pub rev: Option<&'data RevSpec>,
    /// Combined package version and release.
    pub versrel: &'data str,
    /// Recipe type selected at scheduling time, if known.
    pub recipe_type: Option<&'data str>,
    /// Recipe-specified parallelism ceiling, if any.
    pub recipe_max_jobs: Option<NonZeroU32>,
    /// Build counter within this version and release.
    pub bcnt: i32,
    /// Human-readable scheduling reason.
    pub reason: Option<&'data str>,
    /// Complete OBS buildinfo XML.
    pub buildinfo: &'data str,
    /// Build dependency metadata computed at scheduling time.
    pub meta: &'data str,
    /// Checksum of `meta` as computed by [`meta_md5`].
    pub meta_md5: &'data Md5,
    /// Whether successful results must be signed before import.
    pub sign: bool,
    /// Higher scores dispatch first.
    pub dispatch_score: f64,
}

/// Fencing token for scheduler cancellation or import, which do not own a worker lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JobAttempt {
    /// Durable job identity.
    pub id: JobId,
    /// Current attempt; zero identifies an undispatched job.
    pub attempt: Attempt,
}

impl JobAttempt {
    fn db(self) -> Result<(i64, i32), BuildError> {
        let id = self.id.get();
        if id <= 0 {
            return Err(BuildError::Fenced);
        }
        let attempt = i32::try_from(self.attempt.get()).map_err(|_| BuildError::Fenced)?;
        Ok((id, attempt))
    }
}

/// Current routing, state, and staging reference for a durable job.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct JobLocation {
    /// Job identity and current attempt.
    pub job: JobAttempt,
    /// State when the job was read.
    pub state: BuildJobState,
    /// Effective cancellation mode, including requests missed by the dispatcher.
    pub cancel_mode: Option<CancelMode>,
    /// Destination repository and architecture.
    pub target: Target,
    /// Source package, with its flavor if applicable.
    pub package_name: MultibuildName,
    /// Repository shard assigned at scheduling time.
    pub repo_shard_id: i64,
    /// Lease that committed the recorded submission, if any.
    pub committed_lease_id: Option<LeaseId>,
}

/// Fencing token for writes from one assignment generation of a worker attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct JobLease {
    /// Attempt authorized by this assignment.
    pub job: JobAttempt,
    /// Generation of the worker session's assignment.
    pub lease_id: LeaseId,
}

impl JobLease {
    /// Converts a worker protocol token without truncating unsigned identifiers.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Fenced`] for zero or out-of-range identifiers or attempts.
    pub fn from_wire(job: u64, attempt: u32, lease_id: u64) -> Result<Self, BuildError> {
        let id = i64::try_from(job).map_err(|_| BuildError::Fenced)?;
        let token = Self {
            job: JobAttempt {
                id: JobId::new(id),
                attempt: Attempt::new(attempt),
            },
            lease_id: LeaseId::new(lease_id),
        };
        token.db()?;
        Ok(token)
    }

    fn db(self) -> Result<(i64, i32, i64), BuildError> {
        let (id, attempt) = self.job.db()?;
        let lease_id = i64::try_from(self.lease_id.get()).map_err(|_| BuildError::Fenced)?;
        if attempt == 0 || lease_id == 0 {
            return Err(BuildError::Fenced);
        }
        Ok((id, attempt, lease_id))
    }
}

/// A live assignment after a handover to a new session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HandedOver {
    /// Replacement token; the previous lease ID is now fenced.
    pub lease: JobLease,
    /// Expiration measured by the database.
    pub lease_expires_at: OffsetDateTime,
}

/// Requested worker behavior when the scheduler cancels a live attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelMode {
    /// Stop and submit failure logs.
    Kill,
    /// Stop without submitting a result.
    Discard,
    /// Stop and submit logs for a bad host; retry on another host.
    BadHost,
}

impl CancelMode {
    /// Merges requests without restoring an earlier result's import eligibility.
    #[must_use]
    pub const fn stronger(self, other: Self) -> Self {
        match (self, other) {
            (Self::Discard, _) | (_, Self::Discard) => Self::Discard,
            (Self::Kill, _) | (_, Self::Kill) => Self::Kill,
            _ => Self::BadHost,
        }
    }

    pub(super) fn parse(value: &str) -> Result<Self, BuildError> {
        match value {
            "kill" => Ok(Self::Kill),
            "discard" => Ok(Self::Discard),
            "badhost" => Ok(Self::BadHost),
            _ => Err(BuildError::InvalidInput),
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Kill => "kill",
            Self::Discard => "discard",
            Self::BadHost => "badhost",
        }
    }
}

/// Effect of cancelling a specific attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CancelOutcome {
    /// The unleased job was cancelled immediately.
    Cancelled,
    /// The worker still holds the lease.
    Requested {
        /// Strongest request for this attempt.
        mode: CancelMode,
        /// Whether the request changed and a notification was queued.
        changed: bool,
    },
}

/// The current runnable attempt selected by package cancellation and its outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageCancel {
    /// Attempt observed under the job row lock.
    pub job: JobAttempt,
    /// Whether cancellation was immediate or requested from a worker.
    pub outcome: CancelOutcome,
}

/// Lease deadline and any cancellation the dispatcher must forward to the worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildRenewal {
    /// Database deadline, unchanged during cancellation.
    pub lease_expires_at: OffsetDateTime,
    /// Pending request, even if its notification was lost.
    pub cancel: Option<CancelMode>,
}

/// An expired attempt recovered by the dispatcher leader.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reaped {
    /// The attempt whose lease expired.
    pub job: JobAttempt,
    /// Scheduled for retry or cancelled.
    pub state: BuildJobState,
}

/// A verified staging entry in a committed build result.
///
/// The staging service validates the protocol path and checks both hashes against the bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResultFile {
    /// Validated relative staging path.
    pub name: String,
    /// Byte count.
    pub size: u64,
    /// Content SHA-256.
    pub sha256: Sha256,
    /// Content MD5.
    pub md5: Md5,
}

/// A submission is accepted once for a particular attempt and lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitStatus {
    /// The submission settled the live lease.
    Accepted,
    /// The submission settled the live lease and requeued the job for self-healing.
    Requeued,
    /// The same result was already committed with that lease.
    AlreadyCommitted,
}

/// Stage responsible for an unrecoverable job failure.
#[derive(Debug, Clone, Copy)]
pub enum FailureStage<'epoch> {
    /// A scheduler elected for the job's architecture failed a scheduled job.
    Scheduling(&'epoch SchedulerEpoch),
    /// The shard importer failed a finished attempt.
    Import,
}

/// A committed result held under the shard importer's transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BuildImport {
    /// Attempt to fence when finishing the import.
    pub job: JobAttempt,
    /// Where to import the result.
    pub target: Target,
    /// Source package, with its flavor if applicable.
    pub package_name: MultibuildName,
    /// OBS backend job name.
    pub job_name: String,
    /// Source checksum or Git object ID recorded when the job was scheduled.
    pub srcmd5: SrcMd5,
    /// Separate verification checksum recorded at scheduling, if provided.
    pub verifymd5: Option<SrcMd5>,
    /// Dependency metadata recorded when the job was scheduled, absent for older jobs.
    pub meta: Option<String>,
    /// Checksum of `meta` as computed by [`meta_md5`], absent for older jobs.
    pub meta_md5: Option<Md5>,
    /// Result after signing, if signing was required.
    pub outcome: BuildOutcome,
    /// Verified staging entries.
    pub manifest: Vec<ResultFile>,
    /// Fingerprint recorded by the successful signer for this build attempt.
    pub key_fingerprint: Option<String>,
    /// Winning signing attempt, distinct from the build attempt.
    pub sign_attempt: Option<i32>,
    // Keep malformed output local to this job instead of failing the shard's batch.
    signed_outputs: Result<SignedOutputs, &'static str>,
}

impl BuildImport {
    /// Returns the winning outputs for a format requiring per-package signatures.
    /// Call before importing Arch or APK files; never substitute the original files.
    ///
    /// # Errors
    /// Returns [`BuildError::InvalidSignedOutputs`] for missing, malformed or mismatched outputs.
    pub fn signed_outputs(&self, expected: SignedFormat) -> Result<&SignedOutputs, BuildError> {
        use BuildError::InvalidSignedOutputs;

        let outputs = self
            .signed_outputs
            .as_ref()
            .map_err(|reason| InvalidSignedOutputs(reason))?;
        if outputs.format != expected {
            return Err(InvalidSignedOutputs("unexpected package format"));
        }
        if self.key_fingerprint.is_none() {
            return Err(InvalidSignedOutputs("missing key fingerprint"));
        }
        let attempt = self
            .sign_attempt
            .ok_or(InvalidSignedOutputs("missing signing attempt"))?;
        outputs
            .validate(&self.manifest, attempt)
            .map_err(InvalidSignedOutputs)?;
        Ok(outputs)
    }
}

/// Read and write durable job state. Writes use the caller's PostgreSQL transaction.
///
/// Roll back the transaction on error. Lease checks use the database clock after acquiring
/// the row lock, so these methods do not renew or settle a lease that expired while waiting.
pub trait BuildJobRepository: Sync {
    /// Reads the current attempt and worker payload without locking the job.
    /// Fence subsequent writes against the lease, including after handover.
    ///
    /// # Errors
    /// Returns an error if the query or decoding fails.
    fn dispatch_inputs(
        &self,
        connection: &mut PgConnection,
        id: JobId,
    ) -> impl Future<Output = Result<Option<DispatchInputs>, BuildError>> + Send;

    /// Reads persisted worker buildinfo for an authorized target and live source package ID.
    ///
    /// This unlocked snapshot never substitutes another revision or package incarnation.
    /// Unbound legacy jobs and purged jobs are not visible.
    ///
    /// # Errors
    /// Returns an error if the query or decoding fails.
    fn saved_buildinfo(
        &self,
        connection: &mut PgConnection,
        target: &Target,
        package_id: i64,
        package: &MultibuildName,
        selector: SavedBuildInfoSelector<'_>,
    ) -> impl Future<Output = Result<Option<SavedBuildInfo>, BuildError>> + Send;

    /// Lists active package assignments by worker and job ID. This unlocked snapshot
    /// is for status reporting, not authorization of writes.
    ///
    /// # Errors
    /// Returns an error if the query or decoding fails.
    fn active_jobs(
        &self,
        connection: &mut PgConnection,
    ) -> impl Future<Output = Result<Vec<ActiveJob>, BuildError>> + Send;

    /// Lists a worker's dispatched and building package and Yocto leases in job ID order.
    /// Unknown workers have no leases.
    ///
    /// Use this unlocked snapshot only to prefilter resume requests. A lease
    /// can change or expire after the read, so writes still require fencing
    /// under lock, as in [`Self::hand_over`].
    ///
    /// # Errors
    /// Returns an error if the query or decoding fails.
    fn active_leases_for_worker(
        &self,
        connection: &mut PgConnection,
        worker_id: &str,
    ) -> impl Future<Output = Result<Vec<JobLease>, BuildError>> + Send;

    /// Locates a live log stream without locking the job. The attempt may
    /// change before the caller reads the stream; writes still require fencing.
    ///
    /// # Errors
    /// Returns an error if the query or decoding fails.
    fn active_for_package(
        &self,
        connection: &mut PgConnection,
        target: &Target,
        package: &MultibuildName,
    ) -> impl Future<Output = Result<Option<JobAttempt>, BuildError>> + Send;

    /// Lists only started builds for this target in package order, without locking.
    /// A dispatcher must still check the attempt before forwarding a signal.
    ///
    /// # Errors
    /// Returns an error if the query or decoding fails.
    fn building_jobs(
        &self,
        connection: &mut PgConnection,
        target: &Target,
    ) -> impl Future<Output = Result<Vec<BuildingJob>, BuildError>> + Send;

    /// Returns nonzero counts of scheduled jobs with attempts remaining, by
    /// architecture. This unlocked snapshot does not reserve work.
    ///
    /// # Errors
    /// Returns an error if the query or decoding fails.
    fn scheduled_counts(
        &self,
        connection: &mut PgConnection,
    ) -> impl Future<Output = Result<Vec<(Arch, u64)>, BuildError>> + Send;

    /// Reads a package job without locking it. Use the write methods to fence changes.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails or the stored job cannot be decoded.
    fn locate(
        &self,
        connection: &mut PgConnection,
        id: JobId,
    ) -> impl Future<Output = Result<Option<JobLocation>, BuildError>> + Send;

    /// Lists scheduled attempts that the scheduler must settle with `mark_failed`.
    /// Poll even when no `exhausted` notification arrives.
    fn exhausted(
        &self,
        connection: &mut PgConnection,
        arch: &Arch,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<JobAttempt>, BuildError>> + Send;

    /// Finds the highest-ID attempt for the package awaiting signing or import.
    ///
    /// The job may settle after this read. If its staged log disappears, retry
    /// against the archived log.
    ///
    /// # Errors
    ///
    /// Returns an error if the lookup fails or the stored attempt cannot be decoded.
    fn committed_for_package(
        &self,
        connection: &mut PgConnection,
        target: &Target,
        package: &MultibuildName,
    ) -> impl Future<Output = Result<Option<JobAttempt>, BuildError>> + Send;

    /// Creates a runnable job and queues its dispatch notification in the same transaction.
    ///
    /// This legacy entry point does not bind a source owner. Use
    /// [`PgBuildJobs::create_with_producer`] when scheduling new work with provenance.
    fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        job: NewBuildJob<'_>,
    ) -> impl Future<Output = Result<JobId, BuildError>> + Send;

    /// Updates a batch of scheduled jobs, locking them in ascending ID order.
    fn update_dispatch_scores(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        scores: &[(JobId, f64)],
    ) -> impl Future<Output = Result<(), BuildError>> + Send;

    /// Updates changed scores on unlocked jobs still scheduled on the epoch's architecture.
    ///
    /// Returns the number of updated jobs. Missing, busy, and ineligible jobs are skipped.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Fenced`] for a stale epoch, [`BuildError::InvalidInput`] for
    /// duplicate or nonpositive IDs or nonfinite scores, or a database error.
    fn refresh_dispatch_scores(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        scores: &[(JobId, f64)],
    ) -> impl Future<Output = Result<u64, BuildError>> + Send;

    /// Cancels an unleased job or requests cancellation from the worker holding the lease.
    ///
    /// This can also cancel an attempt awaiting import. Use
    /// [`PgBuildJobs::cancel_yocto`] to preserve committed Yocto results.
    fn cancel(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        job: JobAttempt,
        mode: CancelMode,
    ) -> impl Future<Output = Result<CancelOutcome, BuildError>> + Send;

    /// Cancels the package's current scheduled, dispatched, or building attempt, if any.
    ///
    /// Use a `READ COMMITTED` transaction so the row lock can observe a concurrent assignment's
    /// new attempt. At `REPEATABLE READ` a concurrent row change may cause a serialization error.
    /// Use [`Self::cancel`] for attempts already awaiting signing or import.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::Fenced`] for a stale epoch or mismatched architecture, or an
    /// error if locking the job, cancelling it, or recording the cancellation fails.
    fn cancel_package(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        target: &Target,
        package: &MultibuildName,
        mode: CancelMode,
    ) -> impl Future<Output = Result<Option<PackageCancel>, BuildError>> + Send;

    /// Cancels only a dispatched or building attempt, leaving queued jobs untouched.
    /// Use `READ COMMITTED` as for [`Self::cancel_package`].
    ///
    /// # Errors
    /// Returns [`BuildError::Fenced`] for a stale epoch or mismatched architecture,
    /// or an error if locking or requesting cancellation fails.
    fn cancel_live_package(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        target: &Target,
        package: &MultibuildName,
        mode: CancelMode,
    ) -> impl Future<Output = Result<Option<PackageCancel>, BuildError>> + Send;

    /// Transitions a live dispatched attempt to building.
    fn mark_started(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
    ) -> impl Future<Output = Result<(), BuildError>> + Send;

    /// Replaces the lease generation and session on a live attempt; the worker is unchanged.
    /// Pending cancellation fences handover: forward the mode from `locate` instead.
    fn hand_over(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
        session_id: &str,
        duration: Duration,
    ) -> impl Future<Output = Result<HandedOver, BuildError>> + Send;

    /// Extends a live assignment unless cancellation is pending. Forward the returned
    /// request; the worker has only the remaining lease to submit permitted logs.
    fn renew(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
        duration: Duration,
    ) -> impl Future<Output = Result<BuildRenewal, BuildError>> + Send;

    /// Accepts a result or recognizes an identical retry of the same fenced submission.
    fn commit_result(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
        outcome: &BuildOutcome,
        manifest: &[ResultFile],
    ) -> impl Future<Output = Result<CommitStatus, BuildError>> + Send;

    /// Releases an uncommitted assignment, requeuing it unless cancellation was requested.
    fn release(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
    ) -> impl Future<Output = Result<(), BuildError>> + Send;

    /// Locks up to `limit` committed package jobs for one shard until the transaction ends.
    fn claim_imports(
        &self,
        tx: &mut PgTransaction<'_>,
        shard: i64,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<BuildImport>, BuildError>> + Send;

    /// Finishes import and records history and the outbox event as one atomic write.
    ///
    /// A successful job scheduled with a source owner requires
    /// [`PgBuildJobs::mark_imported_with_files`] instead.
    fn mark_imported(
        &self,
        tx: &mut PgTransaction<'_>,
        job: JobAttempt,
    ) -> impl Future<Output = Result<(), BuildError>> + Send;

    /// Settles a scheduled or committed job with an unrecoverable error.
    ///
    /// A package import failure records history and an outbox event atomically. For
    /// transient import errors, roll back and retry rather than settling the job.
    fn mark_failed(
        &self,
        tx: &mut PgTransaction<'_>,
        job: JobAttempt,
        stage: FailureStage<'_>,
        reason: &str,
    ) -> impl Future<Output = Result<(), BuildError>> + Send;

    /// Removes terminal jobs whose terminal transition predates `older_than`.
    fn purge_terminal(
        &self,
        tx: &mut PgTransaction<'_>,
        older_than: OffsetDateTime,
    ) -> impl Future<Output = Result<u64, BuildError>> + Send;
}

/// Stateless PostgreSQL repository for build jobs.
#[derive(Debug, Clone, Copy)]
pub struct PgBuildJobs;

impl PgBuildJobs {
    /// Reads the site-wide dispatch-eligible job count and longest known tail.
    ///
    /// # Errors
    ///
    /// Returns an error if the query fails or the aggregate values are invalid.
    pub async fn queue_stats(
        &self,
        connection: &mut PgConnection,
    ) -> Result<QueueStats, BuildError> {
        reads::queue_stats(connection).await
    }

    /// Schedules a job with the stable base package selected by source resolution.
    ///
    /// The source owner can belong to a linked project, and every flavor of that
    /// package uses its base ID. The destination repository never selects the owner.
    ///
    /// # Errors
    ///
    /// Rejects stale leadership, a deleted or mismatched owner, and invalid job data.
    /// Returns database errors without committing the caller's transaction.
    pub async fn create_with_producer(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        job: NewBuildJob<'_>,
        package_id: i64,
    ) -> Result<JobId, BuildError> {
        create_job(tx, epoch, job, Some(package_id)).await
    }

    /// Refreshes critical-path estimates for scheduled attempts in this scheduler's architecture.
    ///
    /// Returns the number of changed rows, skipping locked jobs and unchanged estimates.
    /// A missing estimate clears an existing one. The scheduler epoch is checked even for
    /// an empty batch.
    ///
    /// # Errors
    ///
    /// Returns an error for stale leadership, duplicate or nonpositive job IDs, out-of-range
    /// durations, or database failures.
    pub async fn refresh_tail_seconds(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        tails: &[(JobAttempt, Option<u64>)],
    ) -> Result<u64, BuildError> {
        epoch.fence(tx).await?;
        if tails.is_empty() {
            return Ok(0);
        }
        let mut seen = HashSet::with_capacity(tails.len());
        let mut ids = Vec::with_capacity(tails.len());
        let mut attempts = Vec::with_capacity(tails.len());
        let mut values = Vec::with_capacity(tails.len());
        for &(job, seconds) in tails {
            let id = job.id.get();
            if id <= 0 || !seen.insert(id) {
                return Err(BuildError::InvalidInput);
            }
            let seconds = seconds
                .map(i64::try_from)
                .transpose()
                .map_err(|_| BuildError::InvalidInput)?;
            ids.push(id);
            attempts.push(i64::from(job.attempt.get()));
            values.push(seconds);
        }
        let updated = sqlx::query!(
            "WITH locked AS MATERIALIZED (
                 SELECT j.id, tails.seconds
                 FROM unnest($1::bigint[], $2::bigint[], $3::bigint[]) AS tails(id, attempt, seconds)
                 JOIN build_jobs j ON j.id = tails.id AND j.attempt = tails.attempt
                 WHERE j.arch = $4 AND j.state = 'scheduled'
                   AND j.tail_seconds IS DISTINCT FROM tails.seconds
                 ORDER BY j.id FOR UPDATE OF j SKIP LOCKED
             )
             UPDATE build_jobs j SET tail_seconds = locked.seconds
             FROM locked WHERE j.id = locked.id",
            &ids,
            &attempts,
            &values as _,
            epoch.arch.as_str(),
        )
        .execute(&mut **tx)
        .await
        .map_err(job_write)?;
        Ok(updated.rows_affected())
    }

    /// Reads the current attempt's grant, if it was assigned with sizing data.
    ///
    /// Older dispatchers do not overwrite the grant column. Ignore any record that
    /// does not identify the requested and currently stored attempt.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid attempt token or a failed database read.
    pub async fn resource_grant(
        &self,
        connection: &mut PgConnection,
        job: JobAttempt,
    ) -> Result<Option<GrantRecord>, BuildError> {
        let (id, attempt) = job.db()?;
        let grant = sqlx::query_scalar!(
            r#"SELECT resource_grant AS "resource_grant: Json<GrantRecord>" FROM build_jobs
               WHERE id = $1 AND attempt = $2 AND resource_grant -> 'attempt' = to_jsonb(attempt)"#,
            id,
            attempt,
        )
        .fetch_optional(connection)
        .await?;
        Ok(grant.flatten().map(|value| value.0))
    }

    /// Summarizes the grants of dispatched and building attempts in worker ID order.
    ///
    /// An expired assignment counts until it leaves an active state. Jobs without
    /// a grant for their current attempt are counted as unpriced.
    ///
    /// # Errors
    ///
    /// Returns an error if the query or decoding fails.
    pub async fn active_grants(
        &self,
        connection: &mut PgConnection,
    ) -> Result<Vec<WorkerGrants>, BuildError> {
        reads::active_grants(connection).await
    }

    /// Settles an attempt and archives its telemetry in the caller's transaction.
    ///
    /// Only the accepted submission writes telemetry. An identical result retry
    /// may carry different observations without conflicting with the stored result.
    /// A failure resolution is advisory: a retry that no longer matches the
    /// locked job's state settles as a normal failure.
    ///
    /// # Errors
    ///
    /// Returns an error for stale leases, conflicting submissions, or failed writes.
    /// Roll back the caller's transaction on error.
    pub async fn commit_result_with_telemetry(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
        outcome: &BuildOutcome,
        manifest: &[ResultFile],
        observations: Option<ResourceTelemetry>,
        resolution: Option<FailureResolution>,
    ) -> Result<CommitStatus, BuildError> {
        let (id, attempt, lease_id) = lease.db()?;
        let outcome = match outcome {
            BuildOutcome::Succeeded
            | BuildOutcome::Failed
            | BuildOutcome::Unchanged
            | BuildOutcome::GenBuildReqs
            | BuildOutcome::BadHost => outcome.as_str(),
            _ => return Err(BuildError::InvalidInput),
        };
        let mut ordered: Vec<_> = manifest.iter().collect();
        ordered.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        if ordered
            .windows(2)
            .any(|files| files[0].name == files[1].name)
        {
            return Err(BuildError::InvalidInput);
        }
        let manifest = serde_json::to_value(&ordered)?;
        let row = sqlx::query!(
            r#"SELECT sign, arch, repo_shard_id, cancel_mode, committed_lease_id, manifest_digest, max_attempts,
                   resource_retries, weak_retry_used, race_retry_used,
                   sha256(convert_to(jsonb_build_array($4::text, $5::jsonb)::text, 'UTF8')) AS "digest!"
               FROM build_jobs WHERE id = $1 AND attempt = $2
                   AND (lease_id = $3 OR committed_lease_id = $3) AND kind = 'package'
               FOR UPDATE"#,
            id,
            attempt,
            lease_id,
            outcome,
            manifest,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(BuildError::Fenced)?;
        if row.committed_lease_id == Some(lease_id) {
            return if row.manifest_digest.as_deref() == Some(row.digest.as_slice()) {
                Ok(CommitStatus::AlreadyCommitted)
            } else {
                Err(BuildError::Conflict)
            };
        }
        if !matches!(
            (row.cancel_mode.as_deref(), outcome),
            (None, _) | (Some("kill"), "failed") | (Some("badhost"), "badhost"),
        ) {
            return Err(BuildError::Fenced);
        }
        let uncancelled_failure = outcome == "failed" && row.cancel_mode.is_none();
        let retry = commit_retry(
            resolution.as_ref(),
            uncancelled_failure && attempt < row.max_attempts,
            row.resource_retries,
            row.weak_retry_used,
            row.race_retry_used,
        )?;
        let (state, result) = match (outcome, retry.is_some()) {
            ("badhost", _) | (_, true) => ("scheduled", None),
            ("succeeded", _) if row.sign => ("signing", Some(outcome)),
            _ => ("finished", Some(outcome)),
        };
        let penalty = (outcome == "badhost")
            .then(|| lease_micros(BADHOST_PENALTY))
            .transpose()?;
        // Enqueue first if necessary, but bind both writes to the same post-lock lease check.
        let updated = sqlx::query!(
            "WITH live AS MATERIALIZED (
                 SELECT id, attempt, repo_shard_id, checked_at FROM build_jobs,
                     (SELECT clock_timestamp() AS checked_at) AS clock
                 WHERE id = $1 AND attempt = $2 AND lease_id = $3 AND lease_expires_at > checked_at
                     AND state IN ('dispatched', 'building')
             ), enqueued AS (
                 INSERT INTO sign_tasks (job_id, job_attempt, repo_shard_id)
                 SELECT id, attempt, repo_shard_id FROM live WHERE $4::text = 'signing'
                 RETURNING job_id
             )
             UPDATE build_jobs j SET state = $4, result = $5, manifest = $6, manifest_digest = $7,
                 committed_lease_id = $3, committed_at = live.checked_at,
                 badhosts = CASE WHEN $8::bigint IS NOT NULL THEN j.badhosts || jsonb_build_object(
                     j.worker_id, live.checked_at + $8::bigint * interval '1 microsecond')
                     ELSE j.badhosts END,
                 badhost_generations = CASE WHEN $8::bigint IS NOT NULL THEN
                     j.badhost_generations || jsonb_build_object(j.worker_id, j.claimed_badhost_generation)
                     ELSE j.badhost_generations END,
                 resource_retries = coalesce($9, j.resource_retries),
                 weak_retry_used = coalesce($10, j.weak_retry_used),
                 race_retry_used = coalesce($11, j.race_retry_used),
                 resource_floor = coalesce($12, j.resource_floor),
                 retry_jobs_cap = coalesce($13, j.retry_jobs_cap),
                 finished_at = CASE WHEN $4 <> 'scheduled' THEN live.checked_at END,
                 updated_at = live.checked_at, lease_id = NULL, session_id = NULL,
                 lease_expires_at = NULL, cancel_requested_at = NULL, cancel_mode = NULL
             FROM live WHERE j.id = live.id
                 AND ($4 <> 'signing' OR EXISTS (SELECT FROM enqueued WHERE job_id = j.id))",
            id,
            attempt,
            lease_id,
            state,
            result,
            manifest,
            row.digest,
            penalty,
            retry.map(|retry| i32::from(retry.state.resource_retries)),
            retry.map(|retry| retry.state.weak_used),
            retry.map(|retry| retry.state.race_used),
            retry.map(|retry| Json(retry.floor)) as _,
            retry.map(|retry| retry.jobs_cap),
        )
        .execute(&mut **tx)
        .await
        .map_err(job_write)?;
        fence_updated(updated.rows_affected())?;
        let requeued = retry.is_some();
        record_commit_telemetry(
            tx,
            (id, attempt),
            outcome,
            observations,
            resolution,
            uncancelled_failure,
            requeued,
        )
        .await?;
        match state {
            "scheduled" => notify_job(tx, &row.arch, attempt >= row.max_attempts).await?,
            "signing" => notify_shard(tx, "sign", row.repo_shard_id).await?,
            _ => notify_shard(tx, "import", row.repo_shard_id).await?,
        }
        Ok(if requeued {
            CommitStatus::Requeued
        } else {
            CommitStatus::Accepted
        })
    }

    /// Finishes a claimed import and records the exact indexed files for a bound success.
    ///
    /// Call in the `claim_imports` transaction, after replacing the producer's result
    /// with `files`. Supply the final files (including signing outputs) with the build
    /// attempt as their origin. A failed build or an empty successful result uses
    /// an empty slice. A legacy, unbound job settles without evidence.
    ///
    /// # Errors
    ///
    /// Rejects a stale settlement or conflicting file set. On any error, roll back the
    /// caller's transaction to discard the index replacement alongside the settlement.
    pub async fn mark_imported_with_files(
        &self,
        tx: &mut PgTransaction<'_>,
        job: JobAttempt,
        files: &[BinaryFile],
    ) -> Result<(), BuildError> {
        settle_import(tx, job, Some(files)).await
    }
}

impl BuildJobRepository for PgBuildJobs {
    async fn dispatch_inputs(
        &self,
        connection: &mut PgConnection,
        id: JobId,
    ) -> Result<Option<DispatchInputs>, BuildError> {
        reads::dispatch_inputs(connection, id).await
    }

    async fn saved_buildinfo(
        &self,
        connection: &mut PgConnection,
        target: &Target,
        package_id: i64,
        package: &MultibuildName,
        selector: SavedBuildInfoSelector<'_>,
    ) -> Result<Option<SavedBuildInfo>, BuildError> {
        saved::saved_buildinfo(connection, target, package_id, package, selector).await
    }

    async fn active_jobs(
        &self,
        connection: &mut PgConnection,
    ) -> Result<Vec<ActiveJob>, BuildError> {
        reads::active_jobs(connection).await
    }

    async fn active_leases_for_worker(
        &self,
        connection: &mut PgConnection,
        worker_id: &str,
    ) -> Result<Vec<JobLease>, BuildError> {
        reads::active_leases_for_worker(connection, worker_id).await
    }

    async fn active_for_package(
        &self,
        connection: &mut PgConnection,
        target: &Target,
        package: &MultibuildName,
    ) -> Result<Option<JobAttempt>, BuildError> {
        reads::active_for_package(connection, target, package).await
    }

    async fn building_jobs(
        &self,
        connection: &mut PgConnection,
        target: &Target,
    ) -> Result<Vec<BuildingJob>, BuildError> {
        reads::building_jobs(connection, target).await
    }

    async fn scheduled_counts(
        &self,
        connection: &mut PgConnection,
    ) -> Result<Vec<(Arch, u64)>, BuildError> {
        reads::scheduled_counts(connection).await
    }

    async fn locate(
        &self,
        connection: &mut PgConnection,
        id: JobId,
    ) -> Result<Option<JobLocation>, BuildError> {
        let row = sqlx::query!(
            "SELECT attempt, state, repository_id, arch, package_name, repo_shard_id,
                    committed_lease_id, cancel_mode
             FROM build_jobs WHERE id = $1 AND kind = 'package'",
            id.get(),
        )
        .fetch_optional(connection)
        .await?;
        row.map(|row| {
            Ok(JobLocation {
                job: from_db_attempt(id.get(), row.attempt)?,
                state: BuildJobState::parse(&row.state)?,
                cancel_mode: row
                    .cancel_mode
                    .as_deref()
                    .map(CancelMode::parse)
                    .transpose()?,
                target: Target {
                    repository_id: row.repository_id,
                    arch: row.arch.try_into()?,
                },
                package_name: row.package_name.try_into()?,
                repo_shard_id: row.repo_shard_id,
                committed_lease_id: row.committed_lease_id.map(from_db_lease).transpose()?,
            })
        })
        .transpose()
    }

    async fn exhausted(
        &self,
        connection: &mut PgConnection,
        arch: &Arch,
        limit: u32,
    ) -> Result<Vec<JobAttempt>, BuildError> {
        sqlx::query!(
            "SELECT id, attempt FROM build_jobs
             WHERE arch = $1 AND kind = 'package' AND state = 'scheduled'
                 AND attempt >= max_attempts
             ORDER BY id LIMIT $2",
            arch.as_str(),
            i64::from(limit),
        )
        .fetch_all(connection)
        .await?
        .into_iter()
        .map(|row| from_db_attempt(row.id, row.attempt))
        .collect()
    }

    async fn committed_for_package(
        &self,
        connection: &mut PgConnection,
        target: &Target,
        package: &MultibuildName,
    ) -> Result<Option<JobAttempt>, BuildError> {
        let row = sqlx::query!(
            "SELECT id, attempt FROM build_jobs
             WHERE repository_id = $1 AND arch = $2 AND package_name = $3
                 AND kind = 'package'
                 AND state IN ('signing', 'finished')
             ORDER BY id DESC LIMIT 1",
            target.repository_id,
            target.arch.as_str(),
            package.as_str(),
        )
        .fetch_optional(connection)
        .await?;
        row.map(|row| from_db_attempt(row.id, row.attempt))
            .transpose()
    }

    async fn create(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        job: NewBuildJob<'_>,
    ) -> Result<JobId, BuildError> {
        create_job(tx, epoch, job, None).await
    }

    async fn update_dispatch_scores(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        scores: &[(JobId, f64)],
    ) -> Result<(), BuildError> {
        epoch.fence(tx).await?;
        if scores.is_empty() {
            return Ok(());
        }
        let mut ids = Vec::with_capacity(scores.len());
        let mut values = Vec::with_capacity(scores.len());
        for &(id, score) in scores {
            if id.get() <= 0 || !score.is_finite() {
                return Err(BuildError::InvalidInput);
            }
            ids.push(id.get());
            values.push(score);
        }
        let eligible = sqlx::query_scalar!(
            r#"WITH locked AS MATERIALIZED (
                   SELECT id FROM build_jobs
                   WHERE id = ANY($1::bigint[]) AND arch = $3 AND state = 'scheduled'
                   ORDER BY id FOR UPDATE
               ), complete AS (
                   SELECT count(*) = cardinality($1::bigint[]) AS ok FROM locked
               ), updated AS (
                   UPDATE build_jobs j SET dispatch_score = scores.score, updated_at = clock_timestamp()
                   FROM unnest($1::bigint[], $2::double precision[]) AS scores(id, score), complete
                   WHERE j.id = scores.id AND complete.ok AND j.dispatch_score IS DISTINCT FROM scores.score
               )
               SELECT ok AS "ok!" FROM complete"#,
            &ids,
            &values,
            epoch.arch.as_str(),
        )
        .fetch_one(&mut **tx)
        .await
        .map_err(job_write)?;
        eligible.then_some(()).ok_or(BuildError::InvalidTransition)
    }

    async fn refresh_dispatch_scores(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        scores: &[(JobId, f64)],
    ) -> Result<u64, BuildError> {
        epoch.fence(tx).await?;
        if scores.is_empty() {
            return Ok(0);
        }
        let mut seen = HashSet::with_capacity(scores.len());
        let mut ids = Vec::with_capacity(scores.len());
        let mut values = Vec::with_capacity(scores.len());
        for &(id, score) in scores {
            if id.get() <= 0 || !score.is_finite() || !seen.insert(id) {
                return Err(BuildError::InvalidInput);
            }
            ids.push(id.get());
            values.push(score);
        }
        let updated = sqlx::query!(
            "WITH locked AS MATERIALIZED (
                 SELECT id FROM build_jobs
                 WHERE id = ANY($1::bigint[]) AND arch = $3 AND state = 'scheduled'
                 ORDER BY id FOR UPDATE SKIP LOCKED
             )
             UPDATE build_jobs j SET dispatch_score = scores.score, updated_at = clock_timestamp()
             FROM locked JOIN unnest($1::bigint[], $2::double precision[]) AS scores(id, score)
                 ON scores.id = locked.id
             WHERE j.id = locked.id AND j.dispatch_score IS DISTINCT FROM scores.score",
            &ids,
            &values,
            epoch.arch.as_str(),
        )
        .execute(&mut **tx)
        .await
        .map_err(job_write)?;
        Ok(updated.rows_affected())
    }

    async fn cancel(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        job: JobAttempt,
        mode: CancelMode,
    ) -> Result<CancelOutcome, BuildError> {
        epoch.fence(tx).await?;
        let (id, attempt) = job.db()?;
        let row = sqlx::query!(
            "SELECT state, cancel_mode, kind FROM build_jobs
             WHERE id = $1 AND attempt = $2 AND arch = $3 FOR UPDATE",
            id,
            attempt,
            epoch.arch.as_str(),
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(BuildError::Fenced)?;
        let outcome = cancel_locked(
            tx,
            (id, attempt),
            &row.state,
            row.cancel_mode.as_deref(),
            mode,
        )
        .await?;
        if row.kind == "yocto_build" && outcome == CancelOutcome::Cancelled {
            notify_job(tx, epoch.arch.as_str(), false).await?;
        }
        Ok(outcome)
    }

    async fn cancel_package(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        target: &Target,
        package: &MultibuildName,
        mode: CancelMode,
    ) -> Result<Option<PackageCancel>, BuildError> {
        cancel_matching(
            tx,
            epoch,
            target,
            package,
            None,
            CancelScope::Runnable,
            mode,
        )
        .await
    }

    async fn cancel_live_package(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        target: &Target,
        package: &MultibuildName,
        mode: CancelMode,
    ) -> Result<Option<PackageCancel>, BuildError> {
        cancel_matching(tx, epoch, target, package, None, CancelScope::Live, mode).await
    }

    async fn mark_started(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
    ) -> Result<(), BuildError> {
        let (id, attempt, lease_id) = lease.db()?;
        if lock_live(tx, id, attempt, lease_id).await? != BuildJobState::Dispatched {
            return Err(BuildError::InvalidTransition);
        }
        let result = sqlx::query!(
            "UPDATE build_jobs SET state = 'building', started_at = clock_timestamp(),
                 updated_at = clock_timestamp()
             WHERE id = $1 AND lease_expires_at > clock_timestamp()",
            id,
        )
        .execute(&mut **tx)
        .await
        .map_err(job_write)?;
        fence_updated(result.rows_affected())
    }

    async fn hand_over(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
        session_id: &str,
        duration: Duration,
    ) -> Result<HandedOver, BuildError> {
        let (id, attempt, lease_id) = lease.db()?;
        let micros = lease_micros(duration)?;
        if session_id.is_empty() {
            return Err(BuildError::InvalidInput);
        }
        lock_live(tx, id, attempt, lease_id).await?;
        let row = sqlx::query!(
            r#"UPDATE build_jobs SET lease_id = nextval('build_job_lease_seq'), session_id = $2,
                   lease_expires_at = clock_timestamp() + $3::bigint * interval '1 microsecond',
                   updated_at = clock_timestamp()
               WHERE id = $1 AND cancel_mode IS NULL AND lease_expires_at > clock_timestamp()
               RETURNING lease_id AS "lease_id!", lease_expires_at AS "lease_expires_at!""#,
            id,
            session_id,
            micros,
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(job_write)?
        .ok_or(BuildError::Fenced)?;
        Ok(HandedOver {
            lease: JobLease {
                job: lease.job,
                lease_id: from_db_lease(row.lease_id)?,
            },
            lease_expires_at: row.lease_expires_at,
        })
    }

    async fn renew(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
        duration: Duration,
    ) -> Result<BuildRenewal, BuildError> {
        let (id, attempt, lease_id) = lease.db()?;
        let micros = lease_micros(duration)?;
        let row = sqlx::query!(
            r#"WITH locked AS MATERIALIZED (
                   SELECT id, lease_expires_at, cancel_mode FROM build_jobs
                   WHERE id = $1 AND attempt = $2 AND lease_id = $3
                       AND state IN ('dispatched', 'building') FOR UPDATE
               ), extended AS (
                   UPDATE build_jobs j SET lease_expires_at = greatest(l.lease_expires_at,
                       clock_timestamp() + $4::bigint * interval '1 microsecond'),
                       updated_at = clock_timestamp()
                   FROM locked l WHERE j.id = l.id AND l.cancel_mode IS NULL
                       AND l.lease_expires_at > clock_timestamp()
                   RETURNING j.lease_expires_at
               )
               SELECT lease_expires_at AS "lease_expires_at!", NULL::text AS "cancel_mode?"
               FROM extended UNION ALL
               SELECT lease_expires_at, cancel_mode FROM locked
               WHERE cancel_mode IS NOT NULL AND lease_expires_at > clock_timestamp()"#,
            id,
            attempt,
            lease_id,
            micros,
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(job_write)?
        .ok_or(BuildError::Fenced)?;
        Ok(BuildRenewal {
            lease_expires_at: row.lease_expires_at,
            cancel: row
                .cancel_mode
                .as_deref()
                .map(CancelMode::parse)
                .transpose()?,
        })
    }

    async fn commit_result(
        &self,
        tx: &mut PgTransaction<'_>,
        lease: JobLease,
        outcome: &BuildOutcome,
        manifest: &[ResultFile],
    ) -> Result<CommitStatus, BuildError> {
        self.commit_result_with_telemetry(tx, lease, outcome, manifest, None, None)
            .await
    }

    async fn release(&self, tx: &mut PgTransaction<'_>, lease: JobLease) -> Result<(), BuildError> {
        let (id, attempt, lease_id) = lease.db()?;
        lock_live(tx, id, attempt, lease_id).await?;
        let row = sqlx::query!(
            "UPDATE build_jobs SET
                 state = CASE WHEN cancel_requested_at IS NULL THEN 'scheduled' ELSE 'cancelled' END,
                 finished_at = CASE WHEN cancel_requested_at IS NOT NULL THEN clock_timestamp() END,
                 updated_at = clock_timestamp(), lease_id = NULL, lease_expires_at = NULL, session_id = NULL
             WHERE id = $1 AND lease_expires_at > clock_timestamp()
             RETURNING state, arch, max_attempts, kind",
            id,
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(job_write)?
        .ok_or(BuildError::Fenced)?;
        if row.kind == "yocto_build" {
            notify_job(tx, &row.arch, false).await?;
        } else if row.state == "scheduled" {
            notify_job(tx, &row.arch, attempt >= row.max_attempts).await?;
        } else {
            emit_cancelled(tx, &[(id, attempt)]).await?;
        }
        Ok(())
    }

    async fn claim_imports(
        &self,
        tx: &mut PgTransaction<'_>,
        shard: i64,
        limit: u32,
    ) -> Result<Vec<BuildImport>, BuildError> {
        let rows = sqlx::query!(
            r#"SELECT j.id, j.attempt, j.repository_id, j.arch, j.package_name, j.job_name,
                   j.srcmd5, j.verifymd5, j.meta, j.meta_md5,
                   j.result AS "result!", j.manifest AS "manifest!: Json<Vec<ResultFile>>",
                   t.attempt AS "sign_attempt?", t.key_fingerprint AS "key_fingerprint?",
                   t.signed_outputs::text AS "signed_outputs?"
               FROM repositories r JOIN build_jobs j ON j.repository_id = r.id
               LEFT JOIN sign_tasks t ON t.job_id = j.id AND t.job_attempt = j.attempt
                   AND t.state = 'succeeded'
               WHERE j.repo_shard_id = $1 AND j.kind = 'package' AND j.state = 'finished'
               ORDER BY j.id LIMIT $2 FOR KEY SHARE OF r SKIP LOCKED FOR UPDATE OF j SKIP LOCKED"#,
            shard,
            i64::from(limit),
        )
        .fetch_all(&mut **tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(BuildImport {
                    job: from_db_attempt(row.id, row.attempt)?,
                    target: Target {
                        repository_id: row.repository_id,
                        arch: row.arch.try_into()?,
                    },
                    package_name: row.package_name.try_into()?,
                    job_name: row.job_name,
                    srcmd5: row.srcmd5.try_into()?,
                    verifymd5: row.verifymd5.map(SrcMd5::try_from).transpose()?,
                    meta: row.meta,
                    meta_md5: row.meta_md5.map(Md5::try_from).transpose()?,
                    outcome: row.result.into(),
                    manifest: row.manifest.0,
                    key_fingerprint: row.key_fingerprint,
                    sign_attempt: row.sign_attempt,
                    signed_outputs: row.signed_outputs.ok_or("missing signed files").and_then(
                        |text| {
                            serde_json::from_str(&text).map_err(|_| "malformed signing manifest")
                        },
                    ),
                })
            })
            .collect()
    }

    async fn mark_imported(
        &self,
        tx: &mut PgTransaction<'_>,
        job: JobAttempt,
    ) -> Result<(), BuildError> {
        settle_import(tx, job, None).await
    }

    async fn mark_failed(
        &self,
        tx: &mut PgTransaction<'_>,
        job: JobAttempt,
        stage: FailureStage<'_>,
        reason: &str,
    ) -> Result<(), BuildError> {
        use sqlx::Acquire as _;

        let (id, attempt) = job.db()?;
        match stage {
            FailureStage::Scheduling(epoch) => {
                epoch.fence(tx).await?;
                fail_job(
                    tx,
                    id,
                    attempt,
                    BuildJobState::Scheduled,
                    reason,
                    Some(&epoch.arch),
                )
                .await
            }
            FailureStage::Import => {
                let mut import = tx.begin().await?;
                fail_job(
                    &mut import,
                    id,
                    attempt,
                    BuildJobState::Finished,
                    reason,
                    None,
                )
                .await?;
                history::record_settlement(
                    &mut import,
                    id,
                    attempt,
                    history::Settlement::ImportFailed,
                )
                .await?;
                import.commit().await?;
                Ok(())
            }
        }
    }

    async fn purge_terminal(
        &self,
        tx: &mut PgTransaction<'_>,
        older_than: OffsetDateTime,
    ) -> Result<u64, BuildError> {
        let deleted = sqlx::query!(
            "DELETE FROM build_jobs j
             WHERE state IN ('done', 'cancelled', 'failed') AND updated_at < $1
               AND (kind = 'package' OR EXISTS (
                   SELECT FROM yocto_job_settlements s WHERE s.job_id = j.id
               ))",
            older_than,
        )
        .execute(&mut **tx)
        .await?;
        Ok(deleted.rows_affected())
    }
}

pub(super) fn producer_base_name(producer: &MultibuildName) -> &str {
    let name = producer.as_str();
    // Generated products and patchinfos contain a colon in the source name itself.
    match name.split_once(':') {
        Some((base, _)) if !matches!(base, "_product" | "_patchinfo") => base,
        _ => name,
    }
}

async fn create_job(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    job: NewBuildJob<'_>,
    package_id: Option<i64>,
) -> Result<JobId, BuildError> {
    epoch.fence_arch(tx, &job.target.arch).await?;
    if &meta_md5(job.meta) != job.meta_md5 {
        return Err(BuildError::InvalidInput);
    }
    if let Some(package_id) = package_id {
        // Lock in the source mutation order: project before package.
        sqlx::query_scalar!(
            "WITH live_project AS MATERIALIZED (
                 SELECT p.id FROM projects p JOIN packages k ON k.project_id = p.id
                 WHERE k.id = $1 AND p.deleted_at IS NULL FOR SHARE OF p
             )
             SELECT k.id FROM live_project p JOIN packages k ON k.project_id = p.id
             WHERE k.id = $1 AND k.name = $2 AND k.deleted_at IS NULL FOR SHARE OF k",
            package_id,
            producer_base_name(job.package_name),
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(BuildError::InvalidInput)?;
    }
    let id = sqlx::query_scalar!(
        "INSERT INTO build_jobs
             (repository_id, arch, package_name, repo_shard_id, job_name, srcmd5,
              verifymd5, rev, versrel, bcnt, reason, buildinfo, sign, epoch,
              dispatch_score, meta, meta_md5, recipe_type, recipe_max_jobs)
         SELECT r.id, $2, $3, p.repo_shard_id, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13,
                $14, $15, $16, $17, $18
         FROM repositories r JOIN projects p ON p.id = r.project_id
         WHERE r.id = $1 AND p.deleted_at IS NULL
         RETURNING id",
        job.target.repository_id,
        job.target.arch.as_str(),
        job.package_name.as_str(),
        job.job_name,
        job.srcmd5.as_str(),
        job.verifymd5.map(SrcMd5::as_str),
        job.rev.map(RevSpec::as_str),
        job.versrel,
        job.bcnt,
        job.reason,
        job.buildinfo,
        job.sign,
        epoch.epoch,
        job.dispatch_score,
        job.meta,
        job.meta_md5.as_str(),
        job.recipe_type,
        job.recipe_max_jobs
            .map(|jobs| i32::try_from(jobs.get()).unwrap_or(i32::MAX)),
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(job_write)?
    .ok_or(BuildError::InvalidInput)?;
    if let Some(package_id) = package_id {
        sqlx::query!(
            "INSERT INTO build_job_producers (job_id, package_id) VALUES ($1, $2)",
            id,
            package_id,
        )
        .execute(&mut **tx)
        .await?;
    }
    notify_job(tx, job.target.arch.as_str(), false).await?;
    Ok(JobId::new(id))
}

async fn settle_import(
    tx: &mut PgTransaction<'_>,
    job: JobAttempt,
    files: Option<&[BinaryFile]>,
) -> Result<(), BuildError> {
    use sqlx::Acquire as _;

    let (id, attempt) = job.db()?;
    let mut import = tx.begin().await?;
    let needs_evidence = sqlx::query_scalar!(
        r#"UPDATE build_jobs SET state = 'done', updated_at = clock_timestamp()
           WHERE id = $1 AND attempt = $2 AND kind = 'package' AND state = 'finished'
           RETURNING (result = 'succeeded' AND EXISTS (
               SELECT FROM build_job_producers p WHERE p.job_id = build_jobs.id
           )) AS "needs_evidence!""#,
        id,
        attempt,
    )
    .fetch_optional(&mut *import)
    .await
    .map_err(job_write)?
    .ok_or(BuildError::InvalidTransition)?;
    if needs_evidence {
        let files = files.ok_or(BuildError::Conflict)?;
        provenance::record_files(&mut import, job, files).await?;
    }
    history::record_settlement(&mut import, id, attempt, history::Settlement::Imported).await?;
    import.commit().await?;
    Ok(())
}

/// States in which package jobs can be cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelScope {
    /// Scheduled, dispatched, or building jobs.
    Runnable,
    /// Only dispatched or building jobs.
    Live,
}

/// Cancels the specified package job only if it still matches the target and scope.
///
/// Use a `READ COMMITTED` transaction so the job lock can recheck eligibility after waiting.
///
/// # Errors
///
/// Returns [`BuildError::Fenced`] for a stale epoch or mismatched architecture, or an
/// error if locking the job, cancelling it, or recording the cancellation fails.
pub async fn cancel_package_job(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    package: &MultibuildName,
    job_id: JobId,
    scope: CancelScope,
    mode: CancelMode,
) -> Result<Option<PackageCancel>, BuildError> {
    cancel_matching(tx, epoch, target, package, Some(job_id), scope, mode).await
}

/// Requests Kill only for the specified attempt while it is still building.
///
/// Use a `READ COMMITTED` transaction so eligibility is checked on the locked row,
/// including after waiting. For a Yocto job, `package` must be its only bound unit.
/// Returns `None` without writing or notifying on a mismatch. A matching job
/// returns [`CancelOutcome::Requested`], even when it already has an equal or
/// stronger request. Any new request and its dispatch notification commit together.
///
/// # Errors
///
/// Returns [`BuildError::Fenced`] for a stale epoch, mismatched epoch architecture,
/// or invalid job token. Propagates database and decoding errors.
pub async fn kill_building_job(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    package: &MultibuildName,
    job: JobAttempt,
) -> Result<Option<CancelOutcome>, BuildError> {
    epoch.fence_arch(tx, &target.arch).await?;
    let (id, attempt) = job.db()?;
    let (state, cancel_mode) = if let Some(row) =
        lock_package_for_cancel(tx, target, package, Some(job.id), CancelScope::Live).await?
    {
        if row.attempt != attempt || BuildJobState::parse(&row.state)? != BuildJobState::Building {
            return Ok(None);
        }
        (row.state, row.cancel_mode)
    } else {
        let Some(row) = yocto::lock_for_cancel(tx, target, id).await? else {
            return Ok(None);
        };
        if row.attempt != attempt || BuildJobState::parse(&row.state)? != BuildJobState::Building {
            return Ok(None);
        }
        let units = crate::yocto::results::job_units(tx, job.id).await?;
        if !matches!(units.as_slice(), [unit] if &unit.unit == package) {
            return Ok(None);
        }
        (row.state, row.cancel_mode)
    };
    cancel_locked(
        tx,
        (id, attempt),
        &state,
        cancel_mode.as_deref(),
        CancelMode::Kill,
    )
    .await
    .map(Some)
}

async fn cancel_matching(
    tx: &mut PgTransaction<'_>,
    epoch: &SchedulerEpoch,
    target: &Target,
    package: &MultibuildName,
    job_id: Option<JobId>,
    scope: CancelScope,
    mode: CancelMode,
) -> Result<Option<PackageCancel>, BuildError> {
    epoch.fence_arch(tx, &target.arch).await?;
    let Some(row) = lock_package_for_cancel(tx, target, package, job_id, scope).await? else {
        return Ok(None);
    };
    let job = from_db_attempt(row.id, row.attempt)?;
    let outcome = cancel_locked(
        tx,
        (row.id, row.attempt),
        &row.state,
        row.cancel_mode.as_deref(),
        mode,
    )
    .await?;
    Ok(Some(PackageCancel { job, outcome }))
}

struct LockedPackageCancellation {
    id: i64,
    attempt: i32,
    state: String,
    cancel_mode: Option<String>,
}

async fn lock_package_for_cancel(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    package: &MultibuildName,
    job_id: Option<JobId>,
    scope: CancelScope,
) -> Result<Option<LockedPackageCancellation>, BuildError> {
    Ok(sqlx::query_as!(
        LockedPackageCancellation,
        "SELECT id, attempt, state, cancel_mode FROM build_jobs
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3
             AND kind = 'package'
             AND state IN ('scheduled', 'dispatched', 'building')
             AND ($4 OR state <> 'scheduled')
             AND ($5::bigint IS NULL OR id = $5)
         FOR UPDATE",
        target.repository_id,
        target.arch.as_str(),
        package.as_str(),
        matches!(scope, CancelScope::Runnable),
        job_id.map(JobId::get),
    )
    .fetch_optional(&mut **tx)
    .await?)
}

async fn cancel_locked(
    tx: &mut PgTransaction<'_>,
    job: (i64, i32),
    state: &str,
    cancel_mode: Option<&str>,
    mode: CancelMode,
) -> Result<CancelOutcome, BuildError> {
    let (id, attempt) = job;
    let state = BuildJobState::parse(state)?;
    match state {
        BuildJobState::Dispatched | BuildJobState::Building => {
            if let Some(current) = cancel_mode {
                let current = CancelMode::parse(current)?;
                if current.stronger(mode) == current {
                    return Ok(CancelOutcome::Requested {
                        mode: current,
                        changed: false,
                    });
                }
            }
            sqlx::query!(
                "UPDATE build_jobs SET cancel_mode = $2,
                     cancel_requested_at = coalesce(cancel_requested_at, clock_timestamp()),
                     updated_at = clock_timestamp()
                 WHERE id = $1",
                id,
                mode.as_str(),
            )
            .execute(&mut **tx)
            .await
            .map_err(job_write)?;
            wakeup::notify(tx, Topic::Dispatch, &format!("cancel:{id}")).await?;
            Ok(CancelOutcome::Requested {
                mode,
                changed: true,
            })
        }
        BuildJobState::Scheduled | BuildJobState::Signing | BuildJobState::Finished => {
            sqlx::query!(
                "UPDATE build_jobs SET state = 'cancelled', result = NULL,
                     cancel_mode = $2, cancel_requested_at = clock_timestamp(),
                     finished_at = coalesce(finished_at, clock_timestamp()),
                     updated_at = clock_timestamp() WHERE id = $1",
                id,
                mode.as_str(),
            )
            .execute(&mut **tx)
            .await
            .map_err(job_write)?;
            if state == BuildJobState::Signing {
                sqlx::query!(
                    "UPDATE sign_tasks SET state = 'cancelled',
                         finished_at = clock_timestamp(), updated_at = clock_timestamp()
                     WHERE job_id = $1 AND job_attempt = $2 AND state = 'pending'",
                    id,
                    attempt,
                )
                .execute(&mut **tx)
                .await?;
            }
            emit_cancelled(tx, &[job]).await?;
            Ok(CancelOutcome::Cancelled)
        }
        _ => Err(BuildError::InvalidTransition),
    }
}

async fn emit_cancelled(tx: &mut PgTransaction<'_>, jobs: &[(i64, i32)]) -> Result<(), BuildError> {
    if jobs.is_empty() {
        return Ok(());
    }
    let (ids, attempts): (Vec<_>, Vec<_>) = jobs.iter().copied().unzip();
    let rows = sqlx::query!(
        "SELECT j.id, j.attempt, p.name AS project, r.name AS repository, j.arch, j.package_name
         FROM unnest($1::bigint[], $2::integer[]) AS cancelled(id, attempt)
         JOIN build_jobs j ON j.id = cancelled.id AND j.attempt = cancelled.attempt
         JOIN repositories r ON r.id = j.repository_id
         JOIN projects p ON p.id = r.project_id
         WHERE j.kind = 'package'
         ORDER BY j.id",
        &ids,
        &attempts,
    )
    .fetch_all(&mut **tx)
    .await?;
    for row in rows {
        let job = from_db_attempt(row.id, row.attempt)?;
        let target = Prpa::new(
            row.project.try_into()?,
            row.repository.try_into()?,
            row.arch.try_into()?,
        );
        let event =
            BuildCancelledV1::new(target, row.package_name.try_into()?, job.id, job.attempt);
        events::append(
            tx,
            &NewEvent {
                kind: BuildCancelledV1::TYPE,
                version: BuildCancelledV1::VERSION as i16,
                payload: &serde_json::to_value(event)?,
            },
        )
        .await?;
    }
    Ok(())
}

async fn fail_job(
    connection: &mut PgConnection,
    id: i64,
    attempt: i32,
    state: BuildJobState,
    reason: &str,
    arch: Option<&Arch>,
) -> Result<(), BuildError> {
    let updated = sqlx::query!(
        "UPDATE build_jobs SET state = 'failed', failure_reason = $4, result = NULL,
             finished_at = coalesce(finished_at, clock_timestamp()), updated_at = clock_timestamp()
         WHERE id = $1 AND attempt = $2 AND state = $3
             AND (state <> 'finished' OR kind = 'package')
             AND ($5::text IS NULL OR arch = $5)",
        id,
        attempt,
        state.as_str(),
        reason,
        arch.map(Arch::as_str),
    )
    .execute(connection)
    .await
    .map_err(job_write)?;
    (updated.rows_affected() == 1)
        .then_some(())
        .ok_or(BuildError::InvalidTransition)
}

/// A worker session's routing data for one build architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildJobSelector {
    /// Architecture requested for this slot.
    pub arch: Arch,
    /// Architecture of the worker host.
    pub host_arch: Arch,
    /// Current worker session.
    pub session_id: String,
    /// Process incarnation advertised by the worker, if supported by its protocol.
    pub worker_incarnation: Option<String>,
}

/// Lightweight job data available to a matcher without loading buildinfo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// Job ID.
    pub id: JobId,
    /// Repository of the build destination; the selector already identifies the architecture.
    pub repository_id: i64,
    /// Source package, with its flavor if applicable.
    pub package_name: MultibuildName,
    /// Whether the job is a pesign follow-up rather than a source build.
    pub pesign_followup: bool,
}

/// Inputs for pricing a scheduled job without loading its buildinfo.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PricedCandidate<P = MultibuildName> {
    /// Job ID.
    pub id: JobId,
    /// Repository of the build destination.
    pub repository_id: i64,
    /// Source package and flavor, or a synthetic Yocto resource-profile key.
    pub package_name: P,
    /// Whether the job is a pesign follow-up rather than a source build.
    pub pesign_followup: bool,
    /// Combined package version and release.
    pub versrel: String,
    /// Recipe type selected at scheduling time, if known.
    pub recipe_type: Option<String>,
    /// Check policy frozen in this job's execution inputs.
    pub check: FrozenCheck,
    /// Recipe-specified parallelism ceiling, if any.
    pub recipe_max_jobs: Option<u32>,
    /// Scheduler order, including its priority and fairness fields.
    pub dispatch_score: f64,
    /// When the scheduler first made this job ready.
    pub ready_at: OffsetDateTime,
    /// Estimate of the critical-path duration, when known.
    pub tail_seconds: Option<u64>,
    /// Number of resource retries consumed by this job.
    pub resource_retries: u32,
    /// Bounds from resource failures of this job, if any.
    pub resource_floor: Option<ResourceVector>,
    /// Parallelism ceiling on the next retry, if any.
    pub retry_jobs_cap: Option<u32>,
    /// Effective control-plane policy for the destination.
    pub policy: EffectivePolicy,
    /// Most recent folded profile for the resource-profile key.
    pub profile: Option<ResourceProfile>,
    /// Fallback profile for the same key in another repository or architecture.
    pub sibling_profile: Option<ResourceProfile>,
}

/// Worker payload of a dispatched job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildAssignment {
    /// Fencing token for subsequent worker updates to this assignment.
    pub lease: JobLease,
    /// OBS backend job name.
    pub job_name: String,
    /// Exact buildinfo XML to give the worker.
    pub buildinfo: String,
}

/// Result of checking a worker's reservation before scanning the ordinary queue.
#[derive(Debug, Clone)]
pub enum ReservedClaim {
    /// The worker has no unexpired reservation.
    None,
    /// The hold is active, but the job was not eligible or pricing declined it.
    Held(WorkerReservation),
    /// The reserved job was assigned and the hold was cleared.
    Claimed(Claim<BuildAssignment>),
}

/// Position in a bounded candidate scan.
///
/// Keep one cursor per worker and selector while its eligibility criteria do not change.
/// Start a new scan with [`Self::default`] after changing the selector or criteria.
#[derive(Debug, Default)]
pub struct MatchCursor(Option<(f64, i64)>);

/// Short PostgreSQL transactions for dispatch and lease recovery.
#[derive(Debug, Clone)]
pub struct PgBuildJobQueue {
    db: Db,
    pesign_followups: bool,
}

#[derive(Clone, Copy)]
enum DispatchKind {
    Package,
    Yocto,
}

impl DispatchKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::Yocto => "yocto_build",
        }
    }
}

#[derive(Clone, Copy)]
struct DispatchWorker<'a> {
    id: &'a str,
    pesign_followups: bool,
    kind: DispatchKind,
}

impl PgBuildJobQueue {
    /// Uses the supplied database's pool for standalone queue operations.
    #[must_use]
    pub fn new(db: &Db) -> Self {
        Self {
            db: db.clone(),
            pesign_followups: false,
        }
    }

    /// Includes pesign follow-ups when claiming work for a worker that supports them.
    #[must_use]
    pub fn with_pesign_followups(mut self) -> Self {
        self.pesign_followups = true;
        self
    }

    fn worker<'a>(&self, id: &'a str) -> DispatchWorker<'a> {
        DispatchWorker {
            id,
            pesign_followups: self.pesign_followups,
            kind: DispatchKind::Package,
        }
    }

    /// Claims compatible work by scanning pages in descending score and ascending ID order.
    ///
    /// Scans at most 4,096 unlocked candidates per call. If the budget is exhausted,
    /// the next call resumes after the last candidate examined; otherwise it starts
    /// from the highest priority again. The predicate runs under the transaction's
    /// locks and must not block or perform database work.
    ///
    /// # Errors
    ///
    /// Returns an error if the worker or lease is invalid or dispatch fails.
    pub async fn claim_matching(
        &self,
        selector: &BuildJobSelector,
        limit: u32,
        lease: Duration,
        worker: &str,
        cursor: &mut MatchCursor,
        matches: impl FnMut(&Candidate) -> bool + Send,
    ) -> Result<Vec<Claim<BuildAssignment>>, BuildError> {
        let micros = assignment_args(selector, lease, worker)?;
        let limit = i64::from(limit).min(MATCH_BUDGET);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let worker = self.worker(worker);
        let mut tx = self.db.pool().begin().await?;
        let result =
            matching_in_tx(&mut tx, selector, limit, micros, worker, cursor, matches).await;
        let (claimed, next_cursor) = pool::finish(tx, result).await?;
        *cursor = next_cursor;
        Ok(claimed)
    }

    /// Prices up to 64 eligible candidates at a time and claims the chosen job.
    ///
    /// Pages follow the same order and scan budget as [`Self::claim_matching`].
    /// Rows with an invalid frozen check policy are skipped before pricing.
    /// The callback must respect fairness boundaries and may choose only a job
    /// from its current page. It runs under row locks and must not block.
    /// The database stamps the grant with the new attempt; the caller's
    /// supplied attempt is ignored.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid dispatch parameters, an out-of-page choice,
    /// or a database failure. Neither lease nor grant is published on failure.
    /// The method awaits rollback to release candidate row locks before returning
    /// the original error.
    pub async fn claim_priced(
        &self,
        selector: &BuildJobSelector,
        lease: Duration,
        worker: &str,
        cursor: &mut MatchCursor,
        price: impl FnMut(&[PricedCandidate]) -> Option<(JobId, GrantRecord)> + Send,
    ) -> Result<Option<Claim<BuildAssignment>>, BuildError> {
        let micros = assignment_args(selector, lease, worker)?;
        let worker = self.worker(worker);
        let mut tx = self.db.pool().begin().await?;
        let result = priced_in_tx(&mut tx, selector, micros, worker, cursor, price).await;
        let (claim, next_cursor) = pool::finish(tx, result).await?;
        *cursor = next_cursor;
        Ok(claim)
    }

    /// Prices the worker's reserved job directly, without scanning the queue.
    ///
    /// An active hold is returned even for a different slot architecture or a
    /// temporarily locked job, so normal backfill can respect its start time.
    /// An invalid frozen check policy also leaves the reservation held.
    /// The callback decides admission and grant under the job row lock; it
    /// must not block or perform database work.
    ///
    /// # Errors
    ///
    /// Returns an error if dispatch parameters are invalid or storage fails.
    /// The method awaits rollback before returning a transaction error.
    pub async fn claim_reserved(
        &self,
        selector: &BuildJobSelector,
        lease: Duration,
        worker: &str,
        price: impl FnOnce(&WorkerReservation, &PricedCandidate) -> Option<GrantRecord> + Send,
    ) -> Result<ReservedClaim, BuildError> {
        let micros = assignment_args(selector, lease, worker)?;
        let worker = self.worker(worker);
        let mut tx = self.db.pool().begin().await?;
        let result = reserved_in_tx(&mut tx, selector, micros, worker, price).await;
        pool::finish(tx, result).await
    }
}

async fn reserved_in_tx(
    tx: &mut PgTransaction<'_>,
    selector: &BuildJobSelector,
    micros: i64,
    worker: DispatchWorker<'_>,
    price: impl FnOnce(&WorkerReservation, &PricedCandidate) -> Option<GrantRecord> + Send,
) -> Result<ReservedClaim, BuildError> {
    let generation =
        badhost::generation(tx, worker.id, selector.worker_incarnation.as_deref()).await?;
    // Don't lock the reservation before the job: assignment takes those locks
    // in the opposite order. Eligibility is rechecked under the job row lock.
    let Some(reservation) = reservations::active_for_worker(tx, worker.id).await? else {
        return Ok(ReservedClaim::None);
    };
    if reservation.arch != selector.arch {
        return Ok(ReservedClaim::Held(reservation));
    }
    let id = reservation.job_id.get();
    let row = sqlx::query_as!(
        CandidateRow,
        r#"SELECT j.id, repository_id, package_name, versrel, recipe_type, recipe_max_jobs,
                  dispatch_score, ready_at, tail_seconds, resource_retries,
                  resource_floor AS "resource_floor: Json<ResourceVector>", retry_jobs_cap,
                  (f.job_id IS NOT NULL) AS "pesign_followup!", j.buildinfo AS "buildinfo?",
                  NULL::text AS task_spec
           FROM build_jobs j
           LEFT JOIN build_followups f ON f.job_id = j.id
           WHERE j.id = $1 AND arch = $2 AND j.kind = 'package' AND j.state = 'scheduled'
               AND attempt < max_attempts
               AND cancel_requested_at IS NULL
               AND (badhost_deadline(j.badhosts, j.badhost_generations, $3, $5)
                   > clock_timestamp()) IS NOT TRUE
               AND ($4 OR f.job_id IS NULL)
           FOR UPDATE OF j SKIP LOCKED"#,
        id,
        selector.arch.as_str(),
        worker.id,
        worker.pesign_followups,
        generation,
    )
    .fetch_optional(&mut **tx)
    .await?;
    let Some(row) = row else {
        return Ok(ReservedClaim::Held(reservation));
    };
    let mut priced = priced_page(tx, &selector.arch, [row]).await?;
    let Some(candidate) = priced.pop() else {
        return Ok(ReservedClaim::Held(reservation));
    };
    let Some(grant) = price(&reservation, &candidate) else {
        return Ok(ReservedClaim::Held(reservation));
    };
    let mut claimed = assign(tx, selector, 1, micros, worker, Some(&[id]), Some(&grant)).await?;
    Ok(claimed
        .pop()
        .map_or(ReservedClaim::Held(reservation), ReservedClaim::Claimed))
}

async fn matching_in_tx(
    tx: &mut PgTransaction<'_>,
    selector: &BuildJobSelector,
    limit: i64,
    micros: i64,
    worker: DispatchWorker<'_>,
    cursor: &MatchCursor,
    mut matches: impl FnMut(&Candidate) -> bool + Send,
) -> Result<(Vec<Claim<BuildAssignment>>, MatchCursor), BuildError> {
    let generation =
        badhost::generation(tx, worker.id, selector.worker_incarnation.as_deref()).await?;
    let mut matched = Vec::new();
    let (mut cursor_score, mut cursor_id) = cursor.0.unwrap_or((f64::INFINITY, 0));
    let mut scanned = 0;
    while scanned < MATCH_BUDGET && (matched.len() as i64) < limit {
        let page_size = MATCH_BATCH.min(MATCH_BUDGET - scanned);
        let rows = candidate_page(
            tx,
            &selector.arch,
            (cursor_score, cursor_id),
            page_size,
            worker,
            generation,
            false,
        )
        .await?;
        let page_len = rows.len() as i64;
        for row in rows {
            cursor_score = row.dispatch_score;
            cursor_id = row.id;
            let candidate = Candidate {
                id: JobId::new(row.id),
                repository_id: row.repository_id,
                package_name: row.package_name.try_into()?,
                pesign_followup: row.pesign_followup,
            };
            if matches(&candidate) {
                matched.push(row.id);
                if matched.len() as i64 == limit {
                    break;
                }
            }
        }
        scanned += page_len;
        if page_len < page_size {
            break;
        }
    }
    let claimed = if matched.is_empty() {
        Vec::new()
    } else {
        assign(tx, selector, limit, micros, worker, Some(&matched), None).await?
    };
    let next = (scanned == MATCH_BUDGET && (claimed.len() as i64) < limit)
        .then_some((cursor_score, cursor_id));
    Ok((claimed, MatchCursor(next)))
}

async fn priced_in_tx(
    tx: &mut PgTransaction<'_>,
    selector: &BuildJobSelector,
    micros: i64,
    worker: DispatchWorker<'_>,
    cursor: &MatchCursor,
    mut price: impl FnMut(&[PricedCandidate]) -> Option<(JobId, GrantRecord)> + Send,
) -> Result<(Option<Claim<BuildAssignment>>, MatchCursor), BuildError> {
    let generation =
        badhost::generation(tx, worker.id, selector.worker_incarnation.as_deref()).await?;
    let mut position = cursor.0.unwrap_or((f64::INFINITY, 0));
    let mut scanned = 0;
    while scanned < MATCH_BUDGET {
        let page_size = MATCH_BATCH.min(MATCH_BUDGET - scanned);
        let page = candidate_page(
            tx,
            &selector.arch,
            position,
            page_size,
            worker,
            generation,
            true,
        )
        .await?;
        let Some(last) = page.last() else {
            break;
        };
        position = (last.dispatch_score, last.id);
        let page_len = page.len() as i64;
        let candidates = priced_page(tx, &selector.arch, page).await?;
        if !candidates.is_empty()
            && let Some((id, grant)) = price(&candidates)
        {
            if !candidates.iter().any(|candidate| candidate.id == id) {
                return Err(BuildError::InvalidInput);
            }
            let mut claimed = assign(
                tx,
                selector,
                1,
                micros,
                worker,
                Some(&[id.get()]),
                Some(&grant),
            )
            .await?;
            if let Some(claim) = claimed.pop() {
                return Ok((Some(claim), MatchCursor::default()));
            }
        }
        scanned += page_len;
        if page_len < page_size {
            break;
        }
    }
    Ok((
        None,
        MatchCursor((scanned == MATCH_BUDGET).then_some(position)),
    ))
}

struct CandidateRow {
    id: i64,
    repository_id: i64,
    package_name: String,
    versrel: String,
    recipe_type: Option<String>,
    recipe_max_jobs: Option<i32>,
    dispatch_score: f64,
    ready_at: OffsetDateTime,
    tail_seconds: Option<i64>,
    resource_retries: i32,
    resource_floor: Option<Json<ResourceVector>>,
    retry_jobs_cap: Option<i32>,
    pesign_followup: bool,
    buildinfo: Option<String>,
    task_spec: Option<String>,
}

async fn candidate_page(
    connection: &mut PgConnection,
    arch: &Arch,
    (score, id): (f64, i64),
    size: i64,
    worker: DispatchWorker<'_>,
    generation: i64,
    priced: bool,
) -> Result<Vec<CandidateRow>, BuildError> {
    // Separate tied and lower scores so both index scans start at the cursor.
    Ok(sqlx::query_as!(
        CandidateRow,
        r#"WITH tied AS MATERIALIZED (
               SELECT j.id, repository_id, package_name,
                   CASE WHEN $6 THEN versrel ELSE '' END AS versrel,
                   CASE WHEN $6 THEN recipe_type END AS recipe_type,
                   CASE WHEN $6 THEN recipe_max_jobs END AS recipe_max_jobs,
                   dispatch_score, ready_at, tail_seconds, resource_retries,
                   CASE WHEN $6 THEN resource_floor END AS resource_floor,
                   CASE WHEN $6 THEN retry_jobs_cap END AS retry_jobs_cap,
                   (f.job_id IS NOT NULL) AS pesign_followup,
                   CASE WHEN $6 AND j.kind = 'package' THEN j.buildinfo END AS buildinfo,
                   CASE WHEN $6 AND j.kind = 'yocto_build' THEN j.task_spec::text END AS task_spec
               FROM build_jobs j
               LEFT JOIN build_followups f ON f.job_id = j.id
               WHERE arch = $1 AND j.kind = $8 AND j.state = 'scheduled'
                   AND dispatch_score = $2 AND j.id > $3
                   AND attempt < max_attempts
                   AND (badhost_deadline(j.badhosts, j.badhost_generations, $5, $9)
                       > clock_timestamp()) IS NOT TRUE
                   AND ($7 OR f.job_id IS NULL)
               ORDER BY j.id LIMIT $4 FOR UPDATE OF j SKIP LOCKED
           ), lower AS (
               SELECT j.id, repository_id, package_name,
                   CASE WHEN $6 THEN versrel ELSE '' END AS versrel,
                   CASE WHEN $6 THEN recipe_type END AS recipe_type,
                   CASE WHEN $6 THEN recipe_max_jobs END AS recipe_max_jobs,
                   dispatch_score, ready_at, tail_seconds, resource_retries,
                   CASE WHEN $6 THEN resource_floor END AS resource_floor,
                   CASE WHEN $6 THEN retry_jobs_cap END AS retry_jobs_cap,
                   (f.job_id IS NOT NULL) AS pesign_followup,
                   CASE WHEN $6 AND j.kind = 'package' THEN j.buildinfo END AS buildinfo,
                   CASE WHEN $6 AND j.kind = 'yocto_build' THEN j.task_spec::text END AS task_spec
               FROM build_jobs j
               LEFT JOIN build_followups f ON f.job_id = j.id
               WHERE arch = $1 AND j.kind = $8 AND j.state = 'scheduled' AND dispatch_score < $2
                   AND attempt < max_attempts
                   AND (badhost_deadline(j.badhosts, j.badhost_generations, $5, $9)
                       > clock_timestamp()) IS NOT TRUE
                   AND ($7 OR f.job_id IS NULL)
               ORDER BY dispatch_score DESC, j.id
               LIMIT ($4 - (SELECT count(*) FROM tied)) FOR UPDATE OF j SKIP LOCKED
           )
           SELECT id AS "id!", repository_id AS "repository_id!",
               package_name AS "package_name!", versrel AS "versrel!", recipe_type,
               recipe_max_jobs, dispatch_score AS "dispatch_score!",
               ready_at AS "ready_at!", tail_seconds, resource_retries AS "resource_retries!",
               resource_floor AS "resource_floor: Json<ResourceVector>", retry_jobs_cap,
               pesign_followup AS "pesign_followup!", buildinfo, task_spec
           FROM tied
           UNION ALL SELECT * FROM lower
           ORDER BY "dispatch_score!" DESC, "id!""#,
        arch.as_str(),
        score,
        id,
        size,
        worker.id,
        priced,
        worker.pesign_followups,
        worker.kind.as_str(),
        generation,
    )
    .fetch_all(connection)
    .await?)
}

async fn priced_page(
    connection: &mut PgConnection,
    arch: &Arch,
    page: impl IntoIterator<Item = CandidateRow>,
) -> Result<Vec<PricedCandidate>, BuildError> {
    let rows = page
        .into_iter()
        .filter_map(|mut row| {
            let check = check::package(row.buildinfo.take().as_deref(), row.recipe_type.as_deref());
            (check != FrozenCheck::Invalid).then(|| {
                let package = std::mem::take(&mut row.package_name).try_into()?;
                Ok((row, package, check))
            })
        })
        .collect::<Result<Vec<(_, MultibuildName, FrozenCheck)>, BuildError>>()?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let policies = policies::load_effective_scopes(
        connection,
        rows.iter()
            .map(|(row, package, _)| (row.repository_id, Some(package))),
    )
    .await?;
    let profiles = profiles::load_pricing_batch(
        connection,
        arch,
        rows.iter()
            .map(|(row, package, _)| (row.repository_id, package.as_str())),
    )
    .await?;
    rows.into_iter()
        .zip(policies)
        .zip(profiles)
        .map(|(((row, package, check), policy), profiles)| {
            row.price(package, check, policy, profiles)
        })
        .collect()
}

impl CandidateRow {
    fn price<P>(
        self,
        package_name: P,
        check: FrozenCheck,
        policy: EffectivePolicy,
        (profile, sibling_profile): profiles::PricingProfiles,
    ) -> Result<PricedCandidate<P>, BuildError> {
        Ok(PricedCandidate {
            id: JobId::new(self.id),
            repository_id: self.repository_id,
            package_name,
            pesign_followup: self.pesign_followup,
            versrel: self.versrel,
            recipe_type: self.recipe_type,
            check,
            recipe_max_jobs: self
                .recipe_max_jobs
                .map(u32::try_from)
                .transpose()
                .map_err(|_| BuildError::InvalidInput)?,
            dispatch_score: self.dispatch_score,
            ready_at: self.ready_at,
            tail_seconds: self
                .tail_seconds
                .map(u64::try_from)
                .transpose()
                .map_err(|_| BuildError::InvalidInput)?,
            resource_retries: u32::try_from(self.resource_retries)
                .map_err(|_| BuildError::InvalidInput)?,
            resource_floor: self.resource_floor.map(|value| value.0),
            retry_jobs_cap: self
                .retry_jobs_cap
                .map(u32::try_from)
                .transpose()
                .map_err(|_| BuildError::InvalidInput)?,
            policy,
            profile,
            sibling_profile,
        })
    }
}

impl DispatchQueue for PgBuildJobQueue {
    type Item = BuildAssignment;
    type Renewal = BuildRenewal;
    type ReapFence = ReaperEpoch;
    type Selector = BuildJobSelector;
    type Error = BuildError;

    async fn claim(
        &self,
        selector: &BuildJobSelector,
        limit: u32,
        lease: Duration,
        owner: &str,
    ) -> Result<Vec<Claim<BuildAssignment>>, BuildError> {
        let micros = assignment_args(selector, lease, owner)?;
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut tx = self.db.pool().begin().await?;
        let result = assign(
            &mut tx,
            selector,
            i64::from(limit),
            micros,
            self.worker(owner),
            None,
            None,
        )
        .await;
        pool::finish(tx, result).await
    }

    async fn renew(
        &self,
        claim: &Claim<BuildAssignment>,
        lease: Duration,
    ) -> Result<BuildRenewal, BuildError> {
        let mut tx = self.db.pool().begin().await?;
        let result = PgBuildJobs.renew(&mut tx, claim.item.lease, lease).await;
        pool::finish(tx, result).await
    }

    async fn requeue_expired(&self, fence: &ReaperEpoch, limit: u32) -> Result<u64, BuildError> {
        self.recover(fence, Recovery::Batch(limit)).await
    }
}

enum Recovery<'a> {
    Batch(u32),
    Targeted(&'a [JobLease], &'a mut Vec<Reaped>),
}

impl PgBuildJobQueue {
    /// Recovers only listed expired leases. Busy rows and replaced tokens are skipped.
    ///
    /// # Errors
    ///
    /// Returns `Fenced` for stale leadership or malformed tokens, or a database error.
    pub async fn reap(
        &self,
        fence: &ReaperEpoch,
        leases: &[JobLease],
    ) -> Result<Vec<Reaped>, BuildError> {
        let mut recovered = Vec::new();
        self.recover(fence, Recovery::Targeted(leases, &mut recovered))
            .await?;
        Ok(recovered)
    }

    async fn recover(&self, fence: &ReaperEpoch, mode: Recovery<'_>) -> Result<u64, BuildError> {
        let (limit, leases, output) = match mode {
            Recovery::Batch(limit) => (Some(i64::from(limit)), &[][..], None),
            Recovery::Targeted(leases, output) => (None, leases, Some(output)),
        };
        let mut ids = Vec::with_capacity(leases.len());
        let mut attempts = Vec::with_capacity(leases.len());
        let mut generations = Vec::with_capacity(leases.len());
        for token in leases {
            let (id, attempt, generation) = token.db()?;
            ids.push(id);
            attempts.push(attempt);
            generations.push(generation);
        }
        let mut tx = self.db.pool().begin().await?;
        let result =
            recover_jobs(&mut tx, fence, limit, &ids, &attempts, &generations, output).await;
        pool::finish(tx, result).await
    }
}

async fn recover_jobs(
    tx: &mut PgTransaction<'_>,
    fence: &ReaperEpoch,
    limit: Option<i64>,
    ids: &[i64],
    attempts: &[i32],
    generations: &[i64],
    mut output: Option<&mut Vec<Reaped>>,
) -> Result<u64, BuildError> {
    fence.fence(tx).await?;
    let rows = sqlx::query!(
            r#"WITH expired AS MATERIALIZED (
                   SELECT id, lease_expires_at FROM build_jobs
                   WHERE state IN ('dispatched', 'building')
                       AND lease_expires_at <= clock_timestamp()
                       AND ($1::bigint IS NOT NULL OR (id, attempt, lease_id) IN (
                           SELECT * FROM unnest($2::bigint[], $3::integer[], $4::bigint[])
                       ))
                   ORDER BY lease_expires_at, id LIMIT $1 FOR UPDATE SKIP LOCKED
               )
               UPDATE build_jobs j SET lease_id = NULL, lease_expires_at = NULL, session_id = NULL,
                   state = CASE WHEN cancel_requested_at IS NULL THEN 'scheduled' ELSE 'cancelled' END,
                   finished_at = CASE WHEN cancel_requested_at IS NOT NULL THEN clock_timestamp() END,
                   updated_at = clock_timestamp()
               FROM expired WHERE j.id = expired.id AND expired.lease_expires_at <= clock_timestamp()
               RETURNING j.id, j.attempt, j.arch, j.state, j.max_attempts, j.kind"#,
            limit,
            ids,
            attempts,
            generations,
        )
        .fetch_all(&mut **tx)
        .await
        .map_err(job_write)?;
    let mut hints = HashSet::new();
    let mut cancelled = Vec::new();
    let mut yocto_exhausted = Vec::new();
    for row in &rows {
        let exhausted = row.attempt >= row.max_attempts;
        let yocto = row.kind == "yocto_build";
        if yocto {
            hints.insert((&row.arch, false));
        }
        let state = match BuildJobState::parse(&row.state)? {
            BuildJobState::Scheduled if exhausted && yocto => {
                yocto_exhausted.push(row.id);
                BuildJobState::Failed
            }
            BuildJobState::Scheduled if !yocto => {
                hints.insert((&row.arch, exhausted));
                BuildJobState::Scheduled
            }
            BuildJobState::Scheduled => BuildJobState::Scheduled,
            state => {
                cancelled.push((row.id, row.attempt));
                state
            }
        };
        if let Some(output) = &mut output {
            output.push(Reaped {
                job: from_db_attempt(row.id, row.attempt)?,
                state,
            });
        }
    }
    if !yocto_exhausted.is_empty() {
        // The first update holds these rows until commit. Follow the same
        // live -> scheduled -> failed transitions as package exhaustion,
        // but do not expose Yocto work to the legacy package scheduler.
        sqlx::query!(
            "UPDATE build_jobs SET state = 'failed', failure_reason = 'lease_retry_exhausted',
                 finished_at = clock_timestamp(), updated_at = clock_timestamp()
             WHERE id = ANY($1::bigint[])",
            &yocto_exhausted,
        )
        .execute(&mut **tx)
        .await
        .map_err(job_write)?;
    }
    for (arch, exhausted) in hints {
        notify_job(tx, arch, exhausted).await?;
    }
    emit_cancelled(tx, &cancelled).await?;
    Ok(rows.len() as u64)
}

async fn assign(
    tx: &mut PgTransaction<'_>,
    selector: &BuildJobSelector,
    limit: i64,
    micros: i64,
    worker: DispatchWorker<'_>,
    matching: Option<&[i64]>,
    grant: Option<&GrantRecord>,
) -> Result<Vec<Claim<BuildAssignment>>, BuildError> {
    assign_rows(tx, selector, limit, micros, worker, matching, grant)
        .await?
        .into_iter()
        .map(|row| {
            row.claim(|lease, job_name, buildinfo| {
                Ok(BuildAssignment {
                    lease,
                    job_name,
                    buildinfo: buildinfo.ok_or(BuildError::InvalidInput)?,
                })
            })
        })
        .collect()
}

struct AssignedRow {
    id: i64,
    attempt: i32,
    lease_id: i64,
    lease_expires_at: OffsetDateTime,
    job_name: String,
    buildinfo: Option<String>,
}

impl AssignedRow {
    fn claim<T>(
        self,
        decode: impl FnOnce(JobLease, String, Option<String>) -> Result<T, BuildError>,
    ) -> Result<Claim<T>, BuildError> {
        let lease = JobLease {
            job: from_db_attempt(self.id, self.attempt)?,
            lease_id: from_db_lease(self.lease_id)?,
        };
        Ok(Claim {
            id: self.id,
            attempt: QueueAttempt::new(self.attempt),
            lease_expires_at: self.lease_expires_at,
            item: decode(lease, self.job_name, self.buildinfo)?,
        })
    }
}

async fn assign_rows(
    tx: &mut PgTransaction<'_>,
    selector: &BuildJobSelector,
    limit: i64,
    micros: i64,
    worker: DispatchWorker<'_>,
    matching: Option<&[i64]>,
    grant: Option<&GrantRecord>,
) -> Result<Vec<AssignedRow>, BuildError> {
    let picked;
    let ids = if let Some(ids) = matching {
        // Matching and pricing paths already hold the job locks.
        ids
    } else {
        let generation =
            badhost::generation(tx, worker.id, selector.worker_incarnation.as_deref()).await?;
        picked = sqlx::query_scalar!(
            "SELECT j.id FROM build_jobs j
             WHERE j.arch = $1 AND j.kind = $3 AND j.state = 'scheduled'
                 AND j.attempt < j.max_attempts
                 AND (badhost_deadline(j.badhosts, j.badhost_generations, $4, $5)
                     > clock_timestamp()) IS NOT TRUE
                 AND ($6 OR NOT EXISTS (SELECT 1 FROM build_followups f WHERE f.job_id = j.id))
             ORDER BY j.dispatch_score DESC, j.id LIMIT $2 FOR UPDATE SKIP LOCKED",
            selector.arch.as_str(),
            limit,
            worker.kind.as_str(),
            worker.id,
            generation,
            worker.pesign_followups,
        )
        .fetch_all(&mut **tx)
        .await?;
        &picked
    };
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    // The worker lock serializes this snapshot with both clear and process replacement.
    // The job keeps the generation it was assigned under even if the live worker changes.
    let generation =
        badhost::lock_generation(tx, worker.id, selector.worker_incarnation.as_deref()).await?;
    sqlx::query_as!(
        AssignedRow,
        r#"WITH assigned AS (
               UPDATE build_jobs j SET state = 'dispatched', attempt = attempt + 1,
                   lease_id = nextval('build_job_lease_seq'),
                   lease_expires_at = clock_timestamp() + $1::bigint * interval '1 microsecond',
                   worker_id = $2, session_id = $3, host_arch = $4,
                   dispatched_at = clock_timestamp(), started_at = NULL, finished_at = NULL,
                   manifest = NULL, manifest_digest = NULL, committed_lease_id = NULL, committed_at = NULL,
                   resource_grant = jsonb_set($5::jsonb, '{attempt}', to_jsonb(j.attempt + 1)),
                   wait_reason = NULL, badhost_wait_workers = NULL, badhost_wait_checked_at = NULL,
                   claimed_badhost_generation = $6,
                   updated_at = clock_timestamp()
               WHERE j.id = ANY($7::bigint[])
                   AND (badhost_deadline(j.badhosts, j.badhost_generations, $2, $6)
                       > clock_timestamp()) IS NOT TRUE
                   AND ($8 OR NOT EXISTS (SELECT 1 FROM build_followups f WHERE f.job_id = j.id))
               RETURNING j.id, j.attempt, j.lease_id, j.lease_expires_at, j.job_name, j.buildinfo, j.dispatch_score
           ), released AS (
               DELETE FROM dispatch_reservations r USING assigned WHERE r.job_id = assigned.id
           )
           SELECT id, attempt, lease_id AS "lease_id!", lease_expires_at AS "lease_expires_at!",
               job_name, buildinfo FROM assigned ORDER BY dispatch_score DESC, id"#,
        micros,
        worker.id,
        selector.session_id.as_str(),
        selector.host_arch.as_str(),
        grant.map(Json) as _,
        generation,
        ids,
        worker.pesign_followups,
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(job_write)
}

async fn lock_live(
    tx: &mut PgTransaction<'_>,
    id: i64,
    attempt: i32,
    lease_id: i64,
) -> Result<BuildJobState, BuildError> {
    let state = sqlx::query_scalar!(
        r#"WITH locked AS MATERIALIZED (
               SELECT state, lease_expires_at FROM build_jobs
               WHERE id = $1 AND attempt = $2 AND lease_id = $3
                   AND state IN ('dispatched', 'building') FOR UPDATE
           )
           SELECT state AS "state!" FROM locked WHERE lease_expires_at > clock_timestamp()"#,
        id,
        attempt,
        lease_id,
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(BuildError::Fenced)?;
    BuildJobState::parse(&state)
}

#[derive(Clone, Copy)]
struct CommitRetry<'a> {
    state: RetryState,
    floor: &'a ResourceVector,
    jobs_cap: i32,
}

fn commit_retry(
    resolution: Option<&FailureResolution>,
    eligible: bool,
    resource_retries: i32,
    weak_used: bool,
    race_used: bool,
) -> Result<Option<CommitRetry<'_>>, BuildError> {
    match resolution {
        Some(FailureResolution::Retry {
            state,
            floor,
            jobs_cap,
            ..
        }) if eligible => {
            let current = RetryState {
                resource_retries: u8::try_from(resource_retries)
                    .map_err(|_| BuildError::InvalidInput)?,
                weak_used,
                race_used,
            };
            Ok(
                retry::advances_retry(current, *state).then_some(CommitRetry {
                    state: *state,
                    floor,
                    jobs_cap: i32::try_from(jobs_cap.get()).unwrap_or(i32::MAX),
                }),
            )
        }
        _ => Ok(None),
    }
}

async fn record_commit_telemetry(
    tx: &mut PgTransaction<'_>,
    (id, attempt): (i64, i32),
    outcome: &str,
    observations: Option<ResourceTelemetry>,
    mut resolution: Option<FailureResolution>,
    uncancelled_failure: bool,
    requeued: bool,
) -> Result<(), BuildError> {
    let Some(mut observations) = observations else {
        return Ok(());
    };
    observations.normalize();
    let reason = resolution.as_mut().and_then(|resolution| {
        let applied = match resolution {
            FailureResolution::Retry { .. } => requeued,
            FailureResolution::Stop { .. } => uncancelled_failure,
        };
        if !applied {
            return None;
        }
        resolution.normalize();
        let (FailureResolution::Retry { reason, .. } | FailureResolution::Stop { reason }) =
            resolution;
        (!reason.is_empty()).then_some(reason.as_str())
    });
    telemetry::record_commit(tx, id, attempt, outcome, &observations, reason).await?;
    Ok(())
}

async fn notify_job(
    tx: &mut PgTransaction<'_>,
    arch: &str,
    exhausted: bool,
) -> Result<(), BuildError> {
    let route = if exhausted { "exhausted" } else { "job" };
    wakeup::notify(tx, Topic::Dispatch, &format!("{route}:{arch}")).await?;
    Ok(())
}

async fn notify_shard(
    tx: &mut PgTransaction<'_>,
    route: &str,
    shard: i64,
) -> Result<(), BuildError> {
    wakeup::notify(tx, Topic::Dispatch, &format!("{route}:{shard}")).await?;
    Ok(())
}

pub(super) fn from_db_attempt(id: i64, attempt: i32) -> Result<JobAttempt, BuildError> {
    let attempt = u32::try_from(attempt).map_err(|_| BuildError::Fenced)?;
    Ok(JobAttempt {
        id: JobId::new(id),
        attempt: Attempt::new(attempt),
    })
}

fn from_db_lease(id: i64) -> Result<LeaseId, BuildError> {
    let id = u64::try_from(id).map_err(|_| BuildError::Fenced)?;
    Ok(LeaseId::new(id))
}

fn lease_micros(duration: Duration) -> Result<i64, BuildError> {
    i64::try_from(duration.as_micros())
        .ok()
        .filter(|&micros| micros > 0)
        .ok_or(BuildError::InvalidInput)
}

fn assignment_args(
    selector: &BuildJobSelector,
    lease: Duration,
    worker: &str,
) -> Result<i64, BuildError> {
    if selector.session_id.is_empty() || worker.is_empty() {
        return Err(BuildError::InvalidInput);
    }
    lease_micros(lease)
}

fn fence_updated(rows: u64) -> Result<(), BuildError> {
    (rows == 1).then_some(()).ok_or(BuildError::Fenced)
}

fn job_write(error: sqlx::Error) -> BuildError {
    match constraint(&error) {
        Some(
            "build_jobs_transition"
            | "build_jobs_cancel_monotonic"
            | "build_jobs_pesign_publication",
        ) => BuildError::InvalidTransition,
        Some("build_jobs_runnable_key") => BuildError::Conflict,
        Some(
            "build_jobs_arch_fkey"
            | "build_jobs_bcnt_check"
            | "build_jobs_score_check"
            | "build_jobs_meta_check"
            | "build_jobs_attempt_limit_check"
            | "build_jobs_badhosts_check",
        ) => BuildError::InvalidInput,
        _ => error.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::CancelMode::{BadHost, Discard, Kill};
    use super::{MultibuildName, producer_base_name};

    #[test]
    fn producer_base_name_strips_flavors_but_keeps_generated_package_names() {
        for (name, base) in [
            ("example", "example"),
            ("example:debug", "example"),
            ("_product:edition", "_product:edition"),
            ("_patchinfo:update", "_patchinfo:update"),
        ] {
            let producer: MultibuildName = name.parse().expect("valid build producer");
            assert_eq!(producer_base_name(&producer), base, "{name}");
        }
    }

    #[test]
    fn cancellation_cannot_restore_an_earlier_result() {
        for mode in [BadHost, Kill, Discard] {
            assert_eq!(mode.stronger(Discard), Discard);
            assert_eq!(Discard.stronger(mode), Discard);
            assert_eq!(mode.stronger(mode), mode);
        }
        assert_eq!(Kill.stronger(BadHost), Kill);
        assert_eq!(BadHost.stronger(Kill), Kill);
    }
}
