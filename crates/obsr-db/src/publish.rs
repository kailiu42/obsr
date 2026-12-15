//! Publication state and withdrawals for repository snapshots.

use std::collections::BTreeMap;
use std::future::Future;

use obsr_model::types::{Arch, NameError, Sha256};
use serde_json::Value;
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use crate::error::constraint;
use crate::search::projection::PublishedVersion;
use crate::transitions::StateMachine;

mod withdrawals;

pub use withdrawals::{
    AppliedWithdrawal, PgPublishWithdrawals, PublishWithdrawalRepository, Withdrawal,
};

/// Index generations included in the published snapshot, keyed by build architecture.
pub type PublishInputs = BTreeMap<Arch, i64>;

/// State of the most recent publishing operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishState {
    /// Work is underway; the previous snapshot may still be served.
    Publishing,
    /// The new snapshot is current.
    Published,
    /// The operation failed; the previous snapshot may still be served.
    Failed,
    /// No snapshot is served.
    Unpublished,
}

impl StateMachine for PublishState {
    const MACHINE: &'static str = "published_repos";
    const STATES: &'static [Self] = &[
        Self::Publishing,
        Self::Published,
        Self::Failed,
        Self::Unpublished,
    ];
    const INITIAL: &'static [Self] = &[Self::Publishing];
    const TRANSITIONS: &'static [(Self, Self)] = &[
        (Self::Publishing, Self::Published),
        (Self::Publishing, Self::Failed),
        (Self::Publishing, Self::Unpublished),
        (Self::Published, Self::Publishing),
        (Self::Published, Self::Unpublished),
        (Self::Failed, Self::Publishing),
        (Self::Failed, Self::Unpublished),
        (Self::Unpublished, Self::Publishing),
    ];

    fn as_str(self) -> &'static str {
        match self {
            Self::Publishing => "publishing",
            Self::Published => "published",
            Self::Failed => "failed",
            Self::Unpublished => "unpublished",
        }
    }
}

/// Publication status and the snapshot currently visible to readers.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublishedRepo {
    /// Repository owning the snapshot.
    pub repository_id: i64,
    /// Relative directory name of the last successful snapshot, if still served.
    pub current_snapshot: Option<String>,
    /// CAS generation of this row, advanced by each successful mutation.
    pub generation: i64,
    /// State of the most recent operation.
    pub state: PublishState,
    /// Diagnostic from the most recent failed operation.
    pub last_error: Option<String>,
    /// Switch time of the snapshot still being served.
    pub published_at: Option<OffsetDateTime>,
    /// Source generations of the snapshot still being served.
    pub inputs: PublishInputs,
    /// Whether the snapshot still being served was published as an empty repository.
    pub served_empty: bool,
    /// Policy digest of the served snapshot. A snapshot without a digest uses the legacy RPM path.
    pub policy_digest: Option<Sha256>,
}

/// A live repository's served snapshot and the metadata captured with its pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ServingSnapshot {
    /// Repository owning the snapshot.
    pub repository_id: i64,
    /// Repository shard that serves the snapshot.
    pub repo_shard_id: i64,
    /// Relative directory name of the served snapshot.
    pub snapshot: String,
    /// Publication row generation when the pointer was captured.
    pub generation: i64,
    /// Architecture index generations included at the time of the switch.
    pub inputs: PublishInputs,
    /// Whether the snapshot still being served was published as an empty repository.
    pub served_empty: bool,
    /// Policy digest recorded with the snapshot, or `None` for the legacy path.
    pub policy_digest: Option<Sha256>,
}

impl ServingSnapshot {
    /// Borrows the captured identity for a current-pointer recheck.
    #[must_use]
    pub fn version(&self) -> PublishedVersion<'_> {
        PublishedVersion {
            repository_id: self.repository_id,
            generation: self.generation,
            snapshot: &self.snapshot,
        }
    }
}

/// A prepared snapshot and the inputs it contains.
#[derive(Debug, Clone, Copy)]
pub struct SnapshotPublication<'a> {
    /// Relative directory name of the prepared snapshot.
    pub snapshot: &'a str,
    /// Index generations included in the snapshot.
    pub inputs: &'a PublishInputs,
    /// Whether the snapshot serves an empty repository.
    pub served_empty: bool,
}

/// Failure to read or change a repository's publication state.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PublishError {
    /// The repository or withdrawal architecture does not exist.
    #[error("repository not found")]
    NotFound,
    /// The row changed or is no longer in the state required for this operation.
    #[error("publication generation or state no longer matches")]
    StaleGeneration,
    /// The snapshot name is not a safe directory component.
    #[error("invalid snapshot directory name")]
    InvalidSnapshot,
    /// An input generation is negative.
    #[error("invalid publication input generation")]
    InvalidInputs,
    /// The failure diagnostic contains a NUL byte.
    #[error("publication failure diagnostic must not contain a NUL byte")]
    InvalidDiagnostic,
    /// A stored publication state is unrecognized.
    #[error("invalid stored publication state")]
    InvalidState,
    /// A stored publication policy digest is invalid.
    #[error("invalid stored publication policy digest")]
    InvalidPolicyDigest(#[source] NameError),
    /// A stored withdrawal architecture or package name is invalid.
    #[error("invalid stored withdrawal name")]
    InvalidWithdrawalName(#[from] NameError),
    /// Publication inputs could not be serialized or decoded.
    #[error("could not encode or decode publication inputs")]
    Encoding(#[from] serde_json::Error),
    /// A PostgreSQL operation failed.
    #[error("publication database operation failed")]
    Database(sqlx::Error),
}

impl From<sqlx::Error> for PublishError {
    fn from(error: sqlx::Error) -> Self {
        match constraint(&error) {
            Some(
                "published_repos_repository_fkey"
                | "published_withdrawals_repository_fkey"
                | "published_withdrawals_arch_fkey",
            ) => Self::NotFound,
            Some("published_repos_snapshot_check") => Self::InvalidSnapshot,
            _ => Self::Database(error),
        }
    }
}

/// Reads and updates publication state without committing the caller's transaction.
pub trait PublishedRepoRepository: Send + Sync {
    /// Loads the current status, or `None` if no publication operation has begun.
    ///
    /// # Errors
    ///
    /// Returns database and stored-value decoding failures.
    fn get(
        &self,
        conn: &mut PgConnection,
        repository_id: i64,
    ) -> impl Future<Output = Result<Option<PublishedRepo>, PublishError>> + Send;

    /// Starts a new operation and returns its generation, superseding any in-flight operation.
    ///
    /// # Errors
    ///
    /// Returns an error if the repository does not exist or PostgreSQL fails.
    fn begin(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
    ) -> impl Future<Output = Result<i64, PublishError>> + Send;

    /// Points readers at a prepared legacy snapshot and returns the new generation.
    ///
    /// The publisher must finish writing the snapshot directory before calling this method.
    /// `served_empty` records that the new snapshot serves an empty repository.
    /// A successful switch clears any digest from the previously served snapshot.
    ///
    /// # Errors
    ///
    /// Rejects a stale or non-publishing operation, an invalid snapshot name or input,
    /// or a database failure.
    fn switch_snapshot(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        expected_generation: i64,
        snapshot: &str,
        inputs: &PublishInputs,
        served_empty: bool,
    ) -> impl Future<Output = Result<i64, PublishError>> + Send;

    /// Points readers at a prepared snapshot and records its policy digest in the same switch.
    ///
    /// Finish writing the snapshot directory before calling this method. Settle captured
    /// withdrawals only after a successful switch, using the same inputs and transaction
    /// while holding the `publish-request` lock.
    ///
    /// # Errors
    ///
    /// Rejects a stale or non-publishing operation, an invalid snapshot name or input,
    /// or a database failure.
    fn switch_snapshot_with_policy(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        expected_generation: i64,
        snapshot: SnapshotPublication<'_>,
        policy_digest: &Sha256,
    ) -> impl Future<Output = Result<i64, PublishError>> + Send;

    /// Records an operation failure without altering the served snapshot.
    ///
    /// # Errors
    ///
    /// Rejects a stale or non-publishing operation, a diagnostic containing a
    /// NUL byte, or a database failure.
    fn mark_failed(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        expected_generation: i64,
        error: &str,
    ) -> impl Future<Output = Result<i64, PublishError>> + Send;

    /// Clears the snapshot and its metadata and withdrawals, returning the new generation.
    ///
    /// To serialize with withdrawal requests, hold the `publish-request`
    /// transaction lock for this repository.
    ///
    /// # Errors
    ///
    /// Rejects a stale or absent publication row, or a database failure.
    fn unpublish(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        expected_generation: i64,
    ) -> impl Future<Output = Result<i64, PublishError>> + Send;
}

/// Stateless PostgreSQL implementation of [`PublishedRepoRepository`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PgPublishedRepos;

impl PgPublishedRepos {
    /// Lists currently served snapshots of live projects in ascending repository ID order.
    ///
    /// Start with `after_repository_id = 0`, then pass the last returned repository ID
    /// as the exclusive cursor. An existing pointer counts even during publishing or
    /// after a failure, and even if the repository serves no binaries or has no
    /// configured architectures.
    ///
    /// Pages do not freeze publication state. After reading the sealed files, recheck each
    /// captured pointer and generation with
    /// [`PgSearchProjection::published_target`](crate::search::projection::PgSearchProjection::published_target)
    /// and rescan if the version or its serving shard changed. Report files with missing
    /// or conflicting evidence using their repository, snapshot and file identities.
    /// Keep using the old publisher for withdrawals until retained files can be proven,
    /// rebuilt and republished, or legitimately withdrawn. Drain old writers before
    /// the final sweep and keep them stopped through cutover. Do not modify sealed trees.
    ///
    /// # Errors
    ///
    /// Returns database and stored-value decoding failures.
    pub async fn serving_snapshots(
        &self,
        conn: &mut PgConnection,
        after_repository_id: i64,
        limit: u32,
    ) -> Result<Vec<ServingSnapshot>, PublishError> {
        sqlx::query!(
            r#"SELECT pr.repository_id, p.repo_shard_id, pr.current_snapshot AS "snapshot!",
                      pr.generation, pr.inputs, pr.served_empty, pr.policy_digest
               FROM published_repos pr JOIN repositories r ON r.id = pr.repository_id
               JOIN projects p ON p.id = r.project_id
               WHERE pr.repository_id > $1 AND pr.current_snapshot IS NOT NULL
                 AND p.deleted_at IS NULL
               ORDER BY pr.repository_id LIMIT $2"#,
            after_repository_id,
            i64::from(limit),
        )
        .fetch_all(conn)
        .await?
        .into_iter()
        .map(|row| {
            Ok(ServingSnapshot {
                repository_id: row.repository_id,
                repo_shard_id: row.repo_shard_id,
                snapshot: row.snapshot,
                generation: row.generation,
                inputs: serde_json::from_value(row.inputs)?,
                served_empty: row.served_empty,
                policy_digest: decode_policy_digest(row.policy_digest)?,
            })
        })
        .collect()
    }
}

impl PublishedRepoRepository for PgPublishedRepos {
    async fn get(
        &self,
        conn: &mut PgConnection,
        repository_id: i64,
    ) -> Result<Option<PublishedRepo>, PublishError> {
        sqlx::query_as!(
            PublishedRepoRow,
            "SELECT repository_id, current_snapshot, generation, state, last_error, published_at,
                    inputs, served_empty, policy_digest
             FROM published_repos WHERE repository_id = $1",
            repository_id,
        )
        .fetch_optional(conn)
        .await?
        .map(PublishedRepo::try_from)
        .transpose()
    }

    async fn begin(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
    ) -> Result<i64, PublishError> {
        // Match the repository deletion lock order before upserting the child row.
        sqlx::query_scalar!(
            "WITH repository AS MATERIALIZED (
                 SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE
             )
             INSERT INTO published_repos (repository_id, generation, state)
             SELECT id, 1, 'publishing' FROM repository
             ON CONFLICT (repository_id)
             DO UPDATE SET generation = published_repos.generation + 1, state = 'publishing', last_error = NULL
             RETURNING generation",
            repository_id,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(PublishError::NotFound)
    }

    async fn switch_snapshot(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        expected_generation: i64,
        snapshot: &str,
        inputs: &PublishInputs,
        served_empty: bool,
    ) -> Result<i64, PublishError> {
        switch_snapshot_cas(
            tx,
            repository_id,
            expected_generation,
            SnapshotPublication {
                snapshot,
                inputs,
                served_empty,
            },
            None,
        )
        .await
    }

    async fn switch_snapshot_with_policy(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        expected_generation: i64,
        snapshot: SnapshotPublication<'_>,
        policy_digest: &Sha256,
    ) -> Result<i64, PublishError> {
        switch_snapshot_cas(
            tx,
            repository_id,
            expected_generation,
            snapshot,
            Some(policy_digest),
        )
        .await
    }

    async fn mark_failed(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        expected_generation: i64,
        error: &str,
    ) -> Result<i64, PublishError> {
        if error.contains('\0') {
            return Err(PublishError::InvalidDiagnostic);
        }
        sqlx::query_scalar!(
            "WITH repository AS MATERIALIZED (
                 SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE
             )
             UPDATE published_repos AS p SET generation = p.generation + 1, state = 'failed', last_error = $3
             FROM repository WHERE p.repository_id = repository.id AND p.generation = $2 AND p.state = 'publishing'
             RETURNING p.generation",
            repository_id,
            expected_generation,
            error,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(PublishError::StaleGeneration)
    }

    async fn unpublish(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        expected_generation: i64,
    ) -> Result<i64, PublishError> {
        sqlx::query_scalar!(
            r#"WITH repository AS MATERIALIZED (
                 SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE
             ), unpublished AS (
                 UPDATE published_repos AS p SET generation = p.generation + 1, state = 'unpublished',
                     current_snapshot = NULL, published_at = NULL, inputs = '{}'::jsonb,
                     served_empty = false, policy_digest = NULL, last_error = NULL
                 FROM repository WHERE p.repository_id = repository.id AND p.generation = $2
                 RETURNING p.repository_id, p.generation
             ), cleared AS (
                 DELETE FROM published_withdrawals AS w
                 USING unpublished AS u WHERE w.repository_id = u.repository_id
             )
             SELECT generation AS "generation!" FROM unpublished"#,
            repository_id,
            expected_generation,
        )
        .fetch_optional(&mut **tx)
        .await?
        .ok_or(PublishError::StaleGeneration)
    }
}

async fn switch_snapshot_cas(
    tx: &mut PgTransaction<'_>,
    repository_id: i64,
    expected_generation: i64,
    SnapshotPublication {
        snapshot,
        inputs,
        served_empty,
    }: SnapshotPublication<'_>,
    policy_digest: Option<&Sha256>,
) -> Result<i64, PublishError> {
    if !valid_snapshot_name(snapshot) {
        return Err(PublishError::InvalidSnapshot);
    }
    if inputs.values().any(|&generation| generation < 0) {
        return Err(PublishError::InvalidInputs);
    }
    let inputs = serde_json::to_value(inputs)?;
    sqlx::query_scalar!(
        "WITH repository AS MATERIALIZED (
             SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE
         )
         UPDATE published_repos AS p
         SET generation = p.generation + 1, state = 'published', current_snapshot = $3,
             inputs = $4, served_empty = $5, policy_digest = $6,
             published_at = clock_timestamp(), last_error = NULL
         FROM repository WHERE p.repository_id = repository.id AND p.generation = $2 AND p.state = 'publishing'
         RETURNING p.generation",
        repository_id,
        expected_generation,
        snapshot,
        inputs,
        served_empty,
        policy_digest.map(Sha256::as_str),
    )
    .fetch_optional(&mut **tx)
    .await?
    .ok_or(PublishError::StaleGeneration)
}

fn valid_snapshot_name(snapshot: &str) -> bool {
    let mut bytes = snapshot.bytes();
    snapshot.len() <= 255
        && bytes
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

struct PublishedRepoRow {
    repository_id: i64,
    current_snapshot: Option<String>,
    generation: i64,
    state: String,
    last_error: Option<String>,
    published_at: Option<OffsetDateTime>,
    inputs: Value,
    served_empty: bool,
    policy_digest: Option<String>,
}

impl TryFrom<PublishedRepoRow> for PublishedRepo {
    type Error = PublishError;

    fn try_from(row: PublishedRepoRow) -> Result<Self, Self::Error> {
        let state = PublishState::from_db_str(&row.state).ok_or(PublishError::InvalidState)?;
        Ok(Self {
            repository_id: row.repository_id,
            current_snapshot: row.current_snapshot,
            generation: row.generation,
            state,
            last_error: row.last_error,
            published_at: row.published_at,
            inputs: serde_json::from_value(row.inputs)?,
            served_empty: row.served_empty,
            policy_digest: decode_policy_digest(row.policy_digest)?,
        })
    }
}

fn decode_policy_digest(digest: Option<String>) -> Result<Option<Sha256>, PublishError> {
    digest
        .map(Sha256::try_from)
        .transpose()
        .map_err(PublishError::InvalidPolicyDigest)
}
