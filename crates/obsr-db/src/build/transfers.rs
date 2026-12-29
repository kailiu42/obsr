//! Recoverable, all-target imports. The storage owner stages and verifies bytes
//! outside the database transaction; only checked settlement touches live results.

mod arch;
mod evidence;
mod guards;
mod inputs;
mod prepared;
mod settle;
mod sources;

pub use evidence::{
    CommittedFileEvidence, EvidenceFile, EvidenceLookup, FileEvidence, TransferReceiptRef,
    TransferSignatureEvidence,
};
pub use guards::{FrozenConditions, TargetSelection};
pub use prepared::{PreparedFile, PreparedTree};

use super::{BuildError, Target};
use crate::{publish::PublishError, source::revisions::SourceError, transitions::StateMachine};
use obsr_model::{
    scc::{ArtifactRef, ViewRevision},
    types::{
        Arch, FileName, Login, MultibuildName, NameError, Sha256, TransferKind, TransferState,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgConnection, PgPool, PgTransaction, types::Json};
use std::collections::HashSet;

/// Durable identity of a file, independent of subsequent index replacement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputFile {
    pub binary_id: i64,
    pub filename: FileName,
    pub sha256: Sha256,
}

/// One resolved producer. `selection` hashes the selector and its options;
/// `files` freezes the exact ordered subset, not just a package name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferInput {
    pub package_id: i64,
    pub revision_id: i64,
    pub repository_id: i64,
    pub arch: Arch,
    pub producer: MultibuildName,
    pub generation: i64,
    pub files: Vec<InputFile>,
    pub selection: Sha256,
}

/// An absent package ID requires creation; an absent head requires no revision.
/// `inputs` indexes the plan. A signing policy requires a matching signed receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferTarget {
    pub repository_id: i64,
    pub arch: Arch,
    pub producer: MultibuildName,
    pub package_id: Option<i64>,
    pub head_id: Option<i64>,
    pub generation: i64,
    pub inputs: Vec<usize>,
    pub policy_digest: Option<Sha256>,
}

/// For aggregates the source is the package containing `_aggregate`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferPlan {
    pub kind: TransferKind,
    pub source_package_id: i64,
    pub source_revision_id: i64,
    pub actor: Login,
    pub inputs: Vec<TransferInput>,
    pub targets: Vec<TransferTarget>,
}

/// Verified output and the exact input binary it derives from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputFile {
    pub binary_id: i64,
    pub filename: FileName,
    pub sha256: Sha256,
    pub size: u64,
}

/// One change to an affected `:full` name, computed by repostore against
/// the target's pinned generation. Omitted names keep their selection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Selection {
    /// Select a file in this receipt's replacement producer.
    Output { name: FileName, filename: FileName },
    /// Select a surviving row on this same repository and architecture.
    Existing { name: FileName, binary_id: i64 },
    /// No candidate remains eligible, even if the old binary still exists.
    Remove { name: FileName },
}

/// Attestation from the trusted storage verifier, not a worker submission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signature {
    pub policy_digest: Sha256,
    pub fingerprint: String,
    pub sign_attempt: i32,
    pub signed_outputs: Option<crate::sign::SignedOutputs>,
}

/// One target's complete verified staging result, scoped to a transfer attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub transfer_id: i64,
    pub attempt: i64,
    pub repository_id: i64,
    pub arch: Arch,
    pub producer: MultibuildName,
    pub signature: Option<Signature>,
    pub files: Vec<OutputFile>,
    pub full: Vec<Selection>,
}

#[derive(Debug, Clone)]
pub struct Transfer {
    pub id: i64,
    pub state: TransferState,
    pub plan: TransferPlan,
    pub attempt: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    pub id: i64,
    pub attempt: i64,
    pub owner: String,
}

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum TransferError {
    #[error("invalid artifact transfer or verification receipt")]
    InvalidInput,
    #[error("transfer precondition changed")]
    Conflict,
    #[error("transfer lease lost")]
    Fenced,
    #[error("repository writer transaction still in progress")]
    WriterBusy,
    #[error(transparent)]
    Database(#[from] sqlx::Error),
    #[error(transparent)]
    Build(#[from] BuildError),
    #[error(transparent)]
    Source(#[from] SourceError),
    #[error(transparent)]
    Package(#[from] crate::source::packages::PackageError),
    #[error(transparent)]
    Publish(#[from] PublishError),
    #[error(transparent)]
    Encoding(#[from] serde_json::Error),
    #[error(transparent)]
    Name(#[from] NameError),
}

use TransferError::{Conflict, Fenced, InvalidInput};

struct Row {
    id: i64,
    state: String,
    plan: Json<TransferPlan>,
    attempt: i64,
}

#[derive(Serialize, Deserialize)]
struct SettlementConditions {
    version: u32,
    database: FrozenConditions,
    caller_facts: Value,
}

const CONDITIONS_VERSION: u32 = 1;
const KEY_VERSION: u32 = 2;

fn operation_key(plan: &TransferPlan) -> Result<Vec<u8>, TransferError> {
    Ok(serde_json::to_vec(&(
        KEY_VERSION,
        plan.kind,
        plan.source_package_id,
        plan.source_revision_id,
        &plan.inputs,
        &plan.targets,
    ))?)
}

impl TryFrom<Row> for Transfer {
    type Error = TransferError;
    fn try_from(row: Row) -> Result<Self, Self::Error> {
        Ok(Self {
            id: row.id,
            state: TransferState::from_db_str(&row.state).ok_or(InvalidInput)?,
            plan: row.plan.0,
            attempt: row.attempt,
        })
    }
}

impl TransferPlan {
    fn normalize(&mut self) -> Result<(), TransferError> {
        if self.targets.is_empty()
            || self.inputs.is_empty()
            || self.source_package_id <= 0
            || self.source_revision_id <= 0
            || self.inputs.iter().any(|i| {
                i.files.is_empty()
                    || i.generation <= 0
                    || i.repository_id <= 0
                    || i.revision_id <= 0
                    || i.package_id <= 0
            })
        {
            return Err(InvalidInput);
        }
        self.targets.sort_by(|a, b| {
            (a.repository_id, a.arch.as_str(), a.producer.as_str()).cmp(&(
                b.repository_id,
                b.arch.as_str(),
                b.producer.as_str(),
            ))
        });
        let mut used = vec![false; self.inputs.len()];
        let mut previous = None;
        for t in &self.targets {
            let key = (t.repository_id, &t.arch, &t.producer);
            if previous == Some(key)
                || t.inputs.is_empty()
                || t.repository_id <= 0
                || t.generation < 0
                || (t.package_id.is_none() && t.head_id.is_some())
            {
                return Err(InvalidInput);
            }
            previous = Some(key);
            let mut names = HashSet::new();
            for &n in &t.inputs {
                let input = self.inputs.get(n).ok_or(InvalidInput)?;
                if input
                    .files
                    .iter()
                    .any(|f| f.binary_id <= 0 || !names.insert(&f.filename))
                {
                    return Err(InvalidInput);
                }
                used[n] = true;
            }
        }
        if used.contains(&false) {
            return Err(InvalidInput);
        }
        Ok(())
    }
}

/// Durable transfer protocol and transaction-scoped evidence queries.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgTransfers;

/// One stable view update for a destination repository and architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferViewUpdate {
    /// Destination shared by all producers transferred into this PRPA.
    pub target: Target,
    /// Stable revision used to prepare the manifest, or `None` for initialization.
    pub expected: Option<ViewRevision>,
    /// Already-stored immutable manifest for the complete post-transfer view.
    pub manifest: ArtifactRef,
}

/// Historical result of one target. These IDs and digests survive subsequent
/// imports, repository deletion and job retention.
#[derive(Debug, Clone)]
pub struct CommittedTarget {
    pub package_id: i64,
    pub revision_id: i64,
    pub generation: i64,
    pub receipt: Receipt,
    pub files: Vec<InputFile>,
}

impl PgTransfers {
    /// Read all targets in the same canonical order as the registered plan.
    /// A pending or aborted operation has no visible results.
    pub async fn results(
        &self,
        pool: &PgPool,
        id: i64,
    ) -> Result<Vec<CommittedTarget>, TransferError> {
        committed_results(&mut *pool.acquire().await?, id).await
    }

    /// Deduplicate active and committed operations with the same source inputs
    /// and target preconditions. Changed target preconditions get a new key;
    /// abort retains history but frees the key for another registration.
    ///
    /// `database` comes from [`Self::freeze`]. Capture `caller_facts` in the
    /// same preflight snapshot. They are passed to the mandatory settlement
    /// check; store only the facts needed for comparison, not credentials.
    ///
    /// # Errors
    ///
    /// Returns a conflict if the plan differs from the frozen conditions or
    /// conflicts with an existing registration for the same operation.
    /// Settlement, not registration, rejects stale target preconditions.
    pub async fn register(
        &self,
        pool: &PgPool,
        mut plan: TransferPlan,
        database: FrozenConditions,
        caller_facts: Value,
    ) -> Result<Transfer, TransferError> {
        plan.normalize()?;
        let mut tx = pool.begin().await?;
        database.check_plan(&mut tx, &plan).await?;
        let key = operation_key(&plan)?;
        let data = serde_json::to_value(&plan)?;
        let conditions = serde_json::to_value(SettlementConditions {
            version: CONDITIONS_VERSION,
            database,
            caller_facts,
        })?;
        let id = sqlx::query_scalar!(
            "INSERT INTO artifact_transfers
                 (operation_key, kind, source_package_id, source_revision_id, plan, frozen_conditions)
             VALUES (sha256($1), $2, $3, $4, $5, $6)
             ON CONFLICT (operation_key) WHERE state <> 'aborted' DO NOTHING RETURNING id",
            &key,
            plan.kind.as_str(),
            plan.source_package_id,
            plan.source_revision_id,
            &data,
            &conditions,
        )
        .fetch_optional(&mut *tx)
        .await?;
        let transfer = if let Some(id) = id {
            sqlx::query!(
                "INSERT INTO artifact_transfer_targets
                     (transfer_id, position, repository_id, arch, producer, expected_generation, expected_head_id)
                 SELECT $1, (ordinality-1)::integer, (t->>'repository_id')::bigint, t->>'arch',
                        t->>'producer', (t->>'generation')::bigint, (t->>'head_id')::bigint
                 FROM jsonb_array_elements($2::jsonb->'targets') WITH ORDINALITY AS targets(t, ordinality)",
                id, &data,
            ).execute(&mut *tx).await?;
            Transfer {
                id,
                state: TransferState::Preparing,
                attempt: 0,
                plan,
            }
        } else {
            sqlx::query_as!(
                Row,
                r#"SELECT id, state, plan AS "plan!: Json<TransferPlan>", attempt
               FROM artifact_transfers WHERE operation_key = sha256($1)
                 AND state <> 'aborted' AND plan = $2
                 AND (state = 'committed' OR frozen_conditions = $3)"#,
                &key,
                &data,
                &conditions,
            )
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Conflict)?
            .try_into()?
        };
        tx.commit().await?;
        Ok(transfer)
    }

    pub async fn get(&self, pool: &PgPool, id: i64) -> Result<Transfer, TransferError> {
        sqlx::query_as!(Row,r#"SELECT id,state,plan AS "plan!: Json<TransferPlan>",attempt FROM artifact_transfers WHERE id=$1"#,id).fetch_one(pool).await?.try_into()
    }

    /// Only completed manual imports are facts for the released search projection.
    pub async fn released(
        &self,
        pool: &PgPool,
        source_package_id: i64,
    ) -> Result<Vec<Transfer>, TransferError> {
        sqlx::query_as!(
            Row,
            r#"SELECT id, state, plan AS "plan!: Json<TransferPlan>", attempt
            FROM artifact_transfers WHERE kind='release' AND state='committed'
            AND source_package_id=$1 ORDER BY id"#,
            source_package_id
        )
        .fetch_all(pool)
        .await?
        .into_iter()
        .map(TryInto::try_into)
        .collect()
    }

    pub async fn recover(&self, pool: &PgPool, limit: i64) -> Result<Vec<i64>, TransferError> {
        if limit <= 0 {
            return Err(InvalidInput);
        }
        Ok(sqlx::query_scalar!(
            "SELECT id FROM artifact_transfers WHERE finished_at IS NULL
             AND (lease_until IS NULL OR lease_until <= statement_timestamp())
             ORDER BY lease_until NULLS FIRST, id LIMIT $1",
            limit,
        )
        .fetch_all(pool)
        .await?)
    }

    pub async fn claim(
        &self,
        pool: &PgPool,
        id: i64,
        owner: &str,
        seconds: i32,
    ) -> Result<Lease, TransferError> {
        if owner.is_empty() || seconds <= 0 {
            return Err(InvalidInput);
        }
        let mut tx = pool.begin().await?;
        sqlx::query!(
            "SELECT id FROM artifact_transfers WHERE id=$1 FOR UPDATE",
            id
        )
        .fetch_one(&mut *tx)
        .await?;
        let attempt=sqlx::query_scalar!(
            "UPDATE artifact_transfers SET attempt=attempt+1, owner=$2,
                 lease_until=clock_timestamp()+make_interval(secs=>$3::integer)
             WHERE id=$1 AND finished_at IS NULL AND (lease_until IS NULL OR lease_until<=clock_timestamp())
             RETURNING attempt",id,owner,seconds,
        ).fetch_optional(&mut *tx).await?.ok_or(Fenced)?;
        tx.commit().await?;
        Ok(Lease {
            id,
            attempt,
            owner: owner.into(),
        })
    }

    pub async fn renew(
        &self,
        pool: &PgPool,
        lease: &Lease,
        seconds: i32,
    ) -> Result<(), TransferError> {
        if seconds <= 0 {
            return Err(InvalidInput);
        }
        let mut tx = pool.begin().await?;
        sqlx::query!(
            "SELECT id FROM artifact_transfers WHERE id=$1 FOR UPDATE",
            lease.id
        )
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query!(
            "UPDATE artifact_transfers
            SET lease_until=clock_timestamp()+make_interval(secs=>$2::integer)
            WHERE id=$1 AND lease_until>clock_timestamp() AND owner=$3 AND attempt=$4
            RETURNING id",
            lease.id,
            seconds,
            lease.owner,
            lease.attempt
        )
        .fetch_optional(&mut *tx)
        .await?
        .ok_or(Fenced)?;
        tx.commit().await?;
        Ok(())
    }

    /// Records verified staging results and source snapshots for this attempt.
    ///
    /// Re-verification is mandatory after takeover even in the verified state.
    /// Pass no trees for aggregates; a release requires a verified snapshot for
    /// each destination base package.
    ///
    /// # Errors
    ///
    /// Rejects invalid or conflicting receipts, a missing preflight, or a lost lease.
    pub async fn verify(
        &self,
        pool: &PgPool,
        lease: &Lease,
        receipts: &[Receipt],
        trees: &[PreparedTree],
    ) -> Result<(), TransferError> {
        let mut tx = pool.begin().await?;
        let transfer = lock(&mut tx, lease, None).await?;
        let targets = &transfer.plan.targets;
        if receipts.len() != targets.len() {
            return Err(InvalidInput);
        }
        let mut ordered: Vec<_> = receipts.iter().collect();
        ordered.sort_unstable_by_key(|r| (r.repository_id, r.arch.as_str(), r.producer.as_str()));
        for (target, r) in targets.iter().zip(&ordered) {
            if r.transfer_id != lease.id || r.attempt != lease.attempt {
                return Err(Fenced);
            }
            if (r.repository_id, &r.arch, &r.producer)
                != (target.repository_id, &target.arch, &target.producer)
            {
                return Err(InvalidInput);
            }
            settle::validate(&transfer.plan, target, r)?;
        }
        conditions(&mut tx, transfer.id).await?;
        let prepared = prepared::validate_set(&mut tx, &transfer, trees).await?;
        for (position, (r, tree)) in ordered.into_iter().zip(prepared).enumerate() {
            let data = serde_json::to_value(r)?;
            let tree = tree.map(serde_json::to_value).transpose()?;
            sqlx::query!(
                "UPDATE artifact_transfer_targets SET receipt=$3, prepared_tree=$5
                 WHERE transfer_id=$1 AND position=$2
                 AND (receipt IS NULL OR (receipt->>'attempt')::bigint < $4
                      OR (receipt=$3 AND prepared_tree IS NOT DISTINCT FROM $5))
                 RETURNING position",
                lease.id,
                i32::try_from(position).map_err(|_| InvalidInput)?,
                data,
                lease.attempt,
                tree,
            )
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Conflict)?;
        }
        if transfer.state != TransferState::Verified
            && !TransferState::allows(transfer.state, TransferState::Verified)
        {
            return Err(Conflict);
        }
        sqlx::query!("UPDATE artifact_transfers SET state='verified',verified_attempt=attempt WHERE id=$1 AND lease_until>clock_timestamp() RETURNING id",lease.id).fetch_optional(&mut *tx).await?.ok_or(Fenced)?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn abort(&self, pool: &PgPool, lease: &Lease) -> Result<(), TransferError> {
        let mut tx = pool.begin().await?;
        let transfer = lock(&mut tx, lease, Some(TransferState::Aborted)).await?;
        if transfer.state != TransferState::Aborted {
            if !TransferState::allows(transfer.state, TransferState::Aborted) {
                return Err(Conflict);
            }
            sqlx::query!(
                "UPDATE artifact_transfers SET state='aborted', finished_at=clock_timestamp(),
                     owner=NULL, lease_until=NULL
                 WHERE id=$1 AND owner=$2 AND attempt=$3 AND lease_until>clock_timestamp()
                 RETURNING id",
                lease.id,
                lease.owner,
                lease.attempt,
            )
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Fenced)?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Settles a transfer whose targets have no stable views.
    ///
    /// See [`Self::commit_checked_with_views`] for the `recheck` contract.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`Self::commit_checked_with_views`], including
    /// a conflict if any destination already has a stable view.
    pub async fn commit_checked(
        &self,
        pool: &PgPool,
        lease: &Lease,
        recheck: impl AsyncFnOnce(
            &mut PgTransaction<'_>,
            &Transfer,
            &Value,
        ) -> Result<(), TransferError>,
    ) -> Result<Vec<CommittedTarget>, TransferError> {
        self.commit_checked_with_views(pool, lease, &[], recheck)
            .await
    }

    /// Settles all targets and their stable views in one transaction.
    ///
    /// Prepare and store each immutable manifest before calling. Provide one
    /// update per versioned destination, not per producer. Destinations without
    /// a stable view may omit the update to keep legacy behavior.
    ///
    /// `recheck` runs under the configuration and input locks, before any
    /// destination writes. It must compare the caller's frozen facts and reject
    /// changed facts. Use the transaction only to lock and read additional
    /// facts; do not perform network, signing or storage I/O. A committed
    /// attempt returns its saved results without rechecking or updating views.
    ///
    /// # Errors
    ///
    /// Rejects a lost lease, invalid updates, a changed precondition (including
    /// any missing or stale stable view update), or a failed recheck. On
    /// [`TransferError::WriterBusy`], retry with a valid lease.
    pub async fn commit_checked_with_views(
        &self,
        pool: &PgPool,
        lease: &Lease,
        updates: &[TransferViewUpdate],
        recheck: impl AsyncFnOnce(
            &mut PgTransaction<'_>,
            &Transfer,
            &Value,
        ) -> Result<(), TransferError>,
    ) -> Result<Vec<CommittedTarget>, TransferError> {
        let mut tx = pool.begin().await?;
        sqlx::query!("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
            .execute(&mut *tx)
            .await?;
        let transfer = lock(&mut tx, lease, Some(TransferState::Committed)).await?;
        if transfer.state != TransferState::Committed {
            if !TransferState::allows(transfer.state, TransferState::Committed) {
                return Err(Conflict);
            }
            let updates = settle::validate_view_updates(&transfer.plan, updates)?;
            let frozen = conditions(&mut tx, transfer.id).await?;
            let (receipts, trees) = settle::verified(&mut tx, &transfer).await?;
            guards::lock_and_check(&mut tx, &transfer.plan, &frozen.database).await?;
            recheck(&mut tx, &transfer, &frozen.caller_facts).await?;
            guards::check_receipts(&mut tx, &transfer.plan, &frozen.database, &receipts).await?;
            settle::apply(&mut tx, &transfer, &receipts, &trees).await?;
            settle::fence_writers(&mut tx, &transfer.plan).await?;
            settle::publish_views(&mut tx, &transfer.plan, &updates).await?;
            guards::check_signature_expiry(&mut tx, &frozen.database).await?;
            sqlx::query!(
                "UPDATE artifact_transfers SET state='committed', finished_at=clock_timestamp(),
                     owner=NULL, lease_until=NULL
                 WHERE id=$1 AND owner=$2 AND attempt=$3 AND verified_attempt=attempt
                   AND lease_until>clock_timestamp() RETURNING id",
                lease.id,
                lease.owner,
                lease.attempt,
            )
            .fetch_optional(&mut *tx)
            .await?
            .ok_or(Fenced)?;
        }
        let results = committed_results(&mut tx, transfer.id).await?;
        tx.commit().await?;
        Ok(results)
    }
}

async fn committed_results(
    conn: &mut PgConnection,
    id: i64,
) -> Result<Vec<CommittedTarget>, TransferError> {
    let rows = sqlx::query!(
        r#"SELECT package_id AS "package_id!",revision_id AS "revision_id!",
            generation AS "generation!",receipt AS "receipt!: Json<Receipt>",
            files AS "files!: Json<Vec<InputFile>>"
        FROM artifact_transfer_targets d JOIN artifact_transfers t ON t.id=d.transfer_id
        WHERE t.id=$1 AND t.state='committed' ORDER BY d.position"#,
        id
    )
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| CommittedTarget {
            package_id: r.package_id,
            revision_id: r.revision_id,
            generation: r.generation,
            receipt: r.receipt.0,
            files: r.files.0,
        })
        .collect())
}

async fn conditions(
    tx: &mut PgTransaction<'_>,
    id: i64,
) -> Result<SettlementConditions, TransferError> {
    let raw = sqlx::query_scalar!(
        "SELECT frozen_conditions FROM artifact_transfers WHERE id=$1",
        id
    )
    .fetch_one(&mut **tx)
    .await?
    .ok_or(Conflict)?;
    if raw["version"].as_u64() != Some(u64::from(CONDITIONS_VERSION)) {
        return Err(Conflict);
    }
    Ok(serde_json::from_value(raw)?)
}

async fn lock(
    tx: &mut PgTransaction<'_>,
    lease: &Lease,
    replay: Option<TransferState>,
) -> Result<Transfer, TransferError> {
    let row=sqlx::query_as!(Row,r#"SELECT id,state,plan AS "plan!: Json<TransferPlan>",attempt FROM artifact_transfers WHERE id=$1 FOR UPDATE"#,lease.id).fetch_one(&mut **tx).await?;
    let transfer = Transfer::try_from(row)?;
    if transfer.attempt != lease.attempt {
        return Err(Fenced);
    }
    if Some(transfer.state) != replay {
        sqlx::query!("SELECT id FROM artifact_transfers WHERE id=$1 AND owner=$2 AND attempt=$3 AND lease_until>clock_timestamp()",lease.id,lease.owner,lease.attempt).fetch_optional(&mut **tx).await?.ok_or(Fenced)?;
    }
    Ok(transfer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_key_uses_canonical_plan_except_actor() {
        let digest = "a".repeat(64).parse::<Sha256>().unwrap();
        let target = TransferTarget {
            repository_id: 4,
            arch: "x86_64".parse().unwrap(),
            producer: "app".parse().unwrap(),
            package_id: Some(5),
            head_id: Some(6),
            generation: 7,
            inputs: vec![0],
            policy_digest: None,
        };
        let mut plan = TransferPlan {
            kind: TransferKind::Release,
            source_package_id: 1,
            source_revision_id: 2,
            actor: "maintainer".parse().unwrap(),
            inputs: vec![TransferInput {
                package_id: 1,
                revision_id: 2,
                repository_id: 3,
                arch: target.arch.clone(),
                producer: target.producer.clone(),
                generation: 1,
                files: vec![InputFile {
                    binary_id: 1,
                    filename: "app.rpm".parse().unwrap(),
                    sha256: digest.clone(),
                }],
                selection: digest.clone(),
            }],
            targets: vec![
                TransferTarget {
                    repository_id: 8,
                    ..target.clone()
                },
                target,
            ],
        };
        plan.normalize().unwrap();
        let key = operation_key(&plan).unwrap();

        let mut retry = plan.clone();
        retry.actor = "reviewer".parse().unwrap();
        retry.targets.reverse();
        retry.normalize().unwrap();
        assert_eq!(operation_key(&retry).unwrap(), key);

        let assert_changes_key = |field: &str, change: fn(&mut TransferPlan)| {
            let mut changed = plan.clone();
            change(&mut changed);
            assert_ne!(operation_key(&changed).unwrap(), key, "{field}");
        };
        assert_changes_key("kind", |p| p.kind = TransferKind::Aggregate);
        assert_changes_key("source package", |p| p.source_package_id += 1);
        assert_changes_key("source revision", |p| p.source_revision_id += 1);
        assert_changes_key("source inputs", |p| p.inputs[0].generation += 1);
        assert_changes_key("target package", |p| p.targets[0].package_id = Some(9));
        assert_changes_key("target HEAD", |p| p.targets[0].head_id = None);
        assert_changes_key("target generation", |p| p.targets[0].generation += 1);
        plan.targets[0].policy_digest = Some(digest);
        assert_ne!(operation_key(&plan).unwrap(), key, "target policy");
    }
}
