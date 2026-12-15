//! Recoverable, all-target imports. Only `commit` touches live results. The
//! storage owner stages and verifies bytes outside the database transaction.

mod arch;
mod inputs;
mod settle;
mod sources;

use super::BuildError;
use crate::{publish::PublishError, source::revisions::SourceError, transitions::StateMachine};
use obsr_model::types::{
    Arch, FileName, Login, MultibuildName, NameError, Sha256, TransferKind, TransferState,
};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, PgTransaction, types::Json};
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

/// Each call owns its transaction so an error cannot expose partial imports.
#[derive(Debug, Clone, Copy, Default)]
pub struct PgTransfers;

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
        let rows = sqlx::query!(
            r#"SELECT package_id AS "package_id!",revision_id AS "revision_id!",
                generation AS "generation!",receipt AS "receipt!: Json<Receipt>",
                files AS "files!: Json<Vec<InputFile>>"
            FROM artifact_transfer_targets d JOIN artifact_transfers t ON t.id=d.transfer_id
            WHERE t.id=$1 AND t.state='committed' ORDER BY d.position"#,
            id
        )
        .fetch_all(pool)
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
    /// Register once per active or committed operation. Abort retains history
    /// but releases the key for a new plan with refreshed preconditions.
    pub async fn register(
        &self,
        pool: &PgPool,
        mut plan: TransferPlan,
    ) -> Result<Transfer, TransferError> {
        plan.normalize()?;
        let targets: Vec<_> = plan
            .targets
            .iter()
            .map(|t| (t.repository_id, &t.arch, &t.producer, &t.inputs))
            .collect();
        let key = serde_json::to_vec(&(
            plan.kind,
            plan.source_package_id,
            plan.source_revision_id,
            &plan.inputs,
            targets,
        ))?;
        let data = serde_json::to_value(&plan)?;
        let mut tx = pool.begin().await?;
        let id = sqlx::query_scalar!(
            "INSERT INTO artifact_transfers
                 (operation_key, kind, source_package_id, source_revision_id, plan)
             VALUES (sha256($1), $2, $3, $4, $5)
             ON CONFLICT (operation_key) WHERE state <> 'aborted' DO NOTHING RETURNING id",
            &key,
            plan.kind.as_str(),
            plan.source_package_id,
            plan.source_revision_id,
            &data,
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
                 AND state <> 'aborted' AND plan = $2"#,
                &key,
                &data,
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

    /// Re-verification is mandatory after takeover even in the verified state.
    pub async fn verify(
        &self,
        pool: &PgPool,
        lease: &Lease,
        receipts: &[Receipt],
    ) -> Result<(), TransferError> {
        let mut tx = pool.begin().await?;
        let transfer = lock(&mut tx, lease, None).await?;
        let targets = &transfer.plan.targets;
        if receipts.len() != targets.len() {
            return Err(InvalidInput);
        }
        let mut ordered: Vec<_> = receipts.iter().collect();
        ordered.sort_unstable_by_key(|r| (r.repository_id, r.arch.as_str(), r.producer.as_str()));
        for (position, (target, r)) in targets.iter().zip(ordered).enumerate() {
            if r.transfer_id != lease.id || r.attempt != lease.attempt {
                return Err(Fenced);
            }
            if (r.repository_id, &r.arch, &r.producer)
                != (target.repository_id, &target.arch, &target.producer)
            {
                return Err(InvalidInput);
            }
            settle::validate(&transfer.plan, target, r)?;
            let data = serde_json::to_value(r)?;
            sqlx::query!(
                "UPDATE artifact_transfer_targets SET receipt=$3 WHERE transfer_id=$1 AND position=$2
                 AND (receipt IS NULL OR (receipt->>'attempt')::bigint < $4 OR receipt=$3)
                 RETURNING position",
                lease.id,i32::try_from(position).map_err(|_|InvalidInput)?,data,lease.attempt,
            ).fetch_optional(&mut *tx).await?.ok_or(Conflict)?;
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
        finish(pool, lease, TransferState::Aborted).await
    }

    pub async fn commit(&self, pool: &PgPool, lease: &Lease) -> Result<(), TransferError> {
        finish(pool, lease, TransferState::Committed).await
    }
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

async fn finish(pool: &PgPool, lease: &Lease, state: TransferState) -> Result<(), TransferError> {
    let mut tx = pool.begin().await?;
    let transfer = lock(&mut tx, lease, Some(state)).await?;
    if transfer.state == state {
        tx.commit().await?;
        return Ok(());
    }
    if !TransferState::allows(transfer.state, state) {
        return Err(Conflict);
    }
    if state == TransferState::Committed {
        settle::apply(&mut tx, &transfer).await?;
    }
    sqlx::query!(
        "UPDATE artifact_transfers SET state=$2, finished_at=clock_timestamp(), owner=NULL, lease_until=NULL
         WHERE id=$1 AND owner=$3 AND attempt=$4 AND lease_until>clock_timestamp()
           AND ($2<>'committed' OR verified_attempt=attempt) RETURNING id",
        lease.id,state.as_str(),lease.owner,lease.attempt,
    ).fetch_optional(&mut *tx).await?.ok_or(Fenced)?;
    tx.commit().await?;
    Ok(())
}
