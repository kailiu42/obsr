use std::future::Future;

use futures_util::TryStreamExt as _;
use obsr_model::types::{Arch, MultibuildName};
use sqlx::{PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{PublishError, PublishInputs};
use crate::build::Target;

/// A package or architecture withdrawal recorded against a publication input generation.
///
/// This applies to any snapshot input for the architecture at or below
/// [`Self::full_generation`], including inputs carried over from a previous snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Withdrawal {
    /// Repository that owns the withdrawal.
    pub repository_id: i64,
    /// Architecture from which to exclude results.
    pub arch: Arch,
    /// Package to exclude, or `None` to exclude all packages for the architecture.
    pub package_name: Option<MultibuildName>,
    /// Full-index generation for a regular target, or the newest served or checkpointed
    /// plan generation for Yocto. Zero means there was no such input when recorded.
    pub full_generation: i64,
    /// Request version used to mark only the withdrawal captured by the publisher.
    pub seq: i64,
    /// Whether a snapshot reflecting this request version has been published.
    pub applied: bool,
    /// Database statement time when this version was recorded.
    pub withdrawn_at: OffsetDateTime,
}

/// Identifies a captured withdrawal reflected in the snapshot about to be published.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedWithdrawal {
    /// Architecture of the captured withdrawal.
    pub arch: Arch,
    /// Captured package name, or `None` for the whole architecture.
    pub package_name: Option<MultibuildName>,
    /// Captured sequence; a newer version of this key will not be marked as applied.
    pub seq: i64,
}

/// Records requests to exclude results from publication without modifying the binary index.
pub trait PublishWithdrawalRepository: Send + Sync {
    /// Records withdrawals at the target's full-index or publishable Yocto plan generation.
    ///
    /// The caller must hold [`crate::advisory::xact_lock`] in namespace
    /// `publish-request` with the repository ID as a decimal string. The
    /// generation is read without locking the binary index or Yocto target.
    ///
    /// `None` withdraws the whole architecture; an empty package list does nothing.
    /// Returns the number of distinct keys inserted or refreshed. An existing
    /// key at the same generation is left unchanged, even if already applied.
    ///
    /// # Errors
    ///
    /// Returns [`PublishError::NotFound`] if the repository or architecture
    /// does not exist, or a database error if the write fails.
    fn withdraw(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        packages: Option<&[MultibuildName]>,
    ) -> impl Future<Output = Result<u64, PublishError>> + Send;

    /// Lists withdrawals by architecture and package, with whole-architecture entries first.
    ///
    /// Pass `None` for all architectures. The publisher should read these rows
    /// and its publication inputs in the same `REPEATABLE READ` snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error if the withdrawals cannot be read or decoded.
    fn list(
        &self,
        conn: &mut PgConnection,
        repository_id: i64,
        arch: Option<&Arch>,
    ) -> impl Future<Output = Result<Vec<Withdrawal>, PublishError>> + Send;

    /// Reports whether any withdrawal still needs to be reflected in a snapshot.
    ///
    /// # Errors
    ///
    /// Returns a database error if the lookup fails.
    fn has_pending(
        &self,
        conn: &mut PgConnection,
        repository_id: i64,
    ) -> impl Future<Output = Result<bool, PublishError>> + Send;

    /// Marks the exact captured withdrawals as applied and deletes expired withdrawals.
    ///
    /// Call in the same `publish-request`-locked transaction as
    /// [`super::PublishedRepoRepository::switch_snapshot`] and pass the same `inputs`.
    /// A withdrawal expires when its architecture is absent from `inputs` or
    /// its input generation exceeds the recorded generation.
    ///
    /// Returns the number newly marked as applied plus the number deleted.
    ///
    /// # Errors
    ///
    /// Returns a database error if settlement fails.
    fn settle(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        applied: &[AppliedWithdrawal],
        inputs: &PublishInputs,
    ) -> impl Future<Output = Result<u64, PublishError>> + Send;
}

/// Stateless PostgreSQL implementation of [`PublishWithdrawalRepository`].
#[derive(Debug, Clone, Copy, Default)]
pub struct PgPublishWithdrawals;

impl PublishWithdrawalRepository for PgPublishWithdrawals {
    async fn withdraw(
        &self,
        tx: &mut PgTransaction<'_>,
        target: &Target,
        packages: Option<&[MultibuildName]>,
    ) -> Result<u64, PublishError> {
        if matches!(packages, Some([])) {
            return Ok(0);
        }
        let names = packages.map(|packages| {
            packages
                .iter()
                .map(MultibuildName::as_str)
                .collect::<Vec<_>>()
        });
        // Take the parent lock before writing child rows, matching repository deletion.
        // If no parent was locked, keep the requested ID so the foreign key rejects it.
        // The current pointer can still serve an older input during a new publish.
        // Only a checkpoint backed by a successful plan can extend that generation.
        let result = sqlx::query!(
            "WITH repository AS MATERIALIZED (
                 SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE
             ), input AS MATERIALIZED (
                 SELECT coalesce(r.id, requested.id) AS repository_id,
                        CASE WHEN y.repository_id IS NULL THEN coalesce(s.generation, 0)
                             ELSE greatest(0, (served.inputs ->> $2::text)::bigint, (
                                 SELECT plan.generation
                                 FROM yocto_plans AS plan
                                 WHERE plan.repository_id = y.repository_id AND plan.arch = y.arch
                                   AND plan.failure IS NULL
                                   AND publication ->> 'format' = 'yocto'
                                   AND publication ->> 'input_generation' ~ '^[1-9][0-9]*$'
                                   AND publication -> 'input_generation' = to_jsonb(plan.generation)
                             ))
                        END AS generation
                 FROM (VALUES ($1::bigint)) AS requested(id)
                 LEFT JOIN repository AS r ON true
                 LEFT JOIN yocto_targets AS y ON y.repository_id = r.id AND y.arch = $2
                 LEFT JOIN prpa_full_state AS s ON s.repository_id = r.id AND s.arch = $2
                 LEFT JOIN published_repos AS served ON served.repository_id = y.repository_id
                     AND served.current_snapshot IS NOT NULL
                 LEFT JOIN prpa_state AS checkpoint ON checkpoint.repository_id = y.repository_id
                     AND checkpoint.arch = y.arch
                 CROSS JOIN LATERAL (SELECT checkpoint.lastcheck -> 'publication' AS publication) AS c
             )
             INSERT INTO published_withdrawals AS w (repository_id, arch, package_name, full_generation)
             SELECT input.repository_id, $2, p.package_name, input.generation
             FROM input CROSS JOIN (
                 SELECT DISTINCT package_name
                 FROM unnest(coalesce($3::text[], ARRAY[NULL::text])) AS names(package_name)
             ) AS p
             ON CONFLICT ON CONSTRAINT published_withdrawals_key DO UPDATE
             SET full_generation = EXCLUDED.full_generation, seq = EXCLUDED.seq,
                 applied = false, withdrawn_at = EXCLUDED.withdrawn_at
             WHERE w.full_generation <> EXCLUDED.full_generation",
            target.repository_id,
            target.arch.as_str(),
            names.as_deref() as _,
        )
        .execute(&mut **tx)
        .await?;
        Ok(result.rows_affected())
    }

    async fn list(
        &self,
        conn: &mut PgConnection,
        repository_id: i64,
        arch: Option<&Arch>,
    ) -> Result<Vec<Withdrawal>, PublishError> {
        sqlx::query!(
            "SELECT repository_id, arch, package_name, full_generation, seq, applied, withdrawn_at
             FROM published_withdrawals
             WHERE repository_id = $1 AND ($2::text IS NULL OR arch = $2)
             ORDER BY arch, package_name NULLS FIRST",
            repository_id,
            arch.map(Arch::as_str),
        )
        .fetch(conn)
        .map_err(PublishError::from)
        .and_then(|row| async move {
            Ok(Withdrawal {
                repository_id: row.repository_id,
                arch: row.arch.try_into()?,
                package_name: row.package_name.map(MultibuildName::try_from).transpose()?,
                full_generation: row.full_generation,
                seq: row.seq,
                applied: row.applied,
                withdrawn_at: row.withdrawn_at,
            })
        })
        .try_collect()
        .await
    }

    async fn has_pending(
        &self,
        conn: &mut PgConnection,
        repository_id: i64,
    ) -> Result<bool, PublishError> {
        Ok(sqlx::query_scalar!(
            r#"SELECT EXISTS (
                   SELECT FROM published_withdrawals WHERE repository_id = $1 AND NOT applied
               ) AS "pending!""#,
            repository_id,
        )
        .fetch_one(conn)
        .await?)
    }

    async fn settle(
        &self,
        tx: &mut PgTransaction<'_>,
        repository_id: i64,
        applied: &[AppliedWithdrawal],
        inputs: &PublishInputs,
    ) -> Result<u64, PublishError> {
        let (input_arches, generations): (Vec<_>, Vec<_>) = inputs
            .iter()
            .map(|(arch, &generation)| (arch.as_str(), generation))
            .unzip();
        let mut arches = Vec::with_capacity(applied.len());
        let mut packages = Vec::with_capacity(applied.len());
        let mut sequences = Vec::with_capacity(applied.len());
        for withdrawal in applied {
            arches.push(withdrawal.arch.as_str());
            packages.push(withdrawal.package_name.as_ref().map(MultibuildName::as_str));
            sequences.push(withdrawal.seq);
        }

        // The two writes are disjoint: an expired row is counted only by the DELETE.
        let changed = sqlx::query_scalar!(
            r#"WITH inputs AS (
                 SELECT arch, generation FROM unnest($2::text[], $3::bigint[]) AS i(arch, generation)
             ), expired AS (
                 DELETE FROM published_withdrawals AS w
                 WHERE w.repository_id = $1 AND NOT EXISTS (
                     SELECT FROM inputs AS i WHERE i.arch = w.arch AND i.generation <= w.full_generation
                 )
                 RETURNING 1
             ), marked AS (
                 UPDATE published_withdrawals AS w SET applied = true
                 FROM unnest($4::text[], $5::text[], $6::bigint[]) AS a(arch, package_name, seq)
                 JOIN inputs AS i ON i.arch = a.arch
                 WHERE w.repository_id = $1 AND NOT w.applied AND w.arch = a.arch
                   AND w.package_name IS NOT DISTINCT FROM a.package_name AND w.seq = a.seq
                   AND i.generation <= w.full_generation
                 RETURNING 1
             )
             SELECT (SELECT count(*) FROM expired) + (SELECT count(*) FROM marked) AS "changed!""#,
            repository_id,
            &input_arches as _,
            &generations,
            &arches as _,
            &packages as _,
            &sequences,
        )
        .fetch_one(&mut **tx)
        .await?;
        Ok(changed as u64)
    }
}
