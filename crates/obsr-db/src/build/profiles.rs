//! Learned package sizing profiles and their transactional telemetry fold.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};

use obsr_model::types::{
    Arch, BuildOutcome, MultibuildName, ProfileSample, ResourceGrant, ResourceProfile,
};
use serde::{Deserialize, Serialize};
use sqlx::types::Json;
use sqlx::{Acquire, PgConnection, PgTransaction};
use time::OffsetDateTime;

use super::{BuildError, ReaperEpoch, Target};
use crate::advisory;

const PROFILE_LOCK: &str = "resource-profiles";
const SAMPLE_LIMIT: usize = 20;

#[derive(Serialize, Deserialize)]
struct StoredSample {
    // PostgreSQL timestamps have microsecond precision.
    finished_at_micros: i64,
    #[serde(flatten)]
    sample: ProfileSample,
}

#[derive(sqlx::FromRow)]
struct ProfileRow {
    ord: i64,
    model_version: i32,
    samples: Json<Vec<StoredSample>>,
    serial_ms: Option<f64>,
    parallel_ms: Option<f64>,
    mem_base: Option<f64>,
    mem_per_job: Option<f64>,
    disk_bound: Option<f64>,
    mem_floor: Option<i64>,
    race_cap: Option<i32>,
    confidence: Option<f64>,
}

impl TryFrom<ProfileRow> for ResourceProfile {
    type Error = BuildError;

    fn try_from(row: ProfileRow) -> Result<Self, Self::Error> {
        Ok(Self {
            model_version: row.model_version,
            samples: row
                .samples
                .0
                .into_iter()
                .map(|stored| stored.sample)
                .collect(),
            serial_ms: row.serial_ms,
            parallel_ms: row.parallel_ms,
            mem_base: row.mem_base,
            mem_per_job: row.mem_per_job,
            disk_bound: row.disk_bound,
            mem_floor: optional_int(row.mem_floor)?,
            race_cap: optional_int(row.race_cap)?,
            confidence: row.confidence,
        })
    }
}

fn optional_int<T, U: TryFrom<T>>(value: Option<T>) -> Result<Option<U>, BuildError> {
    value
        .map(U::try_from)
        .transpose()
        .map_err(|_| BuildError::InvalidInput)
}

/// Looks up exact repository/architecture/package profiles in input order.
///
/// This query does not lock rows. Unknown profiles are returned as `None`.
///
/// # Errors
///
/// Returns an error if the lookup or profile decoding fails.
pub async fn load_batch(
    conn: &mut PgConnection,
    arch: &Arch,
    keys: &[(i64, &MultibuildName)],
) -> Result<Vec<Option<ResourceProfile>>, BuildError> {
    if keys.is_empty() {
        return Ok(Vec::new());
    }
    let repositories: Vec<_> = keys.iter().map(|&(repository, _)| repository).collect();
    let packages: Vec<_> = keys.iter().map(|&(_, package)| package.as_str()).collect();
    let rows = sqlx::query_as::<_, ProfileRow>(
        "SELECT k.ord, p.model_version, p.samples, p.serial_ms, p.parallel_ms, p.mem_base,
                p.mem_per_job, p.disk_bound, p.mem_floor, p.race_cap, p.confidence
         FROM unnest($1::bigint[], $2::text[]) WITH ORDINALITY k(repository_id, package_name, ord)
         JOIN package_resource_profiles p USING (repository_id, package_name)
         WHERE p.arch = $3 ORDER BY k.ord",
    )
    .bind(&repositories)
    .bind(&packages)
    .bind(arch.as_str())
    .fetch_all(conn)
    .await?;
    let mut rows = rows.into_iter().peekable();
    let count = i64::try_from(keys.len()).map_err(|_| BuildError::InvalidInput)?;
    (1..=count)
        .map(|ord| {
            rows.next_if(|row| row.ord == ord)
                .map(ResourceProfile::try_from)
                .transpose()
        })
        .collect()
}

/// Resets a profile and consumes its already recorded telemetry in the same transaction.
///
/// Telemetry history is retained, but a later fold will not relearn from it.
///
/// # Errors
///
/// Returns a database error if the target cannot be locked or reset.
pub async fn reset(
    tx: &mut PgTransaction<'_>,
    target: &Target,
    package: &MultibuildName,
) -> Result<(), BuildError> {
    // Both writers lock the FK parent before touching telemetry or profiles.
    let repository =
        sqlx::query_scalar::<_, i64>("SELECT id FROM repositories WHERE id = $1 FOR KEY SHARE")
            .bind(target.repository_id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some(repository) = repository else {
        return Ok(());
    };
    advisory::xact_lock(tx, PROFILE_LOCK, &repository.to_string()).await?;
    sqlx::query(
        "UPDATE build_resource_telemetry SET folded = true
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3 AND NOT folded",
    )
    .bind(repository)
    .bind(target.arch.as_str())
    .bind(package.as_str())
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "DELETE FROM package_resource_profiles WHERE repository_id = $1 AND arch = $2
             AND package_name = $3",
    )
    .bind(repository)
    .bind(target.arch.as_str())
    .bind(package.as_str())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(sqlx::FromRow)]
struct PendingRow {
    finished_at: OffsetDateTime,
    job_id: i64,
    attempt: i32,
    repository_id: i64,
    arch: String,
    package_name: String,
    recipe_type: Option<String>,
    execution_class: Option<String>,
    versrel: String,
    outcome: String,
    failure_class: Option<String>,
    resource_grant: Option<Json<ResourceGrant>>,
    main_wall_ms: Option<i64>,
    main_cpu_ms: Option<i64>,
    setup_ms: Option<i64>,
    post_ms: Option<i64>,
    working_set_peak: Option<i64>,
    memory_peak: Option<i64>,
    disk_peak: Option<i64>,
    oom_kills: Option<i64>,
    quality: Option<i16>,
}

impl PendingRow {
    fn into_sample(self) -> Result<Option<(ProfileKey, StoredSample)>, BuildError> {
        let (Some(recipe_type), Some(execution_class)) = (self.recipe_type, self.execution_class)
        else {
            return Ok(None);
        };
        let outcome = BuildOutcome::from(self.outcome);
        if matches!(outcome, BuildOutcome::BadHost | BuildOutcome::Other(_)) {
            return Ok(None);
        }
        let sample = ProfileSample {
            job_id: self.job_id,
            attempt: self.attempt,
            recipe_type,
            execution_class: execution_class
                .parse()
                .map_err(|_| BuildError::InvalidInput)?,
            versrel: Some(self.versrel),
            outcome,
            failure_class: self
                .failure_class
                .as_deref()
                .map(str::parse)
                .transpose()
                .map_err(|_| BuildError::InvalidInput)?,
            grant: self.resource_grant.map(|grant| grant.0),
            main_wall_ms: optional_int(self.main_wall_ms)?,
            main_cpu_ms: optional_int(self.main_cpu_ms)?,
            setup_ms: optional_int(self.setup_ms)?,
            post_ms: optional_int(self.post_ms)?,
            working_set_peak: optional_int(self.working_set_peak)?,
            memory_peak: optional_int(self.memory_peak)?,
            disk_peak: optional_int(self.disk_peak)?,
            oom_kills: optional_int(self.oom_kills)?,
            quality: self.quality,
        };
        Ok(Some((
            ProfileKey {
                repository_id: self.repository_id,
                arch: self.arch,
                package_name: self.package_name,
            },
            StoredSample {
                finished_at_micros: i64::try_from(
                    self.finished_at.unix_timestamp_nanos().div_euclid(1_000),
                )
                .map_err(|_| BuildError::InvalidInput)?,
                sample,
            },
        )))
    }
}

#[derive(PartialEq, Eq, PartialOrd, Ord, sqlx::FromRow)]
struct ProfileKey {
    repository_id: i64,
    arch: String,
    package_name: String,
}

/// Folds a bounded telemetry batch under a reaper fence.
///
/// The fitter receives the newest twenty distinct attempts in chronological
/// order. Its fitted parameters are persisted, while the database controls the
/// saved sample history. Attempts without usable provenance and bad-host
/// attempts are consumed without changing the profile.
///
/// # Errors
///
/// Returns [`BuildError::Fenced`] for stale leadership, or an error if the
/// telemetry or fitted profile cannot be stored. Failed folds save nothing.
pub async fn fold_pending(
    tx: &mut PgTransaction<'_>,
    fence: &ReaperEpoch,
    limit: u32,
    mut fit: impl FnMut(&[ProfileSample]) -> ResourceProfile + Send,
) -> Result<u64, BuildError> {
    let mut batch = tx.begin().await?;
    fence.fence(&mut batch).await?;
    let folded = fold_batch(&mut batch, limit, &mut fit).await?;
    batch.commit().await?;
    Ok(folded)
}

async fn fold_batch(
    tx: &mut PgTransaction<'_>,
    limit: u32,
    fit: &mut (impl FnMut(&[ProfileSample]) -> ResourceProfile + Send),
) -> Result<u64, BuildError> {
    let repositories = sqlx::query_scalar::<_, i64>(
        "WITH pending AS MATERIALIZED (
             SELECT repository_id FROM build_resource_telemetry WHERE NOT folded
             ORDER BY finished_at, job_id, attempt LIMIT $1
         )
         SELECT r.id FROM repositories r
         WHERE r.id IN (SELECT repository_id FROM pending)
         ORDER BY r.id FOR KEY SHARE OF r SKIP LOCKED",
    )
    .bind(i64::from(limit))
    .fetch_all(&mut **tx)
    .await?;
    let mut locked = Vec::with_capacity(repositories.len());
    for repository in repositories {
        // Reset may be holding the advisory lock even if there is no profile
        // row yet. Skip busy repositories until the next batch.
        if advisory::try_xact_lock(tx, PROFILE_LOCK, &repository.to_string()).await? {
            locked.push(repository);
        }
    }
    if locked.is_empty() {
        return Ok(0);
    }
    let pending = sqlx::query_as::<_, PendingRow>(
        "SELECT finished_at, job_id, attempt, repository_id, arch, package_name,
                recipe_type, execution_class, versrel, outcome, failure_class, resource_grant,
                main_wall_ms, main_cpu_ms, setup_ms, post_ms, working_set_peak,
                memory_peak, disk_peak, oom_kills, quality
         FROM build_resource_telemetry WHERE NOT folded AND repository_id = ANY($1::bigint[])
         ORDER BY finished_at, job_id, attempt LIMIT $2 FOR UPDATE SKIP LOCKED",
    )
    .bind(&locked)
    .bind(i64::from(limit))
    .fetch_all(&mut **tx)
    .await?;
    if pending.is_empty() {
        return Ok(0);
    }
    let mut times = Vec::with_capacity(pending.len());
    let mut jobs = Vec::with_capacity(pending.len());
    let mut attempts = Vec::with_capacity(pending.len());
    let mut groups = BTreeMap::<_, Vec<_>>::new();
    for row in pending {
        times.push(row.finished_at);
        jobs.push(row.job_id);
        attempts.push(row.attempt);
        if let Some((key, sample)) = row.into_sample()? {
            groups.entry(key).or_default().push(sample);
        }
    }
    for (key, recent) in groups {
        save_profile(tx, &key, recent, fit).await?;
    }
    let folded = sqlx::query(
        "UPDATE build_resource_telemetry t SET folded = true
         FROM unnest($1::timestamptz[], $2::bigint[], $3::integer[]) f(finished_at, job_id, attempt)
         WHERE (t.finished_at, t.job_id, t.attempt) = (f.finished_at, f.job_id, f.attempt)",
    )
    .bind(&times)
    .bind(&jobs)
    .bind(&attempts)
    .execute(&mut **tx)
    .await?;
    Ok(folded.rows_affected())
}

async fn save_profile(
    tx: &mut PgTransaction<'_>,
    key: &ProfileKey,
    mut recent: Vec<StoredSample>,
    fit: &mut (impl FnMut(&[ProfileSample]) -> ResourceProfile + Send),
) -> Result<(), BuildError> {
    let previous = sqlx::query_scalar::<_, Json<Vec<StoredSample>>>(
        "SELECT samples FROM package_resource_profiles
         WHERE repository_id = $1 AND arch = $2 AND package_name = $3",
    )
    .bind(key.repository_id)
    .bind(&key.arch)
    .bind(&key.package_name)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(previous) = previous {
        recent.extend(previous.0);
    }
    recent.sort_by_key(|stored| {
        Reverse((
            stored.finished_at_micros,
            stored.sample.job_id,
            stored.sample.attempt,
        ))
    });
    let mut seen = HashSet::with_capacity(SAMPLE_LIMIT);
    recent.retain(|stored| {
        seen.len() < SAMPLE_LIMIT && seen.insert((stored.sample.job_id, stored.sample.attempt))
    });
    recent.reverse();
    let mut finished = [0; SAMPLE_LIMIT];
    let samples: Vec<_> = recent
        .drain(..)
        .zip(&mut finished)
        .map(|(stored, timestamp)| {
            *timestamp = stored.finished_at_micros;
            stored.sample
        })
        .collect();
    let fitted = fit(&samples);
    recent.extend(
        finished
            .into_iter()
            .zip(samples)
            .map(|(finished_at_micros, sample)| StoredSample {
                finished_at_micros,
                sample,
            }),
    );
    sqlx::query(
        "INSERT INTO package_resource_profiles (repository_id, arch, package_name, model_version,
             samples, serial_ms, parallel_ms, mem_base, mem_per_job, disk_bound, mem_floor,
             race_cap, confidence)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT (repository_id, arch, package_name) DO UPDATE SET
             model_version = EXCLUDED.model_version, samples = EXCLUDED.samples,
             serial_ms = EXCLUDED.serial_ms, parallel_ms = EXCLUDED.parallel_ms,
             mem_base = EXCLUDED.mem_base, mem_per_job = EXCLUDED.mem_per_job,
             disk_bound = EXCLUDED.disk_bound, mem_floor = EXCLUDED.mem_floor,
             race_cap = EXCLUDED.race_cap, confidence = EXCLUDED.confidence,
             updated_at = statement_timestamp()",
    )
    .bind(key.repository_id)
    .bind(&key.arch)
    .bind(&key.package_name)
    .bind(fitted.model_version)
    .bind(Json(recent))
    .bind(fitted.serial_ms)
    .bind(fitted.parallel_ms)
    .bind(fitted.mem_base)
    .bind(fitted.mem_per_job)
    .bind(fitted.disk_bound)
    .bind(optional_int::<_, i64>(fitted.mem_floor)?)
    .bind(optional_int::<_, i32>(fitted.race_cap)?)
    .bind(fitted.confidence)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Refits a bounded batch of outdated profiles from their saved samples.
///
/// Candidates are ordered by model version, repository, architecture, and
/// package. Busy repositories are skipped without replacing their candidates
/// in the batch. The fitter receives samples in their saved chronological
/// order; only the fitted parameters and update timestamp are changed.
///
/// # Errors
///
/// Returns [`BuildError::Fenced`] for stale leadership or
/// [`BuildError::InvalidInput`] if the fit returns a different model version
/// or out-of-range parameters. A failed batch saves nothing.
pub async fn refit_outdated(
    tx: &mut PgTransaction<'_>,
    fence: &ReaperEpoch,
    model_version: i32,
    limit: u32,
    mut fit: impl FnMut(&[ProfileSample]) -> ResourceProfile + Send,
) -> Result<u64, BuildError> {
    let mut batch = tx.begin().await?;
    fence.fence(&mut batch).await?;
    // Take the FK parent locks first, in the same order as the telemetry fold.
    // Only select keys here: reading samples must wait for the advisory lock.
    let candidates = sqlx::query_as::<_, ProfileKey>(
        "WITH candidates AS MATERIALIZED (
             SELECT model_version, repository_id, arch, package_name
             FROM package_resource_profiles WHERE model_version < $1
             ORDER BY model_version, repository_id, arch, package_name LIMIT $2
         ), locked AS MATERIALIZED (
             SELECT r.id FROM repositories r
             WHERE r.id IN (SELECT repository_id FROM candidates)
             ORDER BY r.id FOR KEY SHARE OF r SKIP LOCKED
         )
         SELECT c.repository_id, c.arch, c.package_name
         FROM candidates c JOIN locked r ON r.id = c.repository_id
         ORDER BY c.model_version, c.repository_id, c.arch, c.package_name",
    )
    .bind(model_version)
    .bind(i64::from(limit))
    .fetch_all(&mut *batch)
    .await?;
    let repositories: BTreeSet<_> = candidates.iter().map(|key| key.repository_id).collect();
    let mut busy = HashSet::new();
    for repository in repositories {
        if !advisory::try_xact_lock(&mut batch, PROFILE_LOCK, &repository.to_string()).await? {
            busy.insert(repository);
        }
    }
    let mut refitted = 0;
    for key in candidates {
        if busy.contains(&key.repository_id) {
            continue;
        }
        let stored = sqlx::query_scalar::<_, Json<Vec<StoredSample>>>(
            "SELECT samples FROM package_resource_profiles
             WHERE repository_id = $1 AND arch = $2 AND package_name = $3 AND model_version < $4",
        )
        .bind(key.repository_id)
        .bind(&key.arch)
        .bind(&key.package_name)
        .bind(model_version)
        .fetch_optional(&mut *batch)
        .await?;
        let Some(Json(stored)) = stored else {
            continue;
        };
        let samples: Vec<_> = stored.into_iter().map(|stored| stored.sample).collect();
        let fitted = fit(&samples);
        if fitted.model_version != model_version {
            return Err(BuildError::InvalidInput);
        }
        refitted += sqlx::query(
            "UPDATE package_resource_profiles SET
                 model_version = $4, serial_ms = $5, parallel_ms = $6,
                 mem_base = $7, mem_per_job = $8, disk_bound = $9, mem_floor = $10,
                 race_cap = $11, confidence = $12, updated_at = statement_timestamp()
             WHERE repository_id = $1 AND arch = $2 AND package_name = $3 AND model_version < $4",
        )
        .bind(key.repository_id)
        .bind(&key.arch)
        .bind(&key.package_name)
        .bind(model_version)
        .bind(fitted.serial_ms)
        .bind(fitted.parallel_ms)
        .bind(fitted.mem_base)
        .bind(fitted.mem_per_job)
        .bind(fitted.disk_bound)
        .bind(optional_int::<_, i64>(fitted.mem_floor)?)
        .bind(optional_int::<_, i32>(fitted.race_cap)?)
        .bind(fitted.confidence)
        .execute(&mut *batch)
        .await?
        .rows_affected();
    }
    batch.commit().await?;
    Ok(refitted)
}
