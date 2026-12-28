use std::collections::HashSet;

use obsr_model::types::{Arch, EffectivePolicy, GrantRecord, MultibuildName, RetryState};
use sqlx::PgConnection;
use sqlx::types::Json;

use super::{BuildError, JobAttempt, PgBuildJobs, policies};

const MAX_RESOURCE_RETRIES: u8 = 3;

/// Current attempt and policy inputs for deciding whether a failed build can retry.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RetryContext {
    /// Grant used by the failed attempt.
    pub grant: GrantRecord,
    /// Budget consumed by previous attempts of this job.
    pub state: RetryState,
    /// Current resource policy for the build's destination.
    pub policy: EffectivePolicy,
    /// Build architecture.
    pub arch: Arch,
    /// Overall limit on attempts, including non-resource retries.
    pub max_attempts: i32,
    /// Worker assigned to the attempt.
    pub worker_id: String,
    /// Workers still excluded from this job at the time of the read.
    pub badhosts: HashSet<String>,
}

impl PgBuildJobs {
    /// Reads retry inputs for the matching active attempt without taking a row lock.
    ///
    /// An inactive or superseded attempt, or one without a matching grant, returns
    /// `None`. Committing the result must still fence the attempt and lease.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid attempt token or a failed read or decode.
    pub async fn retry_context(
        &self,
        conn: &mut PgConnection,
        job: JobAttempt,
    ) -> Result<Option<RetryContext>, BuildError> {
        let (id, attempt) = job.db()?;
        let row = sqlx::query!(
            r#"SELECT repository_id, arch, kind, package_name, max_attempts, worker_id AS "worker_id!",
                      resource_grant AS "grant!: Json<GrantRecord>", resource_retries,
                      weak_retry_used, race_retry_used,
                      ARRAY(
                          SELECT excluded.worker_id FROM jsonb_object_keys(badhosts) AS excluded(worker_id)
                          LEFT JOIN workers w ON w.worker_id = excluded.worker_id
                          WHERE badhost_deadline(badhosts, badhost_generations, excluded.worker_id,
                              coalesce(w.badhost_generation, 0)) > statement_timestamp()
                      ) AS "badhosts!"
               FROM build_jobs
               WHERE id = $1 AND attempt = $2 AND kind IN ('package', 'yocto_build')
                   AND state IN ('dispatched', 'building')
                   AND resource_grant -> 'attempt' = to_jsonb(attempt)"#,
            id,
            attempt,
        )
        .fetch_optional(&mut *conn)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let package_name: Option<MultibuildName> = if row.kind == "package" {
            Some(row.package_name.try_into()?)
        } else {
            None
        };
        let mut policy = policies::load_effective_scopes(
            conn,
            std::iter::once((row.repository_id, package_name.as_ref())),
        )
        .await?;
        let policy = policy.pop().ok_or(BuildError::InvalidInput)?;
        Ok(Some(RetryContext {
            grant: row.grant.0,
            state: RetryState {
                resource_retries: u8::try_from(row.resource_retries)
                    .map_err(|_| BuildError::InvalidInput)?,
                weak_used: row.weak_retry_used,
                race_used: row.race_retry_used,
            },
            policy,
            arch: row.arch.try_into()?,
            max_attempts: row.max_attempts,
            worker_id: row.worker_id,
            badhosts: row.badhosts.into_iter().collect(),
        }))
    }
}

/// A retry spends exactly one resource or race allowance without restoring any budget.
pub(super) fn advances_retry(current: RetryState, next: RetryState) -> bool {
    let resource = current.resource_retries < MAX_RESOURCE_RETRIES
        && next.resource_retries == current.resource_retries + 1
        && current.race_used == next.race_used
        && (!current.weak_used || next.weak_used);
    let race = next.resource_retries == current.resource_retries
        && next.weak_used == current.weak_used
        && !current.race_used
        && next.race_used;
    resource || race
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_retry_cannot_skip_counts_clear_weak_use_or_spend_race_budget() {
        let current = RetryState {
            resource_retries: 2,
            weak_used: true,
            race_used: false,
        };
        let next = RetryState {
            resource_retries: 3,
            ..current
        };
        assert!(advances_retry(current, next));
        assert!(!advances_retry(current, current));
        assert!(!advances_retry(
            current,
            RetryState {
                weak_used: false,
                ..next
            }
        ));
        assert!(!advances_retry(
            current,
            RetryState {
                race_used: true,
                ..next
            }
        ));
        let over_budget = RetryState {
            resource_retries: 4,
            ..next
        };
        assert!(!advances_retry(current, over_budget));
        assert!(!advances_retry(next, over_budget));
    }

    #[test]
    fn race_retry_is_independent_of_the_resource_budget_and_usable_only_once() {
        let current = RetryState {
            resource_retries: 3,
            ..RetryState::default()
        };
        let next = RetryState {
            race_used: true,
            ..current
        };
        assert!(advances_retry(current, next));
        assert!(!advances_retry(next, next));
        assert!(!advances_retry(next, current));
        assert!(!advances_retry(
            current,
            RetryState {
                weak_used: true,
                ..next
            }
        ));
    }
}
