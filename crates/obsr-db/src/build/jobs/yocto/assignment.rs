use std::collections::BTreeMap;
use std::fmt;

use obsr_model::types::{MultibuildName, ProjectName};
use obsr_model::yocto::YoctoJobSpec;
use sqlx::types::Json;
use sqlx::{PgConnection, PgTransaction};

use super::super::{
    BuildError, JobAttempt, JobLease, PgBuildJobs, SchedulerEpoch, fence_updated, job_write,
};

/// Immutable worker inputs and the current source routes needed to dispatch a Yocto job.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct YoctoAssignmentView {
    /// Typed job payload stored at scheduling time.
    pub task_spec: YoctoJobSpec,
    /// Selected units and their recipe PNs, in unit order.
    pub units: Vec<(MultibuildName, String)>,
    /// External source-shard URLs for the BitBake and layer projects. Do not log.
    pub storage_urls: BTreeMap<ProjectName, String>,
}

impl fmt::Debug for YoctoAssignmentView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("YoctoAssignmentView")
            .field("task_spec", &self.task_spec)
            .field("units", &self.units)
            .field("storage_urls", &"<redacted>")
            .finish()
    }
}

impl PgBuildJobs {
    /// Reads the worker payload only for the exact, unexpired active lease.
    ///
    /// This unlocked view does not replace lease fencing on worker writes.
    /// To check a scheduled job before claiming it, use
    /// [`Self::yocto_assignment_preflight`] instead.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for missing execution data, domain, or
    /// source routing; returns errors also for invalid lease tokens and failed reads.
    pub async fn yocto_assignment(
        &self,
        conn: &mut PgConnection,
        lease: JobLease,
    ) -> Result<Option<YoctoAssignmentView>, BuildError> {
        let (id, attempt, lease_id) = lease.db()?;
        assignment(conn, id, attempt, Some(lease_id)).await
    }

    /// Checks execution data and source routing for an exact scheduled Yocto attempt.
    ///
    /// Legacy rows without execution data are invalid. The dispatcher can call
    /// [`Self::fail_unassignable`] with that scheduled attempt and a reason. This
    /// snapshot acquires no locks and authorizes no dispatch; after claiming, read
    /// [`Self::yocto_assignment`] with the newly issued lease.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for missing execution data, domain, or
    /// source routing; returns errors also for invalid attempt tokens and failed reads.
    pub async fn yocto_assignment_preflight(
        &self,
        conn: &mut PgConnection,
        job: JobAttempt,
    ) -> Result<Option<YoctoAssignmentView>, BuildError> {
        let (id, attempt) = job.db()?;
        assignment(conn, id, attempt, None).await
    }

    /// Marks an exact scheduled Yocto attempt as failed before it receives a lease.
    ///
    /// Use a current scheduler epoch for the job's architecture. This does not
    /// invalidate an active lease; running jobs use the normal lifecycle operations.
    ///
    /// # Errors
    ///
    /// Returns [`BuildError::InvalidInput`] for an empty reason or one over 1 KiB,
    /// or [`BuildError::Fenced`] if leadership or the scheduled attempt changed.
    pub async fn fail_unassignable(
        &self,
        tx: &mut PgTransaction<'_>,
        epoch: &SchedulerEpoch,
        job: JobAttempt,
        reason: &str,
    ) -> Result<(), BuildError> {
        if reason.is_empty() || reason.len() > 1024 {
            return Err(BuildError::InvalidInput);
        }
        let (id, attempt) = job.db()?;
        epoch.fence(tx).await?;
        let updated = sqlx::query!(
            "UPDATE build_jobs SET state = 'failed', failure_reason = $4,
                 finished_at = clock_timestamp(), updated_at = clock_timestamp()
             WHERE id = $1 AND attempt = $2 AND arch = $3
                 AND kind = 'yocto_build' AND state = 'scheduled'",
            id,
            attempt,
            epoch.arch.as_str(),
            reason,
        )
        .execute(&mut **tx)
        .await
        .map_err(job_write)?;
        fence_updated(updated.rows_affected())
    }
}

async fn assignment(
    conn: &mut PgConnection,
    id: i64,
    attempt: i32,
    lease_id: Option<i64>,
) -> Result<Option<YoctoAssignmentView>, BuildError> {
    let row = sqlx::query!(
        r#"SELECT j.task_spec AS "task_spec!: Json<YoctoJobSpec>",
                  (SELECT coalesce(jsonb_agg(jsonb_build_array(u.unit, p.pn) ORDER BY u.unit), '[]')
                   FROM yocto_job_units u JOIN yocto_plan_units p USING (plan_id, unit)
                   WHERE u.job_id = j.id) AS "units!: Json<Vec<(MultibuildName, String)>>",
                  (SELECT coalesce(jsonb_object_agg(p.name, s.external_url), '{}')
                   FROM (
                       SELECT j.task_spec #>> '{execution,bitbake,project}' AS project
                       UNION
                       SELECT layer ->> 'project'
                       FROM jsonb_array_elements(j.task_spec #> '{execution,layers}') AS layer
                   ) input
                   JOIN projects p ON p.name = input.project AND p.deleted_at IS NULL
                   JOIN storage_shards s ON s.id = p.src_shard_id
                  ) AS "storage_urls!: Json<BTreeMap<ProjectName, String>>",
                  EXISTS (SELECT 1 FROM yocto_domains d
                          WHERE to_jsonb(d.id) = j.task_spec #> '{execution,domain_chain,0}'
                  ) AS "domain_exists!"
           FROM build_jobs j
           WHERE j.id = $1 AND j.attempt = $2 AND j.kind = 'yocto_build'
             AND (($3::bigint IS NULL AND j.state = 'scheduled')
                  OR (j.lease_id = $3 AND j.state IN ('dispatched', 'building')
                      AND j.lease_expires_at > statement_timestamp()))"#,
        id,
        attempt,
        lease_id,
    )
    .fetch_optional(conn)
    .await?;
    row.map(|row| {
        let task_spec = row.task_spec.0;
        task_spec.validate().map_err(|_| BuildError::InvalidInput)?;
        let execution = task_spec
            .execution
            .as_ref()
            .ok_or(BuildError::InvalidInput)?;
        let storage_urls = row.storage_urls.0;
        if !row.domain_exists
            || !storage_urls.contains_key(&execution.bitbake.project)
            || execution
                .layers
                .iter()
                .any(|layer| !storage_urls.contains_key(&layer.project))
        {
            return Err(BuildError::InvalidInput);
        }
        Ok(YoctoAssignmentView {
            task_spec,
            units: row.units.0,
            storage_urls,
        })
    })
    .transpose()
}
