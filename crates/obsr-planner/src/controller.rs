//! Leased planner work; only this controller commits task receipts.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write as _,
    path::Path,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context as _, Result};
use futures_util::{
    FutureExt as _,
    future::{BoxFuture, Shared},
};
use obsr_db::yocto::{
    domains,
    tasks::{self, Completion, LeasedTask, TaskError, TaskKind, TaskLease},
};
use obsr_model::types::Sha256;
use obsr_storage_client::{
    ServiceToken, StorageClient,
    cache::{AttributionKind, CacheClass, CacheKey, CacheMetadata},
    worker::PlannerCacheClient,
};
use obsr_yocto::context::ContextInputs;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256 as Hasher};
use sqlx::PgPool;
use tokio::{
    sync::oneshot,
    task::JoinSet,
    time::{self, MissedTickBehavior},
};
use tokio_util::sync::CancellationToken;

use crate::{
    config::Settings,
    context,
    job::{JobClient, JobIdentity, ManagedJob},
    output::{self, OutputError},
    pvc,
    sandbox::send,
    transfer::{AttemptHandle, AttemptKey, Tickets, Transfer, Uploads, Upstream},
};

pub(crate) struct Services {
    pub pool: PgPool,
    pub source: StorageClient,
    pub cache: PlannerCacheClient,
    pub internal_credential: ServiceToken,
    pub cache_credential: ServiceToken,
    pub jobs: JobClient,
    pub settings: Settings,
    pub transfer: Arc<Transfer>,
}

#[derive(Default)]
struct DomainQueue(BTreeMap<i64, Shared<BoxFuture<'static, ()>>>);

#[derive(Default)]
struct Turn {
    previous: Option<Shared<BoxFuture<'static, ()>>>,
    _release: Option<oneshot::Sender<()>>,
}

impl DomainQueue {
    fn enqueue(&mut self, domain: i64) -> Turn {
        self.0.retain(|_, pending| pending.peek().is_none());
        let (release, pending) = oneshot::channel();
        let previous = self.0.remove(&domain);
        let predecessor = previous.clone();
        let complete = async move {
            if let Some(predecessor) = predecessor {
                predecessor.await;
            }
            let _ = pending.await;
        }
        .boxed()
        .shared();
        self.0.insert(domain, complete.clone());
        // Resolve the tail after its predecessor and this turn have both
        // ended, even if this task loses its lease before reaching the head.
        tokio::spawn(complete);
        Turn {
            previous,
            _release: Some(release),
        }
    }
}

pub(crate) async fn run(s: Arc<Services>, shutdown: CancellationToken) -> Result<()> {
    let mut work = JoinSet::new();
    let mut queue = DomainQueue::default();
    let mut claimed = BTreeSet::<(i64, i64)>::new();
    for job in s.jobs.list().await? {
        let lease = lease_for(&job);
        if let Some(claim) = live(&s.pool, lease).await? {
            if !claimed.insert((lease.task_id, lease.lease_id)) {
                anyhow::bail!("multiple managed Jobs identify the same live planner claim");
            }
            spawn(&mut work, s.clone(), &mut queue, claim, Some(job)).await;
        } else {
            s.jobs.delete(&job).await?;
        }
    }
    let mut poll = time::interval(Duration::from_secs(1));
    let mut sweep = time::interval(Duration::from_secs(30));
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    sweep.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            Some(result) = work.join_next(), if !work.is_empty() => {
                match result {
                    Ok(lease) => { claimed.remove(&(lease.task_id, lease.lease_id)); }
                    Err(error) => return Err(error).context("planner task supervisor failed"),
                }
            }
            _ = poll.tick(), if work.len() < s.settings.slots => {
                let mut tx = s.pool.begin().await?;
                let claims = tasks::claim(&mut tx, TaskKind::Plan, 1, s.settings.lease).await?;
                tx.commit().await?;
                if let Some(claim) = claims.into_iter().next() {
                    claimed.insert((claim.lease.task_id, claim.lease.lease_id));
                    spawn(&mut work, s.clone(), &mut queue, claim, None).await;
                }
            }
            _ = sweep.tick() => {
                if let Err(error) = collect(&s, &claimed).await {
                    tracing::warn!(%error, "planner garbage collection failed");
                }
            }
        }
    }
}

fn lease_for(job: &ManagedJob) -> TaskLease {
    TaskLease {
        task_id: job.identity.task_id,
        attempt: job.identity.attempt,
        lease_id: job.identity.lease_id,
    }
}

async fn live(pool: &PgPool, lease: TaskLease) -> Result<Option<LeasedTask>> {
    let mut tx = pool.begin().await?;
    let locked = tasks::lock_lease(&mut tx, lease).await;
    // Release any row lock before returning; dropping the transaction defers rollback.
    tx.rollback().await?;
    match locked {
        Ok(claim) if claim.kind == TaskKind::Plan => Ok(Some(claim)),
        Ok(_) | Err(TaskError::LeaseLost) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

async fn collect(s: &Services, claimed: &BTreeSet<(i64, i64)>) -> Result<()> {
    let mut tx = s.pool.begin().await?;
    tasks::reap_expired(&mut tx, 128).await?;
    tx.commit().await?;
    let mut busy = BTreeSet::new();
    for job in s.jobs.list().await? {
        let lease = lease_for(&job);
        if claimed.contains(&(lease.task_id, lease.lease_id))
            || live(&s.pool, lease).await?.is_some()
        {
            busy.insert(job.identity.domain_id);
        } else {
            s.jobs.delete(&job).await?;
        }
    }
    let mut conn = s.pool.acquire().await?;
    let existing: BTreeSet<_> = domains::list(&mut conn)
        .await?
        .into_iter()
        .map(|d| d.domain.id)
        .collect();
    drop(conn);
    for claim in pvc::list(&s.jobs).await? {
        if !busy.contains(&claim.domain_id) && !existing.contains(&claim.domain_id) {
            pvc::delete(&s.jobs, &claim).await?;
        }
    }
    Ok(())
}

async fn spawn(
    tasks: &mut JoinSet<TaskLease>,
    s: Arc<Services>,
    queue: &mut DomainQueue,
    claim: LeasedTask,
    job: Option<ManagedJob>,
) {
    let context = context::load(&s.pool, &claim, &s.settings).await;
    let goal = context
        .as_ref()
        .ok()
        .and_then(|result| result.as_ref().ok());
    let turn = goal.map_or_else(Turn::default, |input| queue.enqueue(input.domain_id));
    tasks.spawn(async move {
        let lease = claim.lease;
        let mut job = job;
        let mut turn = turn;
        let mut creating = None;
        let result = supervise(&s, &claim, context, &mut turn, &mut job, &mut creating).await;
        if job.is_none() && let Some(identity) = creating {
            match s.jobs.get(&identity.name()).await {
                Ok(Some(created)) if created.identity == identity => job = Some(created),
                Ok(_) => {}
                Err(error) => tracing::warn!(task = lease.task_id, %error, "planner Job reconciliation deferred to sweep"),
            }
        }
        if let Some(job) = &job
            && let Err(error) = s.jobs.delete(job).await
        {
            tracing::warn!(task = lease.task_id, %error, "planner Job cleanup deferred to sweep");
        }
        if let Err(error) = result {
            tracing::warn!(task = lease.task_id, attempt = lease.attempt, %error, "planner attempt abandoned");
        }
        lease
    });
}

async fn supervise(
    s: &Services,
    claim: &LeasedTask,
    inputs: Result<Result<ContextInputs, &'static str>>,
    turn: &mut Turn,
    job: &mut Option<ManagedJob>,
    creating: &mut Option<JobIdentity>,
) -> Result<()> {
    // Do not restore tickets for a Job whose lease is about to expire.
    if job.is_some() {
        renew(&s.pool, claim.lease, s.settings.lease).await?;
    }
    let work = async {
        let inputs = match inputs? {
            Ok(inputs) => inputs,
            Err(code) => return Ok(Some(Outcome::failed(code, None))),
        };
        if let Some(previous) = turn.previous.take() {
            previous.await;
            // The task may have waited on this domain for an entire prior Job.
            let mut conn = s.pool.acquire().await?;
            if let Some(code) = context::authorization_failure(&mut conn, claim, &inputs).await? {
                return Ok(Some(Outcome::failed(code, None)));
            }
        }
        execute(s, claim, &inputs, job, creating).await
    };
    finish_with_renewal(
        &s.pool,
        claim.lease,
        s.settings.lease,
        s.settings.renewal,
        work,
    )
    .await
}

async fn renew(pool: &PgPool, lease: TaskLease, duration: Duration) -> Result<()> {
    let mut tx = pool.begin().await?;
    tasks::renew(&mut tx, lease, duration).await?;
    tx.commit().await?;
    Ok(())
}

async fn finish_with_renewal(
    pool: &PgPool,
    lease: TaskLease,
    duration: Duration,
    interval: Duration,
    work: impl Future<Output = Result<Option<Outcome>>>,
) -> Result<()> {
    let renewal = async {
        let mut ticks = time::interval_at(time::Instant::now() + interval, interval);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            if let Err(error) = renew(pool, lease, duration).await {
                return error;
            }
        }
    };
    // Drop the renewal future before opening the terminal write transaction.
    // In particular, no local renewal can wait for a row held by our own commit.
    let outcome = tokio::select! {
        biased;
        error = renewal => return Err(error),
        result = work => result?,
    };
    if let Some(outcome) = outcome {
        let completion = match &outcome {
            Outcome::Planned { digest, stats } => Completion::Planned {
                blob_sha256: digest,
                stats,
            },
            Outcome::Failed(failure) => Completion::Failed(failure),
        };
        commit(pool, lease, completion).await?;
    }
    Ok(())
}

async fn execute(
    s: &Services,
    claim: &LeasedTask,
    inputs: &ContextInputs,
    job: &mut Option<ManagedJob>,
    creating: &mut Option<JobIdentity>,
) -> Result<Option<Outcome>> {
    let lease = claim.lease;
    let identity = JobIdentity {
        task_id: lease.task_id,
        attempt: lease.attempt,
        lease_id: lease.lease_id,
        domain_id: inputs.domain_id,
    };
    let prepared = context::prepare(s, claim, inputs).await?;
    let recovered = job.is_some();
    let tickets = match job {
        Some(job) => {
            anyhow::ensure!(
                job.identity == identity,
                "recovered Job identity differs from live lease"
            );
            s.jobs
                .adopt(job, &prepared.mounts, &prepared.config_map)
                .await?
        }
        None => Tickets::generate()?,
    };
    let key = AttemptKey {
        task_id: lease.task_id,
        attempt: lease.attempt,
        lease_id: lease.lease_id,
        domain_id: inputs.domain_id,
    };
    let duration = Duration::from_secs(u64::from(s.jobs.config().deadline_seconds));
    let attempt = s.transfer.register(
        key,
        &tickets,
        inputs,
        prepared
            .previous
            .as_ref()
            .map(|p| (p.sigdata.clone(), p.request.clone())),
        duration,
        recovered,
    )?;
    let managed = match job {
        Some(job) => {
            if s.jobs.pod(job).await?.as_ref().is_some_and(prepared_init) {
                attempt.revoke_prepare();
            }
            job
        }
        none => {
            pvc::ensure(&s.jobs, inputs.domain_id).await?;
            *creating = Some(identity);
            none.insert(
                s.jobs
                    .create(&identity, &prepared.mounts, &prepared.config_map, &tickets)
                    .await?,
            )
        }
    };
    match wait_for_job(s, managed, &attempt).await? {
        Terminal::Retry => Ok(None),
        Terminal::Failed { code, pod } => {
            let message = if let Some(pod) = pod.as_deref().filter(|_| code == "plan_error") {
                match s.jobs.runner_log(pod).await {
                    Ok(logs) => runner_message(&logs),
                    Err(error) => {
                        tracing::warn!(%error, "could not read planner runner failure message");
                        None
                    }
                }
            } else {
                None
            };
            Ok(Some(Outcome::failed(code, message.as_deref())))
        }
        Terminal::Success => {
            let Some(uploads) = attempt.results() else {
                // A restart can lose uploads acknowledged to a finished Pod. Do
                // not invent a successful receipt; let the queue retry the lease.
                return Ok(None);
            };
            attempt.revoke();
            let outcome = publish(
                s,
                claim,
                inputs,
                prepared.previous.map(|p| p.context_id),
                uploads,
            )
            .await?;
            Ok(Some(outcome))
        }
    }
}

fn stage(bytes: Vec<u8>, sha256: Sha256) -> Result<(tempfile::NamedTempFile, CacheMetadata)> {
    let mut file = tempfile::NamedTempFile::new()?;
    file.write_all(&bytes)?;
    Ok((
        file,
        CacheMetadata {
            sha256,
            size: bytes.len() as u64,
        },
    ))
}

async fn store(s: &Services, key: &CacheKey, metadata: &CacheMetadata, path: &Path) -> Result<()> {
    s.cache
        .create(key, metadata, &s.cache_credential, path)
        .await?;
    Ok(())
}

async fn publish(
    s: &Services,
    claim: &LeasedTask,
    inputs: &ContextInputs,
    previous_id: Option<i64>,
    uploads: Uploads,
) -> Result<Outcome> {
    if uploads.diff.is_some() && previous_id.is_none() {
        return Ok(Outcome::failed("invalid_output", None));
    }
    let targets = inputs.targets.clone();
    let limit = s.settings.plan_bytes;
    let diff_limits = s.jobs.config().diff_limits;
    let (plan, sigdata, diff, target_overrides) = match tokio::task::spawn_blocking(move || {
        let output::ValidatedOutput {
            plan_sha256,
            plan,
            sigdata,
            diff,
            target_overrides,
        } = output::validate(uploads, &targets, limit, diff_limits)?;
        let stage_attribution = |bytes: Vec<u8>| {
            let sha256 = hex::encode(Hasher::digest(&bytes)).parse()?;
            stage(bytes, sha256)
        };
        Ok::<_, anyhow::Error>((
            stage(plan, plan_sha256.parse()?)?,
            stage_attribution(sigdata)?,
            diff.map(stage_attribution).transpose()?,
            target_overrides,
        ))
    })
    .await?
    {
        Ok(output) => output,
        Err(error) => match error.downcast::<OutputError>() {
            Ok(OutputError::TooLarge) => return Ok(Outcome::failed("output_too_large", None)),
            Ok(OutputError::Invalid(_)) => return Ok(Outcome::failed("invalid_output", None)),
            Err(error) => return Err(error),
        },
    };
    let (plan_file, plan_meta) = plan;
    let digest = &plan_meta.sha256;
    let key = CacheKey::new(
        inputs.domain_id,
        CacheClass::Plan,
        &format!("{digest}.json.zst"),
    )?;
    store(s, &key, &plan_meta, plan_file.path()).await?;
    drop(plan_file);
    let (sigdata_file, sigdata_meta) = sigdata;
    let key = CacheKey::attribution(
        inputs.domain_id,
        digest,
        AttributionKind::Sigdata,
        &sigdata_meta.sha256,
    )?;
    store(s, &key, &sigdata_meta, sigdata_file.path()).await?;
    drop(sigdata_file);
    let diff_sha256 = if let Some((file, metadata)) = diff {
        let key = CacheKey::attribution(
            inputs.domain_id,
            digest,
            AttributionKind::Diff,
            &metadata.sha256,
        )?;
        store(s, &key, &metadata, file.path()).await?;
        Some(metadata.sha256)
    } else {
        None
    };
    let stats = plan_stats(
        claim.context_id,
        previous_id,
        target_overrides,
        &sigdata_meta.sha256,
        diff_sha256.as_ref(),
    );
    Ok(Outcome::Planned {
        digest: plan_meta.sha256,
        stats,
    })
}

fn plan_stats(
    context_id: i64,
    previous_id: Option<i64>,
    target_overrides: BTreeMap<String, String>,
    sigdata: &Sha256,
    diff: Option<&Sha256>,
) -> Value {
    let mut stats = json!({
        "target_overrides": target_overrides,
        "context_id": context_id,
        "attribution": {"sigdata_sha256": sigdata},
    });
    if let Some(previous_id) = previous_id {
        stats["previous_context_id"] = json!(previous_id);
    }
    if let Some(diff) = diff {
        stats["attribution"]["diff_sha256"] = json!(diff);
    }
    stats
}

async fn commit(pool: &PgPool, lease: TaskLease, completion: Completion<'_>) -> Result<()> {
    let mut tx = pool.begin().await?;
    tasks::complete(&mut tx, lease, completion).await?;
    tx.commit().await?;
    Ok(())
}

enum Outcome {
    Planned { digest: Sha256, stats: Value },
    Failed(Value),
}

impl Outcome {
    fn failed(code: &'static str, message: Option<&str>) -> Self {
        Self::Failed(json!({"code": code, "message": message.unwrap_or(code)}))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Terminal {
    Success,
    Failed {
        code: &'static str,
        pod: Option<String>,
    },
    Retry,
}

async fn wait_for_job(s: &Services, job: &ManagedJob, attempt: &AttemptHandle) -> Result<Terminal> {
    let mut poll = time::interval(Duration::from_secs(1));
    poll.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        poll.tick().await;
        if attempt.output_too_large() {
            return Ok(Terminal::Failed {
                code: "output_too_large",
                pod: None,
            });
        }
        let Some(live) = s.jobs.get(&job.name).await? else {
            return Ok(Terminal::Retry);
        };
        anyhow::ensure!(live.uid == job.uid, "planner Job UID changed while running");
        let pod = s.jobs.pod(&live).await?;
        if let Some(terminal) = classify(&live.object, pod.as_ref(), attempt.upstream()) {
            return Ok(terminal);
        }
    }
}

fn prepared_init(pod: &Value) -> bool {
    pod["status"]["initContainerStatuses"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|container| {
            container["name"] == "prepare"
                && container["state"]["terminated"]["exitCode"].as_i64() == Some(0)
        })
}

fn classify(job: &Value, pod: Option<&Value>, upstream: Upstream) -> Option<Terminal> {
    let mut job_failed = false;
    let failure = |code, pod: Option<&Value>| Terminal::Failed {
        code,
        pod: pod
            .and_then(|p| p["metadata"]["name"].as_str())
            .map(str::to_owned),
    };
    for condition in job["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["status"] == "True")
    {
        match condition["type"].as_str() {
            Some("Complete") => return Some(Terminal::Success),
            Some("Failed" | "FailureTarget") if condition["reason"] == "DeadlineExceeded" => {
                return Some(failure("timeout", pod));
            }
            Some("Failed") => job_failed = true,
            _ => {}
        }
    }
    if let Some(pod) = pod {
        let status = &pod["status"];
        if status["reason"] == "Evicted" {
            let storage = status["message"].as_str().is_some_and(|text| {
                (text.starts_with("Usage of EmptyDir volume ")
                    && text.contains(" exceeds the limit "))
                    || (text.starts_with("Container ")
                        && text.contains(" exceeded its local ephemeral storage limit "))
                    || text.starts_with(
                        "Pod ephemeral local storage usage exceeds the total limit of containers ",
                    )
            });
            return Some(if storage {
                failure("output_too_large", Some(pod))
            } else {
                Terminal::Retry
            });
        }
        for container in ["initContainerStatuses", "containerStatuses"]
            .into_iter()
            .flat_map(|key| status[key].as_array().into_iter().flatten())
        {
            let state = &container["state"];
            if state["terminated"]["reason"] == "OOMKilled" {
                return Some(failure("oom", Some(pod)));
            }
            match (
                container["name"].as_str(),
                state["terminated"]["exitCode"].as_i64(),
            ) {
                // An adopted attempt has no record of failures relayed before restart.
                (Some("bitbake"), Some(1)) if upstream != Upstream::Clean => {
                    return Some(Terminal::Retry);
                }
                (Some("bitbake"), Some(1)) => return Some(failure("plan_error", Some(pod))),
                (Some("send"), Some(code)) if code == i64::from(send::OUTPUT_TOO_LARGE) => {
                    return Some(failure("output_too_large", Some(pod)));
                }
                (Some("send"), Some(code)) if code == i64::from(send::INVALID_OUTPUT) => {
                    return Some(failure("invalid_output", Some(pod)));
                }
                _ => {}
            }
            if matches!(
                state["waiting"]["reason"].as_str(),
                Some("ErrImagePull" | "ImagePullBackOff" | "InvalidImageName")
            ) {
                return Some(Terminal::Retry);
            }
        }
        if status["phase"] == "Failed" {
            return Some(Terminal::Retry);
        }
    }
    job_failed.then_some(Terminal::Retry)
}

fn runner_message(logs: &str) -> Option<String> {
    logs.lines()
        .rev()
        .find_map(|line| line.strip_prefix("yocto-runner: "))
        .map(|line| {
            let mut message = String::new();
            for ch in line.chars().filter(|c| !c.is_control()) {
                if message.len() + ch.len_utf8() > 1024 {
                    break;
                }
                message.push(ch);
            }
            message
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_waiter_does_not_release_a_busy_domain() {
        let mut domains = DomainQueue::default();
        let head = domains.enqueue(1);
        let cancelled = domains.enqueue(1);
        let mut tail = domains.enqueue(1);
        let independent = domains.enqueue(2);
        assert!(independent.previous.is_none());
        drop(cancelled);
        let mut wait = tail.previous.take().expect("previous same-domain attempt");
        assert!(futures_util::poll!(&mut wait).is_pending());
        drop(head);
        time::timeout(Duration::from_secs(1), wait)
            .await
            .expect("tail proceeds once predecessor releases domain");
    }

    #[test]
    fn classifies_job_deadline_and_transient_failures() {
        for (condition, reason, expected) in [
            ("Complete", "", Terminal::Success),
            (
                "Failed",
                "DeadlineExceeded",
                Terminal::Failed {
                    code: "timeout",
                    pod: None,
                },
            ),
            (
                "FailureTarget",
                "DeadlineExceeded",
                Terminal::Failed {
                    code: "timeout",
                    pod: None,
                },
            ),
            ("Failed", "BackoffLimitExceeded", Terminal::Retry),
        ] {
            let job = json!({"status":{"conditions":[{"type":condition,"status":"True","reason": reason}]}});
            assert_eq!(
                classify(&job, None, Upstream::Clean),
                Some(expected),
                "{condition}/{reason}"
            );
        }
        for (name, status, upstream, expected) in [
            (
                "bitbake",
                json!({"terminated":{"reason":"OOMKilled","exitCode":137}}),
                Upstream::Clean,
                Some("oom"),
            ),
            (
                "bitbake",
                json!({"terminated":{"exitCode":1}}),
                Upstream::Clean,
                Some("plan_error"),
            ),
            (
                "bitbake",
                json!({"terminated":{"exitCode":1}}),
                Upstream::Failed,
                None,
            ),
            (
                "bitbake",
                json!({"terminated":{"exitCode":1}}),
                Upstream::Unknown,
                None,
            ),
            (
                "send",
                json!({"terminated":{"exitCode":send::OUTPUT_TOO_LARGE}}),
                Upstream::Clean,
                Some("output_too_large"),
            ),
            (
                "send",
                json!({"terminated":{"exitCode":send::INVALID_OUTPUT}}),
                Upstream::Clean,
                Some("invalid_output"),
            ),
        ] {
            let pod = json!({"metadata":{"name":"test"},"status":{"initContainerStatuses":[{"name":name,"state":status}]}});
            assert_eq!(
                classify(&Value::Null, Some(&pod), upstream),
                Some(expected.map_or(Terminal::Retry, |code| Terminal::Failed {
                    code,
                    pod: Some("test".into())
                }))
            );
        }
        for reason in ["ErrImagePull", "ImagePullBackOff", "InvalidImageName"] {
            let pod = json!({"status":{"initContainerStatuses":[{"name":"prepare","state":{"waiting":{"reason":reason}}}]}});
            assert_eq!(
                classify(&Value::Null, Some(&pod), Upstream::Clean),
                Some(Terminal::Retry),
                "{reason}"
            );
        }
        let failed_pod = json!({"status":{"phase":"Failed"}});
        assert_eq!(
            classify(&Value::Null, Some(&failed_pod), Upstream::Clean),
            Some(Terminal::Retry)
        );
        let evicted = |message| json!({"status":{"reason":"Evicted","message":message}});
        for message in [
            "Usage of EmptyDir volume \"out\" exceeds the limit \"16Mi\". ",
            "Container bitbake exceeded its local ephemeral storage limit \"32Mi\". ",
            "Pod ephemeral local storage usage exceeds the total limit of containers 32Mi. ",
        ] {
            assert_eq!(
                classify(&Value::Null, Some(&evicted(message)), Upstream::Clean),
                Some(Terminal::Failed {
                    code: "output_too_large",
                    pod: None
                }),
            );
        }
        assert_eq!(
            classify(
                &Value::Null,
                Some(&evicted(
                    "The node was low on resource: ephemeral-storage. Threshold quantity: 1Gi, available: 10Mi."
                )),
                Upstream::Clean
            ),
            Some(Terminal::Retry)
        );
    }

    #[test]
    fn reports_only_a_sanitized_bounded_runner_failure() {
        let logs = format!(
            "yocto-runner: wrong\nnoise\n{}",
            "yocto-runner: a\u{0007}é".to_owned() + &"é".repeat(4096)
        );
        let message = runner_message(&logs).expect("runner reported a failure");
        assert_eq!(message.len(), 1023);
        assert!(message.starts_with("aé"));
        assert!(!message.chars().any(char::is_control));
    }
}

#[cfg(test)]
#[path = "lifecycle_tests.rs"]
mod lifecycle_tests;
