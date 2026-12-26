//! Leased planner work; only this controller commits task receipts.

use std::{
    collections::{BTreeMap, BTreeSet},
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
    cache::{CacheClass, CacheKey, CacheMetadata},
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
    transfer::{AttemptHandle, AttemptKey, Tickets, Transfer, Uploads},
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
    match tasks::lock_lease(&mut tx, lease).await {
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
    let mut renew = time::interval(s.settings.renewal);
    renew.set_missed_tick_behavior(MissedTickBehavior::Delay);
    renew.tick().await;
    let work = async {
        let inputs = match inputs? {
            Ok(inputs) => inputs,
            Err(code) => return failed(s, claim.lease, code, None).await,
        };
        if let Some(previous) = turn.previous.take() {
            previous.await;
            // The task may have waited on this domain for an entire prior Job.
            let mut conn = s.pool.acquire().await?;
            if let Some(code) = context::authorization_failure(&mut conn, claim, &inputs).await? {
                drop(conn);
                return failed(s, claim.lease, code, None).await;
            }
        }
        execute(s, claim, &inputs, job, creating).await
    };
    tokio::pin!(work);
    loop {
        tokio::select! {
            biased;
            result = &mut work => return result,
            _ = renew.tick() => {
                let mut tx = s.pool.begin().await?;
                tasks::renew(&mut tx, claim.lease, s.settings.lease).await?;
                tx.commit().await?;
            }
        }
    }
}

async fn execute(
    s: &Services,
    claim: &LeasedTask,
    inputs: &ContextInputs,
    job: &mut Option<ManagedJob>,
    creating: &mut Option<JobIdentity>,
) -> Result<()> {
    let lease = claim.lease;
    let identity = JobIdentity {
        task_id: lease.task_id,
        attempt: lease.attempt,
        lease_id: lease.lease_id,
        domain_id: inputs.domain_id,
    };
    let prepared = context::prepare(s, claim, inputs).await?;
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
        prepared.previous.as_ref().map(|p| p.sigdata.clone()),
        prepared.previous.as_ref().map(|p| p.request.clone()),
        duration,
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
        Terminal::Retry => Ok(()),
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
            failed(s, lease, code, message.as_deref()).await
        }
        Terminal::Success => {
            let Some(uploads) = attempt.results() else {
                // A restart can lose uploads acknowledged to a finished Pod. Do
                // not invent a successful receipt; let the queue retry the lease.
                return Ok(());
            };
            attempt.revoke();
            complete(
                s,
                claim,
                inputs,
                prepared.previous.map(|p| p.context_id),
                uploads,
            )
            .await
        }
    }
}

async fn store(s: &Services, key: &CacheKey, sha256: Sha256, bytes: &[u8]) -> Result<()> {
    let file = tempfile::NamedTempFile::new()?;
    tokio::fs::write(file.path(), bytes).await?;
    let metadata = CacheMetadata {
        sha256,
        size: bytes.len() as u64,
    };
    s.cache
        .create(key, &metadata, &s.cache_credential, file.path())
        .await?;
    Ok(())
}

async fn complete(
    s: &Services,
    claim: &LeasedTask,
    inputs: &ContextInputs,
    previous_id: Option<i64>,
    uploads: Uploads,
) -> Result<()> {
    let targets = inputs.targets.clone();
    let limit = s.settings.plan_bytes;
    let output =
        match tokio::task::spawn_blocking(move || output::validate(uploads, &targets, limit))
            .await?
        {
            Ok(output) => output,
            Err(OutputError::TooLarge) => {
                return failed(s, claim.lease, "output_too_large", None).await;
            }
            Err(_) => return failed(s, claim.lease, "invalid_output", None).await,
        };
    let digest: Sha256 = output.plan_sha256.parse()?;
    let sigdata_sha256: Sha256 = hex::encode(Hasher::digest(&output.sigdata)).parse()?;
    let key = CacheKey::new(
        inputs.domain_id,
        CacheClass::Plan,
        &format!("{digest}.json.zst"),
    )?;
    store(s, &key, digest.clone(), &output.plan).await?;
    let key = CacheKey::new(
        inputs.domain_id,
        CacheClass::Attribution,
        &format!("{digest}/sigdata.tar.zst"),
    )?;
    store(s, &key, sigdata_sha256.clone(), &output.sigdata).await?;
    let mut stats = json!({
        "target_overrides": output.target_overrides, "context_id": claim.context_id, "sigdata_sha256": sigdata_sha256,
    });
    if let Some(previous_id) = previous_id {
        stats["previous_context_id"] = json!(previous_id);
    }
    commit(
        &s.pool,
        claim.lease,
        Completion::Planned {
            blob_sha256: &digest,
            stats: &stats,
        },
    )
    .await
}

async fn commit(pool: &PgPool, lease: TaskLease, completion: Completion<'_>) -> Result<()> {
    let mut tx = pool.begin().await?;
    tasks::complete(&mut tx, lease, completion).await?;
    tx.commit().await?;
    Ok(())
}

async fn failed(
    s: &Services,
    lease: TaskLease,
    code: &'static str,
    message: Option<&str>,
) -> Result<()> {
    let failure = json!({"code": code, "message": message.unwrap_or(code)});
    commit(&s.pool, lease, Completion::Failed(&failure)).await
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
        if let Some(terminal) = classify(&live.object, pod.as_ref()) {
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

fn classify(job: &Value, pod: Option<&Value>) -> Option<Terminal> {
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
                text.contains("emptyDir") || text.contains("ephemeral-storage")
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
        let failed = |reason| json!({"status":{"conditions":[{"type":"Failed","status":"True","reason": reason}]}});
        assert_eq!(
            classify(&failed("DeadlineExceeded"), None),
            Some(Terminal::Failed {
                code: "timeout",
                pod: None
            })
        );
        assert_eq!(
            classify(&failed("BackoffLimitExceeded"), None),
            Some(Terminal::Retry)
        );
        for (name, status, expected) in [
            (
                "bitbake",
                json!({"terminated":{"reason":"OOMKilled","exitCode":137}}),
                Some("oom"),
            ),
            (
                "bitbake",
                json!({"terminated":{"exitCode":1}}),
                Some("plan_error"),
            ),
            (
                "send",
                json!({"terminated":{"exitCode":send::OUTPUT_TOO_LARGE}}),
                Some("output_too_large"),
            ),
            (
                "prepare",
                json!({"waiting":{"reason":"ImagePullBackOff"}}),
                None,
            ),
        ] {
            let pod = json!({"metadata":{"name":"test"},"status":{"initContainerStatuses":[{"name":name,"state":status}]}});
            assert_eq!(
                classify(&Value::Null, Some(&pod)),
                Some(expected.map_or(Terminal::Retry, |code| Terminal::Failed {
                    code,
                    pod: Some("test".into())
                }))
            );
        }
        let evicted = |message| json!({"status":{"reason":"Evicted","message":message}});
        assert_eq!(
            classify(
                &Value::Null,
                Some(&evicted("emptyDir volume limit exceeded"))
            ),
            Some(Terminal::Failed {
                code: "output_too_large",
                pod: None
            }),
        );
        assert_eq!(
            classify(&Value::Null, Some(&evicted("node was low on memory"))),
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
