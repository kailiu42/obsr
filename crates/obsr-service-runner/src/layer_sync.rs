//! Shared SCM queue consumer and per-attempt lease and sandbox lifecycles.

mod upload;
mod wire;

use std::{
    fs::OpenOptions, num::NonZeroU32, os::unix::fs::OpenOptionsExt, path::PathBuf, sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use obsr_config::sections::Duration as ConfigDuration;
use obsr_db::source::scm::queue::{PgScmQueue, RetryPolicy, ScmClaim, ScmFailure};
use obsr_model::{
    egress::EgressOrigin,
    scm::{CommitSha, ScmUrl},
};
use obsr_storage_client::v1::{
    layers::{MAX_LAYER_COMMIT_BYTES, MAX_LAYER_JSON_BYTES},
    scmsync::ScmsyncRejection,
    services::ServiceFailure,
};
use obsr_telemetry::Readiness;
use serde::Deserialize;
use tokio::{
    task::JoinSet,
    time::{self, Instant},
};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::{
    archive::ArchiveLimits,
    job::{JobError, Kube, SCM_OUTPUT_FILES, TransferTickets},
    proxy_control::{self, ControlClient, ControlError, Grant, SessionRequest},
    scmsync::{upload as bridge_upload, wire as bridge_wire},
    storage::{LayerSourceError, ScmMode, ScmSource, Storage},
    transfer::{StepTransfer, Transfers},
};

use self::{
    upload::Output,
    wire::{FetchLimits, FetchRequest},
};

const QUEUE_TIMEOUT: Duration = Duration::from_secs(5);
const LEASE_REFRESH: Duration = Duration::from_secs(8);
const POLL: Duration = Duration::from_secs(3);
const SWEEP_BATCH: u32 = 128;
const MAX_FILES: u32 = 100_000;
const MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = 128 * 1024 * 1024;
const RESULT_BYTES: u64 = 1024;
const REQUEST_BYTES: u64 = 128 * 1024;
const PROJECT_PAYLOAD_BYTES: u64 = 24 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LayerConfig {
    poll_interval: ConfigDuration,
    max_attempts: NonZeroU32,
    retry_delay: ConfigDuration,
    limits: FetchLimits,
    allowed_origins: Vec<Url>,
    control_url: Url,
    control_token: PathBuf,
    control_ca: PathBuf,
    concurrency: NonZeroU32,
    project_finish_timeout: ConfigDuration,
}

pub(crate) struct LayerSync {
    storage: Storage,
    sandbox: Kube,
    transfers: Transfers,
    scratch: PathBuf,
    proxy_url: String,
    control: ControlClient,
    queue: PgScmQueue,
    policy: RetryPolicy,
    poll_interval: Duration,
    limits: FetchLimits,
    allowed_origins: Vec<Url>,
    concurrency: usize,
    project_finish_timeout: Duration,
}

impl LayerSync {
    pub(crate) async fn new(
        config: LayerConfig,
        storage: Storage,
        sandbox: Kube,
        transfers: Transfers,
        scratch: PathBuf,
        proxy_url: Url,
    ) -> Result<Self> {
        ensure!(
            !config.poll_interval.as_std().is_zero()
                && (1..=MAX_FILES).contains(&config.limits.max_files)
                && (1..=MAX_TOTAL_BYTES).contains(&config.limits.max_total_bytes)
                && (1..=MAX_FILE_BYTES.min(config.limits.max_total_bytes))
                    .contains(&config.limits.max_file_bytes)
                && config.concurrency.get() <= 16
                && !config.project_finish_timeout.as_std().is_zero()
                && config.project_finish_timeout.as_std() <= Duration::from_secs(900)
                && config.allowed_origins.iter().all(proxy_control::origin),
            "invalid Layer synchronization limits or allowed origins"
        );
        let control =
            ControlClient::new(config.control_url, config.control_token, &config.control_ca)
                .await?;
        let queue = storage.scm_queue();
        Ok(Self {
            storage,
            sandbox,
            transfers,
            scratch,
            control,
            queue,
            proxy_url: proxy_url.into(),
            policy: RetryPolicy {
                max_attempts: config.max_attempts,
                delay: config.retry_delay.as_std(),
            },
            poll_interval: config.poll_interval.as_std(),
            limits: config.limits,
            allowed_origins: config.allowed_origins,
            concurrency: config.concurrency.get() as usize,
            project_finish_timeout: config.project_finish_timeout.as_std(),
        })
    }

    pub(crate) async fn run(self, ready: &Readiness, stop: CancellationToken) {
        let this = Arc::new(self);
        let mut attempts = JoinSet::new();
        while !stop.is_cancelled() {
            let available = this.concurrency - attempts.len();
            if available != 0 {
                let next = tokio::select! {
                    biased;
                    () = stop.cancelled() => break,
                    next = this.next(available as u32, attempts.is_empty()) => next,
                };
                ready.set(next.is_ok());
                match next {
                    Ok(claims) if !claims.is_empty() => {
                        for claim in claims {
                            let (worker, stop) = (Arc::clone(&this), stop.clone());
                            attempts.spawn(async move { worker.handle(&claim, &stop).await });
                        }
                        continue;
                    }
                    Ok(_) => {}
                    Err(_) => tracing::warn!("SCM synchronization queue or sandbox unavailable"),
                }
            }
            tokio::select! {
                () = stop.cancelled() => break,
                joined = attempts.join_next(), if !attempts.is_empty() => {
                    if joined.is_some_and(|result| result.is_err()) {
                        tracing::error!("SCM synchronization attempt task failed");
                    }
                },
                () = time::sleep(POLL), if available != 0 => {}
            }
        }
        ready.set(false);
        while attempts.join_next().await.is_some() {}
    }

    async fn next(&self, slots: u32, idle: bool) -> Result<Vec<ScmClaim>> {
        admit_batch(
            idle,
            async { Ok(self.sandbox.reap_orphans().await?) },
            async { Ok(self.sandbox.verify_isolation().await?) },
            async {
                time::timeout(QUEUE_TIMEOUT, async {
                    self.queue
                        .requeue_expired(&self.policy, SWEEP_BATCH)
                        .await?;
                    self.queue
                        .enqueue_due(self.poll_interval, SWEEP_BATCH)
                        .await?;
                    self.storage.claim_scm(&self.queue, slots).await
                })
                .await?
                .context("claim SCM synchronization")
            },
        )
        .await
    }

    async fn handle(&self, claim: &ScmClaim, stop: &CancellationToken) {
        let attempt = stop.child_token();
        let work = async {
            let result = self.process(claim, &attempt).await;
            if let Err(AttemptError::Failed(failure)) = result {
                tokio::select! {
                    biased;
                    () = attempt.cancelled() => {}
                    result = time::timeout(QUEUE_TIMEOUT, self.queue.fail(claim, failure, &self.policy)) => {
                        if !result.is_ok_and(|result| result.is_ok()) {
                            tracing::warn!(source_id = claim.id, "SCM synchronization failure settlement not confirmed");
                        }
                    }
                }
            }
        };
        let renew = async {
            let mut tick = time::interval_at(Instant::now() + LEASE_REFRESH, LEASE_REFRESH);
            tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    biased;
                    () = attempt.cancelled() => break,
                    _ = tick.tick() => {}
                }
                if !time::timeout(QUEUE_TIMEOUT, self.storage.renew_scm(&self.queue, claim))
                    .await
                    .is_ok_and(|result| result.is_ok())
                {
                    attempt.cancel();
                    tracing::warn!(
                        source_id = claim.id,
                        "SCM synchronization lease no longer confirmed"
                    );
                    break;
                }
            }
        };
        tokio::pin!(work);
        tokio::select! {
            biased;
            () = renew => work.await,
            () = &mut work => {}
        }
    }

    async fn process(&self, claim: &ScmClaim, attempt: &CancellationToken) -> Attempt<()> {
        let source = while_live(
            attempt,
            time::timeout(QUEUE_TIMEOUT, self.storage.scm_source(claim)),
        )
        .await?
        .map_err(|_| ScmFailure::FetchFailed)??;
        let url = &claim.item.url;
        let bridge = !matches!(&source.mode, ScmMode::Layer);
        let fixed = url
            .git_ref()
            .and_then(|reference| reference.as_str().parse::<CommitSha>().ok());
        if let Some(commit) = fixed
            .as_ref()
            .filter(|commit| !bridge && Some(*commit) == source.current.as_ref())
        {
            return self.unchanged(claim, commit, attempt).await;
        }

        // Read on admission, not at startup: removals apply to the next session.
        // The proxy still applies DNS/IP checks; this list only authorizes an origin.
        let origins = while_live(
            attempt,
            time::timeout(QUEUE_TIMEOUT, self.storage.egress_origins()),
        )
        .await?
        .map_err(|_| ScmFailure::Storage)??;
        let allow_public = permits_public(
            url,
            &self.allowed_origins,
            origins.iter().map(|entry| &entry.origin),
        );
        let asset_origins = bridge.then(|| {
            let mut assets = self.allowed_origins.clone();
            assets.extend(origins.iter().filter_map(|entry| {
                Url::parse(&format!(
                    "https://{}:{}",
                    entry.origin.host(),
                    entry.origin.port()
                ))
                .ok()
            }));
            assets.sort_unstable();
            assets.dedup();
            assets
        });
        let session = self
            .control
            .create(&SessionRequest {
                repository: url.as_str(),
                credential: claim.item.credential_name.clone(),
                allow_public,
                asset_origins,
            })
            .await
            .map_err(|error| match error {
                ControlError::Denied => ScmFailure::FetchRejected,
                ControlError::Unavailable => ScmFailure::FetchFailed,
            })?;
        if bridge {
            return self.bridge(claim, source, &session, attempt).await;
        }
        let request = FetchRequest {
            repository: url.repository_url().to_owned(),
            git_ref: url.git_ref().map(|reference| reference.as_str().to_owned()),
            current: source.current.clone(),
            limits: self.limits,
            proxy_url: self.proxy_url.clone(),
            proxy_ca: self.control.ca_pem.clone(),
            session_token: session.token.clone(),
            origin_ca: session.origin_ca.clone(),
            rewritten_ssh: rewritten_ssh(url),
        };
        let transfer = self
            .fetch(&request, false, &session, self.layer_output(), attempt)
            .await?;
        let limits = self.limits;
        let output = tokio::task::spawn_blocking(move || Output::read(transfer, &limits))
            .await
            .map_err(|_| ScmFailure::InvalidResult)??;
        match output {
            Output::Unchanged(commit) if source.current.as_ref() == Some(&commit) => {
                self.unchanged(claim, &commit, attempt).await
            }
            Output::Unchanged(_) => Err(ScmFailure::InvalidResult.into()),
            Output::Fetched(output) => {
                if fixed
                    .as_ref()
                    .is_some_and(|commit| commit.as_str() != output.commit_sha())
                {
                    return Err(ScmFailure::InvalidResult.into());
                }
                while_live(
                    attempt,
                    output.submit(
                        self.storage.runner(),
                        upload::Route {
                            shard: source.shard,
                            source: claim.id,
                            attempt: claim.attempt.number(),
                        },
                    ),
                )
                .await?
            }
        }
    }

    async fn bridge(
        &self,
        claim: &ScmClaim,
        source: ScmSource,
        session: &Grant,
        attempt: &CancellationToken,
    ) -> Attempt<()> {
        let (scope, projectscmsync) = match source.mode {
            ScmMode::Package { projectscmsync } => {
                (bridge_wire::BridgeScope::Package, projectscmsync)
            }
            ScmMode::Project => (bridge_wire::BridgeScope::Project, None),
            ScmMode::Layer => unreachable!("Layer claims run the Layer fetcher"),
        };
        let url = &claim.item.url;
        let project = matches!(scope, bridge_wire::BridgeScope::Project);
        let request = bridge_wire::BridgeRequest {
            repository: url.as_str().to_owned(),
            scope,
            projectscmsync,
            max_file_bytes: self.limits.max_file_bytes,
            proxy_url: self.proxy_url.clone(),
            proxy_ca: self.control.ca_pem.clone(),
            session_token: session.token.clone(),
            origin_ca: session.origin_ca.clone(),
            rewritten_ssh: rewritten_ssh(url),
        };
        let limits = ArchiveLimits {
            bytes: if project {
                self.limits.max_total_bytes.min(PROJECT_PAYLOAD_BYTES)
            } else {
                self.limits.max_total_bytes
            },
            files: (self.limits.max_files.min(SCM_OUTPUT_FILES - 1)) as usize,
            allow_old: false,
        };
        let transfer = self
            .fetch(
                &request,
                true,
                session,
                ArchiveLimits {
                    bytes: limits.bytes + bridge_wire::RESULT_BYTES,
                    files: limits.files + 1,
                    allow_old: false,
                },
                attempt,
            )
            .await?;
        let only_build = url.options().only_build().to_vec();
        let max_file_bytes = self.limits.max_file_bytes;
        let output = tokio::task::spawn_blocking(move || {
            bridge_upload::Output::read(transfer, scope, &limits, max_file_bytes, &only_build)
        })
        .await
        .map_err(|_| ScmFailure::InvalidResult)??;
        let route = bridge_upload::Route {
            shard: source.shard,
            source: claim.id,
            attempt: claim.attempt.number(),
        };
        match while_live(
            attempt,
            output.submit(self.storage.runner(), route, self.project_finish_timeout),
        )
        .await?
        {
            Ok(()) => Ok(()),
            Err(bridge_upload::SubmitError::Ambiguous) => {
                // Do not overwrite a success or replay a finish that may still be
                // in flight. If it did not settle, the normal expiry path retries.
                tracing::warn!(
                    source_id = claim.id,
                    "SCM synchronization settlement not confirmed"
                );
                Err(AttemptError::Abandon)
            }
            Err(bridge_upload::SubmitError::Storage) => Err(ScmFailure::Storage.into()),
            Err(bridge_upload::SubmitError::Rejected(rejected)) => Err(match rejected {
                ScmsyncRejection::LeaseLost => AttemptError::Abandon,
                ScmsyncRejection::LimitExceeded => ScmFailure::LimitExceeded.into(),
                ScmsyncRejection::ProjectLocked => ScmFailure::ProjectLocked.into(),
                ScmsyncRejection::PackageLocked => ScmFailure::PackageLocked.into(),
                ScmsyncRejection::UnsafePath => ScmFailure::UnsafePath.into(),
                ScmsyncRejection::Storage => ScmFailure::Storage.into(),
                _ => ScmFailure::InvalidResult.into(),
            }),
        }
    }

    async fn unchanged(
        &self,
        claim: &ScmClaim,
        commit: &CommitSha,
        attempt: &CancellationToken,
    ) -> Attempt<()> {
        while_live(
            attempt,
            time::timeout(QUEUE_TIMEOUT, self.storage.finish_unchanged(claim, commit)),
        )
        .await?
        .map_err(|_| ScmFailure::Storage)??;
        Ok(())
    }

    async fn fetch(
        &self,
        request: &impl serde::Serialize,
        bridge: bool,
        session: &Grant,
        output: ArchiveLimits,
        attempt: &CancellationToken,
    ) -> Attempt<StepTransfer> {
        let output_bytes = output.bytes;
        let output_files = output.files as u32;
        let transfer = match self.prepare(request, output, attempt) {
            Ok(transfer) if !attempt.is_cancelled() => transfer,
            result => {
                self.control.revoke(session).await;
                return result.and(Err(AttemptError::Abandon));
            }
        };
        let job = {
            let run = self.sandbox.run_scm(
                bridge,
                TransferTickets {
                    input: transfer.input_ticket(),
                    output: transfer.output_ticket(),
                    output_file_bytes: output_bytes,
                    output_file_count: output_files,
                },
                attempt.cancelled(),
            );
            tokio::pin!(run);
            tokio::select! {
                biased;
                () = attempt.cancelled() => {
                    transfer.revoke();
                    // Both cleanup operations must start even if the other transport stalls.
                    let _ = tokio::join!(self.control.revoke(session), run);
                    return Err(AttemptError::Abandon);
                }
                result = &mut run => result,
            }
        };
        transfer.revoke();
        self.control.revoke(session).await;
        match (job, transfer.failure()) {
            (Err(JobError::Limit), _) | (_, Some(ServiceFailure::Limit)) => {
                return Err(ScmFailure::LimitExceeded.into());
            }
            (Err(JobError::Verification), _) | (_, Some(ServiceFailure::Verification)) => {
                return Err(ScmFailure::InvalidResult.into());
            }
            (Ok(()), None) if transfer.complete() => {}
            _ => return Err(ScmFailure::FetchFailed.into()),
        }
        Ok(transfer)
    }

    fn layer_output(&self) -> ArchiveLimits {
        ArchiveLimits {
            bytes: self.limits.max_total_bytes
                + (MAX_LAYER_JSON_BYTES + MAX_LAYER_COMMIT_BYTES) as u64
                + RESULT_BYTES,
            files: 4,
            allow_old: false,
        }
    }

    fn prepare(
        &self,
        request: &impl serde::Serialize,
        output: ArchiveLimits,
        attempt: &CancellationToken,
    ) -> Attempt<StepTransfer> {
        let payload = serde_json::to_vec(request).map_err(|_| ScmFailure::FetchFailed)?;
        if payload.len() as u64 > REQUEST_BYTES {
            return Err(ScmFailure::FetchRejected.into());
        }
        let workspace =
            Arc::new(tempfile::tempdir_in(&self.scratch).map_err(|_| ScmFailure::FetchFailed)?);
        let dir = workspace.path().join("tree");
        std::fs::create_dir(&dir).map_err(|_| ScmFailure::FetchFailed)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.join("request.json"))
            .map_err(|_| ScmFailure::FetchFailed)?;
        std::io::Write::write_all(&mut file, &payload).map_err(|_| ScmFailure::FetchFailed)?;
        self.transfers
            .step(
                workspace,
                ArchiveLimits {
                    bytes: REQUEST_BYTES,
                    files: 1,
                    allow_old: false,
                },
                output,
                attempt,
            )
            .map_err(|_| ScmFailure::FetchFailed.into())
    }
}

async fn admit_batch<T>(
    idle: bool,
    reap: impl Future<Output = Result<()>>,
    verify: impl Future<Output = Result<()>>,
    claim: impl Future<Output = Result<T>>,
) -> Result<T> {
    if idle {
        reap.await?;
    }
    // Admission depends on current cluster policy, even when refilling a
    // partially occupied batch. Verification does not touch running Jobs.
    verify.await?;
    claim.await
}

fn permits_public<'a>(
    url: &ScmUrl,
    deployed: &[Url],
    registered: impl IntoIterator<Item = &'a EgressOrigin>,
) -> bool {
    let target = (url.host(), url.port());
    deployed
        .iter()
        .any(|origin| proxy_control::authority(origin) == Some(target))
        || registered
            .into_iter()
            .any(|origin| (origin.host(), origin.port()) == target)
}

fn rewritten_ssh(url: &ScmUrl) -> bool {
    let address = url.as_str();
    address.starts_with("git@")
        || address
            .split_once("://")
            .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("ssh"))
}

type Attempt<T> = Result<T, AttemptError>;

enum AttemptError {
    Abandon,
    Failed(ScmFailure),
}

impl From<ScmFailure> for AttemptError {
    fn from(value: ScmFailure) -> Self {
        Self::Failed(value)
    }
}

impl From<LayerSourceError> for AttemptError {
    fn from(error: LayerSourceError) -> Self {
        match error {
            LayerSourceError::LeaseLost => Self::Abandon,
            LayerSourceError::Rejected => ScmFailure::FetchRejected.into(),
            LayerSourceError::Unavailable => ScmFailure::Storage.into(),
        }
    }
}

async fn while_live<T>(attempt: &CancellationToken, work: impl Future<Output = T>) -> Attempt<T> {
    tokio::select! {
        biased;
        () = attempt.cancelled() => Err(AttemptError::Abandon),
        result = work => Ok(result),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refill_waits_for_isolation_recovery_without_reaping_running_jobs() {
        use std::cell::{Cell, RefCell};
        use std::collections::VecDeque;

        let queued = RefCell::new(VecDeque::from([1, 2, 3]));
        let isolated = Cell::new(true);
        let running = CancellationToken::new();
        let mut attempts = JoinSet::new();
        let claim_batch = |slots: usize, idle| {
            let (running, queued) = (&running, &queued);
            admit_batch(
                idle,
                async move {
                    if !idle {
                        running.cancel();
                    }
                    Ok(())
                },
                async {
                    ensure!(isolated.get(), "sandbox isolation unavailable");
                    Ok(())
                },
                async move {
                    let mut queued = queued.borrow_mut();
                    let count = slots.min(queued.len());
                    Ok(queued.drain(..count).collect::<Vec<_>>())
                },
            )
        };

        let first = claim_batch(2_usize, attempts.is_empty())
            .await
            .expect("initial admission");
        let (finished, finish) = tokio::sync::oneshot::channel();
        let stop = running.clone();
        let mut first = first.into_iter();
        let job = first.next().expect("first running job");
        attempts.spawn(async move {
            stop.cancelled().await;
            job
        });
        let job = first.next().expect("second running job");
        attempts.spawn(async move {
            finish.await.expect("finish signal");
            job
        });

        isolated.set(false);
        finished.send(()).expect("release one slot");
        assert_eq!(attempts.join_next().await.unwrap().unwrap(), 2);
        let refill = || claim_batch(2 - attempts.len(), attempts.is_empty());
        assert!(refill().await.is_err());
        assert_eq!(queued.borrow().front(), Some(&3), "no new Job was claimed");
        assert!(!running.is_cancelled(), "in-flight Job was not reaped");

        isolated.set(true);
        assert_eq!(refill().await.expect("isolation restored"), [3]);
        assert!(queued.borrow().is_empty());
        assert!(!running.is_cancelled());
        running.cancel();
        assert_eq!(attempts.join_next().await.unwrap().unwrap(), 1);
    }

    #[test]
    fn public_egress_is_an_exact_union_of_deployment_and_current_database_origins() {
        let deployed = [Url::parse("https://static.example.test").expect("deployment origin")];
        let registered =
            EgressOrigin::new("managed.example.test".to_owned(), 8443).expect("registered origin");
        let source = |url| ScmUrl::parse(url).expect("source URL");
        let managed = source("https://managed.example.test:8443/layer.git#main");
        assert!(permits_public(&managed, &deployed, [&registered]));
        assert!(
            !permits_public(&managed, &deployed, []),
            "removed database entry"
        );
        for wrong in [
            "https://managed.example.test/layer.git",
            "https://sub.managed.example.test:8443/layer.git",
        ] {
            assert!(
                !permits_public(&source(wrong), &deployed, [&registered]),
                "{wrong}"
            );
        }
        let configured = source("https://static.example.test/layer.git");
        assert!(permits_public(&configured, &deployed, []));
    }

    #[test]
    fn both_ssh_spellings_use_https_and_keep_the_ssh_diagnostic() {
        for address in [
            "git@git.example.test:team/repo.git#main",
            "SSH://git@git.example.test/team/repo.git#main",
        ] {
            let url = ScmUrl::parse(address).expect("SSH source");
            assert_eq!(
                url.repository_url(),
                "https://git.example.test/team/repo.git"
            );
            assert!(rewritten_ssh(&url));
        }
        let url =
            ScmUrl::parse("git+https://git.example.test/team/repo.git").expect("HTTPS source");
        assert!(!rewritten_ssh(&url));
    }
}
