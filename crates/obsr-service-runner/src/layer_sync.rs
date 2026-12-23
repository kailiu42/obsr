//! Independent Layer synchronization slot and attempt lifecycle.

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
    services::ServiceFailure,
};
use obsr_telemetry::Readiness;
use serde::Deserialize;
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::{
    archive::ArchiveLimits,
    job::{JobError, Kube, TransferTickets},
    proxy_control::{self, ControlClient, ControlError, Grant, SessionRequest},
    storage::{LayerSourceError, Storage},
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
        })
    }

    pub(crate) async fn run(&self, ready: &Readiness, stop: CancellationToken) {
        while !stop.is_cancelled() {
            let next = tokio::select! {
                biased;
                () = stop.cancelled() => break,
                next = self.next() => next,
            };
            ready.set(next.is_ok());
            if let Ok(Some(claim)) = next {
                self.handle(&claim, &stop).await;
            } else {
                if next.is_err() {
                    tracing::warn!("Layer synchronization queue or sandbox unavailable");
                }
                tokio::select! {
                    () = stop.cancelled() => break,
                    () = time::sleep(POLL) => {}
                }
            }
        }
        ready.set(false);
    }

    async fn next(&self) -> Result<Option<ScmClaim>> {
        self.sandbox.reap_orphans().await?;
        self.sandbox.verify_isolation().await?;
        time::timeout(QUEUE_TIMEOUT, async {
            self.queue
                .requeue_expired(&self.policy, SWEEP_BATCH)
                .await?;
            self.queue
                .enqueue_due(self.poll_interval, SWEEP_BATCH)
                .await?;
            self.storage.claim_layer(&self.queue).await
        })
        .await?
        .context("claim Layer synchronization")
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
                            tracing::warn!(source_id = claim.id, "Layer synchronization failure settlement not confirmed");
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
                if !time::timeout(QUEUE_TIMEOUT, self.storage.renew_layer(&self.queue, claim))
                    .await
                    .is_ok_and(|result| result.is_ok())
                {
                    attempt.cancel();
                    tracing::warn!(
                        source_id = claim.id,
                        "Layer synchronization lease no longer confirmed"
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
            time::timeout(QUEUE_TIMEOUT, self.storage.layer_source(claim)),
        )
        .await?
        .map_err(|_| ScmFailure::FetchFailed)??;
        let url = &claim.item.url;
        let git_ref = url.git_ref().map(|reference| reference.as_str());
        let fixed = git_ref.and_then(|reference| reference.parse::<CommitSha>().ok());
        if let Some(commit) = fixed
            .as_ref()
            .filter(|commit| Some(*commit) == source.current.as_ref())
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
        let session = self
            .control
            .create(&SessionRequest {
                repository: url.as_str(),
                credential: claim.item.credential_name.clone(),
                allow_public,
            })
            .await
            .map_err(|error| match error {
                ControlError::Denied => ScmFailure::FetchRejected,
                ControlError::Unavailable => ScmFailure::FetchFailed,
            })?;
        let transfer = self
            .fetch(claim, source.current.clone(), &session, attempt)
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
        claim: &ScmClaim,
        current: Option<CommitSha>,
        session: &Grant,
        attempt: &CancellationToken,
    ) -> Attempt<StepTransfer> {
        let transfer = match self.prepare(claim, current, session, attempt) {
            Ok(transfer) if !attempt.is_cancelled() => transfer,
            result => {
                self.control.revoke(session).await;
                return result.and(Err(AttemptError::Abandon));
            }
        };
        let job = {
            let run = self.sandbox.run_layer(
                TransferTickets {
                    input: transfer.input_ticket(),
                    output: transfer.output_ticket(),
                    output_file_bytes: self.output_bytes(),
                    output_file_count: 4,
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

    fn output_bytes(&self) -> u64 {
        self.limits.max_total_bytes
            + (MAX_LAYER_JSON_BYTES + MAX_LAYER_COMMIT_BYTES) as u64
            + RESULT_BYTES
    }

    fn prepare(
        &self,
        claim: &ScmClaim,
        current: Option<CommitSha>,
        session: &Grant,
        attempt: &CancellationToken,
    ) -> Attempt<StepTransfer> {
        let url = &claim.item.url;
        let request = FetchRequest {
            repository: url.repository_url().to_owned(),
            git_ref: url.git_ref().map(|reference| reference.as_str().to_owned()),
            current,
            limits: self.limits,
            proxy_url: self.proxy_url.clone(),
            proxy_ca: self.control.ca_pem.clone(),
            session_token: session.token.clone(),
            origin_ca: session.origin_ca.clone(),
            rewritten_ssh: rewritten_ssh(url),
        };
        let payload = serde_json::to_vec(&request).map_err(|_| ScmFailure::FetchFailed)?;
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
                ArchiveLimits {
                    bytes: self.output_bytes(),
                    files: 4,
                    allow_old: false,
                },
                attempt,
            )
            .map_err(|_| ScmFailure::FetchFailed.into())
    }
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
