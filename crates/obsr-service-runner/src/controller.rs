//! Single-slot source-service consumer; only srcstore settles an attempt.

use std::{
    future::Future,
    io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use futures_util::{StreamExt, TryStreamExt};
use obsr_config::sections::SourceServicePolicy;
use obsr_db::{lease::Claim, tasks::Task};
use obsr_model::service::ServicePlan;
use obsr_storage_client::v1::services::{ServiceFailure, ServiceFinishOutcome, ServiceOutputFile};
use obsr_telemetry::Readiness;
use tokio::time::{self, Instant};
use tokio_util::sync::CancellationToken;

use crate::{
    archive::ArchiveLimits,
    job::{JobError, JobStep, Kube, TransferTickets},
    outputs::Outputs,
    storage::{Run, Storage},
    transfer::{self, Transfers},
};

const IDLE_POLL: Duration = Duration::from_secs(3);
const BACKOFF: Duration = Duration::from_secs(5);
const LEASE_REFRESH: Duration = Duration::from_secs(8);
const TRANSIENT_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct Controller {
    pub storage: Storage,
    pub sandbox: Kube,
    pub policy: SourceServicePolicy,
    pub transfers: Transfers,
    pub scratch: PathBuf,
    pub input_bytes: u64,
    pub input_files: usize,
    pub proxy_url: Option<url::Url>,
}

impl Controller {
    pub(crate) async fn run(&self, ready: &Readiness, stop: CancellationToken) {
        while !stop.is_cancelled() {
            // Fail closed before claiming. Periodic successful API round trips are not
            // themselves evidence of admission, network policy, or runtime isolation.
            match cancelled(&stop, self.check_sandbox()).await {
                Some(true) => {}
                Some(false) => {
                    ready.set(false);
                    if cancelled(&stop, time::sleep(BACKOFF)).await.is_none() {
                        break;
                    }
                    continue;
                }
                None => break,
            }
            let claim = cancelled(
                &stop,
                time::timeout(TRANSIENT_TIMEOUT, self.storage.claim()),
            )
            .await;
            match claim {
                Some(Ok(Ok(Some(claim)))) => {
                    ready.set(true);
                    self.handle(&claim, &stop).await;
                }
                Some(Ok(Ok(None))) => {
                    ready.set(true);
                    cancelled(&stop, time::sleep(IDLE_POLL)).await;
                }
                Some(_) => {
                    ready.set(false);
                    tracing::warn!("source service queue unavailable");
                    cancelled(&stop, time::sleep(BACKOFF)).await;
                }
                None => break,
            }
        }
        ready.set(false);
    }

    async fn check_sandbox(&self) -> bool {
        if self.sandbox.reap_orphans().await.is_err()
            || self.sandbox.verify_isolation().await.is_err()
        {
            tracing::warn!("source service sandbox not eligible for work");
            metrics::counter!("obsr_service_sandbox_unavailable_total").increment(1);
            return false;
        }
        true
    }

    async fn handle(&self, claim: &Claim<Task>, stop: &CancellationToken) {
        let began = Instant::now();
        let lost = CancellationToken::new();
        let cancel = stop.child_token();
        let renew = self.renew_until_lost(claim, &lost, &cancel);
        let process = self.process(claim, stop, &lost, &cancel);
        tokio::pin!(renew, process);
        tokio::select! {
            biased;
            () = &mut renew => process.await,
            () = &mut process => {}
        }
        metrics::histogram!("obsr_service_attempt_seconds").record(began.elapsed().as_secs_f64());
    }

    async fn renew_until_lost(
        &self,
        claim: &Claim<Task>,
        lost: &CancellationToken,
        cancel: &CancellationToken,
    ) {
        let mut tick = time::interval_at(Instant::now() + LEASE_REFRESH, LEASE_REFRESH);
        tick.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if !time::timeout(TRANSIENT_TIMEOUT, self.storage.renew(claim))
                .await
                .is_ok_and(|result| result.is_ok())
            {
                lost.cancel();
                cancel.cancel();
                metrics::counter!("obsr_service_lease_lost_total").increment(1);
                tracing::warn!(task = claim.id, "source service lease lost");
                return;
            }
        }
    }

    async fn process(
        &self,
        claim: &Claim<Task>,
        stop: &CancellationToken,
        lost: &CancellationToken,
        cancel: &CancellationToken,
    ) {
        let limit = self.policy.limits().run_timeout.as_std();
        let deadline = Instant::now() + limit;
        let expiry = time::sleep_until(deadline);
        tokio::pin!(expiry);
        let open = cancelled(cancel, self.storage.open(claim));
        let run = tokio::select! {
            result = open => match result {
                Some(Ok(run)) => run,
                _ => {
                    if !cancel.is_cancelled() {
                        tracing::warn!(task = claim.id, "cannot bind source service manifest to attempt");
                    }
                    return;
                }
            },
            () = &mut expiry => return,
        };
        let execute = self.execute(&run, cancel);
        tokio::pin!(execute);
        let result = tokio::select! {
            result = &mut execute => result,
            () = &mut expiry => {
                cancel.cancel();
                // The Job client must finish revocation and deletion; don't drop its future.
                let _ = execute.await;
                Err(ServiceFailure::Limit)
            }
        };
        if stop.is_cancelled() || lost.is_cancelled() {
            return;
        }
        let outcome = match result {
            Ok(files) => ServiceFinishOutcome::Succeeded { files },
            Err(reason) => {
                tracing::warn!(task = claim.id, ?reason, "source service attempt failed");
                if reason == ServiceFailure::Limit {
                    metrics::counter!("obsr_service_limit_total").increment(1);
                }
                ServiceFinishOutcome::Failed { reason }
            }
        };
        // A lost lease cannot publish: the storage endpoint fences this operation,
        // even if the local lease changes while the final request is in flight.
        let result = tokio::select! {
            biased;
            () = stop.cancelled() => return,
            () = lost.cancelled() => return,
            result = time::timeout(TRANSIENT_TIMEOUT * 2, run.finish(outcome)) => result,
        };
        if !result.is_ok_and(|result| result.is_ok()) {
            metrics::counter!("obsr_service_settlement_unavailable_total").increment(1);
            tracing::warn!(task = claim.id, "source service settlement not confirmed");
        }
    }

    async fn execute(
        &self,
        run: &Run,
        cancel: &CancellationToken,
    ) -> Result<Vec<ServiceOutputFile>, ServiceFailure> {
        let plan = Arc::new(run.manifest.plan.clone());
        let steps = preflight(&self.policy, &plan, self.proxy_url.as_ref())?;
        if steps.is_empty() {
            return Err(ServiceFailure::InvalidInput);
        }
        let limits = self.policy.limits();
        let workspace = Arc::new(tempfile::tempdir_in(&self.scratch).map_err(io_failure)?);
        let tree = workspace.path().join("tree");
        std::fs::create_dir(&tree).map_err(io_failure)?;
        let input_limits = ArchiveLimits {
            bytes: self.input_bytes,
            files: self.input_files,
            allow_old: true,
        };
        let archive = cancelled(cancel, run.archive())
            .await
            .ok_or(ServiceFailure::Infrastructure)?
            .map_err(|_| ServiceFailure::Infrastructure)?;
        match transfer::unpacking(
            archive
                .bytes_stream()
                .map_err(io::Error::other)
                .take_until(cancel.clone().cancelled_owned()),
            tree.clone(),
            input_limits,
            None,
        )
        .await
        {
            Ok(Ok(())) => {}
            Ok(Err(error)) => return Err(transfer::archive_failure(&error)),
            Err(_) => return Err(ServiceFailure::Infrastructure),
        }
        let (mut tree_size, mut tree_files) = tree_usage(&tree).map_err(io_failure)?;
        let mut outputs = Outputs::new(limits);
        let mut receipts = Vec::new();
        let mut steps = steps.into_iter().peekable();
        while let Some(step) = steps.next() {
            if cancel.is_cancelled() {
                return Err(ServiceFailure::Infrastructure);
            }
            tracing::info!(
                step = step.index, program = step.job.program().name(), plan_digest = %run.manifest.input.plan_digest,
                "start isolated source service step"
            );
            let (mut bytes, mut files) = outputs.remaining_limits();
            if steps.peek().is_some() {
                bytes = bytes.min(self.input_bytes.saturating_sub(tree_size));
                files = files.min(self.input_files.saturating_sub(tree_files));
            }
            let allowed_bytes = bytes.min(limits.scratch_bytes.saturating_sub(tree_size));
            let output_limits = ArchiveLimits {
                bytes: allowed_bytes,
                files,
                allow_old: false,
            };
            let transfer = self
                .transfers
                .step(workspace.clone(), input_limits, output_limits, cancel)
                .map_err(|_| ServiceFailure::Infrastructure)?;
            let sandbox = self
                .sandbox
                .run(
                    step.job,
                    TransferTickets {
                        input: transfer.input_ticket(),
                        output: transfer.output_ticket(),
                        output_file_bytes: allowed_bytes,
                        output_file_count: u32::try_from(files)
                            .map_err(|_| ServiceFailure::Limit)?,
                    },
                    cancel.cancelled(),
                )
                .await;
            transfer.revoke();
            if sandbox == Err(JobError::Limit) {
                return Err(ServiceFailure::Limit);
            }
            if let Some(failure) = transfer.failure() {
                return Err(failure);
            }
            sandbox.map_err(job_failure)?;
            if !transfer.complete() {
                return Err(ServiceFailure::Infrastructure);
            }
            let output = transfer.output_path();
            let validation = {
                let tree = tree.clone();
                let plan = plan.clone();
                let output = output.to_owned();
                let workspace = workspace.clone();
                tokio::task::spawn_blocking(move || {
                    let _workspace = workspace;
                    let result = outputs.read_step(&output, &tree, &plan, step.index);
                    (outputs, result)
                })
            };
            let (budget, files) = validation
                .await
                .map_err(|_| ServiceFailure::Infrastructure)?;
            outputs = budget;
            for file in files? {
                let data = tokio::fs::File::from_std(
                    crate::archive::regular_file(&file.path)
                        .map_err(|error| transfer::archive_failure(&error))?,
                );
                let receipt = cancelled(cancel, run.upload(step.index, &file.name, data))
                    .await
                    .ok_or(ServiceFailure::Infrastructure)?
                    .map_err(|_| ServiceFailure::Infrastructure)?;
                if receipt.step != step.index
                    || receipt.name != file.name
                    || receipt.size != file.size
                    || receipt.sha256 != file.sha256
                {
                    return Err(ServiceFailure::Verification);
                }
                std::fs::rename(&file.path, tree.join(file.target.as_str())).map_err(io_failure)?;
                tree_size += file.size;
                tree_files += 1;
                metrics::counter!("obsr_service_staged_output_bytes_total").increment(file.size);
                receipts.push(receipt);
            }
            std::fs::remove_dir(output).map_err(io_failure)?;
        }
        Ok(receipts)
    }
}

async fn cancelled<T>(cancel: &CancellationToken, work: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => None,
        result = work => Some(result),
    }
}

fn tree_usage(dir: &Path) -> io::Result<(u64, usize)> {
    std::fs::read_dir(dir)?.try_fold((0, 0), |(size, count), entry| {
        let entry = entry?;
        let (bytes, files) = if entry.file_name() == ".old" {
            tree_usage(&entry.path())?
        } else {
            (entry.metadata()?.len(), 1)
        };
        Ok((size + bytes, count + files))
    })
}

fn io_failure(error: io::Error) -> ServiceFailure {
    if error.kind() == io::ErrorKind::StorageFull {
        ServiceFailure::Limit
    } else {
        ServiceFailure::Infrastructure
    }
}

fn job_failure(error: JobError) -> ServiceFailure {
    match error {
        JobError::Infrastructure | JobError::Cancelled => ServiceFailure::Infrastructure,
        JobError::Policy => ServiceFailure::Policy,
        JobError::Limit => ServiceFailure::Limit,
        JobError::Verification => ServiceFailure::Verification,
        JobError::Service => ServiceFailure::InvalidInput,
    }
}

struct Step {
    index: usize,
    job: JobStep,
}

fn preflight(
    policy: &SourceServicePolicy,
    plan: &ServicePlan,
    proxy: Option<&url::Url>,
) -> Result<Vec<Step>, ServiceFailure> {
    let approved = policy
        .select_server_steps(plan)
        .map_err(|_| ServiceFailure::Policy)?;
    let mut ordered = plan.steps().iter().enumerate();
    approved
        .map(|approved| {
            if let Some(egress) = approved.download_egress()
                && proxy != Some(egress.proxy_url())
            {
                return Err(ServiceFailure::Policy);
            }
            let step = approved.step();
            // These references point into the same bounded plan slice. A repeated
            // program name or locally-only entry must not change the wire index.
            let (index, _) = ordered
                .find(|(_, other)| std::ptr::eq(*other, step))
                .expect("selection yields references to the frozen plan");
            let mut args = Vec::with_capacity(step.params.len() * 2);
            for param in &step.params {
                args.push(format!("--{}", param.name.as_str()));
                args.push(param.value.clone());
            }
            Ok(Step {
                index,
                job: JobStep::new(
                    step.program().expect("policy selected a supported program"),
                    args,
                )
                .map_err(job_failure)?,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unselected_step_and_repeated_parameters_preserve_wire_order() -> serde_json::Result<()> {
        let plan: ServicePlan = serde_json::from_str(
            r#"[
            {"name":"set_version","mode":"localonly","params":[{"name":"version","value":"1"}]},
            {"name":"recompress","params":[{"name":"compression","value":"gz"},{"name":"file","value":"a"},{"name":"file","value":"b"}]}
        ]"#,
        )?;
        let policy = SourceServicePolicy::default();
        let steps = preflight(&policy, &plan, None).expect("approved offline plan");
        assert_eq!(steps[0].index, 1);
        assert_eq!(
            steps[0].job.args(),
            ["--compression", "gz", "--file", "a", "--file", "b"]
        );
        Ok(())
    }

    #[test]
    fn rejected_last_step_prevents_any_step_even_when_unselected() -> serde_json::Result<()> {
        let plan: ServicePlan = serde_json::from_str(
            r#"[
            {"name":"set_version","params":[{"name":"version","value":"1"}]},
            {"name":"download_files","mode":"disabled"}
        ]"#,
        )?;
        let policy: SourceServicePolicy =
            serde_json::from_str(r#"{"disabled_programs":["download_files"]}"#)?;
        assert!(matches!(
            preflight(&policy, &plan, None),
            Err(ServiceFailure::Policy)
        ));
        Ok(())
    }

    #[test]
    fn oversized_final_job_arguments_prevent_the_first_download() -> serde_json::Result<()> {
        let mut params = vec![serde_json::json!({"name":"compression", "value":"gz"})];
        params
            .extend((0..700).map(|_| serde_json::json!({"name":"file", "value":"a".repeat(100)})));
        let plan: ServicePlan = serde_json::from_value(serde_json::json!([
            {"name":"download_files"},
            {"name":"recompress", "params": params}
        ]))?;
        let policy: SourceServicePolicy = serde_json::from_str(
            r#"{
            "download_egress": {
                "proxy_url": "https://proxy.example.test",
                "allowed_origins": ["https://source.example.test"]
            }
        }"#,
        )?;
        let proxy = "https://proxy.example.test"
            .parse()
            .expect("valid test proxy URL");
        let first = ServicePlan::new(plan.steps()[..1].to_vec()).expect("valid download plan");
        assert!(preflight(&policy, &first, Some(&proxy)).is_ok());
        assert!(
            matches!(
                preflight(&policy, &plan, Some(&proxy)),
                Err(ServiceFailure::Policy)
            ),
            "no executable prefix may be returned for an invalid plan"
        );
        Ok(())
    }

    #[test]
    fn selected_downloader_requires_egress() -> serde_json::Result<()> {
        let plan: ServicePlan = serde_json::from_str(r#"[{"name":"download_files"}]"#)?;
        assert!(matches!(
            preflight(&SourceServicePolicy::default(), &plan, None),
            Err(ServiceFailure::Policy)
        ));
        Ok(())
    }
}
