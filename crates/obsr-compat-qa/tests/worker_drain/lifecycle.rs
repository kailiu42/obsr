use std::env;
use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use tokio::{fs, process::Command, time};

use super::xml::{Api, Status};

const MANAGEMENT_REASON: &str = "qa-drain-worker-disabled";
const OBSERVE: Duration = Duration::from_secs(45);
// The dispatcher refreshes the registry every 60s; allow for the Pod's
// readiness probe to see the worker's subsequent withdrawal.
const MANAGEMENT_OBSERVE: Duration = Duration::from_secs(85);
const RECONNECT: Duration = Duration::from_secs(120);
const BUILD: Duration = Duration::from_secs(240);
const POLL: Duration = Duration::from_millis(750);

#[tokio::test]
#[ignore = "requires the e2e/worker-drain.sh disposable kind deployment"]
async fn management_drain() -> Result<()> {
    Harness::new().await?.run(Drain::Management).await
}

#[tokio::test]
#[ignore = "qualifies the exit regression against current and pre-exit workers in owned kind"]
async fn management_exit_after_report() -> Result<()> {
    let harness = Harness::new().await?;
    let case = Drain::Management;
    let project = "obsr-e2e:drain-exit";
    let package = "drain-exit-original";
    let (pod, job, slot) = harness.start(case, project, package).await?;
    harness
        .set_availability(&pod.worker, Availability::Disabled)
        .await?;
    until(
        "management exit fixture remains building while away",
        MANAGEMENT_OBSERVE,
        || async {
            let status = harness.api.snapshot("management-exit-withdrawal").await?;
            let current = harness.pod().await?;
            current.same_process(&pod)?;
            if !status.away(&pod.worker) || current.ready {
                return Ok(None);
            }
            assert_drained(&status, case, &pod, package)?;
            Ok(Some(()))
        },
    )
    .await?;
    harness
        .hook(&["release", &pod.name, package, &slot])
        .await?;
    // The legacy worker may never exit, but it must first finish its original
    // real build. A preceding build failure is not evidence of this regression.
    let (result, exit) = tokio::join!(
        harness.succeeded(project, package, &job, &pod.worker),
        harness.exit("management-exit", case, &pod),
    );
    let restore = harness
        .set_availability(&pod.worker, Availability::Enabled)
        .await;
    result?;
    exit?;
    restore?;
    harness.hook(&["delete", project]).await?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires the e2e/worker-drain.sh disposable kind deployment"]
async fn host_drain() -> Result<()> {
    Harness::new().await?.run(Drain::Host).await
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Drain {
    Management,
    Host,
}

#[derive(Clone, Copy)]
enum Availability {
    Enabled,
    Disabled,
}

impl Drain {
    fn case(self) -> &'static str {
        match self {
            Self::Management => "management",
            Self::Host => "host",
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::Management => MANAGEMENT_REASON,
            Self::Host => "job_directory",
        }
    }

    fn source(self) -> &'static str {
        match self {
            Self::Management => "server",
            Self::Host => "host",
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct Pod {
    name: String,
    uid: String,
    worker: String,
    container: Option<String>,
    restarts: u32,
    ready: bool,
    running: bool,
    current_exit: Option<Exit>,
    last_exit: Option<Exit>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
struct Exit {
    #[serde(rename = "containerID")]
    container_id: String,
    exit_code: i32,
    signal: Option<i32>,
    reason: String,
    started_at: String,
    finished_at: String,
}

impl Pod {
    fn container(&self) -> Result<&str> {
        self.container
            .as_deref()
            .context("worker has no container ID")
    }

    fn same_pod(&self, original: &Self) -> Result<()> {
        ensure!(
            self.uid == original.uid
                && self.name == original.name
                && self.worker == original.worker,
            "worker Pod changed: original={original:?}, observed={self:?}"
        );
        Ok(())
    }

    fn same_process(&self, original: &Self) -> Result<()> {
        self.same_pod(original)?;
        ensure!(
            self.running
                && self.container()? == original.container()?
                && self.restarts == original.restarts,
            "original worker process did not stay alive: {self:?}"
        );
        Ok(())
    }

    fn exit_matching(&self, test: impl Fn(&Exit) -> bool) -> Option<&Exit> {
        self.current_exit
            .iter()
            .chain(&self.last_exit)
            .find(|exit| test(exit))
    }
}

#[derive(Debug, Serialize, sqlx::FromRow)]
struct Job {
    id: i64,
    attempt: i32,
    state: String,
    worker_id: Option<String>,
    session_id: Option<String>,
    lease_id: Option<i64>,
    lease_deadline_us: Option<i64>,
    committed_lease_id: Option<i64>,
    result: Option<String>,
    srcmd5: String,
}

impl Job {
    fn active(&self, worker: &str) -> Result<()> {
        ensure!(
            self.state == "building"
                && self.attempt == 1
                && self.worker_id.as_deref() == Some(worker)
                && self.session_id.is_some()
                && self.lease_id.is_some()
                && self.lease_deadline_us.is_some()
                && self.committed_lease_id.is_none(),
            "expected an active first attempt for {worker}: {self:?}"
        );
        Ok(())
    }

    fn same_attempt(&self, original: &Self) -> Result<()> {
        ensure!(
            self.id == original.id
                && self.attempt == original.attempt
                && self.srcmd5 == original.srcmd5,
            "attempt changed: original={original:?}, observed={self:?}"
        );
        Ok(())
    }

    fn unclaimed(&self) -> Result<()> {
        ensure!(
            self.state == "scheduled"
                && self.attempt == 0
                && self.worker_id.is_none()
                && self.lease_id.is_none()
                && self.committed_lease_id.is_none(),
            "queued probe was claimed during withdrawal: {self:?}"
        );
        Ok(())
    }
}

struct Harness {
    api: Api,
    db: PgPool,
    hook: PathBuf,
    report: PathBuf,
}

impl Harness {
    async fn new() -> Result<Self> {
        let url = env::var("OBSR_DRAIN_DATABASE_URL").context("OBSR_DRAIN_DATABASE_URL")?;
        let db = PgPool::connect(&url)
            .await
            .context("connecting to owned kind PostgreSQL")?;
        Ok(Self {
            api: Api::from_env().await?,
            db,
            hook: PathBuf::from(env::var_os("OBSR_DRAIN_HOOK").context("OBSR_DRAIN_HOOK")?),
            report: PathBuf::from(env::var_os("OBSR_DRAIN_REPORT").context("OBSR_DRAIN_REPORT")?),
        })
    }

    async fn hook(&self, args: &[&str]) -> Result<String> {
        let output = time::timeout(
            Duration::from_secs(75),
            Command::new("bash")
                .arg(&self.hook)
                .arg("lifecycle")
                .args(args)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .with_context(|| format!("timed out running lifecycle {args:?}"))??;
        ensure!(
            output.status.success(),
            "lifecycle {args:?} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).context("decoding lifecycle helper stdout")
    }

    async fn artifact(&self, name: &str, value: &impl Serialize) -> Result<()> {
        fs::write(
            self.report.join(format!("lifecycle-{name}.json")),
            serde_json::to_vec_pretty(value)?,
        )
        .await
        .with_context(|| format!("writing lifecycle artifact {name}"))
    }

    async fn log_artifact(&self, name: &str, text: &str) -> Result<()> {
        fs::write(self.report.join(format!("lifecycle-{name}.log")), text)
            .await
            .with_context(|| format!("writing lifecycle log {name}"))
    }

    async fn pod(&self) -> Result<Pod> {
        serde_json::from_str(&self.hook(&["pod"]).await?).context("decoding owned worker Pod")
    }

    async fn job(&self, project: &str, package: &str) -> Result<Option<Job>> {
        let mut jobs = sqlx::query_as::<_, Job>(
            "SELECT j.id, j.attempt, j.state, j.worker_id, j.session_id, j.lease_id,
                    (extract(epoch FROM j.lease_expires_at) * 1000000)::bigint AS lease_deadline_us,
                    j.committed_lease_id, j.result, j.srcmd5
             FROM build_jobs j JOIN repositories r ON r.id = j.repository_id
             JOIN projects p ON p.id = r.project_id
             WHERE p.name = $1 AND p.deleted_at IS NULL AND r.name = 'standard'
               AND j.arch = 'x86_64' AND j.package_name = $2",
        )
        .bind(project)
        .bind(package)
        .fetch_all(&self.db)
        .await
        .with_context(|| format!("looking up {project}/{package}"))?;
        ensure!(
            jobs.len() <= 1,
            "duplicate job for {project}/{package}: {jobs:?}"
        );
        Ok(jobs.pop())
    }

    async fn set_availability(&self, worker: &str, target: Availability) -> Result<()> {
        let (disabled, reason, verb) = match target {
            Availability::Enabled => (false, None, "Enabled"),
            Availability::Disabled => (true, Some(MANAGEMENT_REASON), "Disabled"),
        };
        let would_transition = sqlx::query_scalar::<_, bool>(
            "SELECT (disabled_at IS NOT NULL, disabled_reason) IS DISTINCT FROM ($2, $3::text)
             FROM workers WHERE worker_id = $1",
        )
        .bind(worker)
        .bind(disabled)
        .bind(reason)
        .fetch_optional(&self.db)
        .await
        .with_context(|| format!("looking up availability for worker {worker}"))?;
        ensure!(
            would_transition == Some(true),
            "{worker} is not registered or already has the requested availability"
        );

        let output = match reason {
            Some(reason) => {
                self.hook(&["worker-availability", "disable", worker, reason])
                    .await?
            }
            None => {
                self.hook(&["worker-availability", "enable", worker])
                    .await?
            }
        };
        ensure!(
            output == format!("{verb} worker {worker}\n"),
            "unexpected worker availability acknowledgement: {output:?}"
        );
        Ok(())
    }

    async fn ready(&self, case: Drain, original: Option<&Pod>) -> Result<Pod> {
        until(
            "positive Pod readiness and XML idle capacity",
            OBSERVE,
            || async {
                let pod = self.pod().await?;
                if let Some(original) = original {
                    pod.same_pod(original)?;
                    if pod.container.as_deref() == Some(original.container()?) {
                        return Ok(None);
                    }
                }
                if !pod.ready || !pod.running {
                    return Ok(None);
                }
                let status = self.api.snapshot(case.case()).await?;
                if !status.idle(&pod.worker) {
                    return Ok(None);
                }
                ensure!(
                    status.clients == 1 && !status.away(&pod.worker) && !status.down(&pod.worker),
                    "unexpected XML readiness baseline: {status:?}"
                );
                Ok(Some(pod))
            },
        )
        .await
    }

    async fn held(&self, project: &str, package: &str, pod: &Pod) -> Result<(Job, String)> {
        until(
            &format!("RPM {package} to reach its release gate"),
            BUILD,
            || async {
                self.pod().await?.same_process(pod)?;
                let slot = self.hook(&["marker", &pod.name, package]).await?;
                let slot = slot.trim();
                if slot.is_empty() {
                    return Ok(None);
                }
                ensure!(matches!(slot, "0" | "1"), "invalid active slot {slot:?}");
                let job = self
                    .job(project, package)
                    .await?
                    .context("RPM marker without a job")?;
                job.active(&pod.worker)?;
                Ok(Some((job, slot.to_owned())))
            },
        )
        .await
    }

    async fn partial_baseline(&self, case: Drain, pod: &Pod, package: &str) -> Result<()> {
        until(
            "the partially busy worker stays idle for its spare slot",
            OBSERVE,
            || async {
                let status = self
                    .api
                    .snapshot(&format!("{}-partial", case.case()))
                    .await?;
                if !status.building(&pod.worker, package) || !status.idle(&pod.worker) {
                    return Ok(None);
                }
                ensure!(
                    status.clients == 2 && !status.away(&pod.worker) && !status.down(&pod.worker),
                    "unexpected partial-busy XML: {status:?}"
                );
                Ok(Some(()))
            },
        )
        .await
    }

    async fn fault_released(&self, project: &str, fault: &str, worker: &str) -> Result<Job> {
        until(
            "the spare-slot attempt is released as Badhost",
            OBSERVE,
            || async {
                let Some(job) = self.job(project, fault).await? else {
                    return Ok(None);
                };
                ensure!(job.attempt <= 1, "faulting RPM was assigned again: {job:?}");
                if job.state != "scheduled" || job.attempt == 0 {
                    return Ok(None);
                }
                ensure!(
                    job.lease_id.is_none()
                        && job.committed_lease_id.is_none()
                        && job.result.is_none(),
                    "initialization fault produced a committed build: {job:?}"
                );
                let logs = self.hook(&["dispatcher-logs"]).await?;
                if !events(&logs, "released job lease without a committed result").any(|fields| {
                    fields["job_id"].as_i64() == Some(job.id)
                        && fields["attempt"].as_u64() == Some(1)
                        && fields["worker_id"].as_str() == Some(worker)
                        && fields["outcome"].as_str() == Some("JOB_OUTCOME_BADHOST")
                }) {
                    return Ok(None);
                }
                self.log_artifact("host-dispatchers", &logs).await?;
                Ok(Some(job))
            },
        )
        .await
    }

    async fn drain_observed(
        &self,
        case: Drain,
        pod: &Pod,
        package: &str,
        fault: Option<(&Job, u64)>,
    ) -> Result<()> {
        let deadline = match case {
            Drain::Management => MANAGEMENT_OBSERVE,
            Drain::Host => OBSERVE,
        };
        until(
            "worker drain reason and withdrawn XML",
            deadline,
            || async {
                let running = self.pod().await?;
                running.same_process(pod)?;
                let status = self
                    .api
                    .snapshot(&format!("{}-withdrawal", case.case()))
                    .await?;
                let logs = self.hook(&["logs", &pod.name]).await?;
                let found = events(&logs, "worker entered drain").any(|fields| {
                    fields["source"].as_str() == Some(case.source())
                        && fields["reason"].as_str() == Some(case.reason())
                        && fault.is_none_or(|(job, slot)| {
                            fields["job_id"].as_i64() == Some(job.id)
                                && fields["attempt"].as_u64() == Some(1)
                                && fields["slot"].as_u64() == Some(slot)
                        })
                });
                if !found
                    || running.ready
                    || status.idle(&pod.worker)
                    || (case == Drain::Management && !status.away(&pod.worker))
                {
                    return Ok(None);
                }
                assert_drained(&status, case, pod, package)?;
                self.log_artifact(&format!("{}-drain", case.case()), &logs)
                    .await?;
                self.artifact(&format!("{}-withdrawn-pod", case.case()), &running)
                    .await?;
                Ok(Some(()))
            },
        )
        .await
    }

    async fn reconnect(
        &self,
        case: Drain,
        project: &str,
        original: &str,
        probe: &str,
        process: &Pod,
        initial: &Job,
    ) -> Result<Job> {
        let baseline_logs = self.hook(&["logs", &process.name]).await?;
        let initial_disconnects = session_disconnects(&baseline_logs);
        let before = self
            .job(project, original)
            .await?
            .context("active job disappeared at drain")?;
        before.same_attempt(initial)?;
        before.active(&process.worker)?;
        let queued = until(
            "second RPM is queued behind the drained process",
            OBSERVE,
            || async {
                let Some(job) = self.job(project, probe).await? else {
                    return Ok(None);
                };
                job.unclaimed()?;
                Ok(Some(job))
            },
        )
        .await?;
        self.artifact(&format!("{}-unclaimed-before", case.case()), &queued)
            .await?;
        let handed = until("active attempt hands over on token expiry without new capacity", RECONNECT, || async {
            self.pod().await?.same_process(process)?;
            let current = self.job(project, original).await?.context("active job disappeared during drain")?;
            current.same_attempt(&before)?;
            current.active(&process.worker)?;
            let probe = self.job(project, probe).await?.context("queued probe disappeared")?;
            probe.unclaimed()?;
            let status = self.api.snapshot(&format!("{}-reconnect", case.case())).await?;
            assert_drained(&status, case, process, original)?;
            if current.session_id == before.session_id {
                return Ok(None);
            }
            let logs = self.hook(&["logs", &process.name]).await?;
            // The worker deliberately logs only the gRPC status code, not
            // the dispatcher description. The parallel control stream verifies
            // the exact expiry status with the same IdP and age configuration.
            if session_disconnects(&logs) <= initial_disconnects {
                return Ok(None);
            }
            ensure!(
                current.lease_id > before.lease_id && current.lease_deadline_us > before.lease_deadline_us,
                "reconnect did not renew the original attempt: before={before:?}, after={current:?}"
            );
            self.log_artifact(&format!("{}-token-reconnect", case.case()), &logs).await?;
            Ok(Some(current))
        })
        .await?;
        self.artifact(&format!("{}-pre-reconnect", case.case()), &before)
            .await?;
        self.artifact(&format!("{}-resumed", case.case()), &handed)
            .await?;
        let (renewed, still_queued) = until(
            "heartbeat renews the resumed leased attempt",
            OBSERVE,
            || async {
                self.pod().await?.same_process(process)?;
                let job = self
                    .job(project, original)
                    .await?
                    .context("resumed job disappeared")?;
                job.same_attempt(&handed)?;
                job.active(&process.worker)?;
                ensure!(
                    job.session_id == handed.session_id && job.lease_id == handed.lease_id,
                    "the resumed session did not survive for a heartbeat: {job:?}"
                );
                let probe = self
                    .job(project, probe)
                    .await?
                    .context("queued probe disappeared")?;
                probe.unclaimed()?;
                let status = self
                    .api
                    .snapshot(&format!("{}-renewal", case.case()))
                    .await?;
                assert_drained(&status, case, process, original)?;
                Ok((job.lease_deadline_us > handed.lease_deadline_us).then_some((job, probe)))
            },
        )
        .await?;
        self.artifact(&format!("{}-renewed", case.case()), &renewed)
            .await?;
        self.artifact(&format!("{}-unclaimed-after", case.case()), &still_queued)
            .await?;
        Ok(renewed)
    }

    async fn exit(&self, label: &str, case: Drain, original: &Pod) -> Result<()> {
        let id = original.container()?;
        let pod = until("exact drained container termination", OBSERVE, || async {
            let pod = self.pod().await?;
            pod.same_pod(original)?;
            let Some(exit) = pod.exit_matching(|exit| exit.container_id == id) else {
                return Ok(None);
            };
            ensure!(
                exit.signal.unwrap_or_default() == 0,
                "drain was terminated by a signal: {exit:?}"
            );
            match case {
                Drain::Management => ensure!(
                    exit.exit_code == 0 && exit.reason == "Completed",
                    "management exit: {exit:?}"
                ),
                Drain::Host => ensure!(
                    (1..128).contains(&exit.exit_code) && exit.reason == "Error",
                    "host-fault exit: {exit:?}"
                ),
            }
            Ok(Some(pod))
        })
        .await?;
        self.artifact(&format!("{label}-exit"), &pod).await
    }

    async fn disabled_replacement(&self, project: &str, probe: &str, original: &Pod) -> Result<()> {
        let id = original.container()?;
        let pod = until(
            "the distinct disabled replacement also exits without claiming",
            OBSERVE,
            || async {
                let pod = self.pod().await?;
                pod.same_pod(original)?;
                ensure!(!pod.ready, "disabled replacement became Ready: {pod:?}");
                self.job(project, probe)
                    .await?
                    .context("queued probe disappeared")?
                    .unclaimed()?;
                let status = self.api.snapshot("management-disabled-replacement").await?;
                status.withdrawn(&original.worker)?;
                ensure!(
                    status.away(&original.worker) && status.clients == 0,
                    "disabled replacement reported capacity: {status:?}"
                );
                if pod.restarts <= original.restarts {
                    return Ok(None);
                }
                let Some(exit) = pod.exit_matching(|exit| exit.container_id != id) else {
                    return Ok(None);
                };
                ensure!(
                    exit.exit_code == 0 && exit.reason == "Completed",
                    "disabled replacement did not drain cleanly: {pod:?}"
                );
                Ok(Some(pod))
            },
        )
        .await?;
        self.artifact("management-disabled-replacement", &pod).await
    }

    async fn succeeded(
        &self,
        project: &str,
        package: &str,
        original: &Job,
        worker: &str,
    ) -> Result<()> {
        let settlement = until(
            &format!("unique successful RPM result for {package}"),
            BUILD,
            || async {
                let job = self
                    .job(project, package)
                    .await?
                    .context("building job disappeared")?;
                job.same_attempt(original)?;
                if job.state != "done" {
                    ensure!(
                        !matches!(job.state.as_str(), "scheduled" | "cancelled" | "failed")
                            && job
                                .result
                                .as_deref()
                                .is_none_or(|result| result == "succeeded"),
                        "RPM was not retained through successful settlement: {job:?}"
                    );
                    return Ok(None);
                }
                ensure!(
                    job.result.as_deref() == Some("succeeded")
                        && job.committed_lease_id >= original.lease_id
                        && job.worker_id.as_deref() == Some(worker),
                    "unexpected committed RPM result: {job:?}"
                );
                Ok(Some(job))
            },
        )
        .await;
        let build = match settlement {
            Ok(build) => build,
            Err(error) => {
                let logs = async {
                    let output = self.hook(&["build-log", project, package]).await?;
                    self.log_artifact(&format!("{package}-build"), &output)
                        .await
                };
                return match logs.await {
                    Ok(()) => Err(error),
                    Err(log_error) => {
                        Err(error.context(format!("build log unavailable: {log_error:#}")))
                    }
                };
            }
        };
        let history = sqlx::query_as::<_, (i64, i32, String, Option<String>, String)>(
            "SELECT job_id, attempt, code, worker_id, srcmd5 FROM build_job_history
             WHERE project_name = $1 AND package_name = $2
               AND repository_name = 'standard' AND arch = 'x86_64'",
        )
        .bind(project)
        .bind(package)
        .fetch_all(&self.db)
        .await?;
        let [(id, attempt, code, worker_id, srcmd5)] = history.as_slice() else {
            anyhow::bail!("expected one terminal result for {project}/{package}: {history:?}");
        };
        ensure!(
            *id == build.id
                && *attempt == 1
                && code == "succeeded"
                && worker_id.as_deref() == Some(worker)
                && srcmd5 == &build.srcmd5,
            "history does not identify the original successful attempt: {history:?}"
        );
        self.artifact(&format!("{package}-terminal"), &build)
            .await?;
        self.artifact(&format!("{package}-history"), &history)
            .await?;
        self.hook(&["download", project, package]).await?;
        Ok(())
    }

    async fn start(
        &self,
        case: Drain,
        project: &str,
        original: &str,
    ) -> Result<(Pod, Job, String)> {
        self.hook(&["fresh-worker"]).await?;
        self.hook(&["project", project]).await?;
        let pod = self.ready(case, None).await?;
        self.artifact(&format!("{original}-pod"), &pod).await?;
        self.hook(&["submit", project, original, "held"]).await?;
        let (job, slot) = self.held(project, original, &pod).await?;
        self.artifact(&format!("{original}-partially-busy"), &(&job, &slot))
            .await?;
        self.partial_baseline(case, &pod, original).await?;
        Ok((pod, job, slot))
    }

    async fn run(&self, case: Drain) -> Result<()> {
        let label = case.case();
        let project = format!("obsr-e2e:drain-{label}");
        let result = self.run_case(case, &project).await;
        if let Err(error) = result {
            if let Err(cleanup) = self.hook(&["delete", &project]).await {
                return Err(error.context(format!("also failed to delete fixture: {cleanup:#}")));
            }
            return Err(error);
        }
        Ok(())
    }

    async fn run_case(&self, case: Drain, project: &str) -> Result<()> {
        let label = case.case();
        let key = |kind| format!("drain-{label}-{kind}");
        let (original, fault, probe, next) =
            (key("original"), key("fault"), key("probe"), key("next"));
        let (pod, job, slot) = self.start(case, project, &original).await?;

        let other = if slot == "0" { 1 } else { 0 };
        let faulted_job = match case {
            Drain::Management => {
                self.set_availability(&pod.worker, Availability::Disabled)
                    .await?;
                None
            }
            Drain::Host => {
                self.hook(&["block", &pod.name, &original, &slot]).await?;
                self.hook(&["submit", project, &fault, "fast"]).await?;
                Some(self.fault_released(project, &fault, &pod.worker).await?)
            }
        };
        self.drain_observed(
            case,
            &pod,
            &original,
            faulted_job.as_ref().map(|job| (job, other)),
        )
        .await?;
        if let Some(faulted_job) = &faulted_job {
            self.artifact("host-faulted-attempt", faulted_job).await?;
            // The failed fixture must not contend with the recovery probe after restart.
            self.hook(&["delete", project, &fault]).await?;
            self.hook(&["unblock", &pod.name, &original, &slot]).await?;
        }
        self.hook(&["submit", project, &probe, "fast"]).await?;
        let (handed, ()) = tokio::try_join!(
            self.reconnect(case, project, &original, &probe, &pod, &job),
            super::protocol::prove_token_expiry(),
        )?;
        if case == Drain::Host {
            // Kubernetes may restart immediately on the nonzero exit. Remove the
            // queue probe while the original RPM still keeps this process alive.
            self.hook(&["delete", project, &probe]).await?;
        }
        self.hook(&["release", &pod.name, &original, &slot]).await?;
        self.exit(label, case, &pod).await?;

        if case == Drain::Management {
            self.disabled_replacement(project, &probe, &pod).await?;
            self.hook(&["delete", project, &probe]).await?;
            self.set_availability(&pod.worker, Availability::Enabled)
                .await?;
        }
        self.succeeded(project, &original, &handed, &pod.worker)
            .await?;

        let recovered = self.ready(case, Some(&pod)).await?;
        self.artifact(&format!("{label}-ready-replacement"), &recovered)
            .await?;
        // Only submit once the replacement actually reports readiness.
        self.hook(&["submit", project, &next, "held"]).await?;
        let (next_job, next_slot) = self.held(project, &next, &recovered).await?;
        self.hook(&["release", &recovered.name, &next, &next_slot])
            .await?;
        self.succeeded(project, &next, &next_job, &recovered.worker)
            .await?;
        self.hook(&["delete", project]).await?;
        Ok(())
    }
}

fn assert_drained(status: &Status, case: Drain, pod: &Pod, package: &str) -> Result<()> {
    status.withdrawn(&pod.worker)?;
    ensure!(
        status.building(&pod.worker, package)
            && status.clients == 1
            && status.away(&pod.worker) == (case == Drain::Management),
        "expected only the original RPM in drained worker XML: {status:?}"
    );
    Ok(())
}

fn session_disconnects(logs: &str) -> usize {
    events(logs, "worker session disconnected")
        .filter(|fields| {
            fields["error"].as_str().is_some_and(|error| {
                error == "worker session access token expired"
                    || error == "worker session stream: Unavailable"
            })
        })
        .count()
}

fn events<'a>(logs: &'a str, message: &'a str) -> impl Iterator<Item = Value> + 'a {
    logs.lines()
        .filter(move |line| line.contains(message))
        .filter_map(move |line| {
            // kubectl prefixes each dispatcher line with its Pod and container.
            let json = line.get(line.find('{')?..)?;
            let mut event: Value = serde_json::from_str(json).ok()?;
            let fields = event.get_mut("fields")?;
            (fields["message"].as_str() == Some(message)).then(|| fields.take())
        })
}

async fn until<T, F, Fut>(label: &str, timeout: Duration, mut probe: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<Option<T>>>,
{
    time::timeout(timeout, async {
        loop {
            if let Some(value) = probe().await? {
                return Ok(value);
            }
            time::sleep(POLL).await;
        }
    })
    .await
    .with_context(|| format!("timed out waiting for {label}"))?
}
