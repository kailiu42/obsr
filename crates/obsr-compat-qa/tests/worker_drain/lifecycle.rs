use std::cell::Cell;
use std::env;
use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use ::time::{OffsetDateTime, format_description::well_known::Rfc3339};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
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
const TOKEN_WINDOW_SLOP_US: i64 = 5_000_000;
const MAX_RECONNECT_US: i64 = 10_000_000;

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
    let (pod, job, _, _) = harness.start(case, project, package).await?;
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
    // The legacy worker may never exit, but it must first finish its original
    // real build. A preceding build failure is not evidence of this regression.
    let attempt = Attempt {
        project,
        package,
        pod: &pod,
        job: &job,
    };
    let result = harness
        .finish_drained("management-exit", case, &attempt)
        .await;
    let restore = harness
        .set_availability(&pod.worker, Availability::Enabled)
        .await;
    result?;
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
    started_at: Option<String>,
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

#[derive(Debug, Deserialize, Serialize)]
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
                && self.session_id.is_none()
                && self.lease_id.is_none()
                && self.lease_deadline_us.is_none()
                && self.result.is_none()
                && self.committed_lease_id.is_none(),
            "queued probe was claimed during withdrawal: {self:?}"
        );
        Ok(())
    }
}

struct Attempt<'a> {
    project: &'a str,
    package: &'a str,
    pod: &'a Pod,
    job: &'a Job,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct Registration {
    generation: i64,
    token_not_before_us: i64,
    token_not_after_us: i64,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Dispatcher {
    name: String,
    uid: String,
    container: String,
    restarts: u32,
}

struct DrainWatch<'a> {
    attempt: Attempt<'a>,
    probe: &'a str,
    gate_us: i64,
    ttl_us: i64,
    lease_duration_us: i64,
    dispatchers: [Dispatcher; 2],
    registration: Registration,
    session: Job,
    handover: Handover,
    queued: Option<Job>,
}

#[derive(PartialEq, Eq)]
enum Handover {
    WaitingForExpiry,
    Resumed,
    Renewed,
}

struct ExitWatch<'a> {
    label: &'a str,
    original: &'a Pod,
    observed: Option<(Pod, time::Instant, i64)>,
}

struct ReportTime {
    observed: time::Instant,
    observed_us: i64,
}

impl ReportTime {
    fn capture() -> Self {
        Self {
            observed: time::Instant::now(),
            observed_us: now_us(),
        }
    }

    fn exit_deadline(&self) -> time::Instant {
        self.observed + OBSERVE
    }

    fn check_exit(&self, observed: time::Instant) -> Result<()> {
        ensure!(
            observed <= self.exit_deadline(),
            "original container termination was observed after the report-relative exit deadline"
        );
        Ok(())
    }
}

#[derive(Deserialize)]
struct WorkerAvailability {
    disabled: bool,
    reason: Option<String>,
}

type History = (i64, i32, String, Option<String>, String);

struct Harness {
    api: Api,
    hook: PathBuf,
    report: PathBuf,
}

impl Harness {
    async fn new() -> Result<Self> {
        Ok(Self {
            api: Api::from_env().await?,
            hook: PathBuf::from(env::var_os("OBSR_DRAIN_HOOK").context("OBSR_DRAIN_HOOK")?),
            report: PathBuf::from(env::var_os("OBSR_DRAIN_REPORT").context("OBSR_DRAIN_REPORT")?),
        })
    }

    async fn hook(&self, args: &[&str]) -> Result<String> {
        self.command("lifecycle", args).await
    }

    async fn db<T: DeserializeOwned>(&self, args: &[&str]) -> Result<T> {
        serde_json::from_str(&self.command("db", args).await?)
            .with_context(|| format!("decoding db observation {args:?}"))
    }

    async fn command(&self, group: &str, args: &[&str]) -> Result<String> {
        let output = time::timeout(
            Duration::from_secs(75),
            Command::new("bash")
                .arg(&self.hook)
                .arg(group)
                .args(args)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .with_context(|| format!("timed out running {group} {args:?}"))??;
        ensure!(
            output.status.success(),
            "{group} {args:?} failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).with_context(|| format!("decoding {group} helper stdout"))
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
        let mut jobs: Vec<Job> = self.db(&["job", project, package]).await?;
        ensure!(
            jobs.len() <= 1,
            "duplicate job for {project}/{package}: {jobs:?}"
        );
        Ok(jobs.pop())
    }

    async fn generation(&self, worker: &str) -> Result<i64> {
        self.db::<Option<_>>(&["generation", worker])
            .await?
            .with_context(|| format!("no registration for target worker {worker}"))
    }

    async fn dispatcher_identities(&self) -> Result<[Dispatcher; 2]> {
        let replicas: [Dispatcher; 2] =
            serde_json::from_str(&self.hook(&["dispatcher-identities"]).await?)
                .context("decoding both dispatcher replica identities")?;
        ensure!(
            replicas[0].name != replicas[1].name
                && replicas.iter().all(|replica| !replica.container.is_empty()),
            "expected two running dispatcher containers: {replicas:?}"
        );
        Ok(replicas)
    }

    async fn set_availability(&self, worker: &str, target: Availability) -> Result<()> {
        let (disabled, reason, verb) = match target {
            Availability::Enabled => (false, None, "Enabled"),
            Availability::Disabled => (true, Some(MANAGEMENT_REASON), "Disabled"),
        };
        let current: Option<WorkerAvailability> = self.db(&["availability", worker]).await?;
        ensure!(
            current.is_some_and(
                |current| (current.disabled, current.reason.as_deref()) != (disabled, reason)
            ),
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
            &format!("RPM {package} to enter its in-guest hold"),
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
    ) -> Result<i64> {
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
                let gate_us = now_us();
                self.log_artifact(&format!("{}-drain", case.case()), &logs)
                    .await?;
                self.artifact(&format!("{}-withdrawn-pod", case.case()), &running)
                    .await?;
                Ok(Some(gate_us))
            },
        )
        .await
    }

    async fn checked_probe(&self, project: &str, probe: &str, queued: &Job) -> Result<Job> {
        let current = self
            .job(project, probe)
            .await?
            .context("queued probe disappeared")?;
        current.same_attempt(queued)?;
        current.unclaimed()?;
        Ok(current)
    }

    async fn disabled_replacement(
        &self,
        project: &str,
        probe: &str,
        queued: &Job,
        original: &Pod,
    ) -> Result<()> {
        let id = original.container()?;
        let pod = until(
            "the distinct disabled replacement also exits without claiming",
            OBSERVE,
            || async {
                let pod = self.pod().await?;
                pod.same_pod(original)?;
                ensure!(!pod.ready, "disabled replacement became Ready: {pod:?}");
                self.checked_probe(project, probe, queued).await?;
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

    async fn committed(&self, attempt: &Attempt<'_>) -> Result<(Job, ReportTime)> {
        let Attempt {
            project,
            package,
            pod,
            job: original,
        } = *attempt;
        let settlement = time::timeout(BUILD, async {
            loop {
                let job = self
                    .job(project, package)
                    .await?
                    .context("building job disappeared")?;
                job.same_attempt(original)?;
                if let Some(lease) = job.committed_lease_id {
                    ensure!(
                        matches!(job.state.as_str(), "signing" | "finished" | "done")
                            && job.result.as_deref() == Some("succeeded")
                            && Some(lease) >= original.lease_id
                            && job.worker_id.as_deref() == Some(pod.worker.as_str()),
                        "unexpected committed RPM result: {job:?}"
                    );
                    return Ok((job, ReportTime::capture()));
                } else {
                    ensure!(
                        !matches!(job.state.as_str(), "scheduled" | "cancelled" | "failed")
                            && job
                                .result
                                .as_deref()
                                .is_none_or(|result| result == "succeeded"),
                        "RPM was not retained through successful settlement: {job:?}"
                    );
                }
                time::sleep(POLL).await;
            }
        })
        .await
        .with_context(|| format!("timed out waiting for successful final report for {package}"))
        .and_then(|result| result);
        match settlement {
            Ok(build) => Ok(build),
            Err(error) => {
                let logs = async {
                    let output = self.hook(&["build-log", project, package]).await?;
                    self.log_artifact(&format!("{package}-build"), &output)
                        .await
                };
                match logs.await {
                    Ok(()) => Err(error),
                    Err(log_error) => {
                        Err(error.context(format!("build log unavailable: {log_error:#}")))
                    }
                }
            }
        }
    }

    async fn successful_rpm(&self, attempt: &Attempt<'_>, build: &Job) -> Result<()> {
        let Attempt {
            project,
            package,
            pod,
            ..
        } = *attempt;
        let published_at_us = until("successful RPM to become visible", BUILD, || async {
            let published: bool =
                serde_json::from_str(&self.hook(&["published", project, package]).await?)
                    .context("decoding published RPM observation")?;
            Ok(published.then(now_us))
        })
        .await?;
        self.artifact(
            &format!("{package}-published"),
            &json!({ "job_id": build.id, "attempt": build.attempt, "observed_at_us": published_at_us }),
        )
        .await?;
        let history: Vec<History> = self.db(&["history", project, package]).await?;
        let [(id, attempt, code, worker_id, srcmd5)] = history.as_slice() else {
            anyhow::bail!("expected one terminal result for {project}/{package}: {history:?}");
        };
        ensure!(
            *id == build.id
                && *attempt == 1
                && code == "succeeded"
                && worker_id.as_deref() == Some(pod.worker.as_str())
                && srcmd5 == &build.srcmd5,
            "history does not identify the original successful attempt: {history:?}"
        );
        self.artifact(&format!("{package}-terminal"), build).await?;
        self.artifact(&format!("{package}-history"), &history)
            .await?;
        self.hook(&["download", project, package]).await?;
        Ok(())
    }

    async fn finish_drained(&self, label: &str, case: Drain, attempt: &Attempt<'_>) -> Result<()> {
        let mut exit = ExitWatch {
            label,
            original: attempt.pod,
            observed: None,
        };
        self.pod().await?.same_process(attempt.pod)?;
        let still_drained_at_us = now_us();
        self.artifact(
            &format!("{label}-await-report"),
            &json!({
                "drain_assertions_completed_at_us": still_drained_at_us,
            }),
        )
        .await?;
        let (reported, mut report_done) = tokio::sync::oneshot::channel();
        let result = tokio::try_join!(
            async {
                let report = self.committed(attempt).await?;
                let _ = reported.send(());
                Ok::<_, anyhow::Error>(report)
            },
            async {
                tokio::select! {
                    result = exit.track(self) => result,
                    _ = &mut report_done => Ok(()),
                }
            },
        );
        let archived_exit = exit.archive(self).await?;
        let ((build, report), ()) = result?;
        let log = self
            .hook(&["build-log", attempt.project, attempt.package])
            .await?;
        let hold_ended = format!("OBSR drain hold ended: {}", attempt.package);
        ensure!(
            log.lines().any(|line| line == hold_ended),
            "the original RPM did not finish its in-guest hold"
        );
        self.log_artifact(&format!("{label}-drained-build"), &log)
            .await?;
        self.artifact(
            &format!("{label}-report"),
            &json!({
                "job": build,
                "successful_report_observed_at_us": report.observed_us,
                "exit_deadline_us": report.observed_us + duration_us(OBSERVE),
            }),
        )
        .await?;
        // Let the RPM verification finish even if the old worker never exits,
        // so the differential cannot pass on an unrelated build failure.
        let (rpm, exited) = tokio::join!(
            self.successful_rpm(attempt, &build),
            exit.wait(self, case, still_drained_at_us, &report),
        );
        if !archived_exit {
            exit.archive(self).await?;
        }
        rpm?;
        exited
    }

    async fn start(
        &self,
        case: Drain,
        project: &str,
        original: &str,
    ) -> Result<(Pod, Job, String, Registration)> {
        self.hook(&["fresh-worker"]).await?;
        self.hook(&["project", project]).await?;
        let pod = self.ready(case, None).await?;
        let registration = Registration {
            generation: self.generation(&pod.worker).await?,
            token_not_before_us: timestamp_us(
                pod.started_at
                    .as_deref()
                    .context("worker start time missing")?,
            )?,
            token_not_after_us: now_us(),
        };
        self.artifact(&format!("{original}-pod"), &pod).await?;
        self.hook(&["submit", project, original, "held"]).await?;
        let (job, slot) = self.held(project, original, &pod).await?;
        self.artifact(&format!("{original}-partially-busy"), &(&job, &slot))
            .await?;
        self.partial_baseline(case, &pod, original).await?;
        Ok((pod, job, slot, registration))
    }

    async fn run(&self, case: Drain) -> Result<()> {
        let label = case.case();
        let project = format!("obsr-e2e:drain-{label}");
        let control_done = Cell::new(false);
        // Start the independent token clock alongside the real worker, not
        // after the management registry's potentially minute-long refresh.
        // Otherwise it can outlive the target's next (possibly cached) token.
        let result = tokio::try_join!(self.run_case(case, &project, &control_done), async {
            super::protocol::prove_token_expiry().await?;
            self.artifact(
                &format!("{label}-expiry-control"),
                &json!({ "expired_at_observed_us": now_us() }),
            )
            .await?;
            control_done.set(true);
            Ok::<_, anyhow::Error>(())
        });
        if let Err(error) = result {
            if let Err(cleanup) = self.hook(&["delete", &project]).await {
                return Err(error.context(format!("also failed to delete fixture: {cleanup:#}")));
            }
            return Err(error);
        }
        Ok(())
    }

    async fn run_case(&self, case: Drain, project: &str, control_done: &Cell<bool>) -> Result<()> {
        let label = case.case();
        let key = |kind| format!("drain-{label}-{kind}");
        let (original, fault, probe, next) =
            (key("original"), key("fault"), key("probe"), key("next"));
        let dispatchers = self.dispatcher_identities().await?;
        let (pod, job, slot, registration) = self.start(case, project, &original).await?;
        let session = self
            .job(project, &original)
            .await?
            .context("held RPM disappeared")?;
        session.same_attempt(&job)?;
        session.active(&pod.worker)?;
        ensure!(
            self.generation(&pod.worker).await? == registration.generation,
            "target session changed before the held build could be observed"
        );
        let ttl: u64 = env::var("OBSR_DRAIN_TOKEN_TTL")?.parse()?;
        let lease: u64 = env::var("OBSR_DRAIN_LEASE_SECONDS")?.parse()?;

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
        let gate_us = self
            .drain_observed(
                case,
                &pod,
                &original,
                faulted_job.as_ref().map(|job| (job, other)),
            )
            .await?;
        let mut watch = DrainWatch {
            attempt: Attempt {
                project,
                package: &original,
                pod: &pod,
                job: &job,
            },
            probe: &probe,
            gate_us,
            ttl_us: duration_us(Duration::from_secs(ttl)),
            lease_duration_us: duration_us(Duration::from_secs(lease)),
            dispatchers,
            registration,
            session,
            handover: Handover::WaitingForExpiry,
            queued: None,
        };
        tokio::try_join!(watch.through_control(self, case, control_done), async {
            if let Some(faulted_job) = &faulted_job {
                self.artifact("host-faulted-attempt", faulted_job).await?;
                // The failed fixture must not contend with recovery after restart.
                self.hook(&["delete", project, &fault]).await?;
                self.hook(&["unblock", &pod.name, &original, &slot]).await?;
            }
            self.hook(&["submit", project, &probe, "fast"]).await?;
            Ok::<_, anyhow::Error>(())
        })?;
        let queued = watch.queued.take().context("held probe never queued")?;
        if case == Drain::Host {
            // Kubernetes may restart immediately on the nonzero exit. Remove the
            // queue probe while the original RPM still keeps this process alive.
            let deleted = Cell::new(false);
            tokio::try_join!(
                async {
                    let last = self.checked_probe(project, &probe, &queued).await?;
                    self.artifact(
                        "host-probe-before-delete",
                        &json!({ "job": last, "observed_at_us": now_us() }),
                    )
                    .await?;
                    self.hook(&["delete", project, &probe]).await?;
                    deleted.set(true);
                    Ok::<_, anyhow::Error>(())
                },
                async {
                    loop {
                        watch.sample(self, case, false).await?;
                        if deleted.get() {
                            return Ok::<_, anyhow::Error>(());
                        }
                        time::sleep(POLL).await;
                    }
                },
            )?;
        } else {
            watch.sample(self, case, false).await?;
            let last = self.checked_probe(project, &probe, &queued).await?;
            self.artifact("management-probe-before-release", &last)
                .await?;
        }
        let attempt = Attempt {
            job: &watch.session,
            ..watch.attempt
        };
        self.finish_drained(label, case, &attempt).await?;

        if case == Drain::Management {
            self.disabled_replacement(project, &probe, &queued, &pod)
                .await?;
            let last = self.checked_probe(project, &probe, &queued).await?;
            self.artifact(
                "management-probe-before-delete",
                &json!({ "job": last, "observed_at_us": now_us() }),
            )
            .await?;
            self.hook(&["delete", project, &probe]).await?;
            self.set_availability(&pod.worker, Availability::Enabled)
                .await?;
        }
        let recovered = self.ready(case, Some(&pod)).await?;
        self.artifact(&format!("{label}-ready-replacement"), &recovered)
            .await?;
        // Only submit once the replacement actually reports readiness.
        self.hook(&["submit", project, &next, "brief"]).await?;
        let (next_job, _) = self.held(project, &next, &recovered).await?;
        let next_attempt = Attempt {
            project,
            package: &next,
            pod: &recovered,
            job: &next_job,
        };
        let (build, _) = self.committed(&next_attempt).await?;
        self.successful_rpm(&next_attempt, &build).await?;
        self.hook(&["delete", project]).await?;
        Ok(())
    }
}

impl DrainWatch<'_> {
    async fn through_control(
        &mut self,
        harness: &Harness,
        case: Drain,
        control_done: &Cell<bool>,
    ) -> Result<()> {
        time::timeout(RECONNECT, async {
            loop {
                // If the control completed mid-sample, require one more full
                // target observation before returning to the release path.
                let control_was_done = control_done.get();
                self.sample(harness, case, true).await?;
                if control_was_done && self.handover == Handover::Renewed && self.queued.is_some() {
                    return Ok(());
                }
                time::sleep(POLL).await;
            }
        })
        .await
        .context("timed out observing target token handover, renewal and queued probe")?
    }

    async fn sample(&mut self, harness: &Harness, case: Drain, check_probe: bool) -> Result<()> {
        let Attempt {
            project,
            package,
            pod,
            job,
        } = self.attempt;
        let label = case.case();
        let status_label = format!("{label}-post-withdrawal");
        let (observed, status, current, dispatchers, probe) = tokio::try_join!(
            harness.pod(),
            harness.api.snapshot(&status_label),
            harness.job(project, package),
            harness.dispatcher_identities(),
            async {
                if check_probe {
                    harness.job(project, self.probe).await
                } else {
                    Ok(None)
                }
            },
        )?;
        observed.same_process(pod)?;
        ensure!(
            !observed.ready,
            "the withdrawn target became Ready: {observed:?}"
        );
        assert_drained(&status, case, pod, package)?;
        ensure!(
            dispatchers == self.dispatchers,
            "dispatcher replicas changed while observing target token expiry: before={:?}, after={dispatchers:?}",
            self.dispatchers
        );
        if check_probe {
            if let Some(probe) = probe {
                probe.unclaimed()?;
                if let Some(queued) = &self.queued {
                    probe.same_attempt(queued)?;
                } else {
                    harness
                        .artifact(&format!("{label}-unclaimed-before"), &probe)
                        .await?;
                    self.queued = Some(probe);
                }
            } else {
                ensure!(self.queued.is_none(), "queued probe disappeared");
            }
        }
        let current = current.context("original active attempt disappeared while withdrawn")?;
        current.same_attempt(job)?;
        current.active(&pod.worker)?;
        if current.session_id != self.session.session_id {
            self.correlate_handover(harness, label, &current).await?;
        } else {
            ensure!(
                current.lease_id == self.session.lease_id
                    && current.lease_deadline_us >= self.session.lease_deadline_us,
                "the live lease changed outside a handover: before={:?}, after={current:?}",
                self.session
            );
            if self.handover == Handover::Resumed
                && current.lease_deadline_us > self.session.lease_deadline_us
            {
                harness
                    .artifact(&format!("{label}-renewed"), &current)
                    .await?;
                self.handover = Handover::Renewed;
            }
        }
        self.session = current;
        Ok(())
    }

    async fn correlate_handover(
        &mut self,
        harness: &Harness,
        label: &str,
        current: &Job,
    ) -> Result<()> {
        let pod = self.attempt.pod;
        let log_args = ["logs", &pod.name];
        let (generation, logs) =
            tokio::try_join!(harness.generation(&pod.worker), harness.hook(&log_args),)?;
        // Identical Hello frames preserve the durable capability timestamp.
        // The freshly rotated lease instead uses the handover time plus the
        // configured lease duration.
        let handed_over_us = current
            .lease_deadline_us
            .context("handed-over lease has no deadline")?
            - self.lease_duration_us;
        ensure!(
            generation > self.registration.generation
                && current.lease_id > self.session.lease_id
                && current.lease_deadline_us > self.session.lease_deadline_us,
            "handover must register a newer generation and extend the original lease: \
             before={:?} {:?}, after generation={generation} {current:?}",
            self.registration,
            self.session,
        );
        let disconnect =
            correlate_disconnect(&logs, &self.registration, handed_over_us, self.ttl_us)?;
        let registration = Registration {
            generation,
            token_not_before_us: disconnect.at_us,
            token_not_after_us: handed_over_us,
        };
        let after_gate = disconnect.at_us >= self.gate_us;
        harness
            .artifact(
                &format!("{label}-handover-{}", registration.generation),
                &json!({
                    "original_container": pod,
                    "dispatchers": self.dispatchers,
                    "withdrawal_observed_at_us": self.gate_us,
                    "target_token_ttl_us": self.ttl_us,
                    "previous_registration": self.registration,
                    "new_registration": registration,
                    "disconnect": disconnect,
                    "before": self.session,
                    "resumed": current,
                    "observed_at_us": now_us(),
                }),
            )
            .await?;
        // A valid rotation before withdrawal is not the drained-session
        // proof. Advance the lease and wait for the next expiry/renewal.
        self.handover = if after_gate {
            Handover::Resumed
        } else {
            Handover::WaitingForExpiry
        };
        self.registration = registration;
        Ok(())
    }
}

impl ExitWatch<'_> {
    async fn sample(&mut self, harness: &Harness) -> Result<()> {
        if self.observed.is_some() {
            return Ok(());
        }
        let pod = harness.pod().await?;
        pod.same_pod(self.original)?;
        let id = self.original.container()?;
        if pod.exit_matching(|exit| exit.container_id == id).is_some() {
            self.observed = Some((pod, time::Instant::now(), now_us()));
        } else {
            ensure!(
                pod.restarts <= self.original.restarts
                    && pod
                        .container
                        .as_deref()
                        .is_none_or(|container| container == id),
                "lost exact original container termination evidence: {pod:?}"
            );
        }
        Ok(())
    }

    async fn archive(&self, harness: &Harness) -> Result<bool> {
        let Some((pod, _, observed_at_us)) = &self.observed else {
            return Ok(false);
        };
        harness
            .artifact(&format!("{}-exit", self.label), pod)
            .await?;
        harness
            .artifact(
                &format!("{}-exit-observed", self.label),
                &json!({ "observed_at_us": observed_at_us }),
            )
            .await?;
        Ok(true)
    }

    async fn track(&mut self, harness: &Harness) -> Result<()> {
        while self.observed.is_none() {
            self.sample(harness).await?;
            if self.observed.is_none() {
                time::sleep(POLL).await;
            }
        }
        Ok(())
    }

    async fn wait(
        &mut self,
        harness: &Harness,
        case: Drain,
        still_drained_at_us: i64,
        report: &ReportTime,
    ) -> Result<()> {
        if self.observed.is_none() {
            time::timeout_at(report.exit_deadline(), self.track(harness))
                .await
                .context("timed out waiting for exact drained container termination after successful final report")??;
        }
        let (pod, observed_at, _) = self
            .observed
            .as_ref()
            .context("missing original container exit")?;
        report.check_exit(*observed_at)?;
        let id = self.original.container()?;
        let exit = pod
            .exit_matching(|exit| exit.container_id == id)
            .context("missing matching original container termination")?;
        ensure!(
            timestamp_us(&exit.finished_at)? + 1_000_000 >= still_drained_at_us,
            "the original container finished before the drain assertions completed: {exit:?}"
        );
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

#[derive(Serialize)]
struct Disconnect {
    at_us: i64,
    reason: &'static str,
}

fn correlate_disconnect(
    logs: &str,
    previous: &Registration,
    handed_over_us: i64,
    ttl_us: i64,
) -> Result<Disconnect> {
    let mut found = None;
    for event in log_events(logs, "worker session disconnected") {
        let at_us = timestamp_us(
            event["timestamp"]
                .as_str()
                .context("missing disconnect timestamp")?,
        )?;
        if at_us <= previous.token_not_before_us || at_us > handed_over_us {
            continue;
        }
        ensure!(
            found.is_none(),
            "multiple disconnects between {previous:?} and handover {handed_over_us}"
        );
        let reason = match event["fields"]["error"].as_str() {
            Some("worker session access token expired") => "worker access token expired locally",
            Some("worker session stream: Unavailable") => "dispatcher stream unavailable",
            _ => anyhow::bail!(
                "unexpected worker disconnect at {at_us} before handover {handed_over_us}"
            ),
        };
        // The token is acquired just before registration. The bounded window,
        // ordered registration and stable replicas distinguish expiry from
        // an early handover; the independent control checks the wire status.
        ensure!(
            ((previous.token_not_before_us + ttl_us - TOKEN_WINDOW_SLOP_US)
                ..=(previous.token_not_after_us + ttl_us + TOKEN_WINDOW_SLOP_US))
                .contains(&at_us)
                && handed_over_us - at_us <= MAX_RECONNECT_US,
            "target disconnected outside its token window or re-registered too late: \
             disconnect={at_us}, previous={previous:?}, handover={handed_over_us}, ttl_us={ttl_us}"
        );
        found = Some(Disconnect { at_us, reason });
    }
    found.with_context(|| {
        format!("no target disconnect between {previous:?} and handover {handed_over_us}")
    })
}

fn duration_us(duration: Duration) -> i64 {
    i64::try_from(duration.as_micros()).expect("fixture duration fits signed microseconds")
}

fn now_us() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000)
        .expect("current timestamp fits signed microseconds")
}

fn timestamp_us(timestamp: &str) -> Result<i64> {
    let nanos = OffsetDateTime::parse(timestamp, &Rfc3339)?.unix_timestamp_nanos();
    i64::try_from(nanos / 1_000).context("timestamp does not fit signed microseconds")
}

fn events<'a>(logs: &'a str, message: &'a str) -> impl Iterator<Item = Value> + 'a {
    log_events(logs, message).map(|mut event| event["fields"].take())
}

fn log_events<'a>(logs: &'a str, message: &'a str) -> impl Iterator<Item = Value> + 'a {
    logs.lines()
        .filter(move |line| line.contains(message))
        .filter_map(move |line| {
            // kubectl prefixes each dispatcher line with its Pod and container.
            let json = line.get(line.find('{')?..)?;
            let event: Value = serde_json::from_str(json).ok()?;
            (event["fields"]["message"].as_str() == Some(message)).then_some(event)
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

#[cfg(test)]
mod tests {
    use super::*;

    const TTL_US: i64 = 90_000_000;

    #[test]
    fn delayed_rpm_publication_cannot_extend_the_exit_deadline() -> Result<()> {
        let report = ReportTime::capture();
        let publication = report.observed + Duration::from_secs(60);
        // The watcher can buffer an exit before publication. An on-time exit
        // remains valid; a late exit cannot borrow time from publication.
        report.check_exit(report.observed + Duration::from_secs(44))?;
        let late_exit = publication - Duration::from_secs(5);
        let error = report
            .check_exit(late_exit)
            .expect_err("55s is past the report deadline");
        assert!(error.to_string().contains("report-relative exit deadline"));
        Ok(())
    }

    fn registration(generation: i64, timestamp: &str) -> Result<Registration> {
        let at_us = timestamp_us(timestamp)?;
        Ok(Registration {
            generation,
            token_not_before_us: at_us,
            token_not_after_us: at_us,
        })
    }

    fn unavailable(timestamp: &str) -> String {
        json!({
            "timestamp": timestamp,
            "fields": {
                "message": "worker session disconnected",
                "error": "worker session stream: Unavailable",
            },
        })
        .to_string()
    }

    #[test]
    fn handover_correlates_only_with_the_disconnect_in_its_own_token_window() -> Result<()> {
        let original = registration(12, "2026-12-29T10:00:00Z")?;
        let resumed = timestamp_us("2026-12-29T10:01:31Z")?;
        let prior = unavailable("2026-12-29T09:59:40Z");
        let expiry = unavailable("2026-12-29T10:01:30Z");
        let disconnect =
            correlate_disconnect(&format!("{prior}\n{expiry}"), &original, resumed, TTL_US)?;
        assert_eq!(disconnect.at_us, timestamp_us("2026-12-29T10:01:30Z")?);

        let premature = unavailable("2026-12-29T10:00:45Z");
        let error = correlate_disconnect(
            &format!("{premature}\n{expiry}"),
            &original,
            resumed,
            TTL_US,
        )
        .err()
        .context("a later expiry must not bless a premature handover")?;
        assert!(error.to_string().contains("outside its token window"));
        Ok(())
    }
}
