use std::{env, process::Stdio, time::Duration};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::{
    io::{AsyncBufReadExt, BufReader, Lines},
    process::{Child, ChildStdin, ChildStdout, Command},
    sync::{Mutex, mpsc},
    time::{Instant, sleep, timeout},
};
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Streaming, transport::Endpoint};
use uuid::Uuid;

use crate::wire::{
    AssignJob, BeginUploadRequest, CommitResultRequest, CommitResultStatus, ExecutionClass,
    Hardware, Heartbeat, Hello, JobFinished, JobOutcome, JobStarted, LeaseRenewed, Ready,
    SessionRequest, SessionResponse, SlotState, SlotStatus, session_request::Message as Request,
    session_response::Message as Reply, worker_gateway_client::WorkerGatewayClient,
};

use super::xml::Api;

#[path = "upload.rs"]
mod upload;

// Worker protocol v1: Session and leases, Revision 2, and Authentication and fencing.
const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const SESSION_REVISION: u32 = 2;
const CAPABILITY_METADATA_KEY: &str = "obsr-capability";

const RPC: Duration = Duration::from_secs(6);
const POLL: Duration = Duration::from_millis(300);
const HOOK: Duration = Duration::from_secs(15);
const WORKLOAD: Duration = Duration::from_secs(90);
const EXPIRY: Duration = Duration::from_secs(25);
const MAIN_PACKAGE: &str = "protocol-active";
const NEXT_PACKAGE: &str = "protocol-waiting";
static SERIAL: Mutex<()> = Mutex::const_new(());

fn hook(args: &[&str]) -> Result<Command> {
    let mut command = Command::new("bash");
    command
        .arg(env::var_os("OBSR_DRAIN_HOOK").context("OBSR_DRAIN_HOOK")?)
        .args(args)
        .kill_on_drop(true);
    Ok(command)
}

async fn call(args: &[&str]) -> Result<String> {
    let output = timeout(HOOK, hook(args)?.output())
        .await
        .with_context(|| format!("hook deadline: {args:?}"))?
        .with_context(|| format!("start {args:?}"))?;
    // Token command failures must not include its stdout or stderr in a report.
    ensure!(
        output.status.success(),
        "{args:?} failed ({}): {}",
        output.status,
        if args == ["protocol", "token"] {
            "(credential command output omitted)".into()
        } else {
            String::from_utf8_lossy(&output.stderr)
        }
    );
    Ok(String::from_utf8(output.stdout)?)
}

type Gateway = WorkerGatewayClient<tonic::transport::Channel>;

struct Replica {
    pod: String,
    gateway: Gateway,
    // Keep both handles so the tunnel is reaped on drop and stdout remains open.
    _forward: Child,
    _output: Lines<BufReader<ChildStdout>>,
}

impl Replica {
    async fn open(pod: &str) -> Result<Self> {
        let mut forward = hook(&["protocol", "forward", pod])?
            .stdout(Stdio::piped())
            .spawn()?;
        let mut output = BufReader::new(forward.stdout.take().context("forward stdout")?).lines();
        let line = timeout(RPC, output.next_line())
            .await??
            .context("port forward exited")?;
        let port: u16 = line
            .strip_prefix("Forwarding from 127.0.0.1:")
            .and_then(|address| address.split_once(" -> "))
            .context("port forward listen address")?
            .0
            .parse()?;
        let channel = Endpoint::from_shared(format!("http://127.0.0.1:{port}"))?
            .connect_timeout(RPC)
            .connect()
            .await
            .with_context(|| format!("connect to dispatcher pod {pod}"))?;
        Ok(Self {
            pod: pod.into(),
            gateway: Gateway::new(channel)
                .max_decoding_message_size(MAX_MESSAGE_BYTES)
                .max_encoding_message_size(MAX_MESSAGE_BYTES),
            _forward: forward,
            _output: output,
        })
    }

    async fn hold(&self) -> Result<Held> {
        // The hook waits on stdin and resumes in its EXIT trap. Let EOF, not
        // kill-on-drop, tear it down if the Rust case returns an error.
        let mut child = hook(&["protocol", "hold", &self.pod])?
            .kill_on_drop(false)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().context("replica hold stdin")?;
        let mut output =
            BufReader::new(child.stdout.take().context("replica hold stdout")?).lines();
        ensure!(
            timeout(RPC, output.next_line()).await??.as_deref() == Some("held"),
            "failed to suspend {}",
            self.pod
        );
        Ok(Held { child, stdin })
    }
}

struct Held {
    child: Child,
    stdin: ChildStdin,
}

impl Held {
    async fn release(self) -> Result<()> {
        let Self { mut child, stdin } = self;
        drop(stdin);
        ensure!(
            timeout(RPC, child.wait()).await??.success(),
            "resume dispatcher failed"
        );
        Ok(())
    }
}

fn authenticated<T>(body: T, bearer: &str) -> Result<tonic::Request<T>> {
    let mut request = tonic::Request::new(body);
    let mut value = format!("Bearer {bearer}").parse::<tonic::metadata::AsciiMetadataValue>()?;
    value.set_sensitive(true);
    request.metadata_mut().insert("authorization", value);
    Ok(request)
}

fn lease_request<T>(body: T, bearer: &str, cap: &str) -> Result<tonic::Request<T>> {
    let mut request = authenticated(body, bearer)?;
    let mut header = cap
        .parse::<tonic::metadata::AsciiMetadataValue>()
        .context("invalid capability metadata")?;
    header.set_sensitive(true);
    request
        .metadata_mut()
        .insert(CAPABILITY_METADATA_KEY, header);
    Ok(request)
}

struct Worker {
    id: String,
    session: String,
    generation: i64,
    heartbeat_interval: Duration,
    send: mpsc::Sender<SessionRequest>,
    replies: Streaming<SessionResponse>,
}

impl Worker {
    fn send(&self, message: Request) -> Result<()> {
        self.send
            .try_send(SessionRequest {
                message: Some(message),
            })
            .map_err(|_| anyhow::anyhow!("{} worker stream is closed or full", self.id))
    }

    fn ready(&self, slots: u32) -> Result<()> {
        self.send(Request::Ready(Ready {
            free_slots: slots,
            free: None,
        }))
    }

    fn heartbeat(&self, job: Option<&AssignJob>) -> Result<()> {
        let busy = job.map_or_else(
            || SlotStatus {
                state: SlotState::Idle.into(),
                ..Default::default()
            },
            |job| SlotStatus {
                slot: 0,
                state: SlotState::Busy.into(),
                job_id: job.job_id,
                attempt: job.attempt,
            },
        );
        self.send(Request::Heartbeat(Heartbeat {
            slots: vec![
                busy,
                SlotStatus {
                    slot: 1,
                    state: SlotState::Idle.into(),
                    ..Default::default()
                },
            ],
        }))
    }

    async fn reply(&mut self) -> Result<Reply> {
        timeout(RPC, self.replies.message())
            .await
            .with_context(|| format!("{} response deadline", self.id))??
            .and_then(|response| response.message)
            .context("worker stream ended without the expected response")
    }

    async fn assign(&mut self, id: u64) -> Result<AssignJob> {
        match self.reply().await? {
            Reply::AssignJob(job) if job.job_id == id => Ok(job),
            other => bail!(
                "{} expected AssignJob for {id}, got {}",
                self.id,
                reply_name(&other)
            ),
        }
    }

    fn started(&self, job: &AssignJob) -> Result<()> {
        self.send(Request::JobStarted(JobStarted {
            job_id: job.job_id,
            attempt: job.attempt,
            slot: 0,
        }))
    }

    async fn renew(&mut self, job: &mut AssignJob) -> Result<()> {
        let mut tick = tokio::time::interval(self.heartbeat_interval / 2);
        timeout(Duration::from_secs(45), async {
            loop {
                tokio::select! {
                    _ = tick.tick() => self.heartbeat(Some(job))?,
                    response = self.replies.message() => {
                        let Some(response) = response?.and_then(|frame| frame.message) else {
                            bail!("{} stream closed while waiting for ordered renewal", self.id);
                        };
                        let Reply::LeaseRenewed(renewed) = response else {
                            bail!("{} unexpected {} before ordered renewal", self.id, reply_name(&response));
                        };
                        return apply_renewal(job, renewed);
                    }
                }
            }
        }).await.context("no ordered LeaseRenewed after Ready(0)")?
    }

    async fn no_assignment(
        &mut self,
        job: &mut AssignJob,
        duration: Duration,
        observer: &DrainObserver<'_>,
    ) -> Result<()> {
        let mut heartbeat = tokio::time::interval(self.heartbeat_interval / 2);
        let mut sample = tokio::time::interval(POLL);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        sample.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let until = Instant::now() + duration;
        loop {
            tokio::select! {
                () = tokio::time::sleep_until(until) => return Ok(()),
                _ = heartbeat.tick() => self.heartbeat(Some(job))?,
                _ = sample.tick() => observer.building_withdrawn(&self.id).await?,
                response = self.replies.message() => {
                    let Some(response) = response?.and_then(|frame| frame.message) else {
                        bail!("{} stream closed while draining an active lease", self.id);
                    };
                    let Reply::LeaseRenewed(renewed) = response else {
                        bail!("{} unexpected {} after the zero fence", self.id, reply_name(&response));
                    };
                    apply_renewal(job, renewed)?;
                }
            }
        }
    }
}

struct DrainObserver<'a> {
    api: &'a Api,
    away: &'a str,
    down: &'a str,
}

impl DrainObserver<'_> {
    async fn building_withdrawn(&self, id: &str) -> Result<()> {
        let xml = self.api.snapshot(&format!("{id}-draining")).await?;
        xml.withdrawn(id)?;
        ensure!(
            xml.building(id, MAIN_PACKAGE)
                && !xml.away(id)
                && !xml.down(id)
                && xml.away(self.away)
                && xml.down(self.down),
            "withdrawal lost building or changed away/down controls: {xml:?}"
        );
        Ok(())
    }
}

fn reply_name(reply: &Reply) -> &'static str {
    match reply {
        Reply::Welcome(_) => "Welcome",
        Reply::AssignJob(_) => "AssignJob",
        Reply::LeaseRenewed(_) => "LeaseRenewed",
        Reply::CancelJob(_) => "CancelJob",
        Reply::Sysrq(_) => "Sysrq",
        Reply::Drain(_) => "Drain",
        Reply::UpgradeRequired(_) => "UpgradeRequired",
    }
}

fn apply_renewal(job: &mut AssignJob, renewed: LeaseRenewed) -> Result<()> {
    ensure!(
        (renewed.job_id, renewed.attempt, renewed.lease_id)
            == (job.job_id, job.attempt, job.lease_id)
            && renewed.lease_expires_at > job.lease_expires_at
            && !renewed.capability_token.is_empty(),
        "heartbeat must advance the original lease {}/{}/{} without changing ownership",
        job.job_id,
        job.attempt,
        job.lease_id
    );
    job.lease_expires_at = renewed.lease_expires_at;
    job.capability_token = renewed.capability_token;
    Ok(())
}

#[derive(Debug, Deserialize)]
struct Hint {
    session: String,
    accepting: bool,
}

#[derive(Debug, Deserialize)]
struct HeartbeatDocument {
    session: String,
    generation: i64,
    accepting: bool,
}

#[derive(Debug)]
struct Intake {
    heartbeat: Option<HeartbeatDocument>,
    hint: Option<Hint>,
    observed_heartbeat: String,
}

impl Intake {
    fn confirms(&self, worker: &Worker, accepting: bool) -> bool {
        self.heartbeat.as_ref().is_some_and(|heartbeat| {
            heartbeat.generation == worker.generation && heartbeat.session == worker.session
        }) && self
            .hint
            .as_ref()
            .is_some_and(|hint| hint.session == worker.session && hint.accepting == accepting)
    }
}

#[derive(Debug, sqlx::FromRow)]
struct JobRow {
    id: i64,
    attempt: i32,
    lease_id: Option<i64>,
    committed_lease_id: Option<i64>,
    session_id: Option<String>,
    state: String,
    result: Option<String>,
}

impl JobRow {
    fn owns(&self, worker: &Worker, job: &AssignJob) -> Result<()> {
        ensure!(
            u64::try_from(self.id)? == job.job_id
                && u32::try_from(self.attempt)? == job.attempt
                && self.lease_id.and_then(|lease| u64::try_from(lease).ok()) == Some(job.lease_id)
                && self.session_id.as_deref() == Some(worker.session.as_str())
                && self.state == "building",
            "job is not in its original building lease: {self:?}"
        );
        Ok(())
    }
}

struct Lab {
    api: Api,
    db: PgPool,
    bearer: String,
    a: Replica,
    b: Replica,
}

impl Lab {
    async fn open() -> Result<Self> {
        let pods = call(&["protocol", "dispatchers"]).await?;
        let mut names = pods.lines();
        let a = names.next().context("missing first dispatcher pod")?;
        let b = names.next().context("missing second dispatcher pod")?;
        ensure!(
            a != b && names.next().is_none(),
            "expected exactly two distinct dispatcher pods"
        );
        let (a, b) = tokio::try_join!(Replica::open(a), Replica::open(b))?;
        let db = PgPoolOptions::new()
            .max_connections(2)
            .acquire_timeout(RPC)
            .connect(&env::var("OBSR_DRAIN_DATABASE_URL").context("OBSR_DRAIN_DATABASE_URL")?)
            .await
            .context("connect to owned fixture database")?;
        let bearer = call(&["protocol", "token"]).await?;
        Ok(Self {
            api: Api::from_env().await?,
            db,
            bearer: bearer.trim().into(),
            a,
            b,
        })
    }

    async fn worker(&self, replica: &Replica, id: &str) -> Result<Worker> {
        let (send, rx) = mpsc::channel(8);
        send.try_send(SessionRequest {
            message: Some(Request::Hello(Hello {
                worker_id: id.into(),
                pool: "qa-drain-protocol".into(),
                hostarch: "x86_64".into(),
                buildarch: vec!["x86_64".into()],
                hardware: Some(Hardware {
                    processors: 2,
                    jobs: 2,
                    ..Default::default()
                }),
                sandbox: "kvm".into(),
                worker_version: "1.0.0".into(),
                protocol_revision: SESSION_REVISION,
                slots: 2,
                execution_class: ExecutionClass::Kvm.into(),
                ..Default::default()
            })),
        })
        .map_err(|_| anyhow::anyhow!("worker Hello enqueue failed"))?;
        let mut replies = timeout(
            RPC,
            replica
                .gateway
                .clone()
                .session(authenticated(ReceiverStream::new(rx), &self.bearer)?),
        )
        .await
        .with_context(|| format!("open worker on {}", replica.pod))??
        .into_inner();
        let Some(Reply::Welcome(welcome)) = timeout(RPC, replies.message())
            .await??
            .and_then(|frame| frame.message)
        else {
            bail!("{} did not send Welcome for {id}", replica.pod);
        };
        ensure!(
            welcome.protocol_revision == SESSION_REVISION && welcome.heartbeat_interval == 3,
            "wrong fixture revision or heartbeat settings on {}",
            replica.pod
        );
        let generation = timeout(
            RPC,
            sqlx::query_scalar("SELECT component_registration FROM workers WHERE worker_id = $1")
                .bind(id)
                .fetch_one(&self.db),
        )
        .await??;
        Ok(Worker {
            id: id.into(),
            session: welcome.session_id,
            generation,
            heartbeat_interval: Duration::from_secs(welcome.heartbeat_interval.into()),
            send,
            replies,
        })
    }

    async fn intake(&self, id: &str, generation: i64) -> Result<Intake> {
        let raw = call(&["protocol", "state", id, &generation.to_string()]).await?;
        let mut lines = raw.lines();
        let heartbeat = lines.next().context("missing heartbeat GET result")?;
        let hint = lines
            .next()
            .context("missing generation intake GET result")?;
        Ok(Intake {
            heartbeat: (!heartbeat.is_empty())
                .then(|| serde_json::from_str(heartbeat))
                .transpose()?,
            hint: (!hint.is_empty())
                .then(|| serde_json::from_str(hint))
                .transpose()?,
            observed_heartbeat: heartbeat.into(),
        })
    }

    async fn accepting(
        &self,
        worker: &Worker,
        accepting: bool,
        job: Option<&AssignJob>,
    ) -> Result<Intake> {
        timeout(RPC, async {
            loop {
                worker.heartbeat(job)?;
                let state = self.intake(&worker.id, worker.generation).await?;
                if state.confirms(worker, accepting) {
                    return Ok(state);
                }
                sleep(POLL).await;
            }
        })
        .await
        .with_context(|| {
            format!(
                "{} generation {} did not advertise accepting={accepting}",
                worker.id, worker.generation
            )
        })?
    }

    async fn row(&self, project: &str, package: &str) -> Result<Option<JobRow>> {
        Ok(timeout(RPC, sqlx::query_as(
            "SELECT j.id, j.attempt, j.lease_id, j.committed_lease_id, j.session_id, j.state, j.result
             FROM build_jobs j JOIN repositories r ON r.id = j.repository_id
             JOIN projects p ON p.id = r.project_id
             WHERE p.name = $1 AND j.package_name = $2 AND j.arch = 'x86_64'
             ORDER BY j.id DESC LIMIT 1",
        ).bind(project).bind(package).fetch_optional(&self.db)).await??)
    }

    async fn queued(&self, project: &str, package: &str) -> Result<JobRow> {
        timeout(WORKLOAD, async {
            loop {
                if let Some(row) = self.row(project, package).await? {
                    ensure!(
                        row.state == "scheduled" && row.attempt == 0 && row.lease_id.is_none(),
                        "{project}/{package} already has a persisted claim: {row:?}"
                    );
                    return Ok(row);
                }
                sleep(POLL).await;
            }
        })
        .await
        .with_context(|| format!("no scheduled row for {project}/{package}"))?
    }

    async fn commit(&self, replica: &Replica, worker: &Worker, job: &AssignJob) -> Result<()> {
        // Workers treat the assignment's capability as an opaque credential.
        let cap = job.capability_token.as_str();
        let begin = lease_request(
            BeginUploadRequest {
                job_id: job.job_id,
                attempt: job.attempt,
            },
            &self.bearer,
            cap,
        )?;
        let target = timeout(RPC, replica.gateway.clone().begin_upload(begin))
            .await
            .context("BeginUpload deadline")?
            .map_err(|status| anyhow::anyhow!("BeginUpload failed: {}", status.code()))?
            .into_inner();
        let staged = timeout(RPC, upload::stage_logfile(&target, cap))
            .await
            .context("stage logfile deadline")??;
        let request = lease_request(
            CommitResultRequest {
                job_id: job.job_id,
                attempt: job.attempt,
                lease_id: job.lease_id,
                outcome: JobOutcome::Failed.into(),
                files: vec![staged],
                ..Default::default()
            },
            &self.bearer,
            cap,
        )?;
        let response = timeout(RPC, replica.gateway.clone().commit_result(request))
            .await
            .context("CommitResult deadline")?
            .map_err(|status| anyhow::anyhow!("CommitResult failed: {}", status.code()))?
            .into_inner();
        ensure!(
            response.status == i32::from(CommitResultStatus::Accepted),
            "result not accepted for lease {}: status {}",
            job.lease_id,
            response.status
        );
        worker.send(Request::JobFinished(JobFinished {
            job_id: job.job_id,
            attempt: job.attempt,
            outcome: JobOutcome::Failed.into(),
            committed: true,
        }))
    }
}

fn worker_id(case: &str) -> String {
    format!("qa-drain-{case}-{}", Uuid::new_v4().simple())
}

pub(super) async fn prove_token_expiry() -> Result<()> {
    let lab = Lab::open().await?;
    let mut observer = lab.worker(&lab.b, &worker_id("expiry-control")).await?;
    // No Ready, active lease, or concurrent session for this identity: the
    // raw terminal status distinguishes token expiry from a transport close.
    let mut interval = tokio::time::interval(observer.heartbeat_interval);
    let status = timeout(Duration::from_secs(110), async {
        loop {
            tokio::select! {
                _ = interval.tick() => observer.heartbeat(None)?,
                frame = observer.replies.message() => match frame {
                    Err(status) => return Ok::<_, anyhow::Error>(status),
                    Ok(_) => bail!("unexpected frame or EOF on the token-expiry control stream"),
                }
            }
        }
    })
    .await
    .context("short-lived control session did not expire")??;
    ensure!(
        status.code() == tonic::Code::Unavailable && status.message() == "worker session expired",
        "unexpected terminal status on the token-expiry control stream: {}",
        status.code()
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires the disposable worker-drain kind lab"]
async fn ready_zero_with_spare_slot_preserves_lease() -> Result<()> {
    let _serial = SERIAL.lock().await;
    let lab = Lab::open().await?;
    let project = format!("obsr-e2e:qa-drain-{}", Uuid::new_v4().simple());
    let result = active_case(&lab, &project).await;
    let cleanup = async {
        call(&["lifecycle", "delete", &project]).await?;
        timeout(HOOK, async {
            loop {
                let remaining: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM build_jobs j JOIN repositories r ON r.id = j.repository_id
                        JOIN projects p ON p.id = r.project_id
                        WHERE p.name = $1 AND p.deleted_at IS NULL
                            AND j.state IN ('scheduled', 'dispatched', 'building')
                    )",
                )
                .bind(&project)
                .fetch_one(&lab.db)
                .await?;
                if !remaining {
                    return Ok::<_, anyhow::Error>(());
                }
                sleep(POLL).await;
            }
        })
        .await
        .context("deletion left runnable protocol fixture jobs")?
    }
    .await;
    match (result, cleanup) {
        (result, Ok(())) => result,
        (Ok(()), Err(cleanup)) => Err(cleanup).context("delete protocol fixture"),
        (Err(error), Err(cleanup)) => {
            Err(error.context(format!("fixture cleanup also failed: {cleanup:#}")))
        }
    }
}

async fn active_case(lab: &Lab, project: &str) -> Result<()> {
    let id = worker_id("active");
    let label = |stage| format!("{id}-{stage}");
    let away = worker_id("away");
    let down = worker_id("down");
    // Registration alone creates a known worker but cannot create liveness.
    // A disabled registered worker supplies the independent away control.
    drop(lab.worker(&lab.b, &down).await?);
    drop(lab.worker(&lab.b, &away).await?);
    call(&[
        "lifecycle",
        "worker-availability",
        "disable",
        &away,
        "qa-drain-control",
    ])
    .await?;
    let observer = DrainObserver {
        api: &lab.api,
        away: &away,
        down: &down,
    };
    let baseline = lab.api.snapshot(&label("baseline")).await?.clients;
    call(&["lifecycle", "project-vm", project]).await?;
    call(&["lifecycle", "submit", project, MAIN_PACKAGE, "fast"]).await?;
    let first = lab.queued(project, MAIN_PACKAGE).await?;
    let mut a = lab.worker(&lab.a, &id).await?;
    a.ready(2)?;
    let mut job = a.assign(first.id.try_into()?).await?;
    a.started(&job)?;
    a.ready(1)?;
    timeout(RPC, async {
        loop {
            a.heartbeat(Some(&job))?;
            let before = lab.api.snapshot(&label("spare-slot")).await?;
            if before.idle(&id) && before.building(&id, MAIN_PACKAGE) {
                ensure!(
                    before.clients == baseline + 2,
                    "expected separate building and idle clients"
                );
                return Ok::<_, anyhow::Error>(());
            }
            sleep(POLL).await;
        }
    })
    .await
    .context("expected a building and idle entry for the partially occupied worker")??;

    a.ready(0)?;
    a.renew(&mut job).await?;
    let after = lab.api.snapshot(&label("zero-building")).await?;
    after.withdrawn(&id)?;
    ensure!(
        !after.away(&id)
            && !after.down(&id)
            && after.building(&id, MAIN_PACKAGE)
            && after.clients == baseline + 1
            && after.away(&away)
            && after.down(&down),
        "Ready(0) changed worker liveness, removed its active building entry or miscounted clients"
    );
    lab.accepting(&a, false, Some(&job)).await?;
    lab.row(project, MAIN_PACKAGE)
        .await?
        .context("active job disappeared")?
        .owns(&a, &job)?;

    // Publish the competing job only after the gRPC renewal has acknowledged
    // the zero in stream order. The new queue wakeup can race scans on either
    // replica, but no pre-fence scan could have selected this job.
    let submit = async {
        call(&["lifecycle", "submit", project, NEXT_PACKAGE, "fast"]).await?;
        lab.queued(project, NEXT_PACKAGE).await
    };
    tokio::pin!(submit);
    let second = tokio::select! {
        row = &mut submit => row?,
        outcome = a.no_assignment(&mut job, WORKLOAD + HOOK, &observer) => {
            outcome?;
            bail!("second package did not reach the queue");
        }
    };
    a.no_assignment(&mut job, Duration::from_secs(4), &observer)
        .await?;
    let unclaimed = lab.queued(project, NEXT_PACKAGE).await?;
    ensure!(
        second.id == unclaimed.id,
        "queued job was unexpectedly replaced"
    );
    lab.row(project, MAIN_PACKAGE)
        .await?
        .context("active job disappeared")?
        .owns(&a, &job)?;

    let mut b = lab.worker(&lab.b, &worker_id("control")).await?;
    b.ready(1)?;
    // Leave the offer unread until the second replica has durably claimed it.
    // A pre-fence claim is allowed to reach the worker after it publishes zero.
    // The controlled client rejects that offer without sending JobStarted.
    let claimed = async {
        timeout(RPC, async {
            loop {
                let row = lab
                    .row(project, NEXT_PACKAGE)
                    .await?
                    .context("probe disappeared")?;
                if row.state == "dispatched" {
                    ensure!(
                        row.session_id.as_deref() == Some(b.session.as_str()),
                        "wrong claimant: {row:?}"
                    );
                    return Ok::<_, anyhow::Error>(row);
                }
                sleep(POLL).await;
            }
        })
        .await
        .context("second replica did not durably claim the probe")?
    };
    let claimed = tokio::select! {
        row = claimed => row?,
        outcome = a.no_assignment(&mut job, RPC * 2, &observer) => {
            outcome?;
            bail!("second replica did not dispatch the waiting job");
        }
    };
    b.ready(0)?;
    let alternative = b.assign(second.id.try_into()?).await?;
    ensure!(
        alternative.attempt == 1
            && claimed.attempt == 1
            && claimed.lease_id == Some(alternative.lease_id.try_into()?),
        "the draining worker consumed an attempt or changed the offered lease"
    );
    lab.accepting(&b, false, None).await?;
    b.send(Request::JobFinished(JobFinished {
        job_id: alternative.job_id,
        attempt: alternative.attempt,
        outcome: JobOutcome::Badhost.into(),
        committed: false,
    }))?;
    let released = async {
        timeout(RPC, async {
            loop {
                let row = lab
                    .row(project, NEXT_PACKAGE)
                    .await?
                    .context("probe disappeared")?;
                if row.state == "scheduled" {
                    ensure!(
                        row.attempt == 1
                            && row.lease_id.is_none()
                            && row.committed_lease_id.is_none()
                            && row.result.is_none(),
                        "late offer was not cleanly released: {row:?}"
                    );
                    return Ok::<_, anyhow::Error>(());
                }
                ensure!(
                    row.state == "dispatched",
                    "late offer unexpectedly executed: {row:?}"
                );
                sleep(POLL).await;
            }
        })
        .await
        .context("late offer lease was not released")?
    };
    tokio::select! {
        outcome = released => outcome?,
        outcome = a.no_assignment(&mut job, RPC * 2, &observer) => {
            outcome?;
            bail!("late offer did not return to the queue");
        }
    }
    lab.commit(&lab.a, &a, &job).await?;
    timeout(RPC, async {
        loop {
            let last = lab.api.snapshot(&label("last-report")).await?;
            last.withdrawn(&id)?;
            if !last.building(&id, MAIN_PACKAGE) {
                let row = lab
                    .row(project, MAIN_PACKAGE)
                    .await?
                    .context("settled job missing")?;
                ensure!(
                    u64::try_from(row.id)? == job.job_id
                        && u32::try_from(row.attempt)? == job.attempt
                        && row.committed_lease_id == Some(job.lease_id.try_into()?)
                        && row.result.as_deref() == Some("failed")
                        && matches!(row.state.as_str(), "finished" | "done"),
                    "original attempt vanished from XML without settling its result: {row:?}"
                );
                return Ok::<_, anyhow::Error>(());
            }
            a.heartbeat(None)?;
            sleep(POLL).await;
        }
    })
    .await
    .context("completed original lease still building in XML")??;
    Ok(())
}

#[derive(Clone, Copy)]
enum Close {
    QueueZero,
    DropZero,
    Crash,
}

async fn close_case(how: Close, name: &str) -> Result<()> {
    let _serial = SERIAL.lock().await;
    let lab = Lab::open().await?;
    let id = worker_id(name);
    let baseline = lab.api.snapshot(&format!("{id}-baseline")).await?.clients;
    let worker = lab.worker(&lab.a, &id).await?;
    worker.ready(2)?;
    lab.accepting(&worker, true, None).await?;
    let before = lab.api.snapshot(&format!("{id}-accepting")).await?;
    ensure!(
        before.idle(&id) && before.clients == baseline + 1,
        "worker was never idle"
    );
    let generation = worker.generation;
    let session = worker.session.clone();
    match how {
        Close::QueueZero => worker.ready(0)?,
        // Deliberately sever the transport without ever putting the final
        // zero on the outgoing stream. Only disconnect cleanup can revoke it.
        Close::DropZero => {}
        Close::Crash => {
            worker.heartbeat(None)?;
            lab.accepting(&worker, true, None).await?;
            call(&["protocol", "crash", &lab.a.pod]).await?;
        }
    }
    drop(worker);

    let crashed = matches!(how, Close::Crash);
    if crashed {
        let state = lab.intake(&id, generation).await?;
        ensure!(
            state.heartbeat.is_some() && state.hint.as_ref().is_some_and(|hint| hint.accepting),
            "replica crash must leave its positive presence to expire naturally: {state:?}"
        );
        let xml = lab.api.snapshot(&format!("{id}-before-expiry")).await?;
        ensure!(
            xml.idle(&id),
            "crash must not synchronously remove idle presence"
        );
    }
    let cleanup_deadline = Instant::now() + RPC;
    timeout(EXPIRY, async {
        loop {
            let state = lab.intake(&id, generation).await?;
            let xml = lab.api.snapshot(&format!("{id}-closing")).await?;
            if crashed {
                ensure!(
                    state.hint.as_ref().is_none_or(|hint| hint.accepting),
                    "disconnect cleanup ran in the crash case: {state:?}"
                );
                if state.hint.is_none() && state.heartbeat.is_none() && xml.down(&id) {
                    ensure!(
                        !xml.away(&id) && !xml.idle(&id) && xml.clients == baseline,
                        "TTL expiration must be down, not away or idle"
                    );
                    return Ok(());
                }
            } else {
                let revoked = state
                    .hint
                    .as_ref()
                    .is_some_and(|hint| hint.session == session && !hint.accepting);
                if revoked || Instant::now() >= cleanup_deadline {
                    ensure!(
                        state.heartbeat.is_some(),
                        "disconnect incorrectly expired liveness"
                    );
                    xml.withdrawn(&id)?;
                    ensure!(
                        !xml.away(&id) && !xml.down(&id) && xml.clients == baseline,
                        "closed worker changed liveness or is still counted as a client"
                    );
                    ensure!(
                        revoked,
                        "disconnect did not revoke the registered generation: {state:?}"
                    );
                    return Ok(());
                }
            }
            sleep(POLL).await;
        }
    })
    .await
    .with_context(|| format!("{id} did not reach its required close/expiry state"))??;
    if crashed {
        call(&["protocol", "recovery"]).await?;
    }
    Ok(())
}

#[tokio::test]
#[ignore = "requires the disposable worker-drain kind lab"]
async fn immediate_close_after_zero() -> Result<()> {
    close_case(Close::QueueZero, "immediate").await
}

#[tokio::test]
#[ignore = "requires the disposable worker-drain kind lab"]
async fn dropped_final_zero_is_revoked_by_disconnect() -> Result<()> {
    close_case(Close::DropZero, "dropped").await
}

#[tokio::test]
#[ignore = "requires the disposable worker-drain kind lab"]
async fn crashed_replica_expires_without_disconnect_cleanup() -> Result<()> {
    close_case(Close::Crash, "crash").await
}

#[tokio::test]
#[ignore = "requires the disposable worker-drain kind lab"]
async fn generations_fence_delayed_intake_across_replicas() -> Result<()> {
    let _serial = SERIAL.lock().await;
    let lab = Lab::open().await?;
    let id = worker_id("generation");
    let label = |stage| format!("{id}-{stage}");
    let baseline = lab.api.snapshot(&label("baseline")).await?.clients;
    let old = lab.worker(&lab.a, &id).await?;
    old.ready(2)?;
    let observed = lab.accepting(&old, true, None).await?;
    ensure!(
        observed.heartbeat.as_ref().is_some_and(|doc| doc.accepting),
        "old stream did not publish a positive heartbeat: {observed:?}"
    );
    ensure!(
        lab.api.snapshot(&label("old-idle")).await?.idle(&id),
        "old replica never became idle"
    );

    let held = lab.a.hold().await?;
    let new = lab.worker(&lab.b, &id).await?;
    ensure!(
        new.generation > old.generation && new.session != old.session,
        "cross-replica reconnect must advance the registration generation"
    );
    lab.accepting(&new, false, None).await?;
    // Replay the observed heartbeat to model an old write arriving late, not
    // a frame on the canceled stream. This does not touch either readiness key.
    call(&[
        "protocol",
        "replay-observed-heartbeat",
        &id,
        &observed.observed_heartbeat,
    ])
    .await?;
    let stale = lab.intake(&id, new.generation).await?;
    ensure!(
        stale
            .heartbeat
            .as_ref()
            .is_some_and(|heartbeat| heartbeat.generation == old.generation
                && heartbeat.session == old.session
                && heartbeat.accepting)
            && stale
                .hint
                .as_ref()
                .is_none_or(|hint| hint.session == new.session && !hint.accepting),
        "expected only the old heartbeat to advertise capacity: {stale:?}"
    );
    let before = lab
        .api
        .snapshot(&label("stale-positive-before-ready"))
        .await?;
    ensure!(
        before.down(&id) && !before.idle(&id) && before.clients == baseline,
        "old heartbeat leaked into the new registration"
    );
    lab.accepting(&new, false, None).await?;
    lab.api
        .snapshot(&label("new-heartbeat-before-ready"))
        .await?
        .withdrawn(&id)?;
    new.ready(2)?;
    lab.accepting(&new, true, None).await?;
    drop(old);
    held.release().await?;

    // The real old actor performs its EOF/supersession withdrawal only after
    // the new Ready has been observed; its write must stay on its own key.
    let old_generation = observed
        .heartbeat
        .context("old heartbeat missing")?
        .generation;
    timeout(RPC, async {
        loop {
            let old_state = lab.intake(&id, old_generation).await?;
            if old_state.hint.is_some_and(|hint| !hint.accepting) {
                return Ok::<_, anyhow::Error>(());
            }
            sleep(POLL).await;
        }
    })
    .await
    .context("did not observe the actual delayed withdrawal on the old generation")??;
    // Do not refresh B between the old withdrawal and this observation: a
    // refresh could repair an incorrectly overwritten current hint.
    let current = lab.intake(&id, new.generation).await?;
    ensure!(
        current.confirms(&new, true),
        "old withdrawal clobbered current intake: {current:?}"
    );
    let after = lab
        .api
        .snapshot(&label("old-withdrawal-after-new-ready"))
        .await?;
    ensure!(
        after.idle(&id) && after.clients == baseline + 1,
        "old withdrawal hid the new idle worker"
    );
    Ok(())
}
