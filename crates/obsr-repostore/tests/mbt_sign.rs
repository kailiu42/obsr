//! Replay M2 signing events against PostgreSQL, RPM, Arch, APK and the importer.

#[path = "mbt_sign/fixture.rs"]
mod fixture;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read as _};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use flate2::bufread::GzDecoder;
use obsr_db::lease::Claim;
use obsr_db::sign::{
    PgSignTaskQueue, SignDeferral, SignTask, SignTaskError, SignedFormat, SignedOutputs,
};
use obsr_db::testing::{TransitionRecorder, expire_sign_task_lease};
use obsr_filestore::layout::RepoLayout;
use obsr_repostore::signing::steps::{
    self, Preparation, Prepared, StepError, Task, WrittenOutputs,
};
use obsr_storage_client::sign::SignClient;
use obsr_storage_client::sign::apk::ApkPublicKey;
use obsr_storage_client::sign::openpgp::{Detached, DigestReady, SigParams, Signed};
use obsr_storage_client::sign::proto::SignatureType;
use obsr_storage_client::sign::testing::{Fault, TestSigner};
use pgp::composed::{Deserializable, DetachedSignature};
use quint_connect::runner::{self, RunConfig};
use quint_connect::{Config, Driver, State, Step, switch};
use rpm::PackageMetadata;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;
use tonic::Code;

use fixture::{Fixture, Job, PROJECT};

const LEASE_TICKS: u8 = 2;
const STEP_TIMEOUT: Duration = Duration::from_secs(10);

#[test]
fn sign_traces() -> Result<()> {
    let seed = std::env::var("QUINT_SEED").unwrap_or_else(|_| "0x4f425352".into());
    let max_samples = std::env::var("OBSR_MBT_TRACES")
        .unwrap_or_else(|_| "50".into())
        .parse::<usize>()
        .context("invalid OBSR_MBT_TRACES")?;
    ensure!(max_samples > 0, "OBSR_MBT_TRACES must be positive");
    eprintln!("QUINT_SEED={seed} OBSR_MBT_TRACES={max_samples}");
    let replayed = Cell::new(0);
    runner::run_test(
        Replay {
            runtime: Builder::new_current_thread().enable_all().build()?,
            trace: None,
            replayed: &replayed,
        },
        runner::Config {
            test_name: "sign MBT".into(),
            gen_config: RunConfig {
                spec: concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../spec/publish/sign_mbt.qnt"
                )
                .into(),
                main: Some("sign_mbt".into()),
                init: Some("replayInit".into()),
                step: Some("replayStep".into()),
                max_samples: Some(max_samples),
                max_steps: Some(40),
                seed,
            },
        },
    )?;
    ensure!(
        replayed.get() == max_samples,
        "expected {max_samples} traces, replayed {}",
        replayed.get()
    );
    Ok(())
}

#[tokio::test]
async fn detached_attempt_race() -> Result<()> {
    private_attempt_race(SignedFormat::Arch).await
}

#[tokio::test]
async fn apk_attempt_race() -> Result<()> {
    private_attempt_race(SignedFormat::Apk).await
}

async fn private_attempt_race(format: SignedFormat) -> Result<()> {
    let mut trace = Trace::new(format).await?;
    for (kind, i) in [
        ("Claim", 1),
        ("Tick", 1),
        ("Tick", 1),
        ("Reap", 1),
        ("Claim", 2),
        ("WriteBack", 1),
        ("Complete", 1),
    ] {
        trace
            .step(&Event {
                kind: kind.into(),
                i,
                j: 2,
            })
            .await?;
    }
    let projection = trace.project().await?;
    let job = projection.jobs.get(&2).context("companion job")?;
    ensure!(
        job.staged == BTreeMap::from([(1, BTreeSet::from([1]))])
            && job.winner == 0
            && job.status == "signing",
        "stale CAS committed: {job:?}"
    );
    ensure!(
        !steps::import_one(trace.fixture.store()).await?,
        "import used uncommitted outputs"
    );
    for (kind, i) in [("WriteBack", 2), ("Complete", 2), ("Import", 1)] {
        trace
            .step(&Event {
                kind: kind.into(),
                i,
                j: 2,
            })
            .await?;
    }
    let projection = trace.project().await?;
    let job = projection.jobs.get(&2).context("companion job")?;
    ensure!(
        job.winner == 2
            && job.linked_attempt == 2
            && job.archive == "success"
            && job.linked == BTreeSet::from([1]),
        "not the verified winner: {job:?}"
    );
    trace.fixture.close().await;
    Ok(())
}

struct Replay<'run> {
    runtime: Runtime,
    trace: Option<Trace>,
    replayed: &'run Cell<usize>,
}

impl Replay<'_> {
    fn close(&mut self) {
        if let Some(trace) = self.trace.take() {
            drop((trace.executors, trace.signers));
            self.runtime.block_on(trace.fixture.close());
        }
    }
}

impl Drop for Replay<'_> {
    fn drop(&mut self) {
        self.close();
    }
}

impl Driver for Replay<'_> {
    type State = Projection;

    fn config() -> Config {
        Config {
            state: &["state"],
            ..Config::default()
        }
    }

    fn step(&mut self, step: &Step) -> Result<()> {
        if matches!(step.action_taken.as_str(), "replayInit" | "init") {
            self.close();
            let format = if self.replayed.get().is_multiple_of(2) {
                SignedFormat::Arch
            } else {
                SignedFormat::Apk
            };
            self.trace = Some(self.runtime.block_on(Trace::new(format))?);
            self.replayed.set(self.replayed.get() + 1);
            return Ok(());
        }
        let trace = self.trace.as_mut().context("trace did not initialize")?;
        switch!(step {
            ReplayEvent(e: Event) => {
                self.runtime
                    .block_on(async { timeout(STEP_TIMEOUT, trace.step(&e)).await })
                    .with_context(|| format!("timed out during {e:?}"))?
                    .with_context(|| format!("replaying {e:?}"))?;
            }
            Idle => {}
        })
    }
}

#[derive(Debug, Deserialize)]
struct Event {
    kind: String,
    i: usize,
    j: usize,
}

#[derive(Debug, Eq, PartialEq, Deserialize)]
struct Projection {
    jobs: BTreeMap<usize, JobView>,
    executors: BTreeMap<usize, ExecutorView>,
    signers: BTreeSet<usize>,
    backend: bool,
}

impl State<Replay<'_>> for Projection {
    fn from_driver(driver: &Replay<'_>) -> Result<Self> {
        let trace = driver.trace.as_ref().context("trace did not initialize")?;
        driver.runtime.block_on(trace.project())
    }
}

#[derive(Debug, Eq, PartialEq, Deserialize)]
struct ExecutorView {
    stage: String,
    job: usize,
    attempt: i32,
    file: usize,
}

#[derive(Debug, Eq, PartialEq, Deserialize)]
#[serde(from = "SignJob")]
struct JobView {
    status: String,
    task: String,
    attempt: i32,
    deferrals: i32,
    live: bool,
    signed: BTreeSet<usize>,
    staged: BTreeMap<i32, BTreeSet<usize>>,
    winner: i32,
    archive: String,
    linked: BTreeSet<usize>,
    linked_attempt: i32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignJob {
    status: String,
    task: String,
    attempt: i32,
    deferrals: i32,
    lease: u8,
    signed: BTreeSet<usize>,
    staged: BTreeMap<i32, BTreeSet<usize>>,
    winner: i32,
    archive: String,
    linked: BTreeSet<usize>,
    linked_attempt: i32,
}

impl From<SignJob> for JobView {
    fn from(mut row: SignJob) -> Self {
        // The importer retires the sealed input; recovery can also collect
        // cancelled jobs. Only the linked inodes remain observable afterwards.
        if matches!(row.status.as_str(), "done" | "cancelled") {
            row.signed.clear();
            row.staged.clear();
        }
        Self {
            status: row.status,
            task: row.task,
            attempt: row.attempt,
            deferrals: row.deferrals,
            live: row.lease != 0,
            signed: row.signed,
            staged: row.staged,
            winner: row.winner,
            archive: row.archive,
            linked: row.linked,
            linked_attempt: row.linked_attempt,
        }
    }
}

enum Executor {
    Idle,
    Down,
    Recovering,
    Active(Box<Work>),
}

impl Executor {
    fn work(&mut self) -> Result<&mut Work> {
        match self {
            Self::Active(work) => Ok(work),
            _ => bail!("executor has no claim"),
        }
    }

    fn view(&self) -> ExecutorView {
        let stage = match self {
            Self::Idle => "idle",
            Self::Down => "down",
            Self::Recovering => "recovering",
            Self::Active(work) => {
                return ExecutorView {
                    stage: work.stage().into(),
                    job: work.j,
                    attempt: work.claim.attempt.number(),
                    file: work.file,
                };
            }
        };
        ExecutorView {
            stage: stage.into(),
            job: 0,
            attempt: 0,
            file: 0,
        }
    }
}

struct Work {
    j: usize,
    claim: Claim<SignTask>,
    task: Option<Task>,
    file: usize,
    prepared: Option<Prepared>,
    digest: Option<Detached<DigestReady>>,
    signed: Option<Detached<Signed>>,
    outputs: Option<WrittenOutputs>,
}

impl Work {
    fn stage(&self) -> &'static str {
        if self.file == 0 {
            "ready"
        } else if self.signed.is_some() {
            "digest"
        } else if self.digest.is_some() {
            "params"
        } else if self.prepared.is_some() {
            "prepared"
        } else {
            "claimed"
        }
    }

    fn advance(&mut self, job: &Job) {
        self.file = if self.file == job.files.len() {
            0
        } else {
            self.file + 1
        };
    }

    async fn prepare(&mut self, job: &Job) -> Result<()> {
        let (name, _) = job.files[self.file - 1];
        let task = self.task.as_ref().context("not an RPM task")?;
        match steps::prepare(task, name).await? {
            Preparation::Prepared(file) => self.prepared = Some(file),
            Preparation::AlreadySigned => self.advance(job),
            _ => bail!("skipped unsigned RPM {name}"),
        }
        Ok(())
    }

    async fn params(&mut self, client: &SignClient) -> Result<()> {
        let file = self.prepared.as_ref().context("no prepared file")?;
        let task = self.task.as_ref().context("not an RPM task")?;
        self.digest = Some(file.params(task, client).await?.digest(file.header())?);
        Ok(())
    }

    async fn write_rpm(&mut self, job: &Job, fixture: &Fixture) -> Result<()> {
        let prepared = self.prepared.take().context("no prepared file")?;
        let signed = self.signed.take().context("no signature")?;
        let path = RepoLayout::job_file(
            job.attempt.id,
            job.attempt.attempt,
            job.files[self.file - 1].0,
        )?;
        let path = fixture.dir.path().join(path.as_str());
        let present = path.try_exists()?;
        let task = self.task.as_ref().context("not an RPM task")?;
        let result = steps::write_back(task, prepared, signed).await;
        if !present {
            // A failure archive can retire the job before a late writer runs.
            ensure!(matches!(result, Err(StepError::Permanent(_))));
            ensure!(!path.try_exists()?, "resurrected retired job");
        } else if let Err(error) = result {
            // A different attempt won the rename. The following projection
            // independently verifies the signature on the winning inode.
            ensure!(
                matches!(error, StepError::Retry(_))
                    && fs::read(&path)? != job.files[self.file - 1].1,
                "writeback failed: {error}"
            );
        }
        self.advance(job);
        Ok(())
    }
}

struct Trace {
    fixture: Fixture,
    queue: PgSignTaskQueue,
    recorder: TransitionRecorder,
    executors: [Executor; 2],
    signers: [TestSigner; 2],
    online: BTreeSet<usize>,
    backend: bool,
    key: Detached<SigParams>,
}

impl Trace {
    async fn new(format: SignedFormat) -> Result<Self> {
        let fixture = Fixture::start(format).await?;
        let queue = PgSignTaskQueue::new(fixture.pg.db());
        let recorder = TransitionRecorder::install(fixture.pg.db()).await?;
        let signers = [TestSigner::new().await?, TestSigner::new().await?];
        let key = signers[0]
            .client()
            .prepare(PROJECT, SignatureType::Binary, None)
            .await?;
        fixture.install_key(&signers[0], key.fingerprint()).await?;
        Ok(Self {
            fixture,
            queue,
            recorder,
            executors: [Executor::Idle, Executor::Idle],
            signers,
            online: BTreeSet::from([1, 2]),
            backend: true,
            key,
        })
    }

    fn client(&self) -> Result<SignClient> {
        let i = *self.online.first().context("all signers unavailable")?;
        Ok(self.signers[i - 1].client())
    }

    fn set_faults(&self) {
        for (index, signer) in self.signers.iter().enumerate() {
            signer.set_fault(if !self.online.contains(&(index + 1)) {
                Fault::Unavailable
            } else if self.backend {
                Fault::None
            } else {
                Fault::BackendError
            });
        }
    }

    async fn step(&mut self, event: &Event) -> Result<()> {
        let Event { i, j, .. } = *event;
        let index = i - 1;
        match event.kind.as_str() {
            "Claim" => self.claim(i, j).await?,
            "Prepare" => {
                let work = self.executors[index].work()?;
                work.prepare(&self.fixture.jobs[work.j - 1]).await?;
            }
            "SignParams" => {
                let client = self.client()?;
                self.executors[index].work()?.params(&client).await?;
            }
            "SignDigest" | "BackendError" => {
                let client = self.client()?;
                if event.kind == "BackendError" {
                    self.backend = false;
                    self.set_faults();
                }
                let work = self.executors[index].work()?;
                let digest = work.digest.take().context("no digest")?;
                let result = digest.sign(&client).await;
                if self.backend {
                    work.signed = Some(result?);
                } else {
                    ensure!(result.expect_err("signing failed open").code() == Code::Internal);
                    self.executors[index] = Executor::Idle;
                }
            }
            "BackendUp" => {
                self.backend = true;
                self.set_faults();
            }
            "SignerDown" | "SignerCrash" | "SignerUp" => {
                let up = event.kind == "SignerUp";
                if up {
                    self.online.insert(i);
                } else {
                    self.online.remove(&i);
                }
                self.set_faults();
                let result = self.signers[index]
                    .client()
                    .prepare(PROJECT, SignatureType::Binary, None)
                    .await;
                if up {
                    ensure!(result?.fingerprint() == self.key.fingerprint());
                } else {
                    ensure!(result.expect_err("signer still up").code() == Code::Unavailable);
                }
            }
            "WriteBack" => {
                let client = self.online.first().map(|&i| self.signers[i - 1].client());
                let work = self.executors[index].work()?;
                let job = &self.fixture.jobs[work.j - 1];
                if let Some(format) = job.format() {
                    work.outputs = Some(
                        write_outputs(
                            format,
                            self.fixture.store(),
                            &work.claim,
                            &client.context("no online signer for detached writeback")?,
                        )
                        .await?
                        .context("detached writeback lost its build")?,
                    );
                    work.advance(job);
                } else {
                    work.write_rpm(job, &self.fixture).await?;
                }
            }
            "Complete" | "CompleteFail" | "Defer" | "Obsolete" => {
                let work = self.executors[index].work()?;
                let result = if event.kind == "Defer" {
                    // Both reasons have the same projection; Claim advances backoff.
                    steps::defer(
                        &self.queue,
                        &work.claim,
                        SignDeferral::Unavailable {
                            diagnostic: "signer unavailable",
                        },
                    )
                    .await
                    .map(|_| ())
                } else {
                    let completed = if event.kind == "Complete" {
                        ensure!(work.file == 0, "completion before writeback");
                        if let Some(outputs) = &work.outputs {
                            steps::complete_with_outputs(&self.queue, &work.claim, outputs).await
                        } else {
                            let task = work.task.as_ref().context("missing detached outputs")?;
                            steps::complete(&self.queue, &work.claim, task.fingerprint()).await
                        }
                    } else if event.kind == "Obsolete" {
                        // Obsolescence must be detected even when every signer is down.
                        let client = self.signers[0].client();
                        let store = self.fixture.store();
                        let job = &self.fixture.jobs[work.j - 1];
                        let obsolete = if let Some(format) = job.format() {
                            write_outputs(format, store, &work.claim, &client)
                                .await?
                                .is_none()
                        } else {
                            steps::load(store, &work.claim, &client).await?.is_none()
                        };
                        ensure!(obsolete, "obsolete claim still has signing work");
                        steps::fail(
                            &self.queue,
                            &work.claim,
                            "build attempt no longer needs signing",
                        )
                        .await
                    } else {
                        steps::fail(&self.queue, &work.claim, "permanent signing failure").await
                    };
                    completed.map(|_| ())
                };
                match result {
                    Ok(()) => self.fixture.jobs[work.j - 1].ticks = 0,
                    Err(SignTaskError::LeaseLost(_)) => {}
                    Err(error) => return Err(error.into()),
                }
                self.executors[index] = Executor::Idle;
            }
            "Renew" => {
                let work = self.executors[index].work()?;
                match steps::renew(&self.queue, &work.claim).await {
                    Ok(expiry) => {
                        ensure!(expiry >= work.claim.lease_expires_at);
                        work.claim.lease_expires_at = expiry;
                        self.fixture.jobs[work.j - 1].ticks = LEASE_TICKS;
                    }
                    Err(SignTaskError::LeaseLost(_)) => self.executors[index] = Executor::Idle,
                    Err(error) => return Err(error.into()),
                }
            }
            "Reap" => {
                let lock = self.fixture.isolate(j).await?;
                ensure!(steps::reap(&self.queue).await? == 1);
                lock.rollback().await?;
            }
            "CancelJob" => self.fixture.cancel(j).await?,
            "Import" => self.fixture.import(j).await?,
            "SignCrash" => self.executors[index] = Executor::Down,
            "SignRestart" => self.executors[index] = Executor::Recovering,
            "SignRecover" => {
                self.fixture.recover(i).await?;
                self.executors[index] = Executor::Idle;
            }
            "Tick" => {
                let pool = self.fixture.pg.db().pool();
                for job in &mut self.fixture.jobs {
                    if job.ticks == 1 {
                        ensure!(expire_sign_task_lease(pool, job.task).await?);
                    }
                    job.ticks = job.ticks.saturating_sub(1);
                }
            }
            kind => bail!("unexpected signing event {kind}"),
        }
        Ok(())
    }

    async fn claim(&mut self, i: usize, j: usize) -> Result<()> {
        let lock = self.fixture.isolate(j).await?;
        let job = &self.fixture.jobs[j - 1];
        // Advance only the retry backoff; Tick controls the lease separately.
        sqlx::query("UPDATE sign_tasks SET run_at = now() WHERE id = $1 AND run_at > now()")
            .bind(job.task)
            .execute(self.fixture.pg.db().pool())
            .await?;
        let claim = steps::claim(&self.queue, self.fixture.shard, 1, &format!("mbt/{i}"))
            .await?
            .pop()
            .context("no due signing task")?;
        lock.rollback().await?;
        ensure!(claim.id == job.task, "claimed another task");
        let task = if job.format().is_some() {
            None
        } else {
            let task = steps::load(self.fixture.store(), &claim, &self.client()?)
                .await?
                .context("missing signing inputs")?;
            ensure!(
                task.files()
                    .filter(|name| name.ends_with(".rpm"))
                    .eq(job.files.iter().map(|(name, _)| *name)),
                "unexpected RPM manifest"
            );
            Some(task)
        };
        self.fixture.jobs[j - 1].ticks = LEASE_TICKS;
        self.executors[i - 1] = Executor::Active(Box::new(Work {
            j,
            claim,
            task,
            file: 1,
            prepared: None,
            digest: None,
            signed: None,
            outputs: None,
        }));
        Ok(())
    }

    async fn project(&self) -> Result<Projection> {
        for edge in self.recorder.take().await? {
            ensure!(edge.is_allowed(), "unexpected durable transition: {edge:?}");
        }
        let mut jobs = BTreeMap::new();
        for (index, job) in self.fixture.jobs.iter().enumerate() {
            jobs.insert(index + 1, self.job_view(job).await?);
        }
        Ok(Projection {
            jobs,
            executors: self
                .executors
                .iter()
                .enumerate()
                .map(|(index, executor)| (index + 1, executor.view()))
                .collect(),
            signers: self.online.clone(),
            backend: self.backend,
        })
    }

    async fn job_view(&self, job: &Job) -> Result<JobView> {
        let (status, task, attempt, deferrals, live, fingerprint, outputs): (
            String,
            String,
            i32,
            i32,
            bool,
            Option<String>,
            Option<sqlx::types::Json<SignedOutputs>>,
        ) = sqlx::query_as(
            "SELECT j.state, t.state, t.attempt, t.deferrals,
                        coalesce(t.lease_expires_at > now(), false), t.key_fingerprint, t.signed_outputs
                 FROM build_jobs j JOIN sign_tasks t ON t.job_id = j.id
                 WHERE t.id = $1 AND j.id = $2 AND j.attempt = t.job_attempt",
        )
        .bind(job.task)
        .bind(job.attempt.id.get())
        .fetch_one(self.fixture.pg.db().pool())
        .await?;
        ensure!(
            fingerprint.as_deref() == (task == "succeeded").then(|| self.key.fingerprint()),
            "incorrect task signature identity"
        );
        let winner = match outputs {
            Some(sqlx::types::Json(outputs)) => {
                ensure!(
                    Some(outputs.format) == job.format()
                        && task == "succeeded"
                        && outputs.version == 1
                        && outputs.sign_attempt == attempt,
                    "wrong committed output set: {outputs:?}"
                );
                let [output] = outputs.files.as_slice() else {
                    bail!("expected exactly one committed sidecar: {outputs:?}");
                };
                ensure!(output.source_name == job.files[0].0 && output.name == job.output_name());
                outputs.sign_attempt
            }
            None => 0,
        };
        let root = self.fixture.dir.path();
        let target = &self.fixture.target;
        let id = target.repository_id;
        let arch = &target.arch;
        let success = RepoLayout::success_log(id, arch, &job.package)?;
        let failure = RepoLayout::failure_log(id, arch, &job.package)?;
        let archive = match (
            root.join(success.as_str()).try_exists()?,
            root.join(failure.as_str()).try_exists()?,
        ) {
            (true, true) => bail!("one attempt archived both success and failure"),
            (true, false) => "success",
            (false, true) => "failure",
            (false, false) => "none",
        };
        let mut signed = BTreeSet::new();
        let mut staged = BTreeMap::new();
        let mut linked = BTreeSet::new();
        let sealed = RepoLayout::job_files(job.attempt.id, job.attempt.attempt)?;
        let sealed = root.join(sealed.as_str());
        let package = root.join(RepoLayout::package(id, arch, &job.package)?.as_str());
        for (index, &(name, original)) in job.files.iter().enumerate() {
            let source = sealed.join(name);
            if status == "done" {
                ensure!(!source.try_exists()?, "import left a sealed file");
            } else if status != "cancelled" || source.try_exists()? {
                let bytes = fs::read(source)?;
                if bytes != original {
                    ensure!(job.format().is_none(), "rewrote the sealed package");
                    self.verify(&bytes, original)?;
                    if status != "cancelled" {
                        signed.insert(index + 1);
                    }
                }
            }
            let path = package.join(name);
            if path.try_exists()? {
                let bytes = fs::read(path)?;
                match job.format() {
                    Some(SignedFormat::Arch) => {
                        ensure!(bytes == original, "import rewrote the Arch package");
                        let signature = fs::read(package.join(job.output_name()))?;
                        self.verify_detached(&signature, original)?;
                    }
                    Some(SignedFormat::Apk) => self.verify_apk(&bytes, original)?,
                    None => self.verify(&bytes, original)?,
                }
                linked.insert(index + 1);
            }
        }
        if let Some(format) = job.format()
            && !matches!(status.as_str(), "done" | "cancelled")
        {
            for (n, written) in job.attempts(root)? {
                let mut files = BTreeSet::new();
                if written {
                    let bytes = fs::read(job.output_path(root, n)?)?;
                    let original = job.files[0].1;
                    match format {
                        SignedFormat::Arch => self.verify_detached(&bytes, original)?,
                        SignedFormat::Apk => self.verify_apk(&bytes, original)?,
                    }
                    files.insert(1);
                }
                staged.insert(n, files);
            }
        }
        Ok(JobView {
            status,
            task,
            attempt,
            deferrals,
            live,
            signed,
            staged,
            winner,
            archive: archive.into(),
            linked,
            linked_attempt: job.linked_attempt,
        })
    }

    fn verify_detached(&self, signature: &[u8], original: &[u8]) -> Result<()> {
        DetachedSignature::from_bytes(signature)?
            .verify(&self.key.public_key().primary_key, original)?;
        Ok(())
    }

    fn verify_apk(&self, bytes: &[u8], original: &[u8]) -> Result<()> {
        let mut old = GzDecoder::new(original);
        io::copy(&mut old, &mut io::sink())?;
        let mut signature = GzDecoder::new(bytes);
        let mut entry = Vec::new();
        signature.read_to_end(&mut entry)?;
        let payload = signature.into_inner();
        ensure!(
            old.into_inner() == payload,
            "APK signing changed the payload"
        );
        let mut control = GzDecoder::new(payload);
        io::copy(&mut control, &mut io::sink())?;
        let control_len = payload.len() - control.into_inner().len();
        let key =
            ApkPublicKey::from_armored(self.key.armored_public_key(), self.key.fingerprint())?;
        let name = key.signature_name().as_bytes();
        ensure!(
            entry.get(..name.len()) == Some(name),
            "wrong APK signature entry"
        );
        let size = std::str::from_utf8(&entry[124..136])?.trim_matches([' ', '\0']);
        let size = usize::from_str_radix(size, 8)?;
        key.verify(
            &Sha256::digest(&payload[..control_len]).into(),
            &entry[512..512 + size],
        )?;
        Ok(())
    }

    fn verify(&self, bytes: &[u8], original: &[u8]) -> Result<()> {
        let mut input = bytes;
        let rpm = PackageMetadata::parse(&mut input)?;
        let mut input = original;
        let original_rpm = PackageMetadata::parse(&mut input)?;
        let offsets = rpm.get_package_segment_offsets();
        let start = original_rpm.get_package_segment_offsets().header as usize;
        ensure!(
            bytes[offsets.header as usize..] == original[start..],
            "signing changed the RPM header or payload"
        );
        let packets = rpm.raw_signatures()?;
        let [packet] = packets.as_slice() else {
            bail!("expected one RPM signature, found {}", packets.len());
        };
        DetachedSignature::from_bytes(packet.as_ref())?.verify(
            &self.key.public_key().primary_key,
            &bytes[offsets.header as usize..offsets.payload as usize],
        )?;
        Ok(())
    }
}

async fn write_outputs(
    format: SignedFormat,
    store: &obsr_repostore::Repostore,
    claim: &Claim<SignTask>,
    client: &SignClient,
) -> Result<Option<WrittenOutputs>, StepError> {
    match format {
        SignedFormat::Arch => steps::write_arch_outputs(store, claim, client).await,
        SignedFormat::Apk => steps::write_apk_outputs(store, claim, client).await,
    }
}
