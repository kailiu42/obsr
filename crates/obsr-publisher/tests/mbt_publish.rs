//! Replay M2 against a real queue, publication row, search index, signer and shared volume.

pub mod common;

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail, ensure};
use obsr_db::advisory::{self, SessionLock};
use obsr_db::build::binaries::{BinaryRepository as _, PgBinaries};
use obsr_db::build::prpa_state::{PgPrpaState, PrpaStateRepository as _};
use obsr_db::events::{self, EventConsumer, NewEvent};
use obsr_db::lease::Claim;
use obsr_db::publish::{
    PgPublishWithdrawals, PgPublishedRepos, PublishError, PublishInputs,
    PublishWithdrawalRepository as _, PublishedRepoRepository as _,
};
use obsr_db::search::projection::ProjectionError;
use obsr_db::tasks::{self, NewTask, PgTaskQueue, Task};
use obsr_db::testing::terminate_advisory_lock_holder;
use obsr_db::transitions::StateMachine as _;
use obsr_filestore::SnapshotName;
use obsr_model::events::{EventPayload as _, RepoFinishedV2};
use obsr_model::types::Sha256;
use obsr_publisher::Publisher;
use obsr_publisher::testing::{
    self, MetaReady, RoundInvalidated, Sealed, Signed, Snapshot, Staged,
};
use obsr_storage_client::sign::testing::Fault;
use quint_connect::runner::{self, RunConfig};
use quint_connect::{Config, Driver, State, Step, switch};
use serde::Deserialize;
use serde_json::Value;
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;

use common::{ARM, FIRST, Fixture, PACKAGE, SECOND, X86, verify_metadata, verify_rpm};

const LEASE: Duration = Duration::from_secs(120);
const STEP_TIMEOUT: Duration = Duration::from_secs(10);
const SEAL_ROUND: &[&str] = &[
    "Acquire",
    "RecoverPub",
    "Begin",
    "Stage",
    "Meta",
    "SignMeta",
    "Seal",
];

#[test]
fn publish_traces() -> Result<()> {
    let seed = std::env::var("QUINT_SEED").unwrap_or_else(|_| "0x4f425352".into());
    let samples = std::env::var("OBSR_MBT_TRACES")
        .unwrap_or_else(|_| "50".into())
        .parse::<usize>()
        .context("invalid OBSR_MBT_TRACES")?;
    ensure!(samples > 0, "OBSR_MBT_TRACES must be positive");
    eprintln!("QUINT_SEED={seed} OBSR_MBT_TRACES={samples}");
    let replayed = Cell::new(0);
    runner::run_test(
        Replay {
            runtime: Builder::new_current_thread().enable_all().build()?,
            trace: None,
            replayed: &replayed,
        },
        runner::Config {
            test_name: "publish MBT".into(),
            gen_config: RunConfig {
                spec: concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../../spec/publish/publish_mbt.qnt"
                )
                .into(),
                main: Some("publish_mbt".into()),
                init: Some("replayInit".into()),
                step: Some("replayStep".into()),
                max_samples: Some(samples),
                max_steps: Some(48),
                seed,
            },
        },
    )?;
    ensure!(
        replayed.get() == samples,
        "expected {samples} traces, replayed {}",
        replayed.get()
    );
    Ok(())
}

#[tokio::test]
async fn stale_policy_cannot_switch_or_ack() -> Result<()> {
    let mut trace = Trace::start().await?;
    trace.apply_steps(1, 1, &["EnvImport"]).await?;
    trace.apply_steps(1, 1, SEAL_ROUND).await?;
    trace.apply_steps(1, 1, &["PolicyChange", "Switch"]).await?;
    let rejected = trace.project().await?;
    ensure!(
        rejected.pg == 0
            && rejected.current == 0
            && rejected.pending
            && rejected.pg_policy == 0
            && rejected.policy == 1,
        "stale round switched: {rejected:?}"
    );
    trace.ack().await?;
    ensure!(
        !trace.requests.is_empty(),
        "new policy was acknowledged without a switch"
    );
    trace.apply_steps(2, 1, SEAL_ROUND).await?;
    trace.apply_steps(2, 1, &["Switch", "Flip", "Ack"]).await?;
    let latest = trace.project().await?;
    ensure!(
        latest.pg > 0
            && latest.current == latest.pg
            && latest.pg_inputs == rejected.inputs
            && latest.pg_policy == 1
            && !latest.pending,
        "policy-only retry was not covered: {latest:?}"
    );
    trace.fixture.close().await;
    Ok(())
}

#[tokio::test]
async fn incomplete_projection_preserves_the_served_snapshot() -> Result<()> {
    for (request, input) in [("EnvImport", 2), ("PolicyChange", 1)] {
        let mut trace = Trace::start().await?;
        trace.apply_steps(1, 1, &["EnvImport"]).await?;
        trace.apply_steps(1, 1, SEAL_ROUND).await?;
        trace.apply_steps(1, 1, &["Switch", "Flip", "Ack"]).await?;
        let old = trace.project().await?;

        trace.apply_steps(1, input, &[request]).await?;
        trace.apply_steps(2, 1, SEAL_ROUND).await?;
        trace.apply_steps(2, 1, &["SwitchIncomplete"]).await?;
        let failed = trace.project().await?;
        ensure!(
            failed.pg == old.pg
                && failed.current == old.current
                && failed.pg_policy == old.pg_policy
                && failed.pg_inputs == old.pg_inputs
                && failed.status == "failed"
                && failed.pending
                && failed
                    .snapshots
                    .get(&(failed.generation - 1))
                    .is_some_and(|dir| dir.sealed && !dir.projected),
            "{request} exposed the incomplete snapshot: {failed:?}"
        );

        trace.apply_steps(1, 1, SEAL_ROUND).await?;
        trace.apply_steps(1, 1, &["Switch"]).await?;
        let committed = trace.project().await?;
        ensure!(
            committed.pg > old.pg
                && committed.current == old.current
                && committed.pg_policy == failed.policy
                && committed.pg_inputs == failed.inputs,
            "{request} retry did not commit before Flip: {committed:?}"
        );

        trace
            .apply_steps(1, 1, &["CrashPub", "RestartPub", "RecoverPub"])
            .await?;
        let recovered = trace.project().await?;
        ensure!(
            recovered.pg == committed.pg && recovered.current == committed.pg,
            "{request} recovery did not converge to the committed snapshot: {recovered:?}"
        );
        trace.ack().await?;
        ensure!(trace.requests.is_empty(), "{request} retry was not covered");
        trace.fixture.close().await;
    }
    Ok(())
}

#[tokio::test]
async fn delayed_flip_cannot_restore_withdrawn_input() -> Result<()> {
    // Replay the pointer/withdrawal sequence of M2's feed batch witness with
    // actual generic RPM inputs. Yocto closure selection and feed files are
    // exercised by publish_round, not simulated as RPM files in this driver.
    let mut trace = Trace::start().await?;
    trace.apply_steps(1, 1, &["EnvImport"]).await?;
    trace.apply_steps(1, 1, SEAL_ROUND).await?;
    trace.apply_steps(1, 1, &["Switch", "Flip", "Ack"]).await?;
    let old = trace.project().await?;

    trace.apply_steps(1, 2, &["EnvImport"]).await?;
    trace.apply_steps(1, 1, SEAL_ROUND).await?;
    trace.apply_steps(1, 1, &["Switch", "LockLoss"]).await?;
    trace.apply_steps(2, 1, &["Acquire", "RecoverPub"]).await?;
    let advanced = trace.project().await?;
    ensure!(
        advanced.current > old.current
            && advanced.current == advanced.pg
            && advanced
                .snapshots
                .get(&advanced.current)
                .is_some_and(|dir| {
                    dir.inputs == BTreeSet::from([1, 2]) && dir.withdrawals.is_empty()
                }),
        "new input did not publish alongside the retained input: {advanced:?}"
    );

    trace.apply_steps(2, 1, &["Withdraw"]).await?;
    trace
        .apply_steps(2, 1, &["Begin", "Stage", "Meta", "SignMeta", "Seal"])
        .await?;
    trace.apply_steps(2, 1, &["Switch", "Flip", "Ack"]).await?;
    let removed = trace.project().await?;
    ensure!(
        removed.current > advanced.current
            && removed.current == removed.pg
            && removed.pg_applied == BTreeSet::from([1])
            && removed.snapshots.get(&removed.current).is_some_and(|dir| {
                dir.inputs == BTreeSet::from([1, 2]) && dir.withdrawals == BTreeSet::from([1])
            })
            && !removed.pending,
        "withdrawal did not remove just the captured input: {removed:?}"
    );

    trace.apply_steps(1, 1, &["Flip"]).await?;
    let delayed = trace.project().await?;
    ensure!(
        delayed.pg == removed.pg && delayed.current == removed.current,
        "delayed flip restored the withdrawn input: {delayed:?}"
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
            drop(trace.actors);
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
            state: &["p"],
            ..Config::default()
        }
    }

    fn step(&mut self, step: &Step) -> Result<()> {
        if step.action_taken == "replayInit" {
            self.close();
            self.trace = Some(self.runtime.block_on(Trace::start())?);
            self.replayed.set(self.replayed.get() + 1);
            return Ok(());
        }
        let trace = self.trace.as_mut().context("trace did not initialize")?;
        switch!(step {
            ReplayEvent(e: Event) => {
                self.runtime.block_on(async { timeout(STEP_TIMEOUT, trace.apply(&e)).await })
                    .with_context(|| format!("timeout during {e:?}"))?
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
    j: i64,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Projection {
    actors: BTreeMap<usize, ActorView>,
    lock: usize,
    status: String,
    generation: i64,
    pg: i64,
    pg_inputs: BTreeSet<i64>,
    pg_applied: BTreeSet<i64>,
    pg_policy: usize,
    snapshots: BTreeMap<i64, Directory>,
    current: i64,
    inputs: BTreeSet<i64>,
    withdrawals: BTreeSet<i64>,
    policy: usize,
    pending: bool,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct ActorView {
    phase: String,
    generation: i64,
}

#[derive(Debug, PartialEq, Eq, Deserialize)]
struct Directory {
    inputs: BTreeSet<i64>,
    withdrawals: BTreeSet<i64>,
    policy: usize,
    sealed: bool,
    projected: bool,
}

impl State<Replay<'_>> for Projection {
    fn from_driver(driver: &Replay<'_>) -> Result<Self> {
        let trace = driver.trace.as_ref().context("trace did not initialize")?;
        driver.runtime.block_on(trace.project())
    }
}

#[derive(Default)]
struct Actor {
    session: Option<SessionLock>,
    work: Work,
}

#[derive(Default)]
enum Work {
    #[default]
    Idle,
    Down,
    Restarting,
    Acquired,
    Ready,
    Begun(i64),
    Staged(Snapshot<Staged>),
    Meta(Snapshot<MetaReady>),
    Signed(Snapshot<Signed>),
    Sealed(Snapshot<Sealed>),
    Switched(i64),
    Flipped(i64),
}

impl Work {
    fn view(&self) -> ActorView {
        let (phase, generation) = match self {
            Self::Idle => ("idle", 0),
            Self::Down => ("down", 0),
            Self::Restarting => ("needsRecover", 0),
            Self::Acquired => ("acquired", 0),
            Self::Ready => ("ready", 0),
            Self::Begun(g) => ("begun", *g),
            Self::Staged(s) => ("staged", s.name().generation()),
            Self::Meta(s) => ("meta", s.name().generation()),
            Self::Signed(s) => ("signed", s.name().generation()),
            Self::Sealed(s) => ("sealed", s.name().generation()),
            Self::Switched(g) => ("switched", *g),
            Self::Flipped(g) => ("flipped", *g),
        };
        ActorView {
            phase: phase.into(),
            generation,
        }
    }
}

struct Trace {
    fixture: Fixture,
    consumer: EventConsumer,
    tasks: PgTaskQueue,
    // M2 has one outstanding bit. Each producer actually contributes a
    // distinct, leased task; keep it until the live coverage check succeeds.
    requests: Vec<Claim<Task>>,
    actors: [Actor; 2],
    now: SystemTime,
    checkpoint: Option<PolicyCheckpoint>,
    signed_rpms: BTreeMap<i64, Vec<u8>>,
}

struct PolicyCheckpoint {
    lastcheck: Value,
    digest: Sha256,
}

impl PolicyCheckpoint {
    async fn versioned(f: &Fixture) -> Result<Self> {
        let (lastcheck, digest) =
            common::publication_checkpoint(f, ["spec", "rpm", "rpm-md"]).await?;
        Ok(Self { lastcheck, digest })
    }

    async fn update(&self, f: &Fixture) -> Result<()> {
        // The import fixture updates the scheduler's generation; retain it
        // and change only the fields owned by the policy-producing test.
        let updated = sqlx::query(
            "UPDATE prpa_state SET lastcheck = lastcheck || $2 WHERE repository_id = $1",
        )
        .bind(f.id)
        .bind(&self.lastcheck)
        .execute(f.db().pool())
        .await?;
        ensure!(
            updated.rows_affected() > 0,
            "no scheduler checkpoint to update"
        );
        Ok(())
    }
}

impl Trace {
    async fn start() -> Result<Self> {
        let fixture = Fixture::start().await?;
        let consumer = EventConsumer::register(
            fixture.db().pool(),
            &format!("publisher-{}", fixture.shard_id),
            Some(&[RepoFinishedV2::TYPE.into()]),
        )
        .await?;
        Ok(Self {
            tasks: PgTaskQueue::new(fixture.db()),
            fixture,
            consumer,
            actors: Default::default(),
            requests: Vec::new(),
            now: SystemTime::UNIX_EPOCH,
            checkpoint: None,
            signed_rpms: BTreeMap::new(),
        })
    }

    async fn request(&mut self, arch: &str) -> Result<()> {
        let f = &self.fixture;
        let mut tx = f.db().pool().begin().await?;
        advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
        let fence = PgPublishedRepos
            .get(&mut tx, f.id)
            .await?
            .map(|r| r.generation);
        let event = RepoFinishedV2::new(
            f.prpa(arch)?,
            f.id.try_into()?,
            fence.map(TryInto::try_into).transpose()?,
        );
        events::append(
            &mut tx,
            &NewEvent {
                kind: RepoFinishedV2::TYPE,
                version: RepoFinishedV2::VERSION.try_into()?,
                payload: &serde_json::to_value(event)?,
            },
        )
        .await?;
        tx.commit().await?;
        common::deliver(&f.publisher, &self.consumer, 1).await?;
        self.claim_request(fence).await
    }

    async fn withdraw(&mut self, arch: &str) -> Result<()> {
        let f = &self.fixture;
        // Replay the write side of unpublish_selected without depending on
        // the backend façade: the withdrawal and the request commit together.
        let mut tx = f.db().pool().begin().await?;
        advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
        let row = PgPublishedRepos
            .get(&mut tx, f.id)
            .await?
            .context("selective withdrawal without a publication row")?;
        ensure!(
            row.current_snapshot.is_some(),
            "selective withdrawal without a served snapshot"
        );
        PgPublishWithdrawals
            .withdraw(&mut tx, &f.target(arch)?, Some(&[PACKAGE.parse()?]))
            .await?;
        let queue = f.queue();
        let payload = serde_json::json!({"repository_id": f.id, "fence": row.generation});
        let mut task = NewTask::new(&queue, "publish", &payload);
        task.max_attempts = i32::MAX;
        tasks::enqueue(&mut tx, &task).await?;
        tx.commit().await?;
        self.claim_request(Some(row.generation)).await
    }

    async fn claim_request(&mut self, fence: Option<i64>) -> Result<()> {
        let mut claims = self
            .tasks
            .claim(&self.fixture.queue(), 2, LEASE, "mbt")
            .await?;
        ensure!(claims.len() == 1, "expected one new task");
        let task = &claims[0].item;
        ensure!(
            task.kind == "publish" && task.payload["repository_id"] == self.fixture.id,
            "wrong request"
        );
        ensure!(
            task.payload["fence"].as_i64() == fence,
            "wrong publication fence"
        );
        self.requests.append(&mut claims);
        Ok(())
    }

    async fn ack(&mut self) -> Result<()> {
        let f = &self.fixture;
        while let Some(claim) = self.requests.last() {
            let fence = claim.item.payload["fence"].as_i64();
            if !testing::covered(&f.publisher, f.id, fence).await? {
                break;
            }
            self.tasks.complete(claim).await?;
            self.requests.pop();
        }
        Ok(())
    }

    async fn apply_steps(&mut self, i: usize, j: i64, kinds: &[&str]) -> Result<()> {
        for &kind in kinds {
            self.apply(&Event {
                kind: kind.into(),
                i,
                j,
            })
            .await
            .with_context(|| format!("{kind} for actor {i}, input {j}"))?;
        }
        Ok(())
    }

    async fn apply(&mut self, e: &Event) -> Result<()> {
        let f = &self.fixture;
        let i = e.i - 1;
        match e.kind.as_str() {
            "EnvImport" | "Withdraw" => {
                let arch = if e.j == 1 { X86 } else { ARM };
                if e.kind == "Withdraw" {
                    return self.withdraw(arch).await;
                }
                f.import_signed(arch, e.j.try_into()?).await?;
                let filename = if arch == X86 { FIRST } else { SECOND };
                let signed = fs::read(f.build(arch).join(filename))?;
                verify_rpm(&signed, f.signer.public_key())?;
                self.signed_rpms.insert(e.j, signed);
                if let Some(checkpoint) = &self.checkpoint {
                    checkpoint.update(f).await?;
                }
                return self.request(arch).await;
            }
            "PolicyChange" => {
                let checkpoint = PolicyCheckpoint::versioned(f).await?;
                checkpoint.update(f).await?;
                self.checkpoint = Some(checkpoint);
                let arch = if f.build(X86).is_dir() { X86 } else { ARM };
                return self.request(arch).await;
            }
            "Redeliver" => {
                let arch = if f.build(X86).is_dir() { X86 } else { ARM };
                return self.request(arch).await;
            }
            "Tick" => self.now = testing::tick(&f.publisher, f.id, self.now).await?,
            "GC" => {
                let entry = f
                    .snapshots()
                    .await?
                    .into_iter()
                    .find(|s| s.name.generation() == e.j)
                    .context("GC target")?;
                testing::collect_one(&f.publisher, f.id, self.now, entry).await?;
            }
            "LockLoss" => {
                terminate_advisory_lock_holder(&f.pg, "publish", &f.id.to_string())
                    .await?
                    .context("no live publisher session")?;
                self.actors[i].session = None;
            }
            "Unpublish" => {
                f.unpublish(false).await?;
                self.actors[i].work = Work::Switched(0);
                self.ack().await?;
            }
            "Ack" => {
                self.ack().await?;
                self.actors[i] = Actor::default();
            }
            _ => self.advance(i, &e.kind).await?,
        }
        Ok(())
    }

    async fn advance(&mut self, i: usize, kind: &str) -> Result<()> {
        let f = &self.fixture;
        let actor = &mut self.actors[i];
        let work = std::mem::take(&mut actor.work);
        let generation = work.view().generation;
        let next = match (kind, work) {
            ("CrashPub", _) => Work::Down,
            ("RestartPub", Work::Down) => Work::Restarting,
            ("Acquire", Work::Idle | Work::Restarting) => {
                actor.session =
                    Some(advisory::session_lock(f.db(), "publish", &f.id.to_string()).await?);
                Work::Acquired
            }
            ("RecoverPub", state @ (Work::Acquired | Work::Restarting)) => {
                testing::recover(&f.publisher, f.id).await?;
                if matches!(state, Work::Acquired) && !self.requests.is_empty() {
                    Work::Ready
                } else {
                    Work::Idle
                }
            }
            ("Begin", Work::Ready) => {
                let claim = self.requests.last().context("Begin without demand")?;
                let fence = claim.item.payload["fence"].as_i64();
                Work::Begun(
                    testing::begin(&f.publisher, f.id, fence)
                        .await?
                        .context("Begin skipped")?,
                )
            }
            ("Stage", Work::Begun(g)) => {
                Work::Staged(testing::stage(&f.area, f.db(), f.id, g).await?)
            }
            ("Meta", Work::Staged(s)) => {
                after_gc(f, generation, s.meta(&f.tool).await.map(Work::Meta)).await?
            }
            ("SignMeta", Work::Meta(s)) => {
                after_gc(
                    f,
                    generation,
                    s.sign(&f.signer.client()).await.map(Work::Signed),
                )
                .await?
            }
            ("Seal", Work::Signed(s)) => {
                after_gc(f, generation, s.seal().await.map(Work::Sealed)).await?
            }
            ("Switch", Work::Sealed(s)) => match s.switch(f.db()).await {
                Ok(current) => Work::Switched(current.name().generation()),
                Err(error)
                    if error.is::<RoundInvalidated>()
                        || matches!(
                            error.downcast_ref::<PublishError>(),
                            Some(PublishError::StaleGeneration)
                        ) =>
                {
                    Work::Idle
                }
                Err(error) => return Err(error),
            },
            ("SwitchIncomplete", Work::Sealed(s)) => {
                // Simulate a stage that reports AlreadyComplete without having a
                // marker. The require check must still reject the switch.
                sqlx::raw_sql(
                    "CREATE FUNCTION mbt_skip_search_batch() RETURNS trigger LANGUAGE plpgsql
                         AS $$ BEGIN RETURN NULL; END; $$;
                     CREATE TRIGGER mbt_skip_search_batch BEFORE INSERT ON published_search_batches
                         FOR EACH ROW EXECUTE FUNCTION mbt_skip_search_batch();",
                )
                .execute(f.db().pool())
                .await?;
                let result = s.switch(f.db()).await;
                sqlx::raw_sql(
                    "DROP TRIGGER mbt_skip_search_batch ON published_search_batches;
                     DROP FUNCTION mbt_skip_search_batch();",
                )
                .execute(f.db().pool())
                .await?;
                let error = result.expect_err("Switch accepted a snapshot without a search batch");
                ensure!(
                    matches!(
                        error.downcast_ref::<ProjectionError>(),
                        Some(ProjectionError::Incomplete)
                    ),
                    "Switch did not reject an incomplete projection: {error:#}"
                );
                mark_failed(f, generation, &error.to_string()).await?;
                Work::Idle
            }
            ("Flip", Work::Switched(g)) => {
                testing::recover(&f.publisher, f.id).await?;
                Work::Flipped(g)
            }
            ("Fail", work) => {
                if let Work::Meta(s) = work {
                    f.signer.set_fault(Fault::BackendError);
                    let result = s.sign(&f.signer.client()).await;
                    f.signer.set_fault(Fault::None);
                    ensure!(result.is_err(), "signing ignored backend failure");
                }
                mark_failed(f, generation, "injected failure").await?;
                Work::Idle
            }
            (_, work) => bail!("cannot apply {kind} to {:?}", work.view()),
        };
        if matches!(next, Work::Idle | Work::Down) {
            actor.session = None;
        }
        actor.work = next;
        Ok(())
    }

    async fn project(&self) -> Result<Projection> {
        let f = &self.fixture;
        let row = f.row().await?;
        let pg = row
            .as_ref()
            .and_then(|r| r.current_snapshot.as_deref())
            .map(str::parse::<SnapshotName>)
            .transpose()?;
        let mut inputs = BTreeSet::new();
        let mut policy = None;
        let mut conn = f.db().pool().acquire().await?;
        for (j, arch) in [(1, X86), (2, ARM)] {
            if PgBinaries
                .full_generation(&mut conn, &f.target(arch)?)
                .await?
                > 0
            {
                inputs.insert(j);
                let state = PgPrpaState
                    .load(&mut conn, &f.target(arch)?)
                    .await?
                    .context("import has no scheduler state")?;
                let digest = state
                    .content
                    .lastcheck
                    .as_ref()
                    .and_then(|checkpoint| checkpoint.get("policy_digest"))
                    .map(|digest| {
                        Ok::<Sha256, anyhow::Error>(
                            digest
                                .as_str()
                                .context("non-string policy digest")?
                                .parse()?,
                        )
                    })
                    .transpose()?;
                let revision = self.policy_revision(digest.as_ref())?;
                ensure!(
                    policy.is_none_or(|prev| prev == revision),
                    "architectures disagree"
                );
                policy = Some(revision);
            }
        }
        let mut withdrawals = BTreeSet::new();
        let mut pg_applied = BTreeSet::new();
        for w in PgPublishWithdrawals.list(&mut conn, f.id, None).await? {
            ensure!(
                w.package_name.as_ref().map(|name| name.as_str()) == Some(PACKAGE)
                    && w.full_generation == 1,
                "unexpected withdrawal {w:?}"
            );
            let j = input_id(w.arch.as_str())?;
            withdrawals.insert(j);
            if w.applied {
                pg_applied.insert(j);
            }
        }
        let projected: BTreeSet<String> = sqlx::query_scalar(
            "SELECT snapshot FROM published_search_batches WHERE repository_id = $1",
        )
        .bind(f.id)
        .fetch_all(&mut *conn)
        .await?
        .into_iter()
        .collect();
        let served_binaries: Vec<(String, i64)> = sqlx::query_as(
            "SELECT filename, package_id FROM current_published_search_entries
             WHERE repository_id = $1 AND kind = 'binary' ORDER BY filename",
        )
        .bind(f.id)
        .fetch_all(&mut *conn)
        .await?;
        drop(conn);
        // A queued bit is backed by a *live* lease, not just a local request.
        for claim in &self.requests {
            self.tasks.renew(claim, LEASE).await?;
        }
        let mut snapshots = BTreeMap::new();
        let lock = f.area.repository(f.id)?.lock().await?;
        let current = lock.current()?;
        let entries = lock.snapshots()?;
        drop(lock);
        if let Some(pg) = &pg {
            ensure!(
                projected.contains(pg.as_str()),
                "PG exposed a snapshot without a search batch: {pg}"
            );
        }
        for pointer in [pg.as_ref(), current.as_ref()].into_iter().flatten() {
            ensure!(
                entries.iter().any(|s| !s.staged && &s.name == pointer),
                "dangling pointer {pointer}"
            );
        }
        let mut expected_binaries = Vec::new();
        for entry in entries {
            let root = f.root().join(entry.directory_name());
            #[derive(Deserialize)]
            struct Manifest {
                inputs: PublishInputs,
                policy_digest: Option<Sha256>,
            }
            let manifest: Manifest =
                serde_json::from_slice(&fs::read(root.join("manifest.json"))?)?;
            let inputs = project_inputs(&manifest.inputs)?;
            let tree = root.join("tree");
            let mut omitted = BTreeSet::new();
            for (j, filename) in [(1, FIRST), (2, SECOND)] {
                let path = tree.join("noarch").join(filename);
                if path.try_exists()? {
                    ensure!(inputs.contains(&j), "RPM outside captured inputs");
                    let signed = self.signed_rpms.get(&j).context("RPM was not imported")?;
                    ensure!(fs::read(path)? == *signed, "incorrect signed RPM contents");
                    if pg.as_ref() == Some(&entry.name) {
                        expected_binaries.push((format!("noarch/{filename}"), f.package_id));
                    }
                } else if inputs.contains(&j) {
                    omitted.insert(j);
                }
            }
            if !entry.staged {
                verify_metadata(&tree)?;
            }
            let old = snapshots.insert(
                entry.name.generation(),
                Directory {
                    inputs,
                    withdrawals: omitted,
                    policy: self.policy_revision(manifest.policy_digest.as_ref())?,
                    sealed: !entry.staged,
                    projected: projected.contains(entry.name.as_str()),
                },
            );
            ensure!(old.is_none(), "multiple directories for one Begin");
        }
        ensure!(
            served_binaries == expected_binaries,
            "binary search disagrees with PG snapshot {pg:?}: got {served_binaries:?}, expected {expected_binaries:?}"
        );
        let mut owner = 0;
        let mut actors = BTreeMap::new();
        for (i, actor) in self.actors.iter().enumerate() {
            if actor.session.is_some() {
                ensure!(owner == 0, "multiple session lock owners");
                owner = i + 1;
            }
            actors.insert(i + 1, actor.work.view());
        }
        Ok(Projection {
            actors,
            lock: owner,
            status: row.as_ref().map_or("absent", |r| r.state.as_str()).into(),
            generation: row.as_ref().map_or(0, |r| r.generation),
            pg: pg.as_ref().map_or(0, SnapshotName::generation),
            pg_inputs: row
                .as_ref()
                .map(|r| project_inputs(&r.inputs))
                .transpose()?
                .unwrap_or_default(),
            pg_applied,
            pg_policy: self
                .policy_revision(row.as_ref().and_then(|row| row.policy_digest.as_ref()))?,
            current: current.as_ref().map_or(0, SnapshotName::generation),
            snapshots,
            inputs,
            withdrawals,
            policy: policy.unwrap_or(0),
            pending: !self.requests.is_empty(),
        })
    }

    fn policy_revision(&self, digest: Option<&Sha256>) -> Result<usize> {
        let Some(digest) = digest else {
            return Ok(0);
        };
        ensure!(
            self.checkpoint
                .as_ref()
                .is_some_and(|checkpoint| &checkpoint.digest == digest),
            "unexpected policy digest {digest}"
        );
        Ok(1)
    }
}

async fn mark_failed(f: &Fixture, generation: i64, reason: &str) -> Result<()> {
    let mut tx = f.db().pool().begin().await?;
    advisory::xact_lock(&mut tx, "publish-request", &f.id.to_string()).await?;
    match PgPublishedRepos
        .mark_failed(&mut tx, f.id, generation, reason)
        .await
    {
        Ok(_) => tx.commit().await?,
        Err(PublishError::StaleGeneration) => tx.rollback().await?,
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

// GC can invalidate a superseded staging handle. It must never mask a real
// error on a live directory or allow the stale publisher to recreate it.
async fn after_gc(f: &Fixture, generation: i64, result: Result<Work>) -> Result<Work> {
    let exists = f
        .snapshots()
        .await?
        .iter()
        .any(|s| s.name.generation() == generation);
    if exists {
        result
    } else {
        ensure!(result.is_err(), "advanced a collected directory");
        Ok(Work::Idle)
    }
}

// Each independent EnvImport maps to one generation of a different build arch.
fn project_inputs(inputs: &PublishInputs) -> Result<BTreeSet<i64>> {
    inputs
        .iter()
        .map(|(arch, &generation)| {
            ensure!(generation == 1, "unexpected index generation {generation}");
            input_id(arch.as_str())
        })
        .collect()
}

fn input_id(arch: &str) -> Result<i64> {
    match arch {
        X86 => Ok(1),
        ARM => Ok(2),
        other => bail!("unexpected input {other}"),
    }
}
