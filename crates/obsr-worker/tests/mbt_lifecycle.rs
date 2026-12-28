//! Replay the Quint lifecycle over the daemon's real loopback mTLS session.

#![cfg(target_os = "linux")]

#[allow(
    dead_code,
    unused_imports,
    reason = "worker_tls uses the rest of this fixture"
)]
mod support;
#[path = "support/lifecycle_trace.rs"]
mod trace;

use anyhow::{Context, Result, ensure};
use obsr_proto::worker::v1::session_request::Message as FromWorker;
use obsr_proto::worker::v1::session_response::Message as ToWorker;
use obsr_proto::worker::v1::{CommitResultStatus, Drain, JobFinished, JobOutcome, ResumeJob};
use tokio::sync::oneshot;
use tonic::Status;

use support::{Build, CommitReply, Session, Worker, assign, renew, within};
use trace::{Event, Phase, State};

const JOB: u64 = 1;
const FAULT: u64 = 2;
const LEASE: u64 = 11;
const RENEWED: u64 = LEASE + 1;

#[tokio::test]
async fn lifecycle_over_tls() -> Result<()> {
    for (scenario, seed) in trace::scenarios() {
        let states = trace::generate(scenario, &seed).await?;
        let mut replay = Replay {
            worker: Worker::start(2, 120).await,
            session: None,
            build: None,
            commit: None,
            lease: LEASE,
            advertised: 0,
            visible_runs: 0,
        };
        for (index, state) in states.iter().enumerate() {
            let step = format!("TLS {} seed {seed} step {index}: {state:?}", scenario.main);
            eprintln!("{step}");
            replay
                .apply(state)
                .await
                .with_context(|| format!("{step}\n{}", replay.worker.output()))?;
        }
    }
    Ok(())
}

struct Replay {
    worker: Worker,
    session: Option<Session>,
    build: Option<(u32, Build)>,
    commit: Option<oneshot::Sender<Result<CommitResultStatus, Status>>>,
    lease: u64,
    // The peer sees started-but-unreported attempts, not the worker's slots.
    advertised: u32,
    visible_runs: u32,
}

impl Replay {
    fn session(&mut self) -> Result<&mut Session> {
        self.session.as_mut().context("no active TLS session")
    }

    async fn apply(&mut self, state: &State) -> Result<()> {
        let evidence = match state.event {
            Event::Init => {
                let session = self.worker.connect().await;
                ensure!(
                    session.hello.resume.is_empty(),
                    "unexpected initial resume tuples: {:?}",
                    session.hello.resume
                );
                self.session = Some(session);
                "initial Hello with no resumable attempts"
            }
            Event::Welcome => {
                let reconnecting = self.build.is_some();
                let session = self.session()?;
                session.welcome().await;
                if reconnecting {
                    // Reconnecting must withdraw before processing a new lease.
                    self.advertised = ready(session).await?;
                    "reconnected and observed capacity withdrawal"
                } else {
                    "sent initial Welcome; next step requires Ready"
                }
            }
            Event::Ready => {
                self.advertised = ready(self.session()?).await?;
                "received initial Ready"
            }
            Event::Assign => {
                let session = self.session()?;
                session.send(ToWorker::AssignJob(assign(JOB, LEASE))).await;
                let slot = started(session, JOB).await?;
                self.build = Some((slot, self.worker.wait_build(slot).await));
                self.visible_runs += 1;
                "JobStarted and fixture reached build release gate"
            }
            Event::AdminDrain => {
                let session = self.session()?;
                admin_drain(session).await;
                self.advertised = ready(session).await?;
                "observed capacity withdrawal after administrative Drain"
            }
            Event::HostDrain => {
                // Fault only a spare slot's initialization: the modeled job
                // remains alive and still owns its original slot.
                let active_slot = self.build.as_ref().context("missing active build")?.0;
                ensure!(active_slot < 2, "invalid active slot {active_slot}");
                let blocked = 1 - active_slot;
                self.worker.block_slot_initialization(blocked);
                let session = self.session()?;
                session
                    .send(ToWorker::AssignJob(assign(FAULT, LEASE)))
                    .await;
                ensure!(
                    started(session, FAULT).await? == blocked,
                    "fault probe did not run on the blocked slot",
                );
                let withdrawal = ready(session).await?;
                finished(session, FAULT, JobOutcome::Badhost, false).await?;
                admin_drain(session).await;
                reject_new_work(session, 3).await?;
                self.advertised = withdrawal;
                self.worker.gateway.check_publication(FAULT, 0, |_| {});
                self.worker.gateway.check_publication(3, 0, |_| {});
                "spare slot faulted, Ready withdrawn, new work refused after later admin Drain"
            }
            Event::Disconnect => {
                self.session
                    .take()
                    .context("missing old session")?
                    .cut()
                    .await;
                self.advertised = 0;
                "cut old TLS session"
            }
            Event::Retry => {
                let session = self.worker.connect().await;
                ensure!(
                    session.hello.resume
                        == [ResumeJob {
                            job_id: JOB,
                            attempt: 1,
                            lease_id: LEASE,
                        }],
                    "reconnect lost or duplicated the running lease: {:?}",
                    session.hello.resume
                );
                self.session = Some(session);
                "new Hello retained precisely the original lease"
            }
            Event::Resume => {
                let session = self.session()?;
                session
                    .send(ToWorker::LeaseRenewed(renew(JOB, RENEWED)))
                    .await;
                reject_new_work(session, 4).await?;
                self.lease = RENEWED;
                self.worker.gateway.check_publication(4, 0, |_| {});
                "sent higher lease; new work still refused, renewed publication checked at Receipt"
            }
            Event::Finish => {
                let (entered, committed) = oneshot::channel();
                let (reply, receive) = oneshot::channel();
                self.worker.gateway.script([CommitReply::Held {
                    entered,
                    reply: receive,
                }]);
                let (_, build) = self.build.take().context("missing build to finish")?;
                build.finish();
                within("terminal build to enter held CommitResult", committed).await?;
                // A round-trip must succeed without EOF, JobStarted, or a
                // premature JobFinished while CommitResult is still held.
                reject_new_work(self.session()?, 5).await?;
                self.worker.gateway.check_publication(5, 0, |_| {});
                self.commit = Some(reply);
                "CommitResult held, no premature JobFinished or EOF"
            }
            Event::Queue => {
                // The gRPC peer cannot see the local outbox. Release publication
                // and let the private replay check the queue/Receipt boundary.
                self.commit
                    .take()
                    .context("missing held CommitResult")?
                    .send(Ok(CommitResultStatus::Accepted))
                    .map_err(|_| {
                        anyhow::anyhow!("worker abandoned the staged result before reply")
                    })?;
                "released CommitResult; local outbox is only observed by the private replay"
            }
            Event::Receipt => {
                finished(self.session()?, JOB, JobOutcome::Succeeded, true).await?;
                self.worker.gateway.check_publication(JOB, 1, |calls| {
                    let commit = calls[0];
                    assert_eq!(commit.request.lease_id, self.lease);
                    assert_eq!(commit.capability_generation, self.lease);
                });
                ensure!(self.worker.gateway.starts(JOB) == 1, "job restarted");
                self.visible_runs = self
                    .visible_runs
                    .checked_sub(1)
                    .context("no admitted job to report")?;
                "committed JobFinished arrived once for the current lease"
            }
            Event::Check => {
                let session = self.session()?;
                within("draining daemon to close its request stream", async {
                    while let Some(frame) = session.next_or_eof().await {
                        ensure!(
                            matches!(frame, FromWorker::Heartbeat(_)),
                            "unexpected frame after drain: {frame:?}",
                        );
                    }
                    Ok::<_, anyhow::Error>(())
                })
                .await?;
                // The gateway now closes its direction of the stream as well.
                self.session = None;
                ensure!(state.mode == Phase::Closing, "request EOF outside Closing");
                "clean request EOF without new control frames"
            }
            Event::Close => {
                let status = self.worker.exited().await;
                ensure!(
                    state.mode == Phase::Exited
                        && status.code() == Some(i32::try_from(state.exit_code)?),
                    "wrong daemon exit: {status}",
                );
                if !status.success() {
                    ensure!(
                        self.worker
                            .stderr()
                            .contains("worker drained after a host fault"),
                        "nonzero exit was not due to a host fault",
                    );
                    "process exited with the host fault diagnostic"
                } else {
                    "process exited cleanly"
                }
            }
        };
        ensure!(
            (self.advertised, self.visible_runs) == (state.ready, state.runs),
            "{evidence}; observed Ready({}) and {} started-but-unreported attempts",
            self.advertised,
            self.visible_runs,
        );
        eprintln!(
            "  {evidence}; Ready({}), {} started-but-unreported attempts",
            self.advertised, self.visible_runs,
        );
        Ok(())
    }
}

async fn control_frame(session: &mut Session) -> FromWorker {
    within("non-heartbeat lifecycle frame", async {
        loop {
            let frame = session.next().await;
            if !matches!(frame, FromWorker::Heartbeat(_)) {
                return frame;
            }
        }
    })
    .await
}

async fn ready(session: &mut Session) -> Result<u32> {
    match control_frame(session).await {
        FromWorker::Ready(ready) if ready.free.is_none() => Ok(ready.free_slots),
        frame => anyhow::bail!("expected revision 1 Ready, got {frame:?}"),
    }
}

async fn started(session: &mut Session, job: u64) -> Result<u32> {
    match control_frame(session).await {
        FromWorker::JobStarted(started) if started.job_id == job && started.attempt == 1 => {
            Ok(started.slot)
        }
        frame => anyhow::bail!("expected JobStarted({job}/1), got {frame:?}"),
    }
}

async fn finished(
    session: &mut Session,
    job: u64,
    outcome: JobOutcome,
    committed: bool,
) -> Result<()> {
    let frame = control_frame(session).await;
    ensure!(
        frame
            == FromWorker::JobFinished(JobFinished {
                job_id: job,
                attempt: 1,
                outcome: outcome.into(),
                committed,
            }),
        "expected JobFinished({job}/1, {outcome:?}, committed={committed}), got {frame:?}",
    );
    Ok(())
}

async fn admin_drain(session: &Session) {
    session
        .send(ToWorker::Drain(Drain {
            reason: "lifecycle MBT".into(),
        }))
        .await;
}

async fn reject_new_work(session: &mut Session, job: u64) -> Result<()> {
    session.send(ToWorker::AssignJob(assign(job, LEASE))).await;
    finished(session, job, JobOutcome::Badhost, false).await
}
