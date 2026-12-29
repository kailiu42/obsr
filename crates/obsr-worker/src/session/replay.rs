//! Drive the session core one model step at a time, with a manually polled
//! request stream. The loopback test covers actual slot spawning and I/O.

#[path = "../../tests/support/lifecycle_trace.rs"]
mod trace;

use std::task::Waker;

use obsr_proto::worker::v1::Drain;

use super::*;
use trace::{Event, Phase, State};

const JOB: u64 = 1;
const ATTEMPT: u32 = 1;
const REVISION: u32 = PROJECT_BOOT_PROTOCOL_REVISION;
const SLOT_RESOURCES: ResourceVector = ResourceVector {
    cpu_millis: 1_000,
    memory_bytes: resources::MIB,
    disk_bytes: resources::MIB,
};

#[tokio::test]
async fn lifecycle_supervisor_slots_and_receipts() -> Result<()> {
    for (scenario, seed) in trace::scenarios() {
        let states = trace::generate(scenario, &seed).await?;
        let root = tempfile::tempdir()?;
        let mut replay = Replay {
            supervisor: Supervisor::new(runtime(root.path()).await?, 2),
            port: None,
            ready: 0,
            closing: false,
            eof: false,
        };
        for (index, state) in states.iter().enumerate() {
            let step = format!(
                "local {} seed {seed} step {index}: {state:?}",
                scenario.main
            );
            eprintln!("{step}");
            replay.apply(state).with_context(|| step)?;
        }
    }
    Ok(())
}

struct Replay {
    supervisor: Supervisor,
    port: Option<Port>,
    ready: u32,
    closing: bool,
    eof: bool,
}

impl Replay {
    fn port(&mut self) -> Result<&mut Port> {
        self.port.as_mut().context("no model transport")
    }

    fn apply(&mut self, state: &State) -> Result<()> {
        match state.event {
            Event::Init => ensure!(self.port.is_none(), "already connected"),
            Event::Welcome => {
                ensure!(self.port.is_none(), "overlapping transports");
                validate_welcome(
                    &Welcome {
                        session_id: "lifecycle-mbt".into(),
                        heartbeat_interval: 1,
                        protocol_revision: REVISION,
                    },
                    REVISION,
                    true,
                )?;
                self.port = Some(Port::new());
                if self.supervisor.drain_source.is_some() {
                    self.withdraw()?;
                }
            }
            Event::Ready => {
                let port = self.port.as_ref().context("no model transport")?;
                let supervisor = &self.supervisor;
                ensure!(
                    supervisor.slots.advertise(
                        port.sink(),
                        &supervisor.runtime.resources,
                        supervisor.mode,
                    )?,
                    "Ready deferred despite idle slots",
                );
                self.observe_ready()?;
            }
            Event::Assign => {
                let port = self.port.as_ref().context("no model transport")?;
                let supervisor = &mut self.supervisor;
                supervisor.slots.assign(
                    port.sink(),
                    &supervisor.runtime.resources,
                    &supervisor.runtime.config,
                    supervisor.mode,
                    assignment(JOB),
                    |_, _, cap, launch| {
                        let (lease, _) = watch::channel(Some(slot::LeaseConnection {
                            id: 1,
                            revision: launch.revision,
                            deadline: launch.deadline,
                        }));
                        let (cap, _) = watch::channel(cap);
                        let (cancel, _) = watch::channel(CancelMode::Unspecified);
                        slot::Handle { lease, cap, cancel }
                    },
                )?;
                self.port()?.expect(Outgoing::JobStarted(JobStarted {
                    job_id: JOB,
                    attempt: ATTEMPT,
                    slot: 0,
                }))?;
                // Admission also sends a Ready on the resource-aware wire.
                // The trace projects the separate Ready event, not this frame.
                self.port()?.expect(Outgoing::Ready(Ready {
                    free_slots: 1,
                    free: Some(SLOT_RESOURCES),
                }))?;
            }
            Event::AdminDrain => {
                let port = self.port.as_ref().context("no model transport")?;
                admin_drain(&mut self.supervisor, port)?;
                self.withdraw()?;
            }
            Event::HostDrain => {
                self.supervisor.event(slot::Event::Drain(slot::HostDrain {
                    reason: "lifecycle_mbt",
                    slot: 0,
                    job_id: JOB,
                    attempt: ATTEMPT,
                }));
                self.withdraw()?;
                let port = self.port.as_mut().context("no model transport")?;
                admin_drain(&mut self.supervisor, port)?;
                self.supervisor
                    .control(port.sink(), Incoming::AssignJob(assignment(2)))?;
                port.expect(Outgoing::JobFinished(JobFinished {
                    job_id: 2,
                    attempt: ATTEMPT,
                    outcome: JobOutcome::Badhost.into(),
                    committed: false,
                }))?;
            }
            Event::Disconnect => {
                self.port.take().context("no transport to disconnect")?;
                self.supervisor.disconnected();
            }
            Event::Retry => ensure!(
                self.supervisor.slots.resume()
                    == [ResumeJob {
                        job_id: JOB,
                        attempt: ATTEMPT,
                        lease_id: 1,
                    }],
                "disconnection lost the resumable assignment",
            ),
            Event::Resume => {
                let port = self.port.as_ref().context("no model transport")?;
                let assignment = assignment(JOB);
                self.supervisor.control(
                    port.sink(),
                    Incoming::LeaseRenewed(LeaseRenewed {
                        job_id: JOB,
                        attempt: ATTEMPT,
                        lease_id: 2,
                        lease_expires_at: assignment.lease_expires_at,
                        capability_token: assignment.capability_token,
                    }),
                )?;
                ensure!(
                    self.supervisor
                        .slots
                        .find(JOB, ATTEMPT)
                        .is_some_and(|(_, assignment)| assignment.generation == 2
                            && matches!(assignment.lease, Lease::Held(_))),
                    "new lease was not retained",
                );
            }
            Event::Finish => {
                self.supervisor.event(slot::Event::Finished(0, result()));
                ensure!(
                    self.supervisor.slots.entries[0]
                        .as_ref()
                        .is_some_and(|assignment| matches!(
                            assignment.work,
                            Work::Terminal { queued: false, .. }
                        )),
                    "terminal result did not stay in the occupied slot before enqueue",
                );
            }
            Event::Queue => {
                let port = self.port.as_ref().context("no model transport")?;
                self.supervisor.slots.report(&port.outbox)?;
                ensure!(
                    !port.requests.control.is_empty() && port.receipts.is_empty(),
                    "enqueue must leave a pending frame, not a transport Receipt",
                );
                ensure!(
                    !self.supervisor.exit(),
                    "supervisor can exit with an unpolled terminal report",
                );
            }
            Event::Receipt => {
                let port = self.port()?;
                port.expect(Outgoing::JobFinished(result()))?;
                let receipt = port
                    .receipts
                    .try_recv()
                    .context("transport poll gave no Receipt")?;
                ensure!(
                    self.supervisor.slots.reported(receipt, None)?,
                    "polled result failed to release its slot",
                );
            }
            Event::Check => self.closing = self.supervisor.exit(),
            Event::Close => {
                ensure!(self.closing, "closing without a positive exit decision");
                let Port {
                    outbox,
                    mut requests,
                    ..
                } = self.port.take().context("no transport to close")?;
                drop(outbox);
                self.eof = matches!(poll_requests(&mut requests), Poll::Ready(None));
                self.supervisor.disconnected();
            }
        }

        let runs = self.supervisor.slots.entries.iter().flatten().count() as u32;
        let mode = if self.eof {
            Phase::Exited
        } else if self.closing {
            Phase::Closing
        } else {
            match self.supervisor.mode {
                Mode::Accepting => Phase::Accepting,
                Mode::Draining => Phase::Draining,
                _ => bail!("unexpected supervisor shutdown mode"),
            }
        };
        let exit_code = u32::from(self.supervisor.shutdown_result().is_err());
        ensure!(
            (mode, runs, self.ready, exit_code)
                == (state.mode, state.runs, state.ready, state.exit_code),
            "observed mode={mode:?} runs={runs} ready={} exitCode={exit_code}",
            self.ready,
        );
        if !matches!(state.event, Event::Queue | Event::Close)
            && let Some(port) = &mut self.port
        {
            ensure!(
                matches!(poll_requests(&mut port.requests), Poll::Pending)
                    && port.receipts.is_empty(),
                "unexpected extra control frame or Receipt after {:?}",
                state.event,
            );
        }
        eprintln!(
            "  observed mode={mode:?} runs={runs} ready={} exitCode={exit_code}",
            self.ready,
        );
        Ok(())
    }

    fn observe_ready(&mut self) -> Result<()> {
        self.ready = match poll_requests(&mut self.port()?.requests) {
            Poll::Ready(Some(SessionRequest {
                message:
                    Some(Outgoing::Ready(Ready {
                        free_slots,
                        free: Some(_),
                    })),
            })) => free_slots,
            frame => bail!("expected resource-aware Ready, got {frame:?}"),
        };
        Ok(())
    }

    fn withdraw(&mut self) -> Result<()> {
        // This is the same outbox operation serve() runs before exit().
        self.port()?.sink().withdraw_capacity()?;
        self.observe_ready()
    }
}

struct Port {
    outbox: Outbox,
    requests: Requests,
    receipts: mpsc::UnboundedReceiver<Receipt>,
}

impl Port {
    fn new() -> Self {
        let (outbox, control) = mpsc::channel(8);
        let (_, progress) = mpsc::channel(1);
        let (reported, receipts) = mpsc::unbounded_channel();
        Self {
            outbox,
            requests: Requests {
                control,
                progress,
                reported,
            },
            receipts,
        }
    }

    fn sink(&self) -> SessionSink<'_> {
        SessionSink {
            outbox: &self.outbox,
            telemetry: None,
            revision: REVISION,
            advertised_pesign: false,
            advertised_yocto: false,
            advertised_yocto_checks: false,
            recipe_checks: None,
            persistence: None,
            yocto: None,
        }
    }

    fn expect(&mut self, message: Outgoing) -> Result<()> {
        let frame = poll_requests(&mut self.requests);
        ensure!(
            frame == Poll::Ready(Some(request(message.clone()))),
            "expected {message:?}, got {frame:?}",
        );
        Ok(())
    }
}

fn poll_requests(requests: &mut Requests) -> Poll<Option<SessionRequest>> {
    Pin::new(requests).poll_next(&mut TaskContext::from_waker(Waker::noop()))
}

fn admin_drain(supervisor: &mut Supervisor, port: &Port) -> Result<()> {
    supervisor.control(
        port.sink(),
        Incoming::Drain(Drain {
            reason: "lifecycle MBT".into(),
        }),
    )
}

fn assignment(job_id: u64) -> AssignJob {
    AssignJob {
        job_id,
        attempt: ATTEMPT,
        lease_id: 1,
        lease_expires_at: (SystemTime::now() + Duration::from_secs(120))
            .duration_since(UNIX_EPOCH)
            .expect("Unix wall clock")
            .as_secs(),
        capability_token: "obsrcap.lifecycle".into(),
        buildinfo: tests::buildinfo("sample.spec", "Type: spec"),
        ..Default::default()
    }
}

fn result() -> JobFinished {
    JobFinished {
        job_id: JOB,
        attempt: ATTEMPT,
        outcome: JobOutcome::Succeeded.into(),
        committed: true,
    }
}

async fn runtime(root: &std::path::Path) -> Result<Arc<Runtime>> {
    // The private replay does not contact these endpoints; the TLS sibling
    // covers the real network path without adding test hooks to Runtime.
    let config: crate::config::WorkerConfig = serde_saphyr::from_str(&format!(
        r#"
worker: {{pool: lifecycle-mbt, slots: 2, hostarch: x86_64}}
gateway: {{url: "https://localhost:1"}}
oidc: {{issuer: "https://localhost:1", client_id: lifecycle-mbt, client_secret_file: /unused}}
storage: {{trusted_origins: ["https://localhost:1"]}}
build: {{root_dir: "{root}/build", vm_type: kvm, native_kvm: {{}}}}
cache: {{dir: "{root}/cache"}}
"#,
        root = root.display(),
    ))?;
    let resources = resources::Resources::fixture(
        ResourceVector {
            cpu_millis: 2_000,
            memory_bytes: 2 * resources::MIB,
            disk_bytes: 2 * resources::MIB,
        },
        SLOT_RESOURCES,
    );
    Ok(Arc::new(Runtime {
        gateway: gateway::Gateway::new(&config).await?,
        plane: config.plane()?,
        cache: crate::cache::BinaryCache::open(&config.cache).await?,
        config,
        resources,
        native_kvm: None,
        cgroups: None,
        kube: None,
        yocto: None,
        ready: watch::channel(false).0,
    }))
}
