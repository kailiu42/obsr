# Protocol models

These Quint models specify the protocol behavior required by RFC-0002.
Change the model with (or before) a corresponding implementation change.
Each modeled PostgreSQL operation must be atomic in the implementation.
The models expose named actions for model-based testing and versioned
transition exports for comparison with `obsr-db`: M1 exports `build_jobs`;
M2 exports `sign_tasks` and `published_repos`; M3 exports the Yocto planner
and shared build job state machines.

## Running the checks

Install Node.js (18 or later), npm, Bash and `jq`. Run these from the
repository root:

```sh
(cd spec && npm ci --ignore-scripts)
spec/scripts/quint-ci.sh typecheck
spec/scripts/quint-ci.sh test
spec/scripts/quint-ci.sh sim
spec/scripts/quint-ci.sh mutants
spec/scripts/quint-ci.sh transitions --check
```

To update the committed transition export after changing the model:

```sh
spec/scripts/quint-ci.sh transitions dispatch > spec/dispatch/transitions.json
spec/scripts/quint-ci.sh transitions publish > spec/publish/transitions.json
spec/scripts/quint-ci.sh transitions yocto > spec/yocto/transitions.json
```

The runner uses pre-installed backends. On Linux x86-64, use the versions
and SHA-256 digests in [`.github/verify-tools.env`](../.github/verify-tools.env).
Verify each release archive before extracting it:

- For simulation and mutation checks: unpack
  `quint_evaluator-x86_64-unknown-linux-gnu.tar.gz` from the
  [Quint evaluator releases](https://github.com/quint-co/quint/releases)
  into `${QUINT_HOME:-$HOME/.quint}/rust-evaluator-v<VERSION>/`.
- For TLC: unpack `apalache.tgz` from the
  [Apalache releases](https://github.com/apalache-mc/apalache/releases)
  into `${QUINT_HOME:-$HOME/.quint}/apalache-dist-<VERSION>/`, retaining
  the `apalache/` directory. Install a Java 21 JRE and put its `bin` directory
  on `PATH`.

The `setup-quint` action performs the same installation in CI.

```sh
spec/scripts/quint-ci.sh tlc dispatch safety
spec/scripts/quint-ci.sh tlc dispatch liveness
spec/scripts/quint-ci.sh sim-deep
```

The fixed-seed simulator checks safety but does not prove it. Deterministic
tests reach the relevant states and replay known errors. TLC checks the
finite model, not the Rust implementation. Nightly simulation prints its
random seed for replay. The runner saves TLC statistics and failure traces
in `spec/out/dispatch/tlc-*.log`.

### Dispatch replay against the implementation

With the local `quint` CLI on `PATH`, replay model traces against two
loopback dispatcher replicas backed by PostgreSQL and Valkey:

```sh
PATH="$PWD/spec/node_modules/.bin:$PATH" \
  cargo test -p obsr-dispatcher --features mbt --test mbt_dispatch -- --nocapture
```

The fixtures use Docker unless `OBSR_TEST_DATABASE_URL` (a role with
`CREATEDB`) and `OBSR_TEST_REDIS_URL` select external services. The replay
entrypoint uses M1's actions within a bounded schedule that can be driven
over gRPC and compares durable job state after every step.

`ReplayResourceRetry` uses the model's `ResourceRetry` transition when a
retry destination is available. It submits `CommitResult(FAILED)` with
an executor-observed OOM kill from a revision-2 worker in a memory-enforced
pool. The driver expects `Accepted` and a `scheduled` row. It checks the
model's `resourceRetries` against the durable counter on active attempts
and against accepted OOM history on inactive rows. The driver uses the
production resource retry ceiling of 3 and does not exercise the separate
weak-evidence limit or race retry. A first ordinary delivery of `FAILED`
carries no telemetry and, for a live, uncancelled current attempt, commits
to `finished` instead.

The fixed `resourceRetryInit` regression requeues a failed result,
replays it read-only, then claims the same job on a new lease and checks
that the old result is fenced. It finally commits an ordinary failure on
the new attempt to verify that a prior resource retry does not make it
retryable.

The dispatch transition drift test also runs without the `mbt` feature:
`cargo test -p obsr-dispatcher --test transitions_drift`. `ResourceRetry`
uses existing edges from active states back to `scheduled`; neither the
transition table nor its committed drift fixture changes.

For a dispatch replay failure in `mbt-random`, download the
`mbt-failures-<run_attempt>` artifact within seven days and inspect
`dispatch-primary-failure.txt` for the initial replay or `dispatch-failure.txt`
for the known seeds. The trace number, ordered actions and picks, and
error are the authoritative record of what failed. To regenerate the
same set of traces, rerun the dispatch command with the `QUINT_SEED` and
`OBSR_MBT_TRACES` printed in CI. The runner reads trace files in filesystem
(`read_dir`) order, so a rerun may replay them in a different order and
report a different trace number for the same failure.

To rerun in CI, select **Verify Nightly → Run workflow** and set `quint_seed`
to `0x` followed by 1–16 lowercase hex digits. Scheduled runs and blank inputs
use a fresh random seed. After the initial replay, dispatch also runs 500
traces per seed in `dispatch/mbt_known_seeds.txt`, even if the initial replay
failed. These seeds add coverage; changing Quint or the spec can change the
traces. The exact OBSR-198 regressions live in `dispatch_mbt_regress.qnt`:

- `0xfd5aa598705d`: `supersedeInit` checks that repeating a discard does
  not enqueue a second cancellation.
- `0x379815e77d7c`: `staleFinishInit` checks that a stale finish ends stream
  ownership, and `reapCancelledInit` checks that reaping a cancelled job
  frees the slot for the next claim. The original CI timeout had no trace dump.

### Signing and publishing replay against the implementation

M2 has a driver for each component. Both use PostgreSQL (Docker or
`OBSR_TEST_DATABASE_URL` as above), a temporary volume and a test signer.
To reproduce the fixed-seed `mbt` job, install `createrepo_c` and run:

```sh
export PATH="$PWD/spec/node_modules/.bin:$PATH"
export QUINT_SEED=0x4f425352 OBSR_MBT_TRACES=50
cargo test -p obsr-repostore --features mbt --test mbt_sign -- --nocapture
cargo test -p obsr-publisher --features mbt --test mbt_publish -- --nocapture
```

For `mbt-random`, use the seed printed by the nightly job and set
`OBSR_MBT_TRACES=500`. Dispatch, signing, and publishing use that same seed
in separate steps, so a dispatch failure does not stop signing or publishing.
The transition export comparison also runs without the `mbt` feature:
`cargo test -p obsr-publisher --test transitions_drift`.

The publisher replay fixture imports generic RPMs for two build
architectures. It can replay the pointer and selective-withdrawal sequence
from the Yocto feed witness, but it does not represent a Yocto plan, a feed
closure, or its package files. Those behaviors use real Yocto checkpoints
and package samples in `publish_round`.

## M1: dispatch

PostgreSQL owns the job state and write fences. The dispatcher replicas
exchange assignments, renewals, cancellations and results with workers
over a bounded unordered bag: delivery can be late, repeated or lost.
Redis heartbeat TTLs help decide when to reap but cannot authorize a write.

Cancellation precedence is `discard > kill > badhost`. In particular, a
later `kill` cannot make a discarded result importable. While a superseded
row still holds the runnable key, the replacement waits for that row to
leave the runnable states before insertion. A stale `AssignJob` or result
message cannot restore the old row's authority.

`ResourceRetry` models a server-side classification of a pending `FAILED`
commit, not a worker outcome or a separate RPC. In the model, delivery can
commit the failure normally or take the resource retry branch. The retry
requires a live current attempt and lease, no cancellation, unused resource
retry budget, and room for another claim under `MAX_ATTEMPTS`. In one write
it releases the assignment, returns the job to `scheduled`, records the failed
commit for idempotent replay, and increments `resourceRetries` without
penalizing the worker as badhost. The retry itself does not increment the
attempt; the next claim does and issues a new lease. Repeating the same
committed result is read-only; old tokens cannot write to a later claim.

D-S10 checks that the durable counter stays within the resource retry
budget and that a resource-requeued row has a positive retry count, room
for another claim, and no badhost penalty for the reporting worker.

The mutation cases cover the following implementation requirements:

| Mutation | Required behavior |
| --- | --- |
| `commit_no_lease` | Commit fences on the current attempt and lease ID, and checks expiry before writing. Repeating the same committed result is a no-op. |
| `handover_reuses_lease` | A session transfer issues a lease newer than the pre-write sequence, even on the same attempt. |
| `claim_no_attempt_cap` | Stop claiming once the attempt limit is reached; the scheduler can then mark the row failed. |
| `cancel_mode_overwrite` | A superseding discard survives subsequent cancel requests. |
| `badhost_in_memory` | The badhost penalty survives a change of dispatcher. |
| `renew_drops_cancel` | A renewal response carries pending cancellation when the lease is still live. |
| `reap_no_epoch` | Reaping writes are fenced by the current leader epoch. |
| `resource_retry_no_lease` | A failed result cannot trigger a resource retry after its lease expires. |
| `resource_retry_ignores_cancel` | A pending cancellation blocks a resource retry, including a superseding discard. |
| `resource_retry_no_limit` | Exhausting the resource retry budget blocks another resource retry even if another claim is available. |
| `resource_retry_at_attempt_cap` | A resource retry cannot requeue a job that has no claims left. |
| `resource_retry_writes_badhost` | A resource retry does not penalize the reporting worker. |

| Constant | Meaning |
| --- | --- |
| `JOBS`, `PKG_OF` | Finite job revisions and their package keys; revisions can share a key. |
| `WORKERS`, `SLOTS`, `DISPATCHERS` | Worker identities, per-worker capacity and dispatcher replicas. |
| `MAX_ATTEMPTS` | Maximum number of claims per job. A handover rotates the lease without counting as a claim. |
| `RESOURCE_RETRIES` | Maximum number of resource-triggered requeues per job, separate from the claim limit. |
| `LEASE_TICKS`, `HEARTBEAT_TICKS`, `BADHOST_TICKS` | Durations represented by saturating countdowns. |
| Fault budgets | Bound individual faults and total disturbances per trace. |
| `BUGS` | Fault injection for counterexample instances only; empty in the normative model. |

`dispatch_bounds.TLC` has two job revisions sharing one runnable key,
two workers with one slot each, and two dispatchers. It sets
`MAX_ATTEMPTS = LEASE_TICKS = 2`, `RESOURCE_RETRIES = 1`, and allows at
most two faults in total (at most one of each kind). `HEAL` keeps those
bounds except for `MAX_ATTEMPTS = 3`, so the resource retry budget can
run out while another claim remains available. The `resource_retry_no_limit`
mutant uses `HEAL` for that reason. The main simulator uses `SIM`, derived
from `TLC`, not `HEAL`, with three jobs and three workers. Time has no
absolute origin: `Tick` advances lease, heartbeat and badhost countdowns,
keeping the model finite. Liveness assumes weak fairness for protocol
progress, not for fault steps.

D-L1 assumes at least one worker eventually stays online and out of
`Drain`. Slot occupancy and badhost penalties still constrain `Claim`.
If `Drain` retires every worker, `Claim` stays disabled and a scheduled
job can remain queued forever (`allDrainedCounterexampleTest`). Neither
D-L2 nor D-L3 assumes available workers.

D-L4 covers an active job superseded by a new revision. The old job has
`discard` set, cannot renew past its deadline and must release the runnable
key. The new revision remains reserved until inserted. `Enqueue` is weakly
fair **per reserved revision**: once insertion stays enabled, it must occur,
even without worker capacity. Ordinary arrivals have no fairness requirement.

D-L5 uses the same eventual capacity premise as D-L1. A resource-requeued
phase must eventually end in a commit or cancellation, or give way to an
existing requeue (release, badhost, or reap). In the last case D-L1 still
requires terminal progress under that capacity premise. This does not
guarantee a worker commit: consecutive lost attempts can end in `GiveUp`.
No new fairness assumption is made for `ResourceRetry`.

### What TLC checks

The concrete `dispatch_tlc` instance retains every message and counter for
trace replay at the `TLC` bounds. The nightly TLC safety and liveness
checks use two compositional models at the `HEAL` bounds, rather than
enumerating the Cartesian product of all message histories. Their state
counts are **not** counts of reachable concrete database snapshots.

* `induction.qnt` checks the initial state and preservation of safety by
  the real `dispatch.step`. It includes unreachable pre-states. For each
  job, status, action and affected slot, it checks the fields that determine
  the write. Both revisions share a runnable key, so at most one can hold
  a lease. Omitting an unrelated row, a drain, an exhausted fault budget or
  an offline route can enable more writes, not change the write's effect.
  `Supersede` checks both rows. A completed `discard` cannot become runnable.
  Lease numbers are compared for equality or monotonically incremented;
  current, same-attempt stale and earlier-attempt tokens represent those
  comparisons. The empty message bag enables every send; the populated bag
  checks each delivery and duplicate independently. The graph depth of two
  is intentional: the check starts again from representatives after each
  write. Safety and refinement are state/step checks with **no fairness
  assumptions**. They cover representatives, not every possible pre-state.
* `induction.qnt` also checks the initial projection and both jobs' projected
  before/after states on each concrete step against `progress_relation`.
  Stuttering is legal. A disturbance must consume concrete rank: each unused
  fault pays for up to three steps, including a reconnect and a handover.
  `sim` also runs this check on concrete histories from `traceInit` at the
  `HEAL` bounds to exercise combinations of messages, routes, epochs, drains
  and failures.
* `progress.qnt` checks temporal obligations per job. It projects away
  payloads and unrelated steps, retaining the countdowns, settlement,
  attempts, resource-requeued phase and capacity needed for progress. See
  the model for the mapping of concrete steps and weak fairness to the
  projection.

Weak fairness transfers only when a continuously enabled abstract action
has a continuously enabled concrete counterpart. `Tick`, `Reap`, `GiveUp`
and `SignSettle` retain their countdown/phase guards. When all penalties
clear, the runnable key excludes competing claims, so capacity enables
`claimFor`. With no pending result, a reporting worker can submit `Finish`
or `Commit`. For a stable token, per-kind `Deliver` must eventually remove
the finitely many stale messages and deliver a pending current result.
Once discard releases the key, no competing insert can take it and
`enqueueReserved` discharges the reservation. These arguments need no fair
fault steps. Finite disturbances make eventual permanent aggregate capacity
equivalent to a particular worker remaining available.

These reductions require review alongside any protocol change. In particular,
adding another runnable key, reading an additional field in a write, or
making a fault repeatable can invalidate the reduction argument. TLC checks
the reduced relations and representative mappings, not a universal proof
of refinement or fairness transfer.

The model does not represent gRPC transport details, `StreamLog`,
capability-token cryptography (tokens are assumed unforgeable),
`_constraints` matching, signing or import internals, priority preemption,
wall-clock skew, `Sysrq`, or `UpgradeRequired`. `Drain` stops new claims;
it does not interrupt running work. Signing and publishing internals
belong to M2 below.

## Worker lifecycle: drain, shutdown, and slot retirement

[`worker/lifecycle.qnt`](worker/lifecycle.qnt) specifies one worker process,
separately from M1's durable queue and from the builder upload session.
The implementation baseline is OBSR-576 ([#585](https://github.com/kailiu42/obsr/pull/585)).
The capacity projection belongs to OBSR-627 ([#590](https://github.com/kailiu42/obsr/pull/590))
and the end-to-end acceptance to OBSR-641. Process exit and recovery of
matching queue capacity are different obligations.

### Mode and slot transitions

The implementation references below are in
[`obsr-worker/src/session/mod.rs`](../crates/obsr-worker/src/session/mod.rs).
`Exited` and the intermediate close are model states; the implementation
ends the request stream and returns from `run`, rather than storing either
state in `Mode`.

| Source | Event / slot condition | Target and implementation effect |
| --- | --- | --- |
| Startup | New process | `Supervisor::new` starts `Accepting`; `run` and `Slots::recover` restore persisted Kube slots before connecting. A recovered slot is occupied in `AwaitingResume(None)`. No server-side eligibility before a valid `Ready`. |
| `Accepting` | Ordinary assignment, completion, pause, cooldown, or connection change | Same mode. `Slots::assign` admits new work only through lease, capacity and policy gates. Admission fences can withdraw or suppress capacity without changing supervisor mode. |
| `Accepting` | `Incoming::Drain` or `slot::Event::Drain` | `control`/`event` call `Supervisor::drain`: enter `Draining`, record server or host source and lower local readiness. `serve` tries to withdraw capacity (`free_slots=0`, zero resource vector at revision 2+). Do not start a shutdown grace timer or cancel existing work just because of drain. |
| `Draining` | Occupied; repeated drain, late assignment, lease or token expiry, or reconnect | Remain `Draining`; do not admit a new attempt. Existing attempts may still renew, resume and report under their own fences. A host fault takes precedence over a management drain. Reconnect does not clear the source, reset mode or publish positive `Ready`. |
| `Draining` | All entries `None`, including on entry | At the next local exit check, `serve` or `during_connect` takes the exit path. Online, try withdrawal, end the request stream and wait at most 2 s for the peer in `run`; if sending fails, the disconnected path still exits without waiting for a reconnection. `shutdown_result` returns success for management drain and failure for host drain (or upgrade). |
| `Accepting` / `Draining` | First SIGTERM or `UpgradeRequired` (including during handshake) | `terminate`/`upgrade` call `shutdown`: enter `Grace` with a deadline, or `Preserving` for Kube deferred start. Upgrade is a sticky failure; `signalled` makes a repeated SIGTERM in `Grace` set its deadline to now. |
| `Grace` | Empty / deadline reached while occupied | Empty can exit. On deadline, `advance_shutdown` requests `Badhost` stop on occupied slots and enters `Reporting` for `max(shutdown_grace, 1s)`. |
| `Reporting` | Empty / deadline reached while occupied | Empty can exit. On deadline, reject leases, invalidate running handles and enter `Discarding`. |
| `Discarding` | Any `Running` / only `Terminal` or `None` | `exit` waits for running work to stop, then allows exit without requiring every slot to have been reported and cleared. This is the forced shutdown path, not ordinary drain. |
| `Preserving` | Any occupancy | End the controller session, retaining Kube recovery records rather than synthesizing a finish. Recovery and persistence failures take an explicit error path. |
| `Exited` | Any event | Absorbing for this process. Restart creates another process; a new session alone does not. |

Later drain events can record a host fault but do not undo a stronger
shutdown mode. Heartbeats alone cannot restore admission. A token refresh
or `Welcome` does not extend an existing shutdown deadline.

| Slot axis / source | Event and next state | Implementation boundary |
| --- | --- | --- |
| Occupancy: `None` | A new admissible `AssignJob` creates `Running`; restore a persisted slot separately as occupied | `Slots::assign` / `recover`. A duplicate job/attempt does not launch a second runner; a newer valid lease can confirm that attempt's resume. |
| Placement: ordinary / Kube | Ordinary launches with `Reported`; Kube goes `Pending → Scheduled → Reported`, and on disconnect `Reported → Scheduled` | `assign`, `started`, `report_starts`, `disconnected`. `Reported` here refers to `JobStarted`, not completion. |
| Lease: `Held` / `AwaitingResume` | On disconnect, `Held → AwaitingResume` retains the old deadline. A valid renewal or newer resume grant returns to `Held`; deadline or rejection leads to `Rejected`, invalidating a running handle | `Slots::disconnected`, `renew`, `expire`, `Assignment::renew`/`reject`. On Kube, a new generation must be persisted before it is used. Expiry does not empty the slot. |
| Work: `Running` | Matching `Finished` creates `Terminal(Finished, queued=false)`. A matching `Unschedulable` while `Pending` creates `Terminal(Unschedulable, queued=false)` and starts cooldown | `Slots::finished` / `unschedulable` fence by slot and job/attempt. |
| Work: `Terminal`, not queued | If allowed to send, queue the report and set `queued=true`. A failed send is not a receipt; disconnect resets undelivered queued reports | `Slots::report` / `disconnected`. Awaiting resume blocks sending; an unschedulable rejection is sent only with a held lease. |
| Work: `Terminal`, queued | When `Requests::poll_next` consumes the frame, it emits a local `Receipt`. `Slots::reported` clears the matching job/attempt only after `forget` succeeds where required; a rejection receipt also matches the lease generation | Receipt is **not** a remote delivery or durable commit ACK. Queueing alone never frees a slot. Stale completion or rejection events cannot free another attempt or a newer generation's rejection. |
| Kube: `Terminal(Unschedulable, queued=false)` with `Rejected` lease | `forget` succeeds, then clear | `Slots::retire_rejected` is a separate legal retirement path; not a license to clear arbitrary terminal results offline. |

### Interface to M1

This is a mapping at the protocol boundary, not a product model, a proof
of refinement for all executions or a transfer of fairness between models.
In particular, local state changes do not by themselves authorize PG writes.

| Worker-side step | M1 action or stutter |
| --- | --- |
| A new assignment starts occupying a local slot | M1 `Claim` first reserves and sends; `Deliver(assign)` models acceptance of the current attempt. The accepted `JobStarted` corresponds to `Start`. Local duplicate or rejected admission is not a second `Claim`. |
| Server observes capacity withdrawal or disables the worker | `Drain` stops new claims for the worker in M1. Local drain before server observation, local readiness and capacity arithmetic stutter at this boundary; M1 does not model Ready delivery or the XML projection. |
| Session breaks, opens or hands over an occupied attempt | `SessionDrop`, `Connect`, and per-attempt `Reconnect` (fenced lease rotation), respectively. Local backoff, authentication, receipt of `Welcome` and restoring local persisted state are not additional M1 claims or durable writes. M1's `WorkerCrash` is a separate fault, not ordinary drain completion. |
| Heartbeat and successful lease maintenance | M1 `Heartbeat` refreshes observation TTLs; `Renew` and `Deliver(renew)` model renewal and response. Local lease invalidation stutters on the durable row. M1 `Tick` and fenced `Reap` handle lease expiry and durable recovery independently. |
| Result commit or reporting | `Commit` and its fenced `Deliver` concern `CommitResult`; uncommitted `JobFinished` maps to `Finish` and potentially to release on `Deliver(finish)`. `ResourceRetry`, if taken, is a server decision. A locally staged report, Receipt and slot retirement are not those deliveries. Local slot release stutters on the durable row; remote release or reaping must still take place when needed. |
| Local check, event processing, forced stop or bounded close | Stutter on M1 state unless a separate protocol event above is observed; for example, peer-observed stream loss corresponds to `SessionDrop` as an interface event. Local clock progress is not itself a durable lease write. |

M1's `allDrainedCounterexampleTest` remains necessary: even after a
successful process exit, if every worker stays unavailable, a scheduled
job can remain queued forever. Neither a heartbeat nor an assumed automatic
restart discharges D-L1 or D-L5.

### Bounded verification

Run the checks listed under [Running the checks](#running-the-checks)
(`typecheck`, `test`, `sim`, `mutants`, `transitions --check`), then run
these from the repository root with the same pinned tools:

```sh
spec/scripts/quint-ci.sh tlc worker safety
spec/scripts/quint-ci.sh tlc worker liveness
export PATH="$PWD/spec/node_modules/.bin:$PATH"
cargo test -p obsr-worker --lib
cargo test -p obsr-worker --test worker_tls
cargo test -p obsr-worker --features mbt --lib lifecycle
cargo test -p obsr-worker --features mbt --test mbt_lifecycle
```

Safety uses no fairness. It checks no new non-`Accepting` work or positive
`Ready`, withdrawal and stale-event fencing, no early release by ordinary
drain, and management success vs host failure. The finite lifecycle
abstraction represents one process with one or two slots, first and
subsequent sessions, two lease generations, and bounded timers. Reusing
abstract session classes permits repeated disconnect without claiming a
bound on real reconnections. Token and lease countdowns are bounded by
three ticks, and phase and close timers by two; these are abstract ticks,
not production wall-clock durations. The safety pass checks one slot with
up to two assignments, lease fencing and one Kube restart, plus a two-slot
native profile with one assignment per slot. The simulator combines both
slots with reuse and Kube actions. The liveness pass checks the single-slot
native profile, including online, handshake and backoff exits. These passes
are not an exhaustive product of the profiles. Check reachability of empty,
single and double occupancy, both drain sources and their orderings,
handshake and backoff, token expiry, failed sends, repeat SIGTERM, upgrade
and preservation across the deterministic tests and finite passes.

Liveness checks `□((Draining ∧ empty) ⇒ ◇Exited)`. A local check with empty
drain selects close/exit rather than another heartbeat; merely enabling
exit would not suffice. The fair actions are local loop scheduling
(`LocalTurn`) and clock progress (`Tick`); bounded close can complete
locally even if the peer never replies. There is **no fairness on exit,
successful authentication, connection, or network delivery**. Nonempty
drain additionally needs the runner to finish and its report to be
consumed or retired legally; a stuck runner or a permanent partition
with an undelivered terminal result is a counterexample to unconditional
nonempty progress. A `Terminal` slot is not empty. The separate SIGTERM
timeout path does not prove ordinary drain can discard results.

Run `spec/scripts/quint-ci.sh tlc worker legacy` for the `worker_old_live`
negative control. The runner requires a native liveness violation with a
cycle: an empty drained process continues taking loop turns without
exiting (the old `Drain(empty) → heartbeat*` behavior). A tool error does
not count.
The safety mutations target empty-drain looping, release at queue time
without Receipt, and mode reset on reconnect. The separate XML regression
targets resurrection of `<idle>` by a heartbeat after withdrawal.

The Rust replay drives idle drain, busy host drain, and resume-after-drain
traces from [`worker/replay.qnt`](worker/replay.qnt) through the private
supervisor and a loopback TLS session. Setting `QUINT_SEED` also selects
a reproducible trace from those three schedules. The replay checks sampled
protocol and process observations, not the whole deployment. Passing replay
does not prove the implementation exhaustively, and successful simulation
is not a TLC proof.
Record the bounds, generated/distinct states, observations, and any
counterexample from `spec/out/worker/tlc-*.log`. Save the simulation seed
and mutant trace with failures. A timeout or a missing required witness is
not a pass.

### Coverage and deployment risk inventory

This inventory records the approved OBSR-577 §3 audit against RFC-0002
§§6–8. The evidence is source, existing regressions and deployment
declarations, not a probe of Staging or a claim that these fault campaigns
passed. P0 was confirmed on the pre-fix baseline; P1 are plausible pool or
publication stalls, and P2 extends coverage. Only P0 is in scope for this
implementation verification; P1/P2 entries are verification handoffs.
A leftover build root alone does not identify the original Staging fault.

| Priority / responsibility | Evidence and premise | Counterexample or gap | Verification entrypoint / acceptance |
| --- | --- | --- | --- |
| P0 — worker exit (OBSR-576/640); dispatcher/backend capacity (OBSR-627); compat QA (OBSR-641) | `Supervisor::serve`/`during_connect`, M1 `Drain`, dispatcher `liveness.rs::HeartbeatDocument` and backend `worker_status.rs`. An empty worker runs its next local check even without a new session. The remote consistency boundary is dispatcher observation of withdrawal or disable, not local intent. | Old empty drain kept sending heartbeats without exit; a partially idle draining worker could still appear idle. A lost withdrawal can leave the old view alive until fencing or TTL expiry. | Worker checks above, `cargo test -p obsr-backend --test facade worker_status`, and QA with real PG/Valkey: partial idle → withdraw → renew/report → stream EOF; test lost withdrawal/TTL, old-session writes, new session before `Ready`, return of real capacity, and durable disable. |
| P1 — worker host / rollout | `obsr-worker/src/lib.rs` startup reclaims stale roots/cgroups; `executor/process.rs` preserves `Unreaped` evidence; `rollout/shadow.rs` and `rollout/store.rs` distinguish local drain from durable `stop_rollout`. Restart requires safe cleanup and re-established fencing. | Reusing a root with a surviving process is unsafe; stop-store failure can leave the rest of the pool running. A local drain is not evidence of pool-wide stop, nor is an audited manual release a zombie state. | Worker host fault injection at startup/reap, plus the worker `rollout` tests and `crates/obsr-compat-qa/e2e/builder-rollout-local.sh` on an isolated host: no root reuse while occupied, no advertise before safe cleanup, persistent stop across restart, explicit stop-write failure and isolation. |
| P1 — worker / scratch / kube | `obsr-worker/src/kube/execution.rs` journals intent; `obsr-scratch/src/bin/obsr-scratch/node.rs::reconcile_attempt` and `obsr-scratch/src/volume.rs::erase` reconcile/erase local scratch; `obsr-kube/src/workload.rs::delete_foreground` deletes by UID. Native KVM quarantine is process-local and depends on startup preflight to re-establish isolation. | A missing node, orphan volume or unknown identity can require an operator. Restart does not confer proof of erasure or license to reclaim another job's volume or capacity. | Kube worker and scratch integration fixtures plus the [K3s disposable validation](../deploy/helm/obsr/docs/k3s-pod-worker.md#benign-validation): inject crashes at reserve → journal → revoke → delete Job → verify erased. Check one allocation per request, no early credit release, and distinguish retryable failure, durable isolation and operator action. |
| P1 — backend / data-db | `obsr-scheduler/src/{leader,runtime,events,checker}.rs` uses fenced leadership, recovery and sweep; `obsr-publisher/src/select/checkpoints.rs` waits on dirty Finished. Recovery needs usable PG and eventually stable input, not an assumed next event. | A fatal error may require restart; if sweep/cursor logic skips dirty Finished, publication waits indefinitely with no new event. | Extend scheduler `scenario` and publisher `publish_round`/`lock_loss` fixtures with two real PG leaders; model epoch, cursor, dirty, pending, generation, outbox, and Ack together. Old epoch cannot write; re-evaluate after inputs stabilize, resend the same generation when needed, do not Ack unresolved work, and allow Ack when no request is needed. |
| P1 — sizing / dispatcher / data-db | `obsr-sizing/src/{retry,packing}.rs`, `obsr-dispatcher/src/{dispatch,reservations}.rs`: resource retry ceiling 3; weak evidence and race retries have separate limits. Holds expire, release on mismatch and are generation-fenced; renewal does not move `starts_at`. Progress needs stable matching capacity and bounded competition. | A floor under `Enforce` can exceed every host; fragmentation or a continuous stream of short jobs may starve an old job. An expired hold is not permission for a stale writer to free its replacement. | Two-worker, three-resource budget model plus real PG replay from dispatcher `packing_reservations`/`enforce_sizing`: cover the 64-candidate window, pagination, prediction error and offline workers. Check idempotent accounting and generation fencing; expected backfill completion must precede `starts_at`. Under eventual matching capacity and bounded competition, check that the old job is claimed; otherwise report why it cannot fit, without lowering its floor. |
| P1 — OIDC / dispatcher / worker | `obsr-oidc/src/token.rs` supplies original token expiry; dispatcher `session/actor.rs` stops new claims at `claim_until` but permits legitimate renewal until `auth_until`; worker `gateway.rs` obtains new tokens and short sessions do not reset backoff. Capacity recovery needs eventual usable tokens and connectivity. | Very short tokens may permit no claims; persistent IdP failure may prevent all reconnection. A late in-flight claim cannot give an expired session new authority. | Dispatcher `gateway_auth`/`session_protocol` and worker gateway/`worker_tls` fixtures with a controlled clock: exercise before/at/after both deadlines, in-flight claims, short tokens and failed refresh followed by recovery. Require a new session to recover leases, and drain handling even during backoff. |
| P2 — scheduler / worker / data-db | M3's finite fault budget, one remapping per taskhash, and monotonic claims per job. Operational prerequisites are separate from the bounded proof. | Repeated remapping, leader loss during settlement, or permanent lack of a qualified Yocto worker is not ruled out by the bounded model. | M3 Quint checks below plus PG replay for leader switch, stale attempt, no-output settlement and successive remaps. Resolve/fetch, sstate/GC, quota, trust domain, Redis progress and PR service need their own checks. |

**Audit the premises in the deployed environment:**

- **M1:** D-L1/D-L5 need eventual sustained matching, online, non-draining
  capacity; the sole `x86_64` worker in the audited Staging scenario
  violates this premise while drained. D-L2 cancellation and D-L3 expiry
  recovery do not need free capacity, but do need time, PG, the reaper,
  and per-job fair progress. D-L4 assumes fair enqueue of an already
  reserved replacement revision, not fair arrival of all inputs. Verify
  PG transaction/epoch fencing and reaping under Valkey loss with real
  fault replay. M1 does not prove transport delivery, clock agreement,
  constraint matching, upgrades, log streaming, Sysrq or preemption.
- **M2:** P-L1 needs fair restart and pointer repair, not a signer.
  P-L2 also needs import to emit a durable publication request (the dirty
  checkpoint risk above). P-L2/3/4 and P-L5 need eventually stable signing
  and key services where signing is required. Inspect the deployed Helm
  architecture scheduler, publisher sidecar and signer. On the actual
  storage, verify a single writer, locking, atomic rename, and file and
  directory fsync ordering; RWO alone proves none of them. Key rotation,
  format/content, downloads and hooks use separate tests.
- **M3:** Y-L1 needs a fair planner or superseding requests (`broken`
  from parse failure counts as planned). Y-L2 needs eventual qualified
  capacity and recovery/settlement. Y-L3 also needs source and equivalence
  updates to stop. A single node does not guarantee Yocto capability;
  finite faults are not an SLA.
- **systemd:** [`obsr-worker@.service`](../deploy/worker/obsr-worker@.service)
  declares `Restart=on-failure`, `RestartSec=5s` and
  `TimeoutStopSec=12min`. Neither a still-running drained process nor a
  clean exit restarts automatically. After administrative re-enable,
  explicitly start the worker if needed. Check the effective unit and
  overrides (`systemctl cat`, `systemctl show`, and the unit journal),
  including start limits and repeated preflight failures.
- **Kubernetes:** [`pod-worker/controller.yaml`](../deploy/helm/obsr/templates/pod-worker/controller.yaml)
  declares a single-replica `Recreate` Deployment and a RWO PVC.
  The controller container can restart even after exit 0; readiness
  failure is not a restart condition. Inspect the effective restart policy,
  Pod `lastState`, events, PVC/recovery state and backoff. Durable disable
  must keep rejecting claims across restarts. For long-term disable stop
  the controller; do not rely on readiness or automatic restart to clear
  isolation.
- **Single-node Staging:** The [deployment guide](../deploy/staging/README.md)
  declares one replica each of PG, Valkey and Keycloak, not continuous
  availability. OBSR-641's post-merge single-worker acceptance records the
  effective unit/Pod policy, PID, exit reason, clean recovery, and XML
  observations. At `/build/_workerstatus` verify no `<idle>` once the
  current session's withdrawal/disable is projected; preserve legitimate
  `building` and other existing states. On lost withdrawal the old view
  converges after stream invalidation or TTL expiry; late heartbeats must
  not renew a replacement session. `osc workerinfo` uses `/worker/{id}`
  and does not substitute for this XML check. After recovery and re-enable,
  submit a real matching RPM build and verify a new lease and completion;
  while disabled verify no claim. Run disruptive failure injection on
  disposable fixtures, not as a Staging gate.

Monitor queued work with zero matching claimable capacity, oldest dirty
checkpoint, hold age, authentication failures and isolation reasons.
When a recovery window is exceeded, distinguish intentional disable,
repair needed, and capacity replacement. Heartbeat count is not capacity.

## M2: signing and publishing

### Commit order, recovery, and fencing

1. **Commit in PostgreSQL first, then update `current`.** The
   `switch_snapshot` compare-and-swap (CAS) is the publication commit
   point. The PostgreSQL pointer is authoritative; the `current` symlink
   used for downloads is derived from it. A crash between commit and
   `Flip` leaves readers on the previous complete snapshot (or with no
   snapshot on first publication) until reconciliation.
2. **Recover from durable state, not from an interrupted step.** A crash
   drops instance-local state. Signing resumes on a new lease after
   reaping; already signed files can be reused. A publisher reconciles
   `current` on restart, then uses a fresh `Begin` for any retry. It does
   not resume an interrupted staging directory or write to PostgreSQL
   during recovery. The next `Begin` supersedes an abandoned `publishing`
   row; unacknowledged requests are redelivered.
3. **Fence database writes and serialize volume updates separately.** A
   PostgreSQL session advisory lock coordinates publishers for a
   project/repository pair (prp), but an instance can lose it without
   knowing. `Begin` can supersede in-flight work even on a stale instance;
   it is not a CAS. Every publication row update advances its generation.
   `Switch` and `Fail` require the generation returned by `Begin` and
   state `publishing`. This generation CAS also rules out an intervening
   pointer write, even one that restored the same pointer. `Unpublish`
   requires the expected generation, clears the PostgreSQL pointer, and
   reconciles the link under the same rules as `Flip`.

Each staging and sealed directory has a unique `<generation>-<nonce>`
name, where the generation comes from `Begin`. The nonce prevents name
reuse after a point-in-time PostgreSQL restore. Only its creator writes
the directory, and no one mutates a sealed snapshot.

`Flip`, `Recover`, and `GC` take `flock` on `published/<repository_id>/.lock`.
`Flip` and `Recover` re-read the PostgreSQL pointer **while holding that
lock**, and remove `current` if the pointer is null. Without the lock and
re-read, a paused publisher could point `current` at a snapshot that GC
has already removed, even if its earlier CAS was valid.

Under the same lock, GC reads the row generation (`G_read`), the
PostgreSQL pointer and the `current` target. It only removes directories
that are strictly older than `G_read`, are named by neither reference,
and have passed the grace period. The generation check excludes
unreferenced snapshots that can still win `Switch`. Removal first
renames the directory into `.trash/` atomically, then deletes it
recursively. The volume lock relies on RFC-0001 D11: one repostore writer
per shard, a publisher sidecar sharing its local RWO volume, and working
atomic rename, symlink and `flock` semantics on that volume. Moving to a
shared filesystem such as NFS requires re-evaluating those guarantees.

### Signing executor (OBSR-21)

| Step | Operation | Durable change |
| --- | --- | --- |
| S0 `Claim` | `PgSignTaskQueue::claim` uses `SKIP LOCKED` and issues a new, monotonically increasing attempt and lease. `Renew` extends a still-valid lease. | Running task and lease in PostgreSQL. |
| S1 `Prepare` | Read and validate the original RPM header. | None. |
| S2 `SignParams` | Ask `SignService` for signing parameters, then construct the hashed subpackets and compute the digest locally. | None. |
| S3 `SignDigest` | Ask `SignService` to sign the digest and verify the signature before writeback. A backend error produces no writeback and no success. | None. |
| S4 `WriteBack` | Verify temporary outputs, fsync, rename and sync the directory. Replace RPMs by rename, skipping already valid ones. Store companions and replacements privately under `jobs/<job>/<job_attempt>/signed/<sign_attempt>/`. | Signed RPMs or an attempt-specific output set on the volume. |
| S5 `Complete` | After all files are durable, call `PgSignTaskQueue::complete`. Fence on the task attempt and lease and on the job still being `signing` on the expected job attempt. | Winning output manifest, task success and job `signing → finished` in one transaction, with import notification. |
| `CompleteFail` | For a permanent error such as an invalid RPM header, unsupported signing format, missing file or missing key, call `PgSignTaskQueue::complete` with a failure under the same fence. | Task failure and job `signing → finished` with a failure reason in one transaction, with import notification. |
| `Defer` | On signer unavailability or orderly shutdown, release a live claim under the attempt and lease fence. | Return to pending without changing the job; increment `deferrals`, not the retry budget. |
| `Recover` | Remove only this instance's temporary files. | None. |
| `Reap` | `requeue_expired` charges an expired claim against `attempt - deferrals`. The next claim can reuse completed writebacks. | Return to pending or finish the job as failed when the retry budget is exhausted. |

Cancellation cancels a pending task with its job. A running task is
settled by `Complete`, `CompleteFail`, `Defer`, or `Reap` after cancellation.
`Defer` then cancels the task without incrementing `deferrals`; a stale or
expired claim cannot defer at all. Late writeback from a stale attempt must
still write a valid signature, but cannot complete the job.

Signer unavailability leaves the job `signing` and retries indefinitely,
with per-task backoff from 5 seconds up to 5 minutes. The shard temporarily
pauses new claims, then probes with one task. Orderly shutdown releases
claims immediately. A crash, unexpected signing error, or failure to
persist a deferral leaves the claim for `Reap` to charge against the budget.
A permanent error or exhaustion finishes the job as failed. The importer
may archive the failure but must not link its binaries into `build/`, even
if some files were already signed. `Import` reads only the winning manifest,
not the directory listing. A private write by a stale actor cannot add or
replace an imported file. A companion belongs to the same producer as its
package but is not a build dependency. Failed and unchanged jobs retain
the preceding successful producer and files.

### Publisher (OBSR-22)

The persistent `repository_id` identifies a prp, so deleting and
recreating a repository under the same name cannot reuse its snapshots.
Only `published/<repository_id>/<g>-<nonce>/tree/` is served; the sibling
`manifest.json` records inputs and file origins for subsequent rounds.

| Step | Operation for one prp | Durable change |
| --- | --- | --- |
| P0 `Acquire` | Try the `publish` session lock keyed by `repository_id`. | Session-owned PostgreSQL lock; released on session loss. |
| P1 `Recover` | Reconcile `current` to a fresh read of the PostgreSQL pointer under the volume lock. | Link only. |
| P2 `Begin` | Check withdrawal and demand under the transaction lock below, then call `PgPublishedRepos::begin` for a fresh generation `g`. | `publishing(g)` in PostgreSQL. |
| P3 `Stage` | Create `published/<repository_id>/.<g>-<nonce>.tmp/`. Filter new and carried groups by source permissions and withdrawals before merging identical targets. Reject conflicting contents and never carry files across formats. | Unsealed directory. |
| P4 `Meta` | Select the policy's generator. Use `createrepo_c` for rpm-md; reject unavailable generators. | Unsealed directory. |
| P5 `SignMeta` | Sign `repomd.xml` with `SignService`. An error must not allow sealing. | Unsealed directory. |
| P6 `Seal` | Fsync the tree, rename it to `<g>-<nonce>` and fsync the parent directory. Do not write to the snapshot again. | Sealed snapshot. |
| P7 `Switch` | Recheck demand, policy, permissions and key under the request lock. Fence the switch on `expected_generation = g`; leave stale trees to GC. | On success, the new pointer, policy digest, inputs and settlement of captured withdrawals commit together in PostgreSQL. |
| P8 `Flip` | Under the volume lock, re-read the pointer, rename a temporary symlink over `current` (or remove `current` for a null pointer), then fsync the directory. | Link only. |
| P9 `Ack` | Complete the task only when no finished architecture or selective withdrawal has unmet demand, or the whole request was withdrawn. | Request acknowledgement. |
| P10 `GC` | Apply the deletion rule above under the volume lock. | Eligible directories moved out of the snapshot namespace. |

**Yocto flavor.** P3 selects only configured targets, using a single adopted
attempt per target. A failed target can carry its files and provenance from the
previous sealed snapshot, marked stale; it cannot mix files from different
attempts. If another target publishes a newer result under the same unit,
the retained files go under that unit's `=stale/<job>-<attempt>/` directory.
The manifest and checksum list use the actual served paths. P4 writes one
build manifest and checksum list per architecture.
P5 signs the checksum list with `SignService`. Yocto uses the plan generation
as its publication input. P7 commits the complete set of referenced plans
(including any stale targets) together with the pointer and withdrawals;
whole-repository `Unpublish` drops the references in its pointer transaction.

**Yocto package feeds (OBSR-392).** For each repository and build
architecture, P3 treats the ready dependency closure as one indivisible
input group, independent of image and SDK selection. A failed, skipped,
or missing unit prevents a replacement feed: keep the entire previous
feed if it is still authorized, or publish no feed if there is none.
Images can advance without advancing the feed, and a disabled or
withdrawn feed cannot be carried forward. P4–P6 generate, sign, and seal
the complete feed indexes with the rest of the snapshot. P7 rechecks the
closure and withdrawals before the existing generation CAS; P8 derives
`current` from that same committed snapshot. There is no separate feed
pointer or additional publication transition.

**Request ordering.** The scheduler commits `repo.finished` V2 in the
same transaction as the `finished` architecture state (`EnvImport`).
The producer, `Unpublish` and `Begin` take the `publish-request` transaction
advisory lock keyed by `repository_id` before reading publication state.
This orders requests even when no publication row exists, without waiting
for the publisher's long-lived session lock. V2 carries the persistent ID
and `publication_generation` observed **at production, not consumption**.
This is the publication row's CAS generation, not the architecture's
`:full` input generation. A required `null` means no row existed and
precedes every generation. Discard a V2 event whose repository is gone
or whose name resolves to a different ID.

While the row is `unpublished`, a request with an older fence is
withdrawn, including one delivered for the first time after `Unpublish`.
Legacy V1 has no fence and is always withdrawn while unpublished.
A V2 request carrying the generation of the unpublish can restart
publication. `Unpublish` clears the pointer and enqueues `reconcile` in
one transaction; reconciliation removes `current` under the volume lock.
Even a repeated withdrawal advances the fence: a new V2 request may be
waiting in the outbox while the row still reads `unpublished`. In that
case `Begin` and `Unpublish` run in the same transaction.

**Durable demand.** The shard consumer advances its outbox cursor and
enqueues the `publish` task on `publish:<shard_id>` in one transaction,
preserving the producer's fence. `Redeliver` corresponds to task retries
and periodic scans for uncovered, non-withdrawn work. `Ack` uses a fresh
check: demand remains if any finished architecture's `:full` generation
exceeds its committed input, the effective policy differs, or a selective
withdrawal is still pending for a served snapshot. A duplicate with no
demand needs no `Begin`. A checkpoint lacking both policy fields denotes
legacy RPM; a partial or invalid policy cannot establish coverage.

Before filtering architectures, all clean, generation-matched `finished`
checkpoints must agree on the repository policy. Conflicting completions
keep the same request pending; a historical policy on an `unpublished`
architecture does not vote. A withdrawn production fence is discarded
before this comparison.

If a requested generator is unavailable, a pending withdrawal can still
remove groups from the sealed rpm-md tree. This round re-signs the reduced
tree using only retained files. It commits the old inputs and policy digest
with the captured withdrawals, so it cannot acknowledge the new format.
If no current completion remains, a pending withdrawal still uses the
sealed tree and its recorded digest. A historical policy on a `broken`
checkpoint neither authorizes publication nor keeps the request pending
after settlement. A later completion produces a fresh request.

`Withdraw` records a selective withdrawal under the same request lock;
`Stage` captures the withdrawal with the inputs it filters. A withdrawal
applies to inputs at or below its recorded full-index generation, including
carried inputs. `Switch` marks the exact captured request version applied,
so a request arriving after capture still prevents `Ack`. Newer inputs
expire older withdrawals. Whole `Unpublish` clears the withdrawal records.

Restricting new inputs to finished architectures only narrows `Stage`'s
choice of imported inputs. If an architecture leaves `finished`, the
scheduler takes over its unmet obligation (P-S7): re-entering `finished`
emits another request even without a `:full` generation change. While
it stays finished, an advancing generation also emits a request. P-L2
still assumes imports eventually produce durable publication requests.

On restart, reconciliation may take the volume lock directly, without
waiting for an advisory holder blocked on a signing RPC. If GC removed
a superseded staging directory, abandon that round and release the
session rather than waiting forever for a file that cannot reappear.

### Properties and regression tests

| Property | Contract |
| --- | --- |
| P-S1 | Both references, when present, target existing sealed snapshots with signed metadata and immutable contents. |
| P-S2 | Import requires the complete winning signed set. Published packages and companions come from the captured inputs and are withdrawn together. |
| P-S3 | Each job attempt finishes signing at most once, task success requires complete writeback, and stale attempts can write back only valid signatures and cannot defer a task. |
| P-S4 | Each generation is fenced to the publisher that began it, and each directory is written only by its creator. |
| P-S5 | GC removes only unreferenced, old-enough directories whose generation cannot win a CAS. |
| P-S6 | The generation visible through `current` does not go backwards between unpublishes. |
| P-S7 | Pointer divergence retains a pending flip or recovery; newer inputs, policy changes and unapplied withdrawals retain a pending request or in-flight publication. |
| P-S8 | Writes follow the `sign_tasks`, `published_repos`, and shared `build_jobs` transition tables. |
| P-S9 | A signing task that fails from budget exhaustion has had exactly `SIGN_ATTEMPTS` claims ended by `Reap`. |
| P-L1 | With fair progress, `current` eventually remains equal to the PostgreSQL pointer. |
| P-L2 | With fair progress and a signer that eventually remains available, each imported version eventually becomes visible or an unpublish is requested. A newer visible version also satisfies the obligation. |
| P-L3 | With fair progress and a signer that eventually remains available, all signing tasks eventually remain terminal. |
| P-L4 | With fair progress and a signer that eventually remains available, each selective withdrawal of a published input is eventually applied or the repository is wholly unpublished. |

Safety requires no fairness. Liveness uses weak fairness for protocol
progress (including `Reap`, `Import` and `Tick`) and `Restart`, not for
faults. `signerOk` means at least one signer is available and the key
backend is healthy. P-L2, P-L3, and P-L4 assume that condition eventually
holds permanently; none requires a particular signer instance to remain up.

Deterministic witness tests exercise the safety properties, including
late writeback, and cover the six `sign_tasks` and eight
`published_repos` edges across scenarios. `allEdgesCovered` is a
reachability observation, not an invariant. The `TransitionExport` v1
file contains those two tables in database export order; `build_jobs`
is checked by P-S8 and exported only by M1.

`feedInputBatchWithdrawalTest` maps one opaque input to the last whole
feed and the other to newer images. A partial closure supplies no
replacement feed input. The witness checks that the new projection
retains the complete group (P-S2), the fenced replacement commits its
withdrawal (P-S4), and a delayed `Flip` cannot expose the withdrawn feed
again (P-S6). The model does not compare package versions; tests using
real RPM and ipk packages check that separately from snapshot generations.

The normative instances have no `BUGS` enabled. The mutant checks and
counterexample tests exercise these implementation requirements:

| Mutation | Required behavior |
| --- | --- |
| `switch_no_cas` | Losing the session lock must not let a stale instance win `Switch` (P-S4). |
| `pg_first_no_recover` | A crash after `Switch` must leave a route to reconcile `current` (P-S7). |
| `flip_before_switch` | Do not expose a speculative snapshot before its CAS; a losing attempt can make readers go backwards (P-S6). |
| `flip_unlocked` | Serialize `Flip` with GC and re-read the pointer under the lock (P-S1). |
| `gc_ignores_inflight` | Do not remove an unreferenced snapshot that can still win `Switch` (P-S1). |
| `complete_before_writeback` | Complete only after all RPMs have durable valid signatures (P-S2). |
| `fail_open` | A signing error must not produce a writeback or a successful import of unsigned RPMs (P-S2). |
| `ack_without_check` | Do not acknowledge new inputs or withdrawals on the strength of an older snapshot (P-S7). |
| `import_uncommitted_outputs` | Never import private writebacks outside the winning set. |
| `switch_old_policy` | Reject a sealed snapshot whose policy has changed. |
| `ack_ignores_policy` | A policy-only change still needs publication. |
| `withdraw_keeps_companion` | Removing a package must not leave an orphan signature. |
| `defer_charges_budget` | A deferred claim must not count toward budget exhaustion (P-S9). |
| `defer_unfenced` | A stale or expired claim must not change task state or budget on `Defer` (P-S3, P-S8). |

### Bounds and composition

| Setting | TLC safety | TLC liveness (components) | Simulation |
| --- | --- | --- | --- |
| Repository pairs | 1 | 1 | 1 |
| Jobs and packages | 1 RPM job, 1 companion job | 1 RPM job, 1 companion job | Same, with a second RPM in job 1 |
| Executors, signers, publishers | 2 of each | 2 of each | 2 of each |
| `SIGN_ATTEMPTS`, `LEASE_TICKS`, `GRACE_TICKS` | 2, 2, 1 | 2, 2, 1 | 2, 2, 1 |
| Total disturbances | 3 | 3 | 5 |
| `Defer` events | Repeatable within budget | Repeatable within budget | Repeatable within budget |

See [TLC measurements](#tlc-measurements) for the times at these bounds.

Allow at most two crashes and one each of advisory lock loss, duplicate
delivery, key backend error, signer outage, publish failure, cancellation
and unpublish. Each `Defer` also spends a disturbance, not a signing
attempt. It abstracts signer unavailability and orderly shutdown at the
claimed, prepared, or params stage. The model does not schedule task
backoff or the shard circuit breaker; these only delay later claims.
Lock loss and crash can occur in the same trace. Time is
represented by saturating lease and grace countdowns. `MAX_GEN` is
checked as an invariant bound, not used to clip generations or suppress
writes. The model omits the directory nonce, treats signing RPCs as
synchronous, and records temporary directory contents only as far as the
publisher needs to decide its next step. Recovery never resumes an
unsealed directory.

Each imported input represents one fixed full-index generation on a
distinct architecture. `Withdraw` selects a committed input once per
publication epoch; whole `Unpublish` clears both requested and applied
withdrawals. An input generation remains recorded in the served snapshot
even when its RPM is omitted. Re-import on the same architecture and
expiry of its withdrawal are covered by implementation tests, not this
abstraction.

The whole `publish` model and the two components share pure transitions.
`Import` is the only action that transfers data from signing to
publication. The publishing component replaces successful imports with
bounded `EnvImport` actions that can occur at any time and represent
already signed inputs. Thus it must admit every successful import
sequence from the signing component. A step local to one half stutters
in the other; `Tick` projects to the two local countdown updates, or
stutters where no countdown advances. The full model also gates
`SignMeta` on signer availability. The publication liveness argument
uses only a suffix on which this gate stays open for P-L2 and P-L4; P-L1
depends on flip and recovery, not on a signer.

`publish_sign_tlc` exhausts concrete signing safety. `publish_sign_live`
checks P-L3 on the liveness view below. Both allow repeated `Defer`
events within the same fault budget. `pS9WitnessTest` exercises three.

A successful import is possible only once per job (`finished → done`);
a failure archive does not add inputs. Consequently the publisher can take the
corresponding `EnvImport`. The components each count just their own
faults: deleting the other component's faults can only enable more
choices. Signer crashes and outages project to the same endpoint
removal with different budget charges. P-S2 and P-S8 are conjunctions
of the two local checks. `publish_projection` additionally samples the
before/after mapping, but is not the induction or the liveness proof.

#### Publication induction

`publish_induction` starts from `pubInit`. For every enabled event it
calls `pubNext`, checks `safePub`, the directory shape and the progress
mapping **on the result of the write**, then keeps a representative for
the next step. The `checked` bit carries a failed obligation into TLC
even if two writes have the same projected successor. The generation
bound (`< MAX_GEN`) is checked on successors, never a guard on `Begin`.

The following reductions preserve the reads of every action:

* Explore both import orders: job ID 2 carries a detached companion,
  so input IDs, withdrawals and directory provenance are not renamed.
* Merge states that differ only by exchanging the two publisher IDs.
  The representative chooses an orientation by lock owner, `Begin`
  owner, actor records, then newest retained directory owner. The
  exchange renames actor keys and every publisher owner together and
  fixes zero. Each publisher event has its exchanged counterpart;
  global controls ignore the caller and keep their arguments. In
  particular, both publishers can still act after `LockLoss`: a stale
  publisher need not hold the lock to attempt a fenced write.
  Guards, writes, safety and shape commute with this exchange. Rank
  sums over both publishers and the witness set is renamed as a unit;
  neither observation depends on particular IDs. This is a state
  reduction for the induction pass, not a fairness assumption about
  alternating or interchangeable concrete actions.
* Keep PG, `current`, and all directories of building actors, even
  superseded ones. `Stage` uses the fresh generation from `Begin`;
  `Meta`, `SignMeta` and `Seal` must see whether GC removed their
  directory. `Switch` can reference only its own sealed generation,
  and `Flip`/`RecoverPub` read PG. No action can reintroduce an omitted
  name: generations increase, and even a delayed `Stage` has reserved
  its name in the retained footprint. After the build phase, the
  representative needs only the actor phase: normal `Flip` reads PG,
  not the actor's cached target.
* Derive packages and companions from each directory's provenance.
  `Stage` checks the actual projected contents against that provenance
  before recording `sourceOk`; the orphan-companion mutant still fails
  that check. Keep policy and projection/commit flags for directories
  that can still switch or serve: `Switch` fences on policy and projection
  completeness, and PG and `current` must point to committed directories.
  A superseded, unreferenced build can no longer pass the CAS or become
  served. Its remaining steps only need its presence, owner, seal and
  grace; `Seal` copies the provenance without changing it.
* Compact older live generation names in increasing order. Keep zero
  and the actual PG row generation unchanged, including the generation
  used by the rank and by `Begin`. The renaming is injective over the
  footprint and the monotonicity floor, so lookup, equality, ordering,
  and fenced-write checks agree. Each new `Begin` still allocates above
  all live names; a new `Stage` uses the actor's retained reservation.
  GC's directory argument follows the generation renaming independently
  of its publisher argument; no other event names a directory directly.
  `retainedFrameCase` compares enabled events and projected successors
  for current and superseded builds, including missing directories at
  `Begin` and both grace values. `publisherReplicaSymmetryTest` compares
  guards and real writes under replica exchange, including a stale
  switch, GC, an interrupted flip, policy changes and withdrawals.
* A discarded directory is never written again except for its timer
  and deletion. `Tick` updates each retained timer independently. A
  `GC` of a discarded directory stutters on the representative;
  `frameCase` checks the guard and removal for both timer values and
  all orderings against the PG generation. Neither the owner's ID nor
  the contents enter the guard. For retained directories TLC explores
  actual `Tick` and `GC`, including a stale builder losing its files.
* The transition **history** is observational only. Keep the cumulative
  edge-validity bit checked by P-S8, not the set used for coverage.
  `pS8WitnessTest` checks the union of edges over independent traces:
  two tasks cannot take all mutually exclusive terminal edges at once.

#### Fairness transfer

The system schedules action families, not individual actors. In the
signing projection, `Claim` is bounded by attempts plus disturbances
that defer work; `Prepare`, both RPC
steps, `WriteBack` and `Complete` are bounded by those claims and file
counts. `Reap`, `Import`, restarts, recoveries and signer returns are
also finite (each needs a claim, job or budgeted fault). A continuously
enabled instance cannot be starved by infinitely many other instances
of its family. `Tick` is shared: a positive signing timer continuously
enables it, and on every such tick the signing projection changes.
No fairness is assumed for `CompleteFail`, `Defer`, `Renew`, backend recovery
or other faults. The eventual-availability assumption rules out persistent
signer outages, and the disturbance budget also bounds orderly shutdowns.
`CompleteFail` consumes the executor's claim, so it too is bounded by claims.

Publication uses `publish_progress` for P-L1, P-L2, and P-L4. The induction
checks rank descent and enabled progress witnesses for each representative.
The abstract state records pointer disagreement, unmet demand, and fuel.
Unless the whole repository was withdrawn, demand includes both an
imported input not yet visible and a selective withdrawal not yet applied,
as well as an uncovered change of policy.
The concrete rank orders remaining disturbances, policy changes, imports and withdrawals
as one digit, followed by remaining PG writes, disagreement, pending
demand and the sum of actor phase ranks. The first digit reserves extra
withdrawals for the epoch a whole `Unpublish` can open. Fuel starts at the
initial rank and bounds it from above: a control step decreases rank by at
least one and spends one fuel unit. `refines` checks that the abstract successor is allowed
even at the smallest such fuel. Zero fuel admits no outstanding
obligation. Inputs only grow, so eventual permanent absence of unmet
demand implies P-L2 for each imported version, including when a newer
version satisfies an earlier request, and P-L4 for each selective withdrawal.
Local signing events and `Idle` stutter, successful `Import` advances,
and timers and GC preserve the progress projection. Once control stops
changing, GC can still remove files but cannot disable a phase: missing
files cause an abort. While the pointers differ, a pending flip,
restart or recovery can advance independently of signer availability.
While publication is owed, a protocol action can advance once the
signer stays available. In a frozen control state the corresponding
family stays enabled, and **any** instance executing it advances control.
Weak fairness therefore rules out a permanent stutter in each case;
there is no fairness premise on new inputs or faults. Recheck the
mapping if actions acquire new cross-component reads or repeatable faults.

#### Liveness view

`liveView` in `publish/view.qnt` resets the safety history (`taskEdges`,
`jobEdges`, `lateWrite`, `lateWriteValid`, `deferFenced`) and each job's
`finishes`, `reaped`, `exhausted`, `importedSigned`, `linked` and `archive`
to their initial values. It retains `status`, `task`, `files`, `signed`,
`lease`, signer availability, backend state and all executor fields except
the fence. The component retains the full `Faults` record.

On nonterminal tasks, subtract `deferrals` from `attempt` and from any
matching executor token, then clear `deferrals`. A live `Defer` on an
uncancelled job thus restores the retry budget from before `Claim`.
Terminal tasks need neither counter. For an executor with a job, a stale
token or a terminal task maps to `-1`: a stale claim cannot become current
again, and no job attempt is negative.

The concrete safety pass checks `viewPreserved` at every reachable state:

1. Applying the view twice gives the same result, and `terminal` and
   `signerOk` agree before and after projection.
2. Each signing event has the same guard in both states.
3. For each enabled event, stepping then projecting gives the same state
   as stepping from the view and projecting again.

Fault accounting is identical on both sides. This gives a matching step
in both directions for each event label. Fair events change retained
state, so the same per-event weak fairness and P-L3 predicates apply.
`Obsolete` is fair: a claimed job that no longer needs signing can settle
without a signer. It cancels the task if the claim still holds the lease
and releases the executor either way. `CompleteFail` represents permanent
errors and is not fair.
If guards start using absolute attempts, deferral counts or erased history,
update `liveView` too: a difference in enabledness or projected successors
will fail `viewPreserved`.

### Verification

Run `typecheck`, `test`, `sim`, `mutants`, and `transitions --check` as
above. The runner's `sim` uses 5,000 samples with seed `0x5eed57` and also
runs `publish_projection` from `publish/components.qnt` with `traceInit`
and `traceStep`. The nightly jobs discover `publish` automatically.

Each entry in `spec/scripts/quint-ci.sh tlc-cells --json` runs as a separate
nightly `quint-tlc` job: one per dispatch property and one per publish
property and component. The default is 60 minutes per job, including 50
for TLC. For publish jobs over 40 minutes, round 1.5 times the measured
job duration up to 15-minute increments and reserve 10 minutes for setup
and log upload. If a new measurement would lower an existing override,
keep the existing budget to allow for runner throughput variation. Record
overrides in `verify-nightly.yml` (180 minutes maximum); runs over 120
minutes require model reduction instead.
A TLC timeout is inconclusive: it provides neither a proof nor a
counterexample.

With four local workers and an 8 GiB heap, P-L3 took 62:05 for one
permitted deferral (39,969,377 generated, 3,882,166 distinct) and 76:19
for the full budget. Concrete safety including view preservation took
106:49. The [runner calibration at `e94f62d`](https://github.com/kailiu42/obsr/actions/runs/49127774674)
completed signing liveness in 38:50 and signing safety in 77:57.
Both signing and publication safety use a 120-minute job limit with
110 minutes for TLC. The earlier 73:30 publication safety measurement
rounded up to 120 minutes after applying the 1.5 multiplier. The faster
post-symmetry measurement would round up to 90 minutes; the existing
120-minute budget remains in place.

#### TLC measurements

Dispatch measurements are from the [run at `41a7f8d`](https://github.com/kailiu42/obsr/actions/runs/49136471260).
Publish measurements are from the [runner calibration at `c3cd4c36`](https://github.com/kailiu42/obsr/actions/runs/49770896058),
except `publish/safety/pub`, which is from the
[nightly job at `05d09382`](https://github.com/kailiu42/obsr/actions/runs/50461595723/job/155702343836).
The table lists nightly limits.
Counts and proof times exclude observation searches. The TLC step includes
compilation and searches; the job also includes runner setup and teardown.

| Pass | Generated | Distinct | Proof (s) | TLC step (mm:ss) | Job (mm:ss) | Job / step limit (min) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `dispatch/safety` | 248,402 | 186,316 | 7.352 | 00:22 | 00:40 | 60 / 50 |
| `dispatch/liveness` | 53,220 | 6,320 | 2.438 | 00:12 | 00:40 | 60 / 50 |
| `publish/safety/sign` | 153,064,438 | 16,585,107 | 3694.355 | 62:20 | 63:04 | 120 / 110 |
| `publish/safety/pub` | 79,603,579 | 14,839,042 | 2950.819 | 49:43 | 50:02 | 120 / 110 |
| `publish/liveness/pub` | 681,664 | 113,614 | 3.446 | 00:25 | 01:03 | 60 / 50 |
| `publish/liveness/sign` | 13,095,594 | 1,294,967 | 508.788 | 08:52 | 09:32 | 60 / 50 |

All safety searches found their witnesses: `handover`, `discarded`,
`deferredSigned`, `deferredExhausted`, `fenced` and `interruptedFlip`.

The two nightly timeouts at `2939e98e` both predate replica symmetry:
[run 50009135999](https://github.com/kailiu42/obsr/actions/runs/50009135999/job/154154229359)
had 26,584,050 distinct states and 409,907 queued;
[run 50253500822](https://github.com/kailiu42/obsr/actions/runs/50253500822/job/154994579230)
had 26,760,561 distinct states and 401,528 queued. Neither reached the
observation searches or reported a property violation.

After replica symmetry, the nightly proof completed with an empty queue
and no violation, and the observation searches reached both `fenced` and
`interruptedFlip`. The GitHub-hosted Ubuntu 24.04 runner used Linux
`7.0.0-1020-azure` (amd64), Eclipse Adoptium JVM `21.0.13.1`, four TLC
workers and an 8 GiB heap. The first full progress interval generated
1,803,131 states per minute.

A local comparison used Temurin 21.0.13.1+2, four TLC workers and
an 8 GiB heap. To isolate representative cost, both runs expanded only
states with PG generation below 3 and excluded disruptions other
than `LockLoss` (crashes were still allowed). Replica symmetry reduced
the completed search from 439,676 generated / 100,845 distinct states
in 27 seconds to 219,979 / 50,453 in 15 seconds. Both runs found `fenced`
and `interruptedFlip`. These bounds are only for calibration; nightly
still checks the full model.

Before compacting the publication state, the [runner calibration at
`03c20a18`](https://github.com/kailiu42/obsr/actions/runs/49708249492/job/153122317236)
reached 334,588,677 generated and 64,659,010 distinct states, with
6,348,773 still queued, before the 170-minute step timeout. The proof
did not complete and neither observation search ran.

#### Running the passes

Without `--pass`, TLC runs both components in route order. Select `sign`
for `publish_sign_tlc` or `publish_sign_live`, and `pub` for publication
induction or progress. Signing safety requires witnesses for success and
exhaustion after deferral (`deferredSigned`, `deferredExhausted`), not
all six edges in one trace. `pS8WitnessTest` covers those edges across
traces. An unobserved target fails the check.

```sh
spec/scripts/quint-ci.sh tlc publish safety
spec/scripts/quint-ci.sh tlc publish liveness
spec/scripts/quint-ci.sh tlc publish liveness --pass sign
spec/scripts/quint-ci.sh sim-deep
```

The optional full-graph attempt uses `publish_tlc`:

```sh
timeout 60m spec/scripts/quint-ci.sh tlc publish safety --full
timeout 60m spec/scripts/quint-ci.sh tlc publish liveness --full
```

A timeout is not a proof, and an observation trace is not an invariant
failure. Keep the commands, bounds, elapsed times, generated and
distinct state counts, and observation results with the verification
record. Component state counts are not counts of reachable states in
the full model. The approved composition uses the same RFC bounds;
the full-graph attempt is not required for the component proofs.

Changes to the shared table also need the M1 checks above. Compare the
M2 export's six plus eight edges to `obsr-db` and run its transition
tests. For runner changes, check shell syntax and lint:

```sh
bash -n spec/scripts/quint-ci.sh && shellcheck spec/scripts/quint-ci.sh
cargo test --locked -p obsr-db --lib transitions::tests
cargo xtask check-arch
```

### Out of scope

* Key and KEK rotation, historical key lookup, and cryptographic
  correctness. Successful `SignService` signatures are assumed valid
  and unforgeable.
* Metadata contents generated by `createrepo_c`, HTTP downloads and
  range requests, and rsync hooks.
* Filesystem reordering on power loss. The implementation must preserve
  file fsync → rename → directory fsync before the corresponding
  PostgreSQL commit.
* How the scheduler produces `repo.finished`; an import is assumed
  eventually to produce a durable publication request. The model covers
  companion ownership and policy coverage, not individual package codecs
  or repository metadata formats.

## M3: Yocto planning, dispatch, and backfill

The model specifies RFC-0005 §7.5 for one `(repository, arch)`. Plan
ingestion, enqueue, import, and settlement serialize on that key. The
scheduler checks the leader epoch and rereads the current plan while
holding the lock. A planner attempt owns a snapshot of the requested
context, hash equivalences, and settlement sequence; a newer request
remains pending even if the current attempt succeeds. A completion must
match both the task ID and its attempt number, since a replacement task
can start again at attempt one.

A wave starts only after every previous job has settled, including jobs
waiting for import. Each plan can enqueue at most one wave. A precise wave
contains independent single-Package jobs; a batch is one job. Replanning
after settlement can avoid scheduling downstream Packages if hash
equivalence restores their signatures. Failed results are held by
signature until explicit retry or a signature change. Dependency blocking
is derived, so it does not survive recovery of the failed dependency.

At import, an older attempt has no write authority. An older plan can
contribute a Package result only if its actual signature agrees with the
current plan and it cannot replace a newer job's result. A result from the
current plan with a new actual signature is retained for confirmation by a
later plan, not reported as success at the old signature. Normal import
settles all job Packages atomically. Cancellation, exhausted attempts or
invalid import require explicit settlement even without output.

| Actions | Implementation contract |
| --- | --- |
| `StartPlan`, `CommitPlan`, `ReapPlan` | Planner request, attempt and lease lifecycle (OBSR-376) |
| `IngestPlan` | Fenced `YoctoChecker` plan ingest (OBSR-377) |
| `EnqueueBatch`, `EnqueueWave`, `SettleLost` | `YoctoChecker` batch settlement and precise waves (OBSR-380, OBSR-389) |
| `Claim`, `BuildUnit`, `Commit`, `Reap`, `GiveUp` | Abstract worker/build job lifecycle; lease details remain in M1 |
| `Import`, `ImportInvalid` | Repostore multi-Package import and validation (OBSR-379) |

The parameterized action entry points support later MBT replay. They
specify database effects, not a wire protocol. M3 treats task signatures
as opaque values: it models `taskhash → unihash` equivalence changes,
assuming at most one remapping per taskhash. Only the downstream signature
reflects the library's remapping here; the library's own signature stays
keyed to its source context. `UnihashChange` may request planning early;
the required request is the one registered by job settlement. Eviction of a
mapping in use may cause an extra rebuild; eviction itself is not modeled.
Y-S1 assumes attempt numbers strictly increase for each claim of the same
job; the lease protocol belongs to M1.

### Properties

| Property | Rejected mutations |
| --- | --- |
| Y-S1: fence worker attempts, planner tasks and attempts, and scheduler epochs | `commit_stale_attempt`, `plan_stale_attempt`, `plan_stale_task`, `ingest_stale_epoch` |
| Y-S2: monotonic plan and result versions; compare old plans against the current signature | `ingest_out_of_order`, `adopt_old_plan` |
| Y-S3: a new durable success must match the successful actual output at import or plan confirmation | `success_on_mismatch`, `confirm_mismatched_signature` |
| Y-S4: duplicate submission/import is idempotent, with one settlement | `reimport_appends` |
| Y-S5: a completed job accounts for its exact Package set and writes all eligible rows atomically | `split_import`, `foreign_unit`, `omit_result_row` |
| Y-S6: one unsettled batch, no mixed active modes, independent precise jobs | `runnable_key_only`, `mixed_modes` |
| Y-S7: quiescence implies the latest context was planned and Package results match the reference | `coalesce_into_running`, `blocked_is_sticky`, `lost_job_unsettled` |
| Y-S8: every job status change follows the shared table | `reopen_done_job` |
| Y-S9: do not dispatch the same failed signature without retry | `failure_not_held` |

Quiescent Package status and signature are compared against the same
mode-independent reference in batch-only, precise-only and mixed runs.
The reference depends on the final source context, unihash and intrinsic
failures, not which waves ran. It does not compare historical success on
failed or blocked Packages or demand reference outcomes for unresolved
operational failures (transient failure, cancellation, attempt exhaustion,
invalid import).

Liveness requires weak fairness for continuously enabled protocol steps,
including lease recovery and terminal settlement. Source arrivals and
faults are not fair. Y-L1 requires each request context to be planned or
superseded by one that is; a parse error counts as a planned `broken`
context. Y-L2 assumes eventual worker availability; consecutive failed
attempts may settle without successful output. Y-L3 also assumes source
and equivalence changes stop; Packages then reach a terminal result (or
the context is `broken`). A finite fault budget bounds the disruptions
in each checked trace, not the production retry policy.

### Running M3

```sh
spec/scripts/quint-ci.sh tlc yocto safety
spec/scripts/quint-ci.sh tlc yocto liveness
```

The normal simulator and nightly deep simulator use 60 steps for M3, so
they can cross several waves. SIM has a library with two independent
dependents, three contexts, four faults, and two attempts. TLC has two
Packages with one dependency, two contexts, two faults, and two attempts.
Its 24 initial configurations vary intrinsic failures, output equivalence
and parse failure. Only the latest settled row is retained: older jobs are
no longer writeable, and Package rows retain the latest result provenance.
Stale deliveries and exact duplicates are disabled or stutter in the
correct model; deterministic tests exercise them with actual old tokens.

Local TLC runs (Quint 0.35.0, Apalache 0.62.4, Java 21, four TLC workers):

| Pass | Generated | Distinct | TLC check time |
| --- | ---: | ---: | ---: |
| Mixed safety | 6,491,358 | 2,340,670 | 1m 59s |
| Batch-only safety | 1,407,522 | 509,562 | 29s |
| Precise-only safety | 1,141,553 | 418,098 | 22s |
| Mixed liveness | 6,491,358 | 2,340,670 | 20m 43s |

All checks passed. Times exclude translation and observation searches.
TLC witnessed old-plan adoption and rejection, downstream
hash-equivalence cutoff, precise-to-batch switch, and progress after
dependency recovery. Fixed-mode passes omit only the switch witness.
Running the `yocto_no_plan_fair` main with `--no-invariant --temporal
liveness` produces the expected counterexample when `StartPlan` is not fair.

The model omits resolve and fetch internals, sstate contents and GC,
artifact signing and publication (M2), trust domains, quotas, Redis
progress, and PR service.
