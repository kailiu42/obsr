# Protocol models

These Quint models specify the protocol behavior required by RFC-0002.
Change the model with (or before) a corresponding implementation change.
Each modeled PostgreSQL operation must be atomic in the implementation.
The dispatcher model exposes named actions for model-based testing and a
versioned `build_jobs` transition export for comparison with `obsr-db`.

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

| Constant | Meaning |
| --- | --- |
| `JOBS`, `PKG_OF` | Finite job revisions and their package keys; revisions can share a key. |
| `WORKERS`, `SLOTS`, `DISPATCHERS` | Worker identities, per-worker capacity and dispatcher replicas. |
| `MAX_ATTEMPTS` | Maximum number of claims per job. A handover rotates the lease without counting as a claim. |
| `LEASE_TICKS`, `HEARTBEAT_TICKS`, `BADHOST_TICKS` | Durations represented by saturating countdowns. |
| Fault budgets | Bound individual faults and total disturbances per trace. |
| `BUGS` | Fault injection for counterexample instances only; empty in the normative model. |

TLC checks two job revisions, two workers and two dispatchers with
`MAX_ATTEMPTS = LEASE_TICKS = 2`, one slot per worker, and at most two
faults in total (one of each kind). The simulator uses three jobs and
three workers. Time has no absolute origin: `Tick` advances lease,
heartbeat and badhost countdowns, keeping the model finite. Liveness
assumes weak fairness for protocol progress, not for fault steps.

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

### What TLC checks

The concrete `dispatch_tlc` instance retains every message and counter for
trace replay. The nightly checks use two compositional models at the same
`dispatch_bounds.TLC` settings, rather than enumerating the Cartesian
product of all message histories. Their state counts are **not** counts of
reachable concrete database snapshots.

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
  `sim` runs the same check on 5,000 concrete histories from `traceInit` to
  exercise combinations of messages, routes, epochs, drains and failures.
* `progress.qnt` checks temporal obligations per job. It projects away
  payloads and unrelated steps, retaining the countdowns, settlement,
  attempts and capacity needed for progress. See the model for the mapping
  of concrete steps and weak fairness to the projection.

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
belong to M2. The MBT driver belongs to OBSR-20.
