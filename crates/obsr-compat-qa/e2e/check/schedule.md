# Scheduling, dispatch and forward-only rollback

The `schedule` collector writes `RUN/schedule.json`. The same Rust validator
checks live and replay. `cells` is an object keyed by **every and only** server
build cell ID in `OBSR_QA_CHECK_MATRIX`; `malformed` is one shared Yocto
protocol-negative suite. The field names and JSON enum values are in
[`schedule.rs`](../../src/e2e/check/schedule.rs). Build and protocol behavior
comes from the deployed services; the acceptance oracle does not call the
production policy resolver, task validator, scheduler, or worker library.

## Lab setup and recording

Use isolated disposable targets and pinned service, client and worker images.
Run the production binaries in the lab, with launch/trace controls for the
scheduler and dispatcher and independent capture of HTTP, worker protocol,
artifact downloads and read-only PostgreSQL transactions. The lab must be able
to deterministically block/release dispatcher readiness, a running build and
the enqueue policy snapshot boundary. Have a test account with permission on
the fixtures and separate privileges for lab deployment and read-only database
inspection. Keep unredacted traces, native job logs, protocol captures and
DB outputs in private scratch. Sign off the projection against those records;
replay cannot independently certify its provenance. Do not export auth headers,
worker capability tokens, credentials, storage URLs with credentials or private
BitBake configuration. Use a fixture whose XML/Yocto task fields are safe to
export or redact secrets consistently without editing the policy or identifiers.

### Driver and lab adapter

The compatibility command runs the checked-in `schedule-run.py` in the lab
directory. To collect only this slice, use the same invocation from that
directory (use absolute paths for `RUN` and `CHECK_FIXTURES`):

```sh
export OBSR_QA_CHECK_LAB="$PWD"
export OBSR_QA_CHECK_MATRIX="$RUN/matrix.json"
export OBSR_QA_CHECK_FIXTURES="$CHECK_FIXTURES"
# Supply OBSR_QA_SCHEDULE_TOKEN through the lab's secret environment.
python3 "$OBSR_QA_CHECK_FIXTURES/schedule-run.py" "$RUN"
```

`RUN` is an existing private directory without `schedule.json`.
`OBSR_QA_SCHEDULE_TIMEOUT` is a positive per-operation deadline in seconds
(default 180); the compatibility command also has an overall slice deadline.
The driver sends a bearer token directly to the isolated API, never to a
redirect target. `OBSR_QA_SCHEDULE_PSQL` defaults to `psql`; if DB routing
needs a wrapper, it must accept the same arguments and SQL on stdin, select
the cell's current **read-only** connection using `-v cell=ID`, and print
only the single JSON result. Plain `psql` is suitable if its connection
remains bound to the active isolated cell throughout rollover.

Supply an executable `$OBSR_QA_CHECK_LAB/schedule-lab`. The driver calls
`schedule-lab OP` once per primitive with a JSON object on stdin containing
`cell` (canonical matrix cell ID), `case` (scenario), and the keys below.
Return a single JSON object on stdout; put diagnostics on stderr. Exit
nonzero on failure or an unmet deadline. Commands with no result fields can
return `{}`. The adapter operates the real lab and returns observations, not
a completed report. Retain cell-wide traces across case labels and service
restarts. Allow another operation while an HTTP request or guard is held.

**Platform operations** (`mutate`, input `action`):

| Action | Input beyond `action` | Operation/result |
| --- | --- | --- |
| `deploy_previous` | `revision`, `matrix_cell` | Boot the pinned previous release with writes closed, isolate traffic and bind DB routing. |
| `install_fixture` | `materializer` | Run `sh MATERIALIZER FORMAT NEW_DEST`. Install the marked passing sources, configure the actual provider edge and pinned runner, and return `project`, `repository`, `package`, `dependency_project`, `consumer_layer` (null for ordinary). For Yocto use a logical package that is also a rebuildable unit in the installed plan. |
| `block_dispatch`, `allow_dispatch` | — | Hold/release new leases for the consumer repository/arch only. Leave the scheduler, an in-flight build, and dependency jobs able to progress. |
| `migrate_forward` | `revision` | Run the candidate migration while retaining the old job, prior reader compatibility and the closed check-write gate. |
| `roll_service` | `service`, `revision` | Roll `readers` (including capability-aware dispatch) or `consumers_clients` at the pinned revision. Observe completion separately. |
| `set_check_writes` | `enabled` | Change the real API write gate only. Do not change compatible reader versions or migrate down. |
| `connect_worker` | `identity`, `recipe_check` | Connect `legacy` using the previous executable or `candidate` using the new executable. Set the requested capability without dropping baseline protocol support; return the actual new `session`. |
| `disconnect_worker`, `disconnect_all_workers` | `session` for one | Withdraw that session or all consumer sessions without rewriting the job, attempt or history. |
| `expire_lease` | `job_id`, `lease_id` | Expire that lease through the real recovery path; the driver waits for durable requeue. |
| `scan` | — | Issue a target non-rebuilding scan after the Yocto package write; return the committed outbox `cursor`. |
| `wake_full_evaluation` | `cursor`, `epoch` | Wake the real full path after quick completion in the same epoch. |
| `change_input` | `role` = `source` or `dependency` | Commit actual new input bytes and return the causal outbox `cursor`. |
| `close_cell` | — | Release guards and shut down the cell, retaining private evidence. |

`access` returns `api`, a bare isolated `http` or `https` origin. HTTP
writes and rebuilds carry an `X-OBSR-QA-Trace` ticket to correlate with the
real server trace. `files` returns already downloaded or captured files in
private scratch, not paths exported in the report:

| `view` | Other inputs | Result |
| --- | --- | --- |
| `published` | `snapshot` | `artifacts` and `served`, maps of artifact/metadata names to files downloaded for that published pointer. |
| `inputs` | — | `source` and `dependency`, maps of names to concrete installed input files, excluding volatile or private config. |
| `build_meta` | `group`, `package_name`, `srcmd5`, `meta_md5` | `path` for external metadata when the durable row has no inline content. |
| `check_log` | `job_id`, `attempt` | `path` for that assignment's completed native check-phase log. Only the exact marker line is exported. |

**Guards**: `arm` takes `point` and returns `gate`; `release` takes `gate`.
`execution_after_start` additionally takes `job_id` and pauses the real
executor after Start, before it can finish. `enqueue_before_policy` pauses
the open enqueue transaction before policy reads and conflicting locks;
`enqueue_after_policy` holds it after its actual read and before commit.
`write_before_mutation` pauses the metadata transaction once begun, before
it locks or changes policy, so the enqueue can reach its snapshot.
`evaluation_before_mixed_inputs` parks consumer-target evaluation while
permitting both real input events to be consumed and the concrete inputs to
settle. Do not park the consumer transaction itself for a mixed case.

**Observations** (`wait`, input `point`): wait for the named transition or
return its retained observation if it already occurred. Match the request
keys against the actual trace subject. A `cursor` is a JSON `[tx_id, id]`
pair. IDs and stamps are positive JSON integers. `stamp` samples the same
monotone observation sequence after the driver's synchronous reads.

| Point | Input beyond `point` | Result |
| --- | --- | --- |
| `stamp` | — | `observed` |
| `paused` | `gate` | Guard reached; no result fields. |
| `write_committed` | `ticket` | `began`, `committed`, `tx_id` of the HTTP write. |
| `rebuild_committed` | `ticket` | Committed rebuild event `cursor`. |
| `event_consumed` | `cursor` | `observed` (event visibility), `consumer`, `cursor_before`, `cursor_after`, `consumed` (ack). |
| `evaluation` | `cursor`, `branch`, `epoch` only for the full pass | `started`, `completed`, `repository_id`, `epoch`, `branch`, `trace`. |
| `legacy_enqueued` | `cursor` | Prior release's actual `job_id` for the rebuild, without the new policy snapshot probe. |
| `enqueue_committed` | `cursors` | Consumer `job_id`, `tx_id`, `began`, `policy_read`, `committed`; for mixed input, correlate both events. |
| `write_commit_or_lock` | `ticket`, `enqueue_gate` | `outcome` = `committed` or `blocked`. If blocked include `observed`, `blocked_write_tx_id`, `blocking_enqueue_tx_id`, `writer_pid`, `enqueue_pid`, `trace` for the real waiter. The driver also checks `pg_blocking_pids`. |
| `input_installed` | `role`, `cursor` | Concrete input available to the target; no result fields. |
| `job_state` | `job_id`, `state` | Current durable state reached; no result fields. The driver re-reads the row. |
| `assignment` | `job_id`, `lease_id` | `job_id`, `attempt`, `lease_id`, `session`, and `buildinfo` or `schema`, `disabled` from the actual wire capture. |
| `task_closure` | `job_id`, `plan_id` | `units` in the retained task's execution closure, not the current plan's root list. |
| `published` | optional `job_id` | `status` from the successful target and completed publication. If given a job, wait for its own result, not a prior pointer. |
| `cancellation_records` | — | `records`, stable chronological cancellation observations for this target since cell setup, including `job_id` for each. |
| `legacy_release` | — | `legacy_reader_revision`, `legacy_worker_revision`: running artifacts' full source revision pins, matching matrix `upgraded_from`. |
| `deployment` | `stage`; also `session` for `readers_and_capability_ready`, or `job_id`, `after` for `preserved` | `observed`, `record` proving stage completion with that session or job. |
| `worker_ready` | `session` | `worker`, negotiated `revision`, `capabilities`, `ready`. |
| `dispatch_decision` | `session`, `job_id` | `job_id`, `decision`, `offered_lease` (null if refused), `dispatch_receipt` for the exact evaluated job and session. |
| `reader_versions` | — | `components`, a name-to-version map of the active compatible readers. |

Correlate traces with real commits, build/plan identities and worker sessions,
not request order. If a probe cannot observe an operation, fail the cell.

### Fixture and capture requirements

For each cell keep an ordinary **single, unflavored** consumer package and a
separate dependency project feeding exactly that consumer, or a Yocto
composition with two distinct source layers (consumer and dependency), pinned
BitBake, and a graph with an actual build edge. Set `target` to the matching
project, repository, package, `dependency_project`, and `consumer_layer`
(null for ordinary builds). Only one fixture repository ID is used per cell.
Yocto freezes policy for the exact execution closure, not just report roots;
use a fixture with the logical package and a dependency in the selected
closure, exercising the site's precise/batch and cache configuration. Keep
other policy scopes neutral when toggling one scope. For a before/after pair in
which raw DB rows are compared, avoid concurrent traffic or retention jobs.

Use positive event or state barriers with a hard deadline on every operation.
The numeric observation stamps come from one ordered lab trace per cell;
stamp the identified transition when it occurs, not when an old record is
exported. Tie HTTP commit and SQL policy-snapshot stamps to server-side traces,
not client receipt timestamps or a clock comparison between machines. Capture
trace records in real time (for example with guarded debug probes on a lab
build of the same revision); each `trace` and `dispatch_receipt` is a reference
into retained positive observation records. Do not use a fixed sleep, an
unchanged status result, a scrape of an aggregate metric, or a consumer cursor
alone as a substitute for scheduler/dispatcher completion.

### Write and evaluation barrier (`write`)

1. Read `_meta` (project and ordinary package) or
   `/source/PROJECT/_yocto/check/PACKAGE` (composition package), then use the
   same supported conditional write protocol to change exactly one global
   rule. Capture the successful commit's transaction ID and an independent
   post-write GET with the explicit requested rule. The other scope must not
   defeat the write in these fixtures. Use the exact before/after XML bodies.
2. Record the target scheduler consumer's cursor before handling the event.
   Join the policy write to the committed `project.changed` / `source.changed`
   `change:"meta"` event in the **same transaction**; IDs alone aren't ordered
   across transactions. For a logical Yocto package the current API does not
   emit an outbox event. After that write commits, explicitly request a
   target-scoped **non-rebuilding** `repo.scan` as a separate lab control and
   record the real scan event and its own transaction. If the deployment has
   no scan ingress, the isolated lab can append just the standard `repo.scan`
   envelope (`project`, `repository`, `arch`, version 1) to its outbox. Never
   synthesize `project.changed`, disguise the scan as part of the metadata
   transaction, or forge a claimed cursor. Do not use `cmd=rebuild` or a Yocto
   plan-generation request in place of a scan. Read raw events and the durable
   consumer cursor (see `schedule.sql`). Capture `cursor_before < event <=
   cursor_after` as `(tx_id::text::bigint, id)` using the same consumer. Record
   the acknowledgement before releasing scheduler evaluation.
3. Observe the target complete a warm **quick** check then a **full**
   evaluation after acknowledgement, in the same scheduler epoch. For ordinary
   jobs, record a matching dependency fingerprint fast path and actual full
   metadata comparison, not merely two invocations of a fast check. The lab
   may arrange a quick-cache miss for the second pass without altering input
   revisions, build/success metadata, jobs, or results; if manipulating a cache
   is required, record only the removal of the quick cache key and capture the
   final restored computed key. Wake without forcing a rebuild. For Yocto,
   observe matching desired context/retained plan and completion of real
   target dispatch/reconciliation using that same installed plan; for an
   existing in-flight wave capture completion of the appropriate busy
   reconciliation path rather than waiting for that held job to finish. A new
   request for a generation or an actual plan replacement invalidates the
   zero-rebuild comparison. If probes cannot certify both paths, the matrix
   cell is unverified; never invent completion stamps.

### Zero-rebuild (`zero`)

Settle a real successful build, download and hash real artifacts, and wait for
finished publication before capturing the first snapshot. Run four ordered
writes: project off, project on, package off, package on. Capture a baseline
before each write and a new snapshot **after** both passes. Use the same
repository ID, package outcome `succeeded`, and the complete sorted `jobs`
list (its length is the count). Keep all attempt and build history, grouped by
job ID, and capture cancellation requests/transitions plus cancellation event
IDs, not just the currently active jobs. `cancellations` is the sorted unique
list of canceled/requested job IDs; retain and audit the cancellation records
alongside history even if the IDs repeat. Put the ordered cursor identities of
all target output events (such as `build.cancelled`, `build.finished`, and
`repo.finished`) in `output_events`. Do not include the input policy notification
or its scan stimulus. Keep the event floor unchanged for the entire zero
sequence so a later attempt or publication pulse cannot be hidden by pruning
rows or moving the collection window during the case.

Take all DB observations in a single read-only repeatable-read snapshot.
Hash deterministically serialized, ordered source records with SHA-256:

- `history` hashes every job's full retained job history, build history and
  applicable Yocto import/provenance plus any cancellation records.
- `build_meta_sha256` includes metadata identities, bytes and checksums, and
  successful metadata. If a row stores only a checksum, fetch its stored
  bytes through the build/storage interface as well. For Yocto use the unit
  result and import metadata; do not replace a missing input with a hash of
  an empty string.
- `scheduling_sha256` covers scheduler status/digest, quick/dependency keys,
  queued/exhausted state, and the scheduler rebuild projection, omitting
  observation times, current policy/ETag and lab trace counters only. Include
  `packstatus_digest`; exclude a temporary lab-only checkpoint probe, not
  the production scheduling projection.
- `artifacts` is path to SHA-256 of freshly downloaded immutable artifact
  bytes. Record the served package/index bytes, not a checksum echoed in an
  API response. `publication` includes generation, a hash of the stable
  publication records, and a hash of what the public route actually serves.
  A pointer switch invalidates the pair even if the resulting bytes match.
- `yocto` is null for ordinary builds. Otherwise obtain installed plan ID,
  generation and plan blob SHA-256, plus the persisted actual successful
  signatures keyed by unit. Compare the observed latest successes, not
  the signatures the planner expected or the current user configuration.

### Frozen existing and new jobs (`held`, `triggers`)

Run each case for both scopes and directions. Each `held` case starts a fresh
job under the old policy. For queued, hold dispatch before Ready; for running,
block the real worker after Start; for retry, first observe a running attempt,
then force loss/requeue of that **same** job by a lab-controlled disconnect and
lease expiry, holding further leases. Capture the durable row before the
write, after both evaluation paths, and at execution. The current qualifying
assignment must corroborate every building sample. Record the previous
building attempt in `first_attempt` only for retry. Report cancellations from
scheduler/DB observation, not from client silence. The required attempt/lease
transition permits a retry but not replacing the old job with a new ID or
changing its policy.

For `triggers`, capture a successful baseline, then one such policy write and
one source-only, dependency-only, mixed, or manual rebuild trigger. For a
mixed case, arrange source and dependency changes plus the check change before
allowing the scheduler to freeze work. Coalesce notifications for the fixture
only after the real updates; report both input events. Use the source tree
of the **consumer** for `source_sha256`, and the resolved concrete dependency
identity/content for `dependency_sha256`: a layer change outside the selected
provider or a version change that leaves the actual build dependency identical
is not the dependency test. Wait for actual dependency binaries (ordinary) or
installed changed planned input (Yocto), not just the push receipt. A manual
rebuild uses the real target-specific rebuild API and holds both input digests
constant. Capture real events, the enqueue's begin/snapshot/commit trace, the
scheduled row, first wire assignment with a building row, and a new settled
snapshot including the new job and its history. For a scope and direction,
use a new job for each scenario, not the same assignment with relabeled inputs.

Additionally run `commit_before_snapshot` and `commit_after_snapshot` for each
scope/direction; trigger these with one targeted explicit rebuild and no
source/dependency changes. Delay the actual enqueue before reading policy in
the first scenario; let the policy write commit before releasing that read.
For the second, begin the write but stop it before taking locks that would
prevent the enqueue from reaching its policy read. Let the enqueue
read policy, hold the enqueue after the read and allow the write to proceed.
If the scheduler holds a conflicting lock, record `write_lock_wait` with
the blocked writer and blocking enqueue transaction IDs and the actual
database lock observation (join application trace to backend PID as needed).
In that case release the enqueue before the writer can commit. Otherwise
observe the write commit before releasing the enqueue and leave
`write_lock_wait` null. Retain the database transaction and snapshot observations. This
is not tested by merely launching two clients close in time or by comparing
an on-demand `_buildinfo` preview to an old job. If the lab cannot instrument
the relevant read or lock boundary, do not manufacture an ordering; record
the gap and fail collection.

For ordinary jobs report the exact durable `buildinfo` policy and an
independent capture of `AssignJob.buildinfo` on the wire. For Yocto report
`task_spec` from the DB, the ordered list of exact execution `closure` unit IDs
from the installed plan/target invocation, the associated task schema and its
`disabled` list. Read actual schema/exclusions independently from `YoctoTask`
for each assignment; do not copy the durable projection into `assignment`.
Before an assignment exists, project the schema from list presence (empty = 1,
nonempty = 2), but do not invent an assignment on a scheduled row. Job state,
attempt and lease ID must come from durable observations.

### Rolling deployment and rollback (`upgrade`)

Pin and deploy a genuine prior reader/worker release. After the forward
migration but before enabling writes, claim a retained old assignment with
old XML/task_spec (no `check` element/field), and capture the old engine
running the fixture's `OBSR_QA_CHECK_LEGACY_EXECUTED` line in its real recipe
check phase. Capture the project XML with no `check` container. Preserve the
actual previous reader and worker revision pins with those observations.
Record completion of `migrated`, `readers_and_capability_ready` (with a real
capable Ready session), `consumers_and_clients_ready`, and
`writes_opened` from live deployment status/feature configuration. Do not
allow an old parser to handle an already-written new enum.

With check disabled, allow only the old worker positive Ready at first; after
its real dispatch decision, the target job must still be scheduled with no
attempt or lease. Bring up the capable session and observe the first lease.
Withdraw the session and expire/requeue its original lease while there is no
capable worker. Reconnect the same worker identity on a **new** session with
the recipe-check capability removed: record actual Ready, completed scheduling
opportunity and the durable row still unclaimed. Restore the capability on
another session and require a fresh lease and incremented attempt on the same
job. For Yocto preserve `yocto` and negotiated protocol revision >= 3 during
all these tests so that the recipe-check capability, not loss of basic Yocto
support, controls the outcome. Record actual Hello/Ready and dispatcher
completion/eligibility records, including evaluated job ID and offered lease
ID (`null` if ineligible). An independently runnable enabled control can
add confidence but is not a substitute for a completed eligibility decision
for the disabled job itself.

Before closing the gate capture both explicit disabled global rules, frozen
job, migration head and the version pins of compatible readers. Stop writes
and attempt real enable writes at both scopes with otherwise valid
permissions and fresh conditional headers. Require the actual HTTP 409 and
OBS XML `<status code="check_writes_disabled">`. Drain eligible work or leave
only compatible workers able to run it; record completion. Re-read both raw
XML documents and the frozen data from the **same job ID**, using the same
compatible readers and migration head. Do not issue a down migration, delete flags, rewrite a
job policy or switch to an incompatible writer as a rollback action.

### Malformed Yocto tasks (`malformed`)

Run four paired controls, following the documented v1 worker wire protocol,
with otherwise authentic session/data and a capable worker. Use independent
encoding/decoding from the checked-in protobuf schema; the Rust replay does
not invoke the production codec. Create over-budget input through the real
scheduling boundary, comparing the normal accepted estimate and the rejected
estimate with the documented encoded task budget (16 MiB minus 16 KiB). On a
separate isolated protocol boundary, send a real schema-2 assignment with a
permutation of two valid exclusions, one sorted exclusion outside the actual
closure, and an unknown schema carrying the original valid exclusions. For
these, a harness may act as the worker's protocol peer to deliver the invalid
input, but must observe the **real** decoder/executor's behavior; don't bypass
validation with a mock receiver or patch the candidate. Record the unmodified
response in private scratch and normalize the verified refusal reason to
`budget`, `order`, `closure`, or `schema`. A transport failure, timeout or
worker that was never ready is not a correct rejection. Verify zero new
scheduler jobs (budget), zero execution starts for the bad task and one real
executor start for its corrected control; retain the matched decision logs.

## Read-only DB capture

From the repository root (for post-migration observations), for example:

```sh
psql -X -q -A -t --set=ON_ERROR_STOP=1 \
  --set=project="$PROJECT" --set=repository="$REPO" --set=arch="$ARCH" \
  --set=dependency_project="$DEPENDENCY_PROJECT" --set=consumer_layer="${CONSUMER_LAYER:-}" \
  --set=event_floor="$BEFORE_EVENT_ID" \
  -f crates/obsr-compat-qa/e2e/check/schedule.sql > "$PRIVATE/target-db.json"
```

Use the read-only lab connection from the current deployment. This exports
raw target DB observations; it does not open writes, create controls, observe
scheduler completion, fetch artifacts, or replace the lab adapter and checked-in
driver that collect the observations and write `schedule.json`. Keep that raw
file private. Missing stage, deadline, lane, trace, or a mismatched observation
is a failure, not a waived run. Replay alone never authorizes rollout.
