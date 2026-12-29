# RFC-0009 build evidence

The live runner invokes `python3 builds-run.py RUN_DIRECTORY`. The script
reads `$OBSR_QA_CHECK_MATRIX`, materializes the fixtures, executes the attempts
below, and assembles the evidence consumed by replay. It runs local `osc` and
native BitBake directly. For deployment controls and observations it calls
`$OBSR_QA_CHECK_LAB/builds-lab`. The workflow and replay tests do not establish
that a lab has run.

## Disposable lab interface

The executable `builds-lab ACTION` reads one JSON object from stdin and
writes one JSON object to stdout (logs to stderr). Exit nonzero if a
primitive cannot complete. Requests include `cell` (unchanged matrix row),
`cell_id` and `scratch` (private absolute cell directory). After `provision`,
requests also include `target` (the returned object, unchanged). Return `{}`
for successful actions with no result. Save unique regular capture files
readable by the driver; keep credentials out of argv, target fields and
evidence bytes. Install the host package readers listed below.

| Action | Additional request | Result and effect |
|---|---|---|
| `provision` | — | Allocate an isolated target; return `project`, `repository`, and measured `tool_version` (ordinary) or `bitbake_version` (Yocto). Pin arch, backend and scheduler mode. Ordinary Debian uses effective job budget 2 with no optional Debian tool fields. |
| `release` | — | Tear down target resources without removing files in `scratch`. |
| `install-dependency` | `source` | Build and publish that dependency fixture as a separate package ready for target dependency resolution. |
| `set-postcheck` | `fatal` | Arm/disarm a QA-only injection of the fatal RPM `Postcheck` rule at the typed native `BuildSpec` launcher boundary, scoped to this target. Neither worker nor `osc` carries such a rule from project settings. The instrumented lab must support the tested isolation backend; do not bypass runtime validation or claim ordinary project configuration enables it. |
| `stage-source` | `source`, `corrupt_source_digest` | Stage this source snapshot for the probe package and any local checkout. With corruption requested, fault the actual input manifest or transfer, not the recipe file. Local `osc` pins the checkout bytes itself; inject after pinning and before native input integrity verification, not by just changing the checkout. |
| `set-check` | `enabled` (ordinary) or `disabled` (Yocto logical package names) | Write scoped policy. For Yocto replace the disabled set, letting normal policy processing expand variants; return the change `event` when a write occurs. |
| `submit` | Ordinary: none. Yocto: `workspace`, `targets`, `ignore_sstate` | Request one server job with the supplied target/force parameters; return `{"id": "<actual job ID>"}`. |
| `collect-job` | `id` | Wait for terminal state and fetch the correlated observation described below. |
| `prepare-local` | `id` | Return `osc` (pinned executable), `cwd` (checkout), optional `env` and `global_args` (e.g. config path). Set up observation without invalidating cached build metadata, changing policy, or contacting the blocked API. The driver supplies `build --backend BACKEND --clean`, target, recipe and flags. |
| `collect-local` | `id` | Return the raw local observation described below. Read the metadata actually consumed and only output produced by this process. |
| `local-settings` | — | Return `meta` and `local_settings` as absolute paths to actual remote `_meta` and local policy settings/checkout state captures. Do not include build output caches as policy settings. |
| `set-local-api` | `available` | Disconnect/reconnect the checkout's endpoint without deleting its metadata or packages. Local process tracking and capture must still be available. |
| `prepare-buildspec` | `source`, `id` (ordinary enabled-pass) | Return `seed`, the raw input directory for the separate [configured Debian trial](debian-configured.md). |
| `stage-yocto` | `layer`, `fragment` (basename under `conf/`) | Publish the layer, activate its scenario config; do not enable native `[noexec]` controls. |
| `fresh-yocto-workspace` | `runtime` (`worker` or `native`), `layer`, `fragment`, `baseline` | Return a workspace handle (JSON object) selecting an empty private execution workspace/TMPDIR and a separate cache namespace. Establish any requested scheduler baseline first; it is not the measured attempt. |
| `clear-sstate` | `workspace` | Clear both local and reachable mirror execution sstate for this workspace. |
| `restore-sstate-seed` | `workspace`, `runtime`, `layer`, `fragment`, `scenario`, `config` (native postread file path or `null`) | Populate the trial's cache namespace with real compatible sstate archives from a known-good seed. Do not restore a TMPDIR. Keep worker/native, failed QA, forced and successful trial caches separate. |
| `prepare-bitbake` | `id`, `workspace` | Return `bitbake` (pinned executable), `cwd` and optional `env` for the native run. Load the layer and workspace/cache settings; the driver checks `--version` against the worker and supplies the scenario postread file and target. |
| `collect-runqueue` | `id`, `workspace` | Return the native run's raw queue observation. |
| `snapshot` | — | Read current scheduler/publication state in the toggle snapshot shape below. |
| `wait-evaluation` | `event` | Wait for policy consumption, quick evaluation and full evaluation to reach this event; return `consumed_event`, `quick_event`, `full_event`. |

The driver sets `OBSR_QA_CHECK_ATTEMPT_ID` in the child process environment
for observation correlation. `collect-local` and `collect-job` return `id`,
`arch`, `backend` (`null` before local execution), `inputs`, `artifacts`
(arrays of absolute file paths), and `buildinfo` (absolute XML path or
`null`). Capture the actual consumed inputs, not only what was staged.
Unconsumed inputs and unpublished artifacts are empty. Yocto inputs
include the layer/scenario snapshot; artifacts include actual receipt files
and the same run's A `-ptest` package. For a server job also return `outcome`
(from terminal state) and `log` with `id`, `path`, `first_byte` and the
authoritative `end_byte`. For offline `osc`, return `offline_lock` (absolute
path to the actual consumed `OSCNATIVE` lock) and `buildinfo: null`. The
driver keeps the lock and projects its decoded check value and dependencies
onto the selected target's buildinfo evidence. This projection is not an
XML response from the disabled API.

Yocto jobs also return `frozen` and `receipt` (absolute paths to correlated
assignment and receipt JSON; `receipt` may be `null`), `queue` (object or
`null`), and `unit_logs` (unit ID to terminal log in the same shape as `log`).
The raw queue object returned by `collect-job` or `collect-runqueue` contains
`id`, `tasks` and `sstate_responses`. Task observations retain `key`,
`logical`, `deps`, `taskhash`, `unihash` and `result` as described below,
with `log` in place of `output` (complete file/offset observation or `null`).
Each cache response contains `unit`, `task` (without `_setscene`), `unihash`,
`request`, `response` and an `archive` boolean distinguishing archive traffic
from metadata. The driver joins successful archive responses to actual
completed setscene tasks. Identify native noexec and OBSR policy skip from
their actual disposition, not absence of logs.

The driver writes `builds/<cell-id>/evidence.json`, where `<cell-id>` joins
`format`, `version`, `arch`, `backend`, `mode`, `wave`, `cache` with `--`.
Use a separate `<case>` subdirectory for each attempt, `native/` underneath
each native comparison case, and `toggle/` for Yocto quiet-window snapshots.
Use globally distinct actual job IDs, or distinct process-run IDs for local
and native commands. A retry of the same job is not another matrix attempt.

## Files, logs and packages

* A file descriptor is `{"name":"basename","bytes":<length>,"sha256":"<lowercase SHA-256>"}`.
  Files must be nonempty regular files, without symlinks. Reference files by
  basename relative to the applicable subdirectory. Use distinct basenames
  when saving captures from the same case.
* A capture is `{"id":<attempt ID>,"first_byte":0,"end_byte":<exclusive end>,
  "boundary":"process_eof"|"terminal_log_eof","file":<file descriptor>}`.
  A build process capture is unfiltered merged stdout/stderr through EOF.
  For the server, fetch all bytes using the terminal job's log and known final
  length; do not use an in-flight response, tail, gap, bounded/truncated
  upload, or a buildinfo read for a later job. A task capture is the
  complete original task logfile after the task finishes, not the excerpt
  appended to the job log. The verifier checks byte offsets, IDs, sizes and
  hashes; the lab must independently observe EOF and byte boundaries.
* An artifact is `{"file":<file descriptor>,"payload":<file descriptor or null>}`.
  Save package bytes, not their names or a manifest alone. Save the extracted
  `/usr/bin/obsr-check-probe` from the binary package (or
  `/opt/obsr-check-a/ptest/run-ptest` from the Yocto `-ptest` Debian package).
  Keep each inspected payload next to its own package. The verifier checks
  package framing, all file hashes and the expected payload bytes. Use the
  package's native reader during collection; a copied source script is not
  evidence of an artifact.
* `python3 builds-capture.py file PATH` describes actual file bytes;
  `process ID PATH -- COMMAND ...` runs the command and returns its real exit
  code, argv and complete log capture, including on nonzero exit. `package
  FORMAT PACKAGE PAYLOAD_PATH` extracts the fixture member with `rpm2cpio` and
  `cpio`, `dpkg-deb`, `bsdtar`, or the APK gzip/tar reader, as appropriate.
  Do not pass credentials in recorded command lines.

An **attempt** has keys `case`, `id`, `arch`, `backend`, `outcome`, `log`,
`inputs`, `artifacts`, `buildinfo`, `command`. `arch` and `backend` are the
observed worker or local runtime target (backend `null` on pre-execution CLI
rejection). `outcome` is `succeeded`, `failed`, or `rejected`, from the
terminal job or observed process, not from the verifier's expectations.
`inputs` is a list of descriptors for the actual fixture snapshot.
`artifacts` is a list of artifact objects. `buildinfo` describes the frozen job
XML, consumed online local XML, or XML projected from the decoded offline
lock; use `null` when inapplicable. `command` is actual argv
for local `osc build`, or `null` for a server job.

## Ordinary formats

Use `sh recipes/materialize.sh FORMAT VARIANT NEW_DIRECTORY`; the output is
the package source checkout, including real Debian `.dsc` and `.tar.xz`.
Use `dpkg-source` on a pinned host; keep the authored `run-check` and
`obsr-check-probe` from inside the Debian source archive as separate named
input descriptors alongside the actual archive and declaration. In
`bad-digest`, capture the changed `.dsc` and the same readable archive used
in `enabled-fail`. Keep dependency packages in a separate source package
rather than mixing them into the probe's recipe snapshot.

`evidence.json` keys are `cell`, `project`, `repository`, `tool_version`,
`attempts`, and optional `override_off`, `override_on`. `attempts` is a list
of attempts; `tool_version` is the deployed version pinned by the matrix.
Every ordinary cell must record:

| Case | Fixture variant | Policy input | Required result |
|---|---|---|---|
| `enabled-fail` | `fail` | enabled | Enter and fail markers; recipe fails |
| `disabled` | exact same `fail` snapshot | disabled | Success and real package, no test marker |
| `enabled-pass` | `pass` | enabled | Success and real package, enter and pass markers |
| `no-test` | `no-test` | enabled | Success and real package, no marker |
| `bad-digest` | `bad-digest` | disabled | Integrity failure without test marker |
| `bad-postcheck` (RPM) | exact `fail` snapshot | disabled | Fatal postcheck executes and fails |
| `ignore-nocheck` (Debian) | `ignore-nocheck` | disabled | `nocheck` is present but the rule executes and fails |
| `checkroot-fail` (Alpine) | `checkroot-fail` | enabled | Root check enters and fails |
| `checkroot-disabled` (Alpine) | exact same `checkroot-fail` snapshot | disabled | Success without test or UID marker |
| `checkroot-pass` (Alpine) | `checkroot-pass` | enabled | Root check runs and package succeeds |

Arch and Alpine change `run-check` after recording its recipe SHA-256 or
SHA-512. Require makepkg's failed SHA-256 validity check for `run-check`
or abuild's `sha512sum` mismatch for `run-check`. Debian changes only the
archive's declared SHA-256 in the `.dsc`, not the archive or its declared
length; require the Debian source verifier's digest mismatch for that
archive. For RPM, supply a deliberately bad per-file MD5 in the input
manifest or corrupt the source transfer while preserving its declared length.
Require the worker or native runner's source MD5 mismatch. An input size
error, missing source, signing failure, or unavailable dependency is not
digest evidence. Seed the RPM test dependency built with the `testdep` variant;
the probe requires it via the unchanged default RPM conditional and executes
it during `%build`. Only in the `bad-postcheck` case seed the package made by
`bad-postcheck-package` and configure a fatal postcheck. The separate
[configured Debian trial](debian-configured.md) checks injected parallel
budget, `noopt`, `terse` and profiles `stage1 pkg.obsr.probe` at the typed
builder boundary. Enable ordinary `check` in native package tool configuration
where the tool's defaults require it, including ordinary Alpine in non-root
mode. Use real target packages and runtime output for both server and local.

Every local cell additionally records the following cases against the same
failing source revision. The first five require the corresponding policy and
source in actual `osc` output. The last three must reject before running a
recipe (no artifact or consumed buildinfo).

| Case | Snapshot | CLI flags | Observation |
|---|---|---|---|
| `override-off` | enabled | `--nocheck` | Successful local override |
| `follow-after-override-off` | enabled | neither | Follows online buildinfo and fails marked test |
| `override-on` | disabled | `--check` | Explicit enable, marked test fails |
| `follow-after-override-on` | disabled | neither | Follows online buildinfo and succeeds without marker |
| `offline` | disabled | `--offline` | Cached disabled snapshot; success with API unavailable |
| `online-unavailable` | unavailable | no `--offline` | Connection error with the same API down and populated cache |
| `conflicting-flags` | unused | `--check --nocheck` | Mutual exclusion |
| `legacy-disabled` | unused | `--engine legacy --nocheck` | Explicit refusal and native alternative |

`override_off` and `override_on` each contain `meta` and `local_settings`.
Each is a pair of distinct `before` and `after` file descriptors in the
respective override case directory. Capture the actual remote package `_meta`
and local configuration/checkout policy state before and after; do not use a
constant export. The bytes must not change. Run the corresponding follow-up
against the same target and settings without intervening policy writes.

## Yocto

Install the supplied layer (`recipes/yocto`) in each real Kirkstone/BitBake
2.0 and Scarthgap/BitBake 2.8 environment. Use the provided config fragments
without changing the recipe graph; the unchanged physical layer and scenario
config are part of the captured source snapshot even for a conflict target.
Use precise and batch scheduler modes on each in-use architecture/backend.
Establish any prerequisite scheduler baseline before clearing the **execution**
cache for a cold precise run. For warm trials seed real BitBake sstate into
the lab cache, start with an empty private workspace/TMPDIR, and preserve the
actual cache key/response and runqueue setscene completion. Real cache reuse
must not make it look as if a task was skipped by policy.

`evidence.json` keys are `cell`, `bitbake_version` (actual `2.0[.N]` or
`2.8[.N]`), `attempts`, and `toggle`. Each Yocto observation contains:

* `attempt`, as above; include the actual `qa-base.inc`, applicable case
  configuration fragment and the layer's `run-ptest` in `inputs`.
* `frozen`, a descriptor for JSON with `mode`, actual dispatched `targets`
  and `units`, and stored `check_disabled_units` and `ignore_sstate` arrays
  (empty arrays may be omitted). Take these from the correlated stored job
  and assignment, not current policy. For precise mode the closure root is
  the only reported unit; capture dependency-only results from the runner.
* `receipt`, a descriptor for the unchanged runner report JSON (`schema_version`,
  `units`, `artifacts`). Preserve actual unit signatures from the runner.
  Stage real bytes for every receipt artifact, by its basename in the
  attempt directory; basenames must be unique. For root-only reporting also
  copy the emitted A `-ptest` package from the same private work directory.
  Use `null` for a conflict that fails before the runner can emit a receipt.
* `queue`, a descriptor for normalized cooker and cache observations
  `{"id":<attempt ID>,"tasks":[...],"cache":[...]}`. Use `null` for a conflict
  without a final runqueue. Each row in `tasks` has `key` (`{"unit":...,
  "task":"do_..."}`), `logical` (parent package), `deps` (array of keys),
  `taskhash`, `unihash`, `result`, and `output` (capture or `null`). Preserve
  complete task closure and collect hashes from the real cooker and task
  events, including indirectly selected setscene tasks; the final unihash
  alone does not determine taskhash. `result` is `executed`, `failed`,
  `policy_skip`, `native_noexec`, `setscene`, or `not_run`. An enabled fixture
  task that runs must retain its original complete task log. Record `policy_skip`
  only with the corresponding actual OBSR policy disposition, never from a
  successful job, absent task output, cache hit or ordinary stamp skip.
  Each row in `cache` is a real successful sstate archive restore with `key`,
  `unihash`, `request` (object/path containing that unihash), `response` (200
  or 206), matched to the actual setscene event. Record one row per restored
  task, not per retry or related `.siginfo` probe.
* `unit_logs`, an optional map from reported unit IDs to full terminal log
  captures for those units, using the job ID. Save the original indexed unit
  logs or read them via the job's unit log API. A policy skip from an assigned
  unit must come from its own log; skips in dependency-only units are
  attributed using the explicit `unit:task` lines in the job log.
* `native`, a separate control observation for `a-disabled`, `b-disabled`,
  `enabled-pass`, or `null` otherwise. It contains `id`, actual `command`
  including the `bitbake` executable and target, `log` and `queue`. Files are
  relative to `<case>/native/`. Use the same BitBake release, graph and cache
  condition, with a fresh workspace and separately seeded warm cache. For
  the two disabled controls only, select native `[noexec]` with
  `OBSR_PROBE_NATIVE_SKIP_A = "1"` or `OBSR_PROBE_NATIVE_SKIP_B = "1"`;
  never add these to the OBSR configuration. Compare task disposition and
  cache events, not equality of hashes across modes or policy toggles.

| Case | Scenario fragment | Disabled units | Observable result |
|---|---|---|---|
| `a-disabled` | `qa-a-fail.inc` | `obsr-check-a`, `obsr-check-a:native` | A's failing `do_check`, its hooks and its target/native `do_ptest` do not execute; B executes; deployment and ptest packages succeed |
| `b-disabled` | `qa-b-fail.inc` | `obsr-check-b` | B's failing `do_test` does not execute; A and its variant execute; deployment and ptest succeed |
| `enabled-pass` | `qa-base.inc` | none | Both pass; A's hooks and ptest execution are visible |
| `manual-fail` | same bytes as `a-disabled` | none | Manual rebuild bypasses applicable sstate and A emits its intentional failing marker |
| `bad-qa` | `qa-bad-qa.inc` | `obsr-check-a`, `obsr-check-a:native` | A's test is suppressed but genuine `do_package_qa` emits the fixture QA error and fails |
| `explicit-conflict` | `qa-base.inc` | `obsr-check-a` | Explicit `virtual/obsr-policy-a:check` is rejected, identifying the selected provider |
| `output-conflict` | `qa-base.inc` | `obsr-check-artifact` | `obsr-check-artifact:deploy` cannot suppress the `do_check` that generates its input |

All other cases target `obsr-check-root:obsr_report`. Its dependency edges
require the selected provider, B and the A native variant. In warm successful
and native comparison cases require a genuine sstate restore of
`obsr-check-root:do_deploy` while the independent checks remain observable.
Keep separate non-poisoned sstate seeds for the failed QA and forced rebuild
cases. The actual receipt signature is checked against captured final task
unihashes for that same attempt; it is not used as a cross-attempt equality
criterion.

Between the successful `a-disabled` and `manual-fail` capture the policy-only
enable write and wait for the deployment's real consumption/evaluation
barriers, not a sleep. `toggle` contains `source_job`, `rebuild_job`,
`change_event`, `consumed_event`, `quick_event`, `full_event`, `before`, and
`after`. The job IDs identify the two correlated attempts. Watermarks are
comparable event IDs, all three at or above the change event. `before` and
`after` are descriptors under `toggle/` and contain JSON with `check_enabled`,
`jobs` (IDs), `plan_sha256`, `successful_signatures` (unit to actual
signature), `artifacts` (name to SHA-256), and `publications` (IDs).
Take the after snapshot **before** requesting the explicit rebuild. Only
`check_enabled` may differ across that quiet window.
