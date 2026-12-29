# kind package lifecycles

Use a disposable Linux x86_64 runner. **The default RPM run deletes `obsr-e2e:hello` and
`obsr-e2e:base` before recreating them. Arch resets `obsr-e2e:arch` and
`obsr-e2e:archbase`; Debian resets `obsr-e2e:debian` and `obsr-e2e:debianbase`
on both test instances.** The test-only Helm overlay maps the
`obsr-ci` client to `obsr-e2e`. The runner signs in as the kind test user
`admin` with Authorization Code + PKCE only for instance setup, project
creation with `obsr-e2e` as maintainer, build-root import and tightening
source access on the existing Debian project (an admin-only change). The machine
identity runs `whois`, package and source operations, and publication checks.
It does not receive Admin privileges. Never install this overlay on
a shared cluster. The worker uses nested Podman in a privileged pod; the
storage shards use the kind local-path provisioner. Build projects default
to VM isolation, so the harness explicitly opts its build fixtures into
container execution after creating them on its own kind cluster.

For a developer environment with the Web UI and without the test identity,
use the [Quickstart](../../../docs/quickstart.md). Do not run both at once:
they use the same `obsr-dev` cluster name and `deploy/kind/.state` directory.

## Run from the repository root

### RFC-0009 recipe check policy qualification

Run only on an **isolated, disposable** lab. This suite changes flag writers,
upgrades an old database, interrupts workers, rebuilds packages, and exercises
rollback. Never point it at a shared instance. Keep check writes disabled
outside the lab (`OBSR_API_CHECK_WRITES`); a successful replay is not
authorization to enable writes.

```sh
cargo run --locked -p obsr-compat-qa -- mcp inventory
cargo run --locked -p obsr-compat-qa -- e2e check live --lab "$LAB" --out "$RUN"
cargo run --locked -p obsr-compat-qa -- e2e check replay --input "$RUN"
```

`LAB` holds `matrix.json`, `browser-config.json`, and the reviewed
`schedule-lab` and `builds-lab` executables that connect to the disposable
services. `RUN` must not already exist. The matrix has `schema_version: 1`,
`obsr_revision` and
`upgraded_from` (distinct full Git commits), and a `builds` array. Each row has
`format`, `version`, `arch`, `backend`, `mode`, `wave`, and `cache`:

- `rpm`, `debian`, `arch`, `alpine`: record the pinned target distribution
  version and at least one `server` and `local` cell per format. `wave` and
  `cache` are `none`.
- `yocto`: `mode` is `server`. For **each** deployed arch/backend pair include
  `kirkstone` (BitBake 2.0) and `scarthgap` (BitBake 2.8), each with both
  `precise` and `batch`, and both `cold` and `warm`.
- Enumerate **all** in-use combinations before collecting, not just successful
  ones. Review the matrix against the deployment inventory; the validator
  cannot discover an omitted deployment. A cell identifier joins those seven
  values in order with `--`.

The runner invokes the checked-in `contract-run.py`, `schedule-run.py`, and
`builds-run.py` once each with `ABSOLUTE_RUN_DIR`, from `LAB`.
`OBSR_QA_CHECK_LAB` points to the lab, `OBSR_QA_CHECK_MATRIX` points to the
archived matrix, and `OBSR_QA_CHECK_FIXTURES` points to the fixture directory.
The drivers own the scenario sequence and evidence assembly; provisioning,
authentication, and deployment-specific observation/control remain with the
lab adapters. See the inputs and capture contracts for
[metadata/clients](check/contract.md), [scheduling/upgrade](check/schedule.md),
and [builds](check/builds.md). Pin the candidate server, worker, UI and Rust
`osc`, the pre-RFC reader/worker, image/base digests, and the native BitBake
reference. Collect from fresh isolated projects and pools and retain each
run/attempt identifier. No upstream `osc` support for `<check>` is assumed.

Live collection is bounded by `--timeout` seconds per slice. Command output
is kept out of the evidence archive. A failing driver leaves a log in a
private subdirectory of `LAB`; remove it after triage. Use cleanup traps in
the adapters. Stop workers and remove test instances, projects, DB
snapshots and temporary isolation roots when done; never use destructive
cleanup against a reused environment. Store credentials, browser sessions
and unredacted logs privately. Export only reviewed evidence and use restrictive
permissions on lab and archive directories.

Missing or failed captures fail qualification. Keep the archive and record
which deployment cells were **unverified**, including unavailable environments.
Replay checks evidence consistency and coverage, not the origin or authenticity
of captures. Report the pinned deployment, cell IDs, log and artifact evidence,
and native cache observations from real runs. Do not open writes while any
in-use combination is failed or unverified.

### Worker drain and `/build/_workerstatus` (OBSR-641)

Run on a disposable Linux x86_64 host with Docker (or the kind Podman
provider), kind, kubectl, Helm, Rust, curl, jq, OpenSSL, RPM tooling, and
loopback resolution for `api`, `build`, `id`, `storage`, `download`, and
`worker` under `obsr.localhost`. Reserve the stock kind ports and `obsr-dev`
for this run. Do not run the quickstart or another kind QA harness concurrently.
The launcher requires a clean Git worktree and records the commit and tree
IDs. It refuses existing kind state or an existing `obsr-dev` and does not
use the operator's Kubernetes context.

```sh
# Offline XML oracle and regression checks:
cargo fmt --all -- --check
cargo clippy --locked -p obsr-compat-qa --all-targets -- -D warnings
cargo test --locked -p obsr-compat-qa --test worker_drain
cargo test --locked -p obsr-backend --test facade worker_status
cargo test --locked -p obsr-worker --test worker_tls

# Opt-in: real PostgreSQL, Valkey, API, two dispatchers, and one two-slot worker.
bash crates/obsr-compat-qa/e2e/worker-drain.sh
```

Use `current-wire` or `current-process` to isolate one half of a failed run
in its own fresh cluster; neither replaces the default matrix.

The default live run drives the two dispatcher replicas with an independent
wire client **before** starting the Podman worker. The wire cases can control
what the server observes: `Ready(0)` followed by a confirmed renewal, immediate
disconnect, a final withdrawal frame never sent, and a replica loss that
leaves heartbeat expiry to Valkey. The generation cases distinguish stale
heartbeat data from a new connection's own readiness. The persisted attempt,
not silence on the stream, is the evidence against a new claim. XML is fetched
from `/build/_workerstatus`, not `osc workerinfo`. An independent gRPC client
is generated from the wire schema and stages the result log over HTTPS.
PostgreSQL observations run through read-only `psql` on the owned primary's
Unix socket. They corroborate the session fence and leases/attempts but do
not replace XML. The status oracle counts building and idle *entries* (not
unique workers) and samples from the negative fence, before the first renewal.
Across replicas the pending probe must stay unclaimed until the replacement
advertises positive `Ready`, then reach that replacement on its first attempt.

The real-worker cases use a held RPM build to distinguish draining from a
premature exit. They check the committed result and RPM, exit status/reason,
and capacity behavior after process replacement. The exit budget starts when
the original attempt's successful report is first observed as committed.
RPM visibility and download are checked separately. The real
worker and the expiry control receive short-lived tokens; ordinary wire
probes use a distinct service account with a longer lifetime. All controls,
including worker disable via `obsr-admin worker disable` / `enable` and the
disposable slot directory fault, are scoped to the owned kind cluster.
`OBSR_DRAIN_BASE_ARCHIVE` may point to an existing, verified RPM build-root
archive instead of fetching the fixture inputs again.

The launcher prints a private report directory under
`target/compat/worker-drain/` (`OBSR_E2E_WORK` can override the parent). Keep
`revisions.txt`, `images.txt`, `commands.txt`, `tests.log`, the labelled XML
frames, job/attempt/exit evidence, and the relevant redacted pod logs. For a
failure, find the first missing boundary, compare the corresponding XML and
job/attempt records, and cross-reference the two dispatcher pods and the
worker container's previous state. A failed setup, port-forward, fixture
import, or build is not evidence that a regression was reproduced. Do not
share kubeconfig, credentials, tokens, raw Secret output, or unreviewed logs.

To compare the fixes with their respective shipped predecessors, run each
command in sequence (each creates and removes its own cluster and database):

```sh
bash crates/obsr-compat-qa/e2e/worker-drain.sh pre-withdrawal  # before the first commit of PR #590
bash crates/obsr-compat-qa/e2e/worker-drain.sh pre-disconnect  # before the second commit of PR #590
bash crates/obsr-compat-qa/e2e/worker-drain.sh pre-exit        # parent of PR #585
bash crates/obsr-compat-qa/e2e/worker-drain.sh                 # current
```

The predecessor commands intentionally run the *same assertions* and should
return nonzero **at the tested contract**, not at setup. For pre-withdrawal,
look for idle after the ordered `Ready(0)`/renewal fence while the existing
attempt is still building. For pre-disconnect, look for idle persisting after
the stream has closed, before the last heartbeat expires. For pre-exit, look
for a successful final report followed by the bounded wait expiring without a
clean drain exit. The current run must pass all three, and the ordinary XML
replay must catch a transient idle on a later heartbeat. Record the revision,
exact command, first assertion failure, and corresponding current evidence.

#### Post-merge single-worker Staging check

This is a separate, authorized maintenance-window check, not part of the
disposable kind run. Use one designated worker, a real RPM workload for its
pool/architecture, and no other matching capacity for the probe. Use the
normal authentication path for reads; never include credentials in captures.
Record times in UTC or with an explicit offset, the deployed revision, and
the correlation identifiers (worker, project/repository/architecture/package,
job, attempt and lease renewal events).

1. **Record the effective policy and the initial process.** For systemd use
   `systemctl show obsr-worker -p Restart -p RestartUSec -p MainPID -p ExecMainStatus -p NRestarts`
   and `journalctl -u obsr-worker`; verify any effective drop-ins. For a Pod use
   `kubectl -n <namespace> get pod <worker-pod> -o json` and select
   `.metadata.uid`, `.spec.restartPolicy`, and the `worker` container's
   `containerID`, `restartCount`, `state`, and `lastState` (do not export the
   whole Pod object). Retain the relevant `kubectl logs -c worker --previous`.
2. **Observe the authorized drain and recovery.** Start a real RPM build,
   correlate its attempt and one free slot in authenticated
   `GET /build/_workerstatus`, then sample the endpoint and lease events across
   the drain. After server-side withdrawal, require no idle for that worker,
   the existing building to remain visible while it works, and the original
   attempt to settle once with the expected result. For an authorized
   host-failure event, require the expected reason and nonzero exit, not a
   signal or probe restart; verify the replacement PID (or Pod UID/container
   ID), successful scratch recovery, and positive Ready before capacity
   returns. Queue the next real RPM, verify its lease was granted to the
   replacement after Ready, and verify its successful result and RPM.
3. **Run the administrative-disable control.** With a new in-flight build,
   use the approved admin procedure to disable the designated worker. Require
   a normal drain exit (`0`), retention of the in-flight terminal result, and
   no new claim or idle even if the effective policy restarts it. Confirm the
   registered worker appears `away`. Restore the previous administrative
   setting only as authorized and record that restoration.

Use bounded observation windows that cover the configured heartbeat TTL,
lease, restart policy, and approved build budget. A network partition may
converge at disconnect detection or TTL expiry; it does not imply immediate
global agreement. Record **not run** for any unavailable or unauthorized
check, including a host fault that did not occur. Do not inject failure in
shared Staging or use a temporary PR as a gate.

### MCP acceptance

Use an isolated x86-64 Linux runner with Docker or Podman, a free `obsr-dev`
cluster name, and no existing `deploy/kind/.state` directory. Install the
[Kind prerequisites](../../../deploy/kind/README.md#start-and-inspect)
and put `kind`, `kubectl`, and `helm` on `PATH`. Install Rust, `cpio`,
`binutils`, `rpm` (including `rpmkeys`), `dpkg-dev`, GnuPG, `xz`, and
`xmllint`. Map
`api`, `build`, `id`, `mcp`, `storage`, `download`, and `worker` under
`obsr.localhost` to `127.0.0.1` for the duration of the run.

```sh
bash crates/obsr-compat-qa/e2e/mcp.sh all
```

The runner creates and tears down its own cluster. It uses real Keycloak
sessions, runs the Gateway and Ingress paths, and includes live expiry checks
(the upload session lifetime is 30 minutes). `all --skip-build` reuses the
local `smoke` images; use it only when they were built from the tested
revision. It builds the Rust `osc` CLI by default; set `OBSR_MCP_OSC` to
use an existing Rust `osc` executable.

Use `mcp.sh routes` to verify the switch to Ingress and the subsequent
MCP-disabled Gateway deployment without provisioning build roots. This is
route evidence, not full MCP acceptance.

Use `mcp.sh keycloak` to verify IdP fault handling without build roots. While
Keycloak is down, both endpoints must accept a valid, correctly scoped token
with a known public key and reject the other endpoint's token. A cold API
verifier without public keys must return `503`. The harness then restores
Keycloak and verifies both endpoints with fresh tokens.

Use `mcp.sh diagnostics` to reproduce the three baseline build-diagnostic
scenarios with the RPM build root. It does not run the fault or permission
matrix.

Native diagnostics without a public Web, XML/API or osc equivalent have
their own per-action fixture evidence. The aggregate report requires the
independent result check and the actual internal API listener trace for
each action. Passing a broad diagnostic phase does not satisfy that gate.
The stock Kind fixture verifies metrics' unavailable result against the
API Deployment's absent monitor configuration; it does not attest to
numerical queries from a configured monitor.

Stock Kind acceptance keeps the isolated source-service and Yocto layer
snapshot cases explicitly unaccepted under OBSR-578. They are not counted
as passing comparisons. The stock aggregate still requires all other
comparisons. In `all`, the harness checks signed artifacts and performs
native RPM and Debian installs. It also runs a separate Rust `osc` build
lifecycle for each format, compares the resulting binary lists with MCP,
and confirms project deletion. Each lifecycle has its own log; the report's
`rust-osc-build.json` records `passed` or `failed` separately for `rpm` and
`deb`. On an already approved isolated environment,
`OBSR_MCP_COMPARE_ISOLATED_SERVICES=1` can collect the source-service write
observations without changing the stock acceptance scope.

Use `mcp.sh compare` to exercise MCP, XML API, Web API, and Rust `osc`
operation comparisons on synthetic fixtures without running the real build,
native install, or fault phases. The report still lists any operation
without a passing comparison. Use `mcp.sh all` for real artifact-read
comparisons and complete acceptance evidence.

Use `mcp.sh controls` for the Gateway Host check, request lifecycle checks,
and business comparisons that require an RPM build root and worker. It does
not run the RPM and Debian `osc` build lifecycles or the fault matrix.

The request lifecycle checks require evidence of in-flight SSE cancellation
on both endpoints, a late write reply without automatic replay, and one
winner from two concurrent writes using the same validator. The aggregate
report requires all three results. The delay fixtures run only in the
harness-owned Kind cluster. Use `mcp.sh request-lifecycle` to run just the
cancellation and write-timeout checks without a worker or build root.

Share only `target/compat/mcp/report`, or the directory selected by
`OBSR_MCP_REPORT_DIR`. Reports distinguish catalog matches from exercised
operations and fail on missing comparison or trace evidence. Do not share
private run directories, tokens, or raw Pod logs.

### Per-build Pod acceptance (K3s)

This is separate from the kind suite. From a disposable Ubuntu 24.04 amd64
runner with writable `/dev/kvm`, QEMU, `xorriso`, Docker/Buildx, `crane`,
and the package tooling below:

```sh
bash crates/obsr-compat-qa/e2e/pod-worker.sh userns --lifecycle-only
```

Use a single-node local Buildx builder with OCI export (for example the
`docker-container` driver). Ensure `api.qa-pod-worker.localhost`,
`id.qa-pod-worker.localhost`, `build.qa-pod-worker.localhost`, and
`download.qa-pod-worker.localhost` all resolve to loopback.

The runner owns two KVM guests on a private LAN. It deploys a single controller
on the trusted node, and admits jobs only on the dedicated build node. Only
fixture projects use the `qa-pod-worker` pool with enforced sizing. It refuses
to substitute kind, TCG, a privileged Pod, or host user namespaces. Use a
fresh `OBSR_QA_POD_REPORT` directory for each rerun. The runner keeps
credentials and verbose logs private and archives only step statuses,
aggregate Kubernetes/OBS observations and package archive digests.

The RPM, Debian, Arch and Alpine fixtures each build one generation and
install the downloaded binaries in fresh digest-pinned containers with
networking disabled. A continuous Kubernetes watch starts at the initial
list revision and correlates Job owners, Pod UIDs and OBS attempts. OOM and
disk recovery require native Kubernetes evidence and the actual OBS grants;
exit 137 alone and node `DiskPressure` are not accepted. The restart
preserves the controller's original volume and verifies a single accepted
result. Cancellation uses the OBS `abortbuild` command and requires
cleanup within 120 seconds, followed by observation through 180 seconds.

**Isolation is a separate acceptance gate (OBSR-518).** The scheduled
nightly runs `--lifecycle-only`: it still checks the actual Pod permissions,
admission policies and storage-only egress rules, but reports
`pod.isolation: not_run` and `scope: lifecycle_only`. A green lifecycle
nightly does not signify isolation approval.

Run `pod-worker.sh userns` without `--lifecycle-only` to require the
independent evidence gate as part of acceptance.
An independent security reviewer supplies observed isolation results and
working positive controls for the same deployment via
`OBSR_QA_POD_ISOLATION_EVIDENCE`. The file must be privately supplied by
the reviewer; do not add it to the repository or put real credentials,
probe commands, logs or API response bodies in it. The runner publishes
`pod-scope.json` after preflight; scope in the evidence must match all its
fields, including the build namespace UID. Each required check has
`actual` (`denied` or `allowed`), `positive_control` (`allowed`), and
an opaque `reference` to the review evidence. The top-level object has
`scope` and `checks` fields. Missing, stale, incomplete or failing evidence
fails `pod.isolation`; an automatic run with only the policy checks is not
a passing isolation review. The review file itself is never published.

| Runtime | Required denied observations | Record, do not gate |
| --- | --- | --- |
| userns | `external_network`, `storage_network`, `kubernetes_api`, `metadata_service`, `service_account`, `job_ticket`, `worker_credentials`, `pod_network_reentry`, `pod_abstract_socket` | — |
| Kata | `external_network`, `kubernetes_api`, `metadata_service`, `host`, `worker_credentials` | `guest_root`, `job_ticket`, `storage_network` |

**Kata (human-optional, not a pass when unexecuted).** Provision the two
VMs with `vm.sh up "$work"` (use a private absolute directory created by
`mktemp -d`). On the dedicated build guest only, install and pin an
approved Kata runtime as described in
[the Pod worker deployment guide](../../../deploy/helm/obsr/docs/k3s-pod-worker.md).
Select a non-fallback RuntimeClass with VM CPU and memory overhead,
enable guest seccomp and use `block-plain` storage. Apply the selected
class with the existing protected build-node selector, then run:

```sh
OBSR_QA_KATA_RUNTIME_CLASS=obsr-kata \
  OBSR_QA_POD_REPORT="$PWD/target/compat/e2e-pod-worker/kata" \
  bash crates/obsr-compat-qa/e2e/pod-worker.sh kata "$work"
```

Review the Kata report with the same independent-evidence gate. The runner
destroys both VMs on exit; if you stop before invoking it, use
`vm.sh down "$work"`. Never run the QA overlay on a shared cluster.

### kind

Use the prerequisites from [kind](../../../deploy/kind/README.md), Docker,
Rust, `xmllint`, `cpio`, `rpmkeys`, GNU coreutils, Python 3.12 and Ubuntu's
`python3-rpm` for the independent verifiers. `env.sh tools` installs only
the pinned amd64 `kind`, `kubectl`, and `helm` binaries. No Python `osc`
installation is needed: live OBS/OBSR comparisons use direct HTTP, and
client runs use OBSR's Rust `osc`. Ensure
`api.obsr.localhost`, `id.obsr.localhost`, `storage.obsr.localhost`
and `download.obsr.localhost` resolve to `127.0.0.1`. Use a clean checkout with
no existing `obsr-dev` cluster or `deploy/kind/.state` directory.

```bash
set -eu
qa=crates/obsr-compat-qa/e2e
work=$PWD/target/compat/e2e
bash "$qa/env.sh" tools
export PATH="$work/bin:$PATH"
cargo build --locked -p obsr-compat-qa -p obsr-osc
bash "$qa/env.sh" images
trap 'bash "$qa/env.sh" collect; bash "$qa/env.sh" down' EXIT
bash "$qa/env.sh" up
bash "$qa/env.sh" deploy
target/debug/obsr-compat-qa --report-dir "$work/report" e2e run \
  --api https://api.obsr.localhost:8443 \
  --download-url https://download.obsr.localhost:8443/repositories \
  --token-url https://id.obsr.localhost:8443/realms/obsr/protocol/openid-connect/token \
  --secret-file "$work/private/client-secret" --ca deploy/kind/.state/ca.crt \
  --cache "$work/cache" --osc "$PWD/target/debug/osc"
```

Trust `deploy/kind/.state/ca.crt` in the disposable runner's system trust
store after `up` if needed for smoke replay. `down` purges the managed kind
state. Keep `private/` out of artifacts; delete it after use. Only `report/`
contains the JSON and Markdown summary, per-step logs and cluster diagnostics.
The **Kind end-to-end** workflow runs daily at 04:41 UTC or on manual dispatch
and retains that directory for 14 days.

`env.sh deploy` layers the Helm profiles in this order:

1. `deploy/kind/values-dev.yaml` configures the development services and
   bootstraps the signer and its global key.
2. `deploy/kind/values-storage.yaml` adds the source and repository shards.
3. `deploy/kind/values-build.yaml`, shared with the Quickstart, enables
   x86_64 scheduling and publication, and grants the API access to repostore.
4. `values-e2e.yaml` applies the test identity mapping, disables the Web UI,
   pins API and dispatcher replicas, and retains the storage smoke account
   on the repostore allowlist.

## Adaptive sizing and B12

Run `bash crates/obsr-compat-qa/e2e/sizing.sh run` from the repository root on
the same disposable Linux runner. The `sizing` nightly matrix entry uses this
wrapper and shares the locked RPM cache. It uses only the single Podman worker
in the `qa-sizing` test pool. Do not run it concurrently with any other
`obsr-dev` cluster.

The probes use the worker's real memory cgroup, a verified 64 MiB private
tmpfs for ENOSPC, a parallel file collision, and a compiler error. No
write targets the host disk to manufacture ENOSPC. The authenticated package
resources API records the grant, classification, retry reason, and profile;
RPM build logs report actual limits and parallelism. B12 uses real RPMs and
compares the retired command against its pinned upstream recording.

The rev 1 dispatcher direction starts a separate cluster from the historical
schema and control plane, with the current worker. It does not downgrade the
current cluster's database. In the other direction the rev 1 worker uses a
bounded build volume: a package with a learned disk requirement above that
volume stays scheduled while smaller RPMs build. Both phases write evidence under
`target/compat/e2e/report/`; neither publishes the private login files.

## P2 XML/Web search contract

Use the [disposable kind setup](#kind) through `env.sh deploy`, with the
`api`, `build` and `id` hosts reachable and the API image built from the
revision under test. Do not run against a shared instance or concurrently
with other fixtures: `p2.search` may temporarily enable anonymous reads.
This step does not need the SPA, the source-service sandbox, upstream OBS
or a build root.

```sh
work=$PWD/target/compat/e2e
cargo run --locked -p obsr-compat-qa -- --report-dir "$work/p2-search" \
  e2e run --scenario p2-search \
  --api https://api.obsr.localhost:8443 \
  --download-url https://download.obsr.localhost:8443/repositories \
  --token-url https://id.obsr.localhost:8443/realms/obsr/protocol/openid-connect/token \
  --secret-file "$work/private/client-secret" --ca deploy/kind/.state/ca.crt
```

Check the `p2.search` result and retain `p2-search-evidence.tsv`. It records
HTTP status, count and comparison outcome by subject, object kind, query
case and page, without credential material or raw responses. Alice and Bob
are compared against independent expected identities as well as against the
other endpoint; anonymous XML must return 401 while anonymous Web search
must return only public results. A skipped step or offline parser test is
not live acceptance. Run `env.sh down` when finished.

## P2 source differential and RPM acceptance

Run after merge on a dedicated Linux runner with a **verified source-service
sandbox**. Stock kind is not sufficient. Follow the chart's
[server-side source services](../../../deploy/helm/obsr/README.md#server-side-source-services)
requirements for dedicated runtime nodes, isolation, admission, PID/accounting
limits, digest-pinned controller and service images, and transfer/proxy TLS.
Supply a prepared kind configuration in `OBSR_E2E_P2_KIND_CONFIG` and its
verified `serviceRunner` Helm values in `OBSR_E2E_P2_RUNNER_VALUES`; the values
file is not an isolation attestation. For Rust osc, install rootless Podman
and preload the digest-pinned local service image named
by `OBSR_OSC_SOURCE_SERVICES_IMAGE`. Reserve loopback port 3000 for the OBS
oracle and resolve `build.obsr.localhost` to loopback for the BFF.

The scheduled Compatibility job's stock kind replay accepts missing
`service` and `servicedispatch` heartbeats. The Runner-enabled replay and
differential below still require both to be running. Stock kind is not
evidence of source-service sandbox behavior.

### Prepare the Leap build inputs

The `p2.leap` step also requires an isolated OBSR RPM worker and the pinned
Leap 16.0 buildtime RPM closure. On the disposable deployment, import the
SLFO/Backports repositories from the [staging seed](../../../deploy/staging/README.md)
and supplement them with the scheduler's pinned RPMs. The scheduler checks
the original repository and digest of each dependency; a copy in
`obsr-e2e:base` does not satisfy those pins. Do not write to shared staging.
Prepare and verify the supplement from the repository root:

```bash
work=$PWD/target/compat/e2e
scheduler_fixture=crates/obsr-scheduler/tests/data/buildtime_rpms
bash "$scheduler_fixture/prepare.sh" "$work/leap-assignment"
bash "$scheduler_fixture/verify-offline.sh" \
  "$work/leap-assignment/assignment" "$work/leap-assignment/bootstrap"
```

On that disposable instance only, upload each resulting
`"$work/leap-assignment/staging/<project>/base.cpio"` to
`PUT /build/<project>/standard/x86_64/_repository/base.cpio` as an authenticated
administrator. Wait for the repositories to settle before starting P2.

Prepare the upstream reference on the same runner. Preload both pinned images
and cache the signature-checked Leap service RPMs. No image pulls or network
access are allowed in the reference build itself.

```bash
docker pull registry.opensuse.org/opensuse/leap@sha256:613e8f412410c9e4ea2b11da08ecb27d8e87a05d7fb5d3805ba1366a469075f3
docker pull registry.opensuse.org/obs/server/unstable/containers/containers/openbuildservice/backend@sha256:5402041cd9d6d9c086de29dacc2736302d75bbb837263bce93988cfbc073c7b7
export OBSR_P2_LEAP_RPM_CACHE="$work/leap-reference"
bash crates/obsr-builder/tests/fixtures/buildtime/prepare.sh "$OBSR_P2_LEAP_RPM_CACHE"
```

Install `rpm`, `rpm2cpio`, GNU `cpio` and `tar`, `gzip`, `xz`, and `zstd`
to inspect artifacts. The reference runs the services in the pinned
container and `rpmbuild` inside bubblewrap; the runner needs `rpmbuild` and
unprivileged user namespaces. The reference and OBSR use the same reduced
source fixture, with no pre-generated tar archive.

### Run the differential and RPM acceptance

Set `OBSR_E2E_P2_KIND_CONFIG` and `OBSR_E2E_P2_RUNNER_VALUES` before the
default preparation above (`tools`, `images`, `up`, `deploy`). The P2 overlay
also enables the Web UI and projects a separate throwaway Token key into
the API. The proxy permits the commit-pinned
`service-input.tar` printed by `env.sh p2-source-url`. Both servers download the
same bytes. Do not edit the fixture URL independently for either side of the
differential.

Keep xtrace, HTTP tracing, and access logs containing credentials disabled. From
the repository root, after preparing the cluster:

```bash
(
  set -eu
  umask 077
  qa=crates/obsr-compat-qa/e2e
  work=$PWD/target/compat/e2e
  export PATH="$work/bin:$PATH"
  export SSL_CERT_FILE="$PWD/deploy/kind/.state/ca.crt"
  export OBSR_COMPAT_P2_SOURCE=1 OBSR_COMPAT_TOKEN_ORACLE=1
  export OBSR_COMPAT_OBSR_URL=https://api.obsr.localhost:8443
  trap 'bash "$qa/../oracle/down.sh"; bash "$qa/env.sh" down' EXIT
  bash "$qa/../oracle/up.sh"
  OBSR_COMPAT_OBSR_TOKEN=$(bash "$qa/env.sh" admin-login "$OBSR_COMPAT_OBSR_URL")
  OBSR_COMPAT_OBSR_ALICE_TOKEN=$(bash "$qa/env.sh" writer-login "$OBSR_COMPAT_OBSR_URL")
  OBSR_COMPAT_OBSR_BOB_TOKEN=$(bash "$qa/env.sh" reader-login "$OBSR_COMPAT_OBSR_URL")
  export OBSR_COMPAT_OBSR_TOKEN OBSR_COMPAT_OBSR_ALICE_TOKEN OBSR_COMPAT_OBSR_BOB_TOKEN
  for token in "$OBSR_COMPAT_OBSR_TOKEN" "$OBSR_COMPAT_OBSR_ALICE_TOKEN" "$OBSR_COMPAT_OBSR_BOB_TOKEN"; do
    printf 'Authorization: Bearer %s\n' "$token" |
      curl --disable --fail --silent --show-error --noproxy '*' --max-time 20 \
        --cacert "$SSL_CERT_FILE" --header @- "$OBSR_COMPAT_OBSR_URL/source" -o /dev/null
  done
  unset token
  outcome=0
  cargo run -p obsr-compat-qa --locked -- --report-dir "$work/p2-source-diff" \
    diff --left upstream --right obsr-kind --suite p2-source || outcome=1
  cargo run -p obsr-compat-qa --locked -- --report-dir "$work/p1-breaking-diff" \
    diff --left upstream --right obsr-kind --suite p1/breaking || outcome=1
  unset OBSR_COMPAT_OBSR_TOKEN OBSR_COMPAT_OBSR_ALICE_TOKEN OBSR_COMPAT_OBSR_BOB_TOKEN
  target/debug/obsr-compat-qa --report-dir "$work/p2-source-rpm" e2e run --p2-source \
    --api "$OBSR_COMPAT_OBSR_URL" \
    --download-url https://download.obsr.localhost:8443/repositories \
    --token-url https://id.obsr.localhost:8443/realms/obsr/protocol/openid-connect/token \
    --secret-file "$work/private/client-secret" --ca "$SSL_CERT_FILE" \
    --cache "$work/cache" --osc target/debug/osc || outcome=1
  exit "$outcome"
)
```

The full P2 run also executes `p2.search`; retain its TSV separately from
build evidence. Export the checked image digests and service versions along
with the three reports, client comparisons, target snapshot digests, and
native installation evidence. Do not export `private/`, session cookies, or
raw token responses.
Keep `p2-leap-evidence.tsv` and the `p2.leap` step log. For each of `zst`, `xz`,
and `gz`, check the separate records for source submission, service/build
completion, SRPM archive inspection and binary RPM payload inspection. A
successful commit is not a successful build. The two builds must agree on the
archive format, root and member bytes and the installed payload; the RPM files
themselves need not have identical digests.
The P2 command has no `--pending` mode. Passing `check-recordings` is not live
acceptance: a missing sandbox, incomplete upstream/OBSR comparison, or missing
verified RPM in the destination is a failure to verify. Debian and Arch
coverage does not replace the RPM acceptance.

The client report distinguishes direct OBS/OBSR HTTP observations from Rust CLI
observations on OBSR and from the [frozen CLI baseline](../tests/fixtures/p2-source/PROVENANCE).
The baseline covers local service modes, checkout and update with `-s` and
`-S`, and four independent commit variants. Compare default commit
with `--noservice`: manual, disabled and buildtime steps must not run locally;
a known localonly step must run with default commit, while a missing localonly
program must fail before it changes the remote revision. Both variants check
the committed `_service` bytes.

The HTTP checks cover direct PUT, `commitfilelist` missing-file negotiation,
staging without a revision, and reading back the committed inputs at that
revision. The no-op and mixed `runservice` cases distinguish the response
from what was actually generated. OBSR's `400 unsupported` and execution
step limit must leave committed source unchanged. The report separately
checks whether upstream OBS commits the source before reporting a service
execution failure; it does not apply the OBSR allowlist to upstream.

The API checks do not attest to job-level isolation. Collect separate
evidence for denied egress, redirect policy, rejected output, runtime quotas,
and deadlines from the prepared sandbox. A generic failed service or a
client-side timeout is not sufficient evidence.

## Arch: independent build, publication and native verification

Use the same clean runner and preparation through `env.sh deploy` above.
Also install GnuPG, `libarchive-tools`, `jq` and Docker Compose with
`!override` and `!reset` support. Building OBSR's standalone snapshot decoder
needs CMake, libclang, and development headers for zlib, liblzma, and zstd.
Build it in the same target directory and profile as the harness; the harness
calls `examples/arch-solv` next to its executable. Reserve loopback port 3000
for the [upstream oracle](../oracle/up.sh). Replace the RPM invocation with:

```bash
cargo build --locked -p obsr-solv --example arch-solv
trap 'bash "$qa/../oracle/down.sh"; bash "$qa/env.sh" collect; bash "$qa/env.sh" down' EXIT
bash "$qa/../oracle/up.sh"
target/debug/obsr-compat-qa --report-dir "$work/report" e2e run --scenario arch \
  --api https://api.obsr.localhost:8443 \
  --download-url https://download.obsr.localhost:8443/repositories \
  --token-url https://id.obsr.localhost:8443/realms/obsr/protocol/openid-connect/token \
  --secret-file "$work/private/client-secret" --ca deploy/kind/.state/ca.crt \
  --cache "$work/cache" --osc target/debug/osc
```

Arch requires HTTPS and the kind CA. It neither accepts `--pending` nor
loads RPM waivers. `fixtures/arch/lock.tsv` pins the 2026-12-01 Arch Archive
packages and signatures. The seed verifier uses the separately reviewed
distribution keys even on cache hits. Only packages enter the disabled
base repository. The maintainer creates a project key and commits the split
`obsr-lib` / `obsr-data` source and the `obsr-app` consumer. The project's
authenticated `_keyinfo` fingerprint must match `_pubkey` before any build.
The download server's `.key` is never a trust root.

The v1 run compares the same inputs over HTTP on the pinned upstream OBS
stack and OBSR. The upstream oracle uses Basic auth; OBSR uses Bearer auth.
Arch requires a disposable Linux
Docker host with a local Docker daemon and access to the QA-owned Kind
cluster, its local-path volume, and the independently started Compose
oracle. Do not use a shared cluster or allow concurrent writers to the
base repository. The observation containers use the oracle backend image
and have no network access. The OBS observer uses the oracle writer's PID
namespace. The OBSR observer does not share a PID namespace or use
`SYS_PTRACE`: Docker mounts only the owned repostore PVC subdirectory,
read-only with copying disabled. Use a Docker engine with `volume-subpath`
support. The observer checks the PVC root, target and `.tmp` device/inode
against the writer and requires all three to be on the same read-only mount.
An unrecognized layout or mount fails before any PUT. The harness uses
Docker/Kubernetes operator access only for isolated setup and observation;
it does not change PVC permissions or grant new privileges to test identities.

The Arch harness first tries two locked packages, then resets both bases
and imports the full lock. Both phases use the same sequence of individual
package PUTs. Only the first PUT carries `wipe=1`; no next package is sent
until both observers report one `:full.solv` rename and independent
decoders agree on the cumulative members and original `requires` order.
For the known writers in the isolated repositories, both ends of the
rename are watched so Linux cannot merge adjacent same-name destination
events. Only destination events count as publications.
The OBSR observer records `:full.gen` without assuming it increments by
one. Report directories `report/arch-oracle/seed-{pilot,full}/` contain the
PUT and observer timelines, snapshot bytes and ordered readbacks. A
missing event or first mismatch fails the seed step and prevents buildinfo
comparison. For startup failures, `timeline.jsonl` distinguishes directory
access, mount verification, inotify registration, baseline reads and report
writes, and records the operation, path role and errno where available.
The three buildinfo comparisons save both the complete raw
XML (`*.xml`) and the outputs used for comparison (`*.txt`).

In `report/arch-oracle/`, `v1-result.upstream.xml` records the published or timed-out
result. `v1-first-failure/` preserves the first observed library failure
with the stored log, job history, effective build config and buildinfo.
Buildinfo reflects the state when queried, not a historical job snapshot.
At timeout, `v1-timeout/` adds any missing evidence without replacing the
first snapshot. Evidence responses are bounded and scrubbed; logs mark
truncation and `.unavailable.txt` files explain failed reads.
Any unexplained difference fails the run. Only the library source changes for
v2. Require a new downstream job, changed app
bytes, and `compiled=1.0 runtime=1.0` followed by `compiled=2.0 runtime=2.0`.
The client in `images.toml` starts fresh for each phase. It checks detached
signatures, the embedded package signatures and both signed indexes, then
uses `pacman -Syy`, `-Fy`, `-Fl`, `-S`, `-Q` and `-Ql`. A damaged copy, a
replacement key or an install from the saved v1 database against v2 must
fail for the expected reason. After `unpublish`, the app and signature must
return 404 and the resynced indexes must still allow installing the split pair.

### Replay the native pacman client

While the v1 publication is still available over HTTPS, use a writable
directory `pacman_work` containing `ca.pem` (the HTTPS CA), `project.asc`
(from authenticated `_pubkey`) and `expected.tsv` (the v1 build manifest).
Set `url` to the v1 repository URL and `fingerprint` to the authenticated
`_keyinfo` fingerprint. Run from the repository root:

```bash
qa=crates/obsr-compat-qa/e2e
image=$(awk -F '"' '/^arch = / {print $2}' "$qa/images.toml")
docker run --rm --network host \
  --mount "type=bind,source=$PWD/$qa/container/verify-pacman.sh,target=/verify.sh,readonly" \
  --mount "type=bind,source=$(realpath "$pacman_work"),target=/work" \
  --workdir /work "$image" bash /verify.sh v1 "$url" "$fingerprint"
```

If the repository hostname needs a loopback mapping, pass the same
`--add-host` mapping as the Kind run. Use packages containing `.MTREE` to
reproduce the local database regression: the old client symlinked `db/local`
to the image database, and libalpm's extraction of `mtree` could replace the
link with a directory missing `ALPM_DB_VERSION`. Compare `stat` on both
paths and the bytes and SHA-256 of each marker before and after `-S`. A
successful install is not enough: a fresh `-Q` must return the full installed
versions and `-Qlq` must match the signed `.files` index. Query failures log
the local directory and marker state to stderr before cleanup. Each client
profile starts with its own copy of the image's local database; after a
rejected transaction, the script checks that same profile for installed
packages.

### Arch acceptance

Run `cargo test --locked -p obsr-compat-qa --bin obsr-compat-qa e2e` and
`cargo test --locked -p obsr-compat-qa --test e2e_arch --test e2e_mock`
for the offline gates. For live acceptance, dispatch
`gh workflow run e2e-kind.yml --ref main` after merge. Record the run URL,
commit and both matrix artifacts (`e2e-kind-arch-*`, `e2e-kind-rpm-*`).
Review input and image digests, key fingerprint, job histories, installed
versions, positive and negative client logs, and the differential report.
Neither merging the tests nor passing offline checks qualifies as a live
result. A failed run blocks acceptance; Debian and Arch both need successful
client evidence before starting Alpine.

## Debian 12: builds, dependency changes and APT trust

Use the Arch setup and oracle commands above on a fresh runner, replacing
`--scenario arch` with `--scenario debian`. Use a separate report directory
for each run. Install `dpkg-dev`, GnuPG, `xz-utils` and GNU `cpio` on the
host. HTTPS and `--ca` are mandatory. `--pending` is not supported.
The workflow jobs run independently; a failed job does not cancel
the others.

`fixtures/debian/recipes/prepare.sh OUTPUT_ROOT` creates deterministic
native `.dsc` source groups and a `debian.control` with `source.obscpio`.
The administrator imports 142 packages locked to the 2026-06-01 Bookworm
snapshot into the disabled
base repository. The maintainer creates a project signing key and builds
`obsr-support` under `Type: dsc`. The child then uses `Type: deb` (the
OBSR-220 1A alias); `_config` must retain the alias while `_buildconfig`
must select `dsc`, `deb`, `debian`. Keep the configuration fixed thereafter.

Compare the job histories, build inputs and output hashes with these
expectations:

1. Install the first build and run `obsr-app`: `compiled=1 runtime=1`.
2. Update only `obsr-support`. The new `all` package must be available
   to the build environment but must not trigger a new app job.
3. Update only `obsr-lib`. Require a new app job for the same app source,
   changed app bytes and `compiled=2 runtime=2`.
4. Disable source access. The ordinary reader `bob` must not receive
   source or debug files. Old public source URLs must stop working and
   the binary installation must still work.

Each client starts in a fresh pinned amd64 Bookworm container. The trust
anchor comes from authenticated `_keyinfo` and `_pubkey`, never from the
download directory. Inspect both the direct `InRelease` and detached
`Release.gpg` logs for `apt-get update`, installation, source extraction
and the expected rejections. Only the detached test hides `InRelease`
with a 404. A bad signature is not a reason to fall back.

For offline checks run `cargo test --locked -p obsr-compat-qa --bin
obsr-compat-qa e2e` and `cargo test --locked -p obsr-compat-qa --test
e2e_debian --test e2e_arch --test e2e_mock`. For acceptance, dispatch
`gh workflow run e2e-kind.yml --ref main` after merge. Record the run URL
and commit, and retain `e2e-kind-debian-*` with its image and input hashes,
project fingerprint, per-step client logs, job evidence and OBS/osc
differences. Retain the RPM and Arch results too. Report any failure;
neither offline tests nor a merged PR release the Alpine gate.

## Alpine 3.22: APK v2 build, upgrade and trust

Start a disposable x86_64 Kind instance using the Arch setup above, start the
reference with `OBSR_COMPAT_ALPINE=1 crates/obsr-compat-qa/oracle/up.sh`,
and run `e2e run --scenario alpine` with a separate report directory. Install
GnuPG, `ssh-keygen`, OpenSSL, Python 3, GNU `cpio` and `bsdtar`
(`libarchive-tools` on Ubuntu) on the host. Pass `--ca`
and use HTTPS for all OBSR endpoints. This scenario does not accept `--pending`.

The Alpine client and trust roots are pinned in `images.toml`. The administrator
imports only the 61 signed, SHA-256-pinned Alpine 3.22 x86_64 build-root packages
from `fixtures/alpine/packages.lock`. Cache hits still undergo native signature
verification. The ordinary maintainer creates the project key, commits the
library and its consumer, then updates only the library. Check the unchanged
consumer `srcmd5`, the new successful job and its dependency versions, the
main/split APKs and their signed SHA-256 values. Missing `Repotype: apk` must
not generate either an APK index or rpm-md.

The isolated client trusts only the RSA public key derived from authenticated
`_keyinfo` and `_pubkey`; a PEM served by the download host is checked, not
imported as a trust anchor. The client runs `apk update`, `apk verify`, `apk add`
and `apk upgrade`, checks installed payloads and executable output, and tests
clean v2 installation and withdrawal. Negative checks use local copies so
representation, signature and digest failures cannot be mistaken for network
failures. The OBS reference uses v2 RSA/SHA-1 where OBSR uses RSA256 (OBSR-220
decision 4A); this is an intentional signing difference, not an exception to
the native trust checks.

Offline checks from the repository root:

```bash
cargo test --locked -p obsr-compat-qa --bin obsr-compat-qa e2e
cargo test --locked -p obsr-compat-qa --test e2e_alpine --test e2e_arch --test e2e_debian --test e2e_mock
bash -n crates/obsr-compat-qa/e2e/container/verify-apk.sh
python3 -B crates/obsr-compat-qa/e2e/container/test_verify_apk.py
python3 -B -m unittest discover -s crates/obsr-compat-qa/e2e/fixtures/alpine/oracle
```

Set `OBSR_QA_ALPINE_IMAGE` to the `alpine` image from `images.toml` when running
the Python test to also apply the native client assertions to fixture packages
over loopback TLS. This requires Docker and a host C compiler.

For live acceptance, dispatch `gh workflow run e2e-kind.yml --ref main` after
merge. Retain the run URL and commit, all four matrix reports, image/input
hashes, fingerprint, commands, versions, job histories, client output and
OBS/osc differences. A merged test or green offline run does not qualify as
Alpine acceptance. A failure in any of Alpine, Debian, Arch or RPM (including
zypper and dnf) blocks release.

## Project certificate acceptance

Run on disposable installations, not on a shared Worker pool. Use one
installation with a Worker configured for `obs-build` and one with a
verified native QEMU/KVM RPM bundle. For the latter, require KVM isolation
on the project and record the assigned Worker's `KVM` execution class and
`native-kvm-rpm-v1` capability; a configured executor without an actual
assignment is not evidence. Use an isolated observer on the test Worker
gateway that records the method, job/attempt, status, and original
decompressed protobuf response body. Do not use a JSON protobuf projection
or record authorization metadata. Installations, Worker/RPC observation and
source submission are operator prerequisites, not simulated by the script.

```sh
qa=crates/obsr-compat-qa/e2e/scripts
python3 -m unittest discover -s "$qa" -p 'test_project_cert.py'
python3 "$qa/project-cert.py" --executor obs-build --render "$PRIVATE/obs-build"
python3 "$qa/project-cert.py" --executor native-kvm --render "$PRIVATE/native-kvm"
```

In each new directory, publish the generated `obsr-e2e-project-cert.spec` per
case as the `obsr-e2e-project-cert` package; publish the exact tracked
`_projectcert.crt` only for `collision`. Use unique disposable source and
target projects, and set the source project key to a distinct key so
target-vs-source resolution is observable. Pin a known RPM build root and
record the source list before and after each attempt. Use an isolated
configuration for each of the following transitions; do not time tests
against a shared signer, queue, or Worker.

| Case | Setup and required observation |
| --- | --- |
| `new` | Create a target project key with `createkey`; one `OK` with the target's key. |
| `existing` | Provision the active key before certificate support, then use a certificate-aware dispatcher with the signer stopped so the live RPC returns `NOT_FOUND` and no response. Start the upgraded signer and wait for `OK` with a bounded deadline. Compare against the pre-upgrade key. |
| `inherited` | Give the target's nearest keyed ancestor a distinct key from any more distant ancestor and the global key. Do not create a child key; the duplicated CRLF directive causes exactly one lookup. |
| `global` | Leave the target and ancestors without project keys; compare against the independently provisioned global key. |
| `none` | No directive: no lookup, no injected file, successful RPM. |
| `missing` | Selected project key has no certificate, but a fallback does; the call returns `NOT_FOUND` and RPM never runs. |
| `collision` | The source already contains `_projectcert.crt`; the build rejects it before any lookup or RPM execution. |
| `old` / `old-none` | Select a dispatcher revision before the RPC was introduced; `UNIMPLEMENTED` rejects the directed recipe, but the other builds with zero lookups. |
| `fenced` | In a controlled job, check the observed `FAILED_PRECONDITION` for a lease reclaimed or replaced while the original attempt was pending; no response or successful RPM may be attributed to the original attempt. |

Keep `$PRIVATE` access-restricted. In each case directory capture:

- `run.json`: `revision` (40-digit Worker code revision), `executor`,
  `dispatcher_revision` (required for the old cases), and objects `job`,
  `worker` and `result`, each independently identified by numeric `job_id`
  and `attempt`. Include `job.source`, `job.target`, `job.srcmd5`,
  `job.verifymd5`, `worker.image_digest` (`sha256:…`), and
  `result.verifymd5` (the verified input snapshot), `result.code`, and
  boolean `result.committed`. For `fenced`, collect the original attempt's
  Worker result, not a dispatcher commit or subsequent retry.
  For KVM, include `worker.execution_class` and `worker.capabilities`.
  Supply a `certificate_rpc` array with one `{job_id, attempt, status}`
  record per request (empty if the observer saw none). Capture the original
  attempt even when superseded; do not replace its results with a retry's.
- `source-before.xml` and `source-after.xml`: source directory readback
  with the original source inventory and `srcmd5`; for `collision` also
  read back exact tracked bytes as `collision-before.crt` and
  `collision-after.crt`. `build.log` is the attempt-specific log. Include
  the resulting `*.noarch.rpm` for a successful build.
- `response.pb`: exact single original response message, without gRPC
  framing; use a zero-byte file for error status without a message and omit
  the file entirely if no call occurred. Keep the payload off reports.
- For `OK` cases: `keyinfo.xml` from the target's `_keyinfo`. Set
  `key_owner` in `run.json` to the independently expected project, or
  `null` for global. `expected.asc` is that owner's independently obtained
  armored public OpenPGP key, not a key exported from the certificate or
  copied from target `_keyinfo`. When the owner is a project, save its
  `_pubkey` as `pubkey.asc` as well. For `existing`, save
  `before-upgrade.asc` and include the pre-upgrade receipt as
  `before_upgrade: {rpc_status, response_bytes, build_revision}`.

Run the verifier on the two complete sets and retain only its JSONL output,
the commands, and references to restricted evidence. It exits nonzero on
missing or incompatible evidence; a rendered spec is not a run.

```sh
python3 "$qa/project-cert.py" --executor obs-build --evidence "$PRIVATE/obs-build"
python3 "$qa/project-cert.py" --executor native-kvm --evidence "$PRIVATE/native-kvm"
```

After verifying staging image revisions and Worker availability, query the
package's configured repository and architecture and record the last job
before requesting a new one. With a separately authorized staging `oscrc`,
use `osc -A "$API" rebuildpac openSUSE:Leap:16.0 kernel "$REPO" "$ARCH"` and
`osc -A "$API" buildlog openSUSE:Leap:16.0 kernel "$REPO" "$ARCH"`. Record the
new job/attempt and source revision, worker KVM evidence, the log line where
the recipe consumed the certificate, and the first subsequent build stage.
Report terminal status separately: any later failure needs its own root
cause evidence. Delete disposable projects after collecting evidence and
remove the private captures according to the runner's retention policy.

## Interpret the RPM run

The runner sets the disposable instance's `download_url` through `/configuration`,
uploads the locked Leap build root, commits the hello sources twice,
waits for a build of the current `srcmd5`, checks the RPM and repository
signatures, then installs and runs version 2.0 in Leap and Fedora containers.
Authenticated HTTP reads back source metadata, revisions, build results and
logs; the Rust CLI also reads results and logs. The Rust CLI reads a
[frozen osc v2 working copy](../tests/fixtures/osc-wc/README.md), and QA
checks the structure and contents of the checkout written by the Rust CLI.
The smoke replay compares `/about` against the committed upstream baseline;
the ordinary RPM run does not require the Compose oracle.

`--build-timeout-secs` sets the `build.wait` limit (default 1800, minimum 1).
Timeouts include the last package status and details, if available. A continuous
`unresolvable` or `broken` status fails early after five minutes or half the
limit, whichever is shorter. A status change restarts that grace period.
Verification containers map the domain from `--download-url` to `127.0.0.1`
with `--add-host`; IP literals need no mapping.

All steps in the default run are required.
For local investigation, `--pending` accepts a TOML map of step IDs to tracking
issues. A marked failure is `xfail`;
only dependent checks are `skipped`. A marked success is `xpass` and emits a
warning. Remove its entry when the corresponding API or service is available.
Exit codes are
0 for no unexpected failures, 1 for a failed check and 2 for configuration or
harness errors. An `xfail` is not evidence of a working build or installation.

Only RPMs verified against the lock and signing keys are cached. Invalid entries
are discarded and fetched again. The default download source is the
[openSUSE Leap 16.0 OSS CDN](https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/).
To use a local mirror, set
`OBSR_E2E_BASE_REPOSITORY` to its Leap OSS root URL ending in `/`.
On HTTP 404, the error reports the final URL. Check whether the locked RPM is
still available on the CDN. Only if it has been removed there, run
`bash crates/obsr-compat-qa/e2e/scripts/refresh-base-lock.sh` and review the
resulting package and checksum changes before committing. Use
`cargo test --locked -p obsr-compat-qa --test e2e_mock` for the offline CLI
scenarios; they do not start kind or install packages.

## Offline builder evidence

### Committed legacy worker baseline

Use a disposable instance with one rev 2 legacy Podman worker (one slot,
pool `qa-legacy-baseline`). Pin the OBSR source revision, architecture
image manifest digest (not the image tag, OCI index, or configuration
ID), patched tools, and both `build` and `build-mkbaselibs` at
`20261221-bp161.1.1`. Record the running image and tool receipts. Enable
`evidence.root` and `evidence.max_bytes` only for this test instance
([repostore configuration](../../obsr-config/README.md#repository-upload-evidence)).
Mount the evidence archive read-only in QA.

Import the locked binary snapshots into build-disabled base projects,
commit the sample sources to linked test projects, and verify the resolved
inputs. Set `OBSR_QA_OSCRC` to the disposable instance's Rust osc configuration
and `OBSR_QA_EXPORT_OSC` to the absolute path of a built or released OBSR Rust
`osc`. From the repository root, a checkout build can be selected with:

```sh
cargo build --locked -p obsr-osc
export OBSR_QA_EXPORT_OSC="$PWD/target/debug/osc"
```

Use
`scripts/builder-worker-export.sh dispatch FORMAT PROJECT REPOSITORY`
for Leap `patch` (`rpm`), Debian `patch` (`deb`), Arch `which` (`arch`),
and Alpine `patch` (`apk`), one at a time. The project name must start
with `obsr-e2e:legacy:`. Start with a clean root and begin measurement
before dispatch. A direct `builder-replay.sh` run is not a worker submission.

For each committed attempt, prepare the v1 input snapshot, `provenance.json`,
`observation.json`, and raw run evidence described below. Include
`resource-ledger.json` with `job_id`, `attempt`, and the `resources` object
matching `observation.json`. Preserve raw monotonic phase readings,
cgroup peak memory, root disk, staging and host usage, and actual jobs.
Do not estimate these from XML, substitute limits, or fill gaps with zeros.
Measure the attempt's apparent staging bytes while the sealed results
still exist in repostore, before import cleanup. The confirmed sum of file
sizes is a lower bound, not a measurement; `worker-export` rejects lower
readings. Recollect the attempt if the sampler misses the sealed files.

Set `PGSERVICE` to a read-only database connection for the disposable
instance and `OBSR_QA_BINARY` to the built `obsr-compat-qa`. Use the
unmodified primary package filename for `PACKAGE`, and an installation
image's local image ID for `IMAGE_ID`:

```sh
bash crates/obsr-compat-qa/scripts/builder-worker-export.sh \
  export FORMAT JOB ATTEMPT ARCHIVE RUN OUT IMAGE_ID PACKAGE VERSION PACKAGE_ARCH
```

The wrapper reads the committed manifest and worker telemetry, verifies the
package digest, and installs it without networking. Use `install.log` as
the installation evidence path. `worker-export` verifies the original files
against the confirmed manifest, saves them under `submitted/`, records the
redacted receipt as `worker-commit.json`, and derives `buildenv.xml` from
the original `_buildenv`. Export immediately after each attempt commits:
archive retention may evict earlier attempts. Do not mix attempts or use
the signed publication tree as the source of the original files.

### Seal and compare

Builder evidence is independent of the HTTP harness and cannot grant promotion
by itself. Run `builder-replay.sh` only inside an approved disposable worker
sandbox, using a pinned worker image and a verified snapshot. The script
checks that the exact inventory matches the SHA-256 receipt and records raw
build output and tool versions. `builder-install.sh` tests the baseline binary
in a separate, offline distro image addressed by its local image ID. Neither
script provisions or certifies the build sandbox.

Export one completed run each under `rpm/`, `deb/`, `arch/`, and `apk/`. Keep
the exact snapshots under each run's `inputs/` and preserve `input.sha256`,
`worker-toolchain.txt`, and `worker-tools.sha256`. The controller's
`worker-image.json` records `digest`, `arch`, `build`, `build_mkbaselibs` and
`patch_sha256`. Apart from that receipt, preserve the original package files,
`buildenv.xml`, raw statistics, installation and controller evidence. Do not
replace missing measurements with zero.

Each export has `provenance.json` (schema version, engine and version,
baseline, pool, format, arch, profile, configuration, machine, cache,
scenario, independent run and root IDs, and input identifiers) and
`observation.json` (packages keyed by artifact path, install/security/
submission outcomes, result, log stages, buildenv, statistics, and resources).
Successful runs include `buildenv.xml` and statistics; unchanged runs
include statistics only. Failed, cancelled, and retry runs omit both;
all outcomes require independent resource measurements. Record the old
protocol result separately from the tool exit or signal. Record the build
reason as `input.reason` on both sides when replaying `rebuild counter sync`.
For those runs, legacy code 2 is success and the same-result marker does not
override success. APK also ignores the marker; ordinary non-APK runs with
legacy code 0 and the marker are unchanged.

`input.receipt` names the hashed SHA-256 inventory (`input.sha256` for captured
baselines). `input.receipt_sha256` is its digest, and `input.worker_image`
is the observed digest for that architecture. Both sides must have the same
input paths and file digests after normalizing relative paths and row order.
The inspector records metadata and content observations using native distro
tools inside isolation, not by installing packages on the inspector's host.

```sh
cargo run --locked -p obsr-compat-qa -- builder capture \
  --runs target/compat/legacy-exports --out target/compat/legacy
cargo run --locked -p obsr-compat-qa -- builder compare \
  --bundle target/compat/legacy --report-dir target/compat/legacy-report
```

`capture` only publishes the bundle after all four exports validate.
`compare` reads `bundle.json` v1 with explicit `legacy` and `candidate` paths
to hashed run manifests. It writes `builder-report.json` v1, separating
semantic success from promotion eligibility. Comparing a legacy bundle to
itself can establish offline consistency, not native compatibility. An
exception must name an exact permitted metadata field and the old and new
values, with a reason and expiry date in UTC. Missing, altered, or repeated
evidence is not another valid sample.

### RFC-0006: four-format builder rollout

M0's v1 comparator is the evidence gate, not a load generator. Run the live
checks against a **disposable** control plane with dedicated build capacity
and a pinned legacy executor. Keep source snapshots, sample logs, credentials,
resource ledgers, worker state and the original submission archives private.
Copy only the allowlisted summaries to a shared report directory.

#### Prepare paired evidence

Collect Leap `patch` (RPM), Debian `patch` (DEB), Arch `which` and Alpine
`patch` (APK) on the applicable backend and architecture. Do not pool results
across configurations, grants, machine/cache buckets, versions or backend
profiles. For each proposed combination, collect at least 30 independent
pairs covering the baseline, multiple subpackages, package failure, dynamic
dependencies, resource limits and interruption. Include two fresh cold roots
and verified offline installs of the locked baseline on both sides. Use the
same sources, config, dependency closure, tool inputs, clock, grant and jobs.
Measure setup/main/post/total time, peak memory, root/staging/host bytes and
actual parallelism; thresholds and telemetry estimates are not measurements.
Keep the unmodified logs and package files, including evidence of failed and
interrupted attempts. For server runs, reconcile the sole authorized publisher
against the actual repostore receipt rather than a harness endpoint.

Use `builder seal-run --run RAW --out SEALED` for a prepared single run.
Unlike `builder capture`, this does not require four directories or pair a
legacy run with itself. For a committed legacy attempt prepare it with
`builder worker-export` first. For a candidate worker shadow, copy the
completed, renamed `sample` out of the worker capture directory before the
next assignment. Pair it with the independently observed raw run:

```sh
"$qa" builder shadow-export --sample "$sample" --run "$candidate_raw" --out "$candidate_sealed"
```

The shadow exporter preserves the worker event and binds it to the independent
`resource-ledger.json`: `job_id`, `attempt`, `group`, `generation`,
`spec_sha256` and `composition_sha256` identify the same sample, and
`resources` contains the measured v1 values. Use the sample's `.run.run_id`
in provenance and an independently recorded fresh `root_id`; the profile
is `kvm:<composition_sha256>`. On success, install the exact captured main
RPM in a fresh offline root. Begin the file named by `install.evidence` with
`image=<image ID> network=none filename=<RPM basename>`, then the `sha256sum`
line for that artifact, and retain the actual check output. The exporter
does not turn worker `_statistics` into resource usage or an attempted
write into a successful publication. Place the sealed legacy and native
directories below the bundle; list their `run.json` paths in `bundle.json`
under `pairs` as described above.

#### Qualification and publication

On the worker, follow the [RPM/KVM collector and rollout contract][worker-rollout].
Use the exact group ID, comparison key JSON object and current generation from
`obsr-worker rollout status`. The comparison key is `.groups[$group]`, not the
group's state entry. Let the independent collector publish into the protected
evidence directory:

```sh
"$qa" builder attest --bundle "$bundle" --group "$group" --group-key "$key_json" \
  --generation "$generation" --ttl "$ttl_seconds" --out "$evidence_dir"
```

The command re-evaluates the bundle, then publishes the report before its
digest-bound attestation. A new generation needs new sealed worker samples.
TTL starts at the newest verified worker sample, not at command invocation.
The worker checks the live grant, evidence age and report reuse itself.
Roll back between leases; never retry the same lease using a different
executor. Stop the pool for an isolation or executor fault and verify cleanup
before resuming. Neither promotion nor rollback changes RFC-0004 S9.

#### Run the live drills

Run `bash crates/obsr-compat-qa/e2e/builder-rollout.sh kind up`, `kind run`
and `kind down` sequentially on a disposable KVM lab host. Use a fresh
private `OBSR_QA_ROLLOUT_WORK` and the trusted lab input directory in
`OBSR_QA_ROLLOUT_INPUT`. The wrapper starts and checks the real control plane
and host worker. The collector supplies the locked fixture, boot payload
and independent samples; it does not decide which executor ran or whether
the production attempt committed. Set `OBSR_QA_ROLLOUT_REPORT` to a distinct
private directory if the default report directory is not appropriate.
Use `kind run --collect-only` to leave the compare worker running for a
separate `drill` invocation. Without it, `kind run` collects, drills and
stops the worker. Do not reuse evidence across deployments or generations.

The lab host needs Docker, Kind, KVM and delegated cgroup v2, sudo/systemd,
scratch capacity for two isolated VM builds and loopback-only
`api/id/worker/storage.obsr.localhost` endpoints. Provision the pinned
native boot composition and legacy build tools. Set `OBSR_QA_ROLLOUT_OSC`
to the absolute path of a built or released OBSR Rust `osc` before `kind run`
or `drill`, for example:

```sh
cargo build --locked -p obsr-osc
export OBSR_QA_ROLLOUT_OSC="$PWD/target/debug/osc"
```

The default host QA and worker binaries are
`target/debug/obsr-compat-qa` and `target/debug/obsr-worker`. The runner uses
`OBSR_QA_ROLLOUT_BUILD_TIMEOUT` (default 900 seconds per build) and
`OBSR_QA_ROLLOUT_TTL` (default 3600 seconds).

Provide an executable `collector` in the lab input directory:

| Hook | Contract |
|---|---|
| `setup` | Prepare locked Leap inputs and an idle test pool with fixed grants. Write `worker-template.json`, `oscrc` and `plan.json` into `OBSR_QA_ROLLOUT_PRIVATE`. The worker template has one RPM/x86_64 `qa-builder-rollout` group, pinned boot and legacy runners. The plan has `cases` (each `project`, `repository`, `package`, `scenario`), `drill` (one baseline `patch` subject) and optional comparator `exceptions`. All projects use `obsr-e2e:rollout:*`. |
| `begin CASE` | Arm the sampler and apply the case conditions before the runner dispatches a real rebuild. The runner sets `OBSR_QA_ROLLOUT_CASE` and exports the selected control-plane endpoints and worker identity. |
| `finish CASE JOB ATTEMPT` | Write `legacy-input/` and `shadow-input/` for each numbered case using the runner's private `archive/`, `confirmed.json` (for committed results) and moved `sample/`. Name a negative legacy run with its `job.attempt.` prefix; it has no commit receipt to export. The nonnumbered drill cases do not require replay exports. |
| `stop` | Stop samplers and release the collector's lab resources. |

The `RPM/KVM builder rollout` workflow is scheduled and manually dispatchable.
Set the repository variable `OBSR_BUILDER_ROLLOUT_LAB` to `1` and configure
the dedicated self-hosted runner labeled `obsr-builder-rollout` with
`OBSR_BUILDER_ROLLOUT_INPUT`. Without the lab it records **NOT RUN**. The
workflow uploads only `status.json` and `rollout.json`, not the inputs,
credentials, attestation or evidence directory.

In the local matrix, use a dedicated account and cache. Use two clean
test checkouts on the same disposable API and repo: a qualified target
and a different package as the negative control. Use a pinned `/usr/bin/build`
and a locally imported, digest-pinned install image. Configure unattended
legacy build privileges only on the disposable host. Both Podman test targets
must permit container isolation. Never run the drill against production
checkouts.

For a local run, record `input.api`, `input.project`, `input.repository`,
`input.package` and the lowercase SHA-256 of the tested osc executable as
`input.osc_sha256` on both sides. Record the pinned `/usr/bin/build` digest
as `input.obs_build_sha256` and set `configuration` to the digest of the raw
`osc buildconfig REPOSITORY` response. The native profile is the actual
`podman:<digest>` or `kvm:<digest>` reported by the backend. Use the locked
baseline source digest and exact target scope, including the package and the
canonical API URL (`https://example.test/` for a bare host):

```sh
"$qa" builder local-qualify --bundle "$bundle" --group-key "$key_json" \
  --scope "$scope_json" --ttl "$ttl_seconds" --out "$private/local-v2.json"
```

`scope_json` supplies `api`, `project`, `repository`, and `package`.
`OBSR_OSC_LOCAL_NATIVE_COMPARISONS` points to the resulting owner-writable
file. `osc` rechecks executable identity, target scope, expiry, backend
profile and performance before it permits a native build. Do not fabricate
an activation record to collect bootstrap measurements: capture them from
independent replays of the pinned engines, then use OBSR's Rust `osc build` to
exercise consumption, auto-selection and revocation. After revocation, repair
the backend and collect new replays before issuing another record; extending
the expiry on the old bundle is not new evidence.

```sh
bash crates/obsr-compat-qa/e2e/builder-rollout.sh local rpm podman
```

For `local FORMAT BACKEND`, select `rpm`, `deb`, `arch` or `apk` and
`podman` or `kvm`. Set `OBSR_ROLLOUT_OSC` and `OBSR_ROLLOUT_QA` to the
tested binaries. Set the following `OBSR_ROLLOUT_LOCAL_*` variables:

| Suffix | Value |
|---|---|
| `API`, `OSCRC` | Disposable OBS API and osc configuration file |
| `CHECKOUT`, `UNKNOWN_CHECKOUT` | Target and out-of-scope package checkouts |
| `REPOSITORY`, `ARCH` | Exact repository and architecture |
| `BUNDLE`, `GROUP_KEY` | Independent v1 bundle and its exact group key JSON |
| `BINARY`, `INSTALL_IMAGE` | Main package basename and preloaded offline installation image |
| `LEGACY_SHA256` | Lowercase digest of `/usr/bin/build` |
| `OUT` | Fresh private output directory |

`OBSR_ROLLOUT_LOCAL_TIMEOUT` controls the timeout per live command (default
1800 seconds). Set `OBSR_ROLLOUT_LOCAL_TTL` long enough for the drill (default
28800 seconds; greater than ten times the per-command timeout plus grace).
Provision the requested `osc` backend and filesystem before invoking the
drill. Use a fresh deployment/work directory for each architecture and
backend. Missing prerequisites, unsupported combinations and absent
measurements are **NOT RUN**; neither a scheduled workflow nor an offline
test is evidence that hardware ran successfully.

#### Publish a matrix without enabling missing combinations

Copy `crates/obsr-compat-qa/builder-matrix.toml` to private storage. On a
supported row, replace `unavailable` with the measured `pool` and full
`profile`; split its `formats` if their pools or profiles differ. Use
`--bundle` once per sealed bundle:

```sh
"$qa" builder matrix --matrix "$matrix" --bundle "$bundle" --out "$report/matrix.json"
```

`qualified` means that the offline evidence matched the declared combination
and passed its gate; it does not prove the live drill ran or enable the backend.
`rejected` fails the command; `not_covered` reports **NOT RUN**, not a pass.
Current worker rollout accepts RPM/KVM only. Leave other server formats
closed and both Pod paths unavailable pending their independent shadow trust
boundary (OBSR-515). Each architecture is judged independently; Yocto remains
on its separate executor path.

[worker-rollout]: ../../../deploy/worker/README.md#rpmkvm-executor-rollout

## Four-format native project boot (RFC-0010)

### Offline contract

On Linux x86_64, with `python3`, `rpm`, `rpmbuild`, `rpm2cpio`, `zstd` and
`dpkg-deb`:

```sh
runner=crates/obsr-compat-qa/e2e/native-kvm.sh
umask 077
WORK=$(mktemp -d)
bash "$runner" project-boot contract "$WORK"
cargo test --locked -p obsr-compat-qa --test e2e_native_kvm
bash "$runner" protocol
```

The contract command generates and independently inventories small native
packages, runs Rust osc against a loopback repository, and runs the existing
worker/local boot selection parity test with frozen worker specs. Neither
the contract nor protocol command boots a guest. Never publish the synthetic
fixture packages or substitute them for the staging recipes.
The RPM contract replaces the cached and served package with another valid
RPM of the same NEVRA while retaining the first package's buildinfo
`hdrmd5`. The unsigned fixtures do not create an offline RPM trust lock.

### Authorized staging: RPM, Debian, Arch and Alpine

Use isolated `obsr-qa-kvm-*` projects, a native x86_64 worker/pool, and a
matching Rust osc build from a deployment that includes RFC-0010. Use the
normal [scoped CLI login](../../../deploy/staging/README.md#verify-cli-sign-in-after-a-clean-deployment)
and authorized worker/dispatcher observers; the harness
does not grant credentials, deploy workers or write staging state. Do not
reuse shared seed projects, accept TCG, or switch a consumer to containers
after an unsuccessful launch. Only Debian **binary packages** say `amd64`;
the OBSR target and API path always say `x86_64`.

1. In separate bootstrap and consumer projects per format, follow the
   [native recipe guide](../../../deploy/worker/kernel-obs-build/README.md)
   to import sources and use a container/chroot for bootstrap only. Record
   the repository baseline, expanded build config and the actual kernel
   dependency, then capture the succeeded bootstrap and its repository
   publication. Hash the exact published `kernel-obs-build` object and both
   root members; record kernel release from this recipe's selected image,
   not from the bootstrap host. Save the signed or otherwise authorized
   repository metadata separately from the public buildinfo.
2. Point the consumer's effective `VMinstall: kernel-obs-build` at the
   published binary. Build a real package in each distribution, for example
   the existing format-specific app fixtures, with VM isolation and native
   worker routing. In the package's build step emit one probe line from
   inside the guest. Set `package` to the OBSR source package name:

   ```sh
   run=$(tr ' ' '\n' </proc/cmdline | sed -n 's/^obsr\.run=//p')
   test -n "$run"
   printf 'qa-native-kvm: package=%s release=%s run=%s\n' "$package" "$(uname -r)" "$run"
   ```

   Retain a package artifact.
   Record source/config revisions and the exact dispatcher job, attempt and
   lease. Capture worker selection, actual QEMU launch (`q35`, KVM, vsock,
   project kernel and initrd; no alternative launch), guest handshake,
   guest release, settlement, build log and published artifact SHA-256.
3. Check out the same Debian source revision with the same repository inputs.
   Run this from the fresh working copy using an empty, private `root` and
   keep the output including the project trust prompt; accept only the
   authorized test repository:

   ```sh
   "$OBSR_QA_KVM_OSC" build --backend kvm --clean --root "$root" "$repo" x86_64
   ```

   Capture the selected object, component and composition digests and the
   guest release. Keep the merged osc output and capture the command line
   of the **build** VM (`obsr.local=build`), not the install VM. Compare with
   the worker attempt from step 2 before introducing repository changes.
4. Publish one update to the Debian upstream kernel in the isolated input
   repository. Capture the old and new expanded `linux-image-amd64`
   dependency (the concrete `linux-image-*` binary and its digest), the
   source publication, the **automatic** rebuild of unchanged
   `kernel-obs-build` source, publication of the new boot object, and the
   subsequent consumer job and guest `uname -r`. Use a dedicated upstream
   kernel source project and keep the source upload receipt for that
   upstream package, not for `kernel-obs-build`. Do not run `osc rebuild`
   for the dependency-triggered transition. A frozen earlier job must
   remain bound to the old object. For the negative case, isolate another
   consumer, publish a deliberately incomplete boot package with no
   `/.build.initrd.kvm`, and collect the `ProjectBoot` input failure,
   diagnostic log and evidence of no QEMU launch or successful result for
   that attempt. Keep the captured `.deb` itself; replay uses `dpkg-deb`
   to stream and inspect the package's data archive, not a saved listing.

Capture public records directly after each settled attempt, before the
target changes. The command copies effective config, buildinfo, result,
job history, binary listing, available build log and successful binary
artifacts into a fresh label directory. It refuses to reuse a label or to
keep a snapshot when result or history changes during capture:

```sh
export OBSR_QA_KVM_ISOLATED=1
export OBSR_QA_KVM_API="$authorized_staging_https"
export OBSR_QA_KVM_OSC="$verified_osc"
# From the repository root with a fresh, private WORK.
bash "$runner" project-boot capture "$WORK" debian-before "$debian_consumer"
bash "$runner" project-boot capture "$WORK" debian-published "$debian_bootstrap"
# Save the other attempts and complete manifest.json before verifying.
bash "$runner" project-boot verify "$WORK"
```

Use a single private evidence directory per run. The version 2
[manifest schema](../tests/native_kvm/project_boot.rs) requires an ordered
observation trace for each successful worker attempt and the local build,
with the same target and run throughout. Start the authorized observer
before launch. Observe authenticated returns from all three vsock lanes
(`control`, `log`, `artifact`), the accepted build phase, the guest probe
on the log lane, artifact verification, and the durable worker settlement
or successful local exit. On a staging worker with authorized process
observation, use successful `host_lane` returns in
[`kvm/vsock.rs`](../../obsr-builder/src/kvm/vsock.rs) for the three lane
events, and the decoded phase/log events and artifact `VerifiedAck` in
[`driver.rs`](../../obsr-builder/src/driver.rs) for build evidence.
Record the digest of the artifact from the
verified transfer, then compare it with the captured published or local
artifact. Capture the worker result, log and inventory immediately while
they still refer to that attempt. Do not infer handshake or settlement from
QEMU argv or copy evidence across runs. See the schema for exact fields and
hash references. Replay checks consistency of these captures, not remote
attestation. Keep credentials, auth headers, lane secrets, private worker
configuration and environment dumps out of evidence.
No offline success counts as staging success. Report each format and the
Debian local, upgrade and failure cases as **passed**, **failed**, or
**not run**, with the deployment revision and a redacted evidence reference
or the specific environment/permission gap. Clean up only the disposable
projects and pools you provisioned, after retaining the evidence.

## Native RPM KVM: project boot acceptance (OBSR-704)

Three classes of evidence are required. None substitutes for another:

1. **Offline regression:** public buildinfo and rpmlist, dual-architecture release inventory and ELF/embedded agent checks, and v3 evidence replay. Replay does not prove a VM booted.
2. **Protocol replay:** real dispatcher and disposable PostgreSQL/Valkey; revision 2 legacy compatibility and revision 3 native negotiation, reconnect/lease rotation, settlement, cancellation, stale leases and badhost controls. The protocol client is not a KVM guest.
3. **Native enablement:** after merge and before enablement, use separate authorized native x86_64 and aarch64 hosts and private evidence directories. On each, install that architecture's verified release binaries and build real RPMs through the worker and explicit local osc KVM. A run on one architecture never qualifies the other.

```sh
cargo test --locked -p obsr-compat-qa --test e2e_native_kvm
bash crates/obsr-compat-qa/e2e/fixtures/native-kvm/host-fault-replay.sh
bash crates/obsr-compat-qa/e2e/native-kvm.sh protocol
```

Protocol replay uses Docker (PostgreSQL 17 and Valkey 8.1) or both `OBSR_TEST_DATABASE_URL` (disposable database, role with CREATEDB) and `OBSR_TEST_REDIS_URL` (disposable Redis/Valkey). The report contains exact commands and hit counts, not connection details.

### Verify the release and start clean

Obtain the four archives `{obsr-worker,obsr-osc}-VERSION-{x86_64,aarch64}.tar.gz` and `SHA256SUMS` from the same approved release. Get the tag and commit from an independent release record and [download the attestation](../../../deploy/release/README.md#download-packages-and-provenance) separately. Provision the trusted root through a trusted channel. The following checks five offline attestation subjects, all archive and payload digests, and the self-contained binaries for both ISAs:

```sh
runner=crates/obsr-compat-qa/e2e/native-kvm.sh
umask 077
WORK=$(mktemp -d)
export OBSR_QA_KVM_TRUSTED_ROOT="$trusted_root"
export OBSR_QA_KVM_RELEASE_BUNDLE="$bundle"  # outside the package directory
bash "$runner" release "$WORK" "$release_dir" "$tag" "$commit"
```

Install the verified target ISA's `bin/obsr-worker` and `bin/osc` per the [release guide](../../../deploy/release/README.md), using the same file bytes in every live capture. Do not install `obs-build`, dedicated kernel/initrd files, a runner cpio, local signing material or old environment overrides. Retain the normal host QEMU, KVM, vhost-vsock and cgroup v2 prerequisites. Use the following build block, maintaining the existing worker identity and pool routing:

```yaml
build:
  root_dir: /var/lib/obsr-worker/roots
  vm_type: kvm
  native_kvm: {}
```

Check `obsr-worker config validate --config /etc/obsr/worker.yaml`. For migration tests, add removed keys one at a time to separate copies (policy, trusted_pool, runner, fallback pairs and signing keys); validation must fail with the migration diagnostic and must not echo values. Independently monitor the worker from process start to readiness and first assignment: capability advertisement must occur with zero QEMU launches. Exercise an otherwise identical incapable host with the native prerequisite unavailable: no native capability and no launch. Record the actual existing pool and native assignment; do not add an audit or authorization gate to accept project kernels. Isolate *the test*, not the product routing contract.

### Freeze inputs and collect job evidence

Use a disposable OBSR instance, authenticated disposable worker slots (at least two in the same pool for the A/B overlap), fresh `obsr-qa-kvm-*` projects and `qa-kvm-*` packages. Set `OBSR_QA_KVM_ISOLATED=1`, `OBSR_QA_KVM_API` to the authorized HTTPS endpoint and `OBSR_QA_KVM_OSC` to the absolute path to the verified Rust osc. The command driver can upload RPMs and rebuild or abort jobs in those projects; it does not provision the instance. Repository uploads need an authorized test instance Admin. Never include credentials in the evidence.

Prepare `expected.json` v3 before jobs run, using the project/repository, full NEVRA, and independently measured package/kernel/raw-initrd digests, pinned release identity, host/worker config, slots, resource budgets, input artifacts, recipes and expected kernel releases. See [the v3 schema](../tests/native_kvm/evidence.rs) and [installation evidence](../tests/native_kvm/install.rs). Each native run archives raw read-only captures beneath WORK, then projects them into `observed.json` v3 (`capture_kind: "native"`); v2 and offline examples cannot qualify a live run.

For every distinct boot RPM, inventory bytes served by the frozen repository, not filenames or what the worker says it selected. Save the untouched members and analysis in the private evidence directory. For a stock Leap package:

```sh
mkdir "$WORK/leap-inventory"
bash "$runner" initrd-inventory "$WORK/leap-inventory" "$leap_rpm" "$public_leap_rpm_url"
```

Use the archive paths, links, executable modes, ELF interpreter and transitive library closure to decide whether each early tool is usable. Reproduction details and independently inspected real samples of both ISAs are in [Leap initrd evidence](fixtures/native-kvm/leap-initrd-samples.md). Both reviewed samples have usable `modprobe` and lack `mkfs.ext4`; neither sample demonstrates virtio-vsock availability. If a stock project cannot boot using its own frozen inputs, identify the missing tool/driver and report the gate as failed. Do not modify the stock project to make that case pass.

Collect a per-attempt extraction record and member diff of the **overlay**, recording the exact frozen supplier and file closure. Use independent host observation of extraction plus the resulting files; merely finding a tool in the final VM does not prove it was reused. Distinguish tool extraction from injection of the agent. A complete initrd must result in no tool extraction or replacement; a partial initrd may add only the missing tool's closure. An unreadable/malformed initrd or a missing declared supplier is not a valid empty inventory.

### Server matrix

Use a fresh package and distinct capture for each case. Correlate worker selection, actual host process launches and QEMU argv/FDs and hashes, public API results, dispatcher settlement and durable ledger by job ID, attempt, lease and slot. Check hardware KVM, the target machine (`q35` on x86_64, `virt` on aarch64), direct `-kernel`/`-initrd` (no explicit BIOS/pflash or TCG), read-only input disks, three guest channels, recipe logs, published RPM hashes and cleanup. Derive `uname -r` from guest recipe output and verify it in the installed RPM, not from the host. Count every launch, including an early exit. Pre-launch rejections have zero; cases reaching VM boot have one per attempt with no alternate or fallback boot.

| Case | Required outcome |
| --- | --- |
| `project_a`, `project_b` | Same kernel RPM NEVRA, different bytes and releases. Freeze A and observe its live marker, replace the package bytes, submit B. B must select before A emits its held marker, and each installed RPM must show its own release. |
| `leap` | Unmodified Leap project, no declared agent. Embedded release agent selected; only genuinely missing frozen tools may be added. |
| `bootstrap` | Effective inherited bootstrap VMinstall selects the declared package agent, not the embedded one. |
| `all_tools` | Project initrd with complete tool closure, zero tool extraction. |
| `partial_tools` | Controlled project initrd with exactly one of the two required tools usable. Supply the other through a frozen preinstall RPM; verify only its necessary closure is extracted. Run this even when the stock Leap input has both tools. |
| `kernel_missing` | Dispatched project without a kernel candidate: Failed / ProjectBoot(Select), includes `缺少 VMinstall: kernel-obs-build`, no VM/badhost. This differs from a *declared* kernel with no provider, which is unresolvable before assignment. |
| `bad_package`, `corrupt_initrd`, `missing_tool_supplier`, `kernel_wrong_isa` | Project boot rejection, no VM and no fallback. Keep malformed or wrong-ISA inputs restricted to the disposable test instance. |
| `agent_bad`, `agent_wrong_isa`, `agent_protocol` | Rejection, never substitute embedded agent for a declared broken/incompatible package. A declared but unresolved agent is unresolvable with zero assignment/VM. |
| `missing_vsock`, `incomplete_handshake`, `early_exit` | Single launch and Failed / ProjectBoot(Handshake), no Start and no retry with a different kernel. |
| `host_fault`, `recipe_failure`, `oom`, `cancel`, reconnect | Distinguish genuine host badhost from recipe failure and trusted host cgroup OOM; cancellation fences late result, and reconnect renegotiates native revision and fences stale lease. |

After each project boot failure require exactly one failed settlement, zero published RPMs, no badhost, requeue or training, and a healthy project succeeding on the same worker and slot. Confirm cleanup of VM, CID, disks, handles and lease, including after cancellation. Check no publication from an expired lease. A log with no marker or an empty binary response alone does not establish a non-event: collect the scheduler, dispatcher and host ledger through a subsequent healthy scheduling round.

For `host_fault`, use a fresh package and start the independent attempt collector before calling `pool case WORK host_fault TARGET badhost`. After the submitted job's first lease records `Badhost` and the dispatcher requeues it, atomically publish `WORK/incoming/host-fault-attempt.json` (write a temporary file and rename). Use `{"target":"project/repository/package","result":{"id":{"job_id":42,"attempt":1,"lease_id":5},"outcome":"badhost","boot_failure":null,"sequence":3},"requeues":1}` with the recorded target, IDs and event sequence, not the example values. Derive these fields from the first lease's accepted result and recorded requeue, retaining the underlying dispatcher/database and host captures. Cut the first-attempt ledger at that requeue, before any later assignment. The driver copies the receipt into `http/` and takes a public result snapshot for context only; the package might still be scheduled or might have already succeeded under a different lease. Do not use the latest public status, log, or RPM listing to classify the first attempt.

Use the driver for public API captures. Upload approved recipe fixtures and prepare dedicated repositories before requesting jobs. For A/B, make A the `hold` recipe, with a kernel release distinct from B. Use `kernel-rpm` only for controlled A/B and negative inputs, not the untouched Leap sample (argument `-` omits the initrd). The good package should be staged again before recovery. For example:

```sh
bash "$runner" recipe qa-kvm-a hold >"$WORK/qa-kvm-a.spec"
bash "$runner" pool rotate "$WORK" "$origin" "$a" "$b" "$rpm_a" "$rpm_b"
bash "$runner" pool xml "$WORK" "$origin" "$b" "$tracked" "$missing_kernel_supplier" \
  "$leap" "$bootstrap" "$missing_agent_supplier"
bash "$runner" pool case "$WORK" leap "$leap" succeeded
bash "$runner" pool case "$WORK" bootstrap "$bootstrap" succeeded
bash "$runner" pool artifact "$WORK" leap "$leap" "$install_image_id" "$leap_guest_release"
```

`origin` is `project/repository`; targets are `project/repository/package`. The tracked probe explicitly BuildRequires the kernel; compare its `vminstall=1` without `notmeta` to the install-only case and check origin and NEVRA. The missing-provider cases must remain unresolvable with empty public build history; confirm no dispatch independently. Capture installs for `project_a`, `project_b`, `leap` and `bootstrap` using a previously loaded same-ISA image by SHA, with no pull or network. See `pool case` for API capture; for agent/ISA faults arrange the frozen dependency set separately and do not import a bad artifact into any shared repository.

### Resource boundaries

Use all ten `budget_{input,memory,disk,output,files}_{within,over}` labels with a fresh target for each. Within must succeed; over must fail at the specified limit except memory over, which stays scheduled and never launches. Use a valid project chain for each run and hold the other four limits nonbinding. Independent proof must measure effective limit and demand at the enforcement point. For input over, capture failed settlement before a VM starts. For disk/output/files over, capture limit-specific failure and no artifacts. Do not create resource pressure beyond the grant or on a shared host.

For memory, reserve the same idle slot during both phases. Lock physical capacity, extraction/material reservation, VM overhead and guest reserve applicable to that slot. Match the measured advertised budget, request, actual QEMU memory and cgroup charge for the admitted case to the locked deductions. The over case brackets the advertised threshold but would fit without the reserve; capture a later dispatcher scan of the exact unassigned job for that idle slot and the subsequently observed result. Reconcile no assignment, checkout, launch, settlement, publications, penalties or training through that sequence. The public API snapshot from the driver alone is not admission evidence.

### Explicit local osc and offline re-entry

From a tracked recipe checkout with the verified release osc, use a fresh private root and `osc build --backend kvm --clean --root "$root" "$repo" "$arch"`. Run Leap and bootstrap and capture successful RPM install proof for both; preserve the trust notice, project kernel and agent source, composition and root identity. The local CLI has separate install and build sessions, so the worker's per-job launch count is not a per-command limit for local builds.

With egress disabled, use the same root and cache for `osc chroot --backend kvm --offline --root "$root" "$repo" "$arch"`: prove re-entry uses the same frozen kernel, initrd, tools, agent, protocol, ISA and composition. Use isolated copies to test missing cache, corrupted cache, a changed composition and a pre-migration root. Reject each with a useful rebuild diagnostic, without network, host-kernel lookup or guest start. Reinitializing online with `--clean` must use the new expected composition. Also exercise the removed runner/fallback environment settings and verify the default unqualified local build still uses the container backend.

### Review and gate

Run `bash "$runner" pool verify "$WORK"` for each native ISA. Preserve independent raw records behind each referenced proof; review them for identity, ordering and provenance. This command validates the projection, not the collector. Report per case and ISA as pass, fail, or not run with reasons. Do not describe release verification, static inspection or replay as native success. Remove the disposable projects and credentials and verify the fleet and filesystem have no residual test processes, leases, disks or handles. PESIGN two-stage acceptance belongs to OBSR-703.

## Native RPM Pod scratch acceptance (RFC-0006 §6.1)

Keep production native execution disabled. Use three independent, authorized
test groups: disposable Kind with the scratch admission and controller control
path; a dedicated userns node; and a dedicated Kata runtime-rs/QEMU node. Follow
the [scratch platform](../../../deploy/obsr-scratch/README.md),
[Kata](../../../deploy/obsr-scratch/kata/README.md) and
[Pod worker](../../../deploy/helm/obsr/docs/k3s-pod-worker.md#opt-in-to-native-rpm-on-dedicated-scratch)
guides. Stock Kind, stock Kata and `emptyDir.sizeLimit` do not qualify a real
volume. Do not reuse a production kubeconfig, pool, volume group, ticket or
repository. Keep the worker, node and API identities separate. A host operator
collects passive device and mount records; the worker identity acts on its own
reservations; the workload has no management credential. No `kubectl exec`,
new permissions or disabled security policy is needed.

Use Linux, Rust, Bash, Python 3.11+, `kubectl` and GNU `sha256sum`. Replaying an
RPM capability case also needs `rpm` on the verifier's `PATH` for an offline
query of the returned package header. Review the RPM and bounded pressure
probes, pin the images and both defaulted
admission shapes, then obtain approval for the isolated test profile before
starting live workloads. A runtime change requires a new bundle.

### Before collecting: lock each group

Run from the repository root:

```bash
qa=crates/obsr-compat-qa/e2e/native-pod.sh
umask 077
mkdir -p "$OUT"
bash "$qa" lock "$OUT/kind" "$PLANS/kind.json"
bash "$qa" lock "$OUT/userns" "$PLANS/userns.json"
bash "$qa" lock "$OUT/kata" "$PLANS/kata.json"
```

Lock only the available groups. Each plan has these fields:

| Field | Value |
| --- | --- |
| `schema`, `run_id`, `runtime` | `1`, an operator-chosen folder-safe run ID, and `kind`, `userns` or `kata`. Use the same run ID for the two real pools. |
| `profile`, `image`, `node_uid`, `boot_id` | Approved `sha256:` profile digest, full digest-pinned preflight image reference, and exact UUIDs from Kubernetes `metadata.uid` and `status.nodeInfo.bootID`. |
| `worker_profile`, `worker_image` | Real pools only: separate reviewed worker profile and digest-pinned image for normal build, built-in preflight and control checks. The QA pressure container differs from the worker's built-in preflight and needs its own profile. |
| `rpm_inspector_profile`, `rpm_inspector_image` | Real pools only: separately reviewed installation inspector profile and digest-pinned image. |
| `fixture_sha256`, `rpm_sha256` | Bare SHA-256 of the fixed source and expected RPM from the reviewed reference build. Use the same pair on both real pools. For Kind use the source-fixture digest and omit `rpm_sha256`. |
| `versions` | Component → bare SHA-256 of its separately recorded, redacted `inventory/<component>.txt`. Required in all groups: `api`, `worker`, `policy`, `tools`. Also on real nodes: `kernel`, `csi`, `runtime`, `image`; also on Kata: `guest`, `qemu`. Record exact versions **and** build, binary, policy or image digests, not names alone. |
| `geometry` | `{}` for Kind. For real groups use the independently calibrated table keyed by decimal bytes; each entry has integer `length`, `free_blocks`, `inodes`, `journal_blocks`. Include 1073741824 and 2147483648, plus the calibrated sizes used for input, staging and RPM cases. |

Keep the original lock and its digest with the test lead before submitting
any job. Save independently observed version records under the runtime's
`inventory/` and compare them to the pins. Do not refresh a lock to match the
test outcome. Keep each observation associated with the group, case,
reservation/attempt and Job/Pod, not just a runtime name or a log line.
Inventory `image` and `policy` must cover all three approved profiles on each
real node. Before switching profiles, drain the previous profile and
confirm all of its allocations are erased; have the
operator apply the separately approved worker config, not learn it from a
submitted Job. Keep the stack and Node/boot the same; restart a run if the
stack or boot changed.

### Collect and reconcile

- **Kind:** follow the [control matrix](fixtures/native-pod/control.md).
  With the platform test fixtures and `OBSR_SCRATCH_KIND_*` variables from
  [`kind_admission`](../../obsr-scratch/tests/admission.rs) in a `kind-*` context,
  `bash "$qa" kind "$OUT/kind"` saves the existing real API dry-run smoke
  transcript. The remaining authorization, gate, teardown and commit checks
  require the actual API, broker and controller records in the control matrix;
  a dry-run or a rejected client command alone is not evidence of gate refusal.
- **Real runtimes:** use
  `bash "$qa" userns "$OUT/userns" …` and `bash "$qa" kata "$OUT/kata" …`
  with the exact flags in the [pressure runner](fixtures/native-pod/runner.md).
  Follow [limit evidence](fixtures/native-pod/limits.md) for real mount,
  grant, `ENOSPC`, neighbor and reuse observations. The pressure collector
  alone does not establish the host mapping, phase boundaries, or final refund.
  Separately run the [control and recovery matrix](fixtures/native-pod/control.md)
  and the [offline RPM/install comparison](fixtures/native-pod/rpm.md) on fresh
  attempts. Do not use the full pressure volumes for the RPM case.
- Perform disruption checks one at a time with the platform operator on
  the disposable pool. Preserve failed attempts and drain only the test
  pool. Reconcile stale leases, tickets, Jobs, mounts, mappings and storage
  accounting using the platform cleanup and rollback procedures. No manual
  ledger rewrite, forced erase or artificial refund is a passing result.

### Seal and replay

Keep redacted records for each attempted case under
`WORK/cases/CASE/raw/`. Use distinct files for distinct sources or cases.
Do not archive authentication headers, private keys, Secret bodies, job
tickets, kubeconfigs, unfiltered controller traffic or process environments.
Review the raw records and build the typed observation for each case using
the linked field guides. Put no case directory in the bundle for a case that
was not attempted; a started case with missing evidence is a failure.

```bash
# Example: raw filenames are local to WORK/cases/hard_limit/raw/.
bash "$qa" seal "$OUT/userns" hard_limit "$NOTES/userns-limits.json" \
  api=pods.json broker=reservations.json host=mounts.txt workload=pressure.log
bash "$qa" verify "$OUT"
```

The sealer binds an observation and exact raw capture digests to the
pre-run lock. Replay writes `report.txt` and separates PASS, FAIL and NOT RUN
by runtime; an attempted failure makes the command exit nonzero. A zero exit
with NOT RUN is **not** qualification. The verifier checks the projection
against the contract, not its authenticity. Have the authorized reviewers
compare it to the underlying records, especially the host/guest correlation,
gateway settlement and file capability execution. An absent environment is
NOT RUN, not PASS; record why it was unavailable. Publish only approved redacted
bundles. These results do not replace security signoff, RFC-0006 6B or
RFC-0004 S9, and do not enable a profile.

## Yocto precise rebuild acceptance (RFC-0005 §12 E2–E4)

Run on an authorized disposable Yocto lab with pinned kirkstone and scarthgap
stacks, KVM and Podman workers, and a reviewed OBSR-388 collector adapter. The
runner does not provision OBSR, run a fallback collector, or infer passing
observations when a backend or API is unavailable. Live nightly acceptance has
not been verified.

From the repository root on Linux with Bash, GNU coreutils and the workspace
Rust toolchain:

```bash
qa=crates/obsr-compat-qa/e2e/yocto/precise.sh
bash "$qa" live /path/to/reviewed-obsr-388-driver ./captures
bash "$qa" --replay ./captures
bash "$qa" --replay ./nightly-one ./nightly-two
```

`live` always attempts all six cells. It creates a new private `CAPTURES`
directory (which must not already exist) and invokes the driver once per cell:

```text
DRIVER --case e2|e3|e4 --release kirkstone|scarthgap --backend kvm|podman \
       --fixture ABSOLUTE_FIXTURE_DIRECTORY --output ABSOLUTE_CAPTURE_JSON
```

The driver runs noninteractively with its own temporary working directory and
`TMPDIR`. It must write a nonempty regular JSON file of at most 16 MiB to
`--output` and exit zero only after collecting complete evidence. The runner
discards driver stdout/stderr, limits each invocation to
`OBSR_QA_YOCTO_CELL_TIMEOUT` seconds (default 7200, range 1–86400, then a
30-second TERM-to-KILL grace period), and removes its temporary directories.
The driver must own timeout cleanup of submitted jobs and disposable
resources; killing its local process does not cancel work on OBSR. Keep raw
records, including private troubleshooting logs, in the driver's separately
configured, access-controlled archive, not in the temporary work directory.
A collection failure is nonzero and preserves completed projections in
`CAPTURES` for diagnosis, but does not verify the incomplete matrix.

Each complete capture directory has these six files:

| Case | Capture files |
| --- | --- |
| E2 | `e2-kirkstone-kvm.json`, `e2-kirkstone-podman.json`, `e2-scarthgap-kvm.json`, `e2-scarthgap-podman.json` |
| E3 | `e3-scarthgap-kvm.json` |
| E4 | `e4-scarthgap-kvm.json` |

Replay does not contact OBSR or invoke a driver. It validates all supplied
directories in a single invocation of the local checker:

```bash
OBSR_QA_YOCTO_CAPTURES=/absolute/path/to/captures \
    cargo test -p obsr-compat-qa --test yocto_precise check_captures -- --ignored --exact --nocapture
```

For multiple archives the environment variable is a colon-separated list of
absolute paths on Linux; directory paths cannot contain colons. For nightly
acceptance, link the distinct workflow runs in the acceptance report and
review their raw records. Replaying or copying one capture does not establish
that a second nightly ran.

### Source and workload

Start each case with a private Git layer copied from
[`yocto/fixtures/precise/base`](yocto/fixtures/precise/base). Layer it over
the pinned release and build `obsr-precise-image`. The leaf recipe depends on
zlib's staged header and packages `/usr/share/obsr-precise-leaf/marker`
into the image tar. For each cell reset the same disposable logical target
between modes so the observed project/repository/arch/package identifiers
match exactly; do not rewrite those identifiers in the projection. Keep
warm inputs identical, with private cache clones and distinct attempts and
working directories. Select precise using the scoped
`scheduler.yocto.precise_overrides` opt-in and use batch as the control.
Hold all other inputs fixed. Overlay only the
selected case directory (`e2`, `e3`, or `e4`) on the layer and commit that
single change; use the same before and after Git commits in both modes.
Record the changed commit's actual Git parent list (`after_parents`): its
only parent must be the before commit. Let the Git layer update trigger the
changed runs, not a forced rebuild. Never
apply the case overlays cumulatively.

- **E2:** Collect an unchanged warm baseline in **both** modes. The one
  changed commit edits only the leaf marker include; it does not edit the
  image recipe. Read the marker from the built image, not the fixture or
  plan: `leaf=baseline` before, `leaf=changed` after, each followed by one
  newline. After deducting only positively identified fixed preparation
  starts, changed precise ordinary task starts must be limited to the leaf
  and image. The image must not build in the precise root wave; observe
  its real build in a later plan after the root wave settles.
- **E3:** The zlib `.bbappend` appends a shell no-op to `do_install`. It
  changes the task signature but not installed bytes. Prove real execution,
  compare equivalent exported zlib output, and show from a later completed
  replan and its attempts that unaffected downstream did not execute.
  Also reject unrelated package rebuilds in any precise wave; unchanged
  fixed preparation outside the downstream closure is not a rebuild.
- **E4:** The other zlib `.bbappend` adds a guarded macro to the installed
  `zlib.h`. This modifies the exported sysroot payload without replacing
  upstream source or changing zlib's ABI. The leaf reads the staged header,
  so an updated image can contain a second marker line `zlib-payload=2`.
  Prove real zlib execution and changed output. Compare actual affected
  downstream execution with batch and require real execution of at least
  one affected downstream task without unrelated precise rebuilds.

For E3 and E4, collect canonical task-level zlib output digests for each
mode in the warm plan, after the first changed wave's result is imported
and before replanning, and in the final plan. Keep the task-level dependency
edges and input signatures: E4 compares the exact executed
package/task/input sets against batch along the dependency closure of the
zlib tasks whose measured output changed.

### Collection and trust

The adapter needs the public layer/config and plan trigger/poll operations
(`osc yocto config`, `sync`, `plan`, `why`, or the corresponding
`/source/{project}/_yocto` endpoints), versioned UI API plan/unit/graph and
signature-diff views, and build results, logs and artifact reads below
`/build/{project}` (including `_result` and per-unit `_log`). It also needs
complete wave/attempt-correlated executor task starts and completion
timestamps and access to the actual sysroot/image outputs. Where the
deployment is missing those observations, fail the collection; do not
substitute planner predictions or database snapshots for public observations
and real execution records.

Keep independently reviewable records for the Git parent/child and source
sync, effective configuration and warm cache inputs, public plans with
generations, task signatures and dependencies, actual replan boundaries,
each executor attempt's ordinary task-start records and exit status, the
complete full-unit terminal status inventories for both modes, and the
bytes or manifests underlying output digests and image payload observations.
Record actual wave mode and observed batch fallback reasons rather than
assuming the requested mode ran. The batch reason values are
`precise_disabled`, `cold_start`, `roots_over_threshold`,
`global_config_changed`, and `precise_not_converged`. The first changed
precise wave must actually run precise; if a later wave falls back to
batch, record why. Preserve the independent dispatch-view attempt count,
job and attempt identities, and log completeness for every wave.
An unchanged baseline may have no job; record an observed zero and omit
mode and fallback reason rather than manufacturing an attempt.
Record starts with multiplicity, distinguishing fixed preparation by actual
purpose and task/signature against the warm inputs. Include setscene starts
in the raw start count but not in ordinary execution counts, and correlate
each with its underlying planned task and signature. Do not normalize
truncated, unknown, or unmatched log lines into zero starts. Record units
served from cache as well as executed units; a result that lists only the
jobs that ran cannot prove equivalent terminal statuses.

Export only explicitly reviewed, redacted evidence in the checker's typed
JSON format (version 1; see the [capture types](../tests/yocto_precise/oracle.rs)).
Use the registered source commit on every wave and record the changed commit's
actual parent list. Use a canonical input identity that includes the source
commit but excludes execution mode and ephemeral build IDs. An attempted job
must not disappear from the capture merely because its log is unavailable.
The `environment` digest matches fixed paths, resources and the initial cache
snapshot (not work-directory clone IDs). For E3 compare the warm and replanned
downstream reuse identities (`reuse_input` for a native unihash, or the task
input when no separate reuse identity is used).
Treat credentials, auth headers, job capabilities, process
environments, client and server configs, and unfiltered logs as private;
do not attach or print them. Use only the normalized identifiers, measured
values, digests and fixture payload fields needed by the checker. Replay
checks consistency and behavior of that projection, not the adapter's
authenticity or fidelity to the underlying records.

For each changed run record wall elapsed time from the source change through
terminal verification separately from executor-through-image time. The latter
includes the measured executor intervals, inter-wave replan work, and time
spent checking the downloaded image (reused if E3 did not rebuild it); it
excludes initial planning, dispatch/queue waits, and artifact transfer. Use
one correlated timebase and retain the
stage boundaries and measured CPU and memory allocation. Report sorted
samples, median and maximum separately by release, backend, mode and
resource allocation. For changed precise scarthgap/Podman runs at 32 CPUs
and 64 GiB, flag executor-through-image times over 180 seconds with their
stage breakdown. A timing miss is not a functional failure, and the wall
time is not compared to that budget.

## Yocto publication and device upgrades (E11, E13)

Run on the authorized, disposable OBSR-387 lab once the reviewed OBSR-388
adapter can observe real builds. Both kirkstone and scarthgap and both
KVM and rootless Podman are required; a green Kind or PR job is not release
acceptance. The release driver extends the `precise.sh` driver with a
`--case release` branch. It receives `--release`, `--backend`, `--format`,
`--nightly` (scheduler metadata), `--fixture` (release layer overlay), `--helpers`
and `--output` (one new JSON file). It runs in a fresh private work directory
with private `TMPDIR`. Set `OBSR_QA_YOCTO_CELL_TIMEOUT` to bound the **whole**
cell (default 7200 seconds). The driver must tear down its VM, Git remote,
browser, workspace and OBSR resources on success, failure and termination.
Keep partial archives for diagnosis; never reuse their paths as a new run.

| Release | Executor | Package class | Publish | Upgrade guest and use SDK |
|---|---|---|---|---|
| kirkstone | KVM | RPM | yes | — |
| kirkstone | rootless Podman | ipk | yes | — |
| scarthgap | KVM | RPM | yes | yes |
| scarthgap | KVM | ipk | yes | yes |
| scarthgap | rootless Podman | RPM | yes | — |

For each cell, copy `yocto/fixtures/precise/base` to its own Git layer,
overlay the release `recipes-qa` directory and add the project's previously
trusted public key at
`recipes-qa/obsr-release-trust/files/feed-key.asc`. Set the composition's
local configuration from the appropriate `rpm.conf` or `ipk.conf` fragment
and use the deployment's persistent PR service across both revisions.
Use a supported QEMU machine for the scarthgap/KVM cells. Configure
`obsr-precise-image` and `obsr-precise-image:do_populate_sdk` as publication
targets and enable the matching feed. The fixture
installs package management, a public feed trust anchor and
`obsr-release-marker`. Publish the baseline before applying only
`fixtures/precise/e2` to the layer. The changed commit must change the
marker, not the recipe's PV, build configuration, machine or feed key.

Collect the CLI and real browser observations alongside the executor's
ordinary task starts, terminal attempt evidence and the signed download
views. Wait for the attempts and publication to complete, not just the plan.
Invoke `python3 "$HELPERS/workflow.py" SETTINGS.json PRIVATE_WORK workflow.json`
with the existing `webui` Playwright dependency, Chromium, a real lab login,
and an authenticated `obsr-osc`. Its module docstring defines the settings
and two adapter callbacks: `attempt_collector` returns complete actual worker
logs and task starts, and `pre_change` confirms the signed baseline and gets
the sampler running before the collector pushes the changed Git commit.
The browser must find the composition from the Layer page and open its
leaf details. Separate pages track leaf and image progress even when the
build-unit table paginates them differently. The installed plan generation
may be newer than the CLI request receipt, but must describe the submitted
Git commit. A precise build can compile the leaf in one plan and build
the image or SDK after replanning. Capture all dispatched waves of the
same target, source commit and context up to convergence, including a wave
that started before the CLI receipt. The attempt callback must collect all
wave jobs, not just jobs on the last installed plan; report the leaf compile
signature from the attempt that actually ran it. Keep the plan identity on
each attempt, visible progress sample and published artifact origin.
Check `osc yocto why` and the visible leaf signature difference while the
first changed wave is installed. A later same-commit replan may have no
leaf diff. The terminal plan remains the reference for terminal UI and
build results, but it need not have dispatched any jobs itself.

During release, sample the public current tree while the new closure is
incomplete and across the actual switch. Record both publication reads
bracketing each complete sample. Do not follow a mutable URL for a guest
upgrade: use an immutable view of the accepted new feed. The driver must
retain the verified old disk and new SDK installer locally until the guest
checks finish.

Use `publication.py` from the helpers directory (Python 3, GnuPG, and
either `rpm`/`rpmkeys` with Python RPM bindings or `ar`/`opkg`):

```sh
python3 "$HELPERS/publication.py" snapshot "$PRIVATE_ARCH_ROOT" \
  --generation "$SNAPSHOT_SERIAL" --composition "$PROJECT" --repository "$REPO" \
  --arch "$ARCH" --layer "$LAYER" --image "$DISK_REL_PATH" --sdk "$SDK_REL_PATH" \
  --rootfs-manifest "$BITBAKE_IMAGE_MANIFEST" \
  --format "$FORMAT" --key "$KEY" --fingerprint "$PIN" > release.json
python3 "$HELPERS/publication.py" sample "$CURRENT_ARCH_URL" --phase before_closure \
  --format "$FORMAT" --key "$KEY" --fingerprint "$PIN" > sample.json
python3 "$HELPERS/publication.py" assemble baseline.json new.json sample-*.json \
  --format "$FORMAT" --fingerprint "$PIN" > publication.json
```

Download each terminal snapshot from the real publication service into
private scratch. Separately retain the BitBake `IMAGE_MANIFEST` (the concrete
`.manifest` paired with the selected `.ext4`) from each successful image
attempt before the deploy directory can be reused. The driver must associate
it with the signed image origin using worker attempt records. Do not use a
publisher-generated manifest, a mutable deploy symlink, or a planner package
list as this independent input. The snapshot and replay use the rootfs
inventory to detect a runtime package missing from both the feed and its
index. `KEY` and `PIN` come from trusted lab configuration before
the test, not from the served manifest. Keep taking `sample` observations
while the publisher changes the live pointer (`switching`), and again after
the new feed is confirmed (`after_switch`). Use actual status/attempt
observations to assign phases. Keep the attempt and public route records
that justify the serial and phase; do not reconstruct a sample from two
saved terminal trees. Preserve cross-generation samples separately from
valid same-generation samples. Each stable sample streams all signed
artifacts and the feed, so size the `sample --timeout` deadline for actual
image and SDK transfers. Use the published uncompressed ext4 disk for QEMU.

On the two scarthgap/KVM cells invoke the upgrade helper as an unprivileged
user:

```sh
bash "$HELPERS/upgrade.sh" "$FORMAT" "$ARCH" "$OLD_DISK" "$OLD_DISK_SHA256" \
  "$NEW_SDK" "$NEW_SDK_SHA256" "$NEW_LEAF_FEED_URL" "$LEAF_INDEX_SHA256" \
  "$GUEST_TRANSPORT" > upgrade.json
```

`LEAF_INDEX_SHA256` refers to the signed `repodata/repomd.xml` or uncompressed
`Packages` for the leaf package's architecture. The lab transport interface
(`upgrade.sh --help`) must boot the given disk with QEMU/KVM in a writable
overlay, provide root command execution and byte-for-byte file transfer
in that guest, and remove the VM. It must not replace the disk or inject
packages. The helper configures only the new feed, checks what the guest
package manager actually downloaded, runs the marker before and after the
native upgrade, and compiles a C probe with the authenticated SDK's own GCC
and target sysroot. Only the probe, not the installer or a package, is copied
into the upgraded guest for execution.

### Nightly collection and replay

The scheduler provides a file such as
`{"schema_version":1,"workflow":"yocto-release","run_id":"42718","event":"schedule","scheduled_day":20815}`.
Here `scheduled_day` is the UTC day of the **scheduled occurrence**, expressed
as whole days since 1970-01-01 UTC. A retry preserves the original occurrence
and run ID. Review the raw runs against these fields; replay checks projection
consistency, not scheduler or adapter authenticity.

```sh
qa=crates/obsr-compat-qa/e2e/yocto/release.sh
OBSR_QA_YOCTO_NIGHTLY="$RUN_METADATA" bash "$qa" live "$DRIVER" "$RUN_DIR"
bash "$qa" --replay "$NIGHT_1" "$NIGHT_2"
```

Each reviewed capture folder contains `run.json` and the five
`<release>-<backend>-<format>.json` files. Each cell has `schema_version: 1`,
`run_id`, `cell` (the matrix filename stem), and the `workflow`, `publication`,
and (for the two E13 cells only) `upgrade` objects. The Rust
[capture types](../tests/yocto_release.rs) define the projection. A successful
live command checks **one** archive; only replay of adjacent, distinct
scheduled occurrences can accept E11 and E13. Attach the actual run links to
the acceptance report; neither handcrafted JSON nor a second copy of an
archive is a second run.

Replay prints a row for every E1–E14 case. Optionally put a reviewed
`other-cases.json` in the **second** archive to include results from the
owners of E1, E5–E10, E12 (OBSR-388), E2–E4 (OBSR-390/OBSR-621) and E14
(OBSR-368). It is an array of `{ "case": 2, "status": "pass", "run":
"https://github.com/kailiu42/obsr/actions/runs/42718" }` records. Statuses are
`pass`, `fail` and `not_run`; report these as externally reviewed results,
not as release-checker passes. Missing cases remain explicitly unverified.

Export only the reviewed projection and run identifiers. Keep auth
headers, private URLs with credentials, browser state, private keys,
unfiltered task logs, package bytes, VM disks and SDK installers in private
lab scratch, not runner logs or archives. The outer runner suppresses the
driver's output; use the cell and failing stage in replay to locate the
matching private records. An unavailable lab, failed signature, missing
artifact or missing contemporaneous observation must not be treated as a
passing replay.
