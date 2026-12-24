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

Use the prerequisites from [kind](../../../deploy/kind/README.md), Docker,
Rust, `xmllint`, `cpio`, `rpmkeys`, GNU coreutils and Python 3.12 with venv
and Ubuntu's `python3-rpm`. The tooling and wheel hashes target Ubuntu 24.04
amd64. Ensure `api.obsr.localhost`, `id.obsr.localhost`, `storage.obsr.localhost`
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
  --cache "$work/cache" --osc target/debug/osc --python-osc "$work/venv/bin/osc"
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

## P2 source differential and RPM acceptance

Run after merge on a dedicated Linux runner with a **verified source-service
sandbox**. Stock kind is not sufficient. Follow the chart's
[server-side source services](../../../deploy/helm/obsr/README.md#server-side-source-services)
requirements for dedicated runtime nodes, isolation, admission, PID/accounting
limits, digest-pinned controller and service images, and transfer/proxy TLS.
Supply a prepared kind configuration in `OBSR_E2E_P2_KIND_CONFIG` and its
verified `serviceRunner` Helm values in `OBSR_E2E_P2_RUNNER_VALUES`; the values
file is not an isolation attestation. Install bubblewrap with `--tmp-overlay`
and native `obs-service-set_version` for the pinned Python osc. For Rust osc,
install rootless Podman and preload the digest-pinned local service image named
by `OBSR_OSC_SOURCE_SERVICES_IMAGE`. Reserve loopback port 3000 for the OBS
oracle and resolve `build.obsr.localhost` to loopback for the BFF.

The scheduled Compatibility job's stock kind replay accepts missing
`service` and `servicedispatch` heartbeats. The Runner-enabled replay and
differential below still require both to be running. Stock kind is not
evidence of source-service sandbox behavior.

Set those two paths before the default preparation above (`tools`, `images`,
`up`, `deploy`). The P2 overlay also enables the Web UI and projects a separate
throwaway Token key into the API. The proxy permits the commit-pinned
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
    --cache "$work/cache" --osc target/debug/osc --python-osc "$work/venv/bin/osc" || outcome=1
  exit "$outcome"
)
```

Export the checked image digests and service versions along with the three
reports, client comparisons, target snapshot digests, and native installation
evidence. Do not export `private/`, session cookies, or raw token responses.
The P2 command has no `--pending` mode. Passing `check-recordings` is not live
acceptance: a missing sandbox, incomplete upstream/OBSR comparison, or missing
verified RPM in the destination is a failure to verify. Debian and Arch
coverage does not replace the RPM acceptance.

The policy step checks that unsupported and SCM service definitions and an
over-quota execution plan are rejected before the committed source changes.
These API checks do not attest to job-level isolation. Collect separate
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
  --cache "$work/cache" --osc target/debug/osc --python-osc "$work/venv/bin/osc"
```

Arch requires HTTPS and the kind CA. It neither accepts `--pending` nor
loads RPM waivers. `fixtures/arch/lock.tsv` pins the 2026-12-01 Arch Archive
packages and signatures. The seed verifier uses the separately reviewed
distribution keys even on cache hits. Only packages enter the disabled
base repository. The maintainer creates a project key and commits the split
`obsr-lib` / `obsr-data` source and the `obsr-app` consumer. The project's
authenticated `_keyinfo` fingerprint must match `_pubkey` before any build.
The download server's `.key` is never a trust root.

The v1 run compares the same inputs on the pinned upstream OBS stack and
OBSR using Python osc 1.28.0 and HTTP. Arch requires a disposable Linux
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
the native trust checks. Python `osc` is not used as an APKBUILD executor.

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
Python osc reads back source and build data using a private Bearer configuration;
Rust osc checks the Python working copy. The smoke replay compares `/about`
against the committed upstream baseline.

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
