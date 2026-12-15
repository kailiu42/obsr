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
storage shards use the kind local-path provisioner.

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

## Arch: independent build, publication and native verification

Use the same clean runner and preparation through `env.sh deploy` above.
Also install GnuPG, `libarchive-tools`, `jq` and Docker Compose with
`!override` and `!reset` support. Reserve loopback port 3000 for the
[upstream oracle](../oracle/up.sh). Replace the RPM invocation with:

```bash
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
OBSR using Python osc 1.28.0 and HTTP. Inspect `report/arch-oracle/` for
both observations. Any unexplained difference fails the run. Only the
library source changes for v2. Require a new downstream job, changed app
bytes, and `compiled=1.0 runtime=1.0` followed by `compiled=2.0 runtime=2.0`.
The client in `images.toml` starts fresh for each phase. It checks detached
signatures, the embedded package signatures and both signed indexes, then
uses `pacman -Syy`, `-Fy`, `-Fl`, `-S`, `-Q` and `-Ql`. A damaged copy, a
replacement key or an install from the saved v1 database against v2 must
fail for the expected reason. After `unpublish`, the app and signature must
return 404 and the resynced indexes must still allow installing the split pair.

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
The three workflow jobs run independently; a failed job does not cancel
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
are discarded and fetched again. To use a local mirror, set
`OBSR_E2E_BASE_REPOSITORY` to its Leap OSS root URL ending in `/`.
On a missing locked RPM, run `bash crates/obsr-compat-qa/e2e/scripts/refresh-base-lock.sh`
and review the resulting package and checksum changes before committing. Use
`cargo test --locked -p obsr-compat-qa --test e2e_mock` for the offline CLI
scenarios; they do not start kind or install packages.
