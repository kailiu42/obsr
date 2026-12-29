# OBS API compatibility tests

`obsr-compat-qa` compares OBS-compatible APIs over HTTP. It can record a live
upstream response, replay a scenario against another target, or compare two
live targets. The `smoke` suite reads `/about` anonymously. Commands below run
from the repository root. Install `xmllint` (`libxml2-utils` on Ubuntu) for
schema validation.

For the full RPM lifecycle on a disposable cluster, see the
[kind end-to-end runbook](e2e/README.md).

Check the MCP operation inventory without starting OBSR:

```sh
cargo run -p obsr-compat-qa --locked -- mcp inventory
```

The command reconciles the published API, Web and osc inventory with the QA
requirements and writes `target/compat/report/inventory-diff.json`. A clean
inventory does not imply runtime coverage. Use the
[MCP Kind run](e2e/README.md#mcp-acceptance) for live evidence.

## Leap kernel and EFI signing

On a disposable x86-64 Linux build host with KVM, run the upstream baseline
from the repository root. The output directory must not already exist.
The baseline does not require a running OBSR instance or staging credentials.
It uses Podman, QEMU, dracut, `mke2fs`, an installed host kernel with matching
modules, and the offline verifier tools listed below. Building the pinned
`obs-sign` needs Git, make, a C compiler, Perl and GnuPG. `OBSR_PESIGN_CACHE`
selects the cache for downloaded Leap RPMs.

```sh
bash crates/obsr-compat-qa/scripts/pesign.sh baseline target/pesign-report
bash crates/obsr-compat-qa/scripts/pesign.sh verify target/pesign-report
```

The baseline builds the tiny fixture using Leap 16.0 `brp-99-pesign`
(`pesign-obs-integration-10.2+git20250219.c99462c-160000.3.1.x86_64`).
The real upstream `obs-sign` bulk CPIO signatures are compared with the
same key's per-file signatures and checked with `openssl dgst`. The generated
`pesign-repackage.spec` runs once in a KVM guest. Only the certificate and
signed inputs enter the guest, never the temporary private key. The harness
checks that the source and exempt RPMs are byte-for-byte unchanged before
signing the final RPM headers. The report includes the toolchain versions,
certificate fingerprint, ordered archive member paths, types, sizes and
SHA-256 hashes, and verification results.

For offline OBSR acceptance, prepare an evidence directory from a trusted
first-round manifest and the final downloads:

- `_projectcert.crt`: trusted project X.509 certificate in PEM format.
- `project.asc`: trusted project OpenPGP public key. The verifier uses a fresh
  RPM database containing only this key and requires a valid RSA header signature.
- `rpms/`: the complete expected set of signed final RPMs.
- `expected.tsv`: one headerless row per first-round RPM:
  `repacked|source|exempt<TAB>NEVRA<TAB>payload-SHA256`. Use `-` for repacked
  RPMs. Use `NAME-EPOCH:VERSION-RELEASE.ARCH` with explicit epoch `0` when
  absent and `.src` for source RPMs. For source and exempt RPMs, hash the
  **uncompressed cpio stream** from `rpm2cpio` before repackaging.
- `targets.tsv`: one headerless `module|pe<TAB>RPM-basename<TAB>/payload/path`
  row per module or image to verify. For example:
  `module<TAB>example-1-1.x86_64.rpm<TAB>/usr/lib/modules/example.ko.zst`.
  Include both target types; supported module suffixes include `.ko`,
  `.ko.xz`, `.ko.gz` and `.ko.zst`.

Run `pesign.sh verify EVIDENCE` with Cargo, RPM tools, OpenSSL,
the module decompressors and `sbverify` (`sbsigntools`; override the executable
with `OBSR_PESIGN_SBVERIFY`). This checks the exact RPM set, passthrough
payloads, detached Linux module PKCS#7 signatures, and embedded PE signatures
and image integrity. The verifier streams each repacked RPM named in the
target list once, checks every target, and fails on missing or duplicate
targets or any verification error. It does not restore archive paths.
No signing credentials are required. The upstream baseline also needs GNU cpio.

For controlled runs with the same test key, use
`pesign.sh archive CERT REQUEST SIGNATURE [REFERENCE]` to independently verify
the bulk signature archive and optionally compare it to a second archive.
Both signature archives must use the request basename plus `.sig`; keep them
in separate directories. Do not compare raw signatures across different keys
or publish staging intermediate archives.

## Record and replay

Start the [local upstream oracle](oracle/README.md) and record the smoke suite:

```sh
(
  set -e
  trap 'crates/obsr-compat-qa/oracle/down.sh' EXIT
  crates/obsr-compat-qa/oracle/up.sh

  cargo run -p obsr-compat-qa --locked -- record \
    --target upstream --suite smoke --out target/compat/rec \
    --oracle-images target/compat-oracle/images.json

  cargo run -p obsr-compat-qa --locked -- replay \
    --target upstream --suite smoke --recordings target/compat/rec
)
```

The recording is written to `target/compat/rec/smoke/about/`. It contains a
manifest with upstream revision, image digests, and step metadata, alongside
raw responses and normalized XML. The default response body limit is 8 MiB;
larger bodies are compared by MD5 and byte length instead. Instead of passing
`--oracle-images`, you can set `OBSR_COMPAT_ORACLE_IMAGES` to the file path.
Use `--recordings crates/obsr-compat-qa/recordings/upstream` to detect drift
against the checked-in baseline. Replaying a fresh recording against the same
oracle only checks that run.

To replay against a running OBSR deployment, set `OBSR_COMPAT_OBSR_URL` to its
API base URL and supply `OBSR_COMPAT_OBSR_TOKEN` in the environment for any
steps using the bearer-authenticated `admin` identity. If the token's user
has a public login other than `admin`, update `login` for that identity in
`targets/obsr-kind.toml`. The `about` scenario itself remains anonymous.

```sh
cargo run -p obsr-compat-qa --locked -- replay \
  --target obsr-kind --suite smoke --recordings target/compat/rec
```

To compare live upstream and OBSR, leave the oracle running while invoking:

```sh
cargo run -p obsr-compat-qa --locked -- diff \
  --left upstream --right obsr-kind --suite smoke
```

Reports are `target/compat/report/report.json` and `report.md` by default.
Use `--report-dir` to retain separate reports from successive commands, and
`--root` to use a different directory of scenarios, targets, and schema assets
(the default is this crate directory). Exit status `0` means no unexpected
differences, `1` means an unexpected difference, and `2` means a harness or
configuration error.

## Write scenarios and targets

Use [scenarios/smoke/about.toml](scenarios/smoke/about.toml) as the starting
point. Place scenarios under `scenarios/<suite>/`; give each an ID such as
`smoke/about` and each step a unique name within the scenario. Steps and
scenarios run serially. HTTP requests can use inline `request.body` or a
`request.body_file` relative to the scenario. Use `capture` to extract an
XML value for later requests, with `{{name}}` referencing a capture named
`name`. Stateful scenarios should use a fixed `home:alice:compat-<scenario>` project
name and remove it with `DELETE /source/<project>?force=1` in both `setup`
and `teardown`, so names embedded in file contents and checksums are stable.
Only setup DELETEs may use `expect = { allow_not_found = true }` for 2xx or 404.

**Use disposable test deployments only.** `--suite smoke --suite p1 --suite p2` runs the
original suites serially in one report. P1 deletes and recreates its projects, imports
fixture RPMs into `home:alice:compat-base`, and exercises account and group
changes on `compat-disposable` and `compat-members`. Reserve those names for
the harness. Set `OBSR_COMPAT_OBSR_ALICE_TOKEN` and `OBSR_COMPAT_OBSR_BOB_TOKEN`
for the matching logins, in addition to the admin token. Never use production
credentials. The Basic rejection probe uses only the dummy oracle password.

P2 reserves `home:alice:compat-{build-views,build-commands,osc-build}` and
their `-hidden` counterparts, plus the `compat-keys*` project trees. It
imports three RPMs, creates and deletes signing keys and temporarily changes
the **instance-wide** `enforce_project_keys` setting. Each key scenario saves
the original value and restores it in teardown, including after a failed step.
Do not run other clients concurrently. If interrupted, discard the deployment.
The oracle isolates its web process's visibility cache from background jobs,
uses the development signer's public key for global fallback
and runs the configuration write job synchronously for web requests so the
source server sees each change before the next request.

### P2 source oracle

Run separately on a fresh [local oracle](oracle/README.md). Reserve the
`home:alice:q0-*` projects and the scenario-owned token descriptions. Never
set the token opt-in for a shared server or enable HTTP tracing. From the
repository root:

```sh
(
  set -e
  trap 'crates/obsr-compat-qa/oracle/down.sh' EXIT
  OBSR_COMPAT_P2_SOURCE=1 crates/obsr-compat-qa/oracle/up.sh
  export OBSR_COMPAT_TOKEN_ORACLE=1
  cargo run -p obsr-compat-qa --locked -- record --target upstream \
    --suite p2-source --out target/compat/q0 --oracle-images target/compat-oracle/images.json
  cargo run -p obsr-compat-qa --locked -- replay --target upstream \
    --suite p2-source --recordings target/compat/q0
  cargo run -p obsr-compat-qa --locked -- check-recordings \
    --suite p2-source --recordings target/compat/q0
)
```

`check-recordings` without arguments also checks the committed baseline
offline. Token creation and list responses are **not** snapshots: only
allowlisted assertions survive in the recordings. Real credentials stay
in the session, outside captures, schema files, reports and logs. Teardown
revokes leftover tokens by exact description. Discard the instance after
an interrupted run.

For live OBS/OBSR comparison, use the disposable targets and commands in
[P2 source acceptance](e2e/README.md#p2-source-differential-and-rpm-acceptance).
The `p1/breaking` worker probe requires fresh `service` and
`servicedispatch` heartbeats for Runner-enabled targets. The scheduled stock
kind script uses the loopback-only `obsr-stock-kind` replay profile; it accepts
only the absence of these two daemons, not invalid states or missing other
heartbeats. Replay or diff against a Runner-enabled deployment with
`--target obsr-kind` or `--right obsr-kind`. The token fixture checks the
approved OBSR masking and rejection semantics separately. The API-only Release fixture
has no builds; OBSR must report `release_source_not_built` and leave the
destination unchanged. Verify an actual transfer with `e2e run --p2-source`.

The service-tree scenarios verify each side's file bytes and revision
references before comparing logical runs. The original checksums remain in
the recordings. `tests/fixtures/p2-source/tree-vectors.toml` fixes the clock
and inputs for an independent calculation. The source of the wire rules is
OBS `d0db5019`, `src/backend/BSSrcServer/{Service,Link}.pm` and
`src/backend/BSSrcrep.pm`; see each manifest for the actual commit, image
digests and RPM versions.

The [frozen CLI reference](tests/fixtures/p2-source/PROVENANCE) records exit
status, streams and file observations from osc `5471c710` (version `1.28.0`).
It covers seven local service mode commands, checkout and update with each of
`-s` and `-S`, and four commit variants. P2 compares Rust CLI behavior on OBSR
against this reference and the OBSR mode policy. Server behavior is compared
over direct HTTP with the independent OBS oracle; neither live target runs a
Python osc client.

### Polling

For asynchronous GET steps, set `until = [{ selector = "//result/@dirty",
absent = true }, { selector = "//result/@arch", equals = "x86_64" }]`.
All conditions must hold on the same response. `timeout` and `interval` are
seconds (300 and 2 by default). Only the final response is recorded.
For bodyless HEAD requests use `until = [{ selector = "/response/@status", equals = "200" }]`.

`pending = { refs = ["OBSR-27"], reason = "Build API" }` marks a scenario
or individual comparison awaiting a tracked implementation. Candidate failures
are reported as pending, not waived on the oracle. For a reproduced defect,
set `only` and `http` to its observed verdict and response status, e.g.
`only = "diff", http = 200`. Invalid schemas, execution errors or different
HTTP statuses then still fail the run. Checksum mismatches always fail,
even with an unrestricted `pending` marker. Remove
the marker when the report warns that the comparison passes. Offline checks require a recording
unless a scenario explicitly declares `unrecorded = "reason"`.

- Status and `Content-Type` media type are always compared. Other response
  headers are compared only when listed in the step's `headers`.
- `body.kind` is `xml`, `bytes`, `text`, `cpio`, or `ignore`. For `cpio`,
  the raw newc archive is retained and compared as an ordered manifest of
  member names, sizes and MD5 checksums, including `.errors`. Archive metadata
  such as mtimes does not participate. XML is canonicalized;
  for volatile values, use selectors such as `/about/commit`. Use
  `{ selector = "/about/commit", optional = true }` only when that field is
  allowed to be absent. Unordered comparisons are opt-in at the selected XML
  parent. Checksum fields (`srcmd5`, `md5`, `xsrcmd5`, `lsrcmd5`, `verifymd5`, `hdrmd5`)
  cannot be masked or waived.
- `expect.schema` selects a vendored RNG or XSD file. Otherwise the harness
  finds the default for the root element in
  [schema-catalog.toml](schema-catalog.toml). A schema violation on OBSR fails
  replay; a violation in a live upstream response is reported as a warning.
  `expect.oracle_schema` selects a documented upstream wire variant for
  oracle responses only. Saved baselines still have to validate offline.
- `expect.media_type` checks the normalized response type, `expect.body_md5`
  pins exact fixture bytes, and `expect.error_code` checks both the XML
  status code and the selected `x-opensuse-errorcode` header.

Targets live under `targets/<target>.toml`. Scenarios name logical identities;
the target maps those names to anonymous, Basic, bearer, or OAuth client
credentials. Use the checked-in [upstream](targets/upstream.toml) and
[OBSR](targets/obsr-kind.toml) targets as examples. Keep credentials out of
target files except the disposable local OBS development seed. Basic and other
credential-bearing requests require HTTPS or loopback. Authorization and
cookie headers are excluded from recordings and reports; use non-production
test data and review raw response bodies before sharing recordings.

Add entries to [known-differences.toml](known-differences.toml) only after a
difference is approved. A `[[differences]]` entry needs `scenario`, `step`,
`selector`, `reason`, and `ref` (the authorizing issue or decision). The report
marks unused entries as stale. Instead of an XML selector, use `kind = "status"`
or `"media-type"` with exact `left` and `right` values, or `kind = "header"`
with a `header` name. Each `[[breaking]]` entry names its RFC decision, ID
and title, plus `covered_by` scenario/step paths or an `untestable` reason.

### Placeholder rewrites

Use the same logical identity name on each target, even if the public logins
or authentication methods differ. Basic identities require `login`; bearer
and client-credentials identities can declare it as an optional literal.
Anonymous identities cannot declare a login. If multiple identities declare
the same login, the lexicographically first identity name supplies the
placeholder.

- A login is replaced by `{{login:<identity>}}` only at OBS name boundaries.
  The match is case-sensitive: neither adjacent character can be a Unicode
  letter or digit or one of `_`, `-`, `.`, `+`. For `login = "Admin"`,
  `home:Admin`, `/person/Admin` and `userid="Admin"` are rewritten;
  `Administrator`, `Admin-test`, `home:Admin.sub`, `Admin.` and `admin` are not.
- The target's base URL is replaced by `{{base_url}}` only if it ends the value
  or the next character is outside `[A-Za-z0-9._~%:@+-]`. For example, port
  `3000` followed by `/`, `?` or `#` matches, but `30001` does not.
- Rewrites apply only to decoded XML text and attribute values, not to names,
  checksum fields, response headers or `text`/`bytes` bodies. URL-encoded
  forms of a login (for example, with spaces written as `%20`) are not decoded.
  The earliest match wins; if matches start together, the longest wins.

During `replay` and `diff`, XML text and attribute values can match by
pairing rewrites for the same identity (or both base URLs) and comparing
the remaining decoded text literally. For example, `home:Admin: admin rights`
matches `home:admin: admin rights` even if only one target rewrites the
second `admin`. This does not change recorded canonical XML. If an ambiguous
comparison exceeds its search budget, the harness reports a difference.

When both targets recognize a word as the same identity, the harness cannot
distinguish prose from a real login reference. Element `name` keys, unordered
sorting and repeated sibling matching still use rewritten values, so a word
that matches a login on only one side can still affect element pairing.

Recording manifests use `format: 2` with
`"rewrites": {"base_url": "http://127.0.0.1:3000", "logins": {"admin": "Admin"}}`.
Format 1 used substring rewrites and must be re-recorded or migrated. To
migrate, replace the old `[literal, placeholder]` pairs with the object above,
mapping each `{{login:<identity>}}` to an identity key and literal login value.
Use `null` if there was no base URL rule and `{}` if there were no logins.
Set `format` to `2` and run `check-recordings` against that recording. If the
saved canonical XML differs under the new rules, re-record from the oracle.

## Check fixtures offline

```sh
cargo run -p obsr-compat-qa --locked -- check-recordings
cargo run -p obsr-compat-qa --locked -- validate --schema about.xsd \
  crates/obsr-compat-qa/upstream/api/about.xml
cargo run -p obsr-compat-qa --locked -- normalize \
  crates/obsr-compat-qa/upstream/api/about.xml
```

`check-recordings` lints scenarios and checks the recordings under
`recordings/upstream` by default. See [upstream provenance](upstream/PROVENANCE.md)
for how to refresh the vendored fixtures; the sample XML files are not live
recordings.

## P2 coverage limits

The following cases are **untestable** with deterministic replay inputs:

- A running job cannot be held at the same point on both targets. Replay
  checks idle `restartbuild` and invalid `sendsysrq` requests. Use a live
  kind build to verify discard, redispatch with a new job ID and worker delivery.
- Empty histories exercise both `lastfailures` routes. Alternating successes
  and failures need controlled build outcomes; use the OBSR-186 route and
  history tests for selection and ordering.
- These projects do not produce reproducible published binaries. Check
  post-publication paths and build identifiers in a real kind build, and
  run OBSR's Rust `osc build` against that deployment for the full client flow.

## CI

The Compatibility workflow runs nightly, on demand, and on `main` pushes
that change this crate. It is not a pull-request gate. It compares the pinned
upstream oracle with the checked-in smoke and P1 baselines and uploads fresh
recordings, reports, and bootstrap diagnostics. To refresh the baseline, review the raw
responses and the report from a successful oracle run before replacing
the corresponding directory under `recordings/upstream/`.

The OBSR job replays the same baseline against an isolated kind deployment by
default. It starts `i586` and `x86_64` schedulers, both storage shards, and
the publisher alongside repostore. Two `x86_64` workers with one slot each run
on the control-plane node and a separate, tainted build node. The harness
obtains short-lived tokens from the development realm; no long-lived
repository credentials are required.

To reproduce, use an unused development host that meets the
[kind prerequisites](../../deploy/kind/README.md) and supports
[privileged workers running nested Podman](../../deploy/kind/README.md#deploy-a-development-worker).
Build the `admin`, `backend`, `api`, `publisher`, and `worker`
[images](../../deploy/container/README.md) as local `obsr-<name>:smoke` tags:

```sh
cargo build --locked -p obsr-compat-qa
(
  set -e
  crates/obsr-compat-qa/scripts/kind-replay.sh up
  trap 'crates/obsr-compat-qa/scripts/kind-replay.sh down' EXIT
  crates/obsr-compat-qa/scripts/kind-replay.sh deploy smoke
  crates/obsr-compat-qa/scripts/kind-replay.sh replay
)
```

Use only a fresh `obsr-dev` cluster. QA uses the unmodified development
realm and its identity contract. Authentication uses the regular
authorization-code flow with PKCE. Teardown purges the cluster state.
The report is in `target/compat/obsr-report/`. CI uploads it as
`obsr-replay-report-<run-attempt>` and includes redacted worker Pod logs
when the disposable deployment or replay fails.

Dispatch the workflow on a topic branch to replay against a freshly built
kind deployment. To use an external disposable test API for `main` runs
instead, configure the Actions variable `OBSR_COMPAT_OBSR_URL` and the
three Actions secrets `OBSR_COMPAT_OBSR_TOKEN`, `OBSR_COMPAT_OBSR_ALICE_TOKEN`
and `OBSR_COMPAT_OBSR_BOB_TOKEN`. A configured URL with missing tokens fails
the job rather than silently skipping the comparison.
