# Contributing to OBSR

Start a topic branch from the latest `main` and open one PR per issue. Include
the issue key in the PR title and the checks you ran in the description. Sign
off every commit with `git commit -s`. Do not push directly to `main`,
self-merge, or open throwaway PRs to exercise CI.

Use `area: summary` for commit subjects, wrap the body at 72 characters, and
include an `Issue: OBSR-n` trailer before `Signed-off-by`.

## Domain boundaries

Modify only the crates or directories your issue owns. `architecture.toml`
lists each crate's `domain` and `allowed-dependencies`, including build and
test dependencies. API code accesses backend services through the
`obsr-backend` facade; compatibility tests use HTTP and CLI only. Coordinate
cross-domain changes through prerequisite issues and explain changes to the
dependency policy in the PR.

Where present, `allowed-closure` limits which internal crates are reachable
through the `allowed-dependencies` policy. A facade may publicly re-export
internal crates only from its `allowed-reexports` list, and those crates must
already be allowed dependencies of the facade and its consumers.
`cargo xtask check-arch` checks `pub use` and `pub extern crate` in the
facade's Rust sources. Reviewers still need to check cross-module re-exports
via `crate::`, `self::`, and `super::`, public type aliases and signatures,
macro expansions, and files referenced by `#[path]` outside the source tree.

Each domain may add dependencies in the root `Cargo.toml` under
`[workspace.dependencies]` and update `Cargo.lock` accordingly. Inherit
external dependencies in members. Changes to policy files (`architecture.toml`,
`deny.toml`, `.github/` including `CODEOWNERS`, `xtask/`, `rust-toolchain.toml`,
and `clippy.toml`)
require approval from Kai Liu (`kailiu42`).

Use the pinned toolchain from `rust-toolchain.toml`. Upgrade it in its own PR
with the accompanying lint fixes. `obsr-solv-sys` is the only crate allowed to
contain `unsafe`; each unsafe block there must have a documented safety
invariant.

Reimplement upstream behavior from its contracts and compatibility tests,
rather than translating upstream code line by line. Review license terms when
adopting source or adding dependencies.

## PR checks

Run these from the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked --features obsr-publisher/testing -- -D warnings
cargo test --workspace --locked --features obsr-publisher/testing
cargo xtask check-arch
cargo deny --locked check
```

Install `cargo-deny` 0.22.3 for the same dependency checks as CI. The
`obsr-model` XML contract tests require `xmllint` on `PATH` (`libxml2-utils`
on Ubuntu/Debian, `libxml2-tools` on openSUSE). Report verification results in
the PR. Each commit needs a `Signed-off-by` trailer. CI normally requires the
trailer email to match the commit's author email (case-insensitively).

CI accepts `support@github.com` as a sign-off only when GitHub identifies
Dependabot (account ID `49699333`) as the PR opener and the commit has the
exact author email `49699333+dependabot[bot]@users.noreply.github.com` and
committer email `noreply@github.com`. Human commits in bot PRs still need
their own matching sign-offs. Kai manually rebase-merges bot PRs after the
required checks pass and, when triggered, the Images smoke checks pass.

For changes under `deploy/`, install Python 3 with PyYAML and `jq`, then run:

```sh
bash deploy/helm/obsr/hack/install-check-tools.sh
bash deploy/helm/obsr/hack/verify.sh
```

Use `deploy/helm/obsr/templates/<component>/` for component resources. Keep
the values schema and the render matrix in step with any new values.
Run the [kind smoke checks](deploy/kind/) separately; the PR CI job does not
start a cluster.

For changes under `deploy/container/`, use the
[service image commands](deploy/container/README.md) or manually run the
**Images** workflow to build all nine smoke-test targets on Linux `amd64`.

For protobuf changes, use Buf 1.76.0 and run `buf lint crates/obsr-proto` and
`buf format --diff --exit-code crates/obsr-proto`. CI checks compatibility
against the base commit. Follow the
[worker protocol versioning rules](crates/obsr-proto/proto/obsr/worker/v1/README.md)
when evolving an existing schema.

## CI path conditions

On PRs, the CI workflow uses `cargo xtask ci-changes` to select jobs. The
`changes` job summary shows the selection and the first matching path for
each selected check. The required
checks are `fmt`, `clippy`, `test`, `arch`, `deny`, `dco`, `sqlx-offline`,
`webui`, `kani`, and `fuzz-smoke`.

The `test` check always runs. On PRs that only change `webui/**`, root
`README.md` or `CONTRIBUTING.md`, or Markdown under `docs/`, it requires the
frontend contract job instead of the full Rust test shards. Changes to
`webui/openapi/ui-api-v1.json` run the API's Rust OpenAPI contract test;
changes to `webui/security-headers.json` run the `obsr-webui` Rust tests.
Any path outside this allowlist, a non-PR run, or a missing or failed
change plan requires all Rust test shards to pass.

Paths in the table are relative to the repository root. A crate's
dependency closure includes the crate itself and its transitive workspace
dependencies through normal and build dependencies. Kani also follows
dev dependencies of the crates listed in `verify-plan.kani.pr`.

| Runs | Changed inputs |
| --- | --- |
| All conditional jobs | Root `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `.cargo/**`, `xtask/**`, `.github/actions/ci-changes/**`, or any path under `crates/` that no longer maps to a workspace member |
| `helm` | `deploy/helm/**`, `deploy/kind/**`, `deploy/container/*.sh`, or the `obsr-admin` dependency closure |
| `proto` | `crates/obsr-proto/**` |
| `kani` | Dependency closures of the crates in `verify-plan.kani.pr`, or `.github/actions/setup-kani/**` |
| `fuzz-smoke` | Dependency closures of the packages in `verify-plan.fuzz`; changes under a crate's `fuzz/` count as changes to that crate |
| `kani` and `fuzz-smoke` | `architecture.toml`, `.github/verify-tools.env`, or `.github/scripts/verify-plan.jq` |
| `helm`, `proto`, `kani`, and `fuzz-smoke` | `.github/workflows/ci.yml` |

`fuzz-smoke` reports the combined result of the `fuzz-smoke-run (<package>)`
matrix, with one job per fuzz project. Each target gets `480s / target count`
across the full plan; the plan fails if that would give any target less than 20s.

The filters fail open: if `changes` fails or is skipped, eligible jobs run
without path filtering. CI runs all four conditional jobs on pushes to
`main`, nightly runs, and manual runs. A new commit cancels superseded PR
runs in both **CI** and **Base images**.

**Images**, **Release packages**, **Verify**, and **Solver compatibility**
do not run automatically on PRs. Image publication runs on `main` pushes
and version tags. **Release packages** can be run manually on a branch to
verify `x86_64` archives without publishing. **Verify** runs Loom, Quint,
and MBT for relevant changes on `main` or on demand. **Solver compatibility**
runs its differential check and long reader fuzz test nightly; run it
manually for the sanitizer and short fuzz jobs.

To preview the selection locally, pass NUL-separated paths from the
repository root:

```sh
printf '%s\0' crates/obsr-proto/src/lib.rs | cargo xtask ci-changes
```

## Verification (RFC-0002)

In `architecture.toml`, a crate's `verification` table declares a `level`
(`required` or `advisory`), `modules`, and `fuzz-targets`. Module paths are
relative to the crate, such as `src/version/evr`: this covers the corresponding
`.rs` or `mod.rs` and its Rust module subtree. Do not use globs or `.rs`
suffixes. Each required module needs a PR-visible Kani proof, and each
required crate that lists modules needs at least one proptest property.

Every crate with a `fuzz/` project declares a verification policy. Shared
fuzz targets must match the crate's `fuzz/Cargo.toml` and have nonempty
directories under `fuzz/regressions/`. If an existing workflow runs the
crate's fuzz project separately, set `fuzz-runner = "dedicated"` instead of
listing `fuzz-targets`. These targets are not included in `verify-plan`;
[`solv.yml`](.github/workflows/solv.yml) runs the `obsr-solv` fuzz targets with
their native sanitizer and toolchain settings.

Declare harness modules with `#[cfg(kani)] mod verification;`. Gate deep-only
harnesses with `#[cfg(all(kani, obsr_kani_deep))]`; they do not count toward
the PR requirement. The static check counts literal `#[kani::proof]` free
functions, not macro-generated harnesses. Feature gating is treated as
potentially reachable: reviewers must confirm required harnesses and
properties run with default features. `#[path]` inside inline modules is
not supported by the check. Use `cfg(loom)`-specific dependencies for loom.

Run these from the repository root, substituting the crate and harness names:

```sh
source .github/verify-tools.env
cargo install --locked kani-verifier --version "$KANI_VERSION"
cargo kani setup
cargo kani -p <crate> --harness <name>
PROPTEST_RNG_SEED=1 PROPTEST_CASES=2000 cargo test -p <crate>
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release -p <crate> loom_
cargo xtask verify-plan --json
```

For protocol changes, run the [Quint checks](spec/README.md):

```sh
(cd spec && npm ci --ignore-scripts)
spec/scripts/quint-ci.sh typecheck
spec/scripts/quint-ci.sh test
spec/scripts/quint-ci.sh sim
spec/scripts/quint-ci.sh transitions --check
```

For a fuzz target, install `cargo-fuzz` with
`cargo install --locked cargo-fuzz --version "$CARGO_FUZZ_VERSION"`, install
the pinned nightly with `rustup toolchain install "$KANI_TOOLCHAIN"`, then
run `cargo +"$KANI_TOOLCHAIN" fuzz run <target>` from the crate directory.
Avoid `ProptestConfig::with_cases(n)` in properties expected to honor
`PROPTEST_CASES`: it overrides the nightly case count.

`cargo xtask check-arch` enforces the `unsafe-lints = "strict"` policy on
`obsr-solv-sys`: unsafe operations in unsafe functions still require explicit
blocks, and each block may contain only one unsafe operation.

Miri checks the solver's Rust-side conversions; ASan runs the native solver
tests as well. With the [solver build dependencies](crates/obsr-solv-sys/README.md)
and Clang's sanitizer runtime installed, run:

```sh
source .github/verify-tools.env
rustup toolchain install "$KANI_TOOLCHAIN" --profile minimal --component miri,rust-src
cargo +"$KANI_TOOLCHAIN" miri setup
cargo +"$KANI_TOOLCHAIN" miri test --locked -p obsr-solv-sys
CC=clang OBSR_SOLV_SANITIZE=address,undefined RUSTFLAGS=-Zsanitizer=address \
  cargo +"$KANI_TOOLCHAIN" test --locked -p obsr-solv-sys -p obsr-solv --target x86_64-unknown-linux-gnu
```

If a verification tool found the defect your commit fixes, add
`Found-by: <tool>` alongside `Issue:`, before `Signed-off-by`. Use one of
`kani`, `proptest`, `fuzz`, `quint`, `mbt`, `loom`, `miri`, `asan`, or `diff`.

## Database development

Integration tests start isolated PostgreSQL 17 and Valkey 8.1 containers via
Docker. Without Docker, set `OBSR_TEST_DATABASE_URL` to a PostgreSQL test role
with `CREATEDB` and access to the `postgres` maintenance database, and set
`OBSR_TEST_REDIS_URL` to a Valkey test service. Do not use production services.
When testing `obsr-db` by itself, enable `--features testing,redis`.
The TLS fixtures require Docker to control the server's CA and authentication.
The PostgreSQL TLS test skips when `OBSR_TEST_DATABASE_URL` is set; the Valkey
TLS test skips when `OBSR_TEST_REDIS_URL` is set. With Docker enabled, run the
Valkey TLS test using `cargo test -p obsr-db --features testing,redis --test redis_tls`.

After adding a migration or changing a checked SQL query, install `sqlx-cli`
0.9.1 and point `DATABASE_URL` at a disposable PostgreSQL 17 database:

```sh
OBSR__DATABASE__URL=postgres://postgres@127.0.0.1:5432/obsr \
  OBSR__DATABASE__SSL_MODE=disable cargo run --locked -p obsr-admin -- migrate
SQLX_OFFLINE=false cargo sqlx prepare --workspace -- --all-targets --all-features
SQLX_OFFLINE=false cargo sqlx prepare --workspace --check -- --all-targets --all-features
```

Commit the regenerated `.sqlx/` metadata. In a deployment, use
`obsr-admin migrate --config /etc/obsr/admin.yaml` and supply the password via
`database.password_file`, not in `database.url`. Use `--status` to inspect
pending migrations without applying them. Keep the default `verify-full` for
remote servers and set `database.ssl_root_cert_file` for a private CA.
Only disposable local services should use `database.ssl_mode: disable`.
PostgreSQL listeners and session advisory locks require a direct connection
or a session pooler, not a transaction pooler.

### Upgrade search on an existing database

1. As the migration role, run
   `obsr-admin search preflight --config /etc/obsr/admin.yaml`. This reads the
   catalog without installing anything. Missing search indexes are expected
   before the upgrade; resolve unavailable `pg_trgm`, insufficient install
   privileges, and invalid indexes before continuing. If an authorized role
   preinstalls `pg_trgm`, its `gin_trgm_ops` operator class must be on the
   migration role's search path.
2. Run `obsr-admin migrate --config /etc/obsr/admin.yaml`, then rerun preflight
   and confirm the search indexes are valid. If a concurrent index build was
   interrupted, verify that no migration is still running and that the index
   is invalid. Follow the corresponding migration's `DROP INDEX CONCURRENTLY`
   recovery instruction and rerun `migrate`; do not drop a valid index.
3. Run `obsr-admin search backfill --config /etc/obsr/admin.yaml --batch-size 250`.
   A restart resumes the last committed batch. This queues versioned requests
   on `search.backfill.v1`; only the projection workers with source and
   publication volume access can complete them. `Pending` and `Completed`
   describe current versions when scanned, including empty projections in
   `Completed`. `Stale` counts superseded requests still active when their
   task ID was scanned. Queuing a request does not count as completion.
   All counts are progress observations, not a readiness check: a new HEAD
   or snapshot can appear behind the cursor even when `Pending` is zero.
4. Upgrade `repostore` first, then `scheduler`, so new build files get
   provenance at import. Let jobs scheduled before the upgrade drain.
   Keep the old publisher running for withdrawals. On each repository
   volume, run `obsr-backend publisher --check-search-provenance` with the
   publisher's configuration. If the check reports missing or conflicting
   evidence, rebuild and publish the affected packages or withdraw their
   old results through the existing controls. Do not edit sealed snapshots.
   Drain the old publishers and run the check again on every shard before
   starting the new publisher. Never run old and new publishers concurrently
   against the same volume.
   Deploy `srcstore` on all source shards and let the consumers process the
   queue. Run another backfill sweep to pick up changes behind the checkpoint
   or retry requests that did not complete. A served v1 snapshot whose files
   have matching build receipts can be backfilled in place without another
   build or publication. Only metadata present in that snapshot is indexed.
5. For cutover, pause and drain writes that change source HEADs, publication
   pointers or which objects are live. Keep projection consumers running.
   With a single backfill operator, finish any interrupted sweep, then run
   `search backfill` again from the beginning. If anything is pending, let
   consumers complete it and repeat full sweeps until one started and
   finished under the write pause reports `Pending: 0`. Only then enable
   search readers and resume writes. If writes resume early, repeat this
   cutover before exposing volume-backed results.

## Observability

Initialize stderr logging once per process through `obsr-telemetry`. Explicit
log filters take precedence over `RUST_LOG`; stdout remains available for CLI
output. Libraries emit events and metrics without installing global state.

Use metric names of the form `obsr_<component>_<name>_<unit>`; do not use project
names, package names, or usernames as labels. Keep `/livez`, `/readyz`, and
`/metrics` on an internal admin listener (conventional port 9464), not on the
public Gateway. Workers should bind this listener to loopback by default.
Liveness reports that the server is running; readiness reports whether its
registered dependencies are usable.
