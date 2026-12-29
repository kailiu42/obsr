# OBSR agent guide

Use this file to find the owning code, observe repository constraints, and
choose local checks. See [CONTRIBUTING.md](CONTRIBUTING.md) for PR and CI details.

## Workspace Map

The root [`Cargo.toml`](Cargo.toml) defines the Rust workspace. Domain names are
not always crate names. Use [`architecture.toml`](architecture.toml) for the
complete ownership and dependency rules; coordinate changes across domains.

| Domain or area | Location and responsibility |
| --- | --- |
| `obsr-data-db` | `crates/obsr-model` owns shared models; `crates/obsr-db` owns persistence and migrations. |
| `obsr-backend-core` | `crates/obsr-backend` is the API-facing facade; `crates/obsr-backend-server` hosts control-plane services. |
| Backend services | `crates/obsr-source` and `crates/obsr-repostore` manage source revisions and repository state; `crates/obsr-scheduler` and `crates/obsr-dispatcher` schedule and dispatch jobs. `crates/obsr-publisher` and `crates/obsr-signer` publish and sign artifacts. |
| `obsr-builder` | `crates/obsr-builder` owns native build execution and isolation. |
| `obsr-worker` | `crates/obsr-worker` is the worker daemon: it takes dispatched jobs and runs builds. |
| `obsr-api` | `crates/obsr-api` owns HTTP APIs, authentication, authorization, and request workflows. |
| `obsr-webui` | `webui/` contains the frontend; `crates/obsr-webui` serves it. |
| `obsr-osc` | `crates/obsr-osc` is the Rust CLI; `crates/obsr-osc-core` provides shared client logic. |
| `obsr-compat-qa` | `crates/obsr-compat-qa` holds black-box contract and regression tests through HTTP and CLI. |
| Tooling and operations | `xtask/` contains repo checks; `deploy/` contains deployment configuration and runbooks. |

## Hard Rules

- **Control-plane artifacts, deployment hosts, and PR CI: `x86_64` only**
  (Debian `amd64`). This applies to services such as `obsr-scheduler`,
  `obsr-srcserver`, `obsr-dispatcher`, `obsr-api`, and `obsr-webui`.
  Control-plane business data, dependency resolution, `repoarch` mappings
  (such as `aarch64` ↔ `arm64`), and worker routing must remain
  architecture-agnostic. Do not restrict them to `x86_64`.
- **Worker and builder: multiple build target architectures.** Design
  `obsr-worker` and `obsr-builder` for multiple targets. Implement and release
  non-`x86_64` executors as needed when corresponding hardware nodes are
  onboarded. Release `obsr-osc` for the platforms developers need.
- **Rust `osc` only.** Maintain `obsr-osc`; do not add online compatibility
  for upstream Python `osc` or write adapters for it.
- **Yocto follows native BitBake behavior.** Do not add OBSR-specific
  behavior where BitBake already defines the result.
- **Native KVM uses the `kernel-obs-build` contract (RFC-0010).** Build the
  boot package within the project using the distribution's native tooling.
  Do not implement an initramfs generator, kernel module dependency solver,
  or host-kernel fallback in the worker or builder.
- **No dual runs against the old build engine.** Use real builds in the
  staging Verify project as the acceptance evidence for build behavior;
  see the [Staging runbook](deploy/staging/README.md).
- **Git and PRs.** Fetch `main` and start a clean topic branch from its latest
  commit. Sign off every commit with `git commit -s` (DCO). Never push
  directly to `main`. `open-build-service` and upstream `osc` are read-only
  reference repositories: do not submit commits or open PRs there.

## Targeted Checks

Run from the repository root using the pinned Rust toolchain. Choose the
affected crates and tests, including relevant callers, rather than repeatedly
running the full workspace suite. For example:

```sh
cargo fmt --all -- --check
cargo clippy --locked -p obsr-builder --all-targets -- -D warnings
cargo test --locked -p obsr-builder
```

Replace `obsr-builder` with the affected crate. For an integration test, add
`--test <target>`; use the same feature flags as CI for gated targets.
See [CI](.github/workflows/ci.yml) for feature flags and job selection.
Run `cargo xtask check-arch` for dependency boundary changes.

For frontend changes, run these from `webui/`; use the Node.js and pnpm
versions specified by the repo, and see `webui/package.json` for scripts:

```sh
pnpm install --frozen-lockfile
pnpm lint
pnpm typecheck
pnpm test
pnpm build
```

Use `pnpm test:e2e` for affected browser flows; see the CI Web UI job for
Playwright setup. Report what you ran in the PR; required CI still applies.

## Architecture SSOT

**RFC-0001 through RFC-0010 in Multica Workspace Docs are the living single
source of truth** for detailed architecture and interface contracts. Consult
the relevant RFC before changing a boundary or contract. This guide is only
an index; it does not duplicate RFC clauses, schemas, or project progress.
