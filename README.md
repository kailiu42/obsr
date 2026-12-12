# OBSR

OBSR is a Rust rewrite of SUSE Open Build Service: the build backend and
worker, web API and UI, and `osc` CLI. PostgreSQL is the only supported
database backend.

The repository contains the initial workspace and CI. The build service is
not available to deploy yet.

- `crates/`: shared models and persistence, backend, worker, API, CLI and
  compatibility test crates.
- `xtask/`: development tools, including the dependency boundary check.
- `webui/`: Web UI.
- [`deploy/helm/obsr/`](deploy/helm/obsr/): Helm chart.
- [`deploy/kind/`](deploy/kind/): local Kubernetes development environment.

With [rustup](https://rustup.rs/), run `cargo build --workspace --locked` and
`cargo test --workspace --locked`. See [CONTRIBUTING.md](CONTRIBUTING.md) for
the other checks and contribution guidelines.

OBSR source code is licensed under GPL-2.0-or-later. See [LICENSE](LICENSE).
Vendored third-party source keeps its own license, for example libsolv in
[`crates/obsr-solv-sys/vendor/libsolv`](crates/obsr-solv-sys/vendor/libsolv)
(BSD-3-Clause).
Because the dependency graph includes Apache-2.0 components, distributed
binaries are provided under GPL-3.0-or-later.
