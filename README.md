# OBSR

OBSR is a Rust rewrite of SUSE Open Build Service: the build backend and
worker, web API and UI, and `osc` CLI. PostgreSQL is the only supported
database backend.

- `crates/`: shared models and persistence, backend, worker, API, CLI and
  compatibility test crates.
- `xtask/`: development tools, including the dependency boundary check.
- `webui/`: Web UI.
- [`deploy/helm/obsr/`](deploy/helm/obsr/): Helm chart.
- [`deploy/kind/`](deploy/kind/): local Kubernetes development environment.

## Quickstart

From the repository root, with the [quickstart prerequisites](docs/quickstart.md#prerequisites):

```sh
deploy/kind/obsr-kind.sh quickstart
```

Follow the [quickstart](docs/quickstart.md) to submit a package, inspect its
build, and install the signed RPM. The prototype is for a disposable local
kind cluster, not production. It builds spec-based RPMs on `x86_64` only.
The Web UI supports browsing and editing metadata and project configuration;
submit source files with `osc`.

## Development

With [rustup](https://rustup.rs/), run `cargo build --workspace --locked` and
`cargo test --workspace --locked`. See [CONTRIBUTING.md](CONTRIBUTING.md) for
the other checks and contribution guidelines.

## License

OBSR source code is licensed under GPL-2.0-or-later. See [LICENSE](LICENSE).
Vendored third-party source keeps its own license, for example libsolv in
[`crates/obsr-solv-sys/vendor/libsolv`](crates/obsr-solv-sys/vendor/libsolv)
(BSD-3-Clause).
Because the dependency graph includes Apache-2.0 components, distributed
binaries are provided under GPL-3.0-or-later.
