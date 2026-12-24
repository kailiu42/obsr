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

For qualified Linux RPM targets, `osc build` uses the local native builder.
It defaults to rootless Podman only when the source package's effective
isolation policy permits it. Use `--backend kvm` to require a VM. Native
execution requires replay evidence for the exact executable and backend
profile; without it, automatic selection stays on the legacy path and an
explicit `--backend` is rejected.

An online native build records verified inputs and the effective isolation
policy for `osc build --offline`. The offline build does not recheck policy
over the network; run online after policy or inputs change. `osc chroot`
reenters the last registered working root, or the one selected with `--root`,
without downloading inputs. Native Podman requires a preloaded digest-pinned
image, a verified `obsr-builder-runner`, and a dedicated size-capped filesystem
with reflinks. KVM requires reflink-capable storage and independently signed
boot components for the native host architecture. Set
`OBSR_NATIVE_KVM_BUNDLE` to the parent of these v2 directories:

- `runner/`: `runner.newc`, `manifest.json`, `manifest.ed25519`, `notices`
- `fallback/`: `kernel`, `initrd`, `manifest.json`, `manifest.ed25519`, `notices`

Set `OBSR_NATIVE_KVM_PUBLIC_KEY` to the trusted 64-digit hexadecimal Ed25519
public key itself, not a path. Local KVM verifies both signed components and
boots the fixed kernel and initrd from `fallback/`. It does not use a project
`VMinstall: kernel-obs-build` package as a boot input or require a UEFI image.

To migrate a v1 bundle or replace components, prepare a complete v2 directory
with valid signed files, then point `OBSR_NATIVE_KVM_BUNDLE` at it. A different
boot profile cannot reuse the old build root or offline snapshot. Update the
replay evidence for the executable and new profile, run
`osc build --backend kvm --clean REPO ARCH` online for the same target, then run
`osc chroot`. If a component fails verification, restore valid signed files
first; `--clean` does not bypass verification.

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
