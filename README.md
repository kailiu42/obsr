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

## Linux releases

Official [GitHub Releases](https://github.com/kailiu42/obsr/releases) publish
`obsr-worker` and `osc` archives for Linux `x86_64` and `aarch64`, with
one `SHA256SUMS` covering all four archives. Follow the
[release guide](deploy/release/README.md) to verify checksums and
provenance, check the host glibc floor, and install or roll back the
packages. Native KVM uses the project's verified guest boot inputs; it
does not need a separate runner archive or host-installed guest boot files.

Use the OBSR Rust `osc` release to connect to OBSR. Online compatibility with
the upstream Python `osc` is not guaranteed; OBSR does not block clients based
on their identity. The Rust CLI retains its `oscrc` compatibility, `.osc` v2
working-copy interoperability, and command-line conventions.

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
with reflinks.

### Local KVM builds

The project controls the entire KVM guest, including its kernel and early
userspace. Run KVM builds and reenter their roots only for projects you trust
to boot guest code. The kernel and initrd come from the verified project
`VMinstall` inputs (for example, `VMinstall: kernel-obs-build`). A guest agent
declared by the project or inherited from its configuration takes precedence;
`osc` uses its embedded agent only if no agent is declared. A missing or
invalid required boot input fails the build; KVM failures do not fall back to
Podman.

The Linux host needs QEMU for the host architecture (`qemu-system-x86_64` or
`qemu-system-aarch64` under `/usr/bin`), access to `/dev/kvm` and
`/dev/vhost-vsock`, and reflink-capable storage for the build root. Local KVM
does not require UEFI, host-installed guest boot files, host obs-build, or
a separately installed runner archive.

When migrating from fixed guest boot files, unset these obsolete KVM overrides
before running `osc build` or `osc chroot` with KVM. Even an empty setting is
rejected. Podman is unaffected.

```sh
unset OBSR_NATIVE_KVM_RUNNER OBSR_NATIVE_KVM_FALLBACK_KERNEL \
      OBSR_NATIVE_KVM_FALLBACK_INITRD OBSR_NATIVE_KVM_BUNDLE \
      OBSR_NATIVE_KVM_PUBLIC_KEY
```

To replace an older KVM root or offline snapshot, or after changing boot
components, run `osc build --backend kvm --clean REPO ARCH` online from the
same package checkout for the same target. Make sure the executable and
backend profile have the required replay evidence. An old root is not upgraded
in place; `osc chroot` reenters a compatible registered root using that root's
own frozen boot inputs, not the current online cache.

Offline KVM replay requires a verified snapshot from an online build that
recorded the same boot composition. It never downloads missing inputs, uses
host boot files, or updates the snapshot. If the snapshot lacks a boot identity
or its boot inputs are missing, damaged, or no longer match, repeat the online
clean build for that target. `--clean` does not bypass offline verification or
remove other profiles' roots. To reclaim that space, remove an unused dedicated
root directory when no operation is using it, or use a new `--root` to keep
builds separate.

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
