# kind RPM lifecycle

Use a disposable Linux x86_64 runner. **The run deletes `obsr-e2e:hello` and
`obsr-e2e:base` before recreating them.** The test-only Helm overlay maps the
`obsr-ci` client to `obsr-e2e` and grants Admin to `obsr-bots`. Never install it
on a shared cluster. The worker uses nested Podman in a privileged pod; the
storage shards use the kind local-path provisioner.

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

## Interpret a run

The runner uploads the locked Leap build root, commits the hello sources twice,
waits for a build of the current `srcmd5`, checks the RPM and repository
signatures, then installs and runs version 2.0 in Leap and Fedora containers.
Python osc reads back source and build data using a private Bearer configuration;
Rust osc checks the Python working copy. The smoke replay compares `/about`
against the committed upstream baseline.

`pending.toml` lists missing upstream capabilities. A marked failure is `xfail`;
only dependent checks are `skipped`. A marked success is `xpass` and emits a
warning. Remove its entry when the corresponding API or service is available.
The signer and publisher remain disabled until their chart templates land.
To require all checks, pass `--pending` with an empty TOML file. Exit codes are
0 for no unexpected failures, 1 for a failed check and 2 for configuration or
harness errors. An `xfail` is not evidence of a working build or installation.

On a missing locked RPM, run `bash crates/obsr-compat-qa/e2e/scripts/refresh-base-lock.sh`
and review the resulting package and checksum changes before committing. Use
`cargo test --locked -p obsr-compat-qa --test e2e_mock` for the offline CLI
scenarios; they do not start kind or install packages.
