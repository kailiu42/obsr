# OBSR release packages

Download the assets from the [official GitHub Releases](https://github.com/kailiu42/obsr/releases)
for the version you intend to install. There are eight assets, not counting
GitHub's automatically generated source archives. `<version>` omits the `v` in
the tag.

| Asset | Contents |
| --- | --- |
| `obsr-worker-<version>-x86_64.tar.gz` | Worker, systemd units, example configuration, licenses |
| `obsr-worker-<version>-aarch64.tar.gz` | Same, for Arm64 |
| `obsr-osc-<version>-x86_64.tar.gz` | `osc` CLI and licenses |
| `obsr-osc-<version>-aarch64.tar.gz` | Same, for Arm64 |
| `obsr-native-runner-<version>-x86_64.tar.gz` | Native KVM runner overlay, notices, license and source inventory |
| `obsr-native-runner-<version>-aarch64.tar.gz` | Same, for Arm64 |
| `SHA256SUMS` | SHA-256 digests for exactly the six archives |
| `obsr-<version>.sigstore.json` | SLSA build provenance for all six archives and `SHA256SUMS` |

Each archive has one top-level directory named after the asset without
`.tar.gz`. Its `MANIFEST.json` records the package, architecture, version,
repository, tag, commit, file digests, and `glibc` floor. For `obsr-worker`
and `osc`, the floor comes from the pinned SUSE BCI 16.1 builder; use the value
in the verified manifest rather than assuming a version. On the target
Linux host, `uname -m` must match the archive architecture and
`getconf GNU_LIBC_VERSION` must report glibc at least as new as that floor.
The runner is a guest overlay, not a host binary; its `glibc` field is `null`.

## Verify before unpacking

Obtain the exact tag and full commit SHA independently of the downloaded
files, such as from your deployment's approved release record or by resolving
the protected tag in a trusted checkout. Use the commit the tag points to,
not the tag object ID. On a connected verification machine, prepare Sigstore
trust material with `gh attestation trusted-root > trusted_root.jsonl`; transfer
it to the offline host through your trusted configuration channel. Do not
take the trusted root from the release or an untrusted mirror.

To download the complete set with GitHub CLI on a connected host, set `tag`
to the approved tag and run this in an empty directory:

```bash
gh release download "$tag" --repo kailiu42/obsr \
  --pattern "obsr-*-${tag#v}-*.tar.gz" \
  --pattern SHA256SUMS --pattern "obsr-${tag#v}.sigstore.json"
```

In a fresh private download directory, put the eight assets and use Bash with
GNU coreutils and a recent GitHub CLI. Set `tag` and `commit` to the approved
values before running these commands. Stop on any mismatch or verification
error; do not unpack partially verified downloads.

```bash
set -euo pipefail
export LC_ALL=C
repo=kailiu42/obsr
version=${tag#v}
bundle="obsr-$version.sigstore.json"
trusted_root=/secure/path/trusted_root.jsonl

archives=()
for name in obsr-native-runner obsr-osc obsr-worker; do
  for arch in aarch64 x86_64; do
    archives+=("$name-$version-$arch.tar.gz")
  done
done

# Verify each subject against the same offline bundle and identity policy.
for asset in SHA256SUMS "${archives[@]}"; do
  gh attestation verify "$asset" --bundle "$bundle" \
    --custom-trusted-root "$trusted_root" --repo "$repo" \
    --source-ref "refs/tags/$tag" --source-digest "$commit" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --signer-digest "$commit" --deny-self-hosted-runners \
    --predicate-type https://slsa.dev/provenance/v1
done

# Compare the whole checksum file, not just whichever rows it lists.
sha256sum -- "${archives[@]}" | cmp -- SHA256SUMS -
```

The checksum comparison rejects missing, extra, duplicate, malformed, and
incorrect rows. The bundle itself is verified by `gh`, not listed in
`SHA256SUMS`. To also check archive layout and manifests with the repository
tool, use `verify.py release` from the trusted checkout as described below,
with the bundle outside the package directory.

## Install on Linux

Unpack the matching, verified archives into a private staging directory,
never directly into `/`. Protect the staged files from modification between
verification and installation. Check the host architecture and glibc
against the manifests before running the binaries. For example, from the
verified download directory on the target host:

```bash
arch=$(uname -m)
stage=$(mktemp -d)
for name in obsr-worker obsr-osc obsr-native-runner; do
  tar --no-same-owner --no-same-permissions \
    -xzf "$name-$version-$arch.tar.gz" -C "$stage"
done
```

Use root-owned, trusted local destinations and install only the components
needed on this host:

| Archive path | Host destination | Mode |
| --- | --- | --- |
| `bin/obsr-worker` | `/usr/bin/obsr-worker` | `0755` |
| `systemd/obsr-worker.service` | `/etc/systemd/system/obsr-worker.service` | `0644` |
| `systemd/obsr-worker@.service` | `/etc/systemd/system/obsr-worker@.service` | `0644` |
| `worker.example.yaml` | `/etc/obsr/worker.yaml` or `/etc/obsr/worker-<instance>.yaml`, initial config only | `0644` |
| `bin/osc` | `/usr/local/bin/osc` | `0755` |
| `native-runner.cpio` | `/usr/lib/obsr/native-runner.cpio` | `0644` |

Keep the manifests, licenses and notices with the package or your deployment
records. Do not overwrite an existing worker configuration, drop-ins, or
credentials. `/usr/local/bin/osc` may take precedence over a distro-managed
Python `osc` on `PATH`; call `/usr/bin/osc` explicitly to keep using that
client. See the [systemd worker guide](../worker/README.md#single-worker)
for host dependencies, pools, config validation and service startup.

For native KVM only, provision the matching, distro-verified
`kernel-obs-build` kernel and its guest-safe base initrd separately, at
`/boot/kernel.obs.guest` and `/boot/initrd.obs.guest` (both `0644`). Neither is
in the OBSR release. Do not substitute the current host's generic kernel and
initrd, which can contain host-specific state or secrets. Explicitly configured
paths are also allowed for a dedicated, matched guest pair. The runner and
both boot files must be absolute, regular, non-symlink paths on trusted local
mounts; they and all ancestors, including `/`, must be owned by UID 0 and
not writable by group or others.

Use same-directory renames so neither the worker nor local `osc` can open a
partially copied file. From a root Bash shell, create missing directories
such as `/usr/lib/obsr` and `/etc/obsr` as `root:root` mode `0755`.
For each file in the table (and any separately provisioned boot files),
use the following procedure with the verified source and final destination:

```bash
atomic_install() (
  set -euo pipefail
  src=$1 dest=$2 mode=$3
  tmp=$(mktemp -- "${dest%/*}/.${dest##*/}.XXXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  install -o root -g root -m "$mode" -- "$src" "$tmp"
  mv -fT -- "$tmp" "$dest"
)

# The current directory contains the verified, unpacked packages.
arch=$(uname -m)
atomic_install "obsr-native-runner-$version-$arch/native-runner.cpio" \
  /usr/lib/obsr/native-runner.cpio 0644
```

### Upgrade or roll back

1. Keep the previous verified packages, matching runner and dedicated boot
   pair, systemd units, and compatible configuration available. Verify the
   target release before taking workers offline.
2. Stop the affected worker units with `systemctl stop` and let them drain
   before replacing files. Drain **all** instances sharing the binary or
   runner. Quiesce local native `osc` builds using the same boot files.
3. Install the selected version's files using same-directory renames while
   the consumers are stopped. A rename is atomic for one file, not a whole
   group: keep consumers stopped until the binary, units, runner and any
   changed boot pair are all in place. Reapply only the required config
   changes and run `systemctl daemon-reload` after replacing a unit.
4. Validate every config with `obsr-worker config validate --config PATH`,
   start the units, and confirm their private `/readyz` endpoints before
   restoring traffic. Apply the
   [native KVM rollout and dispatcher order](../worker/README.md#native-kvm-boot-policy)
   for native workers. For local KVM, follow the
   [replay and clean-build instructions](../../README.md#quickstart) if the
   executable or boot profile changes.

To roll back, repeat the drain, restore the previous verified matching files
and compatible config as a set, reload systemd, and validate readiness
again. Do not restore an old runner alone alongside an unverified combination
of worker, kernel, and initrd.

## Build and verify locally

Run from a clean checkout on each native Linux architecture (`x86_64` and
`aarch64`) with Docker Buildx, Git, and Python 3.11 or later. Use a new output
directory for each build. This creates unsigned packages; it does not
publish or create an attestation.

```bash
set -euo pipefail
arch=$(uname -m)
commit=$(git rev-parse HEAD)
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
repo=kailiu42/obsr
tag="v$version"
path=$(mktemp -d)
metadata=(--arch "$arch" --version "$version" --repo "$repo" --tag "$tag" --commit "$commit")

bash crates/obsr-guest-agent/bundle/build.sh --arch "$arch" --out "$path/runner"
docker buildx build -f deploy/container/Containerfile \
  --build-arg "OBSR_GIT_COMMIT=${commit:0:12}" --target release-binaries \
  --output "type=local,dest=$path/binaries" .
python3 deploy/release/package.py "${metadata[@]}" \
  --mtime "$(git show -s --format=%ct "$commit")" \
  --binaries "$path/binaries" --runner "$path/runner" --out "$path/packages"
python3 deploy/release/verify.py package "${metadata[@]}" "$path/packages"
```

CI also executes the unpacked worker and CLI in the Containerfile's
`release-smoke` image, which has the builder's glibc. To verify both
architectures together, copy all six archives for the same commit to one
otherwise empty directory:

```bash
release_dir=/path/to/six-archives
(cd "$release_dir" && export LC_ALL=C && sha256sum -- *.tar.gz > SHA256SUMS)
python3 deploy/release/verify.py release \
  --version "$version" --repo "$repo" --tag "$tag" --commit "$commit" \
  "$release_dir"
```

For the published set, use its downloaded `SHA256SUMS` unchanged and add
`--bundle /path/to/obsr-<version>.sigstore.json` before `"$release_dir"` to
check provenance from the local bundle as well as archive layout and digests.
Keep the bundle outside `release_dir`. On a disconnected host, use the
explicit `gh` procedure above with pre-provisioned trust material.

## Maintainer setup before the first official release

- In GitHub **Settings → Rules → Rulesets**, activate a tag ruleset matching
  `v*.*.*`. Limit tag creation to approved release managers and prevent
  updates and deletions. If using separate rulesets to grant creation
  bypass, do not bypass the protections that prevent tag moves or deletions.
  The workflow rejects unprotected tags.
- In repository **Settings → Releases**, enable
  [release immutability](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes).
  This applies to future releases only. Once configured, the workflow
  uploads and checks all eight assets on a draft before publishing it.
- Push a new `vMAJOR.MINOR.PATCH` tag for the intended commit on `main`.
  The version must match both the Cargo workspace version and Helm chart
  `appVersion`. The workflow refuses to overwrite an existing draft or
  published release. If a failed run left an unpublished draft, a maintainer
  must review it and remove it before rerunning the failed publication.
  Correct a published release under a new version; do not move its tag.
