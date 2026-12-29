# OBSR release packages

Download the assets from the [official GitHub Releases](https://github.com/kailiu42/obsr/releases)
for the version you intend to install. Each release has five assets, not
counting GitHub's automatically generated source archives. `<version>` omits
the `v` in the tag, and `<arch>` is `x86_64` or `aarch64`. For an older
release with a different inventory, use the guide from that tag.

| Asset | Contents |
| --- | --- |
| `obsr-worker-<version>-<arch>.tar.gz` (one per architecture) | Worker, systemd units, example configuration, licenses |
| `obsr-osc-<version>-<arch>.tar.gz` (one per architecture) | `osc` CLI and licenses |
| `SHA256SUMS` | SHA-256 digests for all four archives |

Each archive has one top-level directory named after the asset without
`.tar.gz`. Its `MANIFEST.json` records the package, architecture, version,
repository, tag, commit, file digests, and `glibc` floor. The floor comes
from the pinned SUSE BCI 16.1 builder; use the value in the verified manifest
rather than assuming a version. On the target Linux host, `uname -m` must
match the archive architecture and `getconf GNU_LIBC_VERSION` must report
glibc at least as new as that floor.

## Verify before unpacking

Obtain the exact tag and full commit SHA independently of the downloaded
files, such as from your deployment's approved release record or by resolving
the protected tag in a trusted checkout. Use the commit the tag points to,
not the tag object ID. Set `tag` and `commit` to those approved values and
`verifier` to the absolute path to `deploy/release/verify.py` in a trusted
checkout at that commit. Use Bash, GNU coreutils, Python 3.11 or later, and
a recent GitHub CLI (authenticated on the connected machine). Stop on any
mismatch or verification error; do not unpack partially verified downloads.

Use these settings on each verification machine:

```bash
set -euo pipefail
repo=kailiu42/obsr
version=${tag#v}
identity=(--version "$version" --repo "$repo" --tag "$tag" --commit "$commit")
predicate=https://slsa.dev/provenance/v1
```

### Download packages and provenance

On a connected machine:

```bash
release_dir=$(mktemp -d)
materials=$(mktemp -d)

gh release download "$tag" --repo "$repo" --dir "$release_dir" \
  --pattern "obsr-osc-$version-*.tar.gz" \
  --pattern "obsr-worker-$version-*.tar.gz" \
  --pattern SHA256SUMS

# The same attestation covers SHA256SUMS and all four archives.
(cd "$materials" && gh attestation download "$release_dir/SHA256SUMS" \
  --repo "$repo" --predicate-type "$predicate")
digest=$(sha256sum -- "$release_dir/SHA256SUMS")
bundle="$materials/sha256:${digest%% *}.jsonl"
```

There is no Sigstore bundle release asset. `gh attestation download` writes
a digest-named JSONL bundle in its working directory. Keep that bundle
outside the package directory. If downloading only the target architecture's
packages, replace the `*` in both patterns with `x86_64` or `aarch64`; still
download the original `SHA256SUMS` and its attestation.

### Verify the complete release on a connected host

```bash
python3 "$verifier" release "${identity[@]}" --bundle "$bundle" "$release_dir"
package_dir=$release_dir
```

The verifier requires exactly the four archives and `SHA256SUMS`. It checks
the full checksum inventory, archive contents and manifests, and the signed
subject names and digests for all five files. The attestation must come
from the GitHub-hosted release workflow at the same tag and full commit.

### Verify offline or verify only the selected architecture

Prepare Sigstore trust material on a connected machine with
`gh attestation trusted-root > trusted_root.jsonl`. For offline verification,
provision that trusted root through a trusted configuration channel, not
from the release or a mirror. Transfer the packages and downloaded bundle,
keeping the bundle outside the package directory. Set `release_dir`,
`bundle`, and `trusted_root` to their locations on the verification host.
Use the same approved tag and commit as above. The following function
verifies a signed subject without consulting GitHub:

```bash
trusted_root=/secure/path/trusted_root.jsonl
verify_subject() {
  gh attestation verify "$1" --bundle "$bundle" \
    --custom-trusted-root "$trusted_root" --repo "$repo" \
    --source-ref "refs/tags/$tag" --source-digest "$commit" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --signer-digest "$commit" --deny-self-hosted-runners \
    --predicate-type "$predicate"
}
```

If all release files are present, verify the full checksum inventory and
all five signed subjects:

```bash
python3 "$verifier" release "${identity[@]}" "$release_dir"
verify_subject "$release_dir/SHA256SUMS"
for arch in x86_64 aarch64; do
  for name in obsr-osc obsr-worker; do
    verify_subject "$release_dir/$name-$version-$arch.tar.gz"
  done
done
package_dir=$release_dir
```

If only one architecture's archives are present, verify the attested
checksum file and both selected archives. Compare their digests to the
corresponding rows without editing `SHA256SUMS`. Then check both packages
with the repository verifier. Set `arch` to the target host's `uname -m`
(`x86_64` or `aarch64`), not necessarily the verifier's:

```bash
verify_subject "$release_dir/SHA256SUMS"
package_dir=$(mktemp -d)
for name in obsr-osc obsr-worker; do
  asset="$name-$version-$arch.tar.gz"
  cp -- "$release_dir/$asset" "$package_dir/"
  verify_subject "$package_dir/$asset"
  row=$(cd "$package_dir" && sha256sum -- "$asset")
  test "$(grep -Fxc -- "$row" "$release_dir/SHA256SUMS")" -eq 1
done
python3 "$verifier" package "${identity[@]}" --arch "$arch" "$package_dir"
```

`verify.py package` expects only the two archives for the selected
architecture. This procedure verifies the files you will install, not the
absent archives; use complete-release verification to check all five subjects.

## Install on Linux

Unpack the matching, verified archives into a private staging directory,
never directly into `/`. Protect the staged files from modification between
verification and installation. With `package_dir` pointing to the verified
packages on the target host:

```bash
arch=$(uname -m)
stage=$(mktemp -d)
for name in obsr-worker obsr-osc; do
  tar --no-same-owner --no-same-permissions \
    -xzf "$package_dir/$name-$version-$arch.tar.gz" -C "$stage"
done
```

Check the host architecture and glibc against the manifests before running
the binaries. Use root-owned, trusted local destinations and install only
the components needed on this host:

| Archive path | Host destination | Mode |
| --- | --- | --- |
| `bin/obsr-worker` | `/usr/bin/obsr-worker` | `0755` |
| `systemd/obsr-worker.service` | `/etc/systemd/system/obsr-worker.service` | `0644` |
| `systemd/obsr-worker@.service` | `/etc/systemd/system/obsr-worker@.service` | `0644` |
| `worker.example.yaml` | `/etc/obsr/worker.yaml` or `/etc/obsr/worker-<instance>.yaml`, initial config only | `0644` |
| `bin/osc` | `/usr/local/bin/osc` | `0755` |

Keep the manifests, licenses and notices with the package or your deployment
records. Do not overwrite an existing worker configuration, drop-ins, or
credentials. `/usr/local/bin/osc` may take precedence over a distro-managed
Python `osc` on `PATH`; call `/usr/bin/osc` explicitly to keep using that
client. See the [systemd worker guide](../worker/README.md#single-worker)
for pools, credentials, config validation, and service startup.

Pure native KVM needs host QEMU for the matching architecture
(`qemu-system-x86_64` or `qemu-system-aarch64`) and access to `/dev/kvm`
and `/dev/vhost-vsock`. Native workers also need delegated cgroup v2
`cpu` and `memory` controllers; local KVM builds need reflink-capable
storage. Pure native KVM does not require a separate runner cpio, host
obs-build, or host-installed guest boot files. The guest kernel and initrd
come from the project's verified, architecture-matched `VMinstall` inputs,
for example a `kernel-obs-build` guest RPM. A guest agent supplied by the
project takes precedence over the agent embedded in the binaries. Use KVM
only for projects you trust to boot guest code. Follow the
[native worker configuration guide](../worker/README.md#native-kvm-boot-policy)
or [local KVM guide](../../README.md#local-kvm-builds). Legacy obs-build
workers and mixed rollout workers still need their legacy executor's host
dependencies.

Use same-directory renames so neither the worker nor local `osc` can open a
partially copied file. From a root Bash shell, create missing directories
such as `/etc/obsr` as `root:root` mode `0755`. For each file in the table,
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
atomic_install "obsr-worker-$version-$arch/bin/obsr-worker" \
  /usr/bin/obsr-worker 0755
```

### Upgrade or roll back

1. Keep the previous verified packages for this architecture, their
   manifests and licenses, systemd units, and compatible configuration
   available. Verify the target release before taking workers offline.
2. Stop the affected worker units with `systemctl stop` and let them drain
   before replacing files. Drain **all** instances sharing the worker
   binary. Quiesce local builds before replacing `osc`.
3. Install the selected version's files using same-directory renames while
   consumers are stopped. A rename is atomic for one file, not a whole
   group: keep consumers stopped until the matching binaries and service
   units are in place. Reapply only the required config changes and run
   `systemctl daemon-reload` after replacing a unit.
4. Validate every config with `obsr-worker config validate --config PATH`,
   start the units, and confirm their private `/readyz` endpoints before
   restoring traffic. Follow the
   [native KVM configuration and dispatcher order](../worker/README.md#native-kvm-boot-policy)
   for native workers. For local KVM, follow the
   [replay and clean-build instructions](../../README.md#local-kvm-builds) if the
   executable or boot profile changes.

To roll back, repeat the drain, restore the previous verified binaries,
units, and compatible config as a set, reload systemd, and validate readiness
again. If the target version uses a different boot or executor configuration,
follow that version's release guide and worker rollout order before
restoring traffic.

## Build and verify locally

Run from a clean checkout on native Linux `x86_64` or `aarch64` with Docker
Buildx, Git, and Python 3.11 or later. Use a new output directory for each
build. The **Release packages** workflow can also be run manually to build
and verify unsigned packages using the workspace version. Neither method
publishes a release or creates an attestation.

```bash
set -euo pipefail
arch=$(uname -m)
case "$arch" in
  x86_64) platform=linux/amd64 ;;
  aarch64) platform=linux/arm64 ;;
  *) printf 'Unsupported architecture: %s\n' "$arch" >&2; exit 1 ;;
esac
commit=$(git rev-parse HEAD)
version=$(python3 -c 'import tomllib; print(tomllib.load(open("Cargo.toml", "rb"))["workspace"]["package"]["version"])')
repo=kailiu42/obsr
tag="v$version"
path=$(mktemp -d)
identity=(--version "$version" --repo "$repo" --tag "$tag" --commit "$commit")

docker buildx build -f deploy/container/Containerfile --platform "$platform" \
  --build-arg "OBSR_GIT_COMMIT=${commit:0:12}" --target release-binaries \
  --output "type=local,dest=$path/binaries" .
python3 deploy/release/package.py "${identity[@]}" --arch "$arch" \
  --mtime "$(git show -s --format=%ct "$commit")" \
  --binaries "$path/binaries" --agent "$path/binaries/obsr-guest-agent" \
  --out "$path/packages"
python3 deploy/release/verify.py package "${identity[@]}" --arch "$arch" "$path/packages"
```

The `release-binaries` export contains `/obsr-guest-agent`, `/bin`,
`/licenses`, and `/builder-glibc-version`, relative to the export root.
CI also executes the unpacked worker and CLI in the Containerfile's
`release-smoke` image, which has the builder's glibc.

To assemble a complete unsigned release, build both architectures from the
same commit. Put each pair of archives in its respective input directory,
`release-x86_64` or `release-aarch64`, under a clean incoming directory.
`collect` checks the input, creates or uses an empty release directory, and
generates its `SHA256SUMS`:

```bash
incoming=/path/to/incoming
release_dir=/path/to/new/release-directory
python3 deploy/release/verify.py collect "${identity[@]}" --out "$release_dir" "$incoming"
python3 deploy/release/verify.py release "${identity[@]}" "$release_dir"
```

For a published set, do not regenerate `SHA256SUMS`. Use the unchanged
downloaded file and follow [release verification](#verify-before-unpacking).

## Maintainer setup before the first official release

- In GitHub **Settings → Rules → Rulesets**, activate a tag ruleset matching
  `v*.*.*`. Limit tag creation to approved release managers and prevent
  updates and deletions. If using separate rulesets to grant creation
  bypass, do not bypass the protections that prevent tag moves or deletions.
  The workflow rejects unprotected tags.
- In repository **Settings → Releases**, enable
  [release immutability](https://docs.github.com/en/code-security/how-tos/secure-your-supply-chain/establish-provenance-and-integrity/prevent-release-changes).
  This applies to future releases only. Once configured, the workflow
  uploads and checks all five assets on a draft before publishing it.
- Push a new `vMAJOR.MINOR.PATCH` tag for the intended commit on `main`.
  The version must match both the Cargo workspace version and Helm chart
  `appVersion`. The workflow refuses to overwrite an existing draft or
  published release. If a failed run left an unpublished draft, a maintainer
  must review it and remove it before rerunning the failed publication.
  Correct a published release under a new version; do not move its tag.
