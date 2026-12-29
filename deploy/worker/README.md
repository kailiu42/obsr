# Run an OBSR worker with systemd

Use a dedicated Linux build host. Install `obsr-worker` and the host tools
for your chosen backend. The systemd examples run as root. Legacy builds
also require obs-build (usually the `build` package on openSUSE). For
official Linux packages, follow the
[release verification and installation guide](../release/README.md) before
installing the worker. The only supported `build.vm_type`
values are `kvm` for production and `podman` for development and end-to-end
testing. For KVM,
enable host virtualization, make `/dev/kvm` available, and install native
QEMU and the filesystem tools for the configured VM disk format. For
Podman, install rootful Podman and an OCI runtime. Per-build cgroups also
require `unshare` and `mount` from util-linux.

Provide a WorkerGateway URL, an OIDC client authorized for workers and
the HTTPS origins serving source inputs, binary inputs and result uploads.
For this deployment the worker only connects outbound on TCP 443 (plus
DNS); it does not accept inbound build traffic. A Gateway or Ingress
fronting storage must support **8 MiB PATCH request bodies** and
**long-running GET requests**. The WorkerGateway needs long-lived gRPC
streams over HTTP/2.

## Worker isolation

For the opt-in Kubernetes Job backend (`kube`), use the
[Pod worker deployment guide](../helm/obsr/docs/k3s-pod-worker.md) instead
of the host and DaemonSet deployment examples below.

Projects without an explicit isolation policy require a VM (`vm`).
KVM workers satisfy the default, including revision 1 workers reporting
`kvm` as their sandbox. Ordinary Podman workers do not. If no worker
matches, jobs stay `scheduled` and the build result has a `details`
message rather than falling back to weaker isolation.

For trusted Podman-only development builds, an administrator must opt in
the relevant projects before upgrading the dispatcher. Use the
[kind command](../kind/README.md#deploy-a-development-worker) only on
managed kind; elsewhere use
`PUT /ui-api/v1/projects/{project}/resource-policy` with a browser
administrator session. See the [upgrade guide](../helm/obsr/README.md#upgrade-for-worker-isolation)
for the request and the migration, repostore, scheduler, dispatcher and
worker rollout order. Do not downgrade to a dispatcher that ignores
isolation policies.

## Recipe check qualification

Ordinary builds leave recipe tests to the tool unless the job freezes them
off. A worker without a qualified native route rejects such jobs rather than
using obs-build's broader `--no-checks`. The server currently routes only RPM
to the native worker profiles; local native builds support all four formats.

After verifying a native profile against RFC-0009 §8, an operator can set
`recipe_check_acceptance` to an absolute path to a protected JSON record. Keep
the failed enabled build (with the marker), successful disabled build (without
the marker and with all packages), and successful enabled build (with the
marker) as separate, reviewable runs of the exact profile. Record their IDs
as `enabled_failure_run`, `disabled_success_run`, and `enabled_success_run`.
The record also needs `capability` (`recipe-check-v1:rpm`), `architecture`,
`isolation`, `profile`, and `image`. For native KVM, use `kvm` and the
rollout boot-composition SHA-256 for both `profile` and `image`. For native
Kubernetes, use the native runtime name, `profile_digest`, and the exact
digest-pinned build image. The record is an operator sign-off on the evidence,
not a substitute for running acceptance. It must be a regular file owned by
root or the worker account and not writable by group or other users.

Absent, invalid, or mismatched records leave the capability off. Removing
the record prevents new admission and lease recovery; disconnected workers
drop the capability from their next Hello. KVM still requires the job's
native rollout route; this setting does not promote a rollout group.

## Yocto workers: KVM or rootless Podman

Use a dedicated worker pool and an unprivileged service account. Delegate the
cgroup v2 `cpu`, `memory`, and `pids` controllers (`Delegate=yes`). Use
`build.vm_type: kvm` for the default `vm` policy or explicit `kvm` isolation.
Yocto KVM uses `/usr/bin/qemu-system-x86_64`, `mke2fs`, and `fallocate`.
Give the service account access to `/dev/kvm` and `/dev/vhost-vsock` and
enable unprivileged user namespaces for virtiofsd. Use a virtiofsd build that
supports `--translate-uid` and `--translate-gid`; set `yocto.virtiofsd` if its
path differs from `/usr/libexec/virtiofsd`.

Install the `manifest.json`, kernel, initramfs, and `rootfs.ext4` produced by
`images/yocto-executor/build.sh` together in a trusted release directory.
Make the directory writable only by the administrator or the worker. To
upgrade, install a new directory and restart the service; never overwrite
the live artifacts in place. Set the digest to the manifest's `oci.digest`.
The daemon verifies each guest file against that manifest before accepting
work and keeps the verified files open. A failed check does not fall back
to Podman.

```yaml
yocto:
  workspace_dir: /srv/obsr/yocto-work
  cache_dir: /srv/obsr/yocto-cache
  trusted_origins: [https://source.example.net]
  cachestore_url: https://cache.example.net
  # cachestore_ca_file: /etc/obsr/ca/cache.crt
  executors:
    scarthgap:
      manifest: /srv/obsr/executors/scarthgap/manifest.json
      digest: 'sha256:<local OCI manifest digest>'
```

For the Podman pool, set `build.vm_type: podman` and replace `manifest` with
`image: localhost/obsr-yocto-executor:scarthgap`. Load the pinned image under
the worker account and use the OCI manifest digest, not the image ID. The
Podman pool can only serve jobs the dispatcher permits to use container
isolation (`any`).

Both backends advertise `yocto` after preflight; do not add it to
`worker.capabilities`. Neither uses `build.obs_build`. The source shard
origins use the existing `storage` TLS settings and the cachestore has its
own trust roots.

Create the cache and workspace directories with mode `0700` on the same local
ext4 or XFS NVMe filesystem, separate from `build.root_dir`. Each attempt gets
a private writable workspace; it cannot write the shared trees or download
mirror. Reserve free space and inodes with `disk_reserve_bytes` and
`min_free_inodes`. Podman disk limits are enforced by sampling, not hard
filesystem quotas. Tune `capacity` for the local disk and memory budget;
when the dispatcher omits a grant, each slot uses its share of that budget.
KVM uses the grant for vCPUs, CPU quota, guest RAM, and disk. It reserves
additional host memory for QEMU and virtiofsd; the disk grant covers both
the disposable ext4 job disk and staging on the host. Guests have no NIC.

## Native RPM/KVM worker

Set `build.native_kvm` to run native RPM builds. Outside an executor rollout,
the worker does not need obs-build and does not dispatch legacy builds:

```yaml
build:
  root_dir: /var/lib/obsr-worker/roots
  vm_type: kvm
  native_kvm: {}
```

For each attempt, the worker selects `kernel-obs-build` from the project's
frozen `VMinstall` inputs. The RPM must match the build architecture and
contain a usable kernel and initrd. The guest agent comes from the frozen
VM-install inputs when present, otherwise from the worker binary. Required
early boot tools can come from the initrd or frozen packages. The worker
does not read host boot files or retry with another boot chain. Missing
or unusable project boot inputs are reported as failed builds
(`ProjectBoot`); host faults and cancellation are handled separately.
See the [Leap 16 initrd inspection](kernel-obs-build-initrd.md) for
observed package contents and limitations.

* The host needs QEMU, accessible `/dev/kvm` and `/dev/vhost-vsock`, and
  delegated cgroup v2 `cpu` and `memory` controllers (`Delegate=yes` with
  systemd). The device permissions must allow the unprivileged QEMU process,
  including when the worker itself runs as root.
* Default native budgets are `input_mib: 4096`, `output_mib: 2048`,
  `filesystem_mib: 1024`, `guest_reserved_mib: 512`, and
  `max_output_files: 4096`. The input budget covers both staging and the
  immutable object disk as well as temporary boot files. These defaults
  reserve `7168 MiB` of disk per concurrent slot
  (`input_mib + output_mib + filesystem_mib`),
  separate from recipe usable disk, and require at least `1 MiB` of
  remaining `filesystem_mib` headroom after deducting `build.logsizelimit`,
  `4096 B` per output file, and `2 MiB` metadata. Tune budgets upward for
  extra-large packages (such as `kernel`) based on measured peak usage,
  for example `input_mib: 8192`, `output_mib: 8192`, `filesystem_mib: 2048`,
  and `guest_reserved_mib: 1024`.

Upgrade the dispatcher to worker protocol revision 3 first. Drain workers
before upgrading, update the project inputs, and remove `policy`,
`trusted_pool`, `runner`, `fallback_kernel`, `fallback_initrd`, and any
older signed-bundle settings from `build.native_kvm`. Validate the worker
configuration, then restart and check `/readyz`. Every native worker,
including a rollout worker, requires revision 3 on every connection.
To go back to independent obs-build execution, drain first, remove
`build.native_kvm` and `rollout`, and configure `build.obs_build`.
Do not downgrade the dispatcher while native workers can still reconnect.

## RPM/KVM executor rollout

Ordinary workers continue to run obs-build. An RPM/KVM rollout worker needs
both `build.obs_build` and `build.native_kvm`. The legacy primary and native
shadow have separate roots and cgroups; the shadow selects boot inputs from
the frozen snapshot of the same attempt. Keep the legacy image pinned and
available for rollback. Native Kubernetes production builds remain
closed; this rollout does not change sizing, resource policy, or S9.

The `rollout` configuration has these fields:

| Field | Value |
|---|---|
| `state_dir` | Protected shared directory with cross-host `flock`, atomic rename and directory `fsync`. Every replica of a managed pool must use this authority and the same configuration. Never substitute per-host directories or restore a stale snapshot. |
| `evidence_dir` | Protected directory only the trusted QA collector can update. Packages and guests must have no access. |
| `capture_dir` | One `0700` directory per daemon on the build-root filesystem. The worker reserves `output_mib + 3 MiB` for at most one retained sample. Move `sample` out before collecting the next one. |
| `evidence_ttl_secs` | Maximum validity, in seconds, of a QA attestation. |
| `kvm_manifest_sha256` | Lowercase SHA-256 of the selected project boot composition for the comparison; a different composition is not captured for that group. This pin is for evidence, not primary boot selection. |
| `groups` | Exact QA v1 group keys. Use `format: rpm`, `candidate_engine: native`, the worker's pool and architecture, and `profile: kvm:<composition digest>`. `configuration` hashes the decoded expanded `<config>` bytes; `quota` hashes the worker v1 `ResourceGrant` encoded with prost. `baseline` is the trusted collector's digest of the locked source snapshot (for Leap `patch`, the pinned SRPM); report that exact digest as `input.source` for the fixed baseline pairs. Use lowercase SHA-256 for these three fields. Deploy the pinned legacy and native versions and images. |
| `shadow` | `cpu_millis`, `memory_bytes`, and `disk_bytes` budget for one independent replay. Both runs must fit the worker's remaining capacity, including executor overhead. Delegate CPU and memory controllers. |

Use the worker service identity for these commands:

```sh
obsr-worker rollout --config /etc/obsr/worker.yaml init
obsr-worker rollout --config /etc/obsr/worker.yaml status
obsr-worker rollout --config /etc/obsr/worker.yaml compare "$GROUP"
```

`status` prints group IDs, generations and transition history. Compare
continues to run obs-build as the only publisher. A missing grant,
unsupported assignment or lack of extra capacity cannot produce a sample.
The private `sample` directory contains the shadow artifact staging,
bounded log prefix, original `_buildenv` and `_statistics` on success,
and an observation record. Its contents are not a QA
verdict. The collector must independently pair them with the matching
legacy captures, complete the same-input/same-grant provenance, make
fresh roots for offline installation, measure host and guest resources,
and run `obsr-compat-qa builder compare` on the complete bundle.

Install the exact report bytes as `<group>.builder-report.json` and its
collector attestation as `<group>.attestation.json`, using atomic renames.
The attestation contains `schema_version: 1`, `generation`, `report_sha256`
(hex of the exact report bytes), and `collected_at` and `expires_at` (Unix
seconds). Attest only samples collected for that generation; rewrapping an
earlier bundle is not fresh evidence. The next qualifying assignment
triggers automatic promotion only if it can be admitted using the native
grant and the pool is still running. At least 30 distinct pairs and all QA
scenarios must pass, including two fresh cold installs of the pinned
baseline. The reported job parallelism must match the grant, and every
machine/cache/jobs bucket must be within 10% of the legacy total-time p95.
The worker will not combine reports.

Use `rollout … stop` to refuse new assignments pool-wide and cancel
in-flight work. An attempt predating a stop cannot regain a lease on
reconnect, even if the pool has since resumed. Before resuming after an
executor or isolation failure, confirm all replicas have observed the stop
and cleaned up their runs.
Run `rollout … rollback "$GROUP"` before `resume` to return that group to
the verified legacy path. An isolation failure without a safe legacy path
must remain stopped. Rollback changes the comparison generation; use
`compare` and collect fresh evidence before attempting another promotion.
Do not change engines under an existing lease.

## Project signing certificate in local worker builds

A recipe can request the effective project signing certificate with a
standalone `# needssslcertforbuild` or `Obs: needssslcertforbuild` line.
The worker fetches it from the dispatcher for that build attempt and makes
the public PEM available as `_projectcert.crt` in the build's source
directory for local obs-build and native KVM builds. Kubernetes builds
do not support this directive. The file is not part of the stored source
snapshot; recipes that request it must not supply a source of the same name.

Upgrade the dispatcher before enabling the directive on upgraded workers.
For native KVM, the guest agent must support the injected file; the worker
ships a matching embedded agent. Ordinary builds not using the directive
do not call the certificate RPC.
If a requesting build fails, check for dispatcher support and that the
effective project signing key has a current, valid certificate. The build
log reports certificate failures without printing the PEM.

## Native KVM PESIGN

Native-only RPM/KVM workers can run both rounds of the Leap PESIGN flow
without obs-build. Configure `build.native_kvm` and omit `build.obs_build`
and `rollout`. Upgrade the dispatcher and workers before enabling PESIGN
for the project or package. Each round independently uses its own frozen
project boot inputs under its own lease. The worker checks the required
PESIGN feature over the authenticated vsock session before starting that
round. It does not boot a guest at startup to decide whether to advertise
PESIGN or retry with another boot chain.

In the first build, request the project certificate and install the
distribution's `pesign-obs-integration` and its dependencies in the
resolved build root. The `brp-99-pesign` hook produces
`pesign-repackage.spec`, `pesign-repackage.changes` and the `.cpio.rsasign`
request. The OBS signer runs outside the worker. For the follow-up, the
dispatcher supplies the BRP recipe, the original RPMs and the matched
request and signature archives under a new lease. The embedded certificate
must match the public certificate for that lease. The follow-up publishes
only the final RPM set and result metadata, preserving source and exempt
RPMs byte for byte. Do not install signing credentials on workers.

Size each slot for the larger round:

* `input_mib` covers the staged inputs, immutable guest input disk, and
  temporary boot files at their combined peak. Include the frozen boot
  RPMs and tools, build-root dependencies, configuration and sources.
  In the follow-up, also include every first-round RPM and both archives.
* `output_mib` and `max_output_files` must cover all exported RPMs and,
  in the first round, the BRP files. `filesystem_mib` provides separate
  space for logfile, staging metadata and filesystem overhead.
* The job's disk grant must fit the installed root, build tree and
  outputs. Allow space for expanded payloads in the follow-up,
  even when its input RPMs are small. Add `input_mib + output_mib +
  filesystem_mib` to the disk grant for worker admission, and leave room
  for the cache and host overhead. Add guest system memory, VM overhead,
  and project boot preparation memory to the recipe memory grant as
  described under [build capacity](#build-capacity-and-cgroup-delegation).
  Budget for every concurrent slot.

### Run the two-stage acceptance test

Use a disposable Linux x86-64 KVM host with QEMU, `/dev/kvm` and
`/dev/vhost-vsock` accessible to QEMU, and a dedicated writable cgroup v2
directory with `cpu` and `memory` enabled in its `cgroup.subtree_control`.
The test launches each daemon in a separate child of that directory.
Install the workspace's Rust toolchain and `protoc`, and make static
linking available for the embedded guest agent. On the host install RPM
tools (`rpm`, `rpm2cpio`), GNU cpio, OpenSSL, Perl, xz, and `sbverify`
from sbsigntools. Allow at least 5 GiB of available RAM and 16 GiB of free
temporary storage, apart from workspace build artifacts. The test uses
one slot at a time with 2 GiB of recipe RAM, 4 GiB of recipe disk, 4 GiB
of input allowance, and 128 MiB for artifacts. It needs no obs-build
executable, host boot files, prebuilt fixture RPMs or presigned archives.

Prepare the fixture directory:

```text
project-cert.pem           Public PEM for the isolated test OBS signer
modsign-verify             Unmodified script from pesign-obs-integration c99462c
stage1-buildinfo.xml       Expanded Leap 16.0 RPM resolution for the fixture spec
stage1-native_boot.sha256  SHA-256 pins for Stage1's tagged boot inputs
stage2-buildinfo.xml       Expanded Leap 16.0 RPM resolution for repackaging
stage2-native_boot.sha256  SHA-256 pins for Stage2's tagged boot inputs
rpms/<bdep binary>         Exact resolved RPMs from both resolutions
```

Use the [fixture spec and sources](../../crates/obsr-compat-qa/fixtures/pesign)
included from the checkout. Start with an OBS `_buildinfo` resolution for
`obsr-pesign-fixture` on `x86_64`. Preserve the project/repository, expanded
RPM configuration and full dependency closure, including the ordered
`bdep` entries, preinstall/vminstall/runscripts flags and `hdrmd5` pins.
Each `bdep` needs `name`, `project`, `repository`, `repoarch`, `package`
and `binary` (the RPM basename). The test sets the recipe filenames,
release `1` and source checksums.

For **each** stage, supply one x86-64 `kernel-obs-build` RPM tagged
`vminstall="1"` in that stage's buildinfo, with matching NEVRA and header
digest. It must contain a kernel and matching initrd that boot via
virtio-vsock. Do not assume the
[inspected stock Leap RPM](kernel-obs-build-initrd.md) is sufficient.
Supply native `modprobe` and `mkfs.ext4` in the initrd or as resolvable
tagged project inputs with their loader, libraries and configuration.
Do not tag an `obsr-guest-agent` RPM for VM install in this fixture:
the test exercises the embedded agent. Each `*-native_boot.sha256`
lists one `sha256  RPM-basename` row per `vminstall` or `preinstall`
entry in that stage. These whole-file digests must match the exact RPMs
served by ResolveInputs; they do not replace the buildinfo header pins.

Both roots must contain the `pesign-obs-integration` RPM pinned in the
fixture's `toolchain.lock`, along with `rpm-build`, `rpm-config-SUSE`,
pesign, OpenSSL, NSS tools, cpio and their dependencies. For Stage1,
resolve the compiler, binutils, make, and matching `kernel-default-devel`
and `kernel-devel` required by the spec. For Stage2, include Perl and xz
for the repackage recipe. A complete resolution for both rounds may
provide identical buildinfo and boot-lock contents under both stage
filenames; each daemon still resolves and boots independently.

Set `OBSR_NATIVE_PESIGN_SIGN` to the executable OBS sign client configured
for an isolated test signing service whose key matches `project-cert.pem`.
The test calls it with `-O -h sha256 --bulk-cpio REQUEST` and expects
`REQUEST.sig` alongside the unchanged request. Keep signer configuration
and credentials outside the fixture. From the workspace root:

```sh
OBSR_NATIVE_PESIGN_KVM_FIXTURE=/absolute/path/to/fixture \
OBSR_NATIVE_KVM_CGROUP=/sys/fs/cgroup/path/to/delegated-test-subtree \
OBSR_NATIVE_PESIGN_SIGN=/absolute/path/to/configured/test-sign \
  cargo test --locked -p obsr-worker --test native_pesign_kvm -- --ignored --nocapture
```

The test checks project boot selection and lease-authenticated inputs in
each round. It signs the BRP request from the first commit, passes the
verified uploads to the second daemon, and checks the exact final commit.
It verifies the signatures in the repackaged kernel module and EFI image
and compares the source and exempt RPMs byte for byte.

## Upgrade from a removed backend

Workers configured with `build.vm_type: chroot`, `lxc`, or `qemu` will
not start on the new version. Stop the affected units and let the old
workers drain before replacing their binary. Then update each worker's
configuration to `kvm` for production or `podman` for development and
end-to-end testing. Before upgrading the installed worker, validate each
updated configuration with the new binary:

```sh
sudo /path/to/new/obsr-worker config validate --config /etc/obsr/worker.yaml
```

For an instance unit, pass its `/etc/obsr/worker-<instance>.yaml` instead.

## Build capacity and cgroup delegation

The optional `capacity` block sets the worker's total build budget:
`cpu_millis` (1000 per CPU), `memory` (MiB), and `disk` (MiB). Omit any
dimension to infer it at startup. Inference uses host CPU and memory,
reserves at least 1 GiB or 5% of host memory (whichever is larger), and
budgets disk from the space available after startup cleanup, minus 5% and
any remaining cache growth on the same filesystem. The worker also
respects its own cgroup CPU and memory limits; allow at least 1 GiB above
the build budget when setting `MemoryMax`. Startup rejects explicit
capacity that exceeds available resources.

`worker.slots` remains the maximum number of concurrent builds, but builds
with a resource grant must also fit the remaining budget. When sizing a
KVM worker for full concurrency, add `build.vm.overhead` (default 512 MiB)
to each guest's memory. For ordinary KVM also add twice `build.vm.swap`
to each build's disk. Native KVM charges `build.native_kvm.guest_reserved_mib`
separately from QEMU overhead, and reserves additional memory
for preparing the project kernel and initrd.
For static builds, use `build.vm.memory` and `build.vm.disk` as the
guest sizes. If the configured static builds cannot all fit, the worker
warns at startup. Builds without a grant still use the static arguments
and are admitted by slot count. Set `worker.capabilities` to the list of
capabilities the worker should advertise to the dispatcher.

When upgrading, install the updated systemd unit (both variants now set
`Delegate=yes`), run `systemctl daemon-reload`, and restart the drained
worker. Delegation lets the worker create per-build cgroups. On cgroup v2,
Podman needs writable delegation with the `cpu`, `memory` and `pids`
controllers. Without it, Podman falls back to revision 1 and fixed build
specs **only if the entire `capacity` block is omitted**; otherwise startup
fails. KVM stays on revision 2 without delegation and still applies guest
specs through QEMU, but loses cgroup measurement and enforcement. This
revision 2 behavior is for ordinary KVM; native KVM requires revision 3
and delegation as above.

Podman builds in delegated cgroups are subject to the worker's service
limits, including `MemoryMax`. Check the limits before upgrading if past
builds relied on running outside them.

### Native KVM sparse root disks

Native KVM creates sparse root images. The guest still sees its full
logical device size; the filesystem inside it also uses some space for
metadata. To opt in to charging less than the full root disk for admission,
set `build.native_kvm.root_overcommit_ratio` to an integer from 2 to 4.
The default is 1 (charge the full root disk). No other disk charge is
discounted: staging, output and filesystem reservations still count in
full, and builds routed to legacy obs-build receive no discount.

Let `B` be the worker's `capacity.disk` budget after accounting for host
headroom and other startup reservations, `D` the per-build logical disk
grant, `R` the root overcommit ratio, and `I`, `O`, and `F` the per-build
`input_mib`, `output_mib`, and `filesystem_mib` reservations, all expressed
in the same units. Each full build must fit: `D + I + O + F ≤ B`.
For 24 concurrent equal-sized native builds, also check
`24 × (ceil(D/R) + I + O + F) ≤ B`; the worker rounds up in bytes.
For example, with `B = 880 GiB`, `D = 60 GiB`, and the default reservations
of 4, 2, and 1 GiB, a ratio of 2 charges 888 GiB across 24 builds and
does not fit. A ratio of 3 charges 648 GiB and fits the disk budget.
Check CPU, memory, and `worker.slots` separately; the ratio does not
increase `capacity.disk` or the guest disk size.

On workers configured with `build.native_kvm`, the worker pauses new
builds when host usage on the `build.root_dir` filesystem reaches
`disk_high_percent` (default 85), or when it cannot get a valid reading.
Admission resumes only at or below `disk_low_percent` (default 75). Set
both under `build.native_kvm`; they must satisfy
`0 < disk_low_percent < disk_high_percent < 100`. The worker uses space
available to ordinary users, so filesystem-reserved blocks count toward
usage. It continues sampling while idle and does not interrupt builds
already running.

Monitor `obsr_worker_disk_available_bytes` (last valid reading),
`obsr_worker_disk_pressure_paused` (1 while paused), and
`obsr_worker_disk_sample_errors_total` on `/metrics`. The worker logs
pause and resume transitions. Start with a conservative ratio on a
dedicated filesystem and monitor actual write peaks. Watermarks protect
admission, not existing writers: a burst from running guests or other
processes can still exhaust space. To roll back overcommit, drain the
worker, set `root_overcommit_ratio: 1`, and restart. Root images remain
sparse and watermark protection remains active.

## Single worker

The legacy `obsr-worker.service` continues to use `/etc/obsr/worker.yaml`.
For a release install, the binary, units and sample configuration are
included in the verified `obsr-worker` archive. Use the
[production install paths and atomic replacement procedure](../release/README.md#install-on-linux)
and keep any existing configuration and secrets. The commands below are
for a fresh installation from a source checkout:

```sh
sudo install -m 0755 target/release/obsr-worker /usr/bin/obsr-worker
sudo install -d -m 0755 /etc/obsr
sudo install -m 0644 deploy/worker/worker.example.yaml /etc/obsr/worker.yaml
sudo install -d -m 0700 /etc/obsr/secrets/oidc
sudo install -o root -g root -m 0600 /secure/path/client-secret \
  /etc/obsr/secrets/oidc/client-secret
sudoedit /etc/obsr/worker.yaml
```

Set a unique `worker.id` for each worker and select the `worker.pool` registered
with the gateway. Keep secrets in separate files, never inline or in
environment variables. If a TLS endpoint uses a private CA, set its
`ca_file`. For client TLS, set the gateway's `cert_file` and `key_file` and/or
the storage `client_identity_file` (certificate chain and private key in one
PEM). Install private keys and the combined identity with mode `0600`.

```sh
sudo install -m 0644 deploy/worker/obsr-worker.service \
  /etc/systemd/system/obsr-worker.service
sudo systemctl daemon-reload
sudo systemctl enable --now obsr-worker
sudo journalctl -u obsr-worker -f
curl -fsS http://127.0.0.1:9464/readyz
```

Readiness indicates a live worker session. Use `/livez` for process
liveness and `/metrics` for monitoring; keep the listener private. The unit
validates the configuration before starting. Use `obsr-worker config schema`
for the full settings, and `systemctl stop obsr-worker` to drain. If you
increase the shutdown limits, set `TimeoutStopSec` in a systemd drop-in to
allow twice `worker.shutdown_grace` plus `build.kill_grace` and time for
final cleanup. If the gateway requires an upgrade, install the requested
worker version; the old version exits after draining.

## Staging and production workers on one host

Use `obsr-worker@.service` when running workers for different pools on the
same host. The instance name selects `/etc/obsr/worker-<instance>.yaml`;
each unit validates and runs that file. Give each instance a distinct
`worker.id`, a pool configured at the gateway, and an OIDC client authorized
for that pool. Do not set a shared `OBSR_WORKER_ID` override.

The examples run the `staging` and `prod` KVM instances side by side.
Replace the example IDs and pools with the provisioned values. The
[Staging deployment](../staging/README.md#connect-an-external-worker)
provisions the Staging issuer and `obsr-worker-staging-primary` client.
Replace the production client ID and `example.invalid` URLs with the
production settings. Allow only the storage origins for
each environment: srcstore serves source inputs; repostore serves binary
inputs and accepts result uploads. Keep the origin lists free of paths.

`worker-staging.yaml`:

```yaml
worker:
  id: stag-builder-01-primary
  pool: staging-primary
  slots: 1
  jobs: 2
  threads: 1
gateway:
  url: https://grpc.obsr-stag.jcsmt.com:443
oidc:
  issuer: https://sso.obsr-stag.jcsmt.com/realms/obsr-staging
  client_id: obsr-worker-staging-primary
  client_secret_file: /etc/obsr/secrets/staging/client-secret
storage:
  trusted_origins:
    - https://srcstore.obsr-stag.jcsmt.com
    - https://repostore.obsr-stag.jcsmt.com
build:
  obs_build: /usr/bin/build
  root_dir: /var/lib/obsr-worker-staging/roots
  vm_type: kvm
  vm:
    memory: 2048
    disk: 16384
    swap: 1024
    filesystem: ext4
cache:
  dir: /var/cache/obsr-worker-staging
  size: 10737418240
telemetry:
  listen: 127.0.0.1:9464
```

`worker-prod.yaml`:

```yaml
worker:
  id: prod-builder-01
  pool: prod-builders
  slots: 1
  jobs: 2
  threads: 1
gateway:
  url: https://grpc.prod.example.invalid:443
oidc:
  issuer: https://id.example.invalid/realms/obsr-prod
  client_id: obsr-worker-prod
  client_secret_file: /etc/obsr/secrets/prod/client-secret
storage:
  trusted_origins:
    - https://srcstore.prod.example.invalid
    - https://repostore.prod.example.invalid
build:
  obs_build: /usr/bin/build
  root_dir: /var/lib/obsr-worker-prod/roots
  vm_type: kvm
  vm:
    memory: 2048
    disk: 16384
    swap: 1024
    filesystem: ext4
cache:
  dir: /var/cache/obsr-worker-prod
  size: 10737418240
telemetry:
  listen: 127.0.0.1:9465
```

Install the shared binary at `/usr/bin/obsr-worker` as above, then install
the configurations and credentials:

```sh
sudo install -d -m 0755 /etc/obsr
sudo install -o root -g root -m 0644 worker-staging.yaml worker-prod.yaml /etc/obsr/
sudo install -d -o root -g root -m 0700 /etc/obsr/secrets/staging /etc/obsr/secrets/prod
sudo install -o root -g root -m 0600 /secure/path/staging-client-secret \
  /etc/obsr/secrets/staging/client-secret
sudo install -o root -g root -m 0600 /secure/path/prod-client-secret \
  /etc/obsr/secrets/prod/client-secret
sudo /usr/bin/obsr-worker config validate --config /etc/obsr/worker-staging.yaml
sudo /usr/bin/obsr-worker config validate --config /etc/obsr/worker-prod.yaml
```

Validation is local: it does not connect to the gateway or obtain an OIDC
token. If using mTLS, put each instance's private keys and combined identity
PEM in its own secret directory, owned by root with mode `0600`.

If the legacy unit is installed and conflicts (for example, it listens on
`9464`), drain and disable it before starting the instances:

```sh
sudo systemctl disable --now obsr-worker.service
```

Install the template, then start and check each instance separately. After
each start, allow time to establish the gateway session before checking
`/readyz`. The private `/metrics` endpoint uses the same loopback port.

```sh
sudo install -m 0644 deploy/worker/obsr-worker@.service /etc/systemd/system/obsr-worker@.service
sudo systemctl daemon-reload
sudo systemctl enable --now obsr-worker@staging.service
curl -fsS http://127.0.0.1:9464/readyz
sudo systemctl enable --now obsr-worker@prod.service
curl -fsS http://127.0.0.1:9465/readyz
sudo journalctl -u obsr-worker@staging.service -u obsr-worker@prod.service
```

Stop one instance to drain only that worker; the other should stay ready:

```sh
sudo systemctl stop obsr-worker@staging.service
curl -fsS http://127.0.0.1:9465/readyz
sudo systemctl start obsr-worker@staging.service
```

Use the same procedure with the names and ports swapped to drain `prod`.

### Host resources

Keep each instance's `build.root_dir` and `cache.dir` separate from each
other and from all other instances. The examples use the template's
instance-specific state and cache directories. KVM creates `.vm-disk` and
`.vm-swap` under each numbered slot directory in `build.root_dir` (for
example, `/var/lib/obsr-worker-staging/roots/0/.vm-disk` and
`/var/lib/obsr-worker-prod/roots/0/.vm-disk`). No VM image paths
need to be configured separately. Both instances share `/dev/kvm`.

`worker.slots` is per instance; the example permits two concurrent builds
on the host. Budget CPU, memory and disk for the sum of all instances'
slots (including KVM overhead and swap), caches and host overhead.
Inferred budgets do not reserve resources for other worker instances.
Set per-instance capacity and cgroup limits when sharing a host. To
control CPU, memory and I/O on a cgroup v2 host, use
`sudo systemctl edit obsr-worker@staging.service` (or the other instance) and
set `CPUQuota`, `MemoryMax` or `IOWeight` in a `[Service]` drop-in. The
template has commented examples; no budgets are enabled by default.

Separate units and directories are not a security boundary: both services
run as root. They also share `/usr/bin/obsr-worker` and its installed
version. Coordinate upgrades across both instances; each uses the new
binary on its next start.

For Kubernetes, see [the chart's worker settings](../helm/obsr/README.md#build-workers).

The OBSR worker image supports merged-`/usr` Debian builds with Podman for
both `.dsc` and `debian.control` sources. It lets Debian's maintainer scripts
merge the build root's directories inside the container and retains the
per-slot `/usr/src/packages` output after the container is removed. This
compatibility fix is applied only to the verified obs-build scripts in the
worker image; a separate systemd installation uses the host's obs-build.

To test this path, run `bash deploy/worker/test-podman-dsc.sh BUILDCONFIG
RPMLIST OBSR_SUPPORT_SOURCE_DIR` in a disposable x86_64 worker container
with nested Podman. Supply the canonical `Type: dsc` build config and
obs-build package list for the locked Bookworm root. Generate the
`obsr-support` source directory with
`crates/obsr-compat-qa/e2e/fixtures/debian/recipes/prepare.sh`. The test
builds the same source in two concurrent slots and checks the `.deb` in
each slot after container removal.
