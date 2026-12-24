# Dedicated Kata scratch preflight

This is an opt-in **disposable staging pool**, not a deployment or shipping
switch. Neither the Helm chart nor the existing user-namespace RuntimeClass
installs or selects it. Do not point a normal worker at it, change containerd's
default runtime, or substitute stock Kata. No live KVM qualification is
recorded here; syntax and upstream build checks do not qualify a node.

## Boundary and provisioning

Use the [scratch platform guide](../README.md) for namespace and driver
installation, identity, certificates, firewalls, mTLS webhook registration,
API tokens, and exclusive thick VG provisioning. Work in an isolated staging
cluster/context with the approved platform/security operators and a dedicated,
initially cordoned, Linux amd64 KVM node. Keep the userns service and its
`node.json` off this node. There is exactly one scratch CSI instance on it.
Do not reuse another scratch runtime's VG, ledger or ephemeral disks. Keep
legacy pools, profiles, handlers and policies unchanged.

1. Verify the Kata commit, QEMU version and toolchain in
   [`versions.lock`](versions.lock). On an approved build host, run
   `bash build.sh --check --output "$NEW_ARTIFACT_DIR"` from this directory.
   Verify and record provenance and digests for the patched shim and agent,
   QEMU, virtiofsd, guest kernel/root image (including the patched agent),
   OBSR node binary and probe image. The script exports the shim and agent,
   not a complete KVM bundle. Use the operator's reproducible bundle/image
   pipeline to assemble the remaining reviewed inputs. Changing any input or
   defaulting policy requires re-certification.
2. Install the reviewed bundle at the exact root-owned paths in
   [`configuration.toml`](configuration.toml) and
   [`containerd.toml`](containerd.toml). The latter is an additive section for
   the dedicated handler on containerd v2.3.4, config version 3. Do not enable
   workload annotations, replace the default config, or disable the guest
   seccomp/host controls to permit a probe. Confirm `/dev/kvm` and guest ext4
   and virtio-blk support. Boot the reviewed guest image with the patched
   agent as PID 1 (`/usr/bin/kata-agent`) with a matching GNU loader and
   libseccomp. The root image is an ext4 disk image with a partition 1
   PARTUUID that the pinned runtime can resolve. Its kernel must provide the v1
   devices controller (`CONFIG_CGROUP_DEVICE=y`) and cgroup namespaces.
   Only the guest uses this devices hierarchy; retain cgroup v2 on the host.
   The pinned guest runtime does not provide equivalent device restrictions
   on its v2 path. Leave the pool disabled if guest device policy is missing
   or cannot be verified. The guest receives bounded raw devices via
   virtio-blk, not host ext4 mounts exported via virtio-fs. Virtio-fs remains
   for ordinary OCI rootfs/non-scratch mounts. Cache direct I/O is on and
   flushes are not suppressed.
3. Install the reviewed `obsr-scratch` binary at `/usr/local/libexec/obsr-scratch`
   and [`obsr-scratch-kata-node.service`](obsr-scratch-kata-node.service) as a
   dedicated system service. Start from the node configuration schema in
   the parent guide but set `runtime: "obsr-scratch-kata"`,
   `stateDir: "/var/lib/obsr-scratch-kata/state"`,
   `volumeRoot: "/var/lib/obsr-scratch-kata/volumes"`, and
   `gateSocket: "/run/obsr-scratch-kata/shim.sock"`. Use
   `/etc/obsr-scratch/kata/node.json`; set other certificate, token and
   formatter paths to their dedicated root-only copies. The CSI endpoint
   names and kubelet root are unchanged. Prepare real root-owned directories
   as in the parent guide; do not create the socket files. Do not start
   another service on these paths. Follow the parent guide's fail-closed
   activation order, substituting `obsr-scratch-kata-node.service` for the
   userns unit and applying [this RuntimeClass](runtime.yaml) separately
   and only to staging. Verify the live RuntimeClass handler and admission
   before uncordoning. Label the approved node with
   `scratch.obsr.build.node-restriction.kubernetes.io/pool=kata-v1` and taint
   it `scratch.obsr.build/pool=kata-v1:NoSchedule`. Budget room for both
   simultaneous VMs, including RuntimeClass overhead, and all six rounded
   thick LVs above the watermark.
4. On fresh disposable devices calibrate 1 GiB (`1073741824`) and 2 GiB
   (`2147483648`) using the
   [exact formatter and calibration procedure](../README.md#3-prepare-nodes-and-calibrate-storage).
   Record the bounded device length, free and advertised blocks, inode and
   journal counts for **both** sizes. Match the formatter, kernel and stack;
   compare the resulting profiles with real guest evidence and `statvfs`.
   The bounded device length includes filesystem overhead and is not the
   grant; VG extent rounding must not extend the guest-visible device.
   Do not guess geometry, round `1073741825` to another grant, or use a
   production volume for calibration.

The dedicated handler, node service and guest jointly enforce the reservation
boundary. D (`/work`) and A (`/output`) are read-write. I (`/input`) is mounted
read-only for this preflight, including at the guest mount, although the CSI
source's `readOnly` field is `false`. Reject general mounts, extra sidecars
and credentials under the preflight pin. Keep Pod user namespaces **off** for
this Kata profile (`hostUsers` unset or true); retain the separate userns
profile's semantics as documented in the parent guide.

## Pin the probe before activating admission

Build and sign [`probe.Dockerfile`](probe.Dockerfile) from this directory
with a reviewed Linux amd64 Python base digest (`PROBE_BASE`) that includes
`getcap` on `PATH`, an approved
registry and no fetches in the image build beyond that base. Use a build
backend/registry/snapshotter that preserves `security.capability`. For
example:

```sh
docker buildx build --platform linux/amd64 --network none \
  --build-arg "PROBE_BASE=$APPROVED_PYTHON_BASE_DIGEST" \
  -f probe.Dockerfile -t "$PRIVATE_PROBE_TAG" --push .
```

Use the resulting immutable `repository@sha256:…` reference as `PROBE_IMAGE`.
Use node-managed registry access or pre-stage that digest through the
approved image supply path; don't add image pull secrets to the probe spec.
The prebuilt fixture is inert and never executed. Its file xattr has only
`CAP_CHOWN` permitted, with no effective or inheritable bits. The preflight
container only adds `CHOWN` (the fixture's approved permitted bit) and
`SETFCAP` (to copy the metadata), with `ALL` dropped first, no-new-privileges,
read-only rootfs, default proc restrictions and RuntimeDefault
seccomp/AppArmor and soft nofile 1024. The guest verifies the image fixture,
copies its metadata to D and re-reads the raw xattr and `getcap -n` result
around pressure/reuse along with a harmless
`user.obsr_preflight` xattr. Do not grant additional capabilities or skip
missing fixture metadata; a changed capability set requires a reviewed
fixture and profile.

Use `probe.py render-job` and `probe.py render-spec` to generate untrusted
certification candidates. These do not reserve LVs or create live workloads.
Before this fail-closed webhook is registered, obtain both **server
dry-run** defaults in isolated staging with the same RuntimeClass and other
admission/defaulting policies:

```sh
umask 077
k() { kubectl --kubeconfig "$WORKER_KUBECONFIG" --context "$STAGING_CONTEXT" "$@"; }
python3 probe.py render-job --image "$PROBE_IMAGE" --owner "$OWNER" \
  --name kata-profile-review --node "$DISPOSABLE_KATA_NODE" |
  k create --dry-run=server -f - -o json > "$REVIEW_DIR/job-dry-run.json"
python3 probe.py render-spec "$PROBE_IMAGE" |
  jq '{apiVersion:"v1",kind:"Pod",metadata:{name:"kata-profile-review",
       namespace:"obsr-scratch-builds"},spec:.}' |
  k create --dry-run=server -f - -o json > "$REVIEW_DIR/pod-dry-run.json"
```

Use an authorized staging reviewer identity for the dry-run if the regular
worker cannot create Pods. Do not give the worker Pod create permissions.
Neither dry-run carries a reservation ID or stands in for worker evidence.
Inspect defaulting effects (including RuntimeClass overhead, selectors and
tolerations on the Pod). Review rather than trust the returned spec. Pin
the approved Job `.spec.template.spec` and Pod `.spec` as
`profiles["obsr-scratch-kata"].preflight.jobPodSpec` and `.podSpec` in the
operator-controlled `admission.json`. Remove `affinity` and `nodeName` from
the pins and keep `reservationID` out of all pinned CSI attributes. Do not
use a submitted workload to learn or update pins. In this staging-only
profile, leave the normal build `jobPodSpec` and `podSpec` as empty objects
so ordinary builds cannot match. Record the approved profile digest and
configure it identically at the node and all webhook replicas.

The live Job spec includes exactly one no-ticket `preflight` container and
no init containers, one Pod, no replacement until failure, no retries,
120-second active deadline and 900-second TTL. The probe injects only the
reservation ID, exact node-name affinity and the approved owner and Job name;
the API populates controller identifiers. Credentials stay in the controller
process on the worker side, never in the Job.

## Run the real probe

Use the worker certificate and separate Kubernetes worker identity for the
same owner (see the parent guide's trust table). Run `kubectl auth whoami`
with the exact kubeconfig/context. The worker needs Job create and Pod
list/log reads in `obsr-scratch-builds` plus Node get for the inventoried
target; don't grant Secret reads, direct Pod creation, exec/attach, host
privilege or a broader control-plane identity. Run the probe from a vetted
management host with Python 3 and `kubectl`, not from inside a build Pod.
Use a private existing audit parent and keep the credentials and logs out
of the checkout. Only uncordon the approved disposable test Node.

On the node, collect a baseline from the host namespace:

```sh
sudo bash storage-observe.sh "$SCRATCH_VG"
```

From the management host:

```sh
python3 probe.py run \
  --context "$STAGING_CONTEXT" --kubeconfig "$WORKER_KUBECONFIG" \
  --confirm-disposable-node "$DISPOSABLE_KATA_NODE" --owner "$OWNER" \
  --admission "$REVIEW_DIR/admission.json" --geometry "$REVIEW_DIR/geometry.json" \
  --nodes "$REVIEW_DIR/nodes.json" --image "$PROBE_IMAGE" \
  --ca "$NODE_CA" --cert "$WORKER_CERT" --key "$WORKER_KEY" \
  --output-parent "$REVIEW_DIR"
```

The controller uses verified TLS to the inventoried Node endpoint and the
[v1 worker contract](../README.md#worker-control-plane-contract). It first
requires `422 geometry` for a 1 GiB+1 D request. For each exact grant it
reserves all three roles, creates the pinned Job, registers the API-assigned
Job UID, and waits for `Published` with the matching Pending Pod UID. It
checks node/boot/profile/attempt, D/I/A order and geometry, mount mode
`kata_virtio_blk`, I read-only, and every role's `kata` object: `sandboxID`,
`serial`, `guestPath`, `guestDeviceBytes`. The guest device byte count must
equal the exact bounded length, not the grant or extent-rounded LV size.
It rejects reused device/filesystem/serial identities and shared
sandboxes across attempts. Only then does it POST `release` with the exact
evidence revision; it checks `consumed` once the real Pod is Running.

The guest requires immediate `EROFS` on I and positive writable capacity
on D/A. It writes zero-filled data on D with `O_DSYNC`, first in 1 MiB
writes and then in 4 KiB writes, requiring synchronous `ENOSPC` at both
sizes, no sparse accounting and no block headroom. It checks a neighbor
A file and allocates new space on A while D is full; I's available blocks
must remain unchanged. It checks the xattrs, deletes the filler, recovers
space and repeats the complete fill. On the second fill the controller
requires both independent Pods to be Running with distinct sentinel tokens
and to perform additional writes on their A disks while both D disks remain
full. Both Pods must then complete without restarting. If the hardware
cannot finish within the exact pinned deadline, record the failure; do not
extend the Job or weaken the I/O test.

Audit evidence and logs go to the printed private directory. The default
probe never issues `DELETE`, kills processes, restarts services, removes Jobs,
unmounts volumes or changes device-mapper/LVM state. It observes expiry and
normal reconciliation through `Erased` with no usable release evidence.
The cleanup deadline is 120 seconds after the later reservation expires,
not 120 seconds after the Pods finish.
After that, repeat the passive snapshot using each reservation ID and Pod UID:

```sh
sudo bash storage-observe.sh "$SCRATCH_VG" "$RESERVATION_ID" "$POD_UID"
sudo bash storage-observe.sh "$SCRATCH_VG"
```

Require the recorded LVs/devices and host mounts to be gone and the idle
VG's free capacity to match baseline. Correlate the PPID/PID and start time
of the associated shim and QEMU with the actual sandbox in approved CRI and
service diagnostics; neither may still hold the mapped devices. Retain
matched before/after snapshots and status (a leftover kubelet directory
isn't itself a mount). Investigate residual state on the original node.
An unreachable service, unexplained storage charge, lost log or `Revoking`
alone is not a pass or a refund. Do not force an erase or repair the ledger
manually.

## Explicit operator-assisted disruption checks

Perform these separately on a **drained, disposable KVM node**, after the
normal probe and with the platform operator present on the console. Agree on
the affected process/service and recovery steps in advance. Use fresh
reservations for each check. Start the real probe above; coordinate the
fault while an identified released probe is Running (or use the same
authenticated v1 flow with the approved no-ticket pin). Keep processes and
evidence tied to the current Node/boot, sandbox ID, PID and start time, not
just a QEMU name or a stale PID. An interrupted normal probe exits without
claiming success; assess disruption separately from the normal acceptance.

1. **Revoke:** using the authorized worker mTLS identity and verified Node
   endpoint, explicitly issue `DELETE /v1/reservations/{id}` for that
   attempt. Verify the response/status according to the v1 contract; no new
   start or usable evidence may follow. Confirm the exact QEMU sandbox is
   stopped and has released its disks, then follow kubelet/CSI detach,
   `Erased`, and the passive capacity observations. `204` alone is neither
   proof of VM termination nor a capacity refund.
2. **VM termination:** in a separate run, have the operator terminate only
   the positively identified test VM using the site's supported lifecycle
   procedure. Confirm disappearance of the observed VM/start identity,
   no release reuse, and no erasure while an actual holder remains.
   Wait for Pod/CSI reconciliation and verify final cleanup.
3. **Process restarts:** separately restart the dedicated scratch node
   service and containerd under the site's drained-node change procedure.
   Observe each restart with a fresh attempt and preserve the ledger,
   configuration and device inventory. Verify the same attempt cannot be
   consumed twice. A still-valid observed mapping may continue; missing or
   mismatched identity must fail closed. Confirm the reservation remains
   charged until verified detachment and reclamation, and that a subsequent
   fresh attempt works with the original pins. Never kill all QEMUs, restart
   the production runtime, or remove any storage manually to clear a test.

File KVM qualification evidence only after both normal grants and the
operator-assisted gates pass on the exact staging stack. Leave deployment
disabled for real builds. For teardown, cordon the pool, disable new
reservations, reconcile all active attempts with the operator, and follow the
[scratch rollback sequence](../README.md#rollback-and-node-replacement)
before removing the dedicated runtime and node service.
