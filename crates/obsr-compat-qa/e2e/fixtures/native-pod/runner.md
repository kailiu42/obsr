# Native Pod pressure: live collection

The collector runs the hard-limit and unaligned checks only. It does not
qualify a runtime, produce a verdict, enable native workers, or exercise
other lifecycle cases. A `kind` smoke run is not evidence for either
`userns` or `kata`.

## Authorize and pin the run

- Use the [scratch platform guide](../../../../../deploy/obsr-scratch/README.md)
  and, for Kata, the
  [dedicated Kata guide](../../../../../deploy/obsr-scratch/kata/README.md).
  Obtain platform/security approval for the exact staging cluster, owner,
  node/boot, VG, software stack, admission profile, and image. Reuse neither a
  production cluster nor a general-purpose, shared, or legacy worker node.
  Keep unrelated submissions paused. Start with an idle, disposable node
  and an exclusive thick VG. Provision headroom for **both** attempts at
  once: D/I/A each at 1 GiB in one attempt, each at 2 GiB in the other,
  with extent rounding and the configured positive watermark in addition.
  Time-sync the management host, node and guest; record UTC clock/offset
  checks through the approved operations channel.
- Use the reviewed probe source at this checkout's pinned revision and the
  pressure image pinned by registry digest in `expected.json`. On the
  approved Linux amd64 image builder, use a reviewed Python base specified
  by `repository@sha256:…` that has `/usr/local/bin/python3`; copy
  [`pressure.py`](pressure.py) to `/opt/obsr-native-pod/pressure.py`. Do not
  fetch packages, scripts, or runtime dependencies during the build.
  Record the base digest, source revision, image provenance and resulting
  signed image digest; use the approved registry/prestage path. Do not add
  workload pull secrets or substitute community base images or mutable
  tags. Confirm the exact digest is available on the target.
- The only container is `preflight`, with command
  `["/usr/local/bin/python3"]` and args
  `["-I","-B","-u","/opt/obsr-native-pod/pressure.py","--disposable"]`.
  Use the approved platform preflight security context for the chosen
  RuntimeClass, dropping `ALL` capabilities with no additions. This probe
  needs no capability fixture or ticket. It uses the three inline
  `scratch.obsr.build` ext4 volumes only: `work` (D) at `/work`, `input`
  (I) at `/input`, and `staging` (A) at `/output`. All CSI sources have
  `readOnly: false`; D/A container mounts are read-write. The **userns**
  platform preflight requires I read-write and `hostUsers: false`, with
  `procMount: Unmasked` and the existing `obsr-pod-build` AppArmor profile.
  The **Kata** preflight requires I read-only, no Pod user namespace, and
  RuntimeDefault AppArmor with the default proc mount. Keep
  RuntimeDefault seccomp in both. Do not use the regular build shape or
  loosen admission, sandbox isolation, network policy, job deadlines, or
  the storage watermark.
- Obtain separately reviewed, API-defaulted Job `.spec.template.spec` and
  Pod `.spec` via the guides' staging-only dry-run procedure. Pin them in
  the operator-controlled `admission.json` as the chosen runtime's
  `preflight.jobPodSpec` and `preflight.podSpec`; omit only `affinity`,
  `nodeName`, and CSI `reservationID` as specified by the platform. A new
  image or entry point needs a newly approved profile digest on the node
  and all admission replicas. Do not learn a pin from a live Job. Confirm
  no tickets, volumes other than D/I/A, credential environment, service
  account token, host bind, or sidecars are present. In this disposable
  profile leave ordinary builds disabled.
- Use a dedicated worker identity with Job create, list Pods for the
  Job controller UID, read the `preflight` Pod logs, and list namespace
  Events for the exact Job/Pod UID in `obsr-scratch-builds`, plus Node get
  for the selected Node. Verify that `kubectl auth whoami` in the explicit
  staging context reports exactly the username approved for this owner in
  `admission.json`. The node mTLS worker certificate must map to the same
  owner. Use the inventoried private Node origin (`https://…:9443`) and
  its approved CA; the worker identity does not need exec/attach, direct
  Pod create, Secret access, deletions, or host privileges. Use an
  independent platform operator on the node for passive host evidence.
- Prepare `WORK` as the locked, private `userns` or `kata` directory from
  the fixture runner. Its `expected.json` and `expected.sha256` must predate
  collection and match the reviewed Node UID, boot ID, both calibrated
  sizes, and the dedicated pressure `profile` and `image` digests. The
  lock's `worker_profile` and `worker_image` identify the separate normal
  worker RPM/control exercise. Its built-in preflight pin is not the
  pressure pin and cannot be substituted for it. Switch profiles only in
  a separate operator-controlled window, after new submissions are paused,
  all prior attempts are reconciled and `Erased`, and the original node's
  passive capacity and device checks are complete. Update the node and
  all admission replicas consistently before resuming. Keep PKI, the worker
  kubeconfig, inventories, and admission configuration **outside** `WORK`
  and the checkout. The collector uses credentials via their existing client
  interfaces; do not display, copy, or archive them. Use a fresh directory
  and new attempts after an interrupted run; never work around a mismatch
  by editing a lock.

## Management host: exact live commands

From the repository root on the approved management host, with the
operator-present disposable node uncordoned by its operator:

```bash
umask 077
qa=crates/obsr-compat-qa/e2e/native-pod.sh
# Set these to the individually reviewed paths/values; no current-context fallback.
: "${RUNTIME:?userns or kata}" "${WORK:?locked private runtime work directory}"
: "${STAGING_CONTEXT:?}" "${WORKER_KUBECONFIG:?}" "${CONFIRM_DISPOSABLE_NODE:?}"
: "${REVIEWED_ADMISSION_JSON:?}" "${REVIEWED_NODES_JSON:?}" "${OWNER:?}"
: "${NODE_CA:?}" "${WORKER_CERT:?}" "${WORKER_KEY:?}"

collect() {
  bash "$qa" "$RUNTIME" "$WORK" --stage "$1" \
    --context "$STAGING_CONTEXT" --kubeconfig "$WORKER_KUBECONFIG" \
    --confirm-disposable-node "$CONFIRM_DISPOSABLE_NODE" \
    --admission "$REVIEWED_ADMISSION_JSON" --nodes "$REVIEWED_NODES_JSON" \
    --owner "$OWNER" --ca "$NODE_CA" --cert "$WORKER_CERT" --key "$WORKER_KEY"
}

# Run only after the operator has captured the unaligned baseline.
collect unaligned
# Stop here for the unaligned after-snapshot and a separate hard-limit baseline.
# Start the independent active sampler before proceeding:
collect hard_limit
```

Do not run the two commands as a single batch: the operator needs to
bracket the single unaligned request without intervening work. `--stage all`
is provided for collection convenience, not for that independent bracket.
The unaligned stage only posts D=`1073741825`, I/A=`1073741824` and captures
the real HTTP `422 {"code":"geometry"}`. It submits no Kubernetes workload.

The hard-limit stage reserves both attempts through the platform v1 client
and submits the pinned, single-Pod Jobs with 120-second active deadlines,
no retries, and 900-second TTLs. It binds the API-assigned Job UIDs, waits
for both publications, and releases the two still-Pending Pods together
only against their verified v1 evidence revisions. Reservation IDs and
Pod UIDs (and Kata sandbox IDs) are printed as each is discovered; relay
these to the independent operator. Keep the operator's sampler running
while the Jobs overlap. The collector uses
ordinary Kubernetes polling snapshots, not container exec or an assumed
continuous Pod watch. It continues passive v1 reads through expiry and
`Erased`; the cleanup window is 120 seconds after the later expiry.
It does not revoke, replay release, delete a Job, restart services, repair a
ledger, change a mount, or remove a device. If a request, Pod or log is
missing, preserve what was captured. An incomplete run is not a pass.

## Independent node evidence

Run the following on the original node **in the host mount namespace**
from an approved checkout of the same revision. Use a private host audit
directory outside the checkout. The values for the dedicated VG, ledger
directory, and watermark come from reviewed operator inventory, not from
the collector or workload. Do not read or copy the node configuration or
its token/certificates for evidence.

```bash
umask 077
: "${HOST_AUDIT:?existing private host audit directory}"
: "${SCRATCH_VG:?reviewed dedicated volume group}"
: "${STATE_DIR:?reviewed scratch ledger directory}"
: "${WATERMARK_BYTES:?reviewed configured free-space watermark}"
observe=deploy/obsr-scratch/kata/storage-observe.sh

host_snapshot() {
  date -u +'%Y-%m-%dT%H:%M:%S.%NZ'
  printf 'boot_id='; cat /proc/sys/kernel/random/boot_id
  printf 'watermark_bytes=%s\n' "$WATERMARK_BYTES"
  sudo bash "$observe" "$SCRATCH_VG" "$@" || return
  printf '\nFull dedicated VG LV inventory:\n'
  sudo lvs --reportformat json --units b --nosuffix \
    -o lv_name,lv_uuid,lv_size,lv_kernel_major,lv_kernel_minor,lv_attr -- "$SCRATCH_VG" || return
  printf '\nLedger records (metadata projection only):\n'
  sudo bash -s -- "$STATE_DIR" <<'LEDGER'
set -euo pipefail
shopt -s nullglob
for entry in "$1"/*.json; do
  id=${entry##*/}
  [[ $id =~ ^[0-9a-f]{32}\.json$ ]] || exit 2
  jq -c --arg id "${id%.json}" \
    '{id:$id,phase,boot_id,
      request:(.request|{jobName,attemptNonce,nodeUID,runtime,profileDigest,expiry,D,I,A}),
      allocation:(.allocation|{vg_uuid,extent_bytes,geometry}),
      device_roles:(.devices|keys),target_roles:(.targets|keys)}' -- "$entry"
done
LEDGER
}

# Run each at its own sync point, not back-to-back:
host_snapshot > "$HOST_AUDIT/unaligned-host-before.txt"
# Management host now runs collect unaligned; wait for its actual response.
host_snapshot > "$HOST_AUDIT/unaligned-host-after.txt"
# These are a new bracket. Before management invokes collect hard_limit:
host_snapshot > "$HOST_AUDIT/hard-limit-host-before.txt"

# While the two probes run: bounded passive samples of VG and host devices.
# Run in a separate host shell; resolve sudo authorization before the window.
for ((i=0; i<120; i++)); do
  host_snapshot || break
  sleep 1
done > "$HOST_AUDIT/hard-limit-host-active.txt"
```

- Check the unaligned before/after pair against the exact request's Node
  boot, attempt nonce and UTC interval. Show identical VG UUID, extent
  geometry, LV inventory, mappings, mounts and ledger inventory, not just
  the same reported free bytes. There must be no new reservation, no
  unmatched charge or LVs, and no Pod creation for this request. If another
  allocation or reconciliation changed state within the bracket, the
  evidence is inconclusive.
- During the hard-limit overlap, retain samples covering both distinct Pod
  UIDs and their second D-full holds, the positive watermark and actual VG
  free capacity. Match all six LVs and bounded dm mappings to the published
  LV UUIDs and major/minor numbers. Record exact extent-rounded LV length
  separately from each dm device's byte length (e.g.
  `sudo blockdev --getsize64 "/dev/mapper/obsr_${RESERVATION_ID}_d"` for the
  verified D mapping, likewise `_i` and `_a`; use only validated IDs).
  Include a scope-limited `dmsetup table` for each exact mapping if needed
  to show the linear table's sector length. Use approved CRI inventory
  scoped to the actual Pod UID and sandbox to identify associated live
  processes; do not dump CRI inspect data, process arguments, environment,
  OCI bundles or unrestricted `/proc`.
- For **userns**, correlate each CRI workload PID and start time with that
  Pod UID and the Running sample. Inspect only D/I/A entries in its mount
  namespace using read-only host diagnostics, e.g.
  `sudo findmnt --task "$VERIFIED_PID" --kernel --list -o TARGET,SOURCE,FSTYPE,MAJ:MIN,ID,VFS-OPTIONS`,
  narrowed to `/work`, `/input`, `/output`. Capture `statmount` mount
  identity, filesystem/device and actual UID/GID mapping using the certified
  platform inspector or equivalent pinned host tooling. Track the
  process identity (not a bare PID) across samples. A host mount list
  alone does not establish container idmapping.
- For **Kata**, match the sandbox ID, shim/QEMU PID, PPID and process start
  time using approved CRI/service diagnostics (`ps -o pid,ppid,lstart,comm`
  for verified PIDs, not the command line). From approved read-only QEMU
  diagnostics of that sandbox, retain the scoped disk attachment identities
  (e.g. QMP `query-block` / `query-named-block-nodes` metadata when already
  exposed by the approved deployment). Correlate host dm identity to each
  `virtio-blk` serial, guest device byte length, D/I/A guest path and I's
  read-only status with the published and guest observations. Do not
  create a monitor socket, send VM-control commands or open a guest shell
  for this capture. If the necessary read-only diagnostics are not
  available, record the gap; do not infer an attachment from the request.
- Keep the scoped runtime observations in `hard-limit-host-runtime.txt`.
  Review kernel, kubelet, containerd and scratch-node diagnostics within
  the UTC window for this exact boot and the recorded Job, Pod, LV and
  sandbox IDs. Record matched events or a reviewed absence of unexpected
  errors, the units/boot/time range searched, and any gaps. Export only
  the relevant metadata, not full journals or arbitrary diagnostic text.

After both v1 attempts have reported `Erased` with no usable evidence,
repeat the passive captures for both exact reservation ID/Pod UID pairs
and a new complete inventory:

```bash
host_snapshot "$RESERVATION_1G" "$POD_UID_1G" > "$HOST_AUDIT/1073741824-host-after.txt"
host_snapshot "$RESERVATION_2G" "$POD_UID_2G" > "$HOST_AUDIT/2147483648-host-after.txt"
host_snapshot > "$HOST_AUDIT/hard-limit-host-after.txt"
```

Match the idle baseline, including free capacity and no leftover active
charges. Verify that the identified host LV, dm device and actual mount
are gone, and no verified gate/VM/shim still holds them. An `Erased` ledger
tombstone or an empty kubelet directory is not itself an active charge or
mount. A lost status, persistent `Revoking`, unreachable host, unexplained
free-space difference, or unmatched process is not evidence of cleanup.
Keep the node and its original storage under the operator's control for
investigation; never force cleanup to make the snapshots agree.

## Capture layout and export

The collector writes only under `WORK/cases/{unaligned,hard_limit}/raw/`.
Both stages record the lock and before/after Kubernetes Node identity.
Unaligned captures `request.json` and `response.json`. Hard-limit files are
prefixed `1073741824-` or `2147483648-` (the `.log` files use just the grant
and extension). They include the request, reserve, actual Job, register,
release, status/Pod/Event timelines (`.jsonl`), `erased.json` and
`expired-status.json`. API envelopes record send/receive Unix
milliseconds, actual HTTP status, request, and response. Pod snapshots
retain actual resource versions, phases, identities, container images and
exit/restart information. Logs have Kubernetes timestamps followed by the
fixture's structured stdout. Event messages, Kubernetes annotations and
managed fields, and command stderr are not exported.

Copy **only** reviewed metadata captures using the approved operator
transfer path: unaligned before/after as `host-before.txt` and
`host-after.txt` in that case's `raw/`; hard-limit baseline/active/runtime/
after as `host-before.txt`, `host-active.txt`, `host-runtime.txt`,
`host-after.txt` plus the grant-scoped after files in `hard_limit/raw/`.
Keep originals private. Before sealing/exporting, inspect every selected
file for credential material and unapproved identifiers or infrastructure
metadata, including unexpected guest log lines. Exclude unsafe originals
entirely; use the separately reviewed minimal evidence projection and
record any resulting evidence gap. Do not publish raw workspace archives,
kubeconfigs, `kubectl config view`, secrets, tokens, ticket material,
certificate keys, unrestricted CRI/OCI dumps, or host journals. Seal only
the reviewed allowlist through the fixture runner and retain enough
identities/timing to independently join the two sources. The presence of
files or a zero exit from the collector says nothing about qualification.
