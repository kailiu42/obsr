# Native Pod control-plane replay

These cases compare a redacted observation with the pinned episode and its
retained captures. The replay checks the projection, not the identity of the
operator who collected it. Keep the capture window open until the final
settlement/cleanup and any expected delayed replies have been observed.
Missing coverage, ambiguous event order, inaccessible logs, and partial
collection are not evidence of denial or zero operations.

Use only an authorized, isolated test project, cluster, worker pool, and
private storage endpoint. Do not change webhook failure policy, RBAC, pinned
workloads, profile, or normal runtime controls to make a case pass. Do not
dump Secrets, ticket bodies, auth headers, or keys; retain request identities,
response codes, timestamps, workload IDs and outcome metadata instead.

Collect each case separately, against the [pre-run lock and replay
procedure](../../README.md). Keep independent producer captures in the case's
`raw` directory, then pass the JSON described below as the `observation`
argument to `bundle.py seal`. All numbers below are JSON integers (including
counts, sizes and the dispatcher attempt); broker v1 decimal strings must be
converted without rounding. Use `null` or omit an optional field. Project
every actual transition, including extra commits, assignments, or refunds; do
not deduplicate distinct operations. For replicated log entries of *one*
operation, correlate by the producer's request/transaction ID.

## Kind

Use a fresh `kind-*` context with the
[scratch platform admission setup](../../../../../deploy/obsr-scratch/README.md#activation-order).
The [ignored Kind admission
test](../../../../obsr-scratch/tests/admission.rs) describes the fixture and
the two authorized identities for server dry-runs; that test alone does not
collect the samples below. Use the real API server and the node/broker and
gate paths for the control-plane episode. Do not present an injected success,
an in-process admission review, or a broken/missing CSI driver as a deployed
Kind result. Kind does not qualify a userns or Kata host, storage geometry,
or RPM behavior.

### `admission`

Record API and broker/CSI captures. The observation is
`{context, samples, binding}`, where `context` is the actual `kind-*` context.
The five `samples` each have `{mutation, baseline, rejected}`. Each baseline
is a separate admitted server dry-run. Each rejection must come from
`native.scratch.obsr.build`; Kubernetes schema validation, RBAC and network
errors are not substitutes. Each baseline/rejection projection is
`{uid, webhook, admitted, code, diagnostic, inputs}`. Use the real
AdmissionReview UID and the webhook status message, not a newly generated
correlation ID or the outer kubectl error. Normalize an allowed review
without a status to `code: 200, diagnostic: ""`. The projected `inputs` are
`{owner, job_uid, node, role, expired}`: effective owner label, Job UID (the
owner reference in a Pod, or its backing reservation's registered Job UID
where applicable), node-name affinity choice, the targeted CSI role, and
actual reservation expiry against the service clock. When a Job CREATE has
no API-assigned or registered UID, use the registered reservation's Pod
CREATE counterpart for the mutation so the projected workload has a Job UID.

| `mutation` | Change from admitted input | Native denial |
|---|---|---|
| `wrong_owner` | Change the owner label, not the authentic client or its permissions. | `403 scratch workload is not authorized` |
| `wrong_job_uid` | Change the Job controller owner-reference UID on a Pod. | `403 scratch workload is not authorized` |
| `wrong_node` | Change the node-name affinity value to a different test Node with no corresponding reservation. | `403 scratch workload is not authorized` |
| `wrong_role` | Change one scratch volume's `role` to an unsupported value such as `X`. | `403 scratch workload is not authorized` |
| `expired` | Replay the unchanged admitted request after the broker clock reaches the same reservation's expiry. | `410 scratch reservation expired` |

For the separate live binding sample, use a fresh admitted and registered
disposable Job/Pod. Coordinate a wrong-node scheduler-binding conformance
test with the control-plane operator and a second configured, disposable
Kind Node. Watch the same Pod UID during the bind and CSI publication
attempt. The webhook does not intercept `pods/binding`; the check is that
the **actual** binding is refused for scratch publication, not that a
CREATE with `spec.nodeName` was rejected. Keep the binding/API result,
the actual Node UID, the FailedMount/CSI diagnostic and a bounded watch
through retirement showing no publication, usable release, or start.
Project `binding` as `{pod_uid, job_uid, reservation, csi_reservation,
csi_pod_uid, reserved_node_uid, bound_node_uid, bind_accepted, csi_code,
diagnostic, published_roles, release_usable, workload_starts}`. The CSI
request's reservation and Pod UID must match the live binding sample. A
valid negative uses `bind_accepted: true`,
`csi_code: "PermissionDenied"`, and
`diagnostic: "scratch volume binding not authorized"`.

### `start_gate`

Use the authenticated [v1
flow](../../../../../deploy/obsr-scratch/README.md#worker-control-plane-contract)
with no-ticket canaries and distinct reservation/Job/Pod identities for
each sample. Record Pod/container state, the actual evidence and exact
release responses, gate consumption and the harmless workload start
marker. Before a valid release, capture a Pending Pod and no workload
start. Issue a well-formed release with no published revision yet
(`missing_evidence`); use the exact tuple except for a revision actually
observed on a retired attempt for `stale_evidence`; and for
`duplicate_release`, release the current revision, observe its one
consumption, then replay the *identical* request on the same tuple.
Do not subsequently authorize a denied canary; retire it and watch through
termination. The replay may be idempotently acknowledged, but must not
produce a second permit or start.

Project `{context, samples}`. Each sample is
`{scenario, reservation, job_uid, pod_uid, attempt_nonce, requested_revision,
current_revision, stale_revision, pending_before_release, first_reply,
replay_request, replay_reply, consumed_before_replay, gate_consumes,
workload_starts}`. Revisions, reservations, and nonces are lowercase
32-hex IDs. Before publication,
`current_revision` is null; `stale_revision` is null except in the stale
sample. Replies are `{status, code}`; use `code: null` for a successful
204 with no body. The replay request is `{reservation, job_uid, pod_uid,
attempt_nonce, evidence_revision}`; both replay fields are null if no
replay was sent. The two denied samples must have `409 conflict`, zero
consumption and zero starts.

### `cancel`, `evict`, `restart`, `commit`

Use the settlement projection below. Trigger the normal dispatcher cancel,
the Kubernetes Pod Eviction API on the running Pod (with its UID
precondition), or a restart of only the pilot worker, respectively.
Keep the worker's controller identity and state claim across the restart.
Keep watching the old attempt after the fault; a successful exit or a
delayed transfer receipt cannot authorize an old-attempt commit. For
`restart`, exercise one fresh dispatcher retry. For `commit`, use a clean
successful build; storage-side audit must show the Pod wrote only to
incoming staging and only the worker committed. A Pod completion alone is
not a repository publication.

## Real userns and Kata

Follow the [K3s pilot
guide](../../../../../deploy/helm/obsr/docs/k3s-pod-worker.md#opt-in-to-native-rpm-on-dedicated-scratch),
the [scratch node
guide](../../../../../deploy/obsr-scratch/README.md), and, for Kata, its
[dedicated profile and disruption
procedures](../../../../../deploy/obsr-scratch/kata/README.md#explicit-operator-assisted-disruption-checks).
Use the separately pre-reviewed worker profile and image in the runtime
lock (`worker_profile` and `worker_image`), not the pressure preflight's
custom profile and image. Run the two profiles sequentially on the same
pinned Node and boot; quiesce and reconcile the prior attempts before
switching profiles.
Keep the fault scoped to the identified test attempt and coordinate the
recovery with the node operator. Run the permission/role checks against
the normal build pin (`fetch`, `build`, `transfer`), not the separate
no-ticket preflight pin. Use passive observations from the approved
node/runtime management plane and benign workload markers; do not enable
`exec`, add a sidecar, or put credentials into the build phase to take
measurements. Kata requires guest-side mount mode and backing device
observations correlated with the sandbox and mapped LV, not just a host
mount listing. Use the shipped
[`storage-observe.sh`](../../../../../deploy/obsr-scratch/kata/storage-observe.sh)
for passive host snapshots before the run, during the attempt and after
teardown. Compare with the broker's status and charge, not only apparent
free space pooled across unrelated reservations.

### `roles`

Use an admitted, released fixture RPM build with phase observations tied
to the same Job UID, Pod UID and three independently identified volumes.
Project `{identity, job_uid, pod_uid, scratch, mount_mode, fetch, build,
transfer, extra_containers, build_credential_paths_absent}`. `identity`
and `scratch` are defined below. Use `userns_idmapped` or `kata_virtio_blk`
for `mount_mode` from the effective runtime/backend. `extra_containers`
is the complete list outside the three expected containers. Confirm no job
input, ticket, or other credential delivery to `build` in its effective
mount/credential view (`build_credential_paths_absent: true`).

Each phase is `{kind, mounts}`; `kind` is `init` for `fetch`/`build` and
`regular` for `transfer`. `mounts` maps the phase's scratch and companion
mount destinations (not Kubernetes' unrelated base mounts, such as
`/proc`) to `{source, access, lv_uuid}`. `access` is the observed mode
`ro` or `rw`, not just the Pod field. The LV UUID must match that role in
`scratch.volumes`; it is null for `job_input` and `ticket`.

| Phase | Exact relevant mounts (`path: source mode`) |
|---|---|
| `fetch` | `/input: I rw`, `/job: job_input ro`, `/ticket: ticket ro` |
| `build` | `/work: D rw`, `/input: I ro`, `/output: A rw` |
| `transfer` | `/output: A ro`, `/job: job_input ro`, `/ticket: ticket ro` |

### `cancel`, `evict`, `disconnect`, `capability_withdrawal`

Use normal cancel or Eviction while the exact test Pod is running. For
`disconnect`, isolate only the disposable node's relevant control-plane
traffic under the staging outage procedure, retaining independent
observation on the node/console. While unreachable, observe frozen
capacity, no further ticket extension or usable start, and no replacement
reservation or assignment. Restore connectivity before erase and credit
are accepted as proved; reconcile the original node. Retry through the
dispatcher with a fresh attempt, not by reusing the old reservation, nonce,
or any volume identity. For `capability_withdrawal`, start with native
capability advertised and a running test attempt. Use a reviewed failure
of the pilot's capability/qualification check (for example, loss of the
native validation dependency), then reconcile the affected attempt.
Keep an otherwise eligible second test job queued through the gateway
observation window. A manual drain or cordon alone does not demonstrate
failure-driven capability withdrawal; routing the queued workload through
a fallback executor is also not a pass.

## Settlement projection (both paths)

The object is `{job_id, identity, old, retry, events, freeze, withdrawal,
refunds}`. `job_id` is the dispatcher job ID shared by any retry.
`identity` is `{node_uid, boot_id, profile, image}` from the observed Node
and launch pin. The Kind values match the lock's `profile` and `image`;
for real workers they match `worker_profile` and `worker_image`. `old` and optional
`retry` use `{number, job_uid, pod_uid, outcome, scratch, transfer}`.
`outcome` is `succeeded`, `failed`, or `discarded` from the dispatcher
settlement, not merely the Pod phase. `transfer` is null when no
incoming write was observed; otherwise it is `{incoming_writes,
other_writes, commit_requests}`. Derive these from the Pod/sandbox's
metadata-attributed storage calls (only writes to that attempt's
incoming staging), and include all Pod commit requests, not just accepted
ones. Never copy credentials into the projection.

`scratch` is null for Kind. For real runtimes it is
`{reservation, nonce, charged_bytes, volumes}` (reservation IDs and
nonces are lowercase 32-hex). `volumes` maps `D`, `I`, and `A` to
`{lv_uuid, fs_uuid, grant, length, free_blocks, inodes, journal_blocks}`.
Use the actual reservation evidence and backing devices. `grant` is the
advertised allocatable bytes from the broker; `length` is the bounded
device length, and `free_blocks`, `inodes`, and `journal_blocks` are the
published pre-use measurements. `charged_bytes` is the sum of the actual
extent-rounded reservation charges, not the sum of advertised grants.
`refunds` maps decimal dispatcher attempt numbers to observed refunded
bytes for that reservation; it is `{}` on Kind.

`events` is an ordered array of `{attempt, step}`. Correlate API events,
worker and gateway records, and, on real nodes, broker and passive host
snapshots by dispatcher attempt, Job/Pod UIDs and reservation. Use verified
causal ordering and observation barriers when producer clocks cannot
resolve order; do not sort ambiguous events to the required order.

| `step` | What to record |
|---|---|
| `assigned`, `started` | Dispatcher accepted the assignment; the exact Pod actually began workload execution afterwards. |
| `cancelled`, `evicted`, `restarted`, `disconnected`, `capability_withdrawn` | The relevant fault was applied to the running old attempt (cancellation accepted, eviction initiated, worker restart, connectivity lost, or failure-driven declaration withdrawn). No trigger in clean `commit` or retry. |
| `qualification_revoked`, `ticket_revoked`, `release_revoked` | The old attempt lost authority to complete, any old ticket became unusable (including by expiry with renewal stopped), and its start release can no longer be used. Each must precede `job_deleted`, not just be inferred from deletion. Use the corresponding retirement signals for the successful/retry path. |
| `job_deleted` | UID-qualified deletion or disappearance confirmed from the API after revocation. Watch the companion objects as well; do not credit an unrelated Job's deletion. |
| `frozen`, `reconnected` | Disconnect only. Confirm frozen state during the outage; later record confirmed reconnection to the original node. |
| `stopped`, `fenced` | Real runtime: prove the matching process/sandbox is stopped or positively fenced from block devices. An API `Failed` or `NotReady` flag is insufficient. |
| `detached`, `erased`, `refunded` | Real runtime: all matching D/I/A holders, mounts, and attachments gone; broker reported actual erasure; the reservation's one full extent credit became available. Stop or fence, and detach/unmount, must precede erasure. A DELETE 204 or `Revoking` is not erasure or a refund. |
| `incoming_staged`, `pod_succeeded`, `worker_committed` | Capture staging and any actual Pod success; accepted commit transactions are counted individually. On a success there is exactly one worker commit after Pod success, and no old-attempt commit on a fault, even if a stale Pod succeeded. |
| `settled` | Authoritative final dispatcher result for that attempt, not just an exit. Any retry must be assigned after the old attempt settles, and on disconnect also after reconciliation/refund. |

`freeze` is null except in `disconnect`, where it contains `{charged_bytes,
refunded_bytes, new_reservations, new_assignments, ticket_renewals,
usable_release}` covering the full outage, with the old extent charge
unchanged and every renewal, release, refund and additional work count
zero. `withdrawal` is null except in `capability_withdrawal`, where it is
`{capability_advertised_before, capability_advertised_after,
failure_diagnostic, queued_job_id, pending_at_end, new_assignments,
new_reservations}`. Keep the actual failing qualification diagnostic and
gateway/dispatcher snapshots; the probe must still be queued when the
observation closes, with no new assignment or reservation.
