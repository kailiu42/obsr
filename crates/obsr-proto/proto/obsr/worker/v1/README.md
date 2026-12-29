# Worker protocol v1

`obsr.worker.v1.WorkerGateway` is the dispatcher–worker control protocol.
Workers initiate every connection; dispatchers never dial workers. Control and
live logs use gRPC over HTTP/2 with TLS. Input files and staged results go
directly over HTTPS to storage, using the worker-facing subset of
`obsr.storage.v1` defined here.

P0 provides the schemas, generated Rust client and server interfaces
(`obsr_proto::worker::v1`), the capability library and shared HTTP validation
and constants. It does not provide running services. The dispatcher (OBSR-20),
worker (OBSR-23), and storage services (OBSR-10, OBSR-17, OBSR-18) implement and
enforce the behaviors below. In particular, the crate does not configure TLS,
authenticate OIDC, look up leases, or read or write storage.

## Versioning

- Within v1, only add fields, messages, enum values, `oneof` branches, or RPCs.
  Do not renumber, rename, retype, or reinterpret existing fields. If a field
  is removed in an incompatible version, reserve both its number and its name;
  reservation does not make removal compatible with v1. Buf lint, format, and
  `FILE` breaking checks guard the protobuf definitions in CI.
- Introduce breaking changes in `obsr.worker.v2` under `obsr/worker/v2/`.
  Serve v1 and v2 in parallel during migration. The worker-facing HTTP
  contract is versioned with the worker protocol.
- Receivers tolerate unknown fields, unknown enum values (handle as
  `UNSPECIFIED`), and unknown `oneof` branches. Record and ignore unknown
  content rather than fail or disconnect solely because it is unknown. This
  does not make required understood messages, such as `Hello`, optional. Do
  not log raw messages or credentials when reporting unknown content.
- Within v1, `Hello.protocol_revision` advertises the worker's revision;
  `Welcome.protocol_revision` selects a mutually supported revision. Revisions
  increase monotonically. Send or depend on newer behavior only when the
  negotiated revision supports it.

## Session and leases

`Session` is a bidirectional stream of `SessionRequest` and
`SessionResponse` envelopes, each carrying a `oneof`. Configure both peers'
send and receive message limits to **16 MiB**: expanded build configurations
and dependency lists can make an assignment several MiB.

1. **Connect.** `Hello` must be the first worker message. It identifies the
   worker and pool, advertises host/build architectures, hardware (CPU flags,
   processors, jobs, memory/swap/disk in bytes, native-only), sandbox, host
   labels, Linux version/flavor, worker version, revision, and slot count.
   Revision 2 workers also advertise capacity, execution class and capabilities.
   `git_commit` and `crates` are optional build information for diagnostics,
   not inputs to matching or leasing. When reconnecting, the worker lists
   outstanding `(job_id, attempt, lease_id)` tuples in
   `resume`. If `resume` has more entries than `slots`, the dispatcher rejects
   `Hello` with `INVALID_ARGUMENT`. For each job, only the entry with the highest
   attempt and, within that attempt, the highest lease ID is considered for
   resume. The dispatcher discards older attempts and ignores duplicate entries
   for the same attempt. A successful handshake returns `Welcome` with the
   session ID, selected revision, and heartbeat interval in seconds.
   `UpgradeRequired` gives a minimum worker version and reason if an upgrade
   is required.
2. **Advertise capacity.** An active worker sends `Ready` with its free slots;
   at revision 2 it can also report its free resources. The dispatcher assigns
   work in response to available capacity. `Heartbeat`
   reports each slot as idle or busy and identifies its job and attempt if
   busy. Heartbeats are liveness reports, not completion or lease authority.
3. **Assign and start.** `AssignJob` carries the job ID, attempt, lease ID and
   expiry, job name, and capability token. Exactly one payload is required:
   nonempty `buildinfo` or `yocto_task`. `buildinfo` is bytes of OBS-compatible
   `<buildinfo>` XML, including expanded project configuration; the worker
   parses it using the `obsr-model` DTO. At revision 2 the assignment can also
   carry a resource grant. `JobStarted` reports the
   slot selected for that assignment. The job ID is a nonzero `uint64`; the
   `uint32` attempt starts at 1. Lease IDs are `uint64` generation identifiers:
   the dispatcher issues a new generation on initial assignment and when
   transferring an attempt to a reconnected session. Absolute timestamps in
   the schema are `uint64` Unix seconds.
4. **Run and renew.** The worker resolves and downloads inputs and streams logs
   separately from `Session`. A `LeaseRenewed` carries the job, attempt, lease,
   new expiry, and a fresh capability token. Replace the previous token for
   new requests. On reconnect, a resume entry is a request, not a grant:
   resume only attempts the dispatcher confirms as still owned, and use the
   lease and token returned for the new session. If an attempt or lease has
   been superseded, stop the old assignment; do not submit its result.
5. **Finish.** Stage output files and call `CommitResult`; it is authoritative
   for result submission. `JobFinished` reports the outcome and whether it
   was committed, and releases the slot. It does not commit a result.
   At revision 2, an assignment rejected before `JobStarted` ends with
   `RejectJob` instead of `JobFinished`, without a `CommitResult` call.

Session reports apply only to the sending session's current assignments.
PostgreSQL is the authority for current attempts and lease generations;
session routing and heartbeat state are not substitutes for it. An expired
attempt can be requeued by the backend, fencing out the old assignment.

`CancelJob` and `Sysrq` target a specific job and attempt. `Sysrq` requests the
indicated diagnostic action. `Drain` stops new assignments without cancelling
in-flight work. `CancelJob` has three modes:

| Mode | Worker behavior |
| --- | --- |
| `KILL` | Stop the build, upload the log, and submit `FAILED`. |
| `DISCARD` | Stop the build and discard the result without committing it. |
| `BADHOST` | Stop the build and submit `BADHOST` with only the log; the backend requeues the job. |

The result outcomes mirror OBS `putjob`: `SUCCEEDED`, `FAILED`, `UNCHANGED`
(the build output did not change), `BADHOST`, and `GENBUILDREQS` (generated
build requirements changed).

## Revision 2: resource grants

`Hello.capacity` and `Ready.free` report the maximum grant the worker can
accept after subtracting its reserves and the next build's executor overhead.
CPU uses millicores; memory and disk use bytes. Omitted `free` means unknown;
an explicitly present all-zero vector means exhausted. `free_slots` still
limits concurrent builds. Unknown or `UNSPECIFIED` execution classes do not
satisfy VM or KVM isolation.

`AssignJob.grant` sets the charged resources, build parallelism (`jobs`, or
`-j`) and CPU burst limit. Charged memory and disk are build-usable limits and
exclude executor overhead. An omitted grant uses the worker's static local
specification. A present grant with no `charged` vector or any zero numeric
field is invalid.

Only send `RejectJob` before `JobStarted`. It distinguishes temporarily
insufficient resources, a grant that exceeds worker capacity, and an invalid
grant. Ignore a rejection whose `lease_id` does not match the current
assignment.

Revision 2 workers send the new `Hello` fields before negotiation. Send
`Ready.free`, `AssignJob.grant`, `CommitResultRequest.telemetry` and
`RejectJob` only after negotiating at least `obsr_proto::RESOURCE_PROTOCOL_REVISION`.
In particular, a revision 1 dispatcher disconnects a worker that sends
`RejectJob`. Revision 1 workers continue to use their slots and static sizing.

Every numeric measurement in `ResourceTelemetry` is optional: absence means
unknown, not zero. Log signals are weak evidence, since build output can
spoof them. Convert evidence to UTF-8 lossily, remove NULs and truncate on a
character boundary to `obsr_proto::MAX_EVIDENCE_BYTES` (4 KiB). Receivers must
validate lengths and ranges themselves, must not log raw evidence and must
not use telemetry for authorization.

## Revision 3: ProjectBoot failures

At `obsr_proto::PROJECT_BOOT_PROTOCOL_REVISION` or later, a worker can include
`CommitResultRequest.boot_failure` in a ProjectBoot `FAILED` result. The
field identifies a failure during input preparation (`INPUT`), launch
(`LAUNCH`), handshake (`HANDSHAKE`), or the boot session (`SESSION`). Send
one of those four phases or omit the field; `UNSPECIFIED` does not identify
a ProjectBoot failure. The manifest must contain `logfile` and may also
contain `meta`; other files and duplicate names are invalid. The usual
staging limits still apply.

A dispatcher may recognize a ProjectBoot failure only under the signed
`project_boot_capable` grant for the request's lease. A recognized failure
is terminal `FAILED` regardless of resource telemetry. The grant does not
replace worker authentication, job or lease fencing, or storage authorization.
Resource grants and telemetry still use revision 2.

## Revision 3: Yocto

Yocto additionally requires an exact `obsr_proto::YOCTO_CAPABILITY` (`yocto`)
entry in `Hello.capabilities` and a negotiated revision of at least
`obsr_proto::YOCTO_PROTOCOL_REVISION`. ProjectBoot-only revision 3 peers do
not imply Yocto support. The dispatcher must not send a Yocto assignment
to a peer that does not meet both requirements, including on resume. Workers
advertising `yocto` do not receive ordinary package assignments.

- `AssignJob.yocto_task` replaces, and must not accompany, ordinary `buildinfo`.
  It identifies the schema version, positive plan ID, execution mode, OBS
  build units (including flavors), ordered immutable layer snapshots, and
  immutable cache inputs. Its `execution` field carries the frozen build
  context selected by the dispatcher, not values inferred from a plan report.
  A layer snapshot is identified by its project and snapshot ID, not its Git
  commit alone. Cache inputs identify a trust domain, object kind, relative
  path, and SHA-256; they are not arbitrary URLs or grants. Verify retrieved
  bytes before use. The ordinary resource grant and lease rules still apply.
  The sstate relay reports cache misses for objects belonging to BitBake PNs
  in `ignore_sstate`, equivalent to rebuilding after `cleansstate` without
  changing signatures.
- `SessionRequest.job_progress` is optional and may be coalesced or dropped.
  Report progress only for an assignment received or resumed by the session,
  with its current job, attempt, lease, and an assigned unit. Advance the sequence
  across all units for that lease; gaps are allowed and a new lease starts a
  new sequence. Stale or out-of-order reports do not affect the job. Progress
  does not renew the lease, commit results, or block heartbeats and terminal
  messages.
- `CommitResultRequest.yocto_output` is for a Yocto assignment only and
  cannot accompany `boot_failure`. It reports outcomes for build units
  including successes in a partially failed batch. Success includes cache
  restoration and carries the actual signature, which may differ from the
  expected one. Failure can include a signature and a diagnostic; do not
  log raw diagnostics. A blocked unit names the dependency that prevented
  execution. Signatures and artifact digests are lowercase SHA-256 hex.
  Artifact paths are relative to the upload root and refer to `ResultFile.name`
  in `files`, with the same size and digest; payload bytes are not embedded.
  Use the trusted lease and assigned units, not the report, to determine
  which units may be imported. Reject duplicate unit results, ambiguous
  artifact ownership, mismatched reports, and unknown required schema
  versions or statuses. The usual message and manifest limits still apply.

A Yocto `SUCCEEDED` requires a report. A `FAILED` without a report must
contain only `logfile` and optional `meta`; resource failures may be retried.
`BADHOST` must omit the report and include only `logfile`; it requeues the
job and temporarily excludes that worker. `DISCARD` releases the lease
without committing any result. The gateway uses the durable job kind, not
the presence of a report, to select the commit path. It never falls back to
ordinary single-package publication for a Yocto job.

### Yocto execution context

Dispatcher and worker use `obsr_proto::yocto::validate_task_for_session` with
the negotiated revision and effective capabilities to check the payload.
Old revision 3 messages still decode, but a Yocto task without `execution`
or any required snapshot `storage_url` is incomplete. For any invalid or
unsupported task, the worker sends
`RejectJob(REJECT_REASON_INVALID_GRANT)` before `JobStarted`; do not run the
runner or call `CommitResult`.

- The encoded `SessionResponse` carrying `AssignJob` must not exceed
  `MAX_MESSAGE_BYTES` (16 MiB). The scheduler budgets for the longest
  permitted storage URLs and the assignment envelope before enqueueing.
  The dispatcher checks the exact response size before sending; if it is
  too large, it releases the lease as `InvalidGrant` without sending the
  assignment.
- `schema_version` must be `1` or `2` and obey the
  [recipe check policy](#recipe-check-policy). `plan_id` must be positive,
  and `mode` either `BATCH` or `PRECISE`. The `units` list must be nonempty,
  with nonempty, distinct entries. Units are OBS identifiers, not BitBake
  targets.
- `release` must be `KIRKSTONE` or `SCARTHGAP`. `executor_image` is an OCI
  **manifest** digest (`sha256:` followed by 64 lowercase hex digits).
  `context_digest` is the frozen `yocto_contexts.digest` (64 lowercase hex
  digits, no prefix); it is for audit, not recomputation or authorization.
- All snapshot IDs are positive; snapshot commits and `revisions` values
  are 40 lowercase hex digits. Projects, including `bitbake.project` and the
  optional `core_project`, match `[A-Za-z0-9_+][A-Za-z0-9_.+:-]*`.
- Each layer and BitBake snapshot carries its own `storage_url`, an absolute
  HTTPS gateway base URL that may include a path prefix. The dispatcher takes it
  from the snapshot project's src shard (`projects.src_shard_id` →
  `storage_shards.external_url`); snapshots may live on different shards.
  Never log the URL. Before attaching a capability or sending any request,
  the worker must parse the URL and check it against its locally configured
  `TrustedOrigins`. If the URL is missing or fails either check, send
  `RejectJob(REJECT_REASON_INVALID_GRANT)` before `JobStarted`.
  Remove a trailing `/` and append `v1/layers/<project>/<snapshot_id>/…`,
  encoding each segment separately. Do not resolve it as a relative URL
  reference or follow redirects. See
  [Yocto layer snapshots](#yocto-layer-snapshots) in the
  [Storage HTTP subset](#storage-http-subset) for routes and grants (OBSR-525).
- `machine`, `distro`, `mount`, revision keys (BitBake PN), and each `subdir`
  segment match `[A-Za-z0-9_+][A-Za-z0-9_.+-]*`. There are at most 256 layers
  with distinct projects and distinct mounts. No layer project may equal
  `core_project` (default `obsr:oe-core`). An empty `subdir` names the tree
  root; otherwise it is a `/`-separated path with no leading or trailing `/`,
  empty segments, `.` or `..`.
- `targets` contains 1–256 distinct entries matching
  `[A-Za-z0-9_+][A-Za-z0-9_./+:-]*`, with no `..` segment or trailing `/`.
  The identifier patterns above are limited to 255 bytes per identifier;
  `subdir` as a whole is limited to 1024 bytes. `revisions` has at most 4096
  entries; `local_conf` is UTF-8 and limited to 65,536 bytes. Never log its
  contents. The runner separately enforces OBSR-managed BitBake variables.
- `domain_chain` contains 1–16 distinct positive IDs in order from the job's
  domain to the root. Each input must name a domain on that chain, a known
  kind (`SSTATE`, `DOWNLOAD`, `PLAN`, or `ATTRIBUTION`), a relative object
  path, and a 64-digit lowercase hex SHA-256 of the object.

Use the same frozen inputs and sandbox paths as the planner (RFC-0005 §8.1).
The worker uses `release` to select its executor configuration and must match
the local image's manifest digest to `executor_image`. Neither field is sent
in the runner JSON. Construct the runner's `build` request as follows:

| Runner field | Source |
| --- | --- |
| `schema_version` | The runner's own schema version (`1` for the existing runner), not the worker protocol's `YoctoTask.schema_version` |
| `bitbake_commit` | `execution.bitbake.commit` |
| `core_project` | `execution.core_project` when present; otherwise omit |
| `machine`, `distro`, `targets`, `local_conf`, `revisions` | Corresponding `execution` fields, unchanged |
| `layers` | `{project, mount, subdir, commit}` for each `YoctoTask.layers` entry in order; convert an empty `subdir` to `"."` |
| `units` | `YoctoTask.units` |
| `jobs` | `AssignJob.grant.jobs`, or the worker's local static configuration if the grant is absent |
| `cache` | Worker-owned relays (`sstate`, `hashserv`, `prserv`), as `{"unix":"<filename>"}` under `/obsr/sockets` or `{"vsock":<port>}` on host CID 2; omit `parse` |
| `proxy`, `proxy_ca` | Omit for `build` |

The bundled oe-core is not in `layers`. Mount each layer's snapshot tree
read-only at `/obsr/layers/<mount>`. Stage the BitBake snapshot tree at
`/obsr/bitbake/source` with its verified commit in `/obsr/bitbake/commit`,
and mount the parent `/obsr/bitbake` read-only. Do not expose credentials to
the runner.

The capability must grant each layer and BitBake snapshot via the exact
`LayerGrant{project, snapshot_id}`. Every domain in `domain_chain` requires
`CacheGrant` read access; the first also requires write access. Check pinned
sstate objects in `inputs` before looking for sstate in chain order. Use only
the first domain for sstate writes and bbserv. Payload validation does not
confer grants or prove ancestry. The dispatcher must use the authoritative
chain and refuse to dispatch if the required grants exceed the capability
limits (256 grants combined or 8 KiB per token).

## Recipe check policy

This policy controls the recipe's own checks, not post-build validation.
It is frozen with the assignment and must not change on retry or resume.
For ordinary jobs it is the optional `<check>` element inside `buildinfo`
XML, still carried at `AssignJob` tag 6. Omitted means the legacy
checks-enabled default, `0` disables checks, and `1` enables them.
Reject all other values. A prior protobuf decoder still reads the same
opaque XML bytes; that does not mean the prior worker can honor `0`.

Yocto carries the exact excluded units in `YoctoTask.check_disabled_units`
(repeated string, tag 9). Use schema `1` if and only if the list is empty
(tag omitted), and schema `2` if and only if it is nonempty. Reject any
other version and either noncanonical version/list combination. Each
entry is an OBS multibuild name, including its flavor when present. The
list is strictly ascending by the full name, with no duplicates. Each
entry must belong to the frozen execution closure; exclusions can name
dependencies outside the assignment's `units` list. Do not widen an
exclusion to other flavors or treat it as an `ignore_sstate` entry.
A prior protobuf decoder skips tag 9 but still sees schema `2`, which a
schema-1-only worker must reject, not run with checks enabled.

The following are recipe-check eligibility rules; the usual job, worker
and resource matching rules also apply. Labels are exact and
case-sensitive entries in `Hello.capabilities`, not prefixes or aliases.

| Assignment | Minimum negotiated revision for this policy | Required capabilities |
| --- | --- | --- |
| Ordinary, `<check>` omitted or `1` | No additional requirement | None for recipe checks |
| RPM, `<check>0</check>` | No additional requirement | `recipe-check-v1:rpm` |
| Debian, `<check>0</check>` | No additional requirement | `recipe-check-v1:debian` |
| Arch, `<check>0</check>` | No additional requirement | `recipe-check-v1:arch` |
| Alpine, `<check>0</check>` | No additional requirement | `recipe-check-v1:alpine` |
| Yocto, schema `1` | 3 | `yocto` |
| Yocto, schema `2` | 3 | `yocto` and `recipe-check-v1:yocto` |

Apply these rules using the **current** session's negotiated revision and
effective capabilities both before initial assignment and on reacquisition
or resume. A previous `Hello` or lease does not establish support on a
reconnected session. If any requirement is missing, do not send or resume
that assignment on the session. Do not strip `<check>0</check>`, clear the
exclusions, or downgrade the Yocto schema to make a worker eligible.
Reject missing, conflicting, or invalid payloads rather than inferring
their job type or treating them as checks enabled.

Deploy the assignment gates to all dispatchers before enabling producers
to freeze disabled checks. Roll out workers with end-to-end executor support
for each format before advertising its `recipe-check-v1:*` capability (using
the exact labels above). Enable disabled-check jobs only after both are in
place. Older workers can still take eligible checks-enabled work; jobs
requiring suppression must wait for a capable worker.

## Job RPCs

| RPC | Semantics |
| --- | --- |
| `StreamLog` | Separate client stream of `(job_id, attempt, offset, data)` chunks for one attempt. Offsets count bytes. Deduplicate retried bytes by offset and return `received_offset`, the next byte position accepted for resume. The log uploaded with the result, not this live stream, is the archive. |
| `ResolveInputs` | Returns one entry per source file (name, MD5, SHA-256, size, URL) and per dependency binary (project, repository, arch, package, name, filename, header MD5, SHA-256, size, URL). The worker caches by SHA-256. Storage URL layouts are opaque to the worker. |
| `BeginUpload` | Returns the attempt's staging URL, `max_chunk_bytes`, and `expires_at`. Retries for the same attempt return the same staging location. |
| `CommitResult` | Submits the job, attempt, lease, outcome, and manifest entries with name, size, SHA-256, and MD5. It can also carry resource telemetry at revision 2 and either a ProjectBoot failure phase or Yocto results at revision 3, subject to the rules above. Repostore checks the staged bytes against the manifest before acceptance. The operation is idempotent by `(job_id, attempt)`. |

On commit, `ACCEPTED` means the result was accepted, `ALREADY_COMMITTED`
means it had already been accepted (not replaced), and `MISMATCH` identifies
files that did not match staging in `mismatched`. `MISMATCH` does not commit a
result. Digest strings use lowercase hex.

| Job RPC status | Meaning | Worker handling |
| --- | --- | --- |
| `UNAUTHENTICATED` | The OIDC bearer or job capability is missing, invalid, or expired, including a capability that expires during `StreamLog`. | Retry with current credentials. |
| `PERMISSION_DENIED` | The caller lacks the worker role, the capability does not cover the requested job and attempt, or the worker named by the capability is not registered to the authenticated subject. | Treat the assignment as fenced. |
| `FAILED_PRECONDITION` | The job attempt is no longer current, a live RPC has no matching active lease, or `CommitResult` has a mismatched lease or a fenced or conflicting result. | Treat the assignment as fenced. |
| `INVALID_ARGUMENT` | The log stream is empty, changes job or attempt, or contains a chunk whose end offset overflows or exceeds `2^53` bytes; or the result manifest or outcome is invalid. | Classify as a `FAILED` outcome. |
| `NOT_FOUND` | `ResolveInputs` could not find the scheduled source revision or an indexed dependency. The scheduled buildinfo cannot be built. | Upload the log and submit `FAILED`, not `BADHOST`. |
| `RESOURCE_EXHAUSTED` | A `StreamLog` chunk exceeds 1 MiB. | Classify as a `FAILED` outcome. |
| `INTERNAL` | The dispatcher encountered invalid buildinfo or an out-of-range capability timestamp. | Classify as a `FAILED` outcome. |
| `UNAVAILABLE` | A dispatcher dependency is unavailable, including the identity provider. | Retry using the RPC's offset or idempotency semantics. |

If the local lease generation changed while an RPC was in flight, retry a
failed call with the current lease and credentials instead of treating the
old error as final. The worker also retries `DEADLINE_EXCEEDED`, `UNKNOWN`,
and `CANCELLED`. The `FAILED` classification does not itself commit a
result: a non-fencing live-log error does not determine the build outcome,
and a failed staging or commit RPC can leave the result uncommitted.

### Project certificate

`obsr.worker.v1.ProjectCertificate/Get` is an independent unary RPC on the
worker gateway listener. It takes only `job_id` and `attempt` and uses the
same credentials and live-lease checks as `ResolveInputs`. It does not require
a newer session revision. Dispatchers without this RPC return `UNIMPLEMENTED`;
workers that do not need a certificate need not call it.

The dispatcher resolves the durable job's build target project, not the
source project, selecting the effective signing key from the target, its
nearest ancestor with an active key, or the global key. A successful response
contains only one self-signed public RSA/SHA-256 X.509 `CERTIFICATE` PEM block
(at most 16 KiB, no trailing data). It is valid at lookup time, is not a CA,
allows digital signatures, and matches the selected OpenPGP primary key.
`NOT_FOUND` means the effective key or its certificate is missing. `INTERNAL`
means the selected key has expired or the certificate is invalid, outside its
validity period, or does not match the key. The dispatcher never tries another
key after selecting an effective key and does not cache the result across
calls.

### Project public key

`obsr.worker.v1.ProjectPublicKey/Get` is an independent unary RPC on the same
TLS listener as `WorkerGateway`. It takes only `job_id` and `attempt` and
requires the same credentials and live-lease checks as `ResolveInputs`.
It does not change session revision negotiation. Dispatchers without this
RPC return `UNIMPLEMENTED`; workers that do not need the key need not call it.

The dispatcher resolves the durable job's build target project, not the source
project. It selects the effective signing key from the target, its nearest
ancestor with an active key, or the global key. It validates the selected
certificate and encodes it anew as one OpenPGP `PUBLIC KEY BLOCK` in
`public_key_armored`. Both the stored armor and returned bytes are limited to
`obsr_proto::MAX_PROJECT_PUBLIC_KEY_ARMORED_BYTES` (65,536 bytes).

`NOT_FOUND` means there is no effective key. `INTERNAL` means the selected
key is expired or revoked, its fingerprint does not match the stored
fingerprint, its self-signatures or bindings are invalid, or its armor is
malformed, contains mixed or trailing data, or exceeds the limit. A database
failure returns `UNAVAILABLE`. The dispatcher
does not fall back after selecting a key, cache the result across calls, or
require or generate an X.509 certificate or invoke pesign.

## Authentication and fencing

Use TLS with server identity verification; deployments may also require mTLS.
Obtain the OIDC access token using the worker pool's client credentials, with
the `obsr-worker` role. All RPCs carry
`authorization: Bearer <OIDC access token>`; validate it when accepting the
RPC, not on every message of an open stream. Bound connection lifetime and
reconnect with a fresh token. All job RPCs additionally carry the
capability in `obsr-capability` metadata
(`obsr_proto::capability::CAPABILITY_METADATA_KEY`).

Validate the capability against the authenticated worker and request job and
attempt. A valid signed capability proves scope and the claimed tuple,
**not** that the tuple is still current. Use authoritative lease state for
fencing on every dispatcher replica:

- `ResolveInputs`, `ProjectCertificate/Get`, `ProjectPublicKey/Get`,
  `BeginUpload`, and the opening of `StreamLog` require the current attempt to
  be dispatched or building, with a lease generation matching the capability.
  A cancellation request does not by itself end this lease; `KILL` and
  `BADHOST` still allow `BeginUpload` to stage the log.
- `StreamLog` checks lease state at stream start, not on every chunk. Before
  accepting each chunk, it checks capability expiry with the same clock-skew
  tolerance as initial verification. If the capability has expired, the
  dispatcher returns `UNAUTHENTICATED` without appending that chunk. Retry
  with a fresh capability from the last acknowledged offset.
- `CommitResult` requires the current attempt and a request lease matching
  the capability, but does not require an active lease at the dispatcher.
  Repostore atomically fences acceptance against the current attempt and
  lease, and can recognize an identical retry after the lease has ended.

HTTP uploads are scoped to `incoming/<job>/<attempt>/`, not a separate
directory per lease generation. Staging a file never makes it a result.
Storage HTTP checks the capability's scope and time window, not the live
lease. A token may still authorize scoped reads and staging after
cancellation, lease replacement, or requeue, until its time window closes.
Repostore must keep
staging isolated from accepted results and ensure verified bytes cannot be
changed by a concurrent or late PATCH before promotion. Only the fenced
commit can make them authoritative. Storage services enforce staging quotas
and collect abandoned uploads.

Treat both credentials as secrets: never log them, put them in URLs, or pass
them into the build environment. Send the OIDC access token only to the trusted
dispatcher and the capability only to that dispatcher and the trusted OBSR
storage endpoints. Check returned URLs against configured trusted HTTPS
origins before attaching credentials. Never forward credentials to redirected
targets outside the trusted endpoints, across origins, or to cleartext. An
opaque URL path is not a trust decision.

### Capability token

The format is `obsrcap.v1.<kid>.<claims>.<sig>`. `kid` is a nonempty ASCII key
identifier using letters, digits, `_`, and `-`. `claims` is the protobuf
encoding of `obsr.worker.v1.CapabilityClaims`, encoded as unpadded base64url.
`sig` is the unpadded base64url Ed25519 signature of the ASCII prefix
`obsrcap.v1.<kid>.<claims>`. Verify strictly with the key selected by `kid`
before parsing claims.

- Claims bind the nonzero job ID, attempt and lease ID, worker ID, issued-at time, and
  expiry (`not_after`). `SourceGrant` grants a read at an exact
  `(project, package, srcmd5)` tuple. `BinaryGrant` grants a read at an exact
  `(project, repository, arch)` tuple. The job and attempt imply permission to
  write only that attempt's incoming area.
- `project_boot_capable` grants ProjectBoot failure reporting for the signed
  lease. A missing claim, including in a token issued before revision 3, is
  `false`. The claim does not change storage access.
- `LayerGrant` authorizes reads of the exact `(project, snapshot_id)` pair.
  `CacheGrant` authorizes reads and writes independently in the exact trust
  domain. An ancestor domain must be granted explicitly; there is no implicit
  inheritance or fallback to source or binary grants. A build must not write
  to the download mirror. Missing layer and cache grants give no access.
- Claims may only grant permissions. A restriction that a v1 verifier does
  not understand would be ignored by protobuf decoding and could admit a
  request that must be denied. Such a change requires `obsrcap.v2`.
- The library limits tokens to 8 KiB, lifetime to 24 hours, and the combined
  number of grants to 256. The default clock-skew tolerance is 30 seconds in
  either direction; synchronize participating clocks. Issue short-lived
  tokens tied to the lease, with `not_after` about 60 seconds after the lease
  expiry, rather than treating the maximum lifetime as a default.
- Only the dispatcher holds the Ed25519 private key (PKCS#8 PEM, deployed as
  a Kubernetes Secret). Dispatcher and storage verifiers hold a public keyring.
  To rotate, distribute the new public key first, switch signing to the new
  `kid`, and retain the old public key through the last possible old-token
  expiry, including clock skew.
- `obsr_proto::capability` signs and verifies tokens without I/O. A
  `VerifiedCapability` can check a job or lease tuple and authorize a
  `StorageAccess`; it does not check server-side lease state. Workers treat
  tokens as opaque: wrap the tokens from `AssignJob` and `LeaseRenewed` with
  `CapabilityToken::try_from` for transport without verifying their contents.

## Storage HTTP subset

Send `Authorization: Bearer <capability token>` on every worker storage
request. A missing or invalid capability returns `401` with
`WWW-Authenticate: Bearer error="invalid_token"`; a valid capability outside
the requested resource's grant returns `403`. Check at request start; expiry
alone does not interrupt an already authorized stream. Subsequent requests
need a valid token. The Rust worker data-plane client is
`obsr_storage_client::worker`.

### Download

Fetch ordinary build inputs only from the trusted URLs returned by
`ResolveInputs`, one file per `GET` (not a cpio archive). Servers support a single byte `Range`,
returning `206` and `Content-Range`, and supply a strong `ETag`. Compare the
validator when resuming; do not combine bytes from different representations.
A full response carries `Repr-Digest: sha-256=:…:` ([RFC 9530][digest]),
with the raw SHA-256 bytes encoded in standard base64 inside the colons.
Always check the assembled file against the manifest's SHA-256 before using
or caching it, even if the transfer included a digest header.

### Yocto layer snapshots

Use `YoctoLayerSnapshot.storage_url` or `YoctoBitbakeSnapshot.storage_url`
as the base for the corresponding snapshot. Follow
[Yocto execution context](#yocto-execution-context) to validate that base
and append the route. The worker-facing routes are
`GET /v1/layers/{project}/{snapshot}/manifest` and
`GET|HEAD /v1/layers/{project}/{snapshot}/blobs/{sha256}`. `LayerGrant`
must exactly match both the project and the numeric snapshot ID in the
path; neither a `current` alias nor a Git commit selects a snapshot.
The same rules apply to Layer and BitBake snapshots. The tree, file and
diff routes remain service-only.

A missing, invalid or expired capability returns `401`; a valid token
without the exact grant returns `403` before lookup. After authorization,
an absent snapshot or a blob that does not belong to that snapshot
returns `404`.

Use the validated manifest to select blobs. Request the identity
representation and verify the streamed byte count and SHA-256 against
the manifest before using or caching a blob. The worker daemon holds
the capability; do not pass it into the build sandbox.

### Yocto cachestore

Configure a separate trusted HTTPS cachestore origin independently of jobs.
On this origin, `/v1/cache/<domain>/<kind>/<path>` identifies an immutable
object. `domain` is a positive decimal trust-domain ID and `kind` is
`sstate`, `download`, `plan`, or `attribution`. Encode each validated path
segment separately; never treat the input reference as an absolute URL.
Authorize each request by its operation and exact domain. Do not follow
redirects.

`GET` streams the identity representation with `Content-Length` and
`Repr-Digest`; `HEAD` returns the same headers without the body.
Verify the length and digest of the streamed bytes before
using them. Also compare the digest to the immutable reference when the
input pins one. BitBake sstate lookups can use the name alone and still
verify the length and digest of the representation. A build with an
explicit write grant can create only `sstate` objects. Worker `PUT` on
`download`, `plan`, or `attribution` returns `403`. To create an object,
send `If-None-Match: *`, `Content-Length` and a SHA-256 `Content-Digest`.
Verify the body before publishing it atomically. Return `201` for creation,
`204` for the same bytes already at the key, `409` for different bytes at that
key, `422` for a digest mismatch, or `507` with code `insufficient_storage`
if the volume cannot stage the object. Do not overwrite an existing object.

Only the trusted fetch supervisor may ingest `download` objects, using its
service credential on `PUT /v1/cache-fetch/<domain>/download/<path>`. Internal
services read `plan` and `attribution` objects via
`GET /v1/cache-internal/<domain>/<kind>/<path>` using a service credential.
This internal route is read-only.

BitBake hash equivalence and PR sessions use the same HTTPS origin.
Send `GET /v1/bbserv/<domain>/<service>` over HTTP/1.1 with the worker
capability, `Connection: Upgrade` and `Upgrade: obsr-bbserv.v1`. The service
is `hashequiv` or `prserv`. The capability needs an explicit read grant for
the requested domain and for each of its ancestors; otherwise the request
returns `403`. With an explicit write grant for the requested domain the
session can also write in that domain, but never in an ancestor. Without
that write grant the session is read-only. The server responds with
`101 Switching Protocols` and the matching Upgrade headers; exchange raw
BitBake protocol bytes over the upgraded TLS stream.

For assignments with a nonempty `check_disabled_units`, the trusted worker
relay must keep shared sstate and hash equivalence independent of the check
policy. Before forwarding any affected cache operation, bind the attempt's
selected test tasks and their transitive runqueue dependents to their exact
sstate object keys (including sidecars) and task hashes. Keep their cache use
attempt-local: do not forward shared sstate reads or writes, or shared hash
equivalence lookups or reports, for those tasks in any domain. This also
applies to hash stream lookups and output-hash lookups. Unaffected tasks
retain normal domain-scoped access; `ignore_sstate` still forces a miss.

The scheduler uses the complete unit inventory of the configured targets
for exclusions, not the scheduling DAG, which can omit dependencies within
a cycle. If a partial target selection cannot prove an exact exclusion set,
the scheduler uses a batch of the full configured targets.

Cache and hash endpoints authorize the operation and domain, not a recipe
name or runqueue. They do not infer the affected set. Do not advertise
`recipe-check-v1:yocto` for an executor that cannot reliably produce and
enforce the binding. If the binding is incomplete or inconsistent for an
attempt, fail it rather than forwarding unmatched operations or reporting a
successful build. Integration tests must observe the shared endpoints and
confirm no affected operations reach them while unaffected cache hits and
reports still work.

### Resumable upload

1. Call `BeginUpload` to get the staging `upload_url`, upload expiry, and
   chunk limit. Append a validated result name as path segments to that URL
   without changing its scheme or authority; do not resolve the name as a
   relative URL reference.
2. `HEAD <upload_url>/<name>` returns the current `Upload-Offset` as a
   nonnegative decimal byte count for an existing file. An authenticated
   and authorized `404` for an absent file means the initial offset is zero.
3. `PATCH <upload_url>/<name>` sends `Upload-Offset: n`,
   `Content-Type: application/offset+octet-stream`, and a body no larger
   than `max_chunk_bytes`. Storage appends only at the current offset, as
   one conditional operation. Success is `204` with the new `Upload-Offset`;
   an offset mismatch is `409` with the current `Upload-Offset` and no
   append. After a lost response, use `HEAD` to find the next byte, rather
   than assuming the previous chunk did or did not land. An empty initial
   chunk at offset zero can stage a zero-length file.
4. After all files are staged, call `CommitResult`. Repostore compares
   the manifest sizes and digests to the actual bytes. A successful
   `PATCH` is not a successful commit.

This is a small HEAD/PATCH protocol, not tus. Shared HTTP constants and
`validate_result_name` live in `obsr_proto::dataplane`.

### Result names

Use a nonempty relative path of `/`-separated segments. Every segment contains
only ASCII characters in `[A-Za-z0-9._+~@:-]`, is at most 255 bytes, and is
neither `.` nor `..`. Reject empty segments (including leading, trailing or
repeated `/`) and paths longer than 1024 bytes including separators. Validate
the logical name for both uploads and manifests. Do not let URL decoding or
filesystem resolution bypass the same segment boundaries, and do not follow
symlinks out of staging; lexical validation alone does not confine file access.

The alphabet admits OBS result names such as `logfile`, `meta`, `rpmlint.log`,
`_statistics`, `_buildenv`, `_ccache.tar`, `_generated_buildreqs`,
`_slsa_provenance.json`, and `.kiwitree` from the upstream
[worker result writer][worker]. That worker also forwards build-tool-generated
basenames; v1 intentionally applies its own path restrictions rather than
accepting arbitrary legacy archive entries.

### Yocto result files and package logs

In a Yocto `CommitResult`, each deployed file has exactly one artifact
claim. The claim uses the exact uploaded name, length and SHA-256, and
identifies a successful member of the assigned job. Do not upload raw
`.wic` images; use `.wic.zst` and, when produced, its `.bmap` sidecar.
The top-level names `meta`, `logfile`, `.job`, `.success-job` and
`.success-transfer` are reserved and cannot be artifact paths.

Upload the combined log as `logfile`. To archive individual package logs,
upload `meta` as a UTF-8 JSON document like this:

```json
{"version":1,"logs":[{"unit":"image","offset":0,"size":1024}]}
```

`offset` and `size` are byte counts in the uploaded `logfile`. A unit
may appear at most once, including when it failed or did not run. Listed
ranges must be nonempty, inside the file, and disjoint. Omit units with
no log segment. `meta` and `logfile` are not deployment artifacts.

[digest]: https://www.rfc-editor.org/rfc/rfc9530.html
[worker]: https://github.com/openSUSE/open-build-service/blob/d0db5019b2/src/backend/bs_worker#L4999-L5234
