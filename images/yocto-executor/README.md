# Yocto executor image and runner

The kirkstone and scarthgap executors each contain a pinned oe-core tree.
`build.sh` exports the matching reference BitBake snapshot separately. Use
the OCI manifest digest from `build.sh`'s output for a container
execution, or the kernel, initramfs and read-only rootfs from the same manifest
for a KVM execution. The runner is a standalone GPL-2.0-only subprocess; neither
BitBake nor the runner is linked into the OBSR binaries.

## Job interface

Invoke the image with `resolve`, `plan`, `fetch`, or `build`. Pass one UTF-8 JSON
object on stdin. The image determines the release; a request cannot change it.

```json
{
  "schema_version": 1,
  "bitbake_commit": "a9f09b9e2f187f07a6f6dfd1caa3fd2f3d564a8a",
  "core_project": "Yocto:oe-core",
  "machine": "qemux86-64",
  "distro": "nodistro",
  "layers": [
    {"project": "Test:meta-demo", "mount": "demo", "subdir": "."}
  ],
  "targets": ["core-image-minimal"],
  "local_conf": "",
  "jobs": 8,
  "revisions": {}
}
```

The bundled oe-core `meta` comes first and uses the `core_project` name (default
`obsr:oe-core`) in the report. Extra layers follow in the supplied order. Mount
each source tree read-only at `/obsr/layers/<mount>`; `subdir` is relative to the
source tree root (default `.`). Mount `/obsr/downloads` read-only, even when empty.
Mount a fresh writable xfs/ext4 workspace on `/obsr/work` per job. `TOPDIR`,
`TMPDIR`, `DL_DIR`, the layer and tool paths are identical between jobs.

Select `bitbake_commit` from the immutable build context. The trusted caller
stages that source snapshot in `/obsr/bitbake/source` with a sibling `commit`
file identifying the verified snapshot and mounts the parent read-only. The
runner fails if the mount or commit does not match; it never falls back to a
bundled BitBake copy. In the guest use `obsr.share=bitbake`.

For KVM, attach the read-only rootfs as the first virtio disk and a fresh ext4
job disk as the second. Start without a NIC, using the matching kernel and
initramfs. Boot with `root=/dev/vda rootfstype=ext4 ro init=/opt/obsr/guest/init
console=ttyS0 obsr.mode=build obsr.output=PORT obsr.progress=PORT` with the
worker's attempt-specific vsock ports. For each input share, set
`obsr.share=NAME` and attach `obsr-NAME` as its virtiofs tag. Enforce read-only
inputs on the host as well as in the guest. Guest init reads `request.json`
from the job disk. The guest streams the runner's report, logs, cache files
and artifacts to the worker over vsock; the worker never mounts the job disk
after launch. The serial console is for diagnostics, not settlement.

- `resolve` produces a map of BitBake `PN` to resolved commit; pass the map as
  `revisions` when planning and executing. The runner validates the effective
  BitBake configuration, including generated revision overrides.
- `plan` produces the `YoctoPlanOutput` JSON. The controller validates the
  untrusted report before storing it as `plan.json.zst`. For change attribution,
  optionally pass `previous` with the previous plan's `units`, `layers` and
  `revisions`, a `sigdata` map (`unit` → `do_task` → input file under
  `/obsr/previous`), and `layer_paths` (`project` → changed relative paths).
  Include the current and previous layer `commit` fields to identify source
  revision changes. Per-task signature inputs and differences are stored under
  `/obsr/work/tmp/obsr-sigdata`. The report's dependency graph orders build
  units, not individual tasks. When several units form a loop solely because
  later packaging or SPDX tasks depend on each other, the plan retains the
  declared build-provider prerequisites inside the loop and all edges outside
  it. BitBake still uses the complete task graph for signatures and execution.
- `fetch` accepts `downloads`, a map from BitBake `PN` to the requested
  `downloads` records from the plan. An empty-string key selects the global
  uninative archive. Its v1 report contains `downloads` (each with `filename`,
  `source_uri`, `sha256`, and `size`) and `failures` (a map from BitBake `PN`
  to an error message, using the empty key for uninative). Files are listed
  once even if multiple recipes share them. A recipe failure does not stop
  other recipes or change the report's exit code. Only the regular files listed
  in the result can be collected from `/obsr/work/downloads`.
  A shared Git archive keeps its BitBake filename and is listed only if its
  final contents satisfy every requested revision and branch. For versioned
  non-Git archives the runner relies on BitBake's native fetch for one set of
  revision constraints; it rejects different sets for the same filename.
  The runner rejects `gitsm://`: its
  implicit submodules are not declared in `SRC_URI` and cannot be enumerated
  from metadata in the offline planner.
  When shallow Git reads are enabled but shallow archive generation is
  disabled, a stale shallow archive does not block a validated full archive.
  The offline build stages the full clone in its private workspace without
  modifying the shared mirror or disabling shallow reads for other sources.
- `build` builds the passed targets together, keeping independent targets
  running if one fails. Optional `units` restricts which OBSR units the job
  may report. Artifact paths are relative to `/obsr/work/artifacts`.
  Build request schema v2 requires a nonempty, sorted, duplicate-free
  `check_disabled_units` list of exact OBSR unit names, including any variant
  suffix (for example, `foo:native`), present in the build graph. A v1 request
  cannot set this field. In those units the runner uses BitBake's native
  `noexec` for independent `do_check`, `do_test`, and `do_ptest` tasks,
  skipping both the task body and its pre- and post-functions. It leaves other
  variants, package QA, and normal ptest build and install tasks alone.
  An explicit target for an excluded test task (for example, `foo:check`)
  or an output-producing test task conflicts with the exclusion.
  Native signatures, hash equivalence, and sstate reuse are unchanged.
  Per-unit logs distinguish `skipped_by_policy` from `covered by setscene`.
  For excluded dependencies outside the reported units, those decisions
  appear with the unit and task name in the job log.
  To advertise `recipe-check-v1:yocto`, configure the accepted BitBake commits
  in `yocto.executors.<release>.check_bitbake_commits` and point
  `yocto.recipe_check_acceptance` to a protected JSON array of acceptance
  records. Each record identifies `release`, `executor_image` (manifest
  digest), `bitbake_commit`, and `backend` (`podman` or `kvm`) and includes
  distinct `enabled_failure_run`, `disabled_success_run`, and
  `enabled_success_run` evidence IDs. Leave the capability disabled until
  every configured release and commit has evidence for that worker's backend.
  With an explicit `units` list, build may also connect to a job-local Unix
  stream at `/obsr/sockets/progress`. Each UTF-8 JSON line contains a `unit`,
  its `completed` and `total` runqueue task counts (including final skips
  after an sstate restore), and optionally both `sstate_hits` and
  `sstate_queries`, for example:
  `{"unit":"recipe:native","completed":2,"total":5,"sstate_hits":3,"sstate_queries":8}`.
  The optional pair is an unsigned 64-bit cumulative snapshot for the whole
  build attempt, not for the named unit. Each native BitBake `Sstate summary`
  contributes `Local + Mirrors` hits out of `Wanted` queries, excluding
  `Current`. The pair is omitted until measured; an observed summary with no
  queries is distinct from no measurement. A snapshot may be sent without a
  change in the unit's task counts. The runner omits progress if it cannot
  determine the task counts and drops updates instead of waiting for a reader.
  A final update may be missing; use the stdout report for outcomes.
  Build also collects BitBake task lifecycle messages and available task
  output into bounded `/obsr/work/logs/<unit>.log` parts for the listed units.
  A check actually skipped by this policy is marked `skipped_by_policy`;
  a check covered by BitBake's sstate restore is not a policy skip.
  A unit without attributed events has no part. These files are diagnostic,
  including on partial failure; they do not replace stderr or change the
  stdout report. Other modes and builds without `units` do not emit these
  parts or connect to the progress socket.

Exit zero means a complete report is available, not that every recipe or
build unit succeeded. All four modes emit a single v1 JSON report on stdout; diagnostic
output uses stderr. If `/obsr/out` is mounted as a directory, `plan` also writes
`/obsr/out/targets.json` as `{"schema_version":1,"targets":{"virtual/kernel":"linux-yocto"}}`.
It maps resolved configured targets to report units using BitBake's native
provider selection; skipped or aggregate targets are not included. The stdout
report is unchanged, and jobs without `/obsr/out` do not write the sidecar file.
Do not trust the runner, a recipe, or a produced path when
importing reports or uploading files. Scope cache and source permissions outside
the sandbox, and never expose host-service sockets or credentials to the job.

## Isolation and caches

`plan` and `build` must run without external routes and must not receive an
egress proxy. `resolve` and `fetch` require `proxy`, a job-specific HTTP(S) proxy
URL without credentials. If `proxy_ca` is true, mount `/obsr/proxy/ca.pem`
read-only with the task CA. The runner adds it to the image's system roots so
intercepted and opaque TLS connections can both be verified. The proxy and
network boundary enforce the source allowlist; a BitBake configuration
variable is not a network boundary.

For planner deployments, run `resolve` and `fetch` with the trusted loopback
CONNECT sidecar and allow only the configured egress proxy endpoint from the
Pod. Keep the session token in the sidecar; the executor receives only the
credential-free loopback URL and, for intercepted HTTPS, the session CA.
Fetch uses strict checksums and generates Git mirror tarballs. In both networked
modes, a native BitBake `PREMIRRORS` rule first tries HTTP archive sources on
the same host over HTTPS. If an origin does not support HTTPS, configure a
working HTTPS `PREMIRRORS` entry in the composition's `_yocto` `local_conf`
and ask the administrator to ensure the necessary origins are allowlisted.
The exit proxy does not relay plain HTTP, and the controller checks attempted
origins against the proxy's session observations before importing downloads.

`cache` optionally specifies `sstate`, `hashserv` or `prserv`. Each entry is
either `{"unix":"example.sock"}` (beneath `/obsr/sockets`) or
`{"vsock":1234}` (port on host CID 2). The runner listens only on loopback.
`sstate` speaks HTTP with mirror paths relative to the configured endpoint;
hashserv and PR service use the regular BitBake protocols. The caller must
provide a read-only planning endpoint and enforce trust-domain ACLs. Without
`hashserv`, BitBake starts a private job-local server.

Enable `cache.parse: true` only for serialized plans within a single trust
domain and mount the domain's writable parse cache at `/obsr/parse-cache`.
Replacing the read-only layer tree at the same mount path without changing
unmodified file inodes, timestamps and sizes preserves cache hits.

## Verification

From this directory, run `python3 -m unittest discover -s tests` for
input/config checks. For each release, `./build.sh RELEASE` produces the
manifest, separate reference BitBake snapshot, and OCI/VM files under `out/`.
Distribute the release directory as a unit: its manifest records the OCI
manifest digest and the digest of every file. To stage a published bundle,
verify the bundle checksum before extracting it, then verify the individual
files against `manifest.json`. Import `image.oci.tar` locally, or copy the
OCI archive to the installation registry without changing its manifest
digest; pin deployments to the resulting `repository@sha256:…` reference.
The contract harness checks
the exported files against that manifest, imports the OCI archive, and runs
with the extracted BitBake snapshot mounted read-only and the fixture layer
from `tests/meta-obsr-test`. Before
testing offline, populate the repository's Cargo cache (`cargo fetch --locked`
from the repository root) and seed the archive with
`sh tests/seed-uninative.sh RELEASE DOWNLOAD_MIRROR`. Then run
`YOCTO_TEST_MIRROR=DOWNLOAD_MIRROR ./test-contract.sh RELEASE --network=none`.
Set `YOCTO_OUTPUT` if the release bundles are outside `out/`.
The harness passes runner output through the corresponding `obsr-model` Rust
deserializer and does not permit an external network in the executor.
