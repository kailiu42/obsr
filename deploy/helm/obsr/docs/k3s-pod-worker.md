# Build workers on K3s

`podWorker` is off by default. It uses an OBSR controller Deployment and a
dedicated native build Job per attempt for RPM, Debian, Arch, and Alpine.
Install and certify the [dedicated scratch platform](../../../obsr-scratch/README.md)
before enabling it, including the [Kata setup](../../../obsr-scratch/kata/README.md)
for Kata. Do not enable a pool before independent security signoff for the
target runtime and cluster.

## Prerequisites

- Kubernetes 1.36 or newer (including K3s at that Kubernetes version),
  NodeRestriction, ValidatingAdmissionPolicy, and an enforced NetworkPolicy
  implementation. Reserve dedicated Linux build nodes; neither the controller
  nor OBSR services should run on those nodes. Set an administrator-managed
  `obsr.io.node-restriction.kubernetes.io/build` label on the selected nodes.
  The runtime, filesystem and kubelet must support the configured Pod
  isolation, ephemeral-storage accounting and Pod PID limits.
- Use either the certified **Kubernetes user namespace** RuntimeClass or
  the certified **Kata** RuntimeClass with the expected VM handler and
  declared `overhead.podFixed` CPU and memory. Select your
  dedicated node pool with `node_selector` in either case. For a tainted Kata
  pool, put the necessary toleration in the RuntimeClass scheduling section.
  Do not use a RuntimeClass that falls back to the node's normal runtime.
- For user namespaces, AppArmor must be enabled and enforcing on every
  selected worker node. Install the supplied profile on these nodes, not
  in the build image. Preserve the profile exactly; do not replace it with
  `Unconfined` or widen the mount rules when adapting the deployment.
- Provide a fixed, reserved, reachable IPv4 address serving **only** the
  trusted OBSR storage gateway on TCP 443. Its certificate must cover
  `storage_hostname`. Use an address whose policy enforcement does not
  depend on Service DNAT order. No network plugin or ambient policy may add
  job access to DNS, node-local services, the control plane, infrastructure
  endpoints or other networks. Enforce this at the node/network layer as
  needed, particularly for destinations not covered by standard Kubernetes
  NetworkPolicy. Storage must support the worker's long-running GETs and
  8 MiB PATCH bodies. Jobs authenticate with their rotating, job-scoped
  tickets, not storage mTLS keys.
- Use the platform-managed `obsr-scratch-builds` namespace and storage-only
  NetworkPolicy. Helm does not create or adopt these or the dynamic
  `obsr-scratch-native` webhook. Do not inject sidecars, service-account
  tokens, registry credentials, mesh, or cloud workload identity there.
  Give no tenant or unrelated controller direct write access. Audit Job
  inputs, ticket Secrets and Pod data at metadata level, without request
  or response bodies. The release
  namespace needs to permit the trusted controller's UID 0 for its mode
  `0600` secret files and its volume; the controller is not privileged and
  drops all capabilities.

On each selected **user namespace** node, from the repository root:

```sh
sudo install -m 0644 deploy/worker/apparmor/obsr-pod-build.apparmor \
  /etc/apparmor.d/obsr-pod-build
sudo apparmor_parser -r /etc/apparmor.d/obsr-pod-build
sudo aa-status
```

Confirm `obsr-pod-build` is listed in enforce mode. The profile permits
the same mount set as OBSR-334 at the executor's fixed build root. Keep
the node setup and runtime versions reviewed when upgrading K3s,
containerd, its OCI runtime, or the kernel.

## Install the controller

Build and push the [pod-worker image](../../../container/README.md); use
the registry's digest for the published image or multi-platform index.
Set up the [worker gateway](../README.md#worker-gateway) and a dedicated
OIDC client with the worker audience and role. Create its credential
Secret `build-controller-oidc` in the release namespace with the
`client-secret` key. A private CA can be configured with
`global.trustedCA`; it must be a ConfigMap with a public `ca.crt` bundle,
not a key.

Use these values for a worker-only release, replacing the example hostnames,
IP and digest before installing:

```yaml
global:
  image:
    registry: registry.example.net/obsr
migrations:
  enabled: false
routing:
  mode: none
podWorker:
  enabled: true
  image:
    digest: "sha256:<published-64-digit-digest>"
  nodeSelector:
    ops.example.net/pool: trusted-services
  oidc:
    existingSecret: build-controller-oidc
  scratch:
    existingSecret: build-controller-scratch
  workspace:
    size: 32Gi
  config:
    worker:
      pool: k3s-pilot
      slots: 2
    gateway:
      url: https://worker.example.net
    oidc:
      issuer: https://id.example.net/realms/obsr
      client_id: obsr-worker-k3s-pilot
    storage:
      trusted_origins: [https://storage-build.example.net]
    capacity:
      cpu_millis: 4000
      memory: 8192
      disk: 65536
    kubernetes:
      namespace: obsr-scratch-builds
      owner: k3s-pilot-controller
      apparmor_profile: obsr-pod-build
      storage_ip: 192.0.2.17
      storage_hostname: storage-build.example.net
      node_selector:
        obsr.io.node-restriction.kubernetes.io/build: userns
      disk_overhead_mib: 4096
      # Fill native with the exact certified settings listed below.
```

For Kata, omit `apparmor_profile`, select the Kata node pool, and set
`native.runtime: obsr-scratch-kata`. Do not set `runtime_class` for either
runtime; the certified native profile selects it. Match the namespace,
selector and image digest to one controller; `owner` is its stable worker ID. Set
`podWorker.nodeSelector` to your trusted services node pool separately.
Install only one Pod worker controller release for the cluster's scratch
namespace. Do not share the owner or OIDC client with another controller.
Keep the owner and its claim unchanged through restarts and upgrades.
A `ReadWriteOnce` claim holds controller state and cache, not Job volumes. For recovery across
loss of the controller node, use a StorageClass that can reattach its
volume on another eligible node; K3s `local-path` cannot do that.
All three capacity fields are required. Memory and disk are in MiB, CPU
in millicores. Budget scratch and runtime overhead for each concurrent
build, including Kata VM overhead. Budget `podWorker.resources` separately
for the controller.

When restricting release egress with `networkPolicy.egress.enabled`,
set `networkPolicy.allow.podWorker.egress` to the DNS, Kubernetes API,
worker gateway, issuer, storage and scratch broker endpoints. The separate
build namespace always has deny-by-default ingress and egress, with the single
storage IP exception. Interactive Pod access and port forwarding are denied.
It uses narrowly scoped fail-closed admission because the build phase
needs explicit namespace-local build capabilities. Do not grant general
privileged Pods access to this namespace.

### Certified scratch settings

If replacing an older Pod worker, drain it and install a separately owned
native pool; do not reuse its build namespace. Set
`podWorker.config.kubernetes.native` to the certified settings:

| Key | Value |
|---|---|
| `runtime` | `obsr-scratch-userns` or `obsr-scratch-kata`; install the corresponding dedicated RuntimeClass and its scheduling settings. |
| `profile_digest` | The same `sha256:` digest pinned by the node broker and the dynamic webhook. |
| `node_name`, `node_uid` | The exact Kubernetes Node name and UID; stop and recertify if the Node is recreated. |
| `broker_url` | The broker's private IPv4 HTTPS origin on port 9443; its certificate must cover that IP. |
| `cpu_request_millis`, `cpu_limit_millis`, `memory_bytes` | Exact resource grant admitted for a native build. The request and limit for memory are both `memory_bytes`. |
| `input_bytes`, `output_bytes` | Certified allocatable ext4 capacities of I and A, in bytes. |
| `preflight_bytes` | Certified allocatable ext4 capacity of each of D, I and A during startup preflight. |
| `geometry` | Map keyed by quoted decimal allocatable bytes. Include I, A, preflight and every admissible D (the grant's charged disk). Each entry pins measured `length` (bytes), `free_blocks` (4 KiB blocks), `inodes` and `journal_blocks` (4 KiB blocks). |

For every native build phase, `disk_overhead_mib` configures **E**, the
Kubernetes ephemeral-storage request and limit; it is not D, I or A.
`capacity.disk` must account for the measured full lengths of D, I and A
plus E for each concurrent job. This is a conservative budget assigned to
the controller, not the node's live free-space measurement. Budget dedicated
capacity or partition it conservatively by owner. The broker remains authoritative
for free extents and the watermark. Startup preflight uses a 120-second Job,
500m CPU request, 1 CPU limit, 512 MiB memory and 1 GiB E.

Set `podWorker.scratch.existingSecret` to a Secret in the **release namespace**
containing the broker's `ca.crt` and `identity.pem` (the worker's client
certificate chain and private key in PEM). Map its URI SAN to the same namespace
and owner on the node; map that owner to the release's exact pod-worker service
account username in webhook admission. Only the controller gets these files;
only it may contact the broker. When release egress restrictions are enabled,
allow the broker IP on TCP 9443 in `networkPolicy.allow.podWorker.egress`.
Do not add broker access to the Job namespace.

Both admission layers must be active. Pin separately reviewed API-defaulted
Job template and Pod specs for build and startup preflight as described in the
platform guide. Use the chart's pinned image and the exact worker launch
commands, resource quantities, scheduling settings and mount order. Each
volume uses `scratch.obsr.build`, `fsType: ext4`, `readOnly: false`, and an
uppercase role; strip only the reservation ID from the CSI attributes in the
profile pins. The live Job is constrained to the reserved Node by
`metadata.name In [node_name]` affinity; exclude affinity and node binding from
the pins as required by dynamic admission. Do not let the worker author or
update the certified profile.

| Phase | Writable CSI mounts | Read-only CSI mounts | Job input and tickets |
|---|---|---|---|
| `fetch` init | I `/input` | — | `/job`, `/ticket` read-only |
| `build` init | D `/work`, A `/output` | I `/input` | None |
| `transfer` | — | A `/output` | `/job`, `/ticket` read-only |
| `preflight` (no init containers) | D `/work`, A `/output`; I `/input` on userns | I `/input` on Kata | None |

If a native preflight fails, keep the pool out of rotation and inspect the
controller logs, workload events and scratch service. Do not switch the profile,
runtime, or webhook to a permissive mode to make it pass.

```sh
helm upgrade --install pilot deploy/helm/obsr --namespace obsr \
  --values ./pod-worker-values.yaml --wait --timeout 5m
```

### Route builds to the pool

Use a dispatcher that supports worker protocol revision 3. Pod workers
require an explicit `AssignJob.grant` that matches the certified CPU,
memory, and disk geometry. Configure sizing and verify the grants for
the intended projects before directing builds to the pool. An absent or
uncertified grant is not a request for static defaults.

Group repositories by intended pool and set `worker_pool` and any
required capability on their project or package policies. The dispatcher
does not select pools by package format. Kata
satisfies the default VM requirement; user namespaces do not. A strict
`kvm` policy does not select Kata. Do not automatically relax isolation
to migrate a project; see [Build workers](../README.md#build-workers).
Debian builds require `.dsc` and its declared sources; convert standalone
`debian.control` recipes before migrating. `debbuild` is not supported.

## Benign validation

On the selected K3s cluster, confirm the policies have no CEL
type-checking warnings and that the controller became ready:

```sh
for kind in job pod input ticket access; do
  kubectl get validatingadmissionpolicy "obsr-build-obsr-scratch-builds-$kind" -o json |
    jq -e '.status.typeChecking and ((.status.typeChecking.expressionWarnings // []) | length == 0)'
done
kubectl -n obsr rollout status deployment/pilot-pod-worker --timeout=90s
kubectl -n obsr-scratch-builds get jobs,pods -l obsr.build/owner=k3s-pilot-controller
```

The controller starts by running a credential-free preflight Job. The
preflight has only a build container and scratch space and may be removed
by the time the controller reports ready. If startup fails, look at the
controller logs and the Job's scheduling/admission events; do not bypass
the admission checks or change the pinned profile to get it running.

For a build demonstration, use a test project with a small known-good
package, select the pilot pool and an isolation policy that permits that
runtime, and request a rebuild. Roll out the dispatcher that sends
`AssignJob.grant` before using the Kubernetes worker for builds. Verify
via the OBSR Rust CLI (`osc results`) and the OBS build log that the build
completed and the resulting package arrived in repository storage. Watch the
Job Pod by its owner label:
it should show `fetch` and `build` as init containers and `transfer` as
the only regular container. Check that successful runs remove their Job
and companion objects; finished Jobs have a fallback TTL of 15 minutes.
Do not print ticket data or dump Secret objects as part of validation.

For RPM acceptance, seed the reviewed Leap patch and file-attributes fixtures
in a disposable project routed exclusively to the native worker. Set
`OBSR_NATIVE_POD_API`, `OBSR_NATIVE_POD_PROJECT`, `OBSR_NATIVE_POD_REPOSITORY`,
`OBSR_NATIVE_POD_WORKER` and `OBSR_NATIVE_POD_RUNTIME` (`userns` or `kata`).
On the test host, make Docker and the pinned Leap inspection image available
for offline RPM installation. From the repository root:

```sh
bash crates/obsr-builder/tests/fixtures/leap_patch/prepare.sh /tmp/obsr-leap-patch
export OBSR_LEAP_PATCH_FIXTURE=/tmp/obsr-leap-patch

cargo build --locked -p obsr-osc --bin osc
export OBSR_NATIVE_POD_OSC="$PWD/target/debug/osc"
"$OBSR_NATIVE_POD_OSC" -A "$OBSR_NATIVE_POD_API" login

cargo test --locked -p obsr-worker --test native_pod -- \
  --ignored --exact real_native_pod_builds_and_installs_rpm --nocapture
```

If Cargo uses a custom target directory, point `OBSR_NATIVE_POD_OSC` at the
actual OBSR Rust binary. An absolute path or an explicit relative path such
as `./target/debug/osc` is required; the test does not search `PATH` or use
the upstream Python `osc`. Before contacting the pilot API, it checks that the
selected binary advertises OBSR's `login` and `yocto` commands. Use only a
trusted build of `obsr-osc`; this check does not authenticate the binary.

The acceptance test rebuilds `patch` twice and the file-attributes package once,
checks each new build history entry and native worker log marker, and downloads
and installs the resulting RPMs to verify patch application and file attributes.

Drain the pool and wait for builds to exit before updating the
isolation contract or uninstalling. Keep the dedicated namespace,
both admission layers and the storage-only NetworkPolicy active until
the controller and all build Pods and Jobs have stopped. Back up the
claim if the controller state is needed after uninstall.
