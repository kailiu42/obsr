# Build workers on K3s

`podWorker` is off by default. It uses an OBSR controller Deployment and a
dedicated build Job per attempt. Do not enable it before independent
security signoff for the target runtime and cluster. Start in an isolated
pilot pool once signoff is complete.

## Prerequisites

- Kubernetes 1.36 or newer (including K3s at that Kubernetes version),
  NodeRestriction, ValidatingAdmissionPolicy, and an enforced NetworkPolicy
  implementation. Reserve dedicated Linux build nodes; neither the controller
  nor OBSR services should run on those nodes. Set an administrator-managed
  `obsr.io.node-restriction.kubernetes.io/build` label on the selected nodes.
  The runtime, filesystem and kubelet must support the configured Pod
  isolation, ephemeral-storage accounting and Pod PID limits.
- Use either **Kubernetes user namespaces** on a compatible CRI and
  filesystem, or an installed **Kata RuntimeClass** with the expected VM
  handler and declared `overhead.podFixed` CPU and memory. Select your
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
- Use a fresh, dedicated namespace for the build Jobs, managed by the
  chart. Do not inject sidecars, service-account tokens, registry credentials,
  mesh, or cloud workload identity there. Give no tenant or unrelated
  controller direct write access. Audit Job inputs, ticket Secrets and Pod
  data at metadata level, without request or response bodies. The release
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
      namespace: obsr-build-jobs
      owner: k3s-pilot-controller
      apparmor_profile: obsr-pod-build
      storage_ip: 192.0.2.17
      storage_hostname: storage-build.example.net
      node_selector:
        obsr.io.node-restriction.kubernetes.io/build: userns
      disk_overhead_mib: 4096
```

For Kata, replace `apparmor_profile` with `runtime_class: <your-kata-class>`
and select the Kata node pool. Match the namespace, selector and image
digest to one controller; `owner` is its stable worker ID. Set
`podWorker.nodeSelector` to your trusted services node pool separately.
Do not share the owner (or the OIDC client) with another controller.
Keep the owner and its claim unchanged through restarts and upgrades.
A `ReadWriteOnce` claim holds controller state and cache, not Job volumes. For recovery across
loss of the controller node, use a StorageClass that can reattach its
volume on another eligible node; K3s `local-path` cannot do that.
All three capacity fields are required. Memory and disk are in MiB, CPU
in millicores. Budget disk overhead for each concurrent build and Kata
overhead for the selected runtime. Budget `podWorker.resources` separately
for the controller.

When restricting release egress with `networkPolicy.egress.enabled`,
set `networkPolicy.allow.podWorker.egress` to the DNS, Kubernetes API,
worker gateway, issuer and storage endpoints. The separate build
namespace always has deny-by-default ingress and egress, with the single
storage IP exception. Interactive Pod access and port forwarding are denied.
It uses a narrowly scoped fail-closed admission
policy instead of restricted Pod Security Admission, because the
build phase needs explicit namespace-local build capabilities. Do not
grant general privileged Pods access to this namespace.

```sh
helm upgrade --install pilot deploy/helm/obsr --namespace obsr \
  --values ./pod-worker-values.yaml --wait --timeout 5m
```

## Benign validation

On the selected K3s cluster, confirm the policies have no CEL
type-checking warnings and that the controller became ready:

```sh
for kind in job pod input ticket access; do
  kubectl get validatingadmissionpolicy "obsr-build-obsr-build-jobs-$kind" -o json |
    jq -e '.status.typeChecking and ((.status.typeChecking.expressionWarnings // []) | length == 0)'
done
kubectl -n obsr rollout status deployment/pilot-pod-worker --timeout=90s
kubectl -n obsr-build-jobs get jobs,pods -l obsr.build/owner=k3s-pilot-controller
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
via `osc results` and the OBS build log that the build completed and the
resulting package arrived in repository storage. Watch the Job Pod by its owner label:
it should show `fetch` and `build` as init containers and `transfer` as
the only regular container. Check that successful runs remove their Job
and companion objects; finished Jobs have a fallback TTL of 15 minutes.
Do not print ticket data or dump Secret objects as part of validation.

Drain the pilot pool and wait for builds to exit before updating the
isolation contract or uninstalling. The dedicated namespace, its
admission policies and deny-all NetworkPolicy are retained to preserve
the isolation boundary during removal. Only remove them after the
controller and all build Pods and Jobs have stopped. Back up the claim
if the controller state is needed after uninstall.
