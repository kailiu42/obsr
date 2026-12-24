# Native scratch platform (opt-in)

This is a separate platform install for the `scratch.obsr.build` inline CSI
driver and the `obsr-scratch-userns` RuntimeClass. Nothing here is installed by
the OBSR Helm chart. Existing workers, namespaces, runtimes and volume types
are not migrated. This install does not grant build workloads a new Kubernetes
identity or permissions and does not enable Kata. For a separate disposable
Kata pool, see the [dedicated Kata preflight](kata/README.md). Stock Kata
does not support this scratch contract.

Before upgrading the node binary, cordon and drain its scratch jobs, then
stop the old node service. Do not run node binaries with different storage
locking protocols against the same VG or volume root.

## 1. Establish the security boundary

Obtain platform/security signoff **before starting the node service or enabling
admission for live submissions**. Review and record:

- The software build and pinned image digest; the exact kernel, containerd,
  runc, AppArmor policy, Pod specs and image digests; the certified geometry;
  the designated Nodes, Node UIDs, dedicated disks and VG UUIDs.
- The worker account, its fixed namespace/owner pair, certificate issuers,
  custody/rotation, the actual Job-controller username, and control over
  admission configuration, node labels, RBAC and the worker namespace.
- Effective host and cloud firewall rules, webhook and build NetworkPolicies,
  denied negative paths, and the failure/rollback procedure below. Do not use a
  cluster that cannot meet these requirements.

Use Kubernetes v1.36 or newer with Pod user namespaces and inline CSI
supported and enabled, AppArmor in enforce mode, the Node authorizer and
NodeRestriction. Use a dedicated, initially cordoned Linux pool with cgroup v2.
Require Linux v6.16+ with `statmount` reporting support for exact mount UID/GID
maps (or a verified backport of the full supported-bit and mapping API).
The compatibility target is containerd **v2.3.4** and host `/usr/bin/runc`
**v1.3.6**, source at `491b69bab9fa` (`v1.3.6-0-g491b69bab9fa`). Check both
`containerd --version` and `/usr/bin/runc --version` as root; a reported version
alone is not a substitute for verifying the binary's provenance. Re-certify
before changing these components, admission/defaulting or the OCI profile.

Only the scratch host service and runtime wrapper use host root. They manage
real LVM/device-mapper block devices, publish in kubelet's host mount view and
verify the started container's actual backing devices and idmapped mounts
before any workload code runs. Do not give the service a private mount, device
or user namespace, or run it as an ordinary Pod. The host service and shim
need host procfs access to container PID namespace/root descriptors, including
the host root `CAP_SYS_ADMIN` and `CAP_SYS_PTRACE` checks. The webhook is a separate
unprivileged Deployment on ordinary nodes: no host paths, host namespaces,
node token, kubelet/containerd sockets or LVM access. Audit these identities
and enforce metadata-only logging for Secret and ticket traffic.

### Private network

- Bind every scratch node listener to its dedicated private address on TCP
  9443, not to `0.0.0.0`, a public address or an address on a shared untrusted
  network. The runtime gate and CSI/registration endpoints are root-only
  Unix sockets, never TCP endpoints.
- Enforce default-deny at the host and cloud firewall. Allow TCP 9443 only
  from the approved worker control plane and webhook egress sources as seen
  by the host (account for CNI/node/cloud SNAT). Block workload Pods, other
  nodes and tenants, public networks and instance metadata interfaces. The
  host daemon's Kubernetes API destination must also be private. Kubernetes
  NetworkPolicy does **not** isolate a host service and may exempt node/host
  paths; it is not a substitute for host and cloud controls. If SNAT merges
  trusted traffic with arbitrary workload or tenant sources, isolate it by
  routing/egress identities before installing; do not allow a shared subnet.
- The webhook has only a ClusterIP. The API servers must reach this Service
  and present a dedicated client certificate. Do not use Ingress, NodePort,
  LoadBalancer, host networking, a TLS-terminating proxy or public routing.
  If the API-server deployment cannot supply the client certificate or cannot
  reach the private Service under policy, do not activate this install.
- Set webhook NetworkPolicy IPs to the actual API-server source(s) seen at
  Pod ingress, the private API destination/port used in `kube.url`, and the
  approved scratch node addresses. Use `/32` (IPv4) or `/128` (IPv6) per host
  where possible; use extra `ipBlock` entries for other approved endpoints.
  Account for Service DNAT and node exemptions in the actual CNI. Use HTTPS
  URLs with private IP SANs for direct node and API endpoints so webhook
  egress need not allow DNS. Never replace these rules with broad wildcard
  CIDRs or disable TLS verification.
- `workload-network.yaml.tmpl` denies ingress and allows only TCP 443 to a
  pinned private storage address in `obsr-scratch-builds`. Use that address in
  the certified Pod spec's fixed storage host alias. Keep workload access to
  node listeners, the API, metadata, and non-storage endpoints blocked at
  the network layer too. Use a fresh native-only build namespace; do not
  inject mesh agents, cloud identities, tokens or registry keys there.

### Trust and admin delegation

Use operator-managed certificates and least-privilege dedicated issuers. Do
not share private keys between roles:

| Connection | Verified server | Required client |
|---|---|---|
| API server → `/validate` | `obsr-scratch-webhook.obsr-scratch-system.svc` DNS SAN, server CA in the ValidatingWebhookConfiguration `caBundle` | dedicated API-server client cert, webhook trusts **only** its client issuer |
| Webhook → scratch node | private node IP SAN, node-server CA in `nodeCa` | webhook's admission client cert; its single URI SAN maps to `{"kind":"admission"}` on each node |
| Worker → scratch node | same per-node server verification | per-owner worker client cert; its single URI SAN maps to `{"kind":"worker","namespace":"obsr-scratch-builds","owner":"…"}` |
| Host / webhook → Kubernetes API | Kubernetes API CA and URL host SAN | separate short-lived, read-only Kubernetes service account tokens |

Server and client certs must have the appropriate TLS EKU and chain. Node
`tls.clientCa` contains only the allowed worker and admission client issuer
chains. Restrict which URI SANs those issuers can mint; another leaf signed by
any trusted issuer must not be able to claim a reserved URI. The admission
peer can read reservation status only. The node derives worker authority from
the verified certificate and fixed map, never a caller header, CN, or a
request-supplied namespace/owner. Map that **same** owner to the worker's exact
Kubernetes username in `admission.workerUsernames`. Admission trusts
`AdmissionReview.request.userInfo` from the mTLS-authenticated API server,
not forwarded client headers. Access to webhook Secrets and the API-server
client key is access to these trust boundaries.

## 2. Build the binaries and webhook image

Build the exact reviewed source revision. There is no published scratch image
assumed by these manifests. From the repository root, using a private registry
and BuildKit:

```sh
BUILD_PLATFORM=linux/amd64  # match the target architecture, or build for each
REV=$(git rev-parse --short=12 HEAD)
IMAGE_TAG="$PRIVATE_REGISTRY/obsr-scratch-webhook:$REV"
docker buildx build --platform "$BUILD_PLATFORM" \
  -f deploy/obsr-scratch/Dockerfile --target webhook \
  -t "$IMAGE_TAG" --push .
docker buildx imagetools inspect "$IMAGE_TAG"
docker buildx build --platform "$BUILD_PLATFORM" \
  -f deploy/obsr-scratch/Dockerfile --target host-binaries \
  --output "type=local,dest=$HOST_ARTIFACT_DIR" .
```

Use the registry digest in `SCRATCH_WEBHOOK_IMAGE` (`repository@sha256:…`).
The base images, Rust toolchain and Cargo lockfile are pinned; record the RPM
repository snapshot used by the build if bit-for-bit rebuilds are required.
Use the exported host binaries only on a matching architecture and compatible
glibc host; otherwise build `cargo build --locked --release -p obsr-scratch
--bins` with the repository toolchain on the target distribution. Sign and
verify artifacts using your platform's process before installation. Keep
rendered files, PKI material, tokens and binary exports outside the checkout
and Docker build context.

## 3. Prepare nodes and calibrate storage

Install LVM2, device-mapper, util-linux and e2fsprogs. The daemon calls
`/usr/sbin/lvm`, `/usr/sbin/dmsetup`, `/usr/sbin/blockdev`,
`/usr/sbin/mke2fs` and `/usr/sbin/dumpe2fs`. The startup gate needs util-linux
`/usr/bin/nsenter` and the bundled `obsr-scratch-mount-check` helper for
mount inspection and the namespaced file-capability probe. Use an
ext4-capable kernel with device-mapper linear targets, AppArmor enforcement and the userns/idmapped
mounts above. Make sure kubelet and containerd see the same host kubelet
mounts. Use the default kubelet root `/var/lib/kubelet` and containerd
`/run/containerd` state directory; do not change the shim's `k8s.io` bundle
paths. Check the VG is local, writable, thick and used only by this driver.

For a new node, identify a blank disposable device by stable device ID.
The following provisioning **destroys data**: only use a device approved
for exclusive scratch use, never a system or workload-volume device.

```sh
sudo lsblk --paths --fs "$SCRATCH_PV"
sudo pvs
# After independently verifying the device is unused:
sudo pvcreate "$SCRATCH_PV"
sudo vgcreate obsr_scratch "$SCRATCH_PV"
sudo vgs --units b --nosuffix -o vg_name,vg_uuid,vg_extent_size,vg_free obsr_scratch
```

Configure LVM's device inventory so the dedicated PV is visible. Do not
create unrelated LVs, thin pools, or snapshots on this VG, manipulate its
mappings manually, or share its devices with another node. Pin the reported
VG UUID, and set a positive free-space watermark in bytes. The maximum
admitted attempt must fit *all three thick LVs* after extent rounding and
watermark deduction.

**No geometry is shipped.** On a staging host with the exact production
kernel, tools and root-owned `mke2fs.conf`, calibrate at least the 1 GiB and
2 GiB grants. For each grant, use a *fresh, disposable* cleared bounded block
device for candidate length `L` (a multiple of 4096). Never format a
production LV for calibration. Format exactly as the node does, supplying
the candidate inode count and a journal size in MiB:

```sh
sudo /usr/sbin/blockdev --getsize64 "$LAB_DEV"  # must equal L
sudo env LC_ALL=C MKE2FS_CONFIG="$LAB_MKE2FS_CONFIG" /usr/sbin/mke2fs \
  -t ext4 -F -b 4096 -g 32768 -I 256 -m 0 \
  -O none,has_journal,ext_attr,dir_index,filetype,extent,64bit,sparse_super,large_file,huge_file,metadata_csum \
  -e remount-ro -E nodiscard,lazy_itable_init=0,lazy_journal_init=0 \
  -N "$CANDIDATE_INODES" -J "size=$JOURNAL_MIB" -U "$(uuidgen)" \
  -- "$LAB_DEV" "$((L / 4096))"
sudo /usr/sbin/dumpe2fs -h "$LAB_DEV"
sudo mount -t ext4 -o nodev "$LAB_DEV" "$LAB_MOUNT"
sudo stat -f -c 'transfer=%s size=%S blocks=%b free=%f available=%a inodes=%c' "$LAB_MOUNT"
sudo umount "$LAB_MOUNT"
```

Adjust `L` and repeat until `blocks × 4096` is exactly the intended grant,
both sizes are 4096 and `free=available` on the untouched filesystem. Verify that the
layout repeats on fresh devices and on the deployed stack. Record
`geometry.json` with keys `"1073741824"` and `"2147483648"` (and any additional
certified grants). Each value has numeric `length` (exact bounded length in
bytes), `advertisedBlocks` (`blocks`), `freeBlocks` (`free`), `inodes`
(actual resulting count, not necessarily the requested count), and
`journalBlocks` (`Total journal blocks` from `dumpe2fs`). The key is the
advertised grant, not the bounded length or VG extent-rounded charge. Do
not copy values from another deployment or use estimates; discrepancies fail
closed. Retain the exact formatter config independently of distro upgrades.
The ignored `real_node_ext4_hard_limit` test in
`crates/obsr-scratch/tests/real_node.rs` exercises these calibrated sizes and
the hard limit on a disposable VG. Never run it on the live pool.

If building on the host instead of using the exported host bundle, compile the
mount inspector from the same reviewed source:

```sh
cc -std=c17 -O2 -Wall -Wextra -Werror deploy/obsr-scratch/mount-check.c \
  -o "$HOST_ARTIFACT_DIR/obsr-scratch-mount-check"
```

On each cordoned node, install the executables (root-owned, no setuid or file capabilities),
root-only directories and service without starting it yet:

```sh
sudo install -d -o root -g root -m 0755 /usr/local/libexec
sudo install -o root -g root -m 0755 "$HOST_ARTIFACT_DIR/obsr-scratch" \
  "$HOST_ARTIFACT_DIR/obsr-scratch-runc" "$HOST_ARTIFACT_DIR/obsr-scratch-mount-check" \
  -t /usr/local/libexec/
sudo install -d -o root -g root -m 0700 /etc/obsr-scratch \
  /var/lib/obsr-scratch /var/lib/obsr-scratch/state /var/lib/obsr-scratch/volumes \
  /var/lib/kubelet/plugins/scratch.obsr.build
sudo install -o root -g root -m 0600 "$CERTIFIED_MKE2FS_CONFIG" /etc/obsr-scratch/mke2fs.conf
sudo install -o root -g root -m 0644 deploy/obsr-scratch/obsr-scratch-node.service \
  /etc/systemd/system/obsr-scratch-node.service
sudo install -o root -g root -m 0644 deploy/worker/apparmor/obsr-pod-build.apparmor \
  /etc/apparmor.d/obsr-pod-build
sudo apparmor_parser -r /etc/apparmor.d/obsr-pod-build
sudo aa-status
```

All state/configuration and socket directories must be real and root-owned,
with no group/world-writable ancestor. `/var/lib/kubelet/plugins_registry`
is created by kubelet; leave it in the kubelet's host view. The node service
and kubelet establish `scratch.obsr.build-reg.sock` there and
`plugins/scratch.obsr.build/csi.sock` at the driver path; do not pre-create
socket files. Merge [`containerd.toml`](containerd.toml) into the existing
version-3 containerd config, without setting it as default. Do not use an OCI
base spec, NRI mutation, annotation passthrough or manually add a startup
hook to this handler. The wrapper installs it and delegates to the pinned
host runc. Keep other handlers untouched; restart containerd only on the
drained target nodes.

## 4. Pin inventory, admission profiles and API access

Run the remaining `kubectl` commands against the reviewed cluster explicitly.
For manifests below, `d=deploy/obsr-scratch` and `rendered` is a private
directory outside the checkout. Use `umask 077` for local provisioning files.

```sh
kubectl apply -f "$d/namespaces.yaml"
# Discover each identity separately; don't substitute an IP or hostname for the Node UID.
kubectl get node "$SCRATCH_NODE_NAME" -o jsonpath='{.metadata.uid}{"\n"}'
```

Prepare `nodes.json` as a JSON object keyed by exact Kubernetes Node name with
values `{"uid":"<Node metadata.uid>","url":"https://<private-IP>:9443"}`.
IPv6 literal URLs need brackets. Do not use load balancing across different
Node identities. Create `admission.json` with the following structure
(pinned Pod specs are complete objects, not the empty objects below):

```json
{
  "workerUsernames": {
    "worker-owner": "system:serviceaccount:worker-control:worker"
  },
  "jobControllerUsername": "system:serviceaccount:kube-system:job-controller",
  "profiles": {
    "obsr-scratch-userns": {
      "digest": "sha256:<64 lowercase hexadecimal digits>",
      "jobPodSpec": {},
      "podSpec": {},
      "preflight": {
        "jobPodSpec": {},
        "podSpec": {}
      }
    }
  }
}
```

`workerUsernames` authorizes the existing, reviewed submission identity by
owner; it does not grant permissions. Use the observed Job-controller
username (some clusters use `system:kube-controller-manager` instead).
`jobPodSpec` is exactly `.spec.template.spec` of the API-defaulted Job;
`podSpec` is exactly `.spec` of its API-defaulted Pod, including RuntimeClass
scheduling and service-account/default toleration mutations. Obtain both
shapes using server dry-runs in isolated staging with this RuntimeClass and
the same admission/defaulting configuration before activating this webhook.
Inspect and approve the returned shape, rather than automatically trusting
or learning from submitted workloads. Remove `affinity` and `nodeName` from
the pinned specs; the live Pod template and Pod must have the required
node affinity with one `matchFields` entry, `metadata.name In [reserved Node
name]`. Only the scheduled Pod may have `nodeName`; it must match the live
Node identity. Pin the build's image digests, commands and args,
security contexts, resource budgets, node selectors/tolerations, storage
alias and phase-specific mounts. Keep `hostUsers: false` with the dedicated
RuntimeClass, and the certified userns AppArmor profile and `procMount:
Unmasked` on the `build` or `preflight` container. Do not weaken existing
admission policy or copy a legacy Helm RBAC grant to make a workload pass.

On the Job, Job template and Pod use `app.kubernetes.io/name: obsr-build` and
`obsr.build/owner: <approved owner>`; template and Pod additionally carry
the built-in Job controller's identity labels. Keep the native Job a single
bounded Pod (`parallelism: 1`, `completions: 1`, `backoffLimit: 0`,
`podReplacementPolicy: Failed`, `ttlSecondsAfterFinished: 900` and positive
`activeDeadlineSeconds`, exactly 120 seconds for preflight).
The three CSI sources have `driver: scratch.obsr.build`, `fsType: ext4`,
`readOnly: false`, `volumeAttributes: {"role":"D"}` (or `I`/`A`); omit
`reservationID` from the pins only. Use `$jobName` for the normal
ConfigMap `job.name` and Secret `ticket.secretName` pins. The optional
`preflight` profile uses a single container named `preflight`, no tickets,
and read-write D/I/A mounts; omit it if not independently certified. Pin
the digest of the approved profile artifact and use it unchanged in worker
reservations and the configs of every node and webhook replica. Node
pool membership alone never authorizes a submitted profile. Pin effective
node selectors and tolerations as returned for each shape (RuntimeClass adds
its scheduling settings to Pods, not to Job templates). Operators must change
the certified digest when the approved profile changes; do not allow workers
to author the pin.

Render read-only API permissions from inventory, then separately for each node.
A node SA name must be a unique DNS label with an `obsr-scratch-node-` prefix;
never reuse the webhook or another node's identity:

```sh
SCRATCH_NODES_JSON=$(jq -ce 'keys | select(length > 0)' "$rendered/nodes.json")
: "${SCRATCH_NODES_JSON:?}"
export SCRATCH_NODES_JSON
envsubst '${SCRATCH_NODES_JSON}' < "$d/access.yaml.tmpl" > "$rendered/access.yaml"
kubectl apply -f "$rendered/access.yaml"

# Repeat with one verified SCRATCH_NODE_NAME and one unique SCRATCH_NODE_SA per node.
export SCRATCH_NODE_NAME SCRATCH_NODE_SA
envsubst '${SCRATCH_NODE_NAME} ${SCRATCH_NODE_SA}' < "$d/node-access.yaml.tmpl" \
  > "$rendered/$SCRATCH_NODE_SA.yaml"
kubectl apply -f "$rendered/$SCRATCH_NODE_SA.yaml"
```

Use a root-controlled credential delivery process to refresh tokens obtained
via `kubectl -n obsr-scratch-system create token "$SCRATCH_NODE_SA"
--duration=1h`; request the Kubernetes API audience (the default). Deliver
over an authenticated channel to that one node, atomically replace its
`/etc/obsr-scratch/kube-token` with a root-only file, and refresh before
expiry. Use a narrowly authorized token issuer, not an admin kubeconfig on
the host or long-lived ServiceAccount token Secret. The daemon rereads tokens
on each API request. A disconnected issuer must not lead to a fallback
credential. Verify with `kubectl auth can-i --as=system:serviceaccount:…`:
Node `get` only for listed node names (its own for a node service), Job
`get` only in `obsr-scratch-builds`, Pod `get` only in that namespace and
only for the node services, and no workload write or Secret reads for
either identity. The webhook token is projected and rotated by kubelet.

## 5. Configure and activate

### Node configuration

Install root-only `/etc/obsr-scratch/node.json`, separate from the shared
profile artifact. Use the node's approved private IP, UID, VG UUID,
watermark, calibrated geometry and `admission.json`. Example generation:

```sh
jq -n \
  --arg listen "$NODE_LISTEN" --arg api "$KUBE_API_URL" \
  --arg name "$SCRATCH_NODE_NAME" --arg uid "$SCRATCH_NODE_UID" \
  --arg vg "$SCRATCH_VG_UUID" --argjson watermark "$SCRATCH_WATERMARK_BYTES" \
  --slurpfile geometry "$rendered/geometry.json" \
  --slurpfile admission "$rendered/admission.json" \
  --slurpfile peers "$rendered/peers.json" '{
    enabled: true,
    tls: {listen:$listen, cert:"/etc/obsr-scratch/node.pem",
      key:"/etc/obsr-scratch/node-key.pem", clientCa:"/etc/obsr-scratch/node-client-ca.pem"},
    kube: {url:$api, ca:"/etc/obsr-scratch/kube-ca.pem", token:"/etc/obsr-scratch/kube-token"},
    nodeName:$name, nodeUID:$uid, runtime:"obsr-scratch-userns",
    stateDir:"/var/lib/obsr-scratch/state", volumeRoot:"/var/lib/obsr-scratch/volumes",
    kubeletRoot:"/var/lib/kubelet", vgName:"obsr_scratch", vgUUID:$vg,
    mkfsConfig:"/etc/obsr-scratch/mke2fs.conf", watermarkBytes:$watermark,
    geometry:$geometry[0], admission:$admission[0], peers:$peers[0],
    gateSocket:"/run/obsr-scratch/gate.sock",
    driverSocket:"/var/lib/kubelet/plugins/scratch.obsr.build/csi.sock",
    registrationSocket:"/var/lib/kubelet/plugins_registry/scratch.obsr.build-reg.sock",
    kubeletEndpoint:"/var/lib/kubelet/plugins/scratch.obsr.build/csi.sock"
  }' > "$rendered/node.json"
```

`NODE_LISTEN` is the private IP and port 9443. `KUBE_API_URL` is a private HTTPS
origin with a certificate valid for the configured host. `peers.json` maps
only approved certificate URI SANs to the fixed roles above, for example:

```json
{
  "spiffe://cluster.example/obsr/scratch/worker-owner": {
    "kind": "worker",
    "namespace": "obsr-scratch-builds",
    "owner": "worker-owner"
  },
  "spiffe://cluster.example/obsr/scratch/admission": {"kind": "admission"}
}
```

Copy `node.json`, `node.pem`, `node-key.pem`, `node-client-ca.pem`,
`kube-ca.pem` and the refreshed token to the indicated locations, root:root
mode `0600`. Never copy a worker key onto a node or a node token to the
webhook. Configure the firewalls **before** allowing the daemon to bind.

### Webhook configuration

Configure **all** kube-apiserver instances before registering the webhook:
merge [`apiserver-admission.yaml`](apiserver-admission.yaml) into the existing
`--admission-control-config-file` rather than replacing other plugins. Merge
the exact-name stanza from [`apiserver-webhook-kubeconfig.yaml`](apiserver-webhook-kubeconfig.yaml)
into any existing webhook kubeconfig. Mount the files, the dedicated
`apiserver.pem` and `apiserver-key.pem` at the shown paths in the API server's
own filesystem. Restrict private key permissions to that API-server
identity, and use the control-plane operator's rolling restart procedure.
Do not add a wildcard credential or share the standard front-proxy key.

```sh
jq -n --arg api "$KUBE_API_URL" \
  --slurpfile admission "$rendered/admission.json" --slurpfile nodes "$rendered/nodes.json" '{
    enabled: true,
    tls: {listen:"0.0.0.0:8443", cert:"/etc/obsr-scratch/serving.pem",
      key:"/etc/obsr-scratch/serving-key.pem", clientCa:"/etc/obsr-scratch/apiserver-client-ca.pem"},
    kube: {url:$api, ca:"/var/run/obsr-scratch/kube-api/ca.crt",
      token:"/var/run/obsr-scratch/kube-api/token"},
    admission:$admission[0], nodes:$nodes[0],
    clientCert:"/etc/obsr-scratch/admission.pem", clientKey:"/etc/obsr-scratch/admission-key.pem",
    nodeCa:"/etc/obsr-scratch/node-server-ca.pem"
  }' > "$rendered/webhook.json"
kubectl -n obsr-scratch-system create secret generic obsr-scratch-webhook \
  --from-file=webhook.json="$rendered/webhook.json" \
  --from-file=serving.pem="$PKI/serving.pem" \
  --from-file=serving-key.pem="$PKI/serving-key.pem" \
  --from-file=apiserver-client-ca.pem="$PKI/apiserver-client-ca.pem" \
  --from-file=admission.pem="$PKI/admission.pem" \
  --from-file=admission-key.pem="$PKI/admission-key.pem" \
  --from-file=node-server-ca.pem="$PKI/node-server-ca.pem"
```

`KUBE_API_URL` must be verifiable with the projected `kube-root-ca.crt`; use
the approved private endpoint with a matching IP SAN. For certificate/CA
rotation use overlapping approved trust and rolling restarts; the TLS
configs/keys are read at startup. Coordinate node restarts around active
reservations. Verify new trust is in use before retiring old credentials.

### Activation order

1. Keep submissions paused and the dedicated nodes cordoned. With security
   signoff and the firewall rules installed, start the platform service with
   `systemctl daemon-reload` and `systemctl enable --now obsr-scratch-node`.
   Verify the root-only gate and CSI sockets, the node's pinned identity and
   the registration recorded in `kubectl get csinode "$SCRATCH_NODE_NAME"`.
   If any check fails, do not expose scheduling. Set the node pool taint on
   each approved node before adding the protected label:

   ```sh
   kubectl taint node "$SCRATCH_NODE_NAME" scratch.obsr.build/pool=native-v1:NoSchedule
   kubectl label node "$SCRATCH_NODE_NAME" \
     scratch.obsr.build.node-restriction.kubernetes.io/pool=native-v1
   ```

2. Render with explicit, reviewed values. `SCRATCH_WEBHOOK_IMAGE` is the
   digest-pinned image, all three webhook CIDRs are the approved actual address
   ranges, `SCRATCH_APISERVER_PORT` is the TCP port of `kube.url`, and
   `SCRATCH_STORAGE_CIDR` is the one private storage endpoint CIDR.

   ```sh
   : "${SCRATCH_WEBHOOK_IMAGE:?}" "${SCRATCH_APISERVER_SOURCE_CIDR:?}" \
     "${SCRATCH_APISERVER_DESTINATION_CIDR:?}" "${SCRATCH_APISERVER_PORT:?}" \
     "${SCRATCH_NODE_CIDR:?}" "${SCRATCH_STORAGE_CIDR:?}"
   export SCRATCH_WEBHOOK_IMAGE SCRATCH_APISERVER_SOURCE_CIDR \
     SCRATCH_APISERVER_DESTINATION_CIDR SCRATCH_APISERVER_PORT SCRATCH_NODE_CIDR SCRATCH_STORAGE_CIDR
   envsubst '${SCRATCH_WEBHOOK_IMAGE} ${SCRATCH_APISERVER_SOURCE_CIDR} ${SCRATCH_APISERVER_DESTINATION_CIDR} ${SCRATCH_APISERVER_PORT} ${SCRATCH_NODE_CIDR}' \
     < "$d/webhook.yaml.tmpl" > "$rendered/webhook.yaml"
   envsubst '${SCRATCH_STORAGE_CIDR}' < "$d/workload-network.yaml.tmpl" \
     > "$rendered/workload-network.yaml"
   kubectl apply -f "$rendered/workload-network.yaml"
   kubectl apply -f "$rendered/webhook.yaml"
   kubectl -n obsr-scratch-system rollout status deployment/obsr-scratch-webhook
   ```

   Confirm replicas land on separate ordinary nodes, and review effective
   policy. TCP readiness only demonstrates the listener is bound; it does not
   certify its dependencies. Require positive TLS authentication and routing
   from each API server; wrong/no client cert must fail. Check webhook access
   to approved Node endpoints; workload/tenant egress to those and the
   metadata endpoint must be denied.

3. Register the validating webhook **before** exposing any scratch RuntimeClass
   or uncordoning the pool. Its controls match native CSI/RuntimeClass markers on
   both old and new Job/Pod objects, also covering `ephemeralcontainers` and
   `resize` updates; CONNECT options carry no Pod spec, so exec, attach and
   port-forward are denied in the dedicated native builds namespace only.
   Job/Pod status, legitimate scheduler binding and ordinary legacy objects
   in other namespaces are not intercepted. Do not use an opt-out object
   selector, namespace label toggle or `failurePolicy: Ignore`.

   ```sh
   SCRATCH_WEBHOOK_CA_B64=$(base64 -w0 < "$PKI/webhook-server-ca.pem")
   : "${SCRATCH_WEBHOOK_CA_B64:?}"
   export SCRATCH_WEBHOOK_CA_B64
   envsubst '${SCRATCH_WEBHOOK_CA_B64}' < "$d/validating-webhook.yaml.tmpl" \
     > "$rendered/validating-webhook.yaml"
   kubectl apply --dry-run=server -f "$rendered/validating-webhook.yaml"
   kubectl apply -f "$rendered/validating-webhook.yaml"
   kubectl apply -f "$d/runtime.yaml"
   ```

4. Check native Job/Pod creation, unauthorized users, marker removal via
   update, wrong namespace/owner/runtime/profile/Node, ephemeral containers,
   in-place resize and CONNECT. Confirm denial when the webhook is
   unreachable and confirm legacy Job/Pod operations elsewhere still work.
   The ignored `kind_admission` test in `crates/obsr-scratch/tests/admission.rs`
   describes the required staging fixtures and tests with real API-server
   defaulting and identities. It does not certify host mounts.
   For startup assurance on an approved test node, run the certified 1 GiB
   and 2 GiB reservations through an authorized canary; verify the measured
   mounts, no workload code before release, immediate rejection of mismatched
   maps/roles/identity, and complete unpublish and cleanup after revoke. Tests
   involving daemon interruption, outage or mounts belong on a drained staging
   pool, not a production build. Only uncordon the approved canary node for
   these probes; after canary success, uncordon the approved pool and allow live
   worker submissions. Do not repoint a legacy worker implicitly.

## Worker control-plane contract

Use the management endpoint for the exact Node selected by the worker. Send
JSON with `Content-Type: application/json`. Byte counts and Unix times are
decimal strings; reservation IDs, attempt nonces and evidence revisions are
32 lowercase hex digits. Do not retry a failed build with the same nonce.

| Request | Result |
|---|---|
| `POST /v1/reservations` | `200 {"reservationID":"…"}`. Same owner/namespace/nonce and same parameters return the existing ID, even if it is a tombstone. |
| `PUT /v1/reservations/{id}/job` | `204` after the API confirms `{"jobUID":"…"}` against the pinned Job. Pods are ineligible before this step. |
| `GET /v1/reservations/{id}` | `200` with `status`, `jobUID`, `podUID`, `evidenceRevision`, `consumed` and D/I/A `evidence`. Authorization metadata is not an access credential. A revoking/erased or expired record does not return usable evidence. |
| `POST /v1/reservations/{id}/release` | `204` for exact `jobUID`, `podUID`, `attemptNonce`, and `evidenceRevision` after the worker checks the lease and evidence. Replaying it never grants another start. |
| `DELETE /v1/reservations/{id}` | `204` once the attempt can no longer start, or when already erased. This is not a capacity refund or confirmation that Kubernetes deleted the Pod. |

Errors are `{"code":"…"}`: `400 invalid`, `403 forbidden`, `409 conflict`,
`410 expired`, `422 geometry`, `507 capacity`, or `503 unavailable`. A lost
reply or unreachable node is not success; query the same attempt or stop
it. Capacity only returns after the designated node verifies detachment and
erasure. A foreign or orphaned allocation with no matching durable intent
freezes capacity; never reassign or blindly erase it.
Drain and erase all outstanding attempts before changing the VG, extent size,
or a calibration in use. If the node refuses to start on an inventory or
calibration mismatch, do not recreate the ledger: restore the recorded
configuration and reconcile on the original node before making the change.

The original request and release payloads for OBSR-433 are in
`crates/obsr-scratch/tests/vectors/v1/`. The normal worker verifies the exact
Job UID, Pod UID, Node UID/boot, profile, roles, measured mount geometry and
device identity. The read-only admission certificate has a separate `GET`
view (`request`, `jobUID`), never worker write authority.

## Rollback and node replacement

1. Stop new native reservations/submissions. Cordon the dedicated nodes and
   disable the worker's external new-attempt path. Keep the fail-closed webhook,
   runtime handler, node service and admission mTLS in place for existing
   workloads. Keep legacy settings untouched.
2. Revoke active reservations using their authorized worker identities,
   terminate native Jobs, and wait for kubelet unpublish and node cleanup.
   Verify no native Pods, CSI mounts, live gate processes, dm mappings or
   charged LVs remain; investigate any residual ledger/device state on the
   original node. Do not remove the VG, ledger, mounts or reconciliation
   credentials to force a clean result.
3. Remove the RuntimeClass and CSIDriver while admission is still in place;
   unlabel the retired pool, stop/disable its node service, and remove the
   dedicated handler from containerd on the drained nodes. Revoke node API
   tokens and admin-plane certs after cleanup. Remove the validating webhook
   configuration **before** removing its backing Service/Deployment or its
   API-server client config. Remove private credentials, NetworkPolicies and
   read-only RBAC after the platform has stopped. Do not delete a shared
   namespace or repurpose a node until its scratch state is reconciled.
4. Treat replacement as a new Node UID, inventory record, node identity and
   certification, even with the same name. Do not copy old state, release
   evidence or borrow a peer's token. Retain audit and exception records per
   policy.
