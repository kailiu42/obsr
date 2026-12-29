# OBSR Helm chart

This chart supplies the deployment conventions for OBSR and runs the
OBS-compatible API, browser UI, source and repository storage shards,
Yocto cachestore, dispatcher, signer, repository publisher, and build workers.
Kubernetes 1.33 or newer and Helm 3.18 or newer are required. The optional
service runner requires Kubernetes 1.34 or newer, and the Kubernetes build
worker requires 1.36 or newer. See the
[kind guide](../../kind/) for local use, the [Staging guide](../../staging/)
for the restricted `obsr-staging` release, or the [RKE2 example](docs/rke2.md)
for production. See [K3s Pod build workers](docs/k3s-pod-worker.md) for
the isolated worker setup.

## Values and component conventions

`values.yaml` documents the defaults. `values.schema.json` validates chart
values independently of the OBSR process configuration. Each component owns
its key and `templates/<component>/`; use `$defs/componentBase` with `allOf`
for the common schema. Component `config` is currently an object. OBSR-10
will integrate the schemas exported by `obsr-admin config schema`.

- Gate resources on `<component>.enabled`. Pass `root` (the chart root)
  and `component` (the values key) to `obsr.componentFullname`,
  `obsr.labels` and `obsr.selectorLabels`. Use the resulting workload
  name for its Service and the shared labels for its Pods.
  NetworkPolicy depends on the `instance`, `part-of` and `component` labels.
- Use the common security context (non-root, no extra capabilities,
  `RuntimeDefault` seccomp, read-only root filesystem, and no automatic
  service account token). Most OBSR images run as UID 10001. If a role needs
  a writable `/tmp`, mount an explicit `emptyDir` there rather than
  making the root filesystem writable. A privileged build worker must
  opt out explicitly and run in a separately administered namespace.
- Keep `/livez`, `/readyz` and `/metrics` on internal port `9464` (`9465`
  for the publisher sharing the repostore Pod). Point
  kubelet probes at the admin listener; never publish it via a public route.
- Pass the component's `config`, `podAnnotations` and list of `dependencies`
  (`database`, `redis`, `oidc` as appropriate) to `obsr.configMap`,
  `obsr.podAnnotations`, `obsr.volumes` and `obsr.volumeMounts`.
  These merge dependency settings with `global.config` and the component
  config (component values win), mount `/etc/obsr/<component>.yaml`, and
  roll Pods when the configuration changes. Do not put secrets in config.
- Supply database, Valkey/Redis, and OIDC credentials with existing
  Kubernetes Secrets, not Helm values. Credential keys are configurable;
  mounts use `/etc/obsr/secrets/<name>/<key>`. `global.trustedCA` names an
  existing ConfigMap with `ca.crt`, mounted at `/etc/obsr/ca/ca.crt`.
- Set `database.url` to a `postgres://` or `postgresql://` URL with the
  username, host, and database name, but without a password or TLS
  query parameters. Set `database.existingSecret` to a Secret containing
  the password; `database.passwordKey` defaults to `password`, projected
  read-only to `/etc/obsr/secrets/database/password`. To trust a private CA,
  set `database.tls.caSecret`; the chart sets `ssl_mode: verify-full` and
  points `ssl_root_cert_file` at `/etc/obsr/secrets/database-ca/ca.crt`.
- Set `redis.url` to a credential-free `rediss://` or `valkeys://` endpoint
  for TLS (`redis://` or `valkey://` for plaintext). Use an optional `/<db>`
  path, without userinfo, query parameters or fragments. Set
  `redis.username` only for a named ACL user and `redis.existingSecret` to
  the password Secret. `redis.passwordKey` defaults to `password`, projected
  read-only to `/etc/obsr/secrets/redis/password`. For a private CA, set
  `redis.tls.caSecret`; `redis.tls.caKey` defaults to `ca.crt`, projected
  read-only to `/etc/obsr/secrets/redis-ca/ca.crt`. The Redis TLS certificate
  must cover the hostname used in the URL. If upgrading from the URI
  Secret configuration, remove `redis.uriKey` and any `redis.url_file`
  runtime override, and put only the password in the new Secret key.
- Image names follow the executable, not the workload:
  `<global.image.registry>/obsr-<binary>` (for example, `obsr-api`).
  Backend roles (`srcstore`, `repostore`, `scheduler`, `dispatcher`, and
  `signer`) use `obsr-backend`. The publisher uses `obsr-publisher`,
  which includes the backend executable and `createrepo_c`;
  the migration Job uses `obsr-admin`. The tag defaults to the chart's
  `appVersion`. Set `global.image.registry` and `<role>.image.tag` for your
  deployment, using `migrations.image` for the Job. Set
  `<role>.image.digest` to `sha256:<64 lowercase hex characters>` to pin
  the image; the chart renders `repository:tag@sha256:…`.

## Internal component status

Same-release API Pods can request `GET /internal/status` over HTTP from
the following dedicated ClusterIP Services in the release namespace.
Use `http://<service>.<namespace>.svc:<port>/internal/status` (or the
short Service name from that namespace).

| Component | Service name | TCP port (port name) |
| --- | --- | --- |
| Source storage | `<fullname>-status-srcstore-<shard>` | `9490` (`status`) |
| Repository storage | `<fullname>-status-repostore-<shard>` | `9490` (`status`) |
| Repository publisher | `<fullname>-status-publisher-<shard>` | `9491` (`pub-status`) |
| Scheduler | `<fullname>-status-scheduler-<arch>` | `9490` (`status`) |
| Dispatcher | `<fullname>-status-dispatcher` | `9490` (`status`) |
| Signer | `<fullname>-status-signer` | `9490` (`status`) |
| Source service runner controller | `<fullname>-status-service-runner` | `9490` (`status`) |
| Permitted egress proxy | `<fullname>-status-service-runner-proxy` | `9490` (`status`) |

`<fullname>` follows the chart's release name and `fullnameOverride`
convention. Architecture names use the scheduler's naming convention
(for example, `x86_64` renders as `x86-64-7520b5a1`); long names use
the chart's normal truncation and hash. Use the rendered Service names
as the DNS contract. Deployment tooling can discover enabled instances
from Services in the release namespace: match `app.kubernetes.io/instance`
to the Helm release, `app.kubernetes.io/part-of` to `obsr`, and the named
`status` or `pub-status` port. The `app.kubernetes.io/component` label identifies
the role and the `obsr.io/storage-shard` and `obsr.io/scheduler-arch`
labels identify the shard or architecture where applicable.

Each storage Service checks exactly its named shard. Checking the
default shard does not cover the other shards. Each publisher Service
checks the publisher sidecar in the corresponding repostore shard's Pod,
not the repostore process itself. A Service for a replicated workload
selects one replica, including ones that fail application readiness so
clients can still read `degraded`. It does not report every replica's status.

The chart provisions these listeners and `ClusterIP` Services when
either `networkPolicy.enabled` or `componentStatus.enabled` is true.
With chart-managed NetworkPolicies, status ingress permits only API
Pods from the same release and namespace. With
`networkPolicy.egress.enabled`, the chart also allows API egress to
the status ports. Restricted clusters still need API DNS egress.

When NetworkPolicies are managed externally, `componentStatus.enabled`
is an explicit opt-in (default `false`). Before enabling it, restrict
unauthenticated TCP 9490 and publisher TCP 9491 to API Pods in the
same namespace. Keep the status ports off Gateway and public routes
and out of other ingress rules. `ClusterIP` alone does not enforce
this boundary. Existing traffic, probes and metrics use separate
ports. Service Runner still requires chart-managed NetworkPolicies.

With `componentStatus.enabled: true`, the chart generates
`OBSR_COMPONENT_TARGETS` from the enabled components, shards and
scheduler architectures for the public `GET /ui-api/v1/components`
endpoint. With `networkPolicy.enabled` alone, it does not generate
targets. Set `OBSR_COMPONENT_TARGETS` in `api.extraEnv` to configure
targets manually or override the generated list:

```yaml
api:
  extraEnv:
    - name: OBSR_COMPONENT_TARGETS
      value: >-
        [
          {"id":"srcstore-1","role":"srcstore","origin":"http://example-obsr-status-srcstore-default:9490"},
          {"id":"publisher-1","role":"publisher","origin":"http://example-obsr-status-publisher-default:9491"}
        ]
```

Include one entry per rendered status Service. Use your actual Service names
and ports; use `service-runner` and `service-runner-proxy` for those two roles.
The public ID must be `<role>-<positive integer>` and unique in the list.
Origins must not include credentials, paths, or query parameters. When
there are no configured targets (including an explicit `[]` override),
the endpoint still serves API and Worker status and reports
`control_plane_unconfigured`. No new public ingress is needed.

With MCP enabled, both MCP endpoints offer `obsr_diag_read` to OBSR
administrators. Daemon and storage diagnostics use the configured
component status targets. For historical metrics, optionally set
`OBSR_DIAGNOSTICS_METRICS_URL` in `api.extraEnv` to the base URL of the
Prometheus service reachable from the API Pods. If unset or unreachable,
the metrics action reports that its source is unavailable. Do not expose
Prometheus or the component status ports on public routes.

For the initial rollout of Worker component status, run the database
migration first, then replace all dispatcher replicas and let Workers
reconnect before enabling API aggregation. A registration that changes
capabilities invalidates the previous snapshot even on an old dispatcher.
An unchanged reconnect handled by an old dispatcher does not write the
registration row, so it cannot invalidate the previous snapshot.

## Storage shards

Enable `srcstore`, `repostore`, or both. Each enabled role requires a
nonempty `shards` list with distinct lowercase DNS label names and
exactly one `default: true`. For example:

```yaml
global:
  domain: obsr.example.test
database:
  url: postgresql://obsr@postgres.obsr.svc/obsr
  existingSecret: obsr-database
srcstore:
  enabled: true
  shards:
    - name: main
      default: true
      persistence:
        size: 50Gi
        storageClassName: fast
  serviceAuth:
    allowedServiceAccounts:
      - system:serviceaccount:obsr:obsr-api
  capabilityKeys:
    - kid: dispatcher-main
      existingSecret: dispatcher-public-keys
      publicKeyKey: dispatcher-main.pem
routing:
  routes:
    source-storage:
      component: srcstore
      kind: http
      host: storage
networkPolicy:
  allow:
    srcstore:
      components: [api]
      gateway: true
```

- Give repository storage its own `repostore.shards`. Repostore uses the
  signer in the same release by default. For a separately managed signer,
  set `repostore.config.signer_endpoint` to its HTTP(S) URL without
  credentials. The dispatcher in the same release is allowed by default;
  add other callers to `repostore.serviceAuth.allowedServiceAccounts`.
  Both stores use the shared PostgreSQL values above.
- Each shard has a single-replica StatefulSet and a `ReadWriteOnce`
  claim for `/var/lib/obsr/data`; add shards instead of scaling replicas.
  Omit `persistence.storageClassName` to use the cluster default or set it
  to `""` to request an unclassified volume. A shard may override role
  container `resources`. Kubernetes retains the claim when the
  StatefulSet is removed; back up the volume and database before managing
  or renaming persistent shards.
- Each shard has an in-cluster ClusterIP Service on port 8080 named
  `<release>-<component>-<shard>` (long names are shortened).
  Internal callers use the Service at base path `/`. Probes and metrics
  use the pod's separate admin port 9464, not the data Service.
- Only allowlisted Kubernetes usernames can authenticate to internal
  storage APIs. The chart adds the scheduler's ServiceAccount to both
  stores when enabled. Client pods use their own ServiceAccount and request a
  projected token for `storageAuth.audience` (`obsr-storage` by default),
  not the API-server audience. In component templates, helpers
  `obsr.storageClientTokenVolume` and `obsr.storageClientTokenMount`
  provide the entries for `volumes` and `volumeMounts`, and
  `obsr.storageClientTokenPath` gives the file to read. Pass the chart
  context as `root`. Keep automatic ServiceAccount mounts disabled.
- Storage server pods get a separate projected API-server token and the
  namespace's `kube-root-ca.crt` to call Kubernetes TokenReview. By
  default the chart grants `create` on `tokenreviews` only to enabled
  storage and signer ServiceAccounts and the scheduler ServiceAccount when
  buildinfo is enabled. Set `rbac.create: false` if that grant is managed
  separately; the pods still require it.
- Workers need signed job capabilities. Reference existing Secrets with
  the dispatcher Ed25519 **public** PEMs in `<role>.capabilityKeys`.
  There is no capability access when no keys are listed. Do not mount the
  dispatcher's private key on storage or put PEMs or passwords in values.
- For storage, `networkPolicy.allow.<role>.components` and `gateway`
  allow data traffic only on 8080. Metrics require a separate
  `metricsFrom` peer and `<role>.metrics: true`. With default-deny egress
  enabled, explicitly allow DNS, PostgreSQL, the Kubernetes API for
  TokenReview, and any other configured upstream such as the signer.
  When `redis.url` is set, also allow the configured Valkey endpoint
  in both stores' egress rules so they can publish status heartbeats.

## Yocto cachestore

`cachestore.enabled` defaults to `false`. The cache runs independently of
source and repository storage and uses PostgreSQL, not Valkey. It uses one
StatefulSet replica and one `ReadWriteOnce` claim. Set
`cachestore.persistence.size` and optionally `storageClassName`; do not
scale or change the shard name on an existing volume.

- Set the shared PostgreSQL values and ensure database migrations have
  been applied. Reference the dispatcher's public verification keys in
  `cachestore.capabilityKeys`.
- Provide `cachestore.tls.existingSecret` in the release namespace with
  a server certificate and key. The certificate must cover the rendered
  Service hostname (`<release>-cachestore.<namespace>.svc`, unless
  overridden or shortened). Configure clients to trust its CA and use
  `https://<service>.<namespace>.svc:8443/` as their dedicated cache
  origin. The chart creates no public route, and raw BitBake connections
  upgrade over HTTP/1.1 on that same HTTPS port.
- Worker access uses signed capabilities scoped to the operation and
  exact trust domain. Scheduler and Repository Storage use their own
  ServiceAccounts with projected `storageAuth.audience` tokens for internal reads.
  The API uses its existing projected `storageAuth.audience` token but is
  the only account in the cache's separate `artifact_read_auth` allowlist.
  That credential can read internal plan and attribution artifacts, not
  download metadata or write to the cache.
  `api.yocto.enabled` defaults to `true` and takes effect only when both
  `api.enabled` and `cachestore.enabled` are true. Set it to `false` to omit
  the API's `yocto` runtime configuration and revoke its chart-managed cache
  authorization and network access. The chart fills in `yocto.cache` from
  the cache service, preserving limits and explicit cache settings under
  `api.config.yocto`.
  Repository Storage also defaults to this cache when enabled. If the cache
  uses a private CA, set `cachestore.tls.caSecret` to a separate Secret
  containing the public `ca.crt` trust bundle; the chart mounts it in the
  API when its Yocto integration is active.
  Register an existing, trusted fetch supervisor with
  `cachestore.fetchSupervisor`: its namespace, its dedicated
  `serviceAccountName`, and `podLabels` that select only its Pods. Project
  a token for its dedicated `audience` (`obsr-cache-fetch` by default).
  Do not install that credential in a worker or sandbox. The chart
  does not create the supervisor or project its caller token.
- `networkPolicy.enabled` and a NetworkPolicy-enforcing CNI are
  required. Incoming TCP 8443 is limited to Worker, Pod Worker
  controller, Scheduler, Repository Storage, enabled Planner, and
  Yocto-enabled API Pods in the release namespace and to the specified
  fetch supervisor Pods. With egress isolation on, the chart also grants a
  Yocto-enabled API access to the cache on TCP 8443. The cache itself can reach only
  `cachestore.networkPolicy.postgresqlPeers`, `dnsPeers`, and
  `tokenReviewPeers` on the corresponding ports. Supply specific Pod
  selectors or endpoint IPs (`/32` or `/128`); choose the endpoint
  addresses and ports the CNI matches, including after Service DNAT.
  If the fetch supervisor is egress-isolated, grant its Pods access to
  the cache Pods on TCP 8443 and to their cluster DNS. Keep untrusted
  workloads out of namespaces where they could obtain the allowed
  ServiceAccounts or labels. Do not add policies that widen cache access.
- The cache uses its own projected API-server token for TokenReview.
  If `rbac.create: false`, grant its ServiceAccount only `create` on
  `authentication.k8s.io/tokenreviews` externally.
- Set limits and GC settings under `cachestore.config`, such as
  `storage.reserve_free_bytes` or `gc.download_retention`. Download GC
  is off by default. See [the backup and restore guide](docs/cachestore-backup.md)
  before managing the persistent volume.

## Isolated Yocto planning

The planner is off by default. To enable it on Kubernetes 1.34 or later, enable
the chart's srcstore, cachestore, RBAC and NetworkPolicy and set
`planner.enabled: true`. The controller runs one replica with `Recreate`;
do not run a second controller for the same deployment.

- Reserve a dedicated `planner.namespace` for the chart to create. Do not
  install any other workloads, NetworkPolicies or mutating injectors there.
  The namespace, default-deny policy and denial policies are retained when
  disabling or uninstalling the planner. Remove them only after its Jobs
  and Pods are gone.
- Set `planner.runtimeClassName` to an installed Kata RuntimeClass and
  `planner.runtimeHandler` to its exact Kata handler. Label dedicated nodes
  `obsr.io.node-restriction.kubernetes.io/planner=<runtimeClassName>` and taint
  them `obsr.io/planner=true:NoSchedule`. Configure an enforced Pod PID limit
  and attest the same value (default 128, maximum 128) on the RuntimeClass
  with the `obsr.io/pod-pids-limit` annotation. An annotation alone does not
  enforce the limit. The executor needs a functioning `/dev/shm` in Kata.
- Pin `planner.image.digest` and list full `registry/repository@sha256:…`
  references in `planner.executors`. Use a block-backed
  `planner.workStorageClass` that Kata presents inside the guest as ext4 or
  xfs, not virtiofs. `planner.domainStorageClass` must support
  `ReadWriteOncePod` for the per-domain cache.
- Reserve the internal IPv4 `planner.transfer.clusterIP`. Supply an existing
  TLS Secret in the release namespace (`tls.crt`, `tls.key`) for the planner
  Service's `<fullname>-planner.<release-namespace>.svc` DNS name and set
  `planner.transfer.caBundle` to the certificate's public trust bundle.
  The CNI must enforce default-deny and the Service-to-Pod policy on TCP 8443.
  Sandbox Pods get no DNS, service-account token or direct storage access.
  When release-wide egress isolation is enabled, add controller-only rules
  for PostgreSQL, the API server and DNS in `planner.controllerEgress`.
- `planner.diffFileBytes` (default 1 MiB) and `planner.diffTotalBytes`
  (default 64 MiB) bound individual BitBake sigdata diffs and the complete
  uncompressed diff archive per plan, including tar overhead. Set
  `0 < diffFileBytes <= diffTotalBytes <= 256 MiB`. Both the upload
  container and the controller enforce these limits. The upload container
  keeps its 256 MiB memory limit and uses node-local disk for temporary
  archives: budget `64 MiB + diffTotalBytes + 1 MiB`, rounded up to the
  next whole MiB, per active upload.
- The controller still buffers uploads in memory. Size
  `planner.resources` for approximately
  `slots × (planLimit + 64 MiB + 2 × diffTotalBytes) + baseline`,
  where `planLimit` is the plan size cap (16 MiB by default) and the
  baseline covers the controller and other overhead.

The controller has two projected storage credentials:

| File environment variable | Audience | Access |
| --- | --- | --- |
| `OBSR_PLANNER_SERVICE_TOKEN` | `obsr.planner.service.v1` | Srcstore layer manifest and blob reads; dedicated planner routes on cachestore |
| `OBSR_PLANNER_CACHE_READ_TOKEN` | `storageAuth.audience` | Internal plan reads on cachestore; no access to srcstore |

Do not add the planner ServiceAccount to
`srcstore.serviceAuth.allowedServiceAccounts`. The chart uses a separate
`storage.planner_auth` verifier on each srcstore shard and on cachestore.
That verifier admits only the planner controller identity, not sandbox Pods.

Upgrade the chart and planner and srcstore images together. If the
components are deployed separately, stop the planner controller during the
credential cutover. Configure `storage.planner_auth` with the planner
identity, a dedicated audience and Kubernetes TokenReview settings on every
srcstore shard and on cachestore. The planner audience must differ from
the configured storage audience, `obsr-storage`, and
`obsr.source.service.v1`. Remove the planner identity from the generic
`storage.service_auth` allowlist on every srcstore shard but retain it
on cachestore for internal reads. Deploy both token projections with
the new variable names above (replacing `OBSR_PLANNER_SRCSTORE_TOKEN` and
`OBSR_PLANNER_CACHESTORE_TOKEN`), and restart the updated controller only
after all verifiers use the matching configuration.

The controller will not claim tasks if its admission, RBAC, runtime, storage
or network isolation checks fail. A controller restart removes leftover
runtime probe Pods and their owned work claims before running fresh probes.
Review the reported preflight error rather than widening sandbox access or
switching to an unrestricted runtime.

### Optional Yocto resolve and fetch

Without `planner.egress.enabled`, the planner runs offline plan tasks only.
To enable resolve and fetch, enable `planner.egress.enabled`,
`serviceRunner.enabled`, `serviceRunner.proxy.enabled`, and
`serviceRunner.layerSync.enabled` in the same release. Reuse the existing
session proxy and its `serviceRunner.transfer.caBundle`. The certificate in
`serviceRunner.proxy.tlsSecret` must cover both the proxy and proxy-control
Service DNS names. Reserve distinct IPs for the planner transfer and proxy
Services.

If the shared proxy control Secret has not been provisioned, create it in
the release namespace before installing the chart:

```sh
openssl rand -hex 32 | tr -d '\n' |
  kubectl -n <release-namespace> create secret generic <proxy-control-secret> \
    --from-file=token=/dev/stdin
```

Set `serviceRunner.proxy.controlSecret` to the Secret name, not the token.
Only the proxy and trusted controllers mount this token. The planner
controller's fetch token is a projected ServiceAccount token for
`cachestore.fetchSupervisor.audience`; no static cachestore token is needed.
BitBake gets the public origin CA and a credential-free loopback proxy URL.
The trusted sidecar obtains the short-lived session token separately.
The proxy applies the configured origins and the trust domain's credential
grants; no upstream credentials are mounted in the Job.

The CNI must enforce Service-to-Pod policy for all three proxy listeners.
Only `obsr.dev/planner-egress: "true"` resolve and fetch Pods can reach the
session listener on TCP 8446. The planner controller can reach the separate
control listener on TCP 8445. The planner sandbox cannot reach control,
the legacy listener on TCP 8444, or external endpoints directly. Preflight
checks the exact sandbox policies, proxy ingress and Service selectors,
and probes from both ordinary and egress-labeled Kata Pods. A labeled probe
must reach the session listener over verified TLS but be refused a tunnel
without a session token. If release-wide controller egress isolation is
enabled, the chart supplies the proxy control rule; keep the existing
controller-only DNS, PostgreSQL, and Kubernetes API rules.

- `planner.egress.lifetimeSeconds` defaults to 7200 and must exceed
  `planner.deadlineSeconds`. It bounds the whole session, not one tunnel.
  The proxy's limits of 2 GiB per direction and 300 seconds per connection
  still apply to opaque tunnels. Large downloads must fit those limits or
  use a source/client combination that can resume across connections.
- `planner.fetch.workStorageSize` defaults to `200Gi` for each fetch Job's
  block-backed work claim. Allow room for unpacked Git repositories and
  archives at the same time. `planner.memory` still controls executor memory;
  size it for the recipes rather than counting work storage as memory.
- `planner.fetch.fileLimit` and `planner.fetch.totalLimit` are byte counts
  (defaults: 16 GiB per file and 200 GiB per task). The trusted controller
  streams uploads to a separate disk-backed `emptyDir`, bounded by
  `planner.fetch.totalLimit × planner.slots`. Reserve that ephemeral disk
  capacity on the controller node; the controller staging directory is
  mounted writable and does not use RAM-backed storage.

## Server-side source services

Set `serviceRunner.enabled: true` only on Kubernetes 1.34 or newer with
`srcstore.enabled: true`. Each selected step runs in its own restricted Job,
separate from the controller. Jobs have no Kubernetes API, PostgreSQL, Valkey,
or storage credential, and no DNS. The chart grants the runner identity access
to source storage only; ordinary source storage callers are still required.
The controller uses the registered internal shard endpoint and dedicated
storage token audience. Protect that trusted network with encryption (for
example, CNI encryption or an existing service mesh) when the internal
endpoint itself uses HTTP. Do not inject the mesh into the sandbox.

Before enabling the runner, prepare and verify these cluster controls:

- Give `serviceRunner.sandbox.namespace` a dedicated name used by no other
  release or workload. Install the configured `runtimeClass` with the exact
  `runtimeHandler` for a sandboxed Linux runtime. Its scheduling selector
  must be `obsr.io.node-restriction.kubernetes.io/source-service: <runtimeClass>`
  and its toleration `obsr.io/source-service=true:NoSchedule`. Enable
  NodeRestriction, and apply the protected label and taint to isolated
  nodes only. Set the kubelet Pod PID limit to at most 128, record that
  limit in the RuntimeClass annotation `obsr.io/pod-pids-limit`, and enforce
  local ephemeral storage accounting.
- Verify that the CNI enforces ingress and egress for the sandbox, including
  Service DNAT and same-node traffic. Block node, link-local, cloud metadata,
  internal, and control-plane access at the platform layer wherever
  Kubernetes NetworkPolicy cannot. Exclude the sandbox from mesh injection,
  cloud workload identities, and other Pod mutation. Limit API audit for
  sandbox Job, Pod, and Secret requests to metadata so source service
  arguments and ticket values are not recorded.
- Pin `serviceRunner.image.digest` and `serviceRunner.sandbox.offlineImage`
  (a full `registry/repository@sha256:…` reference with no tag).
  Reserve an internal IPv4 `serviceRunner.transfer.clusterIP`; provide an
  existing `transfer.tlsSecret` in the release namespace and its public CA
  in `transfer.caBundle`. The certificate must cover the DNS name in the
  rendered controller's `kubernetes.transfer_url`. The sandbox resolves that
  name with a fixed hosts entry. Do not put private keys in Helm values.

Only set `isolatedNodesVerified` and `networkIsolationVerified` after checking
these requirements on the target cluster. With chart-wide egress isolation,
allow the trusted controller to reach its dependencies in `controllerEgress`.
Use `sourceService.disabledPrograms` to disable individual services.

Network access for `download_files` is separately opt-in. Set `proxy.enabled`,
pin the downloader image, reserve a second Service IP, and supply the proxy
TLS Secret with the DNS SAN from the rendered proxy URL and trust anchored
by `transfer.caBundle`. Configure the exact approved HTTPS origins, the trusted
DNS Service IP and DNS Pod selector, and all protected IPv4 CIDRs in
`proxy.protectedCIDRs`. Verify that no other policies widen sandbox or proxy
egress. The proxy can reach only DNS and public IPv4 addresses at the
configured HTTPS ports when Layer sync is disabled. No other source service
can use the proxy.

### Git synchronization

Git synchronization shares one queue for Layer, Project and Package sources
and is off by default. Source Services have a separate sandbox slot.
Enable both `serviceRunner.layerSync.enabled` and `serviceRunner.proxy.enabled`.
Pin `serviceRunner.layerSync.image` to a `source-services` image digest that
includes `obsr-layer-fetch` and `obsr-scm-bridge`. For public HTTPS Git, the
controller combines the exact origins in `layerSync.allowedOrigins` with the administrator-managed
database allowlist before opening each session. Database changes apply to
new sessions without a restart and cannot permit private IP ranges.
Allowing an origin does not grant access to a credential, and configuring a
credential does not allow its origin. Allowlist any additional HTTPS origins
used by LFS downloads and assets. These lists are independent of
`proxy.allowedOrigins` for `download_files`. To run only Git sync, leave
`proxy.allowedOrigins` and `sandbox.downloadImage` empty. `layerSync.pollInterval`
and `retryDelay` configure scheduling, with three attempts per queued sync.
Set `layerSync.limits` to cap file count, total bytes, and individual file
size. `layerSync.concurrency` limits simultaneous Git attempts (default 4).
`layerSync.projectFinishTimeout` bounds submission of a Project result while
its lease is renewed (default 5 minutes). The chart budgets 640 MiB of
controller scratch per Git slot, in addition to 2 GiB for Source Services.
As in OBS, Project-level `onlybuild` selects which packages the Project keeps;
existing unlocked packages excluded by the selector are removed on sync.

- The sandbox uses the proxy **data** Service (`<release>-service-runner-proxy`)
  through its fixed IPv4 hosts entry, not DNS. Only `download_files` Jobs
  can reach the legacy download listener on TCP 8444. Git sync Jobs and
  optionally egress-labeled Yocto planner Pods can reach the session-authenticated
  listener on TCP 8446, which is present when Git synchronization is enabled.
  The controller resolves the separate **control** Service
  (`<release>-service-runner-proxy-control` on TCP 8445) via cluster DNS.
  Neither Service is exposed outside the cluster. Both forward to the same
  proxy Pod. Verify that the CNI applies selectors after Service translation
  and that each listener is reachable only by its intended workload.
  With chart-wide egress
  isolation, keep DNS in the controller's `controllerEgress`.
- All three HTTPS ports use the same `proxy.tlsSecret`. Include both rendered
  Service hostnames (in the proxy and control URLs, typically
  `<service>.<release-namespace>.svc`) as DNS SANs. The certificate must chain
  to `transfer.caBundle`. Provision `proxy.controlSecret` in the release
  namespace with a `token` key containing a high-entropy URL-safe bearer token
  (for example, generated with `openssl rand -hex 32`). The chart mounts only
  that key in the trusted controllers and proxy. Do not put the token in Helm
  values. The proxy replaces its Pod rather than overlapping instances; an
  in-flight transfer can retry after proxy restart.
- For authenticated Git, create a `kubernetes.io/basic-auth` Secret in the
  release namespace with `username` and `password` keys. List its Secret
  `name`, exact HTTPS `origin`, and repository `pathPrefix` in
  `proxy.credentials`. The prefix matches on path segments, not a partial
  segment; choose the smallest repository scope. The database's credential
  reference must use the same name and may not widen the proxy scope.
  Only the proxy mounts the Secret and injects the upstream credential.
  Use a read-only credential; mounted credential updates apply to new sessions.
- For private Git, separately list the exact `origin`, specific IPv4 `cidrs`,
  and the upstream public `caBundle` (PEM) in `proxy.privateOrigins`. This
  allows Layer sync to reach that origin only on its TCP port and only
  within those CIDRs. Private credentials still require a project grant
  and a matching proxy scope. Include every protected Pod,
  Service, node, control-plane, metadata, and other sensitive range in
  `proxy.protectedCIDRs`; an overlap with any private origin is rejected.
  Git sync Job egress remains restricted to transfer and TCP 8446 on the
  proxy data Service. Because
  Layer fetch sessions can authorize exact public origins on nonstandard
  ports, the proxy's public IPv4 rule uses the TCP port range `1–65535`,
  excluding protected, special-use, and private-origin CIDRs. The proxy
  enforces session and origin authorization independently. Verify that the
  CNI supports NetworkPolicy `endPort` and that no additive policy widens
  this egress.
- The same fail-closed Job and Pod admission policies enforce the fixed
  `layer-sync` template only when enabled. The fetcher gets its scoped
  session over the one-shot input transfer; no repository credentials,
  bearer token, or transfer tickets are mounted in the fetcher.

Drain sandbox Jobs before disabling or uninstalling the runner. The chart
keeps the namespace, default-deny policy and admission policies/bindings
to preserve isolation during removal. Remove those objects explicitly when
retiring the dedicated namespace, after all its Pods are gone.

## Repository publication and downloads

With repostore configured, set `publisher.enabled: true` to publish signed
rpm-md snapshots. Each repository shard gets one publisher in the repostore
Pod. Both containers run as UID 10001 and mount the entire `ReadWriteOnce`
volume at `/var/lib/obsr/data`. Use a local POSIX filesystem supporting hard
links, atomic rename and file locks. Do not split `build/` and `published/`
into separate mounts. The publisher reads build results and writes only
under `published/` on that volume.

The publisher inherits the signer endpoint and projected signer token from
repostore. Provision a usable signing key before publishing. Configure
`publisher.image`, `publisher.resources` and `publisher.config` separately;
Pod scheduling and network policy belong to `repostore`. Enabling repostore
metrics also allows the metrics peer to reach the publisher on TCP 9465.
When egress is restricted, add the publisher's Valkey access to
`networkPolicy.allow.repostore.egress` if `redis.url` is set.
Budget PostgreSQL connections for **each shard's** publisher pool plus one
direct session per concurrent publication. Set
`publisher.config.publisher.max_concurrency` (default 4) within the available
connection budget.

The publisher sidecar has only a `/livez` probe. Its `/readyz` endpoint is
still available on the admin port for monitoring, but does not gate Pod
readiness. The publisher retries initialization failures, such as an
unavailable database or missing volume marker, with exponential backoff
without restarting the container. This lets repostore serve while publication
is unavailable, as long as repostore itself is ready. Failures loading the
configuration, binding the admin listener, or installing signal handlers
still cause the publisher to exit.

On SIGTERM the publisher stops claiming new tasks and gives in-flight tasks
up to 20 seconds to finish. It interrupts any remaining tasks and releases
their leases through the normal task retry policy. If shutdown cannot finish
within 25 seconds, the publisher exits with an error; any unsettled task
is recovered when its lease expires. The Pod's default termination grace
period is 30 seconds.

With routing enabled, `routing.routes.download` sends anonymous requests
under `https://download.<global.domain>/repositories/` to the default
repostore shard on port 8080. Set `routing.hosts.download` for another
hostname, and set `download_url` in OBSR `/configuration` to the public
base URL including `/repositories` without a trailing slash. For example,
`home:foo` uses `/repositories/home:/foo/<repository>/`. Only one shard can
serve this route; select it with `routing.routes.download.shard`. The route
does not change the origin advertised to workers. Configure Gateway DNS and
TLS for this host. The chart allows the configured Gateway peer on the data
port by default when this route is active; an explicit
`networkPolicy.allow.repostore.gateway: false` takes precedence. To publish
without an external download route, set `routing.routes.download: null`.

## Build scheduling

Set `scheduler.enabled: true` and list the build architectures in
`scheduler.arches`, for example `[x86_64, aarch64]`. Each architecture gets
its own Deployment with two replicas by default; one leads while the other
stands by. The pods keep a disposable solver cache bounded by
`scheduler.solvCacheSizeLimit` (default `1Gi`).

Configure `database.url` and the existing PostgreSQL credentials. The
scheduler discovers storage shards through PostgreSQL and uses `redis.url`
to publish status heartbeats to Valkey.
For stores managed outside the release, add the scheduler's ServiceAccount
to their allowlists and allow its traffic to reach the shard endpoints.

The chart permits the scheduler to reach chart-managed stores on port
8080. If `networkPolicy.egress.enabled` is set, configure PostgreSQL, Valkey
and DNS peers (and any external storage peers) in
`networkPolicy.allow.scheduler.egress`.

With `scheduler.buildinfo.enabled: true` (the default), each architecture
gets an internal h2c Service on TCP 9444. Both leader and standby replicas
can answer on-demand `_buildinfo` requests. The chart configures the API in
the same release to use these Services and authorizes its ServiceAccount.
If no API needs this service, set `scheduler.buildinfo.enabled: false`.

For a scheduler in another release, set `api.config.buildinfo.endpoints`
to a map from architecture names to scheduler URLs. On the scheduler
release, add the API ServiceAccount to
`scheduler.buildinfo.serviceAuth.allowedServiceAccounts`. Allow the API
pods to reach the scheduler on port 9444 in NetworkPolicy; the chart adds
this access automatically for the API in the same release.

When buildinfo endpoints are configured, the chart mounts a dedicated
projected token in the API pods. Set
`scheduler.buildinfo.serviceAuth.audience` to the same value on the API and
scheduler releases (`obsr-buildinfo` by default). The audience must differ
from the storage and signer audiences. With restricted egress, also allow
the scheduler to reach the Kubernetes API for TokenReview.

Size `scheduler.resources` for one scheduling check plus up to
`scheduler.buildinfo.maxConcurrency` (default 2) simultaneous buildinfo
computations per replica.

## Artifact signing

Enable `signer.enabled` and prepare a KEK Secret in the release namespace
before installing the chart. Its `kek` entry must contain the base64 text
of 32 random bytes. For example, to provision a **new** KEK:

```sh
openssl rand -base64 32 |
  kubectl -n obsr create secret generic obsr-signer-kek --from-file=kek=/dev/stdin
```

Set `signer.kek.existingSecret: obsr-signer-kek`; set `signer.kek.key`
only if the entry is named differently. Helm never receives the KEK value.
Only signer pods and the optional bootstrap Job mount it. The requested
mode is `0400`; Kubernetes may add group read (`0440`) for the pod's
`fsGroup` of 10001. Keep the KEK in a protected backup separate from the
database backup. All replicas must use the same KEK, including after a
restore. Replacing the Secret with a different value does not rotate existing
keys; it makes them unreadable. A KEK mismatch with the global key makes
signer readiness fail.

The signer Service is internal h2c on TCP 9443 and has no external route.
When both roles are enabled in the same release, repostore discovers that
Service and the signer accepts its ServiceAccount for signing. Repostore
uses a separate token projected to `/var/run/secrets/obsr/signer/token`.
For a separately managed signer, match `signer.serviceAuth.audience`
(`obsr-signer` by default) on both sides. This must differ from the storage
audience. Add any other signing identities explicitly to
`signer.serviceAuth.allowedServiceAccounts`; only grant access to callers
trusted to sign digests with any key. The same release's API ServiceAccount
is allowed to manage project keys, but not sign. Additional key administrators
go in `signer.keyAdminServiceAccounts`, never in the signing allowlist.

When `networkPolicy.enabled` is true, signer ingress is limited to the
release's repostore and API pods. Specify `networkPolicy.allow.signer.egress`
rules for the PostgreSQL endpoint, the Kubernetes API, and DNS. If
`redis.url` is set, also allow the configured Valkey endpoint for signer
heartbeats. The key bootstrap Job does not use Valkey, but these egress
rules apply to both signer and bootstrap pods even when chart-wide
`networkPolicy.egress.enabled` is false. Select the actual peers and ports
used by your cluster. If your CNI evaluates egress after Service DNAT,
allow the addresses and ports in the `default/kubernetes` EndpointSlices
rather than the API Service IP. Do not allow arbitrary egress or create
a Gateway route. If enabling default-deny egress for other roles, the
chart allows repostore and API Pods to reach the same release's signer
Pods on TCP 9443.

### Global signing key

Projects without a key of their own or an ancestor's key fall back to the
global key. Signing fails if no eligible key exists. The signer does not
generate a global key at startup. Start with a migrated database and use
one of these provisioning methods:

- Enable `signer.globalKey.enabled` and set `signer.globalKey.userId` to the
  desired OpenPGP identity. A post-install/post-upgrade Job generates the key
  only if it is missing; subsequent Helm upgrades do not replace it. The Job
  is disabled by default and enabled in kind. If it fails, inspect
  `kubectl -n obsr logs job/obsr-signer-key` (adjust names for your release).
- Generate the same key manually in a signer pod:

  ```sh
  kubectl -n obsr exec deploy/obsr-signer -- obsr-backend signer key generate \
    --config /etc/obsr/signer.yaml --global --if-missing \
    --user-id 'Distribution Signing <signing@example.org>'
  ```

- To keep an existing distribution key, leave the bootstrap Job disabled.
  Use a one-off signer pod with the same config, database credentials, and
  KEK mounts. Mount the private OpenPGP key and optional passphrase as
  temporary restricted files readable by the signer UID. Run:

  ```sh
  obsr-backend signer key import --config /etc/obsr/signer.yaml --global \
    --secret-key-file /run/signing-import/private.asc \
    --passphrase-file /run/signing-import/passphrase
  ```

  Omit `--passphrase-file` for an unencrypted input. Remove the temporary pod
  and input Secret after import; never add the plaintext key to the signer
  Deployment or values.

New project signing keys and newly provisioned global keys include a public
X.509 certificate for builds that declare `needssslcertforbuild`. Existing
signing keys without a certificate are not changed by an upgrade or by the
`--if-missing` bootstrap Job.

## Routing

`routing.mode` selects `gateway` (default), `ingress`, or `none`.
When `api.enabled=true`, the chart routes XML requests on the `api` host
and `/ui-api/` on the `build` host to the API Service. These are the
`routing.routes.api` and `routing.routes.uiApi` entries. When
`webui.enabled=true`, `routing.routes.ui` routes `/` on the `build` host to
the Web UI Service; the more specific `/ui-api/` still goes to the API.
Add other entries to `routing.routes` and enable each owning component to
render its routes.
A route's `host` names one of `api`, `build`, `worker`, `storage`, `download`,
`srcstore`, `repostore`, or `mcp`. Hostnames default to `<host>.<global.domain>` and can be
changed in `routing.hosts`. Under `routing.layout: single`, the `build`
host uses the API hostname. List the XML API path prefixes explicitly;
the default `uiApi` route already handles `/ui-api/` separately:

```yaml
routing:
  layout: single
  routes:
    api:
      paths:
        - /person
        - /group
        - /.well-known/oauth-protected-resource
```

The Web UI is the `/` fallback on the same origin as `/ui-api/`. The
chart rejects an API route and UI route that both claim `/` on the same
hostname. The gRPC worker hostname must remain distinct from HTTP hosts.
The `ui` and `uiApi` entries render `<release>-ui` and `<release>-ui-api`.
Set either entry to `null` if you manage that route separately.

Worker storage routes select `shard` by name, or the role's default shard when
omitted. Only HTTP routes on `/<component>/<shard>/` are exposed; routes
cannot use an alternate prefix, backend port, or Ingress rewrite annotation
to publish the internal storage API. Omit `paths` and `backend` for storage
routes. The URL advertised to workers defaults to the route's hostname
with HTTPS, or `routing.hosts.storage` / `storage.<global.domain>` when no
route selects that shard. Set `shards[].externalOrigin` to an HTTP(S)
origin without a path for a nonstandard port or an externally managed
endpoint. The chart appends the worker prefix in both cases. A public URL
in the configuration does not itself create a route. Workers require HTTPS
in both production and development.

In Gateway mode, provide `routing.gateway.parentRefs` and `grpcParentRefs`.
The platform installs Standard Gateway API CRDs, the controller, listeners
and TLS certificates; this chart does not create them. Set
`timeouts.request: 0s` for HTTP routes that need unlimited uploads or
long-lived SSE or log streams on a controller that supports it. GRPCRoute
has no equivalent request timeout field. Configure HTTP/2 and a dedicated
listener with suitable read, write and idle timeouts. A drop-in controller
(Envoy Gateway, Cilium or NGINX Gateway Fabric) needs its own timeout
configuration if it does not implement the desired per-route behavior.

For Ingress, choose `routing.ingress.preset: generic` to pass through
per-route annotations, or `traefik` to also select the `obsr-grpc`
entryPoint on gRPC routes and annotate the dispatcher Service for h2c.
Set the Ingress TLS Secret
and configure the controller to avoid request body limits or buffering on
streaming routes, support URLs of at least 20,000 bytes, and allow SSE and
logs to run for at least an hour. These are controller settings, not
portable Ingress fields. Test h2c and long-lived streams through the actual
controller before deploying workers.

## MCP

MCP is disabled by default. To enable it, set `api.enabled=true`, configure the
API's HTTPS OIDC issuer and set `mcp.enabled=true`. Supply a TLS hostname in
`routing.hosts.mcp` (or use `mcp.<global.domain>`) and set `routing.publicPort`
when the gateway is not on port 443. Use the resulting HTTPS origin without a
trailing slash as the read-write token audience, and add `/readonly` for the
read-only audience. Use separate OIDC clients and issue tokens with exactly
one of these audiences. Do not add either audience to the public API.

Reference three existing Secrets in the release namespace:

| Value | Default Secret keys | Consumer |
| --- | --- | --- |
| `mcp.apiTls.existingSecret` | `ca.crt`, `tls.crt`, `tls.key` | MCP: server trust bundle and workload client certificate/key |
| `mcp.listenerTls.existingSecret` | `tls.crt`, `tls.key`, `client-ca.crt` | API: server certificate/key and workload-client trust bundle |
| `mcp.cursorKeys.existingSecret` | `cursor_keys` | API: shared cursor key ring, mounted at `/etc/obsr/secrets/mcp-cursor/keys` |

Use a dedicated mTLS CA, not the public Gateway CA. The server certificate
must cover `<release>-api-mcp.<namespace>.svc` and have the `serverAuth`
extended key usage; the workload certificate must have `clientAuth`. The
cursor key ring is one to four lines, each a base64 encoding of a 32-byte key.
The first key signs new cursors and handles; retain previous keys for
verification during rotation. Provision one Secret shared by all API replicas
through your normal Secret delivery process (for example, a SealedSecret in
production). The chart does not generate keys. When MCP is enabled, the API
loads the shared file through `mcp.cursor_keys_file`; disabling MCP removes
both the setting and the mount.

In `gateway` and `ingress` mode the chart publishes only exact MCP paths on
the dedicated TLS host. That host cannot overlap any other rendered route,
including in `single` layout. `routing.mode=none` publishes no route, but
still uses the same public origin for MCP and the API. If you manage the
route yourself, use the same exact paths; do not expose a catch-all prefix.
The internal API mTLS Service on TCP 8443 and the MCP admin listener on TCP
9464 are never public route backends.

Reserve the MCP hostname on its entry point across **all** routing
providers, not just the resources rendered by this chart. On Traefik 3.8
and later, a Gateway listener on the same entry point (including a wildcard
listener) can take over requests that match no Ingress path and return 421
instead of 404 ([Traefik #14386](https://github.com/traefik/traefik/issues/14386)).
Use Ingress-only on that entry point or put the overlapping Gateway listener
on a separate entry point. Do not add a catch-all route to MCP.

Preserve the `Authorization` and MCP headers, and disable caching, retries,
and SSE buffering on this host. The Gateway request timeout defaults to 60s;
keep the edge deadline above the service's 30s maximum request budget. The
Traefik Ingress preset needs no extra annotations for MCP. For generic
Ingress, apply the controller's equivalent settings on
`routing.routes.mcp.ingress.annotations`, for example with ingress-nginx:

```yaml
routing:
  routes:
    mcp:
      ingress:
        annotations:
          nginx.ingress.kubernetes.io/proxy-buffering: "off"
          nginx.ingress.kubernetes.io/proxy-request-buffering: "off"
          nginx.ingress.kubernetes.io/proxy-next-upstream: "off"
```

MCP is stateless and needs no session affinity. Rate limits in the workload
apply per replica; configure a shared budget at the edge if required.
The chart restricts MCP ingress to the Gateway and, when configured, the
metrics peer. Egress is only to this release's API Pods on 8443 and DNS,
even when `networkPolicy.egress.enabled=false`. Override
`networkPolicy.allow.mcp.dns` when CoreDNS uses a different peer.
If `networkPolicy.enabled=false`, install equivalent external policies,
especially the MCP-only allowlist for API port 8443.

For development diagnostics, opt in with `mcp.devDebug.enabled=true`, set
`global.environment` to `dev` or `test`, and list the dedicated Job namespaces in
`mcp.devDebug.namespaces`. List eligible OBS logins in `mcp.devDebug.grants`:
each caller also needs the native Admin role. Set
`mcp.devDebug.database.username` if the dedicated PostgreSQL role is not named
`obsr_dev_diagnostics`. Grant that role read access only to the diagnostic
views, not the application tables, and supply its own password in
`mcp.devDebug.database.existingSecret` (key `password` by default). Do not
reuse the main API database role or credentials. After rotating the
diagnostics password, restart the API Pods so their pools load the new
password.
The chart grants the API ServiceAccount read-only access to Pods, Pod logs,
and Events in those namespaces, not in the release namespace or `kube-system`.
Diagnostics include only source-service Jobs labeled for this release and,
when `podWorker.enabled=true`, build Jobs labeled for that worker's owner.
With `networkPolicy.egress.enabled=true`, add the Kubernetes API endpoint
and TCP port to `networkPolicy.allow.api.egress`. Use a specific peer such as
an endpoint `/32` or `/128`, using the address and port your CNI sees after
Service DNAT if it enforces policy there. Keep the API's existing PostgreSQL
egress; the diagnostics role uses the same database endpoint. The MCP
workload does not need Kubernetes API egress, credentials, or RBAC.

Start with `mcp.endpoints=readonly` (the default), which serves `/readonly` and
`/.well-known/oauth-protected-resource/readonly`. Set `mcp.endpoints=both`
to add `/` and `/.well-known/oauth-protected-resource`. To withdraw write
access, upgrade to `readonly`, wait for the rollout and edge reconciliation,
and confirm both read-write paths return 404 while read-only still works.

For both MCP endpoints, `/` and `/readonly`, an unavailable API endpoint,
connection refusal or timeout, TLS failure, or unavailable required
authentication dependency returns HTTP 503. If a connected API request is
not answered within the request budget, it returns HTTP 504.

During an identity provider outage, a valid, already-issued JWT can continue
to authenticate using cached signing keys; identity and permissions are
recomputed. If signing keys must be fetched, such as with a cold cache, an
unknown `kid`, or an expired signing-key cache, authentication fails closed
with HTTP 503. Invalid tokens remain rejected.

To roll back entirely, set `mcp.enabled=false`; the chart removes the MCP
route, workload and private API listener. The public API and Web UI keep their
existing endpoints.

## Worker gateway

Enable `dispatcher` to run `obsr-backend` as the worker gateway. Configure
the shared PostgreSQL and Valkey connections and run migrations before
starting the dispatcher. Set `dispatcher.config.oidc.issuer` to the provider
URL; use `global.trustedCA` for a private issuer CA. The worker token must
carry the `obsr-dispatcher` audience and the `obsr-worker` role in `roles`
unless you override those settings. Give each worker pool its own OIDC client:
workers sharing an OIDC subject can claim each other's worker IDs.

```yaml
dispatcher:
  enabled: true
  config:
    oidc:
      issuer: https://id.example.net/realms/obsr
  capability:
    signingKid: dispatcher-main
    existingSecret: dispatcher-private-key
    verificationKeys:
      - kid: dispatcher-main
        existingSecret: dispatcher-public-keys
        publicKeyKey: dispatcher-main.pem
```

Create the referenced Secrets in the release namespace. The signing Secret
holds an unencrypted Ed25519 PKCS#8 PEM under `private.pem` (override with
`privateKeyKey`). Keep it separate from the public key Secrets. Each
`verificationKeys` entry selects an Ed25519 public key in SPKI PEM format;
the list must include `signingKid`. Configure the same public keys in
`srcstore.capabilityKeys` and `repostore.capabilityKeys`. To rotate, roll out
the new public key to every verifier before switching `signingKid` and
the private key. Keep the old public key until tokens signed by it expire.
When updating Secret contents in place, roll the affected Pods to load the
new keys.

The default `worker.<global.domain>` route terminates TLS at the Gateway
or Ingress and forwards h2c to port 9090. Enable HTTP/2 end to end and set
controller timeouts to allow long-lived bidirectional gRPC streams. For
direct TLS, remove `routing.routes.worker` (set it to `null`) and set
`dispatcher.tls.existingSecret` to a Secret containing `tls.crt` and `tls.key`.
Set `dispatcher.tls.clientCaKey` to a CA bundle key in that Secret to require
worker client certificates. Front this Service with TLS passthrough, not
the chart's h2c route, and allow only the intended clients in NetworkPolicy.

Roll out the signer and dispatcher before enabling workers that request project
certificates. `obsr.worker.v1.ProjectCertificate/Get` uses the same endpoint
and requires the worker token and current job capability. If a custom gateway
filters gRPC methods, allow this method on the worker route as well. A build
requesting a certificate fails if its effective signing key has no usable
certificate; it does not fall back to a different key. Builds that do not
request a certificate make no additional call.

The dispatcher starts with two replicas, allows one voluntary disruption,
and rolls with one extra Pod and no planned unavailability. Budget
`dispatcher.config.database.max_connections` plus two PostgreSQL connections
per Pod for notifications and reaper election, including the surge Pod.
If you restrict egress, allow DNS, PostgreSQL, Valkey, the OIDC issuer and
repostore. The dispatcher uses a projected `storageAuth.audience` token to
commit results to repostore.

## Build workers

Use `worker` for native RPM/KVM builds, including both PESIGN rounds.
The opt-in `podWorker` component supports RPM, Debian, Arch, and Alpine
on certified user namespace or Kata nodes. It runs one controller with
a durable claim and creates one Job per attempt in a dedicated scratch
namespace. See the [Pod worker guide](docs/k3s-pod-worker.md) for
runtime prerequisites, explicit resource grants, and verification.

Run the worker chart in a separate namespace where the cluster administrator
allows privileged Pods. Use a dedicated, labelled build node pool, preferably
tainted away from other workloads. The chart will not render the DaemonSet
without `worker.enabled: true`, `worker.privileged: true` and a nonempty
`worker.nodeSelector`. Install only one worker DaemonSet per pool: the
worker ID is the node name, not the ephemeral Pod name.

Projects default to VM isolation (`vm`), which permits native KVM and
certified Kata, not user namespaces. An explicit `kvm` policy permits
only KVM, not Kata. Do not automatically relax isolation policies to move
builds between pools. When no suitable worker matches the effective
policy, the build stays `scheduled` and its `details` explains why.

The dispatcher does not select pools by package format. Separate RPM/KVM
and Pod workers into distinct pools. Group repositories by intended pool
and set the project or package resource policy's `worker_pool` and any
required capability. For example, route Debian, Arch and Alpine projects
only to a Pod pool, and PESIGN work only to an RPM/KVM pool.

For Debian, convert legacy standalone `debian.control` recipes to `.dsc`
with their declared sources. `debbuild` and other legacy recipe engines
are not supported; no worker falls back to obs-build for them.

### Upgrade package workers

Upgrade the dispatcher to worker protocol revision 3 before the workers.
Drain package workers while they are still running the old version. Set
`worker.config.build.vm_type: kvm` and `worker.config.build.native_kvm: {}`
for the RPM DaemonSet. Supply frozen project boot inputs and remove
`obs_build`, `rollout`, and VM swap/filesystem settings from the old values.
Replace ordinary Podman or legacy Kubernetes workers with a separately
owned native Pod pool. Validate the
rendered worker configuration with the new worker image and the same
credential and CA mounts as the intended deployment:

```sh
obsr-worker config validate --config /etc/obsr/worker.yaml
```

Use the updated values to upgrade the release only after validation succeeds.

### Configure a worker release

Create a Secret in that namespace with a `client-secret` key containing the
worker's OIDC client credential. Keep the value out of Helm and use a
dedicated OIDC client, not the API's client. Build and load or push a
[worker image](../../container/README.md) to the configured image registry;
the worker image is not published by the chart's usual image workflow.
For a worker-only release, set `migrations.enabled: false` and
`routing.mode: none`, then add these settings:

```yaml
worker:
  enabled: true
  privileged: true
  nodeSelector:
    obsr.example.net/build-pool: "kvm"
  image:
    tag: "<your-worker-image-tag>"
  oidc:
    existingSecret: worker-oidc
  config:
    worker:
      pool: default
      slots: 2
    gateway:
      url: https://worker.example.net
    oidc:
      issuer: https://id.example.net/realms/obsr
      client_id: obsr-worker-default
    storage:
      trusted_origins: [https://storage.example.net]
    build:
      vm_type: kvm
      native_kvm: {}
```

The chart generates a standalone worker configuration. `global.config`
does not apply. For private CAs, set `global.trustedCA` to the name of an
existing ConfigMap with a `ca.crt` bundle. For mTLS, set
`worker.gatewayMtls.existingSecret` (keys `tls.crt` and `tls.key` by default)
and/or `worker.storageMtls.existingSecret` (a complete `identity.pem` by
default). Private inputs are mounted read-only with mode `0600`.

Enable virtualization and provide `/dev/kvm`, `/dev/vhost-vsock`, and
writable cgroup v2 CPU and memory delegation on the selected nodes.
When using a device plugin, request its resource under `worker.resources.limits` (for
example `devices.example.net/kvm: 1`, with the name and number matching the
plugin). Set CPU, memory and ephemeral-storage resources for the configured
slots. Root and cache are separate directories in a shared node-local
`emptyDir`, and are lost when the Pod is replaced. To retain them, set
`worker.workspace.hostPath` to an existing root-owned directory dedicated
to a single worker on each selected node. Do not share this path with
other workloads. Allow at least twice `worker.config.worker.shutdown_grace`
plus `worker.config.build.kill_grace` and time for final cleanup in
`worker.terminationGracePeriodSeconds`.

The worker needs outbound TLS to its gateway, issuer and every configured
storage origin. If egress is restricted, also permit DNS. The chart
creates no Service or route for the worker; liveness, readiness and metrics
stay on internal Pod port 9464. A Gateway or Ingress fronting storage must
allow **8 MiB PATCH request bodies** and **long-running GET requests**;
the WorkerGateway gRPC listener must allow long-lived HTTP/2 streams.

### Build capacity and cgroup delegation

Set `worker.config.capacity` to budget resources across builds. Each field
is optional:

```yaml
worker:
  config:
    capacity:
      cpu_millis: 4000
      memory: 8192  # MiB
      disk: 65536   # MiB
```

The chart turns an explicit `cpu_millis` into a container CPU limit (here
`4000m`) and an explicit `memory` into a memory limit with 1 GiB for the
worker itself (here `9216Mi`). Do not also set the corresponding
`worker.resources.limits.cpu` or `worker.resources.limits.memory`; the
chart rejects that conflict. Requests and all other limits, including
device limits, are preserved. `capacity.disk` is a build budget, not a
Kubernetes ephemeral-storage limit. Dimensions omitted from `capacity`
are inferred by the worker at startup.

`worker.config.worker.slots` is still the maximum build count. Builds with
grants may run at lower concurrency if their total resources do not fit.
Allow for `worker.config.build.vm.overhead` (512 MiB by default), guest
system and boot preparation memory, and the native disk reservations for
each KVM build. KVM builds without grants retain static sizes and slot-only
admission; native Pod builds always need an explicit grant. See [worker capacity
and upgrade guidance](../../worker/README.md#build-capacity-and-cgroup-delegation)
for the inference rules and static sizing.

A privileged Pod alone does not guarantee delegation. Do not mount the host
cgroup hierarchy or broaden permissions to supply it. The native KVM daemon
refuses to start without the delegated CPU and memory controllers.

## OBS-compatible API

Set `api.enabled: true` and `api.config.oidc.issuer` to the issuer URL
advertised by the identity provider. The API Pods must be able to reach
that URL and validate its TLS certificate. For a private IdP CA, set
`global.trustedCA`; the chart will point `oidc.ca_file` at the mounted
bundle. The default audience is `obsr-api`. To enable token introspection,
set `api.config.oidc.introspection.client_id` and
`api.introspection.existingSecret`. Set `api.introspection.key` if that
Secret uses a key other than `client-secret`.

The API starts with two replicas. Its Service and the default gateway
policy allow HTTP on port 8080. Health checks and metrics use Pod port
9464; the Service does not publish that port. Keep any listener
overrides aligned with these ports and reachable on the Pod IP. In kind,
use `deploy/kind/obsr-kind.sh deploy --set migrations.enabled=true`
with available API and admin images to initialize the database before
authenticated API requests.

Budget PostgreSQL connections for the peak number of API Pods, including
rollout overlap. Each Pod uses up to `N = database.max_connections` main
connections plus `min(N, 4)` connections for metadata writers holding or
waiting for locks. With two replicas and the default `N = 10`, the API
needs up to `2 × (10 + 4) = 28` connections. Size the server so that:

```text
Σ API Pods (N + min(N, 4)) + other components' connection limits
  + migration Job connections + superuser_reserved_connections
  ≤ PostgreSQL max_connections
```

The API advertises HTTPS URLs using the hosts of `routing.routes.api`
and `routing.routes.uiApi` (default host keys `api` and `build`).
The UI URL is omitted in single layout. Set `routing.publicPort`
for a nonstandard external HTTPS port, or override `api.config.public`
when the external URLs differ (for example, a non-root path). Configure
`api.config.api.trusted_proxies` with the actual proxy CIDRs when using
forwarded client IPs; otherwise unauthenticated traffic through the same
gateway shares that gateway's IP rate limit. Trust an entire Pod CIDR only
if the cluster enforces `networkPolicy.enabled: true` and the Gateway is
the only peer allowed to reach the API's HTTP port. Keep
`networkPolicy.allow.api.components: []`, set
`networkPolicy.allow.api.gateway: true`, and restrict
`networkPolicy.gatewayFrom` to the trusted Gateway pods. Do not grant
other peers direct access to the API port.

Identity changes may take up to `oidc.identity_cache_ttl` (60 seconds by
default) to take effect.
Positive introspection results are cached for at most
`oidc.introspection.cache_ttl` (60 seconds by default), and no longer than
the token's remaining lifetime when it has an expiry.

### Project signing keys

When `signer.enabled` is true, the API uses the signer Service in the
same release for `createkey` and `extendkey`. With no signer endpoint
configured, those commands return HTTP 503; `_pubkey` and `_keyinfo`
still read from PostgreSQL.

For a separately managed signer, set `api.config.signer.endpoint` to its
HTTP(S) URL without credentials. This overrides the same-release default
when both are configured. The chart projects a read-only token at
`/var/run/secrets/obsr/signer/token` only when the rendered API configuration
includes `signer`. Match `signer.serviceAuth.audience` to the external
signer's audience and add the API ServiceAccount to the external signer's
key administration allowlist, not its signing allowlist. If API egress is
restricted, allow traffic to the external signer in
`networkPolicy.allow.api.egress`.

### Browser login

To enable browser sessions, configure a confidential OIDC client with
Authorization Code and PKCE S256. Set `api.config.oidc.web_client.client_id`
and `api.config.oidc.web_client.scopes` (include `openid`; for example
`[openid, profile, email]`). The client must issue access tokens for the
same audience as the XML API (`obsr-api` by default). Set
`oidc.existingSecret` to the client credential Secret in the release
namespace. Its key defaults to `client-secret` and is configurable with
`oidc.clientSecretKey`.

Register `<UI origin>/ui-api/v1/auth/callback` as the sign-in redirect and
`<UI origin>/` as the post-logout redirect. The UI origin must be HTTPS
with no path prefix. Use the `build` URL in split layout or the shared
`api` URL in single layout. Include the external port if it is not 443.

Create a separate Secret in the release namespace and set
`api.session.existingSecret` to its name. The Secret entry defaults to
`keys` (`api.session.key`); its value is a text file with one
base64-encoded 32-byte key per line. The chart projects it read-only at
`/etc/obsr/secrets/api-session/keys`. With a web client configured the
chart requires the Secret reference, and the API refuses to start if it
cannot load valid keys. Do not put key material in Helm values. For a
new key ring, generate one key on a trusted workstation:

```sh
openssl rand -base64 32 |
  kubectl -n obsr create secret generic obsr-api-session --from-file=keys=/dev/stdin
```

Use the same key ring on every replica, with up to four keys. The first
key encrypts new data; all listed keys can decrypt existing data. For a
rolling rotation, first append the new key and restart all API Pods.
Then move it to the first line and restart the Pods again. Keep old keys
until the data encrypted with them has expired. If using PostgreSQL's
`idle_in_transaction_session_timeout`, set it greater than 30 seconds
to allow the IdP refresh and token verification to complete.

Starting login in a second tab replaces the pending login in the first.
If the first tab returns `invalid_state`, restart login in that tab.

After posting logout, navigate the browser to the returned `logout_url`.
Do not fetch it. When the provider needs a logout hint, the API uses a
short-lived, encrypted HttpOnly cookie to send it during navigation
without including the ID token in the JSON response.

## Browser UI

Set `webui.enabled: true` to deploy the `obsr-webui` image. The Service
and default Gateway policy allow HTTP on port 8080; `/livez`, `/readyz`,
and `/metrics` stay on Pod port 9464. The Web UI starts with two replicas.
Use `webui.image` to select the image, `webui.resources` for CPU and memory,
and `webui.nodeSelector`, `webui.tolerations`, and `webui.affinity` for
placement. No runtime config file or Secret is needed for these Pods.
Enable the API on the same origin and configure its browser client and
session key as described under [Browser login](#browser-login).

## Migration and traffic policies

When enabled, the `obsr-admin migrate --config /etc/obsr/admin.yaml` Job
runs before install and upgrade. Prepare its image and referenced Secrets
*before* Helm starts; the Job cannot use ordinary chart resources at this
point. A separate hook ConfigMap supplies its configuration. Helm replaces
that ConfigMap on the next attempt but does not remove it on uninstall.
Successful Jobs are cleaned up by Helm. Failed Jobs remain until the next
migration attempt or their configured TTL. Set `migrations.enabled: false`
only when migration is managed separately or no application services are being run.

Migrations must keep running replicas compatible with the schema during
an upgrade (expand/contract). Keep the database migration advisory lock
enabled. For runtime database settings, `global.config` overrides chart
defaults and `migrations.config` overrides both for the migration Job.

### Upgrade for worker isolation

Roll out this upgrade in stages. Keep component image tags unchanged
until their turn and wait for each rollout to finish before proceeding:

1. Run the database migrations with the new migration image.
2. Upgrade every repostore shard. An older repostore rejects result
   commits that include the new telemetry field.
3. Upgrade the scheduler for each architecture.
4. Upgrade the dispatcher. Do not rely on isolation policies until all
   old dispatcher replicas have exited; they do not enforce the policies.
5. Upgrade the drained workers as described in [Build workers](#build-workers).

Outside disposable kind, an administrator with a browser session can
`GET /ui-api/v1/projects/{project}/resource-policy` and then `PUT` the
replacement at the same URL. Keep the other stored policy fields
unchanged, set `"isolation_policy": "any"` only for projects that should
allow user-namespace builds, and send the GET response's `ETag` as
`If-Match` and the session's CSRF token as `X-CSRF-Token`. Package-level
restrictions may still require stronger isolation. Do not relax policy
for projects that require VM isolation.

Do not downgrade the dispatcher to a version that ignores isolation
policies, or downgrade repostore while a newer dispatcher can send
telemetry. Do not use an automatic rollback that would mix those versions.

### Configure Yocto batch limits

Use `scheduler.config.scheduler.yocto` to set `max_batch_rounds`,
`download_probe_concurrency`, or `fetch_attempts` when enabling Yocto
scheduling. Use `dispatcher.config.dispatcher.yocto.domain_concurrency`
to adjust the default cap of one concurrently leased job per write
domain, or set an override under `overrides` for a named domain.

### Roll out adaptive build quotas

Upgrade in this order before enabling `enforce`: database migrations,
all repostore shards, then all dispatcher replicas. Older repostore
shards reject commits that include a retry decision. Use revision 2
workers for enforcement; revision 1 still runs with static quotas.

Start a pool in `shadow` and review its sample count, memory coverage,
and replay measurements before enabling any adaptive quota. Configure
each pool under `dispatcher.config.dispatcher.sizing.pools` in Helm
values, for example:

```yaml
dispatcher:
  config:
    dispatcher:
      sizing:
        pools:
          build-kvm:
            mode: enforce
            enforce: [memory]
```

Enable memory, then disk, then `jobs` (`-j`) as separate rollout steps.
Unlisted pools remain `off`; an empty `enforce` list acts as `shadow`.
Switch a pool to `shadow` to stop applying quotas to new assignments.
Builds already running retain their assigned quota.

In `enforce`, workers with known capacity can pack multiple builds
without exceeding their available CPU, memory, or disk. Pricing uses
backlog and active quotas for workers that can build the requested
architecture, including queued builds for other architectures that
share those workers.

When a build has waited long enough and fits a worker's total capacity
but not its currently free capacity, the dispatcher can reserve
capacity for it. Other builds can run in the meantime only if their
known predicted duration would let them finish before the reserved
start. The defaults in `sizing.params` are:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `starvation_wait_seconds` | `300` | Minimum queue age for a capacity reservation and maximum age difference when passing another build of the same priority. |
| `reservation_grace_seconds` | `600` | How long a reservation remains valid after its planned start. |
| `packing_tail_ratio` | `0.5` | Minimum relative critical-path tail for a later fitting build to pass the first fitting build of the same priority. |

Track `obsr_dispatcher_reservations_total` by `pool` and `result`:
`created`, `dispatched`, `released`, or `expired`. Cleanup reports
expirations with `pool="unknown"`.

When memory or `jobs` is enforced, the dispatcher checks first-attempt
OOMs once per minute. By default it suspends enforcement after at least
5 OOMs and a rate strictly above 3% over the last 7 days. Override these
limits in `sizing.params` with `suspension_min_oom_attempts`,
`suspension_oom_percent`, and `suspension_window_seconds`. Alert on
`max by (pool) (obsr_dispatcher_sizing_pool_suspended) == 1`. The shared
suspension sends later assignments through `shadow`. To clear it after
investigating, roll out `mode: shadow`, allow a health check to reconcile
the change, and only then roll out `mode: enforce` again.

### Upgrade from `secure_sandboxes`

Before upgrading the dispatcher, remove `dispatcher.config.dispatcher.secure_sandboxes`
from Helm values (including any reused release values), `dispatcher.secure_sandboxes`
from any standalone dispatcher YAML, and `OBSR__DISPATCHER__SECURE_SANDBOXES`
from the dispatcher environment. The new dispatcher rejects the old
field as unknown and will not start, even if the list is empty.

Earlier dispatcher versions fall back to `[kvm, xen, zvm]` when the
setting is removed. The scheduler never populated the legacy job
constraints that used this list. Use project or package `isolation_policy`
to set isolation requirements.

Before rollout, validate the rendered dispatcher configuration with the
new `obsr-admin`, using the same environment overrides as the dispatcher:

```sh
obsr-admin config validate --component dispatcher --file ./dispatcher.yaml
```

Add `--skip-secret-files` only if the Secret files are not mounted where
you run the validation.

### Traffic policies

Ingress is denied by default for the release's Pods. Declare allowed
component, Gateway and metrics sources in `networkPolicy.allow` and
configure selectors for the actual gateway and monitoring Pods. Monitoring
access is limited to port 9464. Egress is unrestricted by default; enable
`networkPolicy.egress` only after specifying the dependency, DNS and
external routes needed by every affected component.
