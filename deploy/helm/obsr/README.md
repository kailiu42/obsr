# OBSR Helm chart

This chart supplies the deployment conventions for OBSR and runs source
and repository storage shards. Kubernetes 1.34 or newer and Helm 3.18
or newer are required. For a local cluster see the
[kind guide](../../kind/); for production see the [RKE2 example](docs/rke2.md).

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
  service account token). OBSR images run as UID 10001. If a role needs
  a writable `/tmp`, mount an explicit `emptyDir` there rather than
  making the root filesystem writable. A privileged build worker must
  opt out explicitly and run in a separately administered namespace.
- Keep `/livez`, `/readyz` and `/metrics` on internal port `9464`. Point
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
  Backend role templates (`srcstore`, `repostore`, `scheduler`, `dispatcher`,
  `signer`, and `publisher`) pass `imageName: backend` to `obsr.image`;
  the migration Job uses `obsr-admin`. The tag defaults to the chart's
  `appVersion`. Set `global.image.registry` and `<role>.image.tag` for your
  deployment, using `migrations.image` for the Job. Set
  `<role>.image.digest` to `sha256:<64 lowercase hex characters>` to pin
  the image; the chart renders `repository:tag@sha256:…`.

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

- Give repository storage its own `repostore.shards` and
  `repostore.serviceAuth.allowedServiceAccounts`, and set
  `repostore.config.signer_endpoint` to the signer HTTP(S) URL without
  credentials. Both stores use the shared PostgreSQL values above.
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
- Only the listed Kubernetes usernames can authenticate to internal
  storage APIs. Client pods use their own ServiceAccount and request a
  projected token for `storageAuth.audience` (`obsr-storage` by default),
  not the API-server audience. In component templates, helpers
  `obsr.storageClientTokenVolume` and `obsr.storageClientTokenMount`
  provide the entries for `volumes` and `volumeMounts`, and
  `obsr.storageClientTokenPath` gives the file to read. Pass the chart
  context as `root`. Keep automatic ServiceAccount mounts disabled.
- Storage server pods get a separate projected API-server token and the
  namespace's `kube-root-ca.crt` to call Kubernetes TokenReview. By
  default the chart grants `create` on `tokenreviews` only to enabled
  storage role ServiceAccounts. Set `rbac.create: false` if that grant
  is managed separately; the pods still require it.
- Workers need signed job capabilities. Reference existing Secrets with
  the dispatcher Ed25519 **public** PEMs in `<role>.capabilityKeys`.
  There is no capability access when no keys are listed. Do not mount the
  dispatcher's private key on storage or put PEMs or passwords in values.
- For storage, `networkPolicy.allow.<role>.components` and `gateway`
  allow data traffic only on 8080. Metrics require a separate
  `metricsFrom` peer and `<role>.metrics: true`. With default-deny egress
  enabled, explicitly allow DNS, PostgreSQL, the Kubernetes API for
  TokenReview, and any other configured upstream such as the signer.

## Routing

`routing.mode` selects `gateway` (default), `ingress`, or `none`.
Add entries to `routing.routes` and enable the owning component to render
them. A route's `host` names one of `api`, `build`, `worker`, `storage`, or
`download`. Hostnames default to `<host>.<global.domain>` and can be changed
in `routing.hosts`. Under `routing.layout: single`, the `build` route uses
the API hostname; give API and UI distinct path prefixes (or `/` for the UI
fallback). The gRPC worker hostname must remain distinct from HTTP hosts.

Storage routes select `shard` by name, or the role's default shard when
omitted. Only HTTP routes on `/<component>/<shard>/` are exposed; routes
cannot use an alternate prefix, backend port, or Ingress rewrite annotation
to publish the internal storage API. Omit `paths` and `backend` for storage
routes. The URL advertised to workers defaults to the route's hostname
with HTTPS, or `routing.hosts.storage` / `storage.<global.domain>` when no
route selects that shard. Set `shards[].externalOrigin` to an HTTP(S)
origin without a path for a nonstandard port or an externally managed
endpoint. The chart appends the worker prefix in both cases. A public URL
in the configuration does not itself create a route. Use HTTPS when
deploying workers outside a local development environment.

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
entryPoint on gRPC routes. For Traefik h2c, annotate the backend **Service**
with `traefik.ingress.kubernetes.io/service.serversscheme: h2c`; use a
non-443 port that does not start with `https`. Set the Ingress TLS Secret
and configure the controller to avoid request body limits or buffering on
streaming routes, support URLs of at least 20,000 bytes, and allow SSE and
logs to run for at least an hour. These are controller settings, not
portable Ingress fields. Test h2c and long-lived streams through the actual
controller before deploying workers.

## Migration and traffic policies

When enabled, the `obsr-admin migrate --config /etc/obsr/admin.yaml` Job
runs before install and upgrade. Prepare its image and referenced Secrets
*before* Helm starts; the Job cannot use ordinary chart resources at this
point. A separate hook ConfigMap supplies its configuration. Helm replaces
that ConfigMap on the next attempt but does not remove it on uninstall.
Successful Jobs are cleaned up by Helm. Failed Jobs remain until the next
migration attempt or their configured TTL. Set `migrations.enabled: false`
only when migration is unavailable (the P0 kind skeleton) or managed separately.

Migrations must keep running replicas compatible with the schema during
an upgrade (expand/contract). Keep the database migration advisory lock
enabled. For runtime database settings, `global.config` overrides chart
defaults and `migrations.config` overrides both for the migration Job.

Ingress is denied by default for the release's Pods. Declare allowed
component, Gateway and metrics sources in `networkPolicy.allow` and
configure selectors for the actual gateway and monitoring Pods. Monitoring
access is limited to port 9464. Egress is unrestricted by default; enable
`networkPolicy.egress` only after specifying the dependency, DNS and
external routes needed by every affected component.
