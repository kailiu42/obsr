# OBSR Helm chart

This chart supplies the deployment conventions for OBSR. It does not yet
create application Deployments or StatefulSets. Kubernetes 1.34 or newer
and Helm 3.18 or newer are required. For a local cluster see the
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

## Routing

`routing.mode` selects `gateway` (default), `ingress`, or `none`.
Add entries to `routing.routes` and enable the owning component to render
them. A route's `host` names one of `api`, `build`, `worker`, `storage`, or
`download`. Hostnames default to `<host>.<global.domain>` and can be changed
in `routing.hosts`. Under `routing.layout: single`, the `build` route uses
the API hostname; give API and UI distinct path prefixes (or `/` for the UI
fallback). The gRPC worker hostname must remain distinct from HTTP hosts.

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
