# OBSR on kind

Use the [quickstart](../../docs/quickstart.md) to deploy the complete local
prototype, build a package with `osc`, and install the published RPM. Use the
commands below if you only need the dependencies or want to deploy individual
components.

This development cluster runs Traefik with Gateway API, single-instance
CloudNativePG, authenticated Valkey, Keycloak and the kind `standard`
local-path StorageClass. `up` by itself does not deploy OBSR services.
Keycloak's development database and the node-local volumes are disposable.
Do not use this setup in production.

## Quickstart and local images

Run the following commands from the repository root:

```sh
deploy/kind/obsr-kind.sh quickstart
# Reuse the seven obsr-*:quickstart images already built from this checkout:
deploy/kind/obsr-kind.sh quickstart --skip-build
```

`quickstart` starts the cluster, builds and loads the local images, rolls out
OBSR, MCP and the worker, and seeds the `obsr-quickstart:base` build root. It writes
`deploy/kind/.state/oscrc` with the API URL and CA path, not credentials.
It uses a privileged worker with nested Podman; see the
[quickstart prerequisites](../../docs/quickstart.md#prerequisites) before
running it.

`build-images TAG [TARGET...]` only builds local images. With no targets
specified, it builds `admin`, `backend`, `api`, `webui`, `mcp`, `publisher` and
`worker`. To build only some targets, pass their names explicitly:

```sh
deploy/kind/obsr-kind.sh build-images dev-1 api webui
```

The images are tagged `obsr-<target>:TAG` (under `localhost/` with Podman).
The script uses Git to pass the first 12 characters of the checkout's `HEAD`
to the image build. Use `load-image` to load the images into an existing
cluster for a manual deployment.

## Start and inspect

Install kind 0.33+, Helm 4.3.3+, kubectl 1.36+ (within one minor of the
Kubernetes version in `versions.env`), OpenSSL, `jq`, curl 7.77+ and a
running Docker or Podman engine. For Podman, set
`KIND_EXPERIMENTAL_PROVIDER=podman` for every command; see
[kind's rootless setup](https://kind.sigs.k8s.io/docs/user/rootless/) if
running rootless. The first `up` pulls all the cluster images.

```sh
deploy/kind/obsr-kind.sh up
deploy/kind/obsr-kind.sh status
deploy/kind/obsr-kind.sh check
```

The cluster publishes HTTPS on loopback `:8443` and worker gRPC on
loopback `:9443`. The issuer is
`https://id.obsr.localhost:8443/realms/obsr`. Browser testing may require
trusting `deploy/kind/.state/ca.crt` in a dedicated development profile.
With curl, pass its path via `--cacert`; do not disable TLS verification.
If a host resolver cannot resolve `.localhost` subdomains, run
`OBSR_DEV_DOMAIN=obsr.test deploy/kind/obsr-kind.sh up` for a new environment
and map `id`, `api`, `build`, `worker`, `storage`, `download`, and `mcp` under
`obsr.test` to `127.0.0.1` in the hosts file. The chosen domain is kept in
the local state; changing it requires `down --purge`.

Run `deploy/kind/obsr-kind.sh creds` in a private terminal to view the
generated test credentials. Use `alice` or `bob` to test user login and
`admin` for the OBSR administrator group. `obsr-osc` is a public device
client. It can request an offline refresh token with the optional
`offline_access` scope. Keycloak also requires the matching realm role,
which is granted only to `admin`, `alice` and `bob`. `obsr-webui` uses
Authorization Code with PKCE S256;
`obsr-worker-default` and `obsr-ci` use client credentials. Do not publish
the output, the kubeconfig or any `.state/` files.

Rerun `deploy/kind/obsr-kind.sh up` after a realm change to restart
Keycloak and import the new settings. Sign in again with `osc` after
Keycloak restarts: its ephemeral database loses sessions, including
those needed to refresh offline tokens. Users and service accounts keep
their `sub` across restarts. If an older cluster has bindings to random
subjects, run `down --purge` and start over. This deletes cluster data
and local keys.

The script writes its own kubeconfig and never changes the current context
in your usual kubeconfig. To access dependencies from the host:

```sh
export KUBECONFIG="$PWD/deploy/kind/.state/kubeconfig"
kubectl -n obsr-deps port-forward svc/obsr-pg-rw 5432:5432
# In another terminal with the same kubeconfig:
kubectl -n obsr-deps port-forward svc/obsr-valkey 6379:6379
```

PostgreSQL requires its generated app credentials and CA. The chart uses the
passwordless URL `postgresql://obsr@obsr-pg-rw.obsr-deps.svc.cluster.local/obsr`
and reads the password and CA from the copied `obsr-pg-app` and `obsr-pg-ca`
Secrets. For local `psql` with `verify-full`, use the same Service DNS name
in `host`, the loopback address in `hostaddr`, and `ca.crt` from Secret
`obsr-pg-ca` as `sslrootcert`. Valkey uses a plaintext `redis://` connection
in kind only. It requires the generated password for the default user;
the chart reads it from the copied `obsr-valkey` Secret's `password` key.

## Deploy and try the browser UI

`up` creates Secrets for the browser session key, the dispatcher's Ed25519
key pair, and the signer's key encryption key (KEK), reusing the keys
from local state on later runs. Rerun `up` on an older development cluster
before deploying. Do not remove `.state/signer.kek` while keeping the
database: existing signing keys need the same KEK. After `up`, load images
([build instructions](../container/README.md)). The chart runs migrations
and creates the global development signing key if it does not exist.
For example, with local images tagged `dev-1`:

```sh
deploy/kind/obsr-kind.sh load-image obsr-admin:dev-1 obsr-api:dev-1 obsr-webui:dev-1 obsr-backend:dev-1
deploy/kind/obsr-kind.sh deploy \
  --set-string global.image.registry= \
  --set-string migrations.image.tag=dev-1 \
  --set-string api.image.tag=dev-1 \
  --set-string webui.image.tag=dev-1 \
  --set-string dispatcher.image.tag=dev-1 \
  --set-string signer.image.tag=dev-1

export KUBECONFIG="$PWD/deploy/kind/.state/kubeconfig"
kubectl -n obsr rollout status deployment/obsr-api --timeout=180s
kubectl -n obsr rollout status deployment/obsr-webui --timeout=180s
kubectl -n obsr rollout status deployment/obsr-dispatcher --timeout=180s
kubectl -n obsr rollout status deployment/obsr-signer --timeout=180s
```

Open `https://build.obsr.localhost:8443/` in a browser that trusts the
development CA. Choose **Log In**, sign in as `alice` or `bob`, then choose
**Log Out** from the user menu. Replace `obsr.localhost` if you chose a
different domain.

## Try MCP and rehearse rollback

`quickstart` enables MCP on its own HTTPS host in `both` mode. For a manual
deployment, build and load the `mcp` image from the same checkout as the API
image, run `up` (including on an existing cluster), and add
`-f deploy/kind/values-mcp.yaml --set-string mcp.image.tag=dev-1` to your
usual `deploy` arguments. The base `values-dev.yaml` leaves MCP disabled.
The overlay enables the development environment but not deep diagnostics.

For `obsr.localhost`, configure your MCP client to trust `.state/ca.crt`
and use one of these Streamable HTTP endpoints. If you changed the
development domain, replace it in both the endpoint and issuer.

| Mode | Endpoint | Browser OAuth client | Client credentials |
| --- | --- | --- | --- |
| Read/write endpoint | `https://mcp.obsr.localhost:8443/` | `obsr-mcp-agent` | `obsr-mcp-ci` |
| Read-only endpoint | `https://mcp.obsr.localhost:8443/readonly` | `obsr-mcp-agent-readonly` | `obsr-mcp-ci-readonly` |

The issuer is `https://id.obsr.localhost:8443/realms/obsr`. For interactive
login use Authorization Code with PKCE S256, `scope=openid`, and callback
`http://127.0.0.1:8765/callback`. Sign in to the Web UI first so that OBSR
knows your user, then sign in as the same user with the MCP client. The
protected-resource metadata is at `/.well-known/oauth-protected-resource`
for read/write and `/.well-known/oauth-protected-resource/readonly` for
read-only. The read/write token audience is the HTTPS origin **without**
the trailing slash; the read-only audience includes `/readonly`. Do not
reuse Web UI, `osc`, or opposite-endpoint access tokens.

`creds` lists the generated client-credentials secrets as
`OBSR_MCP_CI_SECRET` and `OBSR_MCP_CI_READONLY_SECRET`. They let you obtain
tokens with the corresponding audience; granting the service accounts
access to OBSR resources is separate. To try a tool interactively, call
`obsr_instance_read` with `{"action":"about"}`.

Only MCP pods can reach the API's private TCP/8443 listener. `up`
provisions a separate workload CA and server/client certificates under
`.state/mcp-tls/`; never use the Gateway CA for this connection. It also
provisions the shared API cursor-key Secret `obsr-mcp-cursor-keys` from
`.state/mcp-cursor.keys`. All API replicas mount the same key. Keep these
files private; `down --purge` removes them, but `up`, a Helm upgrade, and
a Helm rollback preserve the cursor key.

```sh
deploy/kind/obsr-kind.sh check
deploy/kind/obsr-kind.sh mcp-rollout-check
deploy/kind/obsr-kind.sh mcp-ingress-check
```

When MCP is deployed, `check` verifies discovery, audience isolation,
authenticated calls across replicas, the private network and mTLS boundary,
and early SSE delivery through a disposable Gateway route.
`mcp-rollout-check` starts from `both`, changes to `readonly` (read/write
paths return 404), disables MCP (all routes and the API listener go away),
then restores the original Helm revision. It verifies `osc` access to
`/source` and Web UI login at each step, and attempts to restore the
original revision if interrupted or a check fails. Run it only against a
development release you can interrupt; do not deploy concurrently.

`mcp-ingress-check` starts from Gateway mode with both endpoints enabled.
Rerun `up` first on older clusters to configure the Traefik DaemonSet rollout.
The check temporarily switches Traefik to Ingress-only, provides a temporary
Keycloak Ingress on the same issuer URL, and checks the four Exact MCP paths
and edge-generated 404s for unmatched paths. It restores both Helm releases
even on failure and verifies Gateway access again. Use a disposable cluster:
traffic is briefly interrupted, and you must not deploy concurrently.
With both providers enabled, a wildcard Gateway listener can return 421
for otherwise unmatched Ingress paths ([Traefik #14386](https://github.com/traefik/traefik/issues/14386)).

## Signer access to the Kubernetes API

The signer needs the Kubernetes API for TokenReview. In kind, the API server
uses `hostNetwork` and kindnet evaluates egress after Service DNAT. The
destination is the node IP and backend port, not the Service IP, and a
Pod selector does not match this traffic.

Before installing or upgrading the chart, `obsr-kind.sh deploy` reads the
`default/kubernetes` EndpointSlices and applies `obsr-kind-signer-kube-api`.
This policy allows signer and signer-key Pods to reach only the ready API
addresses (`/32` or `/128`) on their advertised ports, in addition to the
chart's PostgreSQL, Valkey and DNS rules. If node addresses change, run `deploy`
again with the same options. `obsr-kind.sh check` detects stale rules and
tests both API access and isolation from the kubelet port.

This policy is separate from the Helm release. Installing `values-dev.yaml`
directly skips it; `helm uninstall` leaves it in place until the cluster is
deleted with `down`. Production chart defaults are unchanged. The compat-qa
end-to-end environment uses this policy directly.

## Client IPs and anonymous quotas

The kind configuration pins `podSubnet` to `10.244.0.0/16`, and the API
trusts that same CIDR in `api.config.api.trusted_proxies`. NetworkPolicy
allows only Traefik to reach the API's HTTP port. Traefik discards incoming
`X-Forwarded-For` and forwards the client IP it sees. The API uses that IP
in audit logs and to enforce per-IP anonymous quotas.

Requests to the host's published loopback port still share the kind bridge
gateway IP after NAT. This includes requests through an SSH tunnel and
host-side end-to-end tests, so they share one anonymous quota. For a
separate source IP, send requests through the Gateway from an in-cluster
Pod or from a container started with `docker run --network kind` that
connects to the kind node IP on port `8443`. Keep the API hostname in the
HTTPS URL for routing and TLS verification.

## Smoke-test the admin image

After `up`, load a locally built admin image and use its exact tag:

```sh
deploy/kind/obsr-kind.sh load-image obsr-admin:dev-1
deploy/kind/obsr-kind.sh image-smoke obsr-admin:dev-1
```

You can also use a pullable reference such as
`registry.example.com:5000/team/obsr-admin:dev-1`, optionally pinned with
`@sha256:<digest>`. Use an explicit tag other than `latest`. The smoke
command checks that `--help` succeeds and prints usage in the restricted
`obsr` namespace, then applies just the rendered migration ConfigMap and Job.
It verifies that the migration container starts. The smoke test does not
configure a database or require migrations to succeed. The command removes
its own resources without installing or modifying a Helm release.

## Smoke-test storage shards

Enable the storage overlay after `up`. It starts one srcstore and one
repostore shard on separate `standard` PVCs. Repostore uses the signer
deployed by the development profile. Load `obsr-admin:dev-1` and
`obsr-backend:dev-1` first, or use the registry and tags for images built
with signing and storage support. Replace `obsr.localhost` in the origin
if the cluster was created with a different development domain.

```sh
deploy/kind/obsr-kind.sh load-image obsr-admin:dev-1 obsr-backend:dev-1
deploy/kind/obsr-kind.sh deploy -f deploy/kind/values-storage.yaml \
  --set-string global.image.registry= \
  --set api.enabled=false --set webui.enabled=false \
  --set-string migrations.image.tag=dev-1 \
  --set-string dispatcher.image.tag=dev-1 \
  --set-string signer.image.tag=dev-1 \
  --set-string srcstore.image.tag=dev-1 \
  --set-string repostore.image.tag=dev-1 \
  --set-string 'srcstore.shards[0].externalOrigin=https://storage.obsr.localhost:8443' \
  --set-string 'repostore.shards[0].externalOrigin=https://storage.obsr.localhost:8443'

export KUBECONFIG="$PWD/deploy/kind/.state/kubeconfig"
kubectl -n obsr rollout status statefulset/obsr-srcstore-main --timeout=180s
kubectl -n obsr rollout status statefulset/obsr-repostore-main --timeout=180s
kubectl -n obsr get pvc
kubectl -n obsr create serviceaccount obsr-storage-smoke
# Keep this running in a separate terminal using the same isolated kubeconfig.
kubectl -n obsr port-forward svc/obsr-srcstore-main 18080:8080
```

Both storage PVCs should be `Bound`. Check that the service rejects an
anonymous call and accepts an audience-bound token issued for the allowlisted
ServiceAccount. Pass the credential via stdin, not as a command-line argument.
Repeat against repostore by forwarding `svc/obsr-repostore-main` instead.

```sh
set -o pipefail
test "$(curl -sS -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/v1/shard)" = 401
kubectl -n obsr create token obsr-storage-smoke --audience=obsr-storage --duration=10m |
  sed 's/.*/header = "Authorization: Bearer &"/' |
  curl --fail --silent --show-error --config - http://127.0.0.1:18080/v1/shard |
  jq -e '.name == "main" and .id > 0'
kubectl -n obsr delete serviceaccount obsr-storage-smoke
```

The storage overlay uses the dispatcher's public capability key, but does
not deploy a signer. This smoke test checks storage startup and internal
authentication, not builds or artifact signing.

## Deploy a development worker

After `up`, [build the worker image](../container/README.md) and load its
local tag. The worker runs in a separate privileged `obsr-workers`
namespace; the `obsr` namespace stays restricted. The command selects the
disposable kind node, projects its generated OIDC credential and development
CA, and defaults to nested Podman with the image's `vfs` storage driver.

```sh
deploy/kind/obsr-kind.sh load-image obsr-worker:dev-1
deploy/kind/obsr-kind.sh deploy-worker --set-string worker.image.tag=dev-1

export KUBECONFIG="$PWD/deploy/kind/.state/kubeconfig"
kubectl -n obsr-workers logs daemonset/obsr-worker
```

The worker only becomes ready once it connects to a running WorkerGateway
(`https://worker.obsr.localhost:9443` with the default domain). Start the
dispatcher with `deploy` as shown above. To run builds, also configure the
build queue, storage shards and signer. Override `worker.config.gateway.url` and
`worker.config.storage.trusted_origins` if using different endpoints.
Use the same kind provider for all commands, and do not enable privileged
workloads on a shared cluster.

Projects with no explicit isolation policy require a VM (`vm`). The kind
Podman worker cannot run those builds. After creating your test projects,
allow containers for them before submitting sources:

```sh
deploy/kind/obsr-kind.sh allow-containers home:alice
```

The command requires a migrated kind database and the development `admin`
user (sign in as `admin` if it has not been created yet). It accepts one or
more existing project names and sets only their project-level isolation to
`any`. Package restrictions still apply. If no worker matches the effective
policy, the build remains `scheduled`; read `details` in `osc results --xml`
for the reason. Outside the managed kind cluster, use the
[administrator UI API](../helm/obsr/README.md#upgrade-for-worker-isolation)
instead of editing the database.

For an existing Podman-only kind cluster, apply migrations and run the
command for each intended project before replacing the dispatcher. Follow
the [component upgrade order](../helm/obsr/README.md#upgrade-for-worker-isolation)
when keeping an existing database.

## Deploy and tear down

```sh
# Once the corresponding component templates and images exist, pass
# additional values or --set options to the Helm upgrade:
deploy/kind/obsr-kind.sh deploy
deploy/kind/obsr-kind.sh down --purge
```

Use a distinct non-`latest` tag with `IfNotPresent` and configure the chart
to reference that exact image name and tag. `down` removes the cluster and
its volumes; use `--purge` to also delete local credentials and CA. Repeated
`up` reuses both the cluster and the stored credentials. If a command
fails, run `status` and use the isolated kubeconfig to inspect the
`kube-system`, `cnpg-system`, and `obsr-deps` workloads, Gateway conditions,
and namespace events. `check` always exercises the dependencies, filesystem
operations, default-deny policy, osc device authorization and real PKCE
logins and token claims for `admin`, `alice` and `bob`. Before `deploy`,
it skips authenticated API checks. Once `obsr-api` is deployed, it also
checks that `/source` rejects anonymous requests and accepts all three
users, and that browser sessions grant Admin to `admin` but not `alice`.
It verifies that the API audit logs show the distinct IPs of two source
Pods, that forged forwarding headers do not change those IPs, and that
direct requests to the API from a non-Gateway Pod are blocked.
