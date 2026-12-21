# Deploy OBSR Staging

Use Helm release `obsr` in the existing `obsr-staging` namespace. Kubernetes
1.33+, the Standard Gateway API CRDs (including v1 `GRPCRoute`), and the
following cluster-side settings must be in place before installation:

- `restricted` Pod Security Admission, the namespace quota, and the
  `longhorn-1r-del` StorageClass. The four RWO volumes request 130 GiB in
  total. PostgreSQL and Valkey are single replicas; back them up and allow
  for downtime during maintenance. No database operator is needed.
- TokenReview grants for the `obsr-srcstore`, `obsr-repostore`,
  `obsr-scheduler` and `obsr-signer` ServiceAccounts in `obsr-staging`.
  Keep the release name: it is part of these identities and of the
  storage caller allowlists.
- Namespace NetworkPolicies allowing the required Gateway ingress and
  application, DNS, IdP and Kubernetes API traffic. PostgreSQL and Valkey
  are authenticated but do not use TLS in this profile; restrict TCP 5432
  and 6379 to their OBSR clients. Do not expose either Service publicly.
- Gateway `infra-services/infra-obsr-staging-gateway` permitting routes
  from this namespace and serving TLS for `obsr-stag.jcsmt.com` and
  `*.obsr-stag.jcsmt.com`. Its gRPC listener must support long-lived HTTP/2
  streams to the dispatcher's h2c Service. Its storage listeners must
  support long-running GET and 8 MiB PATCH request bodies.

Use only the kubeconfig scoped to `obsr-staging`. The chart does not
create a namespace, RBAC, Gateway or NetworkPolicies.

## Operator settings

Copy this non-secret example to a local values overlay and replace every
angle-bracket placeholder. Choose a published OBSR image tag common to all
roles (for `main` builds, `sha-<full-commit-sha>`). Set the per-role image
digests too if your deployment pins the images. The chart's default version
tag may not exist in the registry.

```yaml
migrations: {image: {tag: "<published-tag>"}}
api:
  image: {tag: "<published-tag>"}
  config:
    oidc:
      issuer: https://id.example.invalid/realms/obsr-staging
webui: {image: {tag: "<published-tag>"}}
srcstore: {image: {tag: "<published-tag>"}}
repostore: {image: {tag: "<published-tag>"}}
scheduler: {image: {tag: "<published-tag>"}}
dispatcher:
  image: {tag: "<published-tag>"}
  config:
    oidc:
      issuer: https://id.example.invalid/realms/obsr-staging
signer: {image: {tag: "<published-tag>"}}
publisher: {image: {tag: "<published-tag>"}}
```

Replace **both** example issuer URLs with the Staging issuer. Register
the confidential `obsr-staging-webui` client for Authorization Code with
PKCE S256 and audience `obsr-api`. Register
`https://obsr-stag.jcsmt.com/ui-api/v1/auth/callback` for sign-in and
`https://obsr-stag.jcsmt.com/` for post-logout. Provision a separate
`obsr-staging-introspection` client with permission to introspect API
tokens. If the IdP uses different client IDs, override the corresponding
`api.config.oidc` settings in the overlay. Keep `api.trusted_proxies`
unset unless operators can verify the proxy addresses and the ingress
policy that prevents clients from reaching the API Service directly.

Before accessing the cluster, check the overlay with `helm lint --strict`
and `helm template obsr`, passing `-n obsr-staging` and both values files
as shown below. CI also checks Pod Security and the combined CPU, memory
and PVC budget, including both data services.

## 1. Provision Secrets

Create these Secrets in `obsr-staging` before installing. The values and
manifests contain only their names and keys. Use your team's Secret
management workflow (e.g. SealedSecrets) or load the files directly with
`kubectl -n obsr-staging create secret generic NAME --from-file=KEY=FILE`.
Never commit the input files or rendered Secret manifests.

| Secret | Key | Content |
| --- | --- | --- |
| `obsr-postgresql-admin` | `password` | Independent PostgreSQL `postgres` password |
| `obsr-database` | `password` | PostgreSQL `obsr` application password |
| `obsr-redis` | `password` | Valkey client and readiness probe password |
| `obsr-valkey-auth` | `users.acl` | Valkey ACL file, derived from the client password |
| `obsr-oidc` | `client-secret` | Browser OIDC client's secret from the IdP |
| `obsr-oidc-introspection` | `client-secret` | Introspection client's secret from the IdP |
| `obsr-api-session` | `keys` | Base64 of 32 random bytes per line, newest encryption key first |
| `obsr-signer-kek` | `kek` | Base64 of 32 random bytes; back it up with the database |
| `obsr-capability-private` | `private.pem` | Dispatcher Ed25519 PKCS#8 private key |
| `obsr-capability-public` | `public.pem` | Matching Ed25519 SPKI public key |

Example generation on a trusted workstation (run in Bash, without tracing).
Replace the two OIDC file paths with protected files containing the
credentials issued by the IdP, with no trailing newline. The scratch
directory holds only newly generated values and is removed on exit.

```bash
(
  set -euo pipefail
  umask 077
  files=$(mktemp -d)
  trap 'rm -rf -- "$files"' EXIT

  secret() {
    kubectl -n obsr-staging create secret generic "$1" --from-file="$2=$3"
  }
  for name in obsr-postgresql-admin obsr-database obsr-redis; do
    openssl rand -hex 32 | tr -d '\n' > "$files/$name"
  done
  hash=$(sha256sum < "$files/obsr-redis")
  printf 'user default reset on #%s ~* &* +@all -@admin -@dangerous\n' \
    "${hash%% *}" > "$files/users.acl"
  openssl rand -base64 32 > "$files/session"
  openssl rand -base64 32 > "$files/kek"
  openssl genpkey -algorithm ED25519 -out "$files/private.pem"
  openssl pkey -in "$files/private.pem" -pubout -out "$files/public.pem"

  secret obsr-postgresql-admin password "$files/obsr-postgresql-admin"
  secret obsr-database password "$files/obsr-database"
  secret obsr-redis password "$files/obsr-redis"
  secret obsr-valkey-auth users.acl "$files/users.acl"
  secret obsr-api-session keys "$files/session"
  secret obsr-signer-kek kek "$files/kek"
  secret obsr-capability-private private.pem "$files/private.pem"
  secret obsr-capability-public public.pem "$files/public.pem"
  secret obsr-oidc client-secret '<protected-browser-secret-file>'
  secret obsr-oidc-introspection client-secret '<protected-introspection-secret-file>'
)
```

For rotation, change PostgreSQL passwords on the existing server first
using an authenticated `psql` session and `\password obsr` or
`\password postgres`. Updating the bootstrap Secret does **not** change
a password on an initialized PVC. Roll the affected clients after
updating Secrets. Update the Valkey password and ACL hash together in
a maintenance window; restart Valkey to load the ACL and roll consuming
Pods. Rotate OIDC secrets with the IdP and roll the API. Follow the
chart's [session ring](../helm/obsr/README.md#browser-login) and
[capability key](../helm/obsr/README.md#worker-gateway) rotation procedures
for overlap across replicas. Do not replace an established signer KEK
in place; the stored keys need their original KEK to decrypt.

## 2. Start the data services, then OBSR

From the repository root, with the Staging kubeconfig selected:

```sh
kubectl -n obsr-staging apply -f deploy/staging/postgresql.yaml -f deploy/staging/valkey.yaml
kubectl -n obsr-staging rollout status statefulset/obsr-postgresql --timeout=5m
kubectl -n obsr-staging rollout status statefulset/obsr-valkey --timeout=5m

helm upgrade --install obsr deploy/helm/obsr -n obsr-staging \
  -f deploy/helm/obsr/values-staging.yaml -f staging-site.yaml \
  --wait --timeout 10m
```

The pre-install hook runs database migrations using the `obsr` role; the
post-install signer Job creates the Staging global key if missing. Both
hooks run again on upgrades. Do not delete the PVCs to retry a release:
restore data and the matching Secrets from backup if needed.

Check Pod readiness and Gateway `Accepted` and `ResolvedRefs` conditions
for both `HTTPRoute` and `GRPCRoute`. Check browser sign-in on the root
domain and XML API requests on `api.obsr-stag.jcsmt.com`. Downloads use
`download.obsr-stag.jcsmt.com/repositories/`. The `srcstore` and `repostore`
hosts expose only the worker storage prefixes, not the internal APIs.

## 3. Connect an external Worker

Follow the [Worker systemd guide](../worker/README.md) to configure
`obsr-worker@staging` for `https://grpc.obsr-stag.jcsmt.com:443`. Provision
its own Worker OIDC client with `obsr-dispatcher` audience and `obsr-worker`
role, distinct from prod's client. Confirm that each instance drains
independently and that an RPM and a Debian build both publish downloadable
artifacts before treating Staging as operational.
