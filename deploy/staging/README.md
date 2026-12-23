# Deploy OBSR Staging

Use Helm release `obsr` in the existing `obsr-staging` namespace. Use a
short-lived, namespace-scoped kubeconfig for bootstrap and troubleshooting;
normal releases run inside the cluster.

## Cluster prerequisites

- Kubernetes 1.33+, Standard Gateway API CRDs (including v1 `GRPCRoute`),
  `restricted` Pod Security Admission, and the `longhorn-1r-del`
  StorageClass. The bundle peaks at 5.8/11.95 CPU cores and 9.1875/22 GiB
  memory (requests/limits), with 130 GiB of PVCs. PostgreSQL, Valkey and
  Keycloak are single replicas. Back up both PostgreSQL databases and
  Valkey, and plan for maintenance downtime.
- TokenReview grants for `obsr-srcstore`, `obsr-repostore`, `obsr-scheduler`
  and `obsr-signer` in `obsr-staging`. Keep the release name; it is part of
  these identities and of the storage caller allowlists.
- The `infra-services/infra-obsr-staging-gateway` Gateway allows routes from
  this namespace and serves TLS for `obsr-stag.jcsmt.com` and
  `*.obsr-stag.jcsmt.com`. It overwrites `X-Forwarded-*` for Keycloak;
  restrict direct TCP 8080 ingress to the Gateway. Its gRPC listener
  supports long-lived HTTP/2 streams to the dispatcher's h2c Service, and
  its storage listeners support long-running GET and 8 MiB PATCH bodies.
- NetworkPolicies allow DNS and the required app traffic, including API
  and dispatcher access to the public HTTPS issuer. The data services do
  not use TLS here. Restrict TCP 5432 to OBSR and Keycloak and TCP 6379 to
  OBSR; do not expose these Services publicly.
- The Staging chart enables component status with externally managed
  NetworkPolicies. Allow API Pods to reach srcstore, repostore, scheduler,
  dispatcher and signer Pods on TCP 9490, and repostore Pods on TCP 9491
  for the publisher sidecar. These unauthenticated listeners must be
  reachable only by the API Pods in `obsr-staging`, never by the Gateway
  or other namespaces. The chart does not create the policies.
- `values-staging.yaml` sets `ssl_mode: disable` for this plaintext
  PostgreSQL only; the chart default remains `verify-full`. Its pools of 6
  need up to 178 connections during a rollout, within the
  `max_connections=200` set in `postgresql.yaml`. Recheck that limit when
  changing replicas, scheduler architectures or pool sizes.
- The `obsr-staging-deployer` ServiceAccount has namespace permissions to
  manage chart resources, read and write Helm release Secrets, and watch
  workload readiness. For Pods labeled `app.kubernetes.io/name:
  obsr-staging-deployer`, permit DNS, Kubernetes API and the approved HTTPS
  domains only: `github.com`, `api.github.com`, `ghcr.io`, and
  `pkg-containers.githubusercontent.com` (TCP 443). The seven GHCR
  packages must be public. The bundle does not create these cluster-side
  policies, permissions, or the deployer ServiceAccount.

Save this non-secret overlay as `staging-site.yaml`. Keep the external
Secret references, issuer and Staging resource budget intact; the deployer
sets the images. Only grant `obsr-admins` membership to intended OBSR
administrators. Keep `api.trusted_proxies` unset unless you have verified
proxy addresses and the policy preventing direct access to the API Service.
Do not override `database.config.database.*` here.

```yaml
api:
  config:
    oidc:
      global_roles: {admin: [obsr-admins]}
```

```sh
helm lint --strict deploy/helm/obsr -n obsr-staging \
  -f deploy/helm/obsr/values-staging.yaml -f staging-site.yaml
helm template obsr deploy/helm/obsr -n obsr-staging \
  -f deploy/helm/obsr/values-staging.yaml -f staging-site.yaml
```

## 1. Provision Secrets

Use your secret manager (for example, SealedSecrets), or create individual
Secrets from protected files with `kubectl -n obsr-staging create secret
generic NAME --from-file=KEY=FILE`. Do not put credentials in Helm values
or commit rendered Secret manifests.

| Secret | Key | Content |
| --- | --- | --- |
| `obsr-postgresql-admin` | `password` | PostgreSQL `postgres` password |
| `obsr-database` | `password` | PostgreSQL `obsr` password |
| `obsr-keycloak-database` | `password` | PostgreSQL `keycloak` password |
| `obsr-redis` | `password` | Valkey client and readiness probe password |
| `obsr-valkey-auth` | `users.acl` | Valkey ACL file, derived from the client password |
| `obsr-keycloak-admin` | `username`, `password` | Temporary Keycloak bootstrap administrator |
| `obsr-keycloak-test-users` | `admin-password`, `alice-password` | Operator-supplied passwords for the `obsr-staging` realm users |
| `obsr-oidc` | `client-secret` | Shared by Keycloak and OBSR for `obsr-staging-webui` |
| `obsr-oidc-introspection` | `client-secret` | Shared by Keycloak and OBSR for `obsr-staging-introspection` |
| `obsr-staging-worker-oidc` | `client-secret` | Shared by Keycloak and the external `obsr-worker-staging-primary` instance |
| `obsr-api-session` | `keys` | Base64 of 32 random bytes per line, newest key first |
| `obsr-signer-kek` | `kek` | Base64 of 32 random bytes; back it up with the database |
| `obsr-capability-private` | `private.pem` | Dispatcher Ed25519 PKCS#8 private key |
| `obsr-capability-public` | `public.pem` | Matching Ed25519 SPKI public key |

Create `obsr-keycloak-test-users` before applying `keycloak.yaml`, even on
an existing Staging install. Each password must be strong, unique to its
account and environment, and at least 16 characters drawn from
`A-Z a-z 0-9 . _ ~ + = @ % -`. Keycloak substitutes the values into the
realm JSON before parsing it, so do not include quotes, backslashes,
whitespace, or `${...}` expressions. Supply explicit operator-chosen
values from your secret manager; do not generate them in this script.

For manual provisioning, set `ADMIN_PASSWORD_FILE` and `ALICE_PASSWORD_FILE`
to the paths of two protected files. The example creates or updates a
manually managed Secret; do not use it on a Secret managed by a controller.
Run this before creating the other Secrets (Bash on a trusted workstation,
without tracing):

```bash
(
  set -euo pipefail
  export LC_ALL=C
  umask 077
  files=$(mktemp -d)
  trap 'rm -rf -- "$files"' EXIT
  prepare_password() {
    local password
    # Read the whole file; a successful read means a NUL was found.
    if [[ ! -f $1 || ! -r $1 ]] || IFS= read -r -d '' password < "$1"; then
      printf 'Expected a readable password file without NUL bytes for %s\n' "$2" >&2
      return 1
    fi
    password=${password%$'\n'}
    if [[ ! $password =~ ^[A-Za-z0-9._~+=@%-]{16,}$ ]]; then
      printf 'Invalid password format for %s\n' "$2" >&2
      return 1
    fi
    printf '%s' "$password" > "$files/$2"
  }
  prepare_password "${ADMIN_PASSWORD_FILE:?set the admin password file path}" admin-password
  prepare_password "${ALICE_PASSWORD_FILE:?set the alice password file path}" alice-password
  kubectl -n obsr-staging create secret generic obsr-keycloak-test-users \
    --dry-run=client -o yaml \
    --from-file="admin-password=$files/admin-password" \
    --from-file="alice-password=$files/alice-password" |
    kubectl -n obsr-staging apply --server-side --field-manager=obsr-staging-test-users -f -
)
```

Create the remaining Secrets for a fresh namespace:

```bash
(
  set -euo pipefail
  umask 077
  files=$(mktemp -d)
  trap 'rm -rf -- "$files"' EXIT
  secret() {
    kubectl -n obsr-staging create secret generic "$1" --from-file="$2=$3"
  }
  for name in obsr-postgresql-admin obsr-database obsr-keycloak-database obsr-redis \
      obsr-keycloak-admin obsr-oidc obsr-oidc-introspection obsr-staging-worker-oidc; do
    openssl rand -hex 32 | tr -d '\n' > "$files/$name"
  done
  for name in obsr-postgresql-admin obsr-database obsr-keycloak-database obsr-redis; do
    secret "$name" password "$files/$name"
  done
  for name in obsr-oidc obsr-oidc-introspection obsr-staging-worker-oidc; do
    secret "$name" client-secret "$files/$name"
  done
  printf '%s' staging-bootstrap > "$files/admin-username"
  kubectl -n obsr-staging create secret generic obsr-keycloak-admin \
    --from-file="username=$files/admin-username" \
    --from-file="password=$files/obsr-keycloak-admin"
  hash=$(sha256sum < "$files/obsr-redis")
  printf 'user default reset on #%s ~* &* +@all -@admin -@dangerous\n' \
    "${hash%% *}" > "$files/users.acl"
  openssl rand -base64 32 > "$files/session"
  openssl rand -base64 32 > "$files/kek"
  openssl genpkey -algorithm ED25519 -out "$files/private.pem"
  openssl pkey -in "$files/private.pem" -pubout -out "$files/public.pem"
  secret obsr-valkey-auth users.acl "$files/users.acl"
  secret obsr-api-session keys "$files/session"
  secret obsr-signer-kek kek "$files/kek"
  secret obsr-capability-private private.pem "$files/private.pem"
  secret obsr-capability-public public.pem "$files/public.pem"
)
```

For database rotation, change the password on the existing server with
`psql` and `\password` before updating the matching Secret and restarting
clients. Changing a Secret alone does not update an initialized PVC. For
Valkey update the ACL and password together, then restart it and its
clients in a maintenance window. Follow the chart's
[session ring](../helm/obsr/README.md#browser-login) and
[capability key](../helm/obsr/README.md#worker-gateway) rotation procedures.
Do not replace an established signer KEK in place.

## 2. Start PostgreSQL and Valkey

```sh
kubectl -n obsr-staging apply -f deploy/staging/postgresql.yaml -f deploy/staging/valkey.yaml
kubectl -n obsr-staging rollout status statefulset/obsr-postgresql --timeout=5m
kubectl -n obsr-staging rollout status statefulset/obsr-valkey --timeout=5m
```

To raise `max_connections` on an existing environment, use a maintenance
window because PostgreSQL restarts. Suspend the release CronJob and wait
for active Jobs, then apply `postgresql.yaml` and check the limit before
releasing the chart:

```sh
kubectl -n obsr-staging patch cronjob obsr-staging-deployer \
  --type merge -p '{"spec":{"suspend":true}}'
kubectl -n obsr-staging apply -f deploy/staging/postgresql.yaml
kubectl -n obsr-staging rollout status statefulset/obsr-postgresql --timeout=5m
kubectl -n obsr-staging exec obsr-postgresql-0 -- sh -c \
  'PGPASSWORD="$(cat /run/secrets/obsr-database/password)" psql -X -h 127.0.0.1 -U obsr -d obsr -Atc "SHOW max_connections"'
```

The last command must print `200`. After the chart release succeeds,
remove any `database.config.database` overrides from `obsr-staging-site`
and resume the schedule.

An initialized PostgreSQL PVC does not run the bootstrap again. If the
`keycloak` database does not exist, back up first and connect with
`kubectl -n obsr-staging exec -it obsr-postgresql-0 -- psql -X -W -U postgres -d obsr`.
Run the following outside a transaction and enter the password from
`obsr-keycloak-database` when prompted. If a previous attempt already
created the role, reuse it and synchronize its password instead.

```sql
CREATE ROLE keycloak LOGIN;
\password keycloak
CREATE DATABASE keycloak OWNER keycloak;
REVOKE CONNECT ON DATABASE keycloak FROM PUBLIC;
REVOKE CONNECT ON DATABASE obsr FROM PUBLIC;
```

## 3. Initialize Keycloak

Provision the test-user Secret first. Keycloak uses `Recreate`, so applying
the Deployment stops the old Pod before starting the new one. A missing
Secret or key prevents the new Pod from starting; even with the Secret
in place, plan for a short sign-in outage during the rollout.

```sh
kubectl -n obsr-staging apply -f deploy/staging/keycloak.yaml
kubectl -n obsr-staging rollout status deployment/keycloak-obsr-staging --timeout=12m
curl -fsS https://sso.obsr-stag.jcsmt.com/realms/obsr-staging/.well-known/openid-configuration |
  jq -e '.issuer == "https://sso.obsr-stag.jcsmt.com/realms/obsr-staging"'
```

The first start imports realm `obsr-staging` into its own PostgreSQL
database, with no additional PVC. Sign in to OBSR as `admin` or `alice`
using the corresponding Secret value; no manual user creation is needed.
`admin` belongs to `/obsr-admins` and gets OBSR administrator privileges
through `api.config.oidc.global_roles` in `staging-site.yaml`. `alice`
belongs to `/obsr-users`. These are Staging realm users, not Keycloak
administrators in `master`.

| Client | Configuration |
| --- | --- |
| `obsr-staging-webui` | Confidential Authorization Code + PKCE S256. Callback: `https://obsr-stag.jcsmt.com/ui-api/v1/auth/callback`. Post-logout: `https://obsr-stag.jcsmt.com/`. Audiences: `obsr-api`, `obsr-staging-introspection`. |
| `obsr-staging-introspection` | Confidential token introspection; no login flows. |
| `obsr-worker-staging-primary` | Client credentials with audience `obsr-dispatcher` and service account role `obsr-worker` in `roles`. |

The Gateway exposes only the Staging realm and shared login resources.
Manage Keycloak inside the Pod. Replace the example names and emails;
enter passwords at the prompts, not on the command line.

```bash
kubectl -n obsr-staging exec -it deploy/keycloak-obsr-staging -- bash
umask 077
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
kc() { /opt/keycloak/bin/kcadm.sh "$@" --config "$work/kcadm.config"; }
kc config credentials --server http://127.0.0.1:8080 --realm master \
  --user "$KC_BOOTSTRAP_ADMIN_USERNAME"
kc create users -r master -s username=staging-idp-admin -s enabled=true \
  -s firstName=Staging -s lastName=Admin -s email=idp-admin@example.invalid
kc set-password -r master --username staging-idp-admin
kc add-roles -r master --uusername staging-idp-admin --rolename admin

# Sign in as the permanent administrator before deleting the bootstrap user.
kc config credentials --server http://127.0.0.1:8080 --realm master --user staging-idp-admin
kc get users -r master -q username="$KC_BOOTSTRAP_ADMIN_USERNAME" -q exact=true --fields id,username
kc delete 'users/<bootstrap-user-id>' -r master
exit
```

Invalidate the retired bootstrap password in your secret manager; keep the
referenced Secret and both keys present for Pod restarts. Keycloak only
uses them to bootstrap a new master realm.

### Add missing test users to an existing realm

Startup import skips an existing realm. Provision the Secret, apply the
Deployment and wait for rollout as above. Open a Pod shell and define
`work` and `kc` as above, then sign in as `staging-idp-admin`. Run the
following with shell tracing disabled; the passwords go through stdin,
not command-line arguments.

```bash
kc config credentials --server http://127.0.0.1:8080 --realm master --user staging-idp-admin
printf '{
  "ifResourceExists": "SKIP",
  "users": [
    {
      "id": "5b0f2f0e-6f0b-4c0e-9d61-0a4f5b7c1e01",
      "username": "admin", "enabled": true, "emailVerified": true,
      "firstName": "Staging", "lastName": "Admin", "email": "staging-admin@example.invalid",
      "groups": ["/obsr-admins"],
      "credentials": [{"type": "password", "temporary": false, "value": "%s"}]
    },
    {
      "id": "5b0f2f0e-6f0b-4c0e-9d61-0a4f5b7c1e02",
      "username": "alice", "enabled": true, "emailVerified": true,
      "firstName": "Staging", "lastName": "User", "email": "staging-alice@example.invalid",
      "groups": ["/obsr-users"],
      "credentials": [{"type": "password", "temporary": false, "value": "%s"}]
    }
  ]
}\n' "$OBSR_STAGING_ADMIN_PASSWORD" "$OBSR_STAGING_ALICE_PASSWORD" |
  kc create partialImport -r obsr-staging -o -f -
```

`SKIP` preserves any same-name account. Before using one, confirm it is
the intended test account and verify its groups against the list above
(`kc get users/UUID/groups -r obsr-staging`). Use its existing UUID for
password rotation; do not delete and recreate it, since OBSR binds the
account to the Keycloak user ID.

### Rotate test user passwords

Update the matching keys in `obsr-keycloak-test-users` through the same
secret manager or file-based process, keeping the password format above.
Restart Keycloak and wait for rollout in a maintenance window. Updating
the Secret and restarting only refreshes the Pod environment; it does not
change an existing realm user's password.

```sh
kubectl -n obsr-staging rollout restart deployment/keycloak-obsr-staging
kubectl -n obsr-staging rollout status deployment/keycloak-obsr-staging --timeout=12m
```

Open the new Pod shell, set up `kc`, and sign in as `staging-idp-admin`
as above. Look up each user by exact name and use its returned UUID:

```bash
kc get users -r obsr-staging -q username=admin -q exact=true --fields id,username
kc get users -r obsr-staging -q username=alice -q exact=true --fields id,username
# Replace the UUID placeholders. Run the command for each rotated password.
printf '{"type":"password","temporary":false,"value":"%s"}\n' "$OBSR_STAGING_ADMIN_PASSWORD" |
  kc update 'users/<admin-uuid>/reset-password' -r obsr-staging -n -f -
printf '{"type":"password","temporary":false,"value":"%s"}\n' "$OBSR_STAGING_ALICE_PASSWORD" |
  kc update 'users/<alice-uuid>/reset-password' -r obsr-staging -n -f -
```

Verify sign-in with the new passwords at `https://obsr-stag.jcsmt.com`.

### Rotate client credentials

To rotate a client credential,
use `kc get clients -r obsr-staging -q clientId=CLIENT --fields id,clientId`
to find the UUID. In a maintenance window run `kc create
clients/UUID/client-secret -r obsr-staging > "$work/new-client-secret.json"`.
Transfer the new value through the secret manager, not terminal output or
CI logs. Update the matching Secret, restart the affected API Pods or
external Worker, and verify login, introspection or Worker registration.
Changing the realm ConfigMap or the Secret alone does not update existing
Keycloak client state.

## 4. Install OBSR with the first release Job

Wait for `.github/workflows/images.yml` to publish all seven public images
for a `main` commit containing these Staging manifests. Create the site
ConfigMap, apply the suspended CronJob and start one manual release Job:

```sh
kubectl -n obsr-staging create configmap obsr-staging-site --from-file=values.yaml=staging-site.yaml
kubectl -n obsr-staging apply -f deploy/staging/deployer-cronjob.yaml
kubectl -n obsr-staging create job obsr-staging-bootstrap --from=cronjob/obsr-staging-deployer
kubectl -n obsr-staging logs -f job/obsr-staging-bootstrap
kubectl -n obsr-staging wait --for=condition=complete job/obsr-staging-bootstrap --timeout=60m
```

The release Job checks image availability, checks out the chart from the
same commit and pins its images by tag and digest. Helm runs the database
migration and signer key hooks. Preserve the PVCs and existing Secrets
when retrying. Check workload readiness and Gateway `Accepted` and
`ResolvedRefs` for HTTP and gRPC routes. Verify browser sign-in at
`obsr-stag.jcsmt.com`, XML API at `api.obsr-stag.jcsmt.com`, and downloads
under `download.obsr-stag.jcsmt.com/repositories/`. The `srcstore` and
`repostore` routes expose only Worker storage prefixes.

Open **Components** in the Web UI or request
`https://obsr-stag.jcsmt.com/ui-api/v1/components`. Verify that srcstore,
repostore, publisher, both scheduler architectures, dispatcher and signer
each report status, version, a 12-character commit and their crates.
If an instance is unreachable, check the API Pod's DNS and TCP 9490/9491
access under the cluster NetworkPolicies.

## 5. Enable scheduled releases

```sh
kubectl -n obsr-staging patch cronjob obsr-staging-deployer \
  --type merge -p '{"spec":{"suspend":false}}'
```

The Job runs at 04:00 Beijing time (`Asia/Shanghai`). For a weekly
release, use `spec.schedule: "0 4 * * 1"` (Monday at 04:00). Reapplying
the base manifest suspends the schedule; explicitly resume it after
changes. Update site settings through `obsr-staging-site`. The chart
references existing Secrets; it does not recreate them.

The Job checks `main`'s first-parent history to verify the installed
commit, even if it is more than 20 commits behind. It then checks only
the latest 20 first-parent commits for images and picks the newest
complete set at or above the installed commit. If none is ready, the
release is unchanged. Registry errors also abort the run. If the
installed SHA cannot be verified on `main`'s first-parent history, check
for a history rewrite or a manual deployment before resuming. Do not
edit the recorded SHA to bypass the guard.

For an on-demand release, set `spec.suspend: true` and wait for active Jobs
to finish before creating a uniquely named Job with `kubectl -n
obsr-staging create job NAME --from=cronjob/obsr-staging-deployer`.
`Forbid` does not serialize manual Jobs or manual Helm operations. Do not
run them concurrently. Resume the schedule after checking the release.

If Helm reports `pending-*`, keep the schedule suspended. Check active
Jobs, `helm -n obsr-staging status obsr`, `helm -n obsr-staging history
obsr`, and migration and workload logs. When no Helm process is active,
have the release operator back up and recover the stale revision after
checking which migrations ran. Do not blindly delete Helm release
Secrets, uninstall, or roll back against an upgraded database. Fix the
cause and advance to a compatible release.

## Connect an external Worker

Follow the [Worker systemd guide](../worker/README.md) to configure
`obsr-worker@staging` for `https://grpc.obsr-stag.jcsmt.com:443` and the
Staging issuer above. Install the `obsr-staging-worker-oidc` credential
as its protected secret file. Create a separate service account client
with the same audience and role for each additional pool; do not share a
client with production. Confirm that each instance drains independently
and that an RPM and a Debian build both publish downloadable artifacts
before treating Staging as operational.
