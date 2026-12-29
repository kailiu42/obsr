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
  restrict Keycloak TCP 8080 ingress to the Gateway and required
  same-namespace traffic, including seed requests. Its gRPC listener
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
  PostgreSQL only; the chart default remains `verify-full`. With pools of
  6, the rollout budget is 185 connections, within the `max_connections=200`
  set in `postgresql.yaml`. Recheck that limit when changing replicas,
  scheduler architectures or pool sizes.
- The `obsr-staging-deployer` ServiceAccount has namespace permissions to
  manage chart resources, read and write Helm release Secrets, and watch
  workload readiness. For Pods labeled `app.kubernetes.io/name:
  obsr-staging-deployer`, permit DNS and direct Kubernetes API access.
  For direct external egress, permit only the approved HTTPS domains:
  `github.com`, `api.github.com`, `ghcr.io`, and
  `pkg-containers.githubusercontent.com` (TCP 443). Every OBSR image listed
  in `deploy/container/check-image-tags.sh` must be public on GHCR.
  The bundle does not create these cluster-side policies, permissions, or
  the deployer ServiceAccount.
- Before running the clean deployer, verify the cluster policy in
  `services/obsr/06-deployer-egress.yaml` for the same deployer Pod selector:
  allow `downloadcontentcdn.opensuse.org:443` for Leap source RPMs and
  `api.opensuse.org:443` for Backports and SLFO binary RPMs, in addition to the
  existing GitHub/GHCR hosts, directly or through the optional
  [download proxy](#optional-download-proxy). The seed does not follow redirects.
  The existing `allow-same-namespace` policy permits the deployer to reach
  `obsr-api.obsr-staging.svc:8080` and the internal Keycloak Service. By
  default the seed fetches tokens from
  `http://keycloak-obsr-staging.obsr-staging.svc:8080/realms/obsr-staging`
  over cluster-local HTTP, not through the Gateway. Set `OBSR_SEED_ISSUER`
  to a non-empty realm URL to override where the seed fetches tokens.
  Keycloak still issues tokens with the public HTTPS issuer
  `https://sso.obsr-stag.jcsmt.com/realms/obsr-staging`.

Save this non-secret overlay as `staging-site.yaml`. Keep the external
Secret references, issuer and Staging resource budget intact; the deployer
sets the images. Only grant `obsr-admins` membership to intended OBSR
administrators. Keep `api.trusted_proxies` unset unless you have verified
proxy addresses and the policy preventing direct access to the API Service.
Do not override `database.config.database.*` here.
Keep pesign disabled on both a fresh installation and a clean reset.
Enable it separately using the [Staging pesign procedure](#staging-pesign).

```yaml
pesign:
  allowedPackages: []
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
| `obsr-staging-seed-oidc` | `client-secret` | Shared by Keycloak and the clean Job's `obsr-staging-seed` client |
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
      obsr-keycloak-admin obsr-oidc obsr-oidc-introspection obsr-staging-worker-oidc \
      obsr-staging-seed-oidc; do
    openssl rand -hex 32 | tr -d '\n' > "$files/$name"
  done
  for name in obsr-postgresql-admin obsr-database obsr-keycloak-database obsr-redis; do
    secret "$name" password "$files/$name"
  done
  for name in obsr-oidc obsr-oidc-introspection obsr-staging-worker-oidc obsr-staging-seed-oidc; do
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

## 2. Maintain PostgreSQL and Valkey without wiping Staging

For a fresh installation, go to [section 4](#4-install-or-reset-staging);
the clean Job starts PostgreSQL, Valkey and Keycloak itself. Use the
commands below only for targeted maintenance of those services.

```sh
kubectl -n obsr-staging apply -f deploy/staging/postgresql.yaml -f deploy/staging/valkey.yaml
kubectl -n obsr-staging rollout status statefulset/obsr-postgresql --timeout=5m
kubectl -n obsr-staging rollout status statefulset/obsr-valkey --timeout=5m
```

To raise `max_connections` on an existing environment, use a maintenance
window because PostgreSQL restarts. Follow the
[deployment coordination procedure](#coordinate-deployments), then apply
`postgresql.yaml` and check the limit before releasing the chart:

```sh
kubectl -n obsr-staging apply -f deploy/staging/postgresql.yaml
kubectl -n obsr-staging rollout status statefulset/obsr-postgresql --timeout=5m
kubectl -n obsr-staging exec obsr-postgresql-0 -- sh -c \
  'PGPASSWORD="$(cat /run/secrets/obsr-database/password)" psql -X -h 127.0.0.1 -U obsr -d obsr -Atc "SHOW max_connections"'
```

The last command must print `200`. After the chart release succeeds,
remove any `database.config.database` overrides from `obsr-staging-site`
and restore the prior nightly suspension setting.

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

## 3. Manage Keycloak

The clean Job starts Keycloak and imports the Staging realm from
`keycloak.yaml`. Provision both the test-user and seed-client Secrets
first. For targeted maintenance of an existing instance, use the
commands below. Keycloak uses `Recreate`, so applying the Deployment
stops the old Pod before starting the new one. A missing Secret or key
prevents the new Pod from starting; even with the Secrets in place, plan
for a short sign-in outage.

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
| `obsr-staging-webui` | Confidential Authorization Code + PKCE S256. Callback: `https://obsr-stag.jcsmt.com/ui-api/v1/auth/callback`. Post-logout: `https://obsr-stag.jcsmt.com/`. Audiences: `obsr-api`, `obsr-staging-introspection`. Optional scope: `offline_access`. |
| `obsr-osc` | Public Device Authorization Grant only; no client secret. Audiences: `obsr-api`, `obsr-staging-introspection`. Optional scope: `offline_access`. |
| `obsr-staging-introspection` | Confidential token introspection; no login flows. |
| `obsr-worker-staging-primary` | Client credentials with audience `obsr-dispatcher` and service account role `obsr-worker` in `roles`. |
| `obsr-staging-seed` | Client credentials with audiences `obsr-api` and `obsr-staging-introspection`. Its service account belongs to `/obsr-admins` so it can import the repository and create the examples. No user login flows. |

The Gateway exposes only the Staging realm and shared login resources.
Manage Keycloak inside the Pod. After a clean deployment, provision a
permanent administrator and retire the bootstrap user again: the
previous Keycloak database and its users are gone. Replace the example
names and emails; enter passwords at the prompts, not on the command line.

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

### WebUI session lifetimes

Staging Keycloak SSO and OBSR browser sessions both have a 7-day idle
timeout and a 30-day absolute lifetime. WebUI requests `offline_access`
so it can refresh even when the Keycloak SSO session is gone. Both
`admin` and `alice` have the `offline_access` realm role and can also
request offline tokens through `obsr-osc`. This role does not change
their OBSR permissions.

Keycloak offline sessions expire after 30 days without a refresh and
have no absolute maximum. Signing out of WebUI is not a substitute for
revoking a Keycloak offline grant.

Startup import skips an existing realm. For an existing deployment,
have an authorized operator record the current realm session settings,
WebUI client scopes and test-user role mappings using the Pod-local
`kc` setup above. Update the four realm session settings in place to
match `keycloak.yaml`, add `offline_access` as an optional scope for
`obsr-staging-webui`, and add the `offline_access` realm role to `admin`
and `alice` if missing. Read back the settings, client scope and both
role mappings before deploying the updated API values. Keep the
existing database, user IDs and group memberships; do not run the clean
Job or recreate the realm. Sign in again to get the new session limits
and offline token; existing browser sessions are not upgraded.

Verify fresh sign-ins for both users and check their WebUI offline
sessions in Keycloak. Keep the database and session keys, restart the
Keycloak Pod, and wait for readiness and for the access token to expire.
Visit protected pages concurrently and verify that both sessions refresh
without another sign-in and keep their original identities and permissions.
Revoke the test grants and verify that the next refresh cannot renew
those sessions. Do not log tokens or cookies.

To roll back, deploy the prior API values, restore the recorded realm
settings and scope and role mappings, and revoke the offline grants
issued during the rollout. List offline sessions by user and client
before revoking the affected grants: target `obsr-staging-webui` and
check `obsr-osc` separately, since the realm role applies to both.
Use Keycloak's user/client consent revocation to invalidate a grant
for that pair without signing out unrelated users or clients. Existing
browser sessions keep their original absolute deadline; users should
sign out and back in with the restored settings.

### Verify CLI sign-in after a clean deployment

Nightly upgrades do not update an existing Keycloak realm. If the realm
predates the `obsr-osc` client, follow the [clean deployment procedure](#start-and-verify-the-clean-deployment)
at a revision that includes the client. This resets Staging data; get
approval, back up data, and coordinate with other deployers first. Do not
unsuspend the clean CronJob.

Use OBSR's `osc` binary and a separate `oscrc`:

```ini
[general]
apiurl = https://api.obsr-stag.jcsmt.com

[https://api.obsr-stag.jcsmt.com]
oidc_issuer = https://sso.obsr-stag.jcsmt.com/realms/obsr-staging
```

The CLI defaults to client `obsr-osc` and scopes `openid offline_access`.
The realm import grants `offline_access` to both test users; `alice`
remains a non-admin member of `/obsr-users`.
Run `osc --config ./oscrc login --force`, open the displayed verification
URL in a browser, and enter the displayed code if prompted. Sign in as
`alice` and approve the device. Wait for `osc` to report a successful login.

Use a test package writable by `alice`. Check it out with
`osc --config ./oscrc checkout PROJECT PACKAGE`.
In the package working copy, make a test change and run the following
commands with `OSCRC` set to the absolute path of your separate config.
Verify the returned source directory lists the revision reported by the commit.

```sh
osc --config "$OSCRC" commit -m 'Verify Staging device login'
osc --config "$OSCRC" api /source/PROJECT/PACKAGE
```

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
      "realmRoles": ["offline_access"],
      "groups": ["/obsr-admins"],
      "credentials": [{"type": "password", "temporary": false, "value": "%s"}]
    },
    {
      "id": "5b0f2f0e-6f0b-4c0e-9d61-0a4f5b7c1e02",
      "username": "alice", "enabled": true, "emailVerified": true,
      "firstName": "Staging", "lastName": "User", "email": "staging-alice@example.invalid",
      "realmRoles": ["offline_access"],
      "groups": ["/obsr-users"],
      "credentials": [{"type": "password", "temporary": false, "value": "%s"}]
    }
  ]
}\n' "$OBSR_STAGING_ADMIN_PASSWORD" "$OBSR_STAGING_ALICE_PASSWORD" |
  kc create partialImport -r obsr-staging -o -f -
```

`SKIP` preserves any same-name account. Before using one, confirm it is
the intended test account and verify its groups and `offline_access`
role against the list above (`kc get users/UUID/groups -r obsr-staging`
and `kc get users/UUID/role-mappings/realm -r obsr-staging`). Use its existing UUID for
password rotation; do not delete and recreate it, since OBSR binds the
account to the Keycloak user ID.

### Add the seed client to an existing realm

Startup import does not change an existing realm. Use this procedure only
for separately authorized seed recovery on an existing installation, not
for routine nightlies or a clean deployment. If the Secret has not been
provisioned, generate its value with `openssl rand -hex 32` as in section 1,
provision the Secret, and roll out `keycloak.yaml`. Sign in to `kc` in the
Keycloak Pod as above and check whether the seed client already exists:

```bash
kc get clients -r obsr-staging -q clientId=obsr-staging-seed --fields id,clientId
```

Only if it is absent, create it with tracing disabled. The secret enters
`kcadm` through stdin, not as an argument.

```bash
set +x
if [[ ${OBSR_SEED_SECRET:-} =~ ^[0-9a-f]{64}$ ]]; then
  printf '{
    "clientId": "obsr-staging-seed",
    "protocol": "openid-connect",
    "enabled": true,
    "publicClient": false,
    "secret": "%s",
    "standardFlowEnabled": false,
    "implicitFlowEnabled": false,
    "directAccessGrantsEnabled": false,
    "serviceAccountsEnabled": true,
    "defaultClientScopes": ["basic", "profile", "obsr-token"],
    "optionalClientScopes": []
  }\n' "$OBSR_SEED_SECRET" | kc create clients -r obsr-staging -i -f -
else
  printf 'Missing or invalid bootstrap seed client secret.\n' >&2
fi
```

Look up the client, service account and group IDs; the group path must
be `/obsr-admins`. Substitute the IDs in the commands below:

```bash
kc get clients -r obsr-staging -q clientId=obsr-staging-seed --fields id,clientId
kc get 'clients/<client-id>/service-account-user' -r obsr-staging --fields id,username
kc get groups -r obsr-staging -q search=obsr-admins --fields id,name,path
kc update 'users/<service-account-id>/groups/<obsr-admins-group-id>' -r obsr-staging -n
kc get 'users/<service-account-id>/groups' -r obsr-staging --fields name,path
```

The migration hook pre-creates the local `admin` account for project
ownership without granting privileges. It does not modify an existing
local account. Before upgrading an existing release that predates this
hook, check the Keycloak `admin` UUID:
`kc get users -r obsr-staging -q username=admin -q exact=true --fields id,username`.
If the UUID differs from `5b0f2f0e-6f0b-4c0e-9d61-0a4f5b7c1e01`,
sign in to OBSR as that user successfully before upgrading so the hook
preserves the existing binding.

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
CI logs. Update the matching Secret, restart affected API Pods or the
external Worker if applicable, and verify the corresponding flow.
Changing the realm ConfigMap or the Secret alone does not update existing
Keycloak client state.

For the seed client, finish any active clean Job before rotating and
coordinate with operators so no one starts a clean Job or targeted seed
recovery during the rotation. If still running the old seeded nightly,
suspend and drain it first. Verify the client credentials flow without
importing examples; do not launch a clean Job to test a rotation. The new
nightly neither uses the seed Secret nor runs the import.

## 4. Install or reset Staging

**Full wipe.** The clean Job is for a fresh install or an explicitly
approved Staging reset, never for a routine release. It uninstalls OBSR
and deletes the data PVCs `data-obsr-postgresql-0`, `data-obsr-valkey-0`,
`data-obsr-srcstore-main-0` and `data-obsr-repostore-main-0`. This erases
the OBSR and Keycloak databases, Valkey data, stored sources and published
repositories, including existing projects, artifacts and signing state.
Keeping Helm history does not preserve any of this data. The site
ConfigMap, optional `obsr-staging-proxy` ConfigMap and existing Secrets,
including the signer KEK, are retained.

Get explicit approval for the wipe and reserve a maintenance window.
Coordinate with other operators and quiesce writers, including external
Workers. For an existing installation, take and verify restorable
backups of both PostgreSQL databases, Valkey, source and repository
storage, and the required Secrets and site configuration. Finish
backup and restore preparations before creating the Job; it can start
the wipe without another prompt.

### Check existing deployer permissions

Have an authorized operator with impersonation rights check the existing
namespace permissions. `can-i` does not grant access. The checks below
are for staging only; if required access is missing, stop and consult
the namespace owner. Do not add cluster-wide or wildcard grants, widen
Secret access, or change the ServiceAccount or network policy to bypass a
denial. Existing chart lifecycle, Helm release Secret and readiness
permissions still apply. The clean preflight also reads each required
Secret referenced by the rendered chart and data-service manifests; if
an approved site overlay references additional Secrets, check `get` on
those specific names.

```sh
can_i() {
  kubectl -n obsr-staging auth can-i --as=system:serviceaccount:obsr-staging:obsr-staging-deployer "$@"
}
can_i list jobs.batch
can_i get jobs.batch
can_i get configmaps/obsr-staging-deploy-lock
# Kubernetes authorizes creation at collection scope, not by resource name.
can_i create configmaps
can_i delete configmaps/obsr-staging-deploy-lock
can_i get cronjobs.batch/obsr-staging-deployer
can_i patch cronjobs.batch/obsr-staging-deployer
can_i get secrets/obsr-staging-seed-oidc
for secret in obsr-postgresql-admin obsr-database obsr-keycloak-database obsr-redis \
  obsr-valkey-auth obsr-keycloak-admin obsr-keycloak-test-users obsr-oidc \
  obsr-oidc-introspection obsr-api-session obsr-signer-kek \
  obsr-capability-private obsr-capability-public; do
  can_i get "secrets/$secret"
done

# Apply the data-service and identity-provider manifests and wait for rollout.
for resource in configmaps services statefulsets.apps deployments.apps httproutes.gateway.networking.k8s.io; do
  for verb in get create patch; do can_i "$verb" "$resource"; done
done
# Delete and wait only for the named workloads, hooks and data claims.
for resource in deployment.apps/keycloak-obsr-staging \
  statefulset.apps/obsr-postgresql statefulset.apps/obsr-valkey \
  job.batch/obsr-migrate job.batch/obsr-signer-key \
  persistentvolumeclaim/data-obsr-postgresql-0 persistentvolumeclaim/data-obsr-valkey-0 \
  persistentvolumeclaim/data-obsr-srcstore-main-0 persistentvolumeclaim/data-obsr-repostore-main-0; do
  for verb in get delete list watch; do can_i "$verb" "$resource"; done
done
```

### Install the Job templates

Wait for `.github/workflows/images.yml` to publish every image required
by `deploy/staging/deployer-contract.json` for a `main` commit that
includes the contract and matching Staging manifests and seed. On an
existing installation, follow the [one-time bootstrap rollout](#roll-out-the-contract-aware-bootstrap)
instead of the commands below. Keep the existing `obsr-staging-site`
ConfigMap or update it through the existing site configuration workflow.

On first install, create `obsr-staging-site` and install both templates.
The base nightly manifest sets `spec.suspend: false`; to hold nightly
until after the initial clean installation, apply a local copy with
`spec.suspend: true` instead. Keep the clean CronJob suspended.

```sh
kubectl -n obsr-staging create configmap obsr-staging-site --from-file=values.yaml=staging-site.yaml
kubectl -n obsr-staging apply -f deploy/staging/deployer-cronjob.yaml \
  -f deploy/staging/clean-deploy-cronjob.yaml
```

### Roll out the contract-aware bootstrap

On an existing installation, update the shared bootstrap once, after
the image workflow has published **all** required images for a `main`
commit with the new contract. Confirm that this commit is within the
nightly candidate window and at or above the installed revision. This
rollout does not require a clean Job or changes to permissions, Secrets,
or site values.

1. Use [deployment coordination](#coordinate-deployments) to record the
   original nightly suspension setting, pause nightly, and bar manual
   Jobs and Helm work. Drain all active deployer Jobs and Pods, including
   manually created Jobs and pending or terminating Pods. Older Jobs may
   not use the shared lock or the current labels; identify them before
   proceeding. Applying the bootstrap does not stop an existing Job.
   Confirm no deploy lock remains; if necessary, follow
   [stale lock recovery](#recover-a-stale-deploy-lock) without resuming
   nightly during this rollout.
2. In a local copy of the updated `deploy/staging/deployer-cronjob.yaml`,
   set the nightly CronJob's `spec.suspend` to `true`. Check the local
   copy before applying: the unmodified manifest sets it to `false`
   and would resume scheduling during maintenance. Save the copy as
   `deployer-suspended.yaml` and apply both objects in it:

   ```sh
   kubectl -n obsr-staging apply -f deployer-suspended.yaml
   ```

   The existing clean template mounts the same `obsr-staging-deployer`
   ConfigMap and does not need to be reapplied. If migrating from before
   the templates were split and the clean CronJob does not exist,
   install `deploy/staging/clean-deploy-cronjob.yaml` with its checked-in
   `spec.suspend: true` while nightly is still held. Verify the update:

   ```sh
   kubectl -n obsr-staging diff -f deployer-suspended.yaml
   kubectl -n obsr-staging get cronjob obsr-staging-deployer obsr-staging-clean-deploy \
     -o custom-columns='NAME:.metadata.name,SUSPENDED:.spec.suspend'
   ```

   Require no diff for the bootstrap ConfigMap and nightly CronJob, and
   require both CronJobs to report `true`. Do not unsuspend clean.
3. Restore the original nightly suspension setting as described under
   [deployment coordination](#coordinate-deployments). If nightly was
   already suspended, leave it suspended and observe its next approved
   scheduled run. Keep clean suspended and do not start a clean Job
   to verify the rollout.
4. Observe an ordinary Nightly run. Check its Job status and logs for a
   successful deploy, not a skip, and compare the reported commit with
   the live release's `api.image.tag`. Compare the live role repositories
   and digests with the contract and checker report. From a checkout of
   the reported commit, run
   `bash deploy/container/check-image-tags.sh kailiu42 "sha-$commit" --report-missing`
   with `commit` set to the full SHA. Expect one digest per target and
   no `missing` entries. The planner is pinned by digest only. Confirm the
   deploy lock is gone once the Job's Pods have stopped, and that no
   clean Job or Pod is live:

   ```sh
   kubectl -n obsr-staging get job JOB_NAME
   kubectl -n obsr-staging logs job/JOB_NAME
   helm -n obsr-staging get values obsr -o json | jq '.api.image.tag'
   helm -n obsr-staging get manifest obsr
   kubectl -n obsr-staging get configmap obsr-staging-deploy-lock --ignore-not-found
   kubectl -n obsr-staging get jobs,pods -l app.kubernetes.io/name=obsr-staging-deployer
   ```

   The lock lookup should print nothing and succeed. If the run fails
   or does not deploy, check [failure and recovery](#failure-and-recovery)
   before treating the rollout as verified.

### Optional download proxy

Both deployer CronJobs use direct egress by default. To route GitHub,
GHCR and openSUSE downloads through an approved HTTP proxy, allow the
deployer Pods to reach the proxy and restrict its upstream destinations
to the approved domains listed above. Keep Kubernetes API, OBSR API and
Keycloak traffic direct.

Set `STAGING_HTTP_PROXY` and `STAGING_HTTPS_PROXY` to the operator-provided
proxy URLs and `STAGING_KUBERNETES_API_HOST` to the actual API host used
by the deployer (`KUBERNETES_SERVICE_HOST` for in-cluster config). Add
any other site-local endpoints the Jobs use, including an overridden
seed issuer if applicable.

```bash
bypass="kube-apiserver,${STAGING_KUBERNETES_API_HOST:?},obsr-api.obsr-staging.svc"
bypass+=",keycloak-obsr-staging.obsr-staging.svc,.svc,.svc.cluster.local,10.0.0.0/8,localhost,127.0.0.1"
kubectl -n obsr-staging create configmap obsr-staging-proxy \
  --from-literal="HTTP_PROXY=${STAGING_HTTP_PROXY:?}" \
  --from-literal="HTTPS_PROXY=${STAGING_HTTPS_PROXY:?}" \
  --from-literal="NO_PROXY=$bypass" \
  --dry-run=client -o yaml | kubectl -n obsr-staging apply -f -
```

Keep the explicit API host: CIDR matching differs across clients. The
Jobs derive missing lowercase keys for clients such as curl. If you
provide lowercase keys explicitly, use the same values as their
uppercase counterparts so clients agree on routing. The entire
ConfigMap is imported as environment variables: allow only trusted
operators to edit it, store only these proxy keys, and never put
credentials in it.

Updates take effect for newly started Pods only. To return to direct
egress, restore the direct egress rules first, then remove the ConfigMap
with `kubectl -n obsr-staging delete configmap obsr-staging-proxy`.

### Start and verify the clean deployment

**Never unsuspend `obsr-staging-clean-deploy`.** Its script refuses
controller-scheduled Jobs even if the template is accidentally enabled.
Record the current nightly
`spec.suspend` value before launching clean, so it can be restored if the
Job is interrupted. With the prerequisites and maintenance approval
above, launch it once by creating a manual Job:

```sh
kubectl -n obsr-staging create job clean-$(date +%s) --from=cronjob/obsr-staging-clean-deploy
```

Use the returned Job name to follow its logs (`kubectl -n obsr-staging
logs -f job/JOB_NAME`) and inspect its final status. It takes the shared
deploy lock and suspends nightly while working, then restores the prior
nightly suspension setting on normal exit. If a peer Job or lock was
already active, the new Job can exit successfully without deploying;
verify the log before treating `Complete` as a successful reset.

Before deleting data, the clean Job selects a revision with a valid
Staging deployer contract and every image it requires, then checks the
site values, manifests, required Secrets and seed files. It recreates
PostgreSQL, Valkey and Keycloak, then installs the chart from that commit
with images pinned by digest and, where required, by tag.
Helm runs the migration and signer key hooks. The site allowlist must be
`[]`; clean refuses to wipe a release using an enabled site overlay.
Only after Helm succeeds does the Job run the bundled seed script from
the same commit. The normal clean seed does not create a Leap signing
key. To initialize it before the source imports, use the explicit
annotation in [Staging pesign](#staging-pesign) **instead of** launching
the Job above. A seed failure leaves the installed release and any
partial imports in place;
see [failure and recovery](#failure-and-recovery).

Complete the Keycloak administrator setup in [section 3](#3-manage-keycloak).
Check workload readiness and Gateway `Accepted` and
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

## 5. Run nightly and on-demand releases

`obsr-staging-deployer` is enabled by default and runs at 04:00 Beijing
time (`Asia/Shanghai`). It upgrades an existing release without wiping
data or running the seed. Helm can install the chart if the release is
absent, but nightly does not provision data services or initialize the
examples. Use the approved clean procedure to bootstrap a fresh instance.
Reapplying the base nightly manifest enables the schedule, so do not
reapply it unchanged while holding a maintenance suspension. Update
site settings through `obsr-staging-site`. The chart references existing
Secrets; it does not recreate them. The nightly Job never mounts the
seed client credential or writes project signing state.

The cluster-side bootstrap controls scheduling, locking, the revision
window and installed-commit guard, and the Helm and clean safety checks.
The `deploy/staging/deployer-contract.json` in `main` versions the
required image targets, the Helm role-to-image mappings and pinning
modes, and the approved pesign allowlists and their probe projects.
Changes to those lists or mappings do not require reapplying the
bootstrap. Operators still select an approved policy in
`obsr-staging-site`; the selected revision must approve it.

Nightly verifies the installed commit (the deployment floor) against
all of `main`'s first-parent history, even if it is more than 20
commits behind. It then considers only the latest 20 first-parent
commits, newest first, and never deploys below that floor. For each
candidate the Job uses that SHA's contract and
`deploy/container/check-image-tags.sh` to check its own `sha-<commit>`
images. It renders and deploys the chart from the same SHA, not from a
different revision with a complete image set. The clean Job uses the
same candidate window and contract checks, without an installed floor
for its explicitly approved reset.

Commits without a contract are ineligible. If the search reaches an
installed commit without a contract, it stops; it does not use the old
bootstrap's image list or go below the floor. For candidates with a
contract, only confirmed missing images let the search continue to an
older candidate. An invalid contract, registry error, or invalid or
incomplete checker report stops the run. If the search finds no
eligible revision, the release is unchanged. If the installed SHA
cannot be verified on `main`'s first-parent history, check for a history
rewrite or a manual deployment before resuming. Do not edit the recorded
SHA to bypass the guard.

### Staging pesign

Staging accepts exactly three effective `pesign.allowedPackages` policies:

- Disabled: `[]`. This is required on fresh installs and clean resets.
- Leap only: the single entry `openSUSE:Leap:16.0/kernel`.
- Leap and Verify: the full seven entries shown below.

The site overlay replaces the whole list; it does not append to the
chart's list. Set the desired list explicitly in `staging-site.yaml`.
Package identities match exactly, including the project and any
`:flavor` suffix. `kernel-source` does not authorize its flavors on its
own. Do not configure globs, partial Verify lists, or direct component
configuration or environment overrides.

1. **Keep the site allowlist empty.** On a new install or reset, provision
   Staging and use the clean workflow above. If initializing the Leap key
   as part of that workflow, also establish an **exclusive key-write
   window** before creating the Job: stop automated and manual project key
   writers, including operators, API clients and other seed jobs. The
   deployer lock alone does not exclude key writes. Use the approved
   clean Job template and assert this window at Job creation time:

   ```sh
   kubectl -n obsr-staging create job "clean-$(date +%s)" \
     --from=cronjob/obsr-staging-clean-deploy --dry-run=client -o json |
     jq '.metadata.annotations["obsr.io/pesign-init"] = "exclusive-write-window"' |
     kubectl -n obsr-staging create -f -
   ```

   The install remains disabled. The annotated clean Job checks existing
   permissions before wiping and does the target-only initialization
   after creating the Leap project and before importing its source
   packages. Do not release the exclusive window until seed exits.
   For an existing installation, do not run clean. A separately
   authorized operator may use the seed-only
   `bash deploy/staging/seed/seed.sh --supplement-pesign --exclusive-write-window`
   from an approved in-cluster runner with the protected seed credential,
   the Staging Kubernetes context, and direct access to the default
   `http://obsr-api.obsr-staging.svc:8080` endpoint. Do not override the
   API or send it through a proxy: the write must reach the same Staging
   instance that the read-only Job checked. This runs the target-only
   operation without reinstalling OBSR or importing packages. Neither
   seed entry point initializes or modifies a Verify key; Verify key
   provisioning, if needed, is a separate authorized operation.
2. **Verify the keys and certificates read-only.** From an approved
   Staging context, use the updated probe script. Run the first command
   for Leap-only operation and both commands for Leap and Verify:

   ```sh
   bash deploy/staging/seed/pesign-preflight.sh
   bash deploy/staging/seed/pesign-preflight.sh --verify
   ```

   Each standalone probe uses a short-lived Job with the deployed
   dispatcher image and database configuration; it does not need seed
   credentials, the signer KEK, dispatcher private keys, or an API
   token in the Pod. Require `ready` for each enabled project and
   record its public key fingerprint and certificate SHA-256.
   `missing-own-key` means there is no active project-owned key; a
   parent, global or retired key never satisfies the gate. Do not
   create a key just because `_pubkey` is missing or resolves to a
   parent. Only explicitly authorized initialization under an
   exclusive key-write window can create a missing project key; leave
   key history untouched. `missing-certificate` requires the signer's
   certificate backfill for the existing key, not rotation. A probe
   error or ambiguous state blocks activation.
3. **Confirm external prerequisites.** Verify the cluster supplies
   TokenReview to the existing Staging service accounts listed under
   [Cluster prerequisites](#cluster-prerequisites), including
   `obsr-repostore` and `obsr-signer`. Keep `rbac.create: false`.
   The site opt-in acknowledges the existing grants; it does not
   create or expand them. An operator with impersonation rights can check:

   ```sh
   for component in srcstore repostore scheduler signer; do
     kubectl auth can-i create tokenreviews.authentication.k8s.io \
       --as="system:serviceaccount:obsr-staging:obsr-$component"
   done
   ```

   Require `yes` for each. Confirm a connected and eligible `x86_64`
   KVM Worker advertises the pesign capability from its supported RPM
   execution path. A generic runner or a manually asserted capability
   is not evidence of support.
4. **Activate through an ordinary release, not clean.** Follow
   [deployment coordination](#coordinate-deployments) to suspend and
   drain the deployer. After the one-time bootstrap rollout, do not
   reapply the nightly manifest to change policies. Use a release
   candidate from `main` whose contract approves the desired list and
   that has the matching probe script and a complete image set. Avoid
   concurrent key rotation during activation. Once the checks pass,
   update the managed site ConfigMap from
   `staging-site.yaml` with the full policy (for Leap only, include
   just the first entry):

   ```yaml
   pesign:
     externalTokenReview: true
     allowedPackages:
       - project: "openSUSE:Leap:16.0"
         package: kernel
       - project: "openSUSE:Leap:16.0:Verify"
         package: systemd
       - project: "openSUSE:Leap:16.0:Verify"
         package: kernel-source
       - project: "openSUSE:Leap:16.0:Verify"
         package: "kernel-source:kernel-default"
       - project: "openSUSE:Leap:16.0:Verify"
         package: "kernel-source:kernel-azure"
       - project: "openSUSE:Leap:16.0:Verify"
         package: "kernel-source:kernel-kvmsmall"
       - project: "openSUSE:Leap:16.0:Verify"
         package: "kernel-source:kernel-rt"
   ```

   Launch the ordinary Job using the on-demand procedure below. It
   matches the rendered policy to the selected commit's contract, then
   probes the projects specified there: Leap and, in seven-entry mode,
   Verify. The probes use the same pinned candidate dispatcher image and
   rendered configuration. An unapproved policy or any failed or
   non-ready probe stops the upgrade before Helm changes workloads.
5. **Confirm the live policy and builds.** Check the dispatcher
   ConfigMap's `obsr.io/pesign-allowed-packages` annotation and the
   dispatcher, repostore and signer configs for the exact chosen list.
   Verify a rebuilt Leap `kernel` publishes the expected PE artifacts
   signed by the Leap certificate. In seven-entry mode, rebuild Verify's
   `systemd`, `kernel-source:kernel-default`, `kernel-source:kernel-azure`,
   `kernel-source:kernel-kvmsmall` and `kernel-source:kernel-rt`.
   Confirm all five publish their expected signed PE artifacts and
   verify the signatures against the Verify certificate recorded above.
   Check that `kernel-source:kernel-obs-build`, `kmod:kmod-testsuite`
   and `leancrypto:kmp` are no longer blocked on the kernel outputs;
   do not add signing permissions for these downstream targets.
   Confirm an unlisted package still uses its normal build path and
   does not enter pesign.

The read-only probe uses existing namespace permissions to create, get,
list and watch Jobs, list Pods and read `pods/log`. The standalone probe
and annotated clean Job also read `deployment/obsr-dispatcher`; the
candidate probe creates a temporary Job-owned ConfigMap. Use
`pesign-preflight.sh --check-permissions` in the appropriate Staging
context to check the live probe permissions. Ensure the externally
managed network policy permits DNS and PostgreSQL from the probe Pod
(`app.kubernetes.io/component: pesign-preflight`), without enrolling it
in dispatcher Service endpoints. If these permissions or connectivity
are unavailable, leave the current policy unchanged and consult the
namespace owner; do not broaden RBAC or bypass a failed probe.

**Rollback:**

1. Keep the allowlist and keys unchanged while draining. Stop automated
   rebuilds and coordinate with other operators so no one re-enables
   or rebuilds the affected packages during rollback. For Verify,
   use an authorized Staging `osc` profile to edit the two source
   packages and check their build results:

   ```sh
   for package in systemd kernel-source; do
     osc -A https://obsr-stag.jcsmt.com meta pkg -e openSUSE:Leap:16.0:Verify "$package"
     osc -A https://obsr-stag.jcsmt.com api "/build/openSUSE:Leap:16.0:Verify/_result?package=$package"
   done
   ```

   If also retiring Leap pesign, do the same for `kernel` in
   `openSUSE:Leap:16.0`. Save the original package `<build>` flags and
   replace them with `<build><disable/></build>` for all repositories
   and architectures. This is the cancellation path: the scheduler
   may cancel already admitted attempts when it processes the flag.
   To let an existing build publish instead, wait for it to finish
   while the allowlist is still active, then disable the package.
   Confirm the scheduler reports `disabled` on every Staging target
   for the affected packages, including the affected kernel flavors.
   A paused deployment CronJob does not stop or drain build work.
2. With the affected packages still disabled, run the following read-only check
   from the Staging Kubernetes context. Repeat until it succeeds and
   returns **zero rows**. Use the listed exact identities for Verify;
   add `('openSUSE:Leap:16.0', 'kernel')` to `affected` if retiring Leap
   too, or use that row alone if disabling a Leap-only policy. The
   query checks all repositories and architectures, including the gap
   between first-round signing and KVM dispatch and any signing task
   that has not settled. If the command fails or work remains, keep
   the current policy; do not delete or edit database rows to clear
   the check.

   ```sh
   kubectl -n obsr-staging exec -i obsr-postgresql-0 -- sh -c \
     'PGPASSWORD="$(cat /run/secrets/obsr-database/password)" exec psql -X -v ON_ERROR_STOP=1 -h 127.0.0.1 -U obsr -d obsr' <<'SQL'
   BEGIN READ ONLY;
   WITH affected(project, package) AS (
       VALUES ('openSUSE:Leap:16.0:Verify', 'systemd'),
              ('openSUSE:Leap:16.0:Verify', 'kernel-source'),
              ('openSUSE:Leap:16.0:Verify', 'kernel-source:kernel-default'),
              ('openSUSE:Leap:16.0:Verify', 'kernel-source:kernel-azure'),
              ('openSUSE:Leap:16.0:Verify', 'kernel-source:kernel-kvmsmall'),
              ('openSUSE:Leap:16.0:Verify', 'kernel-source:kernel-rt')
   ), target_jobs AS (
       SELECT j.id, r.name AS repository, j.arch, j.state
       FROM build_jobs j
       JOIN repositories r ON r.id = j.repository_id
       JOIN projects p ON p.id = r.project_id
       JOIN affected a ON a.project = p.name AND a.package = j.package_name
       WHERE p.deleted_at IS NULL
   )
   SELECT id AS job_id, repository, arch, 'build' AS work, state
   FROM target_jobs WHERE state NOT IN ('done', 'cancelled', 'failed')
   UNION ALL
   SELECT j.id, j.repository, j.arch, 'follow-up', f.state
   FROM target_jobs j JOIN build_followups f ON f.job_id = j.id
   WHERE f.state = 'active'
   UNION ALL
   SELECT j.id, j.repository, j.arch, 'signing', s.state
   FROM target_jobs j JOIN sign_tasks s ON s.job_id = j.id
   WHERE s.state IN ('pending', 'running')
   ORDER BY job_id, work;
   COMMIT;
   SQL
   ```

3. Only after that check, restore the Leap-only list in the site
   overlay: `openSUSE:Leap:16.0/kernel` with
   `pesign.externalTokenReview: true`. Use `pesign.allowedPackages: []`
   if retiring Leap too. Run the ordinary release and wait for
   `deployment/obsr-dispatcher`, `statefulset/obsr-repostore-main` and
   `deployment/obsr-signer` to roll out. Inspect the mounted configs'
   ConfigMaps (`obsr-dispatcher-config`, `obsr-repostore-main-config`,
   `obsr-signer-config`) and the dispatcher annotation: verify only
   Leap remains authorized, or, for an empty list, that no runtime
   config contains a pesign policy and the signer no longer has a
   `pesign_service_account`. Leave the affected packages disabled
   until the operator deliberately restores their original build
   flags. Preserve keys, certificates, signing history, existing
   artifacts and external TokenReview grants. Do not run clean or roll
   back the database migration.

### Coordinate deployments

`Forbid` only serializes scheduled Jobs of the same CronJob. The two new
deployer Jobs also share a lock, but that lock is not used by manual Helm
commands or the old deployer. Before an on-demand release, a manual Helm
operation, or maintenance, agree on exclusive access with the other
operators. Record the prior nightly suspension setting, suspend nightly,
and check Jobs and Pods:

```sh
kubectl -n obsr-staging get cronjob obsr-staging-deployer -o jsonpath='{.spec.suspend}{"\n"}'
kubectl -n obsr-staging patch cronjob obsr-staging-deployer \
  --type merge -p '{"spec":{"suspend":true}}'
kubectl -n obsr-staging get jobs
kubectl -n obsr-staging get pods -l app.kubernetes.io/name=obsr-staging-deployer
```

Keep clean suspended and do not allow any other manual Jobs or Helm
operations during maintenance. Identify all release Jobs, including
manually named Jobs and Jobs whose Pods are still pending. Wait for
them to reach `Complete` or `Failed` and for their Pods to stop, including
any terminating Pods. For an on-demand **non-destructive** release,
create a uniquely named Job only after draining:

```sh
kubectl -n obsr-staging create job release-$(date +%s) --from=cronjob/obsr-staging-deployer
```

After checking the release and confirming nothing is still running,
restore nightly to its previous setting. If previously enabled:

```sh
kubectl -n obsr-staging patch cronjob obsr-staging-deployer \
  --type merge -p '{"spec":{"suspend":false}}'
```

### Failure and recovery

Check the Job logs and the release and data service status to identify
where a clean Job stopped. If it failed after deletion began, don't
assume the old data or a working release is still present. Keep deployment
activity paused while the operator assesses the outage and chooses a
backup restore or targeted repair. If Helm succeeded and the seed failed,
**do not rerun the full clean Job**. Preserve the installed release, PVCs
and partial imports; investigate and use separately authorized, targeted
seed recovery against that installation. Nightly does not retry the seed,
and only the clean Job bundles it.

If Helm reports `pending-*`, keep the schedule suspended. Check active
Jobs, `helm -n obsr-staging status obsr`, `helm -n obsr-staging history
obsr`, and migration and workload logs. When no Helm process is active,
have the release operator back up and recover the stale revision after
checking which migrations ran. Do not blindly delete Helm release
Secrets, uninstall, or roll back against an upgraded database. Fix the
cause and advance to a compatible release.

### Recover a stale deploy lock

An interrupted Job can leave `obsr-staging-deploy-lock` behind. Before
removing it, use [deployment coordination](#coordinate-deployments) to
hold nightly suspended, block manual Jobs and Helm work, and drain all
deployer Jobs and Pods. The ConfigMap's `.data.owner` is the owning Pod
UID and `.data.job` is the Job name:

```sh
kubectl -n obsr-staging get configmap obsr-staging-deploy-lock \
  -o jsonpath='{.data.owner}{"\t"}{.data.job}{"\n"}'
kubectl -n obsr-staging get pods \
  -o custom-columns='NAME:.metadata.name,UID:.metadata.uid,PHASE:.status.phase,DELETING:.metadata.deletionTimestamp'
kubectl -n obsr-staging get job JOB_NAME -o yaml
```

Look up the returned Job name and compare the exact Pod UID, not just a
Pod name. Only remove the lock if the owner Pod is absent or finished and
the Job is absent or terminal with no live Pods. A pending or terminating
Pod, an active Job or an API error is not evidence of a stale lock. If
confirmed, recheck the lock owner and have the authorized operator run
`kubectl -n obsr-staging delete configmap obsr-staging-deploy-lock`. Check
Helm and workload state before restoring the pre-maintenance nightly
suspension setting. If an interrupted clean Job left nightly suspended,
use the setting recorded before that Job, not the leftover suspension.
Never change the clean CronJob's suspension.

## Verify and maintain the Staging examples

On a fresh deployment, the seed creates four projects maintained by
`admin`, each with a `standard` repository for `x86_64`:

| Project | Repository path | Seed contents |
| --- | --- | --- |
| `SUSE:SLFO:1.2` | None | Upstream `_config` and pinned SLFO build-root RPMs. Build and publish are disabled; no signing key is seeded. |
| `openSUSE:Backports:SLE-16.0` | `SUSE:SLFO:1.2/standard` | Upstream `_config` and the pinned Backports `hello` binary, an example alongside Leap's `hello` source build. Build and publish are disabled; no signing key is seeded. |
| `openSUSE:Leap:16.0` | `openSUSE:Backports:SLE-16.0/standard`, then `SUSE:SLFO:1.2/standard` | Upstream `_config` and five source packages: `glibc`, `kernel` (`kernel-default`), `zlib`, `gawk`, and `hello`. Build and publish are enabled. Only the explicitly authorized pesign procedure initializes the project signing key. |
| `home:admin` | `openSUSE:Leap:16.0/standard` | Its own signing key; empty for personal test packages. |

The seed only fills missing data. It preserves existing metadata, config
history (including a saved deletion), signing keys, same-name RPMs (even
at different versions), and packages with source history. After a partial
import, use a separately authorized seed-only retry, without a concurrent
deploy, seed run, or project edit. A complete retry reports
`seed: no changes; all seed data already present`. The seed does not
migrate existing Leap repository paths or delete an existing synthetic
`openSUSE:Leap:16.0:Base` project. Use a separately authorized clean Job to
verify the new topology from an empty deployment; the Job is destructive.
Nightly does not retry the seed or upgrade seeded RPMs.

To refresh the three project configs and both lock files together, run
`bash deploy/staging/seed/refresh-lock.sh` from the repository root with
Perl and Docker (or set `CONTAINER_ENGINE=podman`). It preserves the
upstream [`SLFO _config`](https://api.opensuse.org/public/source/SUSE:SLFO:1.2/_config)
as `slfo.prjconf`, [`Backports _config`](https://api.opensuse.org/public/source/openSUSE:Backports:SLE-16.0/_config)
as `backports.prjconf`, and [`Leap _config`](https://api.opensuse.org/public/source/openSUSE:Leap:16.0/_config)
as `prjconf`. It composes them in repository path order for the solve.

The helper reads binary metadata from the two upstream OBS build
repositories, resolves the five recipes and the SLFO C++ toolchain,
verifies the selected RPM signatures, and repeats the solve using only
the locked RPMs. `base.lock`
records each RPM's owning project, download path and SHA-256. The source
lock still uses signed Leap OSS metadata and RPMs. Review the
configuration and both lock diffs, especially any source RPM changes,
before committing. A clean Job uses the checked-in files and pinned
checksums; it does not fetch new configuration.

The locks currently contain 212 binary RPMs (about 217 MB) and six source
RPMs (238 MB). The first run downloads about 456 MB; the binary RPMs and
the per-project upload archive temporarily occupy up to about 435 MB,
plus the Git checkout.
Downloads, extraction and uploads use the disk-backed `2Gi` `/work`
volume and stream data instead of buffering RPMs in memory. The Job keeps
its `100m` CPU and `512Mi` memory limits and one-hour deadline, including
Helm. Imports use the existing `35Gi` source and `60Gi` repository PVCs.

After a clean deployment, compare each of the two upstream projects'
`/build/<project>/standard/x86_64/_repository` with that project's rows in
`base.lock`. Compare all three `/source/<project>/_config` responses with
their snapshots. Verify the Leap repository path and check that its
`_buildconfig` includes the Backports and SLFO layers. Check `_pubkey` on
`home:admin`. If Leap key initialization was requested, check the
[Staging pesign](#staging-pesign) read-only report for Leap; `_pubkey`
alone cannot prove ownership and certificate readiness. Use `osc ls`
to confirm the five Leap source packages and the empty home project.
Use `osc results openSUSE:Leap:16.0 -r standard -a x86_64` to check that
none of the five packages reports `unresolvable`. Check the `glibc`
`_buildinfo` for SLFO's `gcc-build` and `gcc-build-PIE` wrappers and the
GCC 13 compiler. Verify all five builds on an online `x86_64` KVM Worker;
for `glibc`, check the compiler version and that `timezone/zic.c`
compiles without the GCC 15 attribute error.

## Connect an external Worker

Follow the [Worker systemd guide](../worker/README.md) to configure
`obsr-worker@staging` for `https://grpc.obsr-stag.jcsmt.com:443` and the
Staging issuer above. Install the `obsr-staging-worker-oidc` credential
as its protected secret file. Create a separate service account client
with the same audience and role for each additional pool; do not share a
client with production. Confirm that each instance drains independently
and that an RPM build publishes downloadable artifacts. Provide compatible
`kernel-obs-build` and early boot tools through each build project's frozen
`VMinstall` inputs; the worker does not use boot files from the host.

For Debian, Arch, or Alpine coverage, configure a separate certified
[native Pod pool](../helm/obsr/docs/k3s-pod-worker.md), explicitly route the
test projects to it, and verify that each publishes downloadable artifacts.
Kata satisfies `vm` isolation, but not a strict `kvm` policy. Do not
relax project isolation to move builds to that pool.
