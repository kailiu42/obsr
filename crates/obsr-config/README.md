# OBSR configuration

Copy the appropriate file from [samples/](samples/) and replace the example
hosts, identity provider settings, and secret paths for your deployment.
Use a separate YAML file for each component: `api`, `scheduler`, `dispatcher`,
`signer`, `srcstore`, `repostore`, `publisher`, or `admin`.

## Files and environment overrides

Settings are applied in order: built-in defaults, YAML, then environment.
The default path is `/etc/obsr/<component>.yaml`. A missing default file is
allowed, but an explicitly selected file must exist. Settings with no default
must come from the YAML file or environment. An empty, comment-only, or `null`
YAML file is treated as an empty mapping, just like a missing default file.
Otherwise, the YAML root must be a mapping. A file section that environment
variables extend must also be a mapping or `null`; an override does not hide
an invalid section. Use `true` or `false` for YAML booleans. Unknown fields
and duplicate YAML keys are errors.

Use `OBSR__` followed by field names separated by `__` to override settings:

```sh
export OBSR__DATABASE__MAX_CONNECTIONS=24
export OBSR__OIDC__AUDIENCES='[obsr-api]'
```

Path segments are folded to lowercase and accept only letters `a`–`z`, digits,
and `_`. Values are interpreted according to the target field: strings are
preserved verbatim, booleans and numbers are parsed strictly, and lists or
mappings can be written in YAML flow syntax. Mappings merge by key; scalars and
lists replace the previous value. Override a list as a whole, not by index.
Put case-sensitive mapping keys in YAML or inside a flow mapping value, not in
the environment variable name. Unrecognized `OBSR__` variables and
overrides that set both a path and one of its children are errors.

## Durations

Use strings such as `"30s"` and `"24h"`. Durations can combine units
(`"1h 30m"`) and use fractions (`"1.5s"`) down to exact nanoseconds.
Supported units are nanoseconds (`ns`), microseconds (`us` or `µs`),
milliseconds (`ms`), seconds (`s`), minutes (`m` or `min`), hours (`h`),
days (`d`), and weeks (`w`). Month and year units are not supported.
Use `d` or `w` for longer durations; lowercase `m` means minutes.

## Secrets

In YAML, use `*_file` fields such as `database.password_file` to point to
mounted secret files. Do not put secret values directly in YAML or connection
URLs. Secret files must contain non-empty UTF-8 text; the loader removes one
trailing newline. Store binary keys as text (for example, base64), which the
consumer decodes. Prefer read-only secret mounts and restart the process
after rotation; secrets are read at load time, not watched.

If a deployment must supply a secret through the environment, set either
`OBSR__DATABASE__PASSWORD_FILE` to override the file path or
`OBSR__DATABASE__PASSWORD` to provide the value directly. Either overrides
the YAML setting; do not set both.

The signer's key encryption key (KEK) is file-only: use
`signer.key_backend.kek_file` in YAML or `OBSR__SIGNER__KEY_BACKEND__KEK_FILE`
to override its path. Direct values are rejected, even in an environment
override. The file must grant no permissions to other users: `0400` and `0440`
are accepted, but `0444` is not. `--skip-secret-files` checks the path setting
without checking file permissions; it still rejects direct values.

## PostgreSQL

`database.url` is required and must use `postgres://` or `postgresql://`.
Do not include a password or TLS options in it. In YAML, point
`database.password_file` to the mounted password instead.

`database.ssl_mode` defaults to `verify-full` (certificate and hostname
verification). Use `database.ssl_root_cert_file` to trust a private PEM CA
bundle with `verify-full` or `verify-ca`. The latter checks the certificate
chain but not the hostname. `require` encrypts without verifying the server;
`disable` is intended for disposable local services. The pool defaults to
10 maximum connections, 0 minimum connections, and a 5-second acquire timeout.

`obsr-admin migrate --config ./admin.yaml` uses the same configuration layers.
`OBSR__DATABASE__URL` is the standard environment override for `database.url`;
`OBSR__DATABASE__URL_FILE` is not supported. Explicit password and TLS options
take precedence over driver defaults. If not supplied, the driver may still
use libpq-style inputs such as `PGPASSWORD`, `.pgpass`, and `PGSSLROOTCERT`.

### Worker administration

From an authorized admin process, use the exact worker ID registered with the
dispatcher. In an isolated kind cluster, set `cfg` to an admin YAML file whose
`database.url` targets only that cluster and whose `database.password_file`
points to its mounted credential. Check `OBSR__DATABASE__*` overrides before
running either command. Without `--config`, both use `/etc/obsr/admin.yaml`.

```sh
worker_id='builder:rack-1/host-1'
cfg=/etc/obsr/isolated-admin.yaml
obsr-admin worker disable "$worker_id" --reason 'maintenance' --config "$cfg"
obsr-admin worker enable "$worker_id" --config "$cfg"
```

Exit `0` prints one line to stdout, `Disabled worker <ID>` or
`Enabled worker <ID>`, after the database commit. Repeating the same request
is safe. A new reason replaces the previous one; omitting `--reason` clears
it. Enable clears both the disable and its reason.

An unknown ID is not registered. Unknown IDs and configuration or database
errors exit `1`; invalid arguments exit `2`. Errors go to stderr, with no
success line. These commands leave existing leases alone: success does not
mean the worker has finished draining or is Ready to take new jobs. The
dispatcher and worker handle those transitions through their normal session
flow.

## Redis and Valkey

The `redis` section is required for `api`, `scheduler`, and `dispatcher`.
For `srcstore`, `repostore`, `publisher`, and `signer` it is optional and used
only for daemon status reporting. If omitted, the role does not appear in
workerstatus's `<partition>` output.

When configuring `redis`, set `redis.url` to a lowercase `redis://` or
`valkey://` URL for plaintext, or `rediss://` or `valkeys://` for TLS.
Include a host and, optionally, one nonnegative decimal database index
(for example, `rediss://valkey.example.test:6379/0`). Do not include user
information, a query, or a fragment.

In YAML, point `redis.password_file` to the mounted password. Set
`redis.username` only for a named ACL user; it must be nonempty and requires
a password. With a password but no username the client authenticates as the
default user. To override the password, set `OBSR__REDIS__PASSWORD_FILE` or
`OBSR__REDIS__PASSWORD`, not both.

TLS verifies the server certificate and hostname. To use a private PEM CA
bundle, set `redis.tls_ca_cert_file` with a `rediss://` or `valkeys://` URL.
Mount the bundle where the client can read it. Override the connection URL
and CA path with `OBSR__REDIS__URL` and `OBSR__REDIS__TLS_CA_CERT_FILE`.

## Scheduler

Use the [scheduler sample](samples/scheduler.yaml) to configure on-demand
buildinfo RPC. Omit `scheduler.buildinfo` if this replica should not serve
these requests.

- `scheduler.buildinfo.listen` is the required RPC bind address.
- `scheduler.buildinfo.max_concurrency` limits concurrent requests. It
  defaults to `2` and must be at least `1`.
- `scheduler.buildinfo.service_auth` is required. Its `audience` defaults
  to `obsr-buildinfo` and must not be empty, `obsr-storage`, or `obsr-signer`.
  If you customize audiences, keep the buildinfo, storage, and signer
  audiences distinct: the loader cannot compare separate files.
- `service_auth.allowed_service_accounts` must list at least one explicit
  `system:serviceaccount:<namespace>:<name>` identity, including the account
  used by the API server.
- `service_auth.token_review` uses the
  [in-cluster defaults](#service-account-authentication) for omitted fields.
  `service_auth.cache_ttl` defaults to `5m`, has a maximum of `10m`, and
  disables caching at `0s`.

## Dispatcher

Use the [dispatcher sample](samples/dispatcher.yaml) as a starting point.
`dispatcher.listen` is the required bind address for worker connections.
`keepalive_interval` defaults to `30s`, and `max_connection_age` defaults to `45m`.
`heartbeat_ttl` defaults to `45s` and must be at least `3s`. The dispatcher
uses `heartbeat_ttl / 3` as the heartbeat interval (`15s` by default).
`lease_duration` defaults to `300s` and must be at least twice
`heartbeat_ttl` and no more than `23h`, inclusive.

The dispatcher rejects the removed `dispatcher.secure_sandboxes` setting
and its `OBSR__DISPATCHER__SECURE_SANDBOXES` environment override. Remove
both before upgrading. Use project or package `isolation_policy` to set
worker isolation requirements.

`dispatcher.sizing.telemetry_retention_days` defaults to `90` and must be a
positive integer no larger than `2147483647`.
`dispatcher.sizing.params` is a mapping that defaults to `{}`. The config
loader accepts the mapping as-is; the later dispatcher sizing integration
will decode and validate individual parameters. Until then, these parameters
do not affect dispatch. Upgrade the dispatcher binary before adding `params`:
older versions reject this unknown field. To override it, set
`OBSR__DISPATCHER__SIZING__PARAMS` to a YAML flow mapping. This replaces the
entire YAML mapping instead of merging it; use `'{}'` to clear it.

`dispatcher.sizing.pools` maps exact worker pool names to their rollout
settings; an unlisted pool uses `off`. In `off`, workers use static grants
and telemetry can still be collected. In `shadow`, recommendations are
recorded without applying them. In `enforce`, only dimensions listed in
`enforce` are applied; the list defaults to empty. The supported dimensions
are `memory`, `disk`, and `jobs` (`-j`), and each may appear at most once.

`dispatcher.tls` is optional. To terminate TLS at the dispatcher, set both
`cert_file` and `key_file`. Set `client_ca_file` to require worker client
certificates (mTLS). All supplied TLS paths must be nonempty.

`dispatcher.capability` is required. Mount the private Ed25519 PKCS#8 PEM
as `signing_key_file`. Set `signing_kid` to the ID of the matching public key
in `verification_keys`. Each verification entry must have a unique `kid`
and a nonempty `public_key_file` pointing to an Ed25519 SubjectPublicKeyInfo
(SPKI) PEM. Key IDs must contain 1–64 ASCII letters, digits, underscores,
or hyphens.

To rotate a capability signing key:

1. Add the new public key under a new `kid` to all verifiers, including
   `dispatcher.capability.verification_keys` and each storage shard's
   `storage.capability_keys`.
2. After all verifiers accept the new key, switch `signing_kid` and
   `signing_key_file` to the new pair and restart the dispatcher.
3. Keep the old public key in every verifier for at least
   `lease_duration + 60s` after the last token was signed with it.

## Storage shards

[`srcstore`](samples/srcstore.yaml) and [`repostore`](samples/repostore.yaml)
share the `storage` settings. `storage.listen` is the required bind address,
and `storage.data_dir` is the required directory on the persistent volume.
`repostore` also requires the top-level `signer_endpoint` for artifact signing.

- `storage.shard` is a required, stable name. Use a YAML string containing one
  DNS label (1–63 lowercase ASCII letters, digits, or hyphens, starting and
  ending with a letter or digit). Changing the name registers a new database
  row rather than renaming the existing shard.
- `storage.internal_url` is the required base URL for in-cluster callers
  (typically a Kubernetes Service). `storage.external_url` is the required
  base URL for workers (typically a Gateway). Both must use `http://` or
  `https://`, end with `/`, and omit credentials, queries, and fragments.
- `storage.default_shard` defaults to `false`. Set it to `true` on exactly one
  shard of each kind: one `srcstore` and one `repostore`. Ensuring there is
  exactly one default per kind is the deployment's responsibility.
- `storage.max_object_bytes` is a positive size limit per object in bytes
  (default 64 GiB). `storage.reserve_free_bytes` is the amount of free space
  to keep on the storage volume in bytes (default 1 GiB).
- `storage.gc_grace` is the time unreferenced objects remain recoverable before
  garbage collection. It defaults to `24h` and must be at least `24h`.

### Repository upload evidence

The evidence archive is off by default. To enable it for isolated test builds,
add a top-level section to `repostore.yaml`:

```yaml
evidence:
  root: /mnt/qa/repostore-evidence
  max_bytes: 1073741824
```

Both fields are required. Use an absolute `root` other than `/`, with no
`.` or `..` components and an existing parent directory. Give one repostore
instance exclusive write access to this directory and do not use it for
anything else. It must neither contain nor be contained by `storage.data_dir`,
even through symlinks. Mount the archive read-only for QA. The environment
overrides are `OBSR__EVIDENCE__ROOT` and `OBSR__EVIDENCE__MAX_BYTES`.

For a retained attempt, QA can read `<root>/<job_id>/<attempt>/manifest.json`
and `<root>/<job_id>/<attempt>/files/<original name>`. The version 1 manifest
identifies the job and attempt and lists file names, byte sizes, and SHA-256
digests. `max_bytes` is a positive limit on logical bytes, including manifests
and pending captures, not a filesystem block quota. The oldest published
evidence is evicted to make room for new captures.

Only enable this for test inputs and outputs known to contain no secrets.
The archive copies verified result files, not request envelopes, leases,
tickets, keys, telemetry, or service authentication metadata. Before writing
anything, it skips the whole capture if a filename or raw file contains a
recognized credential, ticket, or private-key marker. It does not log the
matched text or redact files. This check cannot guarantee detection of secrets
in arbitrary data, such as compressed artifacts. Capture failures do not block
normal uploads or change acceptance checks; no protocol changes are needed by
clients.

### Source layer limits

In `srcstore.yaml` only, use the top-level `layers` section to set limits
for materializing a source layer:

- `layers.max_files` defaults to 100,000 files per layer.
- `layers.max_total_bytes` defaults to 2 GiB (2147483648 bytes) per layer.
- `layers.max_file_bytes` defaults to 128 MiB (134217728 bytes) per file.

All three limits must be positive integers; omitted fields keep their defaults.
To override a limit through the environment, use a variable such as
`OBSR__LAYERS__MAX_FILES=50000`.

### Worker capability keys

`storage.capability_keys` lists the public keys used to verify worker
capabilities. Each entry needs a unique `kid` of 1–64 ASCII letters, digits,
underscores, or hyphens, and a nonempty `public_key_file` path to the
dispatcher's Ed25519 SubjectPublicKeyInfo (SPKI) PEM (`BEGIN PUBLIC KEY`).
An omitted or empty list rejects all worker requests.

### Service account authentication

`storage.service_auth` is required. Its `audience` defaults to `obsr-storage`.
Set `allowed_service_accounts` to a nonempty list of explicit
`system:serviceaccount:<namespace>:<name>` identities. The namespace must be
a DNS label and the name a DNS subdomain; wildcards are not accepted.

TokenReview uses `storage.service_auth.token_review`. If the block or any of
its fields is omitted, the in-cluster defaults apply:

| Field | Default |
| --- | --- |
| `api_server` | `https://kubernetes.default.svc/` |
| `ca_file` | `/var/run/secrets/kubernetes.io/serviceaccount/ca.crt` |
| `token_file` | `/var/run/secrets/kubernetes.io/serviceaccount/token` |

The API server URL must use HTTPS, end with `/`, and omit credentials,
queries, and fragments. The CA file verifies the API server certificate, and
the token file authenticates the storage service's TokenReview calls.
`storage.service_auth.cache_ttl` defaults to `5m`; use `0s` to disable caching.
The maximum is `10m`.

To replace the service account list through the environment, quote each
identity inside a YAML flow array:

```sh
export OBSR__STORAGE__SERVICE_AUTH__ALLOWED_SERVICE_ACCOUNTS='["system:serviceaccount:obsr:obsr-api", "system:serviceaccount:obsr:obsr-publisher"]'
```

On srcstore, `storage.planner_auth` is optional and grants the listed planner
identities read access to source layers only. Set an explicit planner token
`audience` (for example, `obsr.planner.service.v1`); it must differ from
`obsr-storage`, `storage.service_auth.audience`, and the source runner audience
`obsr.source.service.v1`. Do not list planner identities in
`storage.service_auth.allowed_service_accounts`. The planner verifier uses the
same TokenReview and cache settings and defaults as `storage.service_auth`.
Omit this section to disable planner access. Repostore does not support it.

On cachestore, `storage.artifact_read_auth` optionally grants the listed
identities GET and HEAD access to installed Yocto plan and attribution
artifacts only. List the API service account here, not in `storage.service_auth`.
The audience may match `storage.service_auth.audience` (the default audience
is `obsr-storage`), but must differ from the fetch and planner audiences.
The allowlist must not overlap with `storage.service_auth`, `storage.fetch_auth`,
or `storage.planner_auth`. TokenReview and cache settings have the same defaults
as `storage.service_auth`.

## Signer

In [signer.yaml](samples/signer.yaml), set `signer.listen` to the RPC bind
address, `max_concurrency` to at least `1`, and `key_cache_ttl` to `1s` through
`1h` inclusive. All three are required. The only supported `key_backend.type`
is `envelope`: set `kek_file` to the path of the mounted key encryption key.
Do not supply the key itself. Use mode `0400`, or `0440` for a group-readable
mount such as one using `fsGroup`. The permissions are checked on the target
file, so projected Secret symlinks work. `--skip-secret-files` skips this
permission check. Plaintext project private key files are not accepted.

`signer.service_auth` is required. Its `audience` defaults to `obsr-signer`.
The signer rejects `obsr-storage` so tokens intended for storage cannot be
reused for signing. If you customize the storage audience, keep it distinct
from the signer's: the loader cannot compare separate configuration files.
Both signer roles share the same audience and `token_review` settings, with
the [in-cluster defaults](#service-account-authentication). `cache_ttl` for
TokenReview defaults to `5m`, accepts up to `10m`, and disables caching at `0s`.

Use `system:serviceaccount:<namespace>:<name>` identities. The lists must
not overlap:

- `signer.service_auth.allowed_service_accounts` requires at least one
  account and grants `PrepareSignature` and `SignDigest`.
- `signer.key_admin_service_accounts` grants `CreateKey`, `ExtendKey`, and `DeleteKey`.
  The default `[]` denies all three operations.

To replace either list:

```sh
export OBSR__SIGNER__SERVICE_AUTH__ALLOWED_SERVICE_ACCOUNTS='["system:serviceaccount:obsr:obsr-repostore"]'
export OBSR__SIGNER__KEY_ADMIN_SERVICE_ACCOUNTS='["system:serviceaccount:obsr:obsr-api"]'
```

## API server

Set `signer.endpoint` in `api.yaml` to an HTTP(S) URL without credentials,
or set `OBSR__SIGNER__ENDPOINT=http://obsr-signer.obsr.svc:9443/` in the API
process. This client setting is separate from `signer.*` in `signer.yaml`.
List the API ServiceAccount in the signer's `key_admin_service_accounts`
and mount its projected token at the fixed path `/var/run/secrets/obsr/signer/token`.
If you omit the `signer` section, `createkey` and `extendkey` return 503 on
this replica. `_pubkey` and `_keyinfo` still read from PostgreSQL.

`api.max_body_size` sets the default XML request body limit in bytes. It must
be positive and defaults to `16777216` (16 MiB).

`api.trusted_proxies` defaults to `[]`, so only the peer address is used for
rate limiting and audit logs. List only networks used by your trusted
gateways or load balancers. Use IPv4 or IPv6 CIDR notation with all host bits
zero; `/0` is not allowed. Quote IPv6 CIDRs in environment flow lists, for
example `OBSR__API__TRUSTED_PROXIES='[10.0.0.0/8, "fd00::/8"]'`.

`api.rate_limit.enabled` defaults to `true`. The per-replica authenticated
bucket is keyed by login and defaults to 50 requests per second with a burst
of 200. The anonymous bucket is keyed by client IP and defaults to 10 requests
per second with a burst of 50. To override a bucket, supply both `per_second`
and `burst` as positive integers in the effective configuration.

`api.owner_search` sets per-request work limits for `/search/owner` and
`/search/missing_owner`. Omit the section to use all defaults, or override
only the fields you need. Every limit must be a positive integer.

- `max_fact_rows` defaults to `50000` and counts search fact rows and live
  package names read.
- `max_projects` defaults to `1000` and counts expanded projects, including
  repeats and cached results.
- `max_package_lookups` defaults to `2000` and counts package existence and
  source-read checks and metadata lookups along linked development chains.

When these limits are enforced by the API, exceeding any one of them
returns HTTP 403 (`search_results_exceed_configured_limit`) rather than
partial results.

Use the top-level `buildinfo.endpoints` mapping to route on-demand `_buildinfo`
requests to schedulers by OBS architecture name. The mapping must have at
least one entry; architecture keys are case-sensitive, and each value must
be an HTTP(S) URL with a host and no credentials. To override endpoints
through the environment, use a flow mapping rather than one variable per
architecture:

```sh
export OBSR__BUILDINFO__ENDPOINTS='{x86_64: "http://obsr-scheduler-x86-64.obsr.svc:9444/"}'
```

Mount the API's service account token at the fixed path
`/var/run/secrets/obsr/buildinfo/token`. Its audience must match the
scheduler's buildinfo audience, and its service account must be on the
scheduler's allowlist. If the top-level `buildinfo` section is omitted, GET
and POST requests to `_buildinfo` return HTTP 503.

### Yocto artifacts

The optional top-level `yocto` section enables reads of installed Yocto plans
and signature diffs. `yocto.cache.endpoint` must be an HTTPS origin: use the
root path without credentials, query, or fragment. Set `yocto.cache.ca_file`
to an absolute PEM CA bundle path to use a private CA; otherwise the platform
trust roots are used. The API reads its projected service token from
`/var/run/secrets/obsr/storage/token`. Its audience must match cachestore's
`storage.artifact_read_auth.audience`, and the API's service account must be on
that allowlist.

All size limits are configured as integer byte counts.

| Field under `yocto` | Default | Purpose |
| --- | ---: | --- |
| `graph_max_depth` | `3` | Plan graph query depth; allowed range is 1–16. |
| `graph_max_nodes` | `200` | Plan graph query node limit; allowed range is 1–10,000. |
| `sigdiff_max_bytes` | `262144` (256 KiB) | Bytes retained per signature diff; cannot exceed `diff_file_max_bytes`. |
| `artifact_cache_bytes` | `67108864` (64 MiB) | In-memory budget shared equally by the plan and diff caches; `0` disables caching. |
| `plan_max_bytes` | `16777216` (16 MiB) | Maximum decompressed plan size. |
| `diff_archive_max_bytes` | `67108864` (64 MiB) | Maximum decompressed diff archive size; cannot exceed 256 MiB. |
| `diff_file_max_bytes` | `1048576` (1 MiB) | Maximum file size within a diff archive. |
| `diff_max_entries` | `16384` | Maximum number of files within a diff archive. |

### MCP cursor keys

Set `mcp.cursor_keys_file` to a mounted file with one to four distinct,
independently generated 32-byte keys, encoded as standard or URL-safe base64
with or without padding. Separate the keys with whitespace. Use mode `0400`,
or `0440` for Kubernetes mounts readable by the pod's `fsGroup`.
The setting is optional and has no default key. You can override the file
path with `OBSR__MCP__CURSOR_KEYS_FILE`, but cannot supply the keys inline
in YAML or through the environment. Do not reuse Web UI session or operation
token keys.

All API replicas must share the same ring for MCP cursors and download
handles. The first key issues new cursors and handles; the remaining keys
only open existing ones. For a rolling rotation, first add the new key after
the old one on all replicas. Then move the new key to the front and keep the
old key until every cursor or handle issued with it has expired.

### Operation token keys

Omit the top-level `trigger_tokens` section to leave operation token issuance
and triggering disabled. To configure the key ring, set `active_kid` and list
one to four `keys`, each with a `kid` and a `key_file`. The active ID must
identify one entry. Key IDs are case-sensitive, unique, and must contain
1–64 ASCII letters, digits, underscores, or hyphens. List order does not
choose the active key.

Each file must contain one independently generated 32-byte key encoded as
standard or URL-safe base64, with or without padding. Mount it separately
with mode `0400` or `0440`; inline values are not accepted. Do not reuse
keys within the ring, from Web UI sessions, or from the signer. The API
does not read or fall back to the signer's KEK. `--skip-secret-files` checks
paths and key IDs but does not verify file permissions or key contents.

To rotate, add the new key under a new ID and restart all API replicas with
the expanded ring. Then switch `active_kid` and restart them so new writes use
the new key. Reseal existing token material and confirm no stored token still
references the old ID before removing its entry and file.

## Identity provider

For API and dispatcher, `oidc.ca_file` optionally adds a PEM CA to the system
trust roots for HTTPS requests to the IdP. Mount the file where the component
can read it.

For API, `oidc.identity_cache_ttl` defaults to `60s` and accepts `1s` through
`1h`. Suspension, group membership, and global role changes can take up to
that long to take effect for cached identities.

For API and dispatcher, `oidc.introspection.cache_ttl` defaults to `60s` and
must be positive and at most `1h`. A cached positive result expires no later
than the token's `exp`. Revocation can take up to the configured TTL to be
observed for cached tokens.

### Web UI sessions

`oidc.web_client.scopes` must include the case-sensitive `openid` scope.
Do not use the web client's `client_id` as a key in `oidc.client_logins`.

Set `oidc.web_client.session_keys_file` to a mounted file with
whitespace-separated base64 keys (one per line is convenient). Standard and
URL-safe base64 are accepted, with or without padding. The first key encrypts
new sessions; it and the remaining keys can decrypt existing sessions. To
rotate, put the new key first and keep previous keys while sessions still need
them. Supply at most four keys, each decoding to exactly 32 bytes. The
configuration loader reads the secret as text; validating the keys is the
API's responsibility. The setting is optional in the configuration; there is
no default session key. For an environment override, use
`OBSR__OIDC__WEB_CLIENT__SESSION_KEYS_FILE` or supply the key text directly with
`OBSR__OIDC__WEB_CLIENT__SESSION_KEYS`, not both.

Set time limits under `oidc.web_client.session`. Omitted fields use their
defaults; the ranges are inclusive.

| Field | Default | Accepted range |
| --- | --- | --- |
| `idle_timeout` | `8h` | `5m`–`7d` |
| `max_lifetime` | `24h` | `1h`–`30d` |
| `login_timeout` | `10m` | `1m`–`1h` |

`max_lifetime` must be at least `idle_timeout`.

## Yocto batch limits

When `scheduler.yocto` is configured, `max_batch_rounds` (default `3`)
limits automatic batch waves for an unchanged context. `download_probe_concurrency`
(default `16`) limits concurrent download lookups per target check. `fetch_attempts`
(default `3`) limits lease attempts for a plan's single Fetch task.

Precise scheduling is opt-in per repository through
`scheduler.yocto.precise_overrides`, keyed by exact `project/repository`.
Each entry is an object: `max_roots` defaults to `8`, `max_remaining` defaults
to that entry's `max_roots`, and `max_waves` defaults to `3`. Both thresholds
may be zero. Omit a repository to disable precise scheduling for it, or set
its `max_waves` to `0`. Explicit rebuilds use the complete configured target
list so all tasks contributing to the requested unit are rebuilt.

```yaml
scheduler:
  yocto:
    precise_overrides:
      My:Project/standard: {}
      My:Project/custom:
        max_roots: 4
        max_remaining: 6
        max_waves: 2
```

`dispatcher.yocto.domain_concurrency.default` limits concurrently leased Yocto
jobs to `1` per write domain by default. Set positive overrides in
`dispatcher.yocto.domain_concurrency.overrides`, keyed by exact domain name.
Workers advertising `yocto` do not receive ordinary package jobs.

## Validation and schemas

```sh
obsr-admin config validate --component api --file ./api.yaml
obsr-admin config schema --component api
obsr-admin config schema --out-dir ./schemas
```

Use `--no-env` with `validate` to ignore environment overrides. Use
`--skip-secret-files` only when the files are not mounted (for example, in CI):
it checks paths without reading file contents. Validation is silent on success
and prints diagnostics to stderr on failure. Its exit statuses are `0` for a
valid configuration, `1` for invalid configuration, and `2` for incorrect
command usage.

The per-component JSON Schemas in [schemas/](schemas/) describe the YAML
structure for editor and deployment tooling. Use `validate` to also check
semantic rules and, by default, mounted secret files.

## Rust consumers

Call `obsr_config::load::<ApiConfig>(&LoadOptions::default())` (using the
configuration type for your component) at startup and pass the resulting
configuration to the code that needs it. `Secret` and `PrivateFileSecret`
values are redacted in `Debug` and `Display`; call `expose()` only when passing
the value to its consumer.

To open a PostgreSQL pool with this configuration, pass
`obsr_db::pool::DbOptions::from(&config.database)` to `obsr_db::pool::Db::connect`.

To configure a Redis client, pass the connection settings separately from the
client options:

```rust
use obsr_db::redis::{Redis, RedisConnection, RedisOptions};

let redis = Redis::with_connection(
    &RedisConnection::from(&config.redis),
    RedisOptions::default(),
)?;
```

For a component with an optional `redis` section, convert the connection
settings only when the section is present:

```rust
let connection = config.redis.as_ref().map(RedisConnection::from);
```
