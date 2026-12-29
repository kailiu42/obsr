# RFC-0009 contract slice

Run only on the reviewed disposable lab, with dedicated test users and
projects. The collector makes real metadata writes, including lock/unlock,
and leaves fixtures behind for inspection. Start each run from fresh fixtures
or a restored lab snapshot. The contract slice never provisions an instance,
changes the write gate, or writes PostgreSQL directly.

## Setup and capture

1. On the **pre-Check** deployment, create `<PREFIX>-migration` and its
   `probe` package. Give both at least one existing ordinary build flag and
   ideally distinct titles and roles. Use an isolated PostgreSQL database
   that will be upgraded in place. Export OpenAPI from the exact deployed API
   build with `obsr-api openapi --output ...`; do the same from the upgraded
   build after cutover. Use the pre-Check artifact, not a current copy edited
   to remove `check`.
2. Capture the old deployment, then run the approved migration and upgrade
   all lab readers. Do not edit the migration project or package between
   captures. Enable `OBSR_API_CHECK_WRITES=true` **only** on the disposable
   lab's API endpoints for this slice. Refresh API, browser, and MCP
   credentials after the upgrade if needed. Use matching MCP gates and
   identities on both deployments.
3. The collector owns `<PREFIX>-vectors`, `<PREFIX>-maintenance`, and
   `<PREFIX>-edits`, each with `probe`. It uses the privileged API token to
   create these, install repository/architecture definitions, and lock or
   unlock metadata. Supply three existing browser accounts: `ACTOR` (normal
   maintainer, not admin), `EDITOR` (admin so it can concurrently edit both
   scopes), and `READER` (ordinary unrelated user, assigned `reader` by the
   test). Configure the Rust `osc` executable and its `oscrc` for the same
   upgraded API, with a maintainer login and the lab's trusted CA.
4. Prepare two different Yocto composition projects, both writable by
   `ACTOR`, with **settled current plans** mapping the same logical package
   to one recipe in the same configured Layer (not the implicit bundled
   core). No initial composition-owned Check rules. Supply the real Layer
   metadata package reference; read-only SQL traces each plan unit through
   its recorded layer snapshot to the owning Layer. Keep these plans stable
   during the contract capture.
5. For `browser.mjs`, provision a separate project with a real repository
   target and two real packages. Start all three without explicit flags and
   with both packages writable through the deployed Web UI. Provide a
   Playwright storage state for a real lab session, and Chromium installed
   for the workspace's `@playwright/test`. Use names made of letters, digits,
   dots, hyphens, or underscores for the browser fixture. The script uses
   keyboard controls on the actual application, not mocked routes. Keep
   credential and storage-state files in the lab, outside the run archive.

Environment variables all have prefix `OBSR_QA_CONTRACT_`:

| Suffix | Input |
| --- | --- |
| `PREFIX` | Unique test project prefix beginning `QA-Check-` |
| `API`, `WEB`, `MCP` | Bare HTTP(S) origins of the isolated services |
| `CA` | Optional PEM CA bundle for Python HTTPS; browser and `osc` separately need trust configured |
| `TOKEN` | Admin OBSR HTTP Bearer token for source XML setup/read/lock |
| `PSQL` | Absolute path to `psql` or a lab forwarder accepting its arguments and SQL on stdin; connect using `PG*`/private passfile and a read-only user |
| `OPENAPI` | Exact deployment's exported UI OpenAPI JSON file |
| `MCP_RO_TOKEN`, `MCP_RW_TOKEN` | Valid lab tokens with access to the corresponding full gated inventories |
| `ACTOR_COOKIE`, `EDITOR_COOKIE`, `READER_COOKIE` | Browser Cookie header values, not JSON; collector reads the active CSRF token via `/ui-api/v1/session` |
| `OSC`, `OSCRC` | Paths to deployed-version Rust `osc` and its private config |
| `COMPOSITION_A`, `COMPOSITION_B`, `LOGICAL_PACKAGE`, `LAYER`, `LAYER_PACKAGE` | Preprovisioned names from step 4 |
| `PRE_MIGRATION` | Capture from the old deployment |
| `BROWSER` | Path to the upgraded deployment's browser capture JSON |

With Python 3.10 or newer, collect before applying the migration:

```sh
FIXTURES=/absolute/path/to/crates/obsr-compat-qa/e2e/check
python3 "$FIXTURES/contract/collect.py" before-migration "$LAB/contract-before.json"
```

After upgrade, the executable `LAB/collector` can dispatch the `contract`
slice as follows. Supply the other slice handlers required by the parent
runner separately. The runner provides `OBSR_QA_CHECK_FIXTURES`, the
absolute run directory as `$2`, and `OBSR_QA_CHECK_MATRIX`.

```sh
# contract branch of LAB/collector; the private environment sets the table above
if [ "$1" = contract ]; then
    set -eu
    umask 077
    node "$OBSR_QA_CHECK_FIXTURES/browser.mjs" "$PWD/browser-config.json" \
        >"$OBSR_QA_CONTRACT_BROWSER"
    exec python3 "$OBSR_QA_CHECK_FIXTURES/contract/collect.py" contract "$2"
fi
```

`browser-config.json` contains `base_url`, `storage_state`, `project`,
`package`, `other_package`, `repo`, and `arch`. `storage_state` is the
path to the private Playwright state file. A reviewed environment may run
the two commands manually and supply the same recorded values; missing
captures do not pass replay. The common live runner suppresses collector
output, so redirect the lab wrapper's stderr to a private lab log if needed.

## Replay evidence

`contract.json` contains:

- `vectors`, in `contract/rules.txt` order: project/package snapshots,
  baseline reply and `osc flag check` process result for each case. The
  fixture fixes both inputs and independent expected value/source; replay
  never computes precedence from production code.
- `edits`, ordered project then package: canonical roles and flags, stale
  and current validators, paired reply/after snapshots for each rejected
  update, checks for old no-op, schema-2 deletion and unconditional XML
  deletion, and `osc flag ... --set` / `osc meta` output.
- `migration`, ordered project then package: XML headers/body and stored
  rules immediately before and after deployment cutover; `migration_versions`
  contains the two observed successful PostgreSQL migration inventories.
- `combo`: distinct composition names, current plan origins, Layer
  metadata before/after, both compositions' XML/JSON/PG snapshots at each
  write boundary, and stale and missing-validator responses.
- `browser`: deployed project/package projections, keyboard interaction,
  network requests and raw baseline/metadata reads. Browser confirms a
  changed inherited baseline before writing and verifies focus and draft
  behavior through conflict reload.
- `openapi`, `mcp_ro`, and `mcp_rw`: old/new OpenAPI JSON and old/new
  paginated MCP tool descriptors per audience. Minimal old/new clients
  use the shipped enum and declared request headers to exercise their
  respective wire forms, not generated language-specific SDK binaries.
  The check does not require upstream `osc` to know `<check>`.

A reply carries HTTP `status`, `etag`, `content_type`, and unmodified
text `body`; a snapshot contains `xml`, `flags`, and `pg`. Only response
headers required by replay are archived; credentials, request headers
carrying auth, CSRF tokens, and browser storage state are not archived.
Review the run's access and publication policy before sharing lab evidence.

For duplicate exact-scope rules, `rules.txt` documents the independent
defensive expectation (disable wins in both orders). Both live XML writes
are required to fail atomically and PostgreSQL enforces scope uniqueness.
There is no supported live input path for a persisted duplicate Check scope,
so this slice does **not** exercise the defensive evaluator tie-break on
persisted Check rows. It does exercise cross-scope and cross-level
precedence in both polarities and with opposite document order.
