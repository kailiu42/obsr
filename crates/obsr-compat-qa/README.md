# OBS API compatibility tests

`obsr-compat-qa` compares OBS-compatible APIs over HTTP. It can record a live
upstream response, replay a scenario against another target, or compare two
live targets. The `smoke` suite reads `/about` anonymously. Commands below run
from the repository root. Install `xmllint` (`libxml2-utils` on Ubuntu) for
schema validation.

## Record and replay

Start the [local upstream oracle](oracle/README.md) and record the smoke suite:

```sh
(
  set -e
  trap 'crates/obsr-compat-qa/oracle/down.sh' EXIT
  crates/obsr-compat-qa/oracle/up.sh

  cargo run -p obsr-compat-qa --locked -- record \
    --target upstream --suite smoke --out target/compat/rec \
    --oracle-images target/compat-oracle/images.json

  cargo run -p obsr-compat-qa --locked -- replay \
    --target upstream --suite smoke --recordings target/compat/rec
)
```

The recording is written to `target/compat/rec/smoke/about/`. It contains a
manifest with upstream revision, image digests, and step metadata, alongside
raw responses and normalized XML. The default response body limit is 8 MiB;
larger bodies are compared by MD5 and byte length instead. Instead of passing
`--oracle-images`, you can set `OBSR_COMPAT_ORACLE_IMAGES` to the file path.
Use `--recordings crates/obsr-compat-qa/recordings/upstream` to detect drift
against the checked-in baseline. Replaying a fresh recording against the same
oracle only checks that run.

To replay against a running OBSR deployment, set `OBSR_COMPAT_OBSR_URL` to its
API base URL and supply `OBSR_COMPAT_OBSR_TOKEN` in the environment for any
steps using the bearer-authenticated `admin` identity. The `about` scenario
itself remains anonymous.

```sh
cargo run -p obsr-compat-qa --locked -- replay \
  --target obsr-kind --suite smoke --recordings target/compat/rec
```

To compare live upstream and OBSR, leave the oracle running while invoking:

```sh
cargo run -p obsr-compat-qa --locked -- diff \
  --left upstream --right obsr-kind --suite smoke
```

Reports are `target/compat/report/report.json` and `report.md` by default.
Use `--report-dir` to retain separate reports from successive commands, and
`--root` to use a different directory of scenarios, targets, and schema assets
(the default is this crate directory). Exit status `0` means no unexpected
differences, `1` means an unexpected difference, and `2` means a harness or
configuration error.

## Write scenarios and targets

Use [scenarios/smoke/about.toml](scenarios/smoke/about.toml) as the starting
point. Place scenarios under `scenarios/<suite>/`; give each an ID such as
`smoke/about` and each step a unique name within the scenario. Steps and
scenarios run serially. HTTP requests can use inline `request.body` or a
`request.body_file` relative to the scenario. Use `capture` to extract an
XML value for later requests, with `{{name}}` referencing a capture named
`name`. Stateful scenarios should use a fixed `compat:<scenario>` project
name and remove it with `DELETE /source/<project>?force=1` in both `setup`
and `teardown`, so names embedded in file contents and checksums are stable.

- Status and `Content-Type` media type are always compared. Other response
  headers are compared only when listed in the step's `headers`.
- `body.kind` is `xml`, `bytes`, `text`, or `ignore`. XML is canonicalized;
  for volatile values, use selectors such as `/about/commit`. Use
  `{ selector = "/about/commit", optional = true }` only when that field is
  allowed to be absent. Unordered comparisons are opt-in at the selected XML
  parent. Checksum fields (`srcmd5`, `md5`, `xsrcmd5`, `lsrcmd5`, `verifymd5`)
  cannot be masked or waived.
- `expect.schema` selects a vendored RNG or XSD file. Otherwise the harness
  finds the default for the root element in
  [schema-catalog.toml](schema-catalog.toml). A schema violation on OBSR fails
  replay; a violation in a live upstream response is reported as a warning.

Targets live under `targets/<target>.toml`. Scenarios name logical identities;
the target maps those names to anonymous, Basic, bearer, or OAuth client
credentials. Use the checked-in [upstream](targets/upstream.toml) and
[OBSR](targets/obsr-kind.toml) targets as examples. Keep credentials out of
target files except the disposable local OBS development seed. Basic and other
credential-bearing requests require HTTPS or loopback. Authorization and
cookie headers are excluded from recordings and reports; use non-production
test data and review raw response bodies before sharing recordings.

Add entries to [known-differences.toml](known-differences.toml) only after a
difference is approved. A `[[differences]]` entry needs `scenario`, `step`,
`selector`, `reason`, and `ref` (the authorizing issue or decision). The report
marks unused entries as stale.

## Check fixtures offline

```sh
cargo run -p obsr-compat-qa --locked -- check-recordings
cargo run -p obsr-compat-qa --locked -- validate --schema about.xsd \
  crates/obsr-compat-qa/upstream/api/about.xml
cargo run -p obsr-compat-qa --locked -- normalize \
  crates/obsr-compat-qa/upstream/api/about.xml
```

`check-recordings` lints scenarios and checks the recordings under
`recordings/upstream` by default. See [upstream provenance](upstream/PROVENANCE.md)
for how to refresh the vendored fixtures; the sample XML files are not live
recordings.

## CI

The Compatibility workflow runs nightly, on demand, and on `main` pushes
that change this crate. It is not a pull-request gate. It compares the pinned
upstream oracle with the checked-in smoke baseline and uploads fresh
recordings, reports, and oracle logs. To refresh the baseline, review the raw
responses and the report from a successful oracle run before replacing
`recordings/upstream/smoke/about/`.

The OBSR job replays the same committed baseline. To enable it, configure the Actions variable
`OBSR_COMPAT_OBSR_URL` with a test API URL reachable from the runner, and
the Actions secret `OBSR_COMPAT_OBSR_TOKEN` with a test token. Without both
values, the job reports the skip and does not contact OBSR.
