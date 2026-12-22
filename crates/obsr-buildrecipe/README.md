# Build recipes

`obsr-buildrecipe` parses OBS project configuration and RPM spec metadata,
expands RPM macros, and computes build dependencies without running Perl, RPM,
or a resolver process. The compatibility reference is obs-build 20261204.

Debian `.dsc` and `debian/control`, Arch `PKGBUILD`, and Alpine `APKBUILD`
metadata is read by `recipe::deb`, `recipe::arch`, and `recipe::apk` without
executing any recipe code. `RecipeParser` supports RPM (`Spec`), Debian (`Dsc`),
Arch (`Arch`), and Alpine (`Apk`).

Use `recipe::RecipeParser` for production dispatch or `recipe::parse_typed` for
a single recipe. Both parse RPM specs with the OBS backend profile.
Use `spec::SpecParser` directly for compatibility testing, selecting
`SpecOptions::obs_backend()` or `SpecOptions::obs_build()` explicitly.

## Repository configuration

Use one format across all architectures of a repository. `Type` selects the
recipe, `Binarytype` selects dependency semantics, and `Repotype` selects
repository metadata. The scheduler accepts these combinations:

| Type | Binarytype | Repotype | Source file |
| --- | --- | --- | --- |
| `spec` | `rpm` | `rpm-md` | `*.spec` |
| `dsc` | `deb` | `debian` | `*.dsc` or `debian.control` |
| `arch` | `arch` | `arch` | `PKGBUILD` |
| `apk` | `apk` | `apk` | `APKBUILD` |

OBSR also accepts `Type: deb` as an alias for `Type: dsc`. The original
`_config` is preserved; `_buildconfig` and queued jobs use `dsc`. If `Type`
is omitted, `Preinstall` can select the format via `rpm`, `debianutils`,
`pacman` or `apk-tools`. An omitted `Repotype` follows `Binarytype` except
for APK, which requires `Repotype: apk` explicitly. Scheduling support
does not enable publishing or bypass mandatory Arch package signing.

## Compatibility tests

The golden tests and fuzz regression replay run offline:

```sh
cargo test -p obsr-buildrecipe --locked --test golden --test fuzz_regressions
```

Use `oracle/regen-golden.sh` after changing a golden input. It uses Docker or
Podman and a pinned obs-build checkout in a container. `CONTAINER_RUNTIME=podman`
selects Podman explicitly. If containers cannot run locally, set
`OBS_BUILD_CHECKOUT` to a clean checkout of the pinned tag to opt into direct
host Perl execution. Do not set this variable in shared automation.

Run `oracle/corpus-diff.sh` to compare both implementations on the pinned
distribution and OBS project snapshots. It writes a Markdown report and copies
differing JSON pairs under `target/recipe-oracle/` at the workspace root. New
differences fail the run; an unused known difference is marked stale.
`oracle/corpus-diff.sh --case prjconf tests/golden/prjconf/lists` compares one
case without fetching the corpus.

`oracle/corpus-diff.sh --kind spec --jobs 4 --out target/recipe-oracle` compares
the rolling Factory and Rawhide spec snapshots. Keep the report and snapshot lock
together; the source sets change over time.

`oracle/corpus-diff.sh --recipes FAMILY` compares the pinned Debian, Arch, or
Alpine recipe corpus (`debian-dsc`, `debian-control`, `arch`, `alpine`) or the
version pairs collected from them (`versions`). Sources are pinned in
`corpus/recipes.toml` and cached by content under `target/recipe-corpus-cache`;
`--limit COUNT` samples a family for a quick local check.
These runs require the container oracle. `report.md` records snapshot pins,
the input fingerprint and separate timeout and runner failure counts. Recipe
reports also show per-parse budget peaks and their case IDs. A stale recipe
difference or a resource limit on a corpus recipe fails the run.

The nightly Recipe oracle uses one job to fill the pinned Arch cache. It
reuses a complete cache for the current corpus inputs, resumes from saved
progress if that cache is still available, or starts from an empty cache.
The job allows 300 minutes for the fetch and 320 minutes in total. If the
fetch hits its budget (exit 75), the job saves progress, uploads the fetch
log, and fails. Other fetch failures also save progress; check the fetch
log before rerunning.

Only a successful fetch publishes the complete cache. The `arch` and
`versions` comparisons require that cache, while the other recipe families
run independently. Filling the cache does not run the oracle or verify
compatibility.

To fill the pinned Arch cache locally in stages, run from the workspace root:

```sh
cache="$HOME/.cache/obsr/recipe-corpus-cache"
python3 -B crates/obsr-buildrecipe/corpus/recipes fetch arch "$cache" --max-seconds 540
```

Exit 75 means the next request would exceed the time window. Repeat the
command until it returns 0; investigate other failures. Completed downloads
and the pinned package index survive interruptions. Use the same `--cache
"$cache"` for both `--recipes arch` and `--recipes versions`. Fetching alone
does not run the oracle or qualify a sample as a full comparison.

See [the canonical format](oracle/CANONICAL.md) for inputs and comparison rules.

## Generative differences

`oracle/gen-diff.sh` generates inputs with the strategies in
`tests/strategies/`, evaluates them in one long-running oracle process and in
Rust, and compares the canonical output. It needs Docker or Podman (or
`OBS_BUILD_CHECKOUT`, as above). From the workspace root:

```sh
crates/obsr-buildrecipe/oracle/gen-diff.sh --seed 1 --out target/recipe-gen-diff
crates/obsr-buildrecipe/oracle/gen-diff.sh --seed 1 --cases 500 --inject-difference rpm-tilde
crates/obsr-buildrecipe/oracle/gen-diff.sh --seed 1 --kinds spec,dsc,pkgbuild,apkbuild --inject-difference deps-order
```

By default `--cases` requests 2000 inputs **each** for `prjconf`, `macros`,
`version`, `rich`, `spec`, `dsc` (including `debian.control`), `pkgbuild` and
`apkbuild`. Each target gets an equal share of the remaining `--time-budget`
for generation and comparison. Unused time rolls forward. See `compare:<target>`
in `report.json` for elapsed seconds; shrinking is timed separately.

Each run first checks the oracle on every golden case. It writes `report.md`,
`report.json`, `oracle-stderr.log` and one case directory per new difference
under `cases/`. Differences with the same signature form one group; the first
input of a group is shrunk while it keeps that signature and is then checked
again in a new oracle process. The exit status is 0 if every difference is
registered, 1 for new differences, and 2 if the run is unreliable: the
self-check fails, more than 1% of oracle calls fail, a new process disagrees,
or any target runs fewer than 25% of its requested inputs.

To triage a group, rerun it with the `--replay TARGET:INDEX` command from the
report. Then either
- fix the Rust code, or open an issue and add a `tracked` `[[generated]]`
  entry naming it, or
- for an intended difference, add a fixture under `oracle/limits/` with a
  `[[difference]]` and an `intended` `[[generated]]` entry that refers to it.

A useful case can become a golden test: move `cases/<group>/` without
`perl.json` and `rust.json` to `tests/golden/<kind>/<name>/` (use `recipe`
for `dsc`, `pkgbuild` and `apkbuild`) and run
`oracle/regen-golden.sh`. `cargo run --example recipe-gen-diff -- --in-process`
runs the harness without Perl, which only checks the protocol and generators.

## Fuzzing

From this crate directory, with `cargo-fuzz` 0.13.2 installed:

```sh
mkdir -p fuzz/corpus/macro_expand
cargo fuzz run --sanitizer none macro_expand \
  fuzz/corpus/macro_expand fuzz/regressions/macro_expand \
  -- -max_total_time=60 -seed=1 -timeout=10 -rss_limit_mb=2048
```

The checked-in samples are initial edge-case inputs. Put minimized crash
inputs in `fuzz/regressions/<target>/` to replay them offline and seed that
target in CI.

## Verification

The modules listed under `verification.modules` in `architecture.toml` must
keep a Kani proof and are covered by property tests (RFC-0002 §§4.2, 5.1).

- Kani harnesses live in `src/<module>/verification.rs`, behind
  `#[cfg(kani)]`. Each file header lists what is proven, within which input
  bounds, and what is not. Harnesses gated by `obsr_kani_deep` run nightly.
- Recipe proofs include `src/recipe/apk/verification.rs`. They cover byte
  scanners, budget arithmetic and branch transitions, not the full parsers,
  regex matching, shell expansion, glob translation or floating-point coercion.
- Property tests live in `tests/properties/`, with unit properties alongside
  private helpers and the document budget. Strategies and renderers in
  `tests/strategies/` are shared with the generative differential tests.
- Commit any `proptest-regressions` file that a real failure produces.

From the workspace root:

```sh
source .github/verify-tools.env
cargo kani -p obsr-buildrecipe -j 2 --output-format terse -Z unstable-options --harness-timeout 120s
RUSTFLAGS="--cfg obsr_kani_deep" cargo kani -p obsr-buildrecipe --harness _deep -Z unstable-options --harness-timeout 30m
PROPTEST_RNG_SEED=1 cargo test -p obsr-buildrecipe --locked --test properties
PROPTEST_CASES=20000 cargo test -p obsr-buildrecipe --locked
```
