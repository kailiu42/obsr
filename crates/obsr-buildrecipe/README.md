# Build recipes

`obsr-buildrecipe` parses OBS project configuration, expands RPM macros, and
computes build dependencies without running Perl, RPM, or a resolver process.
The compatibility reference is obs-build 20261204.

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

See [the canonical format](oracle/CANONICAL.md) for inputs and comparison rules.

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
- Property tests live in `tests/properties/`; the document-budget property is
  a unit test in `src/macros/budget.rs`. Strategies and renderers in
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
