# Frozen osc v2 working copy

The input is upstream `tests/difffile_fixtures/osctest/remote_simple` at
[`5471c710af05139f9e39b2fad3b43e425629e69f`](https://github.com/openSUSE/osc/tree/5471c710af05139f9e39b2fad3b43e425629e69f).
The already-vendored source tree and migrated metadata from the pinned Python
`osc.obs_scm.Store` are reused; see
[`obsr-osc-core` fixture provenance](../../../../obsr-osc-core/tests/data/store/PROVENANCE.md).

To capture `status.txt`, copy the vendored `remote_simple` tree to a scratch
directory and replace its `.osc` with `tests/data/store/v2/difffile` from
`obsr-osc-core`. From that directory, use `LC_ALL=C` and invoke
`python /path/to/osc/osc-wrapper.py --config /path/to/local.oscrc status` with the
pinned checkout (`version` reports `1.28.0`). The private capture config uses
the fixture's loopback URL and a dummy login; `status` is entirely local.
Recorded exit status was 0 and stderr was empty. `sha256.tsv` pins the input
files and stdout. The live regression substitutes only `.osc/_apiurl` with
the disposable OBSR origin **after** validating the pinned input.

QA reads that working copy with the Rust CLI. In the live Rust checkout,
it checks the same v2 store layout, identifiers, `_files` revision, and
pristine source bytes and digests. Neither regression runs Python osc.
