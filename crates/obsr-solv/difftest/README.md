# BSSolv differential tests

From the repository root:

```sh
# Pre-merge: Rust and recorded goldens only; no Perl, container, or network.
cargo test -p obsr-solv --test difftest --locked -- --exact golden_bssolv

# Nightly: recorded goldens, the live oracle, and all five sample repositories.
bash crates/obsr-solv/difftest/nightly.sh

# Regenerate golden output after reviewing the changes to golden-cases.json.
bash crates/obsr-solv/difftest/nightly.sh --bless
```

The live runner needs Docker (or `CONTAINER_ENGINE=podman`), Python 3.11+
for TOML, and the native libraries needed to build `obsr-solv-sys`. Blessing
also needs `jq`. `OBSR_SOLV_IMAGE` overrides the local image tag;
`OBSR_SOLV_WORKDIR` overrides `target/solv-difftest`, where the runner
writes `report.json` and transient `.solv` files. Runtime containers have no
network and mount only this working directory. Use a directory writable by
the invoking user.

The image digest and three upstream commits are pinned in
[`oracle/Containerfile`](oracle/Containerfile): Perl-BSSolv, libsolv, and
obs-build. Both implementations use libsolv's built-in `qsort_r` and the same
multi-semantics/format options. The oracle runs with `PERL_HASH_SEED=0` and
`PERL_PERTURB_KEYS=0`. Perl is never a Rust build or deployment dependency.

## Case format

The oracle reads an array of JSON cases on stdin and writes a JSON object
keyed by unique case name on stdout. Every case has a `name`, `kind` and
the fields below. See [`golden-cases.json`](golden-cases.json) for examples.

| `kind` | Additional fields |
| --- | --- |
| `expand` | `pool`, `requests` (arrays of OBS expand arguments), optional `config` |
| `whatprovides` | `pool`, `queries` (libsolv testcase dependency strings) |
| `prepare_hashes` | `pool`, `local`, optional `notready` (repo to source-name list) |
| `depsort` / `depsort2` | `dependencies`, `packages`, optional `map` and `mode` (`cycles`, `sccs`, `both`); `depsort2` also accepts `sources` |
| `gen_meta` | `subpackages`, `lines`, optional `algo` (`legacy`, `cycle_aware`) |
| `add_meta` | `base`, `input` (lines or text), `bin`, optional `packid` |
| `diffdepth` | `left` (lines), `right` (lines or text) |
| `pkg2data` | `pool`; the live runner sets `oracle_write` for a one-repo cross-read |
| `load_solv` | `bytes` (malformed test input); returns whether the repository was accepted |

`pool` takes `dist` (`rpm` by default, `deb`, `arch`, `apk`), optional
`unordered`, and ordered `repositories`. Each repository has a `name` and
either an array of BSSolv `packages` records or a `solv` path relative to
the working directory. `config` takes `prefer`, `ignore`, `conflict`,
`fileprovides`, and the boolean flags `ignoreconflicts`, `dorecommends`,
`dosupplements`, and `keepfilerequires`. For `add_meta`, BSSolv treats an
array argument as a reference to one text blob in its first element.

JSON object order is insignificant. Successful expansion package lists
and provider sets are sorted, with multiplicity retained. Provider IDs are
replaced by `[repo, name, arch, epoch, version, release]`; the libsolv system
solvable is not a package. Error text and its sequence, graph order and
cycle records, metadata lines, and `pkg2data` order/dependency strings are
compared exactly. `pkg2data` compares the BSSolv schema, not fields only
available in Rust (`hdrid` and the whole-file checksum).

## Corpus and reports

[`corpus.toml`](corpus.toml) records full package checksums, the distro
configs, and SHA-256 for the converted `.solv` snapshots. The corpus uses
real x86_64 Tumbleweed, Fedora Rawhide (including RPM rich requires),
Debian, Arch, and Alpine binaries. It is deliberately not a complete
installable repository. Failed expansions such as missing prerequisites
are compared as results, not ignored.

Checked-in base64 snapshots are package metadata, not binaries. Nightly
validates their decoded checksums instead of depending on rolling mirrors
to retain particular package revisions. It parses each pinned prjconf
with obs-build, expands every binary, samples providers, compares hashes,
sorts the in-snapshot dependency graphs, and cross-reads `.solv` written by
each implementation in the other. Both sides consume exactly the same
input snapshots and resolved project settings.

To regenerate from the original binaries, use the manifest's URLs or
point the runner at a local cache containing files under their original
names. A cached file is accepted only when its SHA-256 matches:

```sh
bash crates/obsr-solv/difftest/nightly.sh --regenerate-corpus [package-cache]
```

The image converts the verified binaries using the pinned `rpms2solv`,
`deb2solv`, `archpkgs2solv`, and `apk2solv` tools. Review and copy the
candidate `.solv.b64` files and their printed hashes into `corpus/` and
`corpus.toml`; regeneration does not overwrite the checked-in corpus.
The bracketed argument above is optional, not literal.

Any unregistered deviation, stale exception, or live-oracle golden drift
fails the runner. [`known-differences.toml`](known-differences.toml)
exceptions require an exact case name, both normalized results as JSON
strings, and a reason. Do not bless Rust output or register unexplained
regressions. `report.json` separates unregistered differences from the
registered differences and upstream golden drift for review.
