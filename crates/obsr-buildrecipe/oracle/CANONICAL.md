# Recipe oracle format

`case.toml` has a nonempty `arches` list and may name an ordered `configs`
list of case-relative files. A `prjconf` case reads `input.conf`; if there are
layers, it combines `configs` followed by `input.conf`. `probe_macros = true`
also tries `%{name}` independently for each final non-parameterized definition,
including the standard macros. A `macros` case reads `input.macros` as LF-separated
calls with one shared macro table per architecture. The Rust side also shares
one expansion budget across those calls for each architecture; independent
`prjconf` macro probes still use a fresh per-line budget. An `expand` case reads
`input.repo` in Build's Intrepo format and combines the `configs` layers. Each
entry in `requests` is one argument list for expansion; `extract_native` enables
native dependency extraction for each request. A `version` case reads
`input.txt` as LF-separated `LEFT<TAB>RIGHT` pairs and gives, for each pair,
`rpm`, `rpm_dependency` (missing version or release parts match anything),
`deb` and `apk` comparison results of -1, 0 or 1. A `rich` case reads
`input.txt` as LF-separated dependencies and gives, for each one, the
`parse_rich_dep` `tree` and the `testcase_format` bytes. A tree is `null` if
parsing fails, `{"atom": bytes}`, or `{"op": OP, "args": [...]}` where `OP` is
`and`, `or`, `if`, `unless`, `with` or `without`; `if` and `unless` have a third
argument for `else`. Their `arches` list is normally `["noarch"]`.

The output is an object keyed by architecture. Configuration keys use the
upstream spelling where possible. All arbitrary byte strings, including valid
UTF-8, use JSON arrays of unsigned bytes; no replacement characters are
inserted. The maps inside `config` are lists of `[key_bytes, value]` pairs
sorted by raw key bytes. `order`, `preferh` and `ignoreh` use `1` for membership.
The version-preserving substitute list contains `[name_bytes, preserve_version]`
pairs. Flag helper values (`expandflag_values`, `buildflag_values`,
`publishflag_values`) are `1` for flags without an argument and byte arrays
otherwise. Config scalars absent upstream are omitted. Unknown-directive
warnings are recorded as bytes without the terminal LF. Macro probe names are
ASCII object keys; their results and entries of `lines` have exactly one of
`output` or `error`.

Test output preserves directive, macro definition, input line, diagnostic,
request and native dependency order. Package sets and upstream module names are
sorted bytewise; no other array is sorted for comparison. The oracle runs Perl
in the C locale with a fixed hash seed and perturbation disabled.

`expected.json` wraps the canonical output in `result`, with `obs_build` and
`commit` identifying the generator. Regenerate rather than editing that output.
The `prjconf/layers/input.conf` test vector comes from the `Macros:` region of
`configs/slfo-main.conf` in obs-build 20261204 (a1d70618b41ab5bc2f31985ae20d9af106060745,
GPL-2.0-only OR GPL-3.0-only). The parameterized and conditional macro fixtures
adapt cases from `t/macros.t` at the same revision and license. The other inputs
are minimal behavior examples authored for this suite.

`recipe-diff` compares matching `KIND/CASE.json` paths in two directories.
Known differences use an exact case stem, an RFC 6901 JSON Pointer, and the
exact old and new outcomes. An expansion request and a macro outcome are
compared as a unit. A byte string is compared as one value.

## Batch protocol

`run.sh --batch` (and `dump.pl --batch`) starts one oracle process for many
cases. It first writes `{"ready":1,"protocol":1}`. Each input line is one
request: the `case-input.py` encoding of a case (the input and each config
layer in base64) with a numeric `id` and a `kind`. Each request gets one answer
line, `{"id":ID,"result":OUTPUT}` or `{"id":ID,"failure":BYTES}`; a failure
means that the oracle died on or timed out (5 s) on that case. Answers go
through a private copy of standard output, so prints from obs-build go to
standard error. The container runs with the same limits as for single cases;
`ORACLE_BATCH_TIMEOUT` (default `1200s`) bounds the whole batch.

## Generated inputs

`recipe-gen-diff` compares generated `prjconf`, `macros`, `version` and `rich`
cases. A differing field has the signature `KIND POINTER PERL/RUST`, where the
architecture, array indexes and macro probe names in the pointer are `*` and
each side is its outcome class (`output`, `error`, `bytes`, `number`, `absent`,
...). Generated inputs never contain the TAB or LF that would split a `version`
or `rich` line.

`[[generated]]` entries in `known-differences.toml` explain such fields. Each
has an `id`, a `kind`, a pointer pattern `field` (`*` matches one segment), a
`reason`, and either `rust_error` (the exact Rust error or single expansion
diagnostic) or a `matcher` named in `tests/oracle_diff/mod.rs`. An `intended`
entry must `see` a `[[difference]]` with a fixture; a `tracked` entry names the
`issue` that will remove it. An input is new if any of its differing fields
has no matching entry. `recipe-diff` validates these entries but does not use
them.
