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
native dependency extraction for each request. A `rich` case reads
`input.txt` as LF-separated dependencies and gives, for each one, the
`parse_rich_dep` `tree` and the `testcase_format` bytes. A tree is `null` if
parsing fails, `{"atom": bytes}`, or `{"op": OP, "args": [...]}` where `OP` is
`and`, `or`, `if`, `unless`, `with` or `without`; `if` and `unless` have a third
argument for `else`. Their `arches` list is normally `["noarch"]`.

A `spec` case reads `input.spec` unless `input` names a different file. Its
`configs` are combined in order before parsing. `recipe_name` supplies the
fallback filename; `obspackage` and `buildflavor` supply the values for
`@OBS_PACKAGE@` and `@BUILD_FLAVOR@`. The optional `[includes]` map associates
real package manifest filenames with case-relative files. Both `%include`
and `%{load:...}` resolve a directive's basename against this package manifest.
When `_service` is present, service-generated outputs are looked up through
their aliases. Include files larger than 100,000 bytes are ignored.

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

For specs, each architecture maps to the requested `profiles`, defaulting to
`["default"]`. `default` uses obs-build's default spec flags; `backend` keeps all
file prerequisites and treats conflicts as `!` dependencies; `full` adds the main
description to `backend`. The `description`, `conflicts`, and
`unfiltered-prereqs` profiles enable just the named behavior. Each profile
returns `{"result": {...}, "warnings": [...]}`. Spec warnings retain the upstream
warning prefix but omit the terminal LF. Perl's version- and path-dependent
`gsub macro: ...` warning is normalized to `gsub macro: invalid pattern`
without changing the prefix. When Rust truncates warnings, the profile also
contains `warnings_suppressed`, the number omitted. `recipe-diff` requires the
Perl warning count to equal the Rust warning count plus `warnings_suppressed`
and compares the retained Rust warnings with the corresponding Perl prefix.
Scalar and array values retain their upstream keys, including flat tags such as
`source0`, `patch`, `url1`, and `icon`. Absent fields are omitted, true flags
are `1`, and `deps` and `subpacks` are present even when empty.

A `recipe` case names its recipe with `input`; the path selects the type as
`Build::recipe2buildtype` does (`*.dsc`, `debian/control`, `debian.control`,
`PKGBUILD`, `APKBUILD`, including `_service:*:` prefixes). Its `configs` are
combined in order and read per architecture. Each architecture maps to
`{"buildtype": ..., "result": {...}}`, or `"died": true` in place of `result`
when upstream dies. A Rust resource limit is reported as `"error": "..."`.
`result` keeps every key upstream sets. Undefined top-level values and
undefined remote asset fields are omitted; an undefined array element is
`null`. Corpus batches list several files in `recipes` instead of `input`;
each architecture then holds `{"recipes": [...]}` in the same order, and
`corpus/recipes split` turns a batch into one document per recipe.
For these multi-file cases only, `recipe-dump` wraps the architecture map
in `result`. Parallel arrays `usage` and `resource_limits` hold each recipe's
per-field maxima and count of `ResourceLimit` outcomes across architectures,
respectively, in input order. `split --usage FILE` writes one NDJSON record
per recipe (`id`, `usage`, `resource_limits`) outside the compared documents.
The report excludes synthetic limit cases from these measurements. Ties for
nonzero maxima use the lexicographically first case ID.

A `version` case uses `input.versions` if that file is present. It reads one
`BINARYTYPE<TAB>LEFT<TAB>RIGHT` comparison per line and returns
`{"results": [...]}` with -1, 0, or 1 for each input line. The comparator is
chosen as `Build.pm` does: `deb`, `apk`, and the RPM dependency comparison
for every other binarytype, including `arch`. Without `input.versions`, the
case reads LF-separated `LEFT<TAB>RIGHT` pairs from `input.txt` and returns
`{"comparisons": [...]}`. Each entry contains `rpm`, `rpm_dependency` (missing
version or release parts match anything), `deb`, and `apk` results.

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

`run.sh --spec-batch` and `recipe-dump --spec-batch` read one JSON request per
line. Each request has a string `id`, `arches`, `input` and one config source:
`configs` (an ordered array of layers) or `config_set` (a registered name).
Optional profiles and metadata are the same as for spec cases. `input`, config
layers and values of `includes` contain standard padded base64; include keys
are real package manifest filenames and contents are sent inline, never as
host paths. Optional `include_sizes` maps all real manifest filenames to byte
counts, including files whose contents were not sent. The manifest controls
service alias resolution before the size limit and content lookup; otherwise
the manifest is inferred from `includes`. To reuse layers, precede requests
with a line containing only `config_set` and `configs`; there is no response for
this registration. Up to 16 distinct names may be registered in a batch. Parsed
project configuration is cached for each layer input and architecture without
sharing per-spec macros or metadata.

A response is `{"id": "...", "result": {...}}` or `{"id": "...", "error": "..."}`;
results use the same architecture/profile structure as directory cases. The
Perl oracle parses each spec in a child with a five-second alarm
(`spec case timed out`) unless the request sets `timeout_seconds` to an integer
from 1 to 600. Corpus requests use `min(600, 60 + 30 × architecture count)`;
golden and limit fixtures keep the five-second default. The parent config-read
alarm remains five seconds. `ORACLE_BATCH_TIMEOUT` controls the enclosing
container timeout (default one hour). Run corpus inputs only in the container,
which cannot mount package inputs or access the network. To regenerate only
spec fixtures, run `oracle/regen-golden.sh spec` from the crate directory.

`oracle/corpus-diff.sh --kind spec --shard INDEX/TOTAL --jobs N` compares a spec
corpus in the container. Shard indices are one-based and selection is by hash;
OBS fetch concurrency is capped at four. The run writes `run.*/spec-lock.json`
with the inputs used. Without `--kind spec`, the driver retains the
`prjconf`, `macros`, and `expand` checks.

`recipe-diff` compares matching `KIND/CASE.json` paths in two directories.
Known differences use an exact case stem, an RFC 6901 JSON Pointer, and the
exact old and new outcomes. An expansion request and a macro outcome are
compared as a unit. A byte string is compared as one value. For specs,
`selector.perl_spec_json` and `selector.rust_spec_json` store the literal JSON
values at the selected pointer. Omitting one of those fields requires the
selected value to be absent on that side; at least one expected side must be
specified. A recipe outcome (an object with `buildtype`) is compared as a unit; its known
differences store both sides in `selector.perl_json` and `selector.rust_json`.
An empty pointer compares the whole architecture map or a runner
error such as `{"error":"..."}`.
The Rust batch envelope also carries `usage`, the per-field high-water mark
across parses in that case. It is reported separately and is not part of the
Perl/Rust comparison. The report ends with `Summary: ` followed by one JSON
object with `documents`, `architecture_combinations`, `known`, `new`, `stale`,
`timeouts`, `resource_limits`, and `max_spec_usage` (`null` without spec batches).
`max_spec_usage.diagnostics` includes retained and suppressed diagnostics.
Timeouts always count as new differences, and resource limits are counted
whether or not they match a known difference.

## Batch protocol

`run.sh --batch` (and `dump.pl --batch`) starts one oracle process for many
cases. It first writes `{"ready":1,"protocol":2}`. Each input line is one
request: the `case-input.py` encoding of a case (the input and each config
layer in base64) with a numeric `id` and a `kind`. Each request gets one answer
line, `{"id":ID,"result":OUTPUT}` or `{"id":ID,"failure":BYTES}`; a failure
means that the oracle died on or timed out (5 s) on that case. Answers go
through a private copy of standard output, so prints from obs-build go to
standard error. Set `binary_versions: true` on a `version` request to use the
three-column format; omitting it uses the two-column format.
`recipe` requests carry `recipe_path` to select the parser. `spec` requests
use `profiles`, `recipe_name`, `obspackage`, `buildflavor` and base64-encoded
include contents in `includes`, as in the spec protocol. Each spec runs in
a separate child; child errors and timeouts produce `failure`, not a result.

`ORACLE_BATCH_TIMEOUT` (default `1200s`) bounds the whole batch. For directory
cases, including recipe corpus shards, `ORACLE_TIMEOUT` (default `45s`)
bounds the container run. `ORACLE_MEMORY` sets the container memory limit
(default `512m`) for both directory cases and batch modes.

## Generated inputs

`recipe-gen-diff` compares generated `prjconf`, `macros`, `version`, `rich`,
`spec`, `dsc`, `pkgbuild` and `apkbuild` cases. The last three use the
`recipe` protocol kind but have distinct targets for replay and rules.
A differing field has the signature `TARGET POINTER PERL/RUST`, where the
architecture, array indexes and macro probe names in the pointer are `*` and
each side is its outcome class (`output`, `error`, `bytes`, `number`, `absent`,
...). Generated inputs never contain the TAB or LF that would split a `version`
or `rich` line.

When both recipe outcomes have the same build type and a `result`, compare
fields inside it (for example `pkgbuild /*/result/deps/* bytes/bytes`).
Otherwise compare the outcomes as a whole (`result`, `died` or `error`).
A case-level error such as a Rust spec limit produces a single root
difference (`field = ""`). `rust_error` accepts errors encoded as JSON
strings as well as byte arrays.

`[[generated]]` entries in `known-differences.toml` explain such fields. Each
has an `id`, a `kind`, a pointer pattern `field` (`*` matches one segment), a
`reason`, and either `rust_error` (the exact Rust error or single expansion
diagnostic) or a `matcher` named in `tests/oracle_diff/mod.rs`. An `intended`
entry must `see` a `[[difference]]` with a fixture; a `tracked` entry names the
`issue` that will remove it. An input is new if any of its differing fields
has no matching entry. `recipe-diff` validates these entries but does not use
them.
