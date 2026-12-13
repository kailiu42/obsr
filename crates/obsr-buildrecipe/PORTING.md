# obs-build API mapping

This library takes bytes and performs no I/O. It keeps RPM macro state and
repository query caches in caller-owned objects rather than process globals.

| obs-build entry point | Rust entry point |
| --- | --- |
| `Build::read_config`, `combine_configs` | `prjconf::read_config`, `prjconf::combine_configs` |
| `Build::add_distmacro`, `gettargetarchos` | `prjconf::add_distmacro`, `prjconf::get_target_arch_os` |
| `Build::do_subst`, `do_subst_vers` | `BuildConfig::substitute_dependencies`, `BuildConfig::substitute_versioned_dependencies` |
| `Build::Rpm::expr`, `expandmacros` | `expr::evaluate`, `macros::MacroTable::expand_line` |
| `Build::Rpm::parse` line preprocessing | `preprocess::Preprocessor` in `Mode::Config` or `Mode::Spec` |
| `Build::Rpm::parse` metadata | `spec::SpecParser::parse` |
| `Build::recipe2buildtype`, `Build::parse_typed` | `recipe::RecipeType::from_recipe_name`, `recipe::parse_typed` |
| `bs_srcserver::rpm_includecallback` | `recipe::PackageIncludes` with a revision-scoped reader |
| `Build::Deb::parse`, `basearch`, `obsarch` | `recipe::deb::{parse, basearch, obsarch}` |
| `Build::Arch::parse` | `recipe::arch::parse` |
| `Build::Apk::parse` | `recipe::apk::parse` |
| `Build::{Rpm,Deb,Apk}::verscmp` | `version::{rpm,deb,apk}` |
| Comparator selection in `Build::matchsingledep` and `Build::addproviders` | `version::for_binarytype` |
| `Build::Rpm::parse_rich_dep`, `testcaseformat`, `shiftrich` | `deps::parse_rich_dep`, `deps::testcase_format`, `deps::shift_rich` |
| `Build::matchsingledep`, `whatprovides` | `deps::matches`, `expand::RepoQuery::what_provides` |
| `Build::Intrepo::parse` | `expand::MemRepo::parse` |
| `Build::Expand::expand` | `expand::BuildExpander::expand` |
| `Build::get_build`, `get_sysbuild`, `get_deps`, `get_sysroot`, `get_preinstalls`, `get_vminstalls`, `get_runscripts` | same methods on `expand::BuildEnv` |

`SpecParser` caches the initial macro table per configuration and starts each
recipe with fresh local state. `RecipeContext` supplies multibuild substitutions
and a package-scoped `IncludeResolver`. The parser never reads a path or
executes a shell command. Exhausting the document resource budget returns an
error rather than partial dependencies. Spec warnings are different: the
parser keeps an ordered prefix of at most 4,096 warnings and 1 MiB of text,
counts the rest in `RecipeInfo::suppressed_diagnostics`, and continues
collecting dependencies.

The two spec profiles mirror upstream callers: the backend keeps file
prerequisites and emits `!dep` for conflicts; obs-build defaults apply
`FileProvides` filtering and emit `-dep`. Both preserve `-dep` for
`#!BuildIgnore`, absent versus empty `ExclusiveArch`, and recipe-name fallback
after assembling `subpacks`.

`Preprocessor` and `read_config` budget expansion across an entire input,
including conditional evaluation and any resolved includes. For callers
expanding a document line by line, create one
`macros::ExpansionBudget::for_document(input.len())` and pass it to
`MacroTable::expand_line_with_budget` for each line. Use `MacroTable::expand_line`
for independent calls that each get a fresh per-line budget.

`BuildEnv` accepts a `DepExpander`, so callers can use a production solver
without coupling this crate to that solver. `ExpandRequest::from_upstream_args`
and `to_upstream_args` translate the obs-build list protocol. `ExpandResult` separates
selected packages from native requirements and `ExpandError` preserves diagnostics.

The [test mapping](tests/upstream/PROVENANCE.md) identifies the replayed upstream
assertions. Deliberate parser limits and corresponding oracle outcomes are
recorded in [`known-differences.toml`](known-differences.toml).

In obs-build `20261204`, the `%[...]` delimiter matcher consumes the rest of
the expansion fragment. An inline suffix or second `%[...]` can therefore
produce a syntax diagnostic instead of being emitted. The macro golden tests
preserve this behavior of the pinned Perl oracle.

## Debian, Arch, and Alpine recipes

The three parsers return `RecipeInfo` with exactly the keys upstream sets.
Upstream emits no `subpacks` for dsc files or PKGBUILDs (a split PKGBUILD
reports only `pkgname[0]`) and no `exclarch` for APKBUILDs, and neither do
these ports. A PKGBUILD's `source`, `source_i686`, and `source_x86_64` arrays
are kept in `RecipeInfo::source_lists`. An APKBUILD's `subpacks` starts with
the main package name, which is empty when `subpackages` is set without
`pkgname`; upstream stores an undefined value there.

Arch dependency versions use the RPM dependency comparator, as in `Build.pm`;
this intentionally differs from pacman's `vercmp`.

The PKGBUILD and APKBUILD ports keep upstream's percent-encoded quoting model
privately, so quoting, expansion, and splitting match byte for byte. Static
patterns use the `regex` crate with Unicode disabled; Perl's `$` anchor is
reproduced where it can match before a final newline. APKBUILD glob patterns
are first rendered as the Perl text `glob2re` builds and then translated, so
character classes keep Perl's meaning, including `[]` and literal `!` and `^`.
A glob Perl cannot compile, like an `elif` without `if`, makes upstream die;
the ports return `RecipeError::Malformed`.

The ports reject recipes over 4 MiB with `RecipeError::ResourceLimit`.
PKGBUILD and APKBUILD each have a budget of 33,554,432 work units per
parse. PKGBUILD charges each line read (including a separator), bytes
scanned for quoting and variable expansion, and encoded or substituted
bytes before writing them. Quote processing and array continuation scans
are linear; checking whether nested branches are active takes constant
time. Matching a long condition still takes time linear in the line
length, up to the input limit. Assignment matching stops at the value.
APKBUILD counts bytes scanned and produced during expansion, including
variable reads and replacement output. Parameter operator dispatch scans
the expanded body in linear time. Extracting captures on condition,
`[ … ] &&`, and `case` lines costs 128 units per matched byte.
Each glob search costs the
translated pattern length times the word length (at least one byte),
even on cache hits. Compilation costs
another 512 units per translated pattern byte. Work beyond this budget
or APKBUILD expansion deeper than 64 levels returns `ResourceLimit`;
upstream has no equivalent budget. Like upstream, APKBUILD stops replaying
each loop after 100 iterations. Unclosed references and quoted spans are
scanned in linear time rather than repeatedly scanning the same text.
The corresponding oracle cases are in `oracle/limits/recipe/`.
`deb::parse_measured`, `arch::parse_measured` and `apk::parse_measured`
return `RecipeUsage` even on errors. Input size applies to all three formats;
`expansion_bytes` reports work units for Arch and Alpine. Alpine tracks peak nesting,
line visits (262,144 per parse) and glob compilations (512 per parse).

Production dispatch enables Debian, Arch, and Alpine. The pinned trixie,
Arch packaging state, and aports corpora in `corpus/recipes.toml` yielded
these per-parse peaks (excluding synthetic limit cases).

| Budget | Peak | Limit | Headroom |
| --- | ---: | ---: | ---: |
| `.dsc` input bytes | 219407 | 4194304 | 19.1× |
| `debian/control` input bytes | 561952 | 4194304 | 7.46× |
| PKGBUILD input bytes | 60650 | 4194304 | 69.2× |
| PKGBUILD work units | 134611 | 33554432 | 249.3× |
| APKBUILD input bytes | 38501 | 4194304 | 108.9× |
| APKBUILD work units | 2076242 | 33554432 | 16.2× |
| APKBUILD nesting | 2 | 64 | 32× |
| APKBUILD line visits | 1290 | 262144 | 203.2× |
| APKBUILD glob compilations | 82 | 512 | 6.24× |
