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
| `Build::{Rpm,Deb,Apk}::verscmp` | `version::{rpm,deb,apk}` |
| `Build::Rpm::parse_rich_dep`, `testcaseformat`, `shiftrich` | `deps::parse_rich_dep`, `deps::testcase_format`, `deps::shift_rich` |
| `Build::matchsingledep`, `whatprovides` | `deps::matches`, `expand::RepoQuery::what_provides` |
| `Build::Intrepo::parse` | `expand::MemRepo::parse` |
| `Build::Expand::expand` | `expand::BuildExpander::expand` |
| `Build::get_build`, `get_sysbuild`, `get_deps`, `get_sysroot`, `get_preinstalls`, `get_vminstalls`, `get_runscripts` | same methods on `expand::BuildEnv` |

`SpecParser` caches the initial macro table per configuration and starts each
recipe with fresh local state. `RecipeContext` supplies multibuild substitutions
and a package-scoped `IncludeResolver`. The parser never reads a path or
executes a shell command. Exhausting the document resource budget returns an
error rather than partial dependencies.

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
