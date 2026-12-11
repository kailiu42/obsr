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
| `Build::{Rpm,Deb,Apk}::verscmp` | `version::{rpm,deb,apk}` |
| `Build::Rpm::parse_rich_dep`, `testcaseformat`, `shiftrich` | `deps::parse_rich_dep`, `deps::testcase_format`, `deps::shift_rich` |
| `Build::matchsingledep`, `whatprovides` | `deps::matches`, `expand::RepoQuery::what_provides` |
| `Build::Intrepo::parse` | `expand::MemRepo::parse` |
| `Build::Expand::expand` | `expand::BuildExpander::expand` |
| `Build::get_build`, `get_sysbuild`, `get_deps`, `get_sysroot`, `get_preinstalls`, `get_vminstalls`, `get_runscripts` | same methods on `expand::BuildEnv` |

Initialize a spec preprocessor with `MacroTable::from_definitions(&config.macros)`.
Each `Line` distinguishes active text, skipped text, and consumed conditional
directives. Review `diagnostics()` after draining the iterator. Spec consumers
can supply an `IncludeResolver`; prjconf mode never uses it.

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
