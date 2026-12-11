# OBS solver compatibility

The reference is [perl-BSSolv `9c0a99d7`](https://github.com/openSUSE/perl-BSSolv/tree/9c0a99d71b50760f4375f6d6a3066b9e13089895). `obsr-solv` runs without Perl. The Perl build is only used by the differential test runner.

The port and adapted test cases use the GPL option of perl-BSSolv's license. The upstream XS source is copyright © 2009–2017 SUSE Linux Products GmbH; the upstream README credits Michael Schroeder.

| BSSolv API | Rust API |
| --- | --- |
| `pool::new`, `settype` | `Pool::new`, `Pool::set_disttype` |
| `repofromstr`, `repofromdata`, `repofrombins`, `updatefrombins`, `repo::tostr` | `Pool::repo_from_solv`, `repo_from_data`, `repo_from_bins`, `update_from_bins`, `write_solv` |
| `createwhatprovides`, `whatprovides`, `pkg2data`, `preparehashes` | `Pool::create_whatprovides`, `whatprovides`, `PkgRef::data`, `Pool::prepare_hashes` |
| `expander::new`, `expander::expand` | `Expander::new`, `Expander::expand` |
| `depsort`, `depsort2`, `setdepsortsccs` | `depsort::{depsort, depsort2}` with an explicit `SccMode` |
| `gen_meta`, `setgenmetaalgo`, `add_meta`, `diffdepth_meta` | `meta::{gen_meta, add_meta, diffdepth_meta}` with explicit `GenMetaAlgo` for `gen_meta` |

Select the distribution before importing packages. Load repositories in OBS path order, then build the provider index. `Pool::whatprovides` reads the same testcase dependency format as `pkg2data`; `ExpandRequest::from_args` reads OBS build arguments. Package and repository IDs are pool-local. Metadata functions operate on bytes; the ordering of dependencies and the spelling of metadata lines can affect rebuild decisions.

The port fails closed instead of keeping partially read `.solv` caches. A caller can regenerate a rejected cache from binaries. The scheduler does not use repositories requiring modules or download-on-demand, and header import rejects `.obsbinlnk` rather than silently omitting those packages. See the [differential registry](difftest/known-differences.toml) for tested differences.

The integration tests map the upstream expansion fixtures to `tests/expander.rs` and the cycle and diff-depth fixtures to `tests/graph_meta.rs`. `tests/repository.rs` covers the cache and header-import contract. Run both crates with `cargo test --locked -p obsr-solv-sys -p obsr-solv`. See [difftest](difftest/README.md) for the five-distribution corpus and oracle.
