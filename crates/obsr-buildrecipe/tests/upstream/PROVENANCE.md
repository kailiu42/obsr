# obs-build test provenance

The compatibility reference is [obs-build 20261204][], commit
`a1d70618b41ab5bc2f31985ae20d9af106060745`. The adapted inputs and
assertions retain the upstream licensing terms (GPL version 2 or 3);
see upstream [COPYING][] and the notices in `Build.pm` and `Build/`.

| obs-build source | Rust test | Assertions |
| --- | --- | ---: |
| `t/expression.t` | `upstream_expression.rs` | 45 |
| `t/macros.t` | `upstream_macros.rs` | 40 |
| [`t/parse_spec.t`][] | `upstream_parse_spec.rs` | 16 |
| `t/conflicts.t` | `upstream_expand.rs::conflicts` | 17 |
| `t/determinism.t` | `upstream_expand.rs::determinism` | 1 |
| `t/filerequires.t` | `upstream_expand.rs::filerequires` | 12 |
| `t/obsoletes.t` | `upstream_expand.rs::obsoletes` | 9 |
| `t/ordep.t` | `upstream_expand.rs::ordep` | 4 |
| `t/recommends.t` | `upstream_expand.rs::recommends` | 5 |
| `t/recommendsforchoices.t` | `upstream_expand.rs::recommendsforchoices` | 4 |
| `t/requires.t` | `upstream_expand.rs::requires` | 20 |
| `t/richdeps.t` | `upstream_expand.rs::richdeps` | 47 |
| `t/supplements.t` | `upstream_expand.rs::supplements` | 7 |

The expansion tests share an Intrepo fixture loader in place of
`t/testlib.pm`. Assertions compare successful package lists or concrete
diagnostics. The Perl oracle is not required to replay these tests.

[obs-build 20261204]: https://github.com/openSUSE/obs-build/tree/a1d70618b41ab5bc2f31985ae20d9af106060745
[COPYING]: https://github.com/openSUSE/obs-build/blob/a1d70618b41ab5bc2f31985ae20d9af106060745/COPYING
[`t/parse_spec.t`]: https://github.com/openSUSE/obs-build/blob/a1d70618b41ab5bc2f31985ae20d9af106060745/t/parse_spec.t

## Changelog conversion

The backend does not run `changelog2spec`. The worker invokes the upstream
`build-recipe`, which still runs that tool in the build root; its separate
`changelog2spec.t` suite is not a `Build::Rpm::parse` test.
