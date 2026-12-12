# Source API fixtures

The `project-*` and `package-*` cases use the supported subset of the
metadata shapes in [OBS `d0db5019b21101973cd2024a11ad0dc3c11525c8`][obs]
(`docs/api/api/project.xml`, `docs/api/api/package.xml`). The package
title and description come from [osc `5471c710af05139f9e39b2fad3b43e425629e69f`][osc]
(`tests/commit_fixtures/osctest/simple/.osc/_meta`). The goldens apply the
order from OBS's project and package XML builders to local test names and
references. Schema validation checks the original XML; decoded DTO
comparison ignores indentation, attribute order, and empty-element spelling
without reordering children.

The osc checkout/commit test uses `../obsr-osc-core/tests/data/store/upstream/deletefile/`
(relative to the `crates/obsr-api` crate) directly. `_files`, `foo`, `merge`, and
`nochange` are the unmodified contents of `tests/deletefile_fixtures/osctest/already_deleted/.osc`
at the pinned osc revision. The expected `srcmd5` comes from `_files`, not the
service. The empty tree has the MD5 of zero bytes.

The response tests use the unmodified OBS schemas from `obsr-model` where
they describe the endpoint. The published `directory.xsd` omits `@error`
on a `missing` directory. Link listings follow the schema's order (entries
before `<linkinfo>`). The published `revisionlist.rng` describes source history,
not standalone write receipts or meta/prjconf history. The latter include
`vrev=""` and `<version></version>` in the upstream p1 recordings; the schema
requires a non-negative integer for `vrev`. Those tests check the original XML
for well-formedness with `xmllint` and separately assert the actual wire fields
and order. The Rails and backend success receipts are compared byte for byte
against the upstream p1 recordings for package metadata creation and project
configuration writes, respectively. The empty `<services/>` response has no
corresponding schema in the model fixtures.

[obs]: https://github.com/openSUSE/open-build-service/tree/d0db5019b21101973cd2024a11ad0dc3c11525c8
[osc]: https://github.com/openSUSE/osc/tree/5471c710af05139f9e39b2fad3b43e425629e69f
