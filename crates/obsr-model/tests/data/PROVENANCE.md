# OBS XML test data

The files in `upstream/schema/` are byte-for-byte copies from
[open-build-service `d0db5019b21101973cd2024a11ad0dc3c11525c8`](https://github.com/kailiu42/open-build-service/tree/d0db5019b21101973cd2024a11ad0dc3c11525c8/docs/api/api),
using `docs/api/api/<filename>` as the original path. See the upstream
[`COPYING`](https://github.com/kailiu42/open-build-service/blob/d0db5019b21101973cd2024a11ad0dc3c11525c8/COPYING)
(GPL-2.0). `obs.rng` is shared by the schemas that include it. No local schema
was written to replace a missing or conflicting upstream contract.

The `*-provenance.md` files record sample origins and explain fixture-specific
exceptions to schema validation. Upstream samples and schemas are used only
by the test suite.

The upstream attribute samples `attrib.xml`, `attrib_type.xml`, and
`attribute_namespace_meta.xml` come from `docs/api/api/` at the same revision.
`obsr/attributes.xml` is a focused collection fixture based on the package and
binary scope in upstream `src/api/test/functional/attributes_test.rb`, the
renderer in `src/api/app/models/concerns/has_attributes.rb`, and the collection
and binary declarations in `src/backend/BSXML.pm`. The collection and its
binary entries are not described by `attrib.xsd`.
