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
