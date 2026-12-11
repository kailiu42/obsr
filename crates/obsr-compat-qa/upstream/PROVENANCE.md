# Upstream OBS API contracts

`api/` contains the unmodified `.rng`, `.xsd`, and `.xml` files from
[`docs/api/api/`][files] at the commit in `UPSTREAM_REF`. The same pin is used
to start the upstream oracle. That commit pins `src/backend/build` (obs-build)
to `1fe25db5f64c31878f8fc9094c009d3f8e085251`.

The Open Build Service contributors license OBS under
`GPL-2.0-only OR GPL-3.0-only` (see the upstream [package metadata][spec]).
`COPYING` is included verbatim from that commit. These files are loaded as
test data and are not embedded in the harness binary.

To refresh, select a new commit in `UPSTREAM_REF`, run
`scripts/sync-upstream-api.sh /path/to/open-build-service` from the crate
directory, and review schema, scenario, and baseline changes together.
The sync script reads Git blobs and does not change the source checkout.

[files]: https://github.com/kailiu42/open-build-service/tree/d0db5019b21101973cd2024a11ad0dc3c11525c8/docs/api/api
[spec]: https://github.com/kailiu42/open-build-service/blob/d0db5019b21101973cd2024a11ad0dc3c11525c8/dist/obs-server.spec
