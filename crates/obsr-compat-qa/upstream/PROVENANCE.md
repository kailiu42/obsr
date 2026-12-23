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

## E2E build root

`e2e/fixtures/base/prjconf` is a minimal spec-build configuration, informed by
the [Leap 16.0 project configuration][leap-config]. `rpms.lock` contains the
x86_64 and noarch dependency closure of the packages listed in that file,
resolved from the [Leap 16.0 OSS repository][leap-oss] with zypper in the
digest-pinned Leap 16.0 container. Its columns are NEVRA, repository-relative
path, and SHA-256. Packages are signed by the openSUSE or SUSE keys in
`e2e/fixtures/base/keys/`, taken from that container's rpm keyring. The lock
was resolved on 2026-12-13; the repository can remove superseded RPMs.
The harness downloads the locked RPMs directly from the [Leap OSS CDN][leap-cdn]
by default. If a download returns HTTP 404, check the reported final URL and
confirm the RPM is missing from the CDN before refreshing the lock. Refresh
with `e2e/scripts/refresh-base-lock.sh` and review package and signing-key
changes. The refresh resolves against the current repository, not a historical
snapshot.

[leap-config]: https://api.opensuse.org/public/source/openSUSE:Leap:16.0/_config
[leap-oss]: https://download.opensuse.org/distribution/leap/16.0/repo/oss/
[leap-cdn]: https://downloadcontentcdn.opensuse.org/distribution/leap/16.0/repo/oss/

[files]: https://github.com/kailiu42/open-build-service/tree/d0db5019b21101973cd2024a11ad0dc3c11525c8/docs/api/api
[spec]: https://github.com/kailiu42/open-build-service/blob/d0db5019b21101973cd2024a11ad0dc3c11525c8/dist/obs-server.spec
