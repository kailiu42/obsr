# Upstream OBS source fixtures

## Source checksums

`srcmd5.json` contains deduplicated observations from
`kailiu42/open-build-service@d0db5019b21101973cd2024a11ad0dc3c11525c8`.
Paths in each row are relative to `src/api/spec/cassettes/`.

To regenerate, select cassettes with `rg -l 'xsrcmd5=' src/api/spec/cassettes`.
Parse XML fragments from the recorded bodies:

1. Collect `linkinfo` triples (`srcmd5`, `lsrcmd5`, `xsrcmd5`) with all three
   checksums present. Sort and deduplicate the triples.
2. Collect `directory` checksums and their complete `entry` lists. Exclude
   empty lists, lists lacking file checksums, expanded checksums found in step
   1, and listings with service metadata. Sort entries by filename; sort and
   deduplicate the resulting `(srcmd5, entries)` pairs.
3. Retain the first cassette (lexicographic path order) for each unique case.
   Store `[manifests, expansions]` as JSON with one observation per line.

Expected checksums come from the upstream XML attributes. No OBSR hash
implementation is used when generating the recorded values.

## Source commit version and vrev

`commitinfo/` contains commit sequences and the resulting history fields from
`kailiu42/open-build-service@d0db5019b21101973cd2024a11ad0dc3c11525c8` and
`openSUSE/obs-build@20261204` (`a1d70618b41ab5bc2f31985ae20d9af106060745`).
Three spec inputs come from the pinned OBS tree:

| Fixture | Upstream path |
| --- | --- |
| `upstream-testpack/TestPack.spec` | `src/api/test/fixtures/backend/source/home:Iggy/TestPack/TestPack.spec` |
| `upstream-pack/pack.spec` | `src/api/test/fixtures/backend/source/buildtime_service_source/pack.spec` |
| `upstream-factory-package/factory_package.spec` | `src/api/spec/fixtures/files/factory_package.spec` |

The opening comment in `pack.spec` has its trailing space removed.
Other inputs are small specs, configs, and source trees written for these
scenarios. Each `input.json` names the package, optional project config, and
optional same-project setup packages. Each commit's `files` object maps the
complete set of package filenames to fixture basenames; omitting a filename
removes it. `expanded_vrev` is an extra assertion for a link revision, not an
input to its vrev calculation. `expected.json` lists the primary package's
`version` and `vrev` strings (or `null`) in commit order.

From the repository root, run `crates/obsr-source/oracle/regen-golden.sh`. The
default container build fetches the pinned upstream sources. The container runs
offline with read-only fixture access. For a host run, use Perl with `XML::Parser`
and set both `OBS_CHECKOUT` and `OBS_BUILD_CHECKOUT` to clean checkouts at the pins
above. The oracle extracts and executes the upstream `findfile`, `getcommitinfo`,
known/unknown transition, and simple link expansion code. It writes and reads
temporary `.rev` files with upstream `BSFileDB`. No OBSR code computes these
expected values.

The PostgreSQL replay enables Spec parsing explicitly; production still follows
the recipe-type feature gate. `_project` uses project config storage in OBSR,
so only `_pattern` is replayed as a special package. OBSR does not expand the
not-yet-inserted upload revision during the second insert of an autocommit.
Spec input over the parser budget, or a version containing NUL or invalid UTF-8,
is treated as unparsed; the upstream oracle does not enforce those limits.
OBSR compares vrev tails as exact decimal strings rather than reproducing
Perl's possible floating-point rounding for numbers greater than 2^53.

## SCM sync revisions

`scmsync_pg.rs` pins the tree digests emitted by the upstream OBS backend image
`registry.opensuse.org/obs/server/unstable/containers/containers/openbuildservice/backend@sha256:5402041cd9d6d9c086de29dacc2736302d75bbb837263bce93988cfbc073c7b7`.
In that image, run Perl with `-I/usr/lib/obs/server`. Hash the literal source
bytes from `package_sync_publishes_ordinary_history` with `Digest::MD5::md5_hex`
and pass the name-to-digest map to `BSSrcrep::calcsrcmd5`. For the project link,
serialize `{package => "stable"}` with `BSUtil::toxml` and `$BSXML::link`, then
hash that representation as a single `_link` entry using the same function.
