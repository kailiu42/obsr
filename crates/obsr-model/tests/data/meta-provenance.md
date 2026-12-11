# Project and package metadata fixture provenance

The `upstream/samples/` XML files below are unmodified upstream fixtures used
only by the `xml_meta` integration tests.

| Sample | Upstream path |
|---|---|
| `project-api.xml` | OBS `docs/api/api/project.xml` |
| `project-backend.xml` | OBS `docs/api/backend/project.xml` |
| `project-dod.xml` | OBS `src/api/spec/fixtures/files/project_with_dod.xml` (identical to `src/api/test/fixtures/backend/download_on_demand/project_with_dod.xml`) |
| `project-dod-several.xml` | OBS `src/api/test/fixtures/backend/download_on_demand/project_with_several_dod.xml` |
| `project-dod-none.xml` | OBS `src/api/test/fixtures/backend/download_on_demand/project_without_dod.xml` |
| `package-api.xml` | OBS `docs/api/api/package.xml` |
| `package-backend.xml` | OBS `docs/api/backend/package.xml` |
| `package-osc.xml` | osc `tests/commit_fixtures/osctest/simple/.osc/_meta` |

- OBS: [`openSUSE/open-build-service@d0db5019b21101973cd2024a11ad0dc3c11525c8`](https://github.com/openSUSE/open-build-service/tree/d0db5019b21101973cd2024a11ad0dc3c11525c8), GPL-2.0.
- osc: [`openSUSE/osc@5471c710af05139f9e39b2fad3b43e425629e69f`](https://github.com/openSUSE/osc/tree/5471c710af05139f9e39b2fad3b43e425629e69f), GPL-2.0-or-later.

`project-api.xml` is a negative fixture: `project.rng` permits
`repository@name="kde4:factory"`, but `src/backend/BSVerify.pm`'s `verify_repoid`
rejects colons. The project DTO applies the approved `RepoName` rules rather
than rewriting the upstream sample or accepting the obsolete repository name.

`package-backend.xml` round-trips without `package.rng` validation because
BSXML's `$pack` allows top-level `enable` and `disable` elements that the API
schema does not describe. The inline backend cases additionally exercise
`$pack` access rules and `$proj`/`$repo` metadata (`config`, `remoteproject`,
`base`, `status`, and `crosshostarch`), also outside the API schemas.
The inline API contract cases exercise order-sensitive combinations allowed
by `project.rng`, `package.rng`, and their shared `obs.rng`.
