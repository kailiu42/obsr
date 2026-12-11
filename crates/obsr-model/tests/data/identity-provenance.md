# Identity XML fixtures

The upstream source is `openSUSE/open-build-service` at
`d0db5019b21101973cd2024a11ad0dc3c11525c8` (GPL-2.0). Upstream material is
used only in these tests.

| Fixture | Source |
| --- | --- |
| `upstream/samples/user.xml` | `docs/api/api/user.xml`, copied verbatim |
| `upstream/samples/group.xml` | `docs/api/api/group.xml`, copied verbatim |
| `upstream/samples/person_subaccount.xml` | `src/api/test/functional/person_controller_test.rb`, lines 310–315, extracted XML literal |
| `obsr/person_collection.xml` | Assembled using `src/api/app/controllers/search_controller.rb` for the envelope and pre-pagination count, `docs/api/api/user.xml` for the first entry, and `src/api/test/functional/search_controller_test.rb`, lines 127–136, for the second entry. There is no collection schema; each child is checked against `user.rng`. |
| `obsr/person_admin.xml` | Synthetic admin response based on `src/api/app/views/models/_user.xml.builder`, lines 4–22. The builder emits `ignore_auth_services`, but `user.rng` does not allow it, so this sample is exempt from schema validation. |

`user.rng` and `group.rng` are copied from `docs/api/api/` at the same commit.
