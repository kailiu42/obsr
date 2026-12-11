# Source and instance XML samples

These files are test fixtures only. Paths in the tables are relative to the
pinned upstream repository. Documentation samples and `osc` fixtures are
copied byte-for-byte; cassette extracts remove only the YAML literal block
indent.

## Open Build Service

Source: `open-build-service` at `d0db5019b21101973cd2024a11ad0dc3c11525c8` (GPL-2.0).

| Local sample under `upstream/samples/` | Upstream source |
| --- | --- |
| `about.xml` | `docs/api/api/about.xml` |
| `architecture.xml` | `docs/api/api/architecture.xml` |
| `configuration.xml` | `docs/api/api/configuration.xml` |
| `directory.xml` | `docs/api/api/directory.xml` |
| `directory_filelist.xml` | `docs/api/api/directory_filelist.xml` |
| `link.xml` | `docs/api/api/link.xml` |
| `projects.xml` | `docs/api/api/projects.xml` |
| `revisionlist.xml` | `docs/api/api/revisionlist.xml` |
| `revisionlist-control-comment.xml` | Output from the pinned `XML::Structured::XMLout($BSXML::revisionlist, …)`, applying `BSUtil::str2utf8xml` to a synthetic revision comment exactly as `src/backend/bs_srcserver` does. The input comment contains NUL, VT, an ampersand, literal `&#x1;`, and DEL. |
| `status.xml` | `docs/api/api/status.xml` |
| `status_ok.xml` | `docs/api/api/status_ok.xml` |
| `directory-linked.xml` | `src/api/spec/cassettes/BranchPackage/_branch/package_with_UpdateProject_attribute/creates_home_tom_branches_BaseDistro_Update_project.yml`, lines 532–535 |
| `directory-service-failed.xml` | `src/api/spec/cassettes/Webui_PackageController/GET_show/with_a_package_that_has_a_broken_service/1_2_2_1.yml`, lines 148–153 |
| `revisionlist-history.xml` | `src/api/spec/cassettes/PublicController/GET_source_file_history/with_history_limited_to_1/1_12_2_1.yml`, lines 184–191 |

## osc

Source: `osc` at `5471c710af05139f9e39b2fad3b43e425629e69f` (GPL-2.0-or-later).

| Local sample under `upstream/samples/` | Upstream source |
| --- | --- |
| `directory-after-commit.xml` | `tests/commit_fixtures/testSimple_cfilesremote` |
| `directory-commit-missing-sha.xml` | `tests/commit_fixtures/testSimple_missingfilelistwithSHAsum` |
| `directory-commit-missing.xml` | `tests/commit_fixtures/testSimple_missingfilelistwithSHA` |
| `directory-commit-request.xml` | `tests/commit_fixtures/testSimple_lfilelistwithSHA` |
| `directory-osc-expanded.xml` | `tests/commit_fixtures/testExpand_expandedfilesremote` |
| `directory-osc-working-copy.xml` | `tests/commit_fixtures/osctest/allstates/.osc/_files` |

## Schema differences

The upstream `directory.xsd` requires entries before link or service metadata.
The upstream `directory_filelist.xml`, the `directory-linked.xml` cassette and
`directory-osc-expanded.xml` instead put `<linkinfo>` before `<entry>`, as
`src/backend/BSXML.pm` does. The backend also supports `linkinfo@missingok`
and emits `<serviceinfo><error>` instead of the XSD's `serviceinfo@error`.
`bs_srcserver` emits `directory@error` for a commit with missing files, and
`osc` stores `entry@skipped` in its working copy; neither is in the XSD.
Those fixtures test the actual wire or working-copy content without XSD
validation. The remaining samples are validated against the unmodified
upstream schemas.

Additional inline contract cases in `xml_source.rs` exercise the published
schemas and internal fields. Unschemaed cases use the directory, status and
configuration structures in `src/backend/BSXML.pm`, the Rails status writer
`src/api/app/views/status.xml.builder`, and the alternate `_link` truth value
accepted by `src/backend/BSVerify.pm`.
