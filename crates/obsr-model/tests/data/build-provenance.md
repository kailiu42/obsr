# Build XML fixture provenance

Upstream OBS fixtures come from `openSUSE/open-build-service@d0db5019b2`
(GPL-2.0). The osc fixtures come from
`openSUSE/osc@5471c710af05139f9e39b2fad3b43e425629e69f` (GPL-2.0-or-later).
These files are used only in contract tests.

| `upstream/samples/` file | Pinned upstream path | Schema or exception |
|---|---|---|
| `buildresult.xml` | `docs/api/api/buildresult.xml` | `buildresult.rng` |
| `build_result.xml` | `src/api/spec/fixtures/files/build_result.xml` | `buildresult.rng` |
| `osc-result.xml` | osc `tests/results_fixtures/result.xml` | `buildresult.rng` |
| `osc-result-dirty.xml` | osc `tests/results_fixtures/result-dirty.xml` | RNG omits the backend's `result@details`; checked against the wire contract instead. |
| `buildstatus.xml` | `docs/api/api/buildstatus.xml` | `buildstatus.rng`; its historical `repository-code` restriction does not describe all real package status codes. |
| `buildhistory.xml` | `docs/api/api/buildhistory.xml` | `buildhistory.xsd` |
| `jobhistory.xml` | `src/api/spec/fixtures/files/jobhistory.xml` | No schema; BSXML `$jobhistlist` and `$jobhist`. Preserves the legacy fixture's `code="succeed"`. |
| `workerstatus.xml` | `docs/api/api/workerstatus.xml` | No schema; BSXML `$workerstatus`. D13/B7 unpartitioned golden: one unnamed partition, no worker address/port. |
| `worker_status_response.xml` | `src/api/spec/fixtures/files/worker_status_response.xml` | No schema; second unpartitioned `$workerstatus` golden. |
| `keyinfo.xml` | `src/api/spec/cassettes/ImageTemplates/branching/branch_Kiwi_image_template.yml:968–995` | No schema; BSXML `$keyinfo`. YAML block indentation removed; armored public key and attribute values unchanged. |
| `keyinfo-empty.xml` | `src/api/spec/cassettes/Comments/answering_comments.yml:107` | No schema; decoded YAML response body. |

OBSR-authored samples under `obsr/`:

| File | Source of the wire contract |
|---|---|
| `binarylist.xml` | `src/backend/BSXML.pm:1131–1140` (`$binarylist`) and `src/backend/bs_repserver` (`getbinarylist`, `getbinarylist_repository`). Covers optional MD5, a file larger than 4 GiB, and distinct empty, omitted, and zero metadata. No standalone schema. |
| `resultlist-views.xml` | `docs/api/api/buildresult.rng` permits interleaved statuses, binary lists, and summary. Validated against that RNG. |
| `resultlist-backend.xml` | `src/backend/BSXML.pm:728–752,1131–1200` (`$buildstatus`, `$binarylist`, `$resultlist` and nested definitions). The RNG omits the legacy/internal status fields and backend extensions including `retryafter`, `details`, `scmsync`, `scminfo`, `info`, `stats`, and `binary@md5`; the older RNG is not applied. |
| `buildhistory-duration.xml` | `src/backend/BSXML.pm:834–844` (`$buildhist`) includes `entry@duration`, which the older XSD does not allow. |
| `jobhistlist-project.xml` | `src/backend/BSXML.pm:1043–1070` and `src/backend/bs_repserver` (`getjobhistory_project`). Covers project-wide `repository` and `arch`, and how `BSFileDB.pm` leaves missing values as empty slots in persisted job histories (e.g. jobs built by `BSSched/BuildJob/DeltaRpm.pm`). No schema. |
| `workerstatus-backend.xml` | `src/backend/BSXML.pm:974–1031` and `src/backend/bs_repserver` (`workerstatus`). Covers named partitions, worker URI and worker states absent from the public unpartitioned samples. No schema. |
| `keyinfo-certificate.xml` | `src/backend/BSXML.pm:2140–2172` (`$keyinfo`) and the SSL example in `src/api/spec/controllers/webui/projects/signing_keys_controller_spec.rb:41–51`; the PEM is the public test certificate from `src/backend/t/data/0023/cert.crt` (GPL-2.0). No schema. |
| `publishedpath.xml`, `publishedpath-path-only.xml` | `src/backend/BSXML.pm:2123–2130` (`$publishedpath`) and `src/backend/bs_srcserver:6154–6227` (`published_path`). Covers a medium with both path and URL, and a repository with only a path. No schema. |
| `published-repo-status.xml`, `published-repo-status-unknown.xml` | `src/backend/BSXML.pm:728–752` (`$buildstatus`) and `src/backend/bs_repserver:3997–4006` (`published_status`). Covers a failed publication with details, timestamps and publication ID, and `unknown` when no publication record exists. `buildstatus.rng` requires `package`, which repository responses omit. |
| `build-repo-status.xml`, `build-repo-status-finished.xml` | `src/backend/BSXML.pm:728–752` (`$buildstatus`) and `src/backend/bs_repserver:371–384` (`getrepositorystatus`). Covers an in-progress build marked dirty and a finished build with no dirty flag. `buildstatus.rng` requires `package`, which repository responses omit. |
