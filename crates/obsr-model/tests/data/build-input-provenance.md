# Build input XML fixture provenance

Copied files under `upstream/samples/` are from `open-build-service@d0db5019b2`
(GPL-2.0), unchanged and used only in tests.

| Sample | Upstream path | Schema check |
| --- | --- | --- |
| `buildinfo.xml` | `src/backend/t/data/0360/result/tc01` | No upstream schema; `src/backend/BSXML.pm` (`$buildinfo`) defines the contract. |
| `buildinfo-finished-job.xml` | `src/backend/t/data/0018/jobs/devel:languages:perl::perl-Test-Finished-Package` | No upstream schema. This archived scheduler fixture predates the current `$buildinfo` layout and retains `arch`, `readytime`, and `code` attributes plus `project`, `package`, and `repository` children. Its `:status` sibling is a separate `jobstatus` document, not a buildinfo sample. |

OBSR-authored goldens under `obsr/`:

- `buildinfo-all-fields.xml`: covers the full modern `$buildinfo` definition,
  including internal and obsolete fields omitted by the public endpoint golden.
  The `_obsrepositories` path with an empty repository is emitted by
  `src/backend/BSSched/BuildJob/Docker.pm` and is not an ordinary project name.
- `buildinfo-mixed-hdrmd5.xml`: reuses the build target, `example-lib` binary
  and checksum, and preinstall image filename and `rpm` entry from
  `buildinfo-all-fields.xml`. The extra dependencies and distinct container
  checksum are synthetic; `container:base` follows the naming used in
  `crates/obsr-backend/tests/buildinfo.rs`. The image omits `hdrmd5` despite
  the checksum-like suffix in its filename. The test supplies a separate
  synthetic image checksum for the round trip that covers the present case.

These frozen XML fixtures verify the shared model's wire contract offline.
They do not run Python `osc` against OBSR or establish online compatibility.
