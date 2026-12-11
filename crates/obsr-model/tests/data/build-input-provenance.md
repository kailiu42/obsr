# Build input XML fixture provenance

Copied files under `upstream/samples/` are from `open-build-service@d0db5019b2`
(GPL-2.0), unchanged and used only in tests.

| Sample | Upstream path | Schema check |
| --- | --- | --- |
| `buildinfo.xml` | `src/backend/t/data/0360/result/tc01` | No upstream schema; `src/backend/BSXML.pm` (`$buildinfo`) defines the contract. |
| `buildinfo-finished-job.xml` | `src/backend/t/data/0018/jobs/devel:languages:perl::perl-Test-Finished-Package` | No upstream schema. This archived scheduler fixture predates the current `$buildinfo` layout and retains `arch`, `readytime`, and `code` attributes plus `project`, `package`, and `repository` children. Its `:status` sibling is a separate `jobstatus` document, not a buildinfo sample. |
| `constraints.xml` | `docs/api/api/constraints.xml` | `constraints.rng`, including `obs.rng`. |

OBSR-authored goldens under `obsr/`:

- `buildinfo-all-fields.xml`: covers the full modern `$buildinfo` definition,
  including internal and obsolete fields omitted by the public endpoint golden.
  The `_obsrepositories` path with an empty repository is emitted by
  `src/backend/BSSched/BuildJob/Docker.pm` and is not an ordinary project name.
- `constraints-interleaved.xml`: covers the interleaved clause and hardware
  orders permitted by `constraints.rng`, independent ordered overrides, sized
  `memoryperjob`, a `jobs` requirement, and explicit `exclude="false"`.
