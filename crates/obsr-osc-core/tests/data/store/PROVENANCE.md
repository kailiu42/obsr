# osc working-copy fixtures

Pinned to [osc `5471c710af05139f9e39b2fad3b43e425629e69f`](https://github.com/openSUSE/osc/tree/5471c710af05139f9e39b2fad3b43e425629e69f).
The upstream fixtures are distributed under osc's GPL-2.0-or-later license.
Each directory below contains the contents of `.osc`, without the containing
working directory:

| Fixture | Source under upstream `tests/` |
| --- | --- |
| `commit` | `commit_fixtures/osctest/branch/.osc` |
| `update` | `update_fixtures/osctest/services/.osc` |
| `deletefile` | `deletefile_fixtures/osctest/already_deleted/.osc` |
| `difffile` | `difffile_fixtures/osctest/remote_simple/.osc` |
| `repairwc` | `repairwc_fixtures/osctest/buildfiles/.osc` |
| `project` | `project_package_status_fixtures/osctest/.osc` |

`collision` follows `test_store.py::TestStore::test_migrate_10_20_sources_file`.
`legacy`, `project-no-version`, and `scm` vary the copied fixtures to exercise
0.x, unversioned projects, and SCM-managed packages respectively. The script
records these inputs and produces `v2/` by opening each copy with the pinned
Python `osc.obs_scm.Store`. Git does not store empty `sources` directories;
the Rust test asserts their existence separately.

To regenerate, run `sh regen-v2.sh` with authenticated `gh` and an interpreter
with osc's Python dependencies installed (`OSC_PYTHON` can name that interpreter).
The integration tests use only the checked-in files; Python is not used in CI.

The Tier1 command tests also use source trees and HTTP response transcripts in
`../upstream-wc/`: `addfile_fixtures`, `commit_fixtures`, `deletefile_fixtures`,
`difffile_fixtures`, `project_package_status_fixtures`, `results_fixtures`, and
`update_fixtures` come from the corresponding upstream `tests/` directories at
the same revision under GPL-2.0-or-later. The command-line scenarios under
`crates/obsr-osc/tests/scenarios/` use this same Python osc revision as their
oracle.

`commit_fixtures/testAddedMissing_cfileslocal` is the remote response with the
skip marker preserved, as done by Python osc's `Package.commit`.
