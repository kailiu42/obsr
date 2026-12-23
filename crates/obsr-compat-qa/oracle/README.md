# Local upstream OBS oracle

`up.sh` fetches the Git commit in [`UPSTREAM_REF`](../upstream/UPSTREAM_REF)
with its pinned submodule into `target/compat-oracle/open-build-service/`.
It uses the pinned checkout's development Compose stack, builds the frontend,
seeds MariaDB with `dev:bootstrap`, then waits for anonymous `/about` and
authenticated `/source` and `/source?deleted=1` to return 200. The latter
checks that requests can reach the backend, not just the frontend database.
The frontend uses the upstream Procfile commands via Bundler and the image's
Ruby, so the pinned Ruby-specific binstub shebangs do not prevent startup
when the upstream image updates Ruby.

For Arch, the backend and worker use a read-only overlay of the pinned
`build-pkg-arch` with
[obs-build's bootstrap fix](https://github.com/openSUSE/obs-build/commit/b78c4169042a4a9bf398ec3df63ae9dca8077794).
The initial local `pacman -U` installs the seed before the `alpm` account
exists. The overlay handles that bootstrap step without changing the OBS
checkout, the Arch seed, or the project configuration. `images.json`
records the overlay's `obs_build_arch_sha256`.

Use a disposable development machine or CI runner with Bash, Git, GNU
`timeout`, curl, jq, a local Docker Engine, and Docker Compose v2.24.4 or later
(`!override` and `!reset` support). Use a non-root account with permission to
use the engine; the frontend build uses your UID for its bind mount. The
upstream worker container is privileged. Use Docker Engine 28 or later on
shared networks: [older engines may expose loopback-published ports to the
local network](https://docs.docker.com/engine/network/port-publishing/).

Only `127.0.0.1:3000` is published. MariaDB, memcached, and the frontend's
mail preview port are not published. `Admin` / `opensuse` is the upstream
development seed, not a credential to use on other targets. After backend
readiness, the oracle seeds `alice` and `bob` with the same disposable password
and the public names and emails from the kind realm. The disposable MariaDB uses
`READ COMMITTED` so that project cleanup sees log entries committed by the
background job while the project is being deleted.

The web process reads uncached state and runs configuration writes and project
log inserts inline. Clock and delayed jobs run outside the web process and can
still insert logs concurrently. The project destroy transaction locks the
project row before cleaning up associations so a late insert cannot recreate a
log between cleanup and project deletion. The backend exposes the development
signer's global public key. `home:alice` has a signing key so restoring key
enforcement after P2 does not introduce extra key revisions in P1 subprojects.

From the repository root:

```sh
crates/obsr-compat-qa/oracle/up.sh
# Run the compatibility harness against --target upstream.
bash crates/obsr-compat-qa/oracle/check-project-delete.sh
crates/obsr-compat-qa/oracle/down.sh
```

The deletion check requires a running disposable oracle. It pauses a temporary
project's DELETE before and after log cleanup, and verifies that an insert from
a second database connection waits for the project lock and then fails the
foreign key check. DELETE must return HTTP 200 and the deleted project must no
longer be accessible. The check removes its triggers and fixtures on exit.

Run `down.sh` even if startup fails. It removes the Compose project and
its volumes. Service logging is disabled, the Rails log directory and the
seeded MariaDB working copy use tmpfs, and teardown never exports Compose
logs. The checkout, bootstrap logs, and `images.json` remain in the
ignored target directory. Registry images follow the upstream Compose tags;
`images.json` records the digest for each service actually started. For the
locally built frontend it records the content-addressed image ID instead of
a registry digest.

For `p2-source` set `OBSR_COMPAT_P2_SOURCE=1` before startup. The service
chain downloads the same commit-pinned HTTPS archive as OBSR. `services.sh`
installs the missing service RPMs into the backend container only, checking the
locked SHA-256 values and RPM signatures. The cache is
`target/compat-oracle/rpms/`; if a repository retires a package, supply the
matching archive there or review a new lock and recordings together.
`images.json` includes the five installed service package versions.

To reuse an existing local build of the pinned frontend, set
`OBSR_COMPAT_FRONTEND_IMAGE` to its local image name. This skips the build
and pulls; all the other images must already be available locally.

For a compatible non-Docker provider, set `OBSR_COMPAT_COMPOSE` (for example
`podman compose`) and use the same settings for both scripts. It is split
into words, not interpreted as shell syntax. Set `OBSR_COMPAT_ENGINE` if
the executable for inspecting containers and images differs from the first
word of the Compose command. Alternate providers must honor the port merge
tags; do not remove the override to work around missing support.
