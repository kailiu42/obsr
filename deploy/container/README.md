# OBSR service images

Build from the repository root with a running Docker daemon and Buildx, or
with Podman using Buildah 1.38 or newer. The service image examples target
Linux amd64, matching CI and GHCR. Cold builds need registry and package
repository access (Docker Hub, SUSE, Rust, plus npm for `webui`,
openSUSE:Tools for `worker`, `pod-worker`, and `source-services`, and openSUSE
Backports for `source-services`). Node.js 24 and pnpm 12.29.0 are installed
inside the asset build stage; no host Node.js, pnpm, or prebuilt frontend
assets are needed.

Pass `OBSR_GIT_COMMIT` as a build argument: it must be the first 12
lowercase hexadecimal characters of the checkout's `HEAD`. Builds reject
a missing or malformed value. CI and the kind build script supply it
automatically; it identifies the commit, not uncommitted edits.

```sh
revision=$(git rev-parse HEAD)
git_commit=$(printf '%.12s' "$revision")
tag=dev-$git_commit
for target in admin backend publisher api mcp webui service-runner source-services planner; do
  image=ghcr.io/kailiu42/obsr-$target:$tag
  docker buildx build --platform linux/amd64 --load -f deploy/container/Containerfile \
    --build-arg "OBSR_GIT_COMMIT=$git_commit" --target "$target" -t "$image" .
  deploy/container/smoke.sh docker "$image" "obsr-$target"
done

podman build --platform linux/amd64 -f deploy/container/Containerfile --target admin \
  --build-arg "OBSR_GIT_COMMIT=$git_commit" -t "localhost/obsr-admin:$tag" .
deploy/container/smoke.sh podman "localhost/obsr-admin:$tag" obsr-admin
```

Build and smoke-test the worker targets separately from the service images.
The `worker` target is published as a GHCR candidate; `pod-worker` is not
published by the Images workflow:

```sh
for target in worker pod-worker; do
  podman build -f deploy/container/Containerfile --target "$target" \
    --build-arg "OBSR_GIT_COMMIT=$git_commit" -t "obsr-$target:$tag" .
  deploy/container/smoke.sh podman "obsr-$target:$tag" "obsr-$target"
done
```

Use `worker` for the existing DaemonSet and host worker. The `pod-worker`
target contains the pinned OBS build tools, but not QEMU or nested Podman.
It provides `/usr/local/bin/obsr-worker` for both the dedicated controller and
its build Jobs. Push it to the configured registry and set `podWorker.image.digest`
to the published manifest digest; do not deploy this target by mutable tag alone.

The openSUSE:Tools repository can retire old builds. If a pinned URL
returns 404, select a matching `build` and `build-mkbaselibs` release from
the same repository and distribution. Verify the repository signing key
fingerprint against the trusted project key, check both RPM signatures
with `rpmkeys --checksig --verbose`, then compute `sha256sum` for both
packages. Update `version` and both RPM digests together in the `worker-obs-build`
stage of `Containerfile`. Review any key rotation separately; do not
replace the trusted key digest just to make a build pass. Run the build
and smoke commands above before submitting the pin update.

The Base images workflow checks the shared worker and `source-services`
openSUSE:Tools and Backports pins daily at 03:47 Asia/Shanghai. It downloads
the pinned `noarch` and `x86_64` binary RPMs, source RPMs and repository
keys, and reports which files are unavailable or no longer match their
SHA-256 pins. Run the same check from the repository root:

```sh
bash deploy/container/rpm-pins.sh check
```

If a pin fails, follow the signature verification and pin update steps
for the affected image. The daily check does not update pins or replace
the build's RPM signature checks.

To load the Docker-built admin image and exercise the migration Job in a
restricted namespace, follow the [kind setup](../kind/README.md), then run:

```sh
deploy/kind/obsr-kind.sh load-image "ghcr.io/kailiu42/obsr-admin:$tag"
deploy/kind/obsr-kind.sh image-smoke "ghcr.io/kailiu42/obsr-admin:$tag"
```

To build and serve only the Web UI locally:

```sh
revision=$(git rev-parse HEAD)
docker buildx build --platform linux/amd64 --load -f deploy/container/Containerfile \
  --build-arg "OBSR_GIT_COMMIT=$(printf '%.12s' "$revision")" \
  --target webui -t obsr-webui:dev .
bash deploy/container/smoke.sh docker obsr-webui:dev obsr-webui
docker run --rm -d --name obsr-webui-local \
  --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  -p 127.0.0.1:8080:8080 obsr-webui:dev serve \
  --listen 0.0.0.0:8080 --admin-listen 0.0.0.0:9464 --root /usr/share/obsr/webui
curl -fsS -D - http://127.0.0.1:8080/project/show/x
asset=$(curl -fsS http://127.0.0.1:8080/ |
  sed -n 's|.*src="\(/assets/[^"]*\)".*|\1|p' | head -n 1)
test -n "$asset" && curl -fsSI "http://127.0.0.1:8080$asset"
docker stop obsr-webui-local
```

The deep link should serve the app's HTML with a `Content-Security-Policy`
header. The hashed asset should have `Cache-Control: public, max-age=31536000,
immutable`. For login, use a gateway that routes `/ui-api/` to `obsr-api` on
the same origin; `obsr-webui` only serves static content.

## Image contract

- Image names follow their binaries: `obsr-admin`, `obsr-backend`,
  `obsr-api`, `obsr-mcp`, `obsr-webui`, `obsr-service-runner`, `obsr-planner`, and `obsr-worker`.
  Entrypoints are `/usr/bin/obsr-<name>` with no default arguments. The
  migrate hook uses `admin`; backend role templates pass `imageName: backend`
  to the chart's image helper. The `obsr-publisher` image runs
  `/usr/bin/obsr-backend` with the `publisher` subcommand supplied by the
  chart. Only this backend variant adds `createrepo_c` and its runtime
  libraries.
- The `admin`, `backend`, `publisher`, `api`, `mcp`, `webui`, `service-runner`, `planner`, and
  `source-services` images declare numeric `USER 10001:10001` and contain
  no setuid files. They support a read-only root filesystem and dropped
  capabilities. Mount an `emptyDir` at `/tmp` in the workload if it
  requires temporary writes.
- The `worker` and `pod-worker` images run as UID 0 on `bci-base` and share
  signature-verified, version-pinned obs-build. Only `worker` adds Podman
  with `vfs` storage for nested containers and native QEMU for KVM. Run
  builds only on isolated nodes with the [worker chart settings](../helm/obsr/README.md#build-workers).
- The chart mounts configuration at `/etc/obsr/<component>.yaml`,
  credentials at `/etc/obsr/secrets/<name>/<key>`, and CA bundles at
  `/etc/obsr/ca/ca.crt` where required. None are baked into the image.
  `obsr-webui` is configured with CLI flags and serves its bundled assets
  from `/usr/share/obsr/webui`.
  `obsr-mcp` is configured with CLI flags; run `obsr-mcp --help` for the
  required API connection, TLS files, and public endpoint settings.
  Set `--public-origin` to the same HTTPS origin as the API's `mcp.resource`,
  and `--issuer` to the API's `oidc.issuer`. `--api-origin` must point to the
  API's dedicated TLS listener, not its public or probes listener. Issue
  the MCP client certificate from the workload CA configured in
  `mcp.client_ca_file`; do not share that CA with unrelated workloads.
  The gateway must preserve the public `Host` and must not expose the
  internal TLS listener. Omitting the API's `mcp` section leaves that
  listener closed.
- Software licenses and third-party notices are in `/usr/share/licenses/obsr`.
  The MCP binary is distributed under GPL-3.0-or-later; its notice bundle
  includes the Apache-2.0 `rmcp` license. The OCI source and revision labels
  identify the corresponding OBSR sources for published images.
  The Web UI image includes `THIRD-PARTY-NOTICES.txt` for its JS dependencies.
- The Yocto planner controller and its trusted transfer containers use the
  `planner` image. BitBake runs in a separate, digest-allowlisted executor.
- The source service controller uses the `service-runner` image. Its Jobs use a separate,
  digest-pinned `source-services` image with no default command or control-plane
  credentials. The five supported upstream programs are installed under
  `/usr/lib/obs/service`; the source-service launcher invokes only those five
  and discards raw program logs. Their licenses, verified RPM inventory and
  corresponding source are shipped under `/usr/share/licenses/obsr/source-services`
  and `/usr/share/obsr/source-services`. Layer synchronization uses
  `obsr-layer-fetch` and the distribution's `git-core` from the same image.
  SCM synchronization uses `obsr-scm-bridge`, the pinned upstream
  `obs_scm_bridge`, and Git LFS from this image.
  The image smoke test uses local HTTPS fixtures and requires `openssl` on the
  build host.
- CI adds the OCI `org.opencontainers.image.base.name` and `base.digest`
  labels from the `bci-micro` pin. Plain local builds omit these labels.

## Refreshing SUSE BCI pins

**Refresh BCI pins** runs every Monday at 03:00 Asia/Shanghai. It reads both
SUSE indexes anonymously, keeps the current tag, and opens or updates one PR
when a digest changes. If only one index was rebuilt, the other pin stays
unchanged. Review both pins and the image smoke checks before merging. The
image build rejects different glibc versions in the builder and runtime rootfs.
Dependabot still updates npm and GitHub Actions; its hosted proxy blocks the
SUSE Docker registry.

Repository owner setup:

1. In [GitHub App settings](https://github.com/settings/apps), create a private
   App with webhooks disabled. Grant repository permissions **Contents: Read and
   write** and **Pull requests: Read and write**. Install it on only
   `kailiu42/obsr`; do not give it a ruleset bypass or enable the repository's
   **Allow GitHub Actions to create and approve pull requests** setting.
2. Copy the App's **Client ID** and generate a private key from the App's
   settings. Under the repository's **Settings → Secrets and variables →
   Actions**, add repository secrets `BCI_REFRESH_APP_CLIENT_ID` (Client ID) and
   `BCI_REFRESH_APP_PRIVATE_KEY` (the complete PEM). Do not commit the key.
3. In **Actions → Refresh BCI pins**, run on `main` with **check-only** selected
   to verify registry reads and see the diff without App credentials. Clear
   **check-only** to allow PR creation when a pin actually changes.

The workflow reserves `automation/bci-pins` as an App-only branch and replaces
its commit when the proposed pins change. Do not put manual commits there.
Generated commits carry the App bot's matching sign-off, and App-created PRs
run the normal CI and review checks.

The weekly Base images workflow flags a pin only if it differs from the
registry's current index and more than 14 days have passed since the first
newer Linux amd64 version was built. Later rebuilds do not restart the
window, and other architectures do not affect it. The check fails if it
cannot determine a trustworthy build time from the SUSE BCI image labels.
Running `freshness` locally also requires `skopeo` to list the upstream
version tags. If an expected PR is missing, check the **Refresh BCI pins** run
for registry or App authentication errors. To refresh manually, run the same
index lookup and submit any changes in one PR:

```sh
bash deploy/container/bci-pins.sh refresh
bash deploy/container/bci-pins.sh labels
bash deploy/container/bci-pins.sh freshness 14
```

To add an image, include its binary in the build and add a final target named
after the binary suffix. Add the target to the image workflow and smoke-test it.
Install any component-specific runtime tools only in the image that uses them.

For `source-services` updates, use the approved openSUSE:Tools and Backports
repositories in [`repositories.tsv`](source-services/repositories.tsv).
Update [`rpms.tsv`](source-services/rpms.tsv) with the matching binary and
source RPM digests after checking signatures against the pinned project key.
Pin `noarch` packages where available and use `x86_64` for
architecture-specific packages. Treat key rotation as a separate trust
decision.

## GHCR publication

PRs do not publish images. For on-demand service image validation, select
**Actions → Images → Run workflow** and choose the branch to test.
The run builds and smoke-tests all nine service targets on Linux amd64
without publishing those images.

Pushes to `main` publish the service images as
`ghcr.io/kailiu42/obsr-<name>:sha-<40-character-commit>`. A `vX.Y.Z` Git tag
publishes `:X.Y.Z` when the Cargo and chart application versions agree and
none of the version tags already exists. There is no `latest`. Each service
image is published as an OCI index containing one runnable Linux amd64
manifest, an SBOM, and build provenance. The workflow summary records the
index digest for deployment with the
[chart's image settings](../helm/obsr/README.md).

Pushes to `main` and manual runs also publish the Linux amd64 `worker`
candidate as `ghcr.io/kailiu42/obsr-worker:sha-<40-character-commit>` and
record both its OCI index digest and Linux amd64 manifest digest for
fixed-digest QA pulls. There are no new PR-number tags. The architecture
of published images does not change ARM support for OBS build workloads.

After the first `main` publish, the repository owner must make the GHCR
packages public if they were created private. This enables anonymous pulls and
the release workflow's check for existing version tags.
