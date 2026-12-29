# Web UI

Use Node 24 and the pnpm version in `package.json`. From `webui/`:

```sh
pnpm install --frozen-lockfile
pnpm dev
```

Open `http://localhost:5173/`. The dev server proxies `/ui-api` to
`http://localhost:8080` (override with `OBSR_API_URL`). Use the same browser
origin throughout login. For split domains, configure `public.ui_url` on
`obsr-api` as `http://localhost:5173/`, configure its `oidc.web_client` and
register `http://localhost:5173/ui-api/v1/auth/callback` and the root URL
as the redirect and post-logout URLs with the identity provider. Keep client
secrets and session keys on the API server. Without a web client the session
endpoint reports login as unavailable.

Use **Theme** in the top navigation to choose **Light**, **Dark**, or
**System**. The browser remembers your choice; **System** follows your
device's appearance setting.

Use **Monitor** in the top navigation to choose a project for live build
status. Recently visited projects appear first; no project opens until you
choose one. Administrators can open **Worker Monitor** from the same page.
The footer links to **About**, **Documentation**, **API Documentation**,
and the OBSR GitHub repository and issue tracker.

## Browsing projects and builds

Open **Search** from the top navigation (inside **Menu** on narrow screens)
to find visible projects or packages by name. Switch between **Projects**
and **Packages** and open a result to see its details. Shared links preserve
the search term, category, and page; results depend on the viewer's access.

**Show all projects** remembers your choice in this browser. Open
`/project?all=true` or `/project?all=false` to override it for a visit.
Opening a shared link does not change the saved preference.

On a project's **Overview**, use **Filter packages** to search by package
name or title. Changing the filter or **Packages per page** takes you back
to the first page. The browser remembers **Packages per page** across
projects. Shared URLs preserve the filter and page number, not the page size.

**Refresh** requests a new snapshot in Build Results or Project Monitor.
Live updates resume automatically. In a build log, jump to the previous or
next error to pause following the tail. Navigation covers the latest 500
errors still in the buffer, even with highlighting off. Turn **Follow**
back on to return to live output.

Select **Binaries** beside a package build target to see its files or
**Resources** to compare its granted resources, observed usage, and any
shadow recommendation. The Resources tab also shows build attempts and the
package's resource limits, with editing available to maintainers and site
administrators. For a build flavor such as `app:debug`, use that row in the
project **Monitor**. Its binaries, logs, and resource history belong to the
flavor, while **Overview** and the other package tabs open the source package
`app`.
Permission to view the list does not guarantee download access.

On the latest package **Overview**, **Source Services** shows the current
revision and the ordered steps of its run. **Run Services** requests a run;
watch the panel for the outcome or choose **Refresh Status**. A successful
run does not commit its output. Choose **Merge Results** to commit the
displayed result to a new revision. If the revision changed, review the
new result before trying again. If an upload is pending, commit or discard
it with the OBSR Rust CLI (`osc`), then choose **Refresh Status** before
trying to merge again. Configure `osc` with the XML API origin provided by
your instance administrator, not the Web UI address or its `/ui-api/v1/`
browser API.

### Browsing Yocto sources

In a Layer Project, **Source** browses the directories of an immutable Git
snapshot. The snapshot stays selected while you open directories and files.
Large files and binary files are available to download instead of preview.
In **Snapshots**, compare an older snapshot with the newest one. To compare
any two snapshots, open **Compare** and enter the two snapshot IDs. Select
a changed path to open its diff. Edit Layer source files in Git, not in the
Web UI.

Configure a Git source under **Meta**. Where syncing is enabled, the project
**Overview** shows the source, last synced commit, and any error. **Sync now**
queues a check; the displayed snapshot changes only after a successful sync.
Removing a Layer's Git source keeps its last snapshot and does not make it
editable.

Composition Projects have a **Yocto Config** tab next to **Project Config**.
Edit `_yocto` there, or browse its history to open a read-only revision.
The editor and overview warn that the Yocto Project no longer maintains
kirkstone.

Open **Yocto Builds** from a composition project's **Overview** and choose
a repository and architecture. The target shows the installed plan, ordered
Layer commits, and build progress. The package list starts with affected and
failed packages; switch to all packages to see the full closure. Open a
package to see why it rebuilt, which appends took effect, and which packages
depend on it. Expand dependency neighbors as needed.

Planning can dispatch builds when the scheduler finds work. An accepted
request is not a completed plan or build. Explicit rebuilds bypass sstate
for the selected recipe, and cancelling a package cancels the entire
BitBake job containing it. If live updates disconnect, the target checks
for progress by polling.

A Layer recipe's **Composition builds** section lists only composition
targets you can access. Open a package in that list to go straight to the
composition's attribution page, even if the package has no local sources
there.

## Managing projects and the site

Use **Repositories** to set build flags for each repository and
architecture. Inherit removes the local rule; broader rules still apply.
**Users & Roles** shows direct user and group assignments for the current
project or package. If a metadata edit conflicts, copy your changes before
reloading the latest version.

On a project's **Meta** tab, use **SCC convergence policy** to view the
effective policy and edit project-specific overrides. **Use default** removes
one override on save; **Set empty list** records an explicit empty list.
**Restore defaults** clears all policy overrides after confirmation. If
someone else changes the policy before you save, reload to get their current
settings; reloading discards your draft.

**Signing Key** shows the effective project key, including inherited keys,
and offers the public key as an `.asc` file. To delete a project or package,
open its **Overview** and confirm the name. Resolve any blocking references
before trying again.

Administrators can open **Site Admin** to change **Site Configuration**,
refresh **Worker Monitor**, or check worker pool utilization and shadow
rollout thresholds in **Resource Sizing**. The dashboard shows observations,
not the current configuration, and does not switch pools to enforce mode.
Account registration and password changes are managed by the identity provider.

Under **Site Admin → Source Access**, administrators manage trust domains,
credential scopes and grants, and public HTTPS egress origins. In a Yocto
project's **Meta**, assign its trust domain. Register credential metadata
with the same name as the deployment's credential; do not enter secrets in
the Web UI. Private-network exceptions are deployment settings.

## Contracts and checks

The Web UI takes its version from `[workspace.package]` in the root
`Cargo.toml`. By default it uses the first 12 characters of the checkout's
Git `HEAD` as its commit. When building from a source archive or without
Git, keep the root manifest and set `OBSR_GIT_COMMIT` to the first 12
lowercase hexadecimal digits of the source commit. For a container build,
pass the same value as `--build-arg OBSR_GIT_COMMIT=<commit>`.

`pnpm gen:api` regenerates `src/api/schema.gen.ts` from
`openapi/ui-api-v1.json`, exported by `obsr-api`. Development, lint,
typecheck and build regenerate the types. Vitest checks the published
operation IDs used by the project, package, editor and build pages.

```sh
pnpm lint && pnpm typecheck && pnpm test
pnpm build && pnpm licenses:check && pnpm audit --prod --audit-level high
pnpm exec playwright install --with-deps chromium
pnpm test:e2e
```

Vitest uses MSW. Mock Playwright tests serve the production build on port 4173
with `security-headers.json`. They intercept API calls and do not require an
IdP. The portal tests build into `dist-e2e` and use a separate preview on port
4174, so the examples are not part of the production build.
Playwright emulates `prefers-reduced-motion: reduce` so axe scans settled styles.
For animation tests, override it with `test.use({ reducedMotion: "no-preference" })`.
Run `pnpm licenses:notice` after building to generate the image notices.

## Live Gateway checks

Setting `OBSR_LIVE_URL` runs only live tests, one worker at a time, against
the deployed UI. No preview build is needed. For [kind](../deploy/kind/README.md),
install `certutil` (`mozilla-nss-tools` on openSUSE, `libnss3-tools` on Debian).
`OBSR_LIVE_CA` rebuilds an isolated Chromium NSS database under
`node_modules/.cache/obsr-live-home` and supplies the CA to Node workers.
If `NODE_EXTRA_CA_CERTS` is already set, its bundle must include this CA.
Both the browser and Node must resolve the hostname. If `.localhost` fails
in Node, create the cluster with `OBSR_DEV_DOMAIN=obsr.test`, add the hosts
entries in the kind guide and use `https://build.obsr.test:8443` below.

Set `OBSR_LIVE_PROJECT` to a quiet public project with a repository and
architecture, or omit it to use the first public project. To create one,
enable the kind storage profile and use **Projects → Create Project** as
`alice`. Enter `home:alice`, add a repository and select `x86_64`.

### Build hello from the browser

Follow the [kind quickstart](../docs/quickstart.md#start-obsr) through
cluster setup. Trust the development CA in a dedicated browser profile.
Sign in as `alice` at `https://build.obsr.localhost:8443`.

1. Create `home:alice` as above, or open the existing project. Under
   **Repositories**, configure `standard` for `x86_64` and add a path to
   project `obsr-quickstart:base`, repository `standard`.
2. On **Overview**, select **Create Package** and enter `obsr-e2e-hello`.
3. Select **Add File**, choose `obsr-e2e-hello.spec` and `hello.sh` from
   the [hello fixture](../crates/obsr-compat-qa/e2e/fixtures/hello/) together,
   enter a commit message and commit. **Revisions** should show
   one new revision with the message and `alice` as author.
4. Open the spec from **Overview**, edit and save with a new message.
   Check the new revision before continuing.
5. From the package **Overview**, select **Trigger Rebuild** and choose
   `standard` and `x86_64`. Acceptance does not mean success:
   follow **Build Results** until `succeeded` and open the build log.

### Run live checks

```sh
export OBSR_LIVE_URL=https://build.obsr.localhost:8443
export OBSR_LIVE_CA=../deploy/kind/.state/ca.crt
export OBSR_LIVE_PROJECT=home:alice
pnpm exec playwright test e2e/live/sse-gateway.live.spec.ts
OBSR_LIVE_SOAK=1 pnpm exec playwright test e2e/live/sse-gateway.live.spec.ts
pnpm exec playwright test e2e/live
```

Allow 11 minutes for the soak. Avoid competing subscriptions: the seven-tab
check shares the API's eight-stream client quota. The full suite also needs
a completed public build with an archived log. Set
`OBSR_LIVE_BUILD=project/package/repository/arch` for the interruption and
resume check while a public build is actively writing its log. Start before
the initial log tail omits any bytes and allow time for output both before
and after the five-second interruption.

The Gateway must negotiate HTTP/2, forward `Last-Event-ID` and flush SSE
immediately. Disable buffering and allow at least one hour for streaming
reads and any route deadline, longer than the API's ten-minute stream lifetime.
Compare event arrival times against a direct API stream: polling on the
server can itself delay results by three seconds and logs by two seconds.

## Serving

From the repository root, run `cargo run -p obsr-webui -- serve --root webui/dist`
to serve the build on port 8080 (admin port 9464). In production, route
`https://build.<domain>/ui-api/` to `obsr-api` and `/` to `obsr-webui`.
See the [Helm chart](../deploy/helm/obsr/README.md) and
[container targets](../deploy/container/README.md).
