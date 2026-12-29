import type { Page, TestInfo } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { authenticated } from "../src/test/fixtures";
import { pkg, project } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const layer = project.name;
const composition = "Image";
const otherComposition = "Image:SDK";
const forbidden = "Private:Image";
const scope = { repository: "standard", arch: "x86_64" };
const target = `${scope.repository}/${scope.arch}`;
const projectApi = `/ui-api/v1/projects/${composition}`;
const plansApi = `${projectApi}/yocto/plans`;
const planApi = `${plansApi}/${target}`;
const buildApi = `${projectApi}/yocto/builds/${target}`;
const chooser = `/projects/${composition}/yocto-builds`;
const targetPath = `${chooser}/${target}`;
const unit = `${pkg.name}:native`;
const dependency = `${pkg.name}:target`;
const unitPath = new RegExp(
  `${targetPath}/units/${pkg.name}(?::|%3A)native$`,
  "i",
);
const layerPath = `/package/show/${layer}/${pkg.name}`;
const layerCompositions = `/ui-api/v1/projects/${layer}/packages/${pkg.name}/yocto/compositions`;
const commit = "1".repeat(40);
const createdAt = "2026-12-11T10:00:00Z";
const task = "do_compile";
const diff = "Variable CFLAGS value changed";
const job = { job_id: 2, attempt: 1, state: "building" };
const units: Schema["YoctoPlanUnit"][] = Array.from(
  { length: 500 },
  (_, i) => ({
    unit: i === 0 ? unit : i === 1 ? dependency : `recipe-${i}:target`,
    pn: i < 2 ? pkg.name : `recipe-${i}`,
    layer,
    root_unit: i === 0 ? unit : null,
    status: i === 0 ? "building" : "succeeded",
  }),
);
const detail: Schema["YoctoUnitDetail"] = {
  unit,
  pn: pkg.name,
  layer,
  commit,
  recipe_path: "recipes/hello.bb",
  appends: [{ layer, commit, path: "recipes/hello.bbappend" }],
  signature: "a".repeat(64),
  last_success_signature: "b".repeat(64),
  reason: { direct: [{ kind: "variable", name: "CFLAGS" }], root_unit: unit },
  dependencies: { count: 1, units: [dependency] },
  reverse_dependencies: { count: 1, units: ["image:target"] },
  sigdiff_tasks: [task],
  status: "building",
};

async function mockYoctoBuild(page: Page) {
  let generation = 7;
  let installed = generation;
  let completed = 2;
  let attempt = job.attempt;
  let cancelRequested = false;
  const unitPages: { start: number; end: number }[] = [];
  const unitReads: string[] = [];
  const graphs: {
    unit: string;
    direction: string | null;
    depth: string | null;
  }[] = [];
  const sigdiffs: string[] = [];
  const packageReads: string[] = [];
  const writes: { path: string; body: unknown; csrf: string | undefined }[] =
    [];
  let snapshots = 0;
  const snapshot = () => ({
    id: installed,
    generation: installed,
    created_at: createdAt,
  });
  const planTargets = (): Schema["YoctoTargetPlan"][] => [
    {
      ...scope,
      requested_generation: generation,
      phase: generation === installed ? "idle" : "planning",
      installed: snapshot(),
    },
  ];

  await page.route(
    (url) =>
      url.pathname === projectApi || url.pathname.startsWith(`${projectApi}/`),
    (route) => {
      const request = route.request();
      const { pathname, searchParams } = new URL(request.url());
      const path = decodeURIComponent(pathname);
      if (request.method() === "POST") {
        writes.push({
          path,
          body: request.postDataJSON(),
          csrf: request.headers()["x-csrf-token"],
        });
        if (path === plansApi) {
          const json: Schema["YoctoRequestedPlan"][] = [
            { ...scope, generation: ++generation },
          ];
          return route.fulfill({ status: 202, json });
        }
        if (
          path === `${projectApi}/rebuild` ||
          path === `${projectApi}/packages/${unit}/abortbuild`
        )
          return route.fulfill({ status: 202 });
        return route.fulfill({ status: 405 });
      }
      if (path === projectApi)
        return route.fulfill({ json: { ...project, name: composition } });
      if (path === `${projectApi}/yocto`)
        return route.fulfill({ json: { role: "composition" } });
      if (path === plansApi) return route.fulfill({ json: planTargets() });
      if (path === planApi) {
        const json: Schema["YoctoPlanDetail"] = {
          ...snapshot(),
          context: {
            digest: "d".repeat(64),
            release: "kirkstone",
            executor_image: "bitbake-test",
            bitbake: { project: composition, commit },
            layers: [{ project: layer, commit }],
            machine: "qemux86-64",
            distro: "poky",
            targets: ["image"],
            config_rev: 1,
            autorev: {},
          },
          root_groups: [{ root_unit: unit, affected: 1 }],
          waves: [
            {
              plan_id: installed,
              generation: installed,
              retention: "complete",
              retained_jobs: 1,
              settled_jobs: 0,
              total_units: units.length,
              settled_units: units.length - 1,
              jobs: [
                { ...job, mode: "build", mode_reason: "changed signature" },
              ],
            },
          ],
          status_counts: { building: 1, succeeded: units.length - 1 },
        };
        return route.fulfill({ json });
      }
      if (path === `${planApi}/units`) {
        const cursor = searchParams.get("cursor");
        const start = cursor === null ? 0 : Number(cursor.replace("page-", ""));
        const end = Math.min(
          start + Number(searchParams.get("limit") ?? 50),
          units.length,
        );
        unitPages.push({ start, end });
        const json: Schema["YoctoUnitPage"] = {
          units: units.slice(start, end),
          next_cursor: end < units.length ? `page-${end}` : null,
        };
        return route.fulfill({ json });
      }
      if (path.startsWith(`${planApi}/units/`)) {
        const [center = "", resource, taskName] = path
          .slice(`${planApi}/units/`.length)
          .split("/");
        if (resource === "graph") {
          const direction = searchParams.get("direction");
          graphs.push({
            unit: center,
            direction,
            depth: searchParams.get("depth"),
          });
          const json: Schema["YoctoGraph"] =
            center === dependency
              ? {
                  nodes: [dependency, "libc:target"],
                  edges: [{ from: dependency, to: "libc:target" }],
                  truncated: true,
                }
              : {
                  nodes: [unit, dependency, "image:target"],
                  edges: [
                    { from: unit, to: dependency },
                    { from: "image:target", to: unit },
                  ],
                  truncated: false,
                };
          return route.fulfill({ json });
        }
        if (resource === "sigdiff" && taskName === task) {
          sigdiffs.push(taskName);
          const json: Schema["YoctoSigDiff"] = {
            text: diff,
            bytes: diff.length,
            truncated: false,
          };
          return route.fulfill({ json });
        }
        unitReads.push(center);
        if (!resource && center === unit)
          return route.fulfill({ json: detail });
        return route.fulfill({ status: 404 });
      }
      if (path === buildApi) {
        snapshots++;
        const json: Schema["YoctoBuildSnapshot"] = {
          plan_id: installed,
          generation: installed,
          dispatched: true,
          cache: { hits: 1, queries: 4, ratio: 0.25 },
          jobs: [
            {
              ...job,
              attempt,
              cancel_requested: cancelRequested,
              progress: cancelRequested
                ? null
                : { unit, sequence: completed, completed, total: 9 },
            },
          ],
        };
        return route.fulfill({ json });
      }
      if (path === `${buildApi}/events`) return route.fulfill({ status: 503 });
      if (path.startsWith(`${projectApi}/packages/`)) {
        packageReads.push(path);
        return route.fulfill({ status: 404 });
      }
      return route.fallback();
    },
  );
  return {
    unitPages,
    unitReads,
    graphs,
    sigdiffs,
    packageReads,
    writes,
    install: () => {
      installed = generation;
    },
    progress: (steps: number) => {
      completed = steps;
    },
    dispatchRebuild: () => {
      attempt++;
      completed = 1;
    },
    acknowledgeAbort: () => {
      cancelRequested = true;
    },
    snapshotCount: () => snapshots,
  };
}

test("clears departed Check rules through the composition, not the Layer", async ({
  page,
}) => {
  await mockYoctoBuild(page);
  await page.route(plansApi, (route) => route.fulfill({ json: [] }));
  await page.route(`${projectApi}/flag-baseline`, (route) =>
    route.fulfill({ json: { version: "project-v1", targets: [] } }),
  );
  const checkPath = `${projectApi}/yocto/packages/departed-recipe/flags`;
  let rules: Schema["BuildRules"] = {
    flags: [{ kind: "check", state: "disable" }],
  };
  const writes: string[] = [];
  let mapped = false;
  page.on("request", (request) => {
    if (request.method() === "PUT")
      writes.push(new URL(request.url()).pathname);
  });
  await page.route(checkPath, (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      const headers = request.headers();
      expect(headers["if-match"]).toBe('"check-v1"');
      expect(headers["x-obsr-flags-schema"]).toBe("2");
      expect(headers["x-csrf-token"]).toBe(authenticated.csrf_token);
      expect(request.postDataJSON()).toEqual({ flags: [] });
      rules = { flags: [] };
    } else if (!rules.flags.length && !mapped) {
      return route.fulfill({ status: 404 });
    }
    return route.fulfill({
      json: rules,
      headers: {
        ETag: rules.flags.length ? '"check-v1"' : '"check-v2"',
        ...(rules.flags.length ? { "X-OBSR-Check-Unmatched": "true" } : {}),
      },
    });
  });
  await page.goto(chooser);
  await expect(
    page.getByText("No Yocto build targets are configured."),
  ).toBeVisible();
  await page
    .getByRole("textbox", { name: "Logical mother package name" })
    .fill("departed-recipe");
  await page.getByRole("button", { name: "Open Check rules" }).click();
  await page.getByRole("button", { name: "Edit flags" }).click();
  const check = page.getByRole("combobox", {
    name: "Check for All",
    exact: true,
  });
  await expect(
    check.locator('option[value="enable"]:not(:disabled)'),
  ).toHaveCount(0);
  await check.selectOption("inherit");
  await page.getByRole("button", { name: "Save flags" }).click();
  await expect(page.getByText("Flags saved")).toBeVisible();
  await expect(
    page.getByText("No saved Check rules remain for this name."),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit flags" })).toHaveCount(0);
  await expect(check).toHaveCount(0);
  await page
    .getByRole("button", { name: "Check package availability" })
    .click();
  const retry = page.getByRole("button", { name: "Retry loading flags" });
  await expect(retry).toBeVisible();
  await expect(page.getByRole("button", { name: "Edit flags" })).toHaveCount(0);
  mapped = true;
  await retry.click();
  await expect(page.getByRole("button", { name: "Edit flags" })).toBeVisible();
  expect(writes).toEqual([checkPath]);
});

async function capture(page: Page, info: TestInfo, name: string) {
  const path = info.outputPath(`${name}.png`);
  await page.screenshot({ path, animations: "disabled", fullPage: true });
  await info.attach(name, { path, contentType: "image/png" });
}

test("Layer recipe links to visible composition builds and an inherited unit", async ({
  page,
}, info) => {
  const mock = await mockYoctoBuild(page);
  const layerCursors: (string | null)[] = [];
  const accessedPrivateProject: string[] = [];
  page.on("request", (request) => {
    const pathname = decodeURIComponent(new URL(request.url()).pathname);
    if (pathname.startsWith(`/ui-api/v1/projects/${forbidden}`))
      accessedPrivateProject.push(pathname);
  });
  await page.route(`/ui-api/v1/projects/${layer}/yocto`, (route) =>
    route.fulfill({ json: { role: "layer" } }),
  );
  await page.route(
    (url) => url.pathname === layerCompositions,
    (route) => {
      const cursor = new URL(route.request().url()).searchParams.get("cursor");
      layerCursors.push(cursor);
      const json: Schema["YoctoCompositionPage"] = {
        compositions: [
          {
            project: cursor === null ? composition : otherComposition,
            ...scope,
            unit,
            status: "building",
          },
        ],
        total: 2,
        next_cursor: cursor === null ? "visible-second" : null,
      };
      return route.fulfill({ json });
    },
  );

  await page.goto(layerPath);
  await expect(
    page.getByRole("heading", { name: "Composition builds" }),
  ).toBeVisible();
  await expect(page.getByText("2 matches", { exact: true })).toBeVisible();
  const compositionPagination = page.getByRole("navigation", {
    name: "Composition builds pagination",
  });
  await expect(
    compositionPagination.getByText("Page 1", { exact: true }),
  ).toBeVisible();
  const targetLabel = `(${scope.repository} / ${scope.arch})`;
  const compositionLink = page.getByRole("link", {
    name: `${composition} ${targetLabel}`,
    exact: true,
  });
  await expect(compositionLink).toBeVisible();
  await expect(
    page.getByRole("link", {
      name: `${unit} in ${composition} ${targetLabel}`,
      exact: true,
    }),
  ).toHaveAttribute("href", unitPath);
  await compositionPagination
    .getByRole("button", { name: "Next", exact: true })
    .click();
  await expect(
    page.getByRole("link", {
      name: `${otherComposition} ${targetLabel}`,
      exact: true,
    }),
  ).toBeVisible();
  await expect(
    compositionPagination.getByText("Page 2", { exact: true }),
  ).toBeVisible();
  await expect(page.getByText(forbidden, { exact: true })).toHaveCount(0);
  await expect(
    page.getByRole("link", { name: new RegExp(forbidden) }),
  ).toHaveCount(0);
  expect(layerCursors).toEqual([null, "visible-second"]);
  expect(accessedPrivateProject).toEqual([]);
  await compositionPagination
    .getByRole("button", { name: "Previous", exact: true })
    .click();
  await compositionLink.click();
  await expect(page).toHaveURL(targetPath);

  const table = page.getByRole("table", { name: "Build units" });
  const unitPagination = page.getByRole("navigation", {
    name: "Build units pagination",
  });
  const nextUnits = unitPagination.getByRole("button", {
    name: "Next",
    exact: true,
  });
  const previousUnits = unitPagination.getByRole("button", {
    name: "Previous",
    exact: true,
  });
  const selected = table.getByRole("link", { name: unit, exact: true });
  const all = page.getByRole("checkbox", { name: "Show all units" });
  await expect(selected).toBeVisible();
  await expect(
    table.getByRole("link", { name: dependency, exact: true }),
  ).toHaveCount(0);
  await expect(all).not.toBeChecked();
  await checkA11y(page);
  await capture(page, info, "composition-overview");
  await all.check();
  await expect(
    table.getByRole("link", { name: dependency, exact: true }),
  ).toBeVisible();
  const firstPage = mock.unitPages[0];
  const nextUnit = firstPage && units[firstPage.end];
  if (!firstPage || !nextUnit) throw new Error("Expected a bounded first page");
  await expect(table.getByRole("row")).toHaveCount(firstPage.end + 1);
  await nextUnits.click();
  await expect(
    table.getByRole("link", { name: nextUnit.unit, exact: true }),
  ).toBeVisible();
  await expect(selected).toHaveCount(0);
  await expect(
    table.getByRole("link", { name: units.at(-1)!.unit, exact: true }),
  ).toHaveCount(0);
  expect(mock.unitPages.some(({ start }) => start === firstPage.end)).toBe(
    true,
  );
  expect(mock.unitReads).toEqual([]);
  expect(mock.graphs).toEqual([]);
  await all.uncheck();
  await expect(selected).toBeVisible();
  await expect(previousUnits).toBeDisabled();
  await nextUnits.click();
  await expect(
    page.getByText("No units with a root cause or a failure on this page."),
  ).toBeVisible();
  await expect(nextUnits).toBeEnabled();
  await previousUnits.click();
  await selected.click();
  await expect(page).toHaveURL(unitPath);
  await expect(
    page.getByText("recipes/hello.bbappend", { exact: true }),
  ).toBeVisible();
  expect(mock.unitReads).toEqual([unit]);
  expect(mock.packageReads).toEqual([]);

  const expand = page.getByRole("button", {
    name: `Expand dependencies of ${dependency}`,
    exact: true,
  });
  await expect(expand).toBeVisible();
  expect(mock.graphs).toEqual([{ unit, direction: "both", depth: "1" }]);
  expect(mock.sigdiffs).toEqual([]);
  await page
    .getByRole("button", { name: `Show signature difference for ${task}` })
    .click();
  await expect(page.getByText(diff, { exact: true })).toBeVisible();
  expect(mock.sigdiffs).toEqual([task]);
  await expand.focus();
  await expect(expand).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByText("Graph results were truncated.")).toBeVisible();
  expect(mock.graphs.filter(({ unit: center }) => center !== unit)).toEqual([
    { unit: dependency, direction: "deps", depth: "1" },
  ]);
  await expect(
    page.getByRole("button", {
      name: "Expand reverse dependencies of libc:target",
      exact: true,
    }),
  ).toBeVisible();
  await checkA11y(page);
  await capture(page, info, "expanded-unit-graph");
});

test("composition actions submit only their scope and disconnected progress polls", async ({
  page,
}, info) => {
  test.setTimeout(50_000);
  const mock = await mockYoctoBuild(page);
  const post = (path: string, body: unknown) => ({
    path,
    body,
    csrf: authenticated.csrf_token,
  });
  await page.goto(chooser);
  const requestPlan = page.getByRole("button", {
    name: "Request plan",
    exact: true,
  });
  await requestPlan.click();
  await expect.poll(() => mock.writes).toEqual([post(plansApi, {})]);
  await expect(requestPlan).toBeDisabled();
  mock.install();
  await expect(requestPlan).toBeEnabled({ timeout: 10_000 });
  await page.goto(targetPath);

  const buildTarget = page.getByRole("button", {
    name: "Build target",
    exact: true,
  });
  await buildTarget.click();
  await expect
    .poll(() => mock.writes)
    .toEqual([post(plansApi, {}), post(plansApi, scope)]);
  await expect(buildTarget).toBeDisabled();
  mock.install();
  await expect(buildTarget).toBeEnabled({ timeout: 10_000 });

  const row = page
    .getByRole("table", { name: "Build units" })
    .getByRole("row")
    .filter({
      has: page.getByRole("link", { name: unit, exact: true }),
    });
  await expect(
    page.getByText(
      "Live updates disconnected. Checking for updates periodically.",
    ),
  ).toBeVisible();
  await expect(row.getByText("2 / 9 tasks", { exact: true })).toBeVisible();
  const before = mock.snapshotCount();
  mock.progress(5);
  await expect
    .poll(() => mock.snapshotCount(), { timeout: 10_000 })
    .toBeGreaterThan(before);
  await expect(row.getByText("5 / 9 tasks", { exact: true })).toBeVisible();
  await checkA11y(page);
  await capture(page, info, "disconnected-progress");

  const rebuild = row.getByRole("button", {
    name: "Rebuild unit",
    exact: true,
  });
  await rebuild.click();
  const rebuildDialog = page.getByRole("dialog", { name: "Rebuild unit" });
  await expect(rebuildDialog.getByText(/sstate/i)).toBeVisible();
  await expect(
    rebuildDialog.getByRole("button", { name: "Cancel", exact: true }),
  ).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(rebuildDialog).not.toBeVisible();
  expect(mock.writes).toHaveLength(2);
  await rebuild.click();
  await rebuildDialog
    .getByRole("button", { name: "Rebuild unit", exact: true })
    .click();
  await expect
    .poll(() => mock.writes.at(-1))
    .toEqual(post(`${projectApi}/rebuild`, { ...scope, packages: [unit] }));
  await expect(
    page.getByText(/Rebuild accepted.*Waiting for a build update/),
  ).toBeVisible();

  const abort = row.getByRole("button", { name: "Abort build", exact: true });
  await expect(rebuild).toBeDisabled();
  mock.dispatchRebuild();
  await expect(rebuild).toBeEnabled({ timeout: 10_000 });
  await abort.click();
  const abortDialog = page.getByRole("dialog", { name: "Abort build" });
  await expect(abortDialog.getByText(/entire BitBake job/i)).toBeVisible();
  await abortDialog
    .getByRole("button", { name: "Abort build", exact: true })
    .click();
  await expect
    .poll(() => mock.writes.at(-1))
    .toEqual(post(`${projectApi}/packages/${unit}/abortbuild`, scope));
  expect(mock.writes).toHaveLength(4);
  await expect(
    page.getByText(/Abort accepted.*Waiting for a build update/),
  ).toBeVisible();
  mock.acknowledgeAbort();
  await expect(
    page.getByText(/Abort accepted.*A build update has been observed/),
  ).toBeVisible({ timeout: 10_000 });
});
