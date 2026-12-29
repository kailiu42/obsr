import type { Locator } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { matrix, packageList } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";
import {
  computedColors,
  expectStableColumns,
  readColumnLayout,
} from "./support/visual";

const monitor = "/project/monitor/Factory";
const log = "/package/live_build_log/Factory/hello/standard/x86_64";
const refreshedDetails = "nothing provides pkgconfig(liburing) needed by hello";
const liveDetails = "nothing provides pkgconfig(libseccomp) needed by hello";
const additionalDetails = "nothing provides pkgconfig(libcap) needed by hello";
const panelName = "Build status details";

const layoutPackages = Array.from({ length: 100 }, (_, index) => ({
  name: `pkg-${String(index).padStart(3, "0")}${
    index >= 24 && index < 38 ? `-${"component".repeat(13)}` : ""
  }`,
  title: index >= 42 && index < 56 ? "Localization".repeat(22) : "Tools",
}));
const layoutTargets: Schema["TargetEvent"][] = matrix.targets.map(
  (target: Schema["TargetEvent"], index: number) =>
    index === 3 ? { ...target, repository: "compatibility".repeat(5) } : target,
);
const layoutRows = layoutPackages.map(
  ({ name }, index): Schema["ResultRow"] => ({
    package: name,
    codes: layoutTargets.map((_, column) =>
      index === 0 && column === 0
        ? "failed"
        : index === 6 || (index >= 64 && index < 79)
          ? "building"
          : null,
    ),
    details:
      index === 0 ? { "0": "The build failed to generate artifacts" } : {},
  }),
);
const packagesUrl = "/project/show/Factory";

function scrollResultsWindow(table: Locator, fraction = 0) {
  return table.evaluate((element, position) => {
    const { top, height } = element.getBoundingClientRect();
    window.scrollTo(0, scrollY + top - 120 + height * position);
  }, fraction);
}

async function expectResultWindows(
  table: Locator,
  baseline: Awaited<ReturnType<typeof readColumnLayout>>,
) {
  let previous = baseline;
  for (const fraction of [0.26, 0.52, 0.78, 0.52, 0.26, 0]) {
    await scrollResultsWindow(table, fraction);
    await expect
      .poll(async () => {
        const { renderedRows, visibleRows } = await readColumnLayout(table);
        return (
          visibleRows.length > 0 && renderedRows[0] !== previous.renderedRows[0]
        );
      })
      .toBe(true);
    previous = await expectStableColumns(table, baseline);
    if (fraction === 0.52) {
      expect(previous.renderedRows).not.toContain(baseline.renderedRows[0]);
    }
  }
  expect(previous.renderedRows[0]).toBe(baseline.renderedRows[0]);
}

for (const width of [1280, 390]) {
  for (const [tableName, url] of [
    ["Packages", packagesUrl],
    ["Build results", monitor],
  ] as const) {
    test(`${tableName} keeps its columns stable with multiple targets at ${width}px`, async ({
      page,
    }) => {
      await page.setViewportSize({ width, height: 844 });
      await page.emulateMedia({ reducedMotion: "reduce" });
      if (tableName === "Packages") {
        await page.route("**/Factory/packages?*", (route) =>
          route.fulfill({
            json: packageList(
              new URL(route.request().url()).searchParams,
              layoutPackages,
            ),
          }),
        );
      }
      await page.route("**/results?*", (route) =>
        route.fulfill({
          json: { ...matrix, targets: layoutTargets, rows: layoutRows },
        }),
      );
      await page.goto(url);
      const pager = page.getByRole("navigation", {
        name: `${tableName} pagination`,
      });
      await pager.getByLabel("Per page").selectOption("100");
      const table = page.getByRole("table", { name: tableName, exact: true });
      await expect(table).toHaveAttribute("aria-rowcount", "101");
      await expect(table.getByRole("columnheader")).toHaveCount(
        tableName === "Packages" ? 3 : layoutTargets.length + 1,
      );
      await scrollResultsWindow(table);
      const building = table.getByRole("row").filter({
        has: page.getByRole("rowheader", { name: "pkg-006", exact: true }),
      });
      await expect(
        building.getByRole("link", { name: /^building.*build log$/ }),
      ).toHaveCount(layoutTargets.length);
      await expectStableColumns(table);

      const scroller = page.getByRole("region", {
        name: tableName,
        exact: true,
      });
      const narrow = width === 390;
      if (narrow) await expect(scroller).toHaveAttribute("tabindex", "0");
      const setHorizontalOffset = () =>
        scroller.evaluate(
          (element, left) => {
            element.scrollLeft = left;
          },
          narrow ? 24 : 0,
        );
      await setHorizontalOffset();
      const baseline = await expectStableColumns(table);
      expect(baseline.scrollLeft).toBe(narrow ? 24 : 0);

      const status = table.getByRole("button", {
        name: /failed.*pkg-000.*build status details$/,
      });
      await status.press("Enter");
      const panel = table.getByRole("region", { name: panelName, exact: true });
      await expect(panel).toBeVisible();
      const cell = table.locator(".build-inline-details-row").getByRole("cell");
      await expect(cell).toHaveAttribute(
        "colspan",
        String(baseline.headers.length),
      );
      await setHorizontalOffset();
      const expanded = await expectStableColumns(table, baseline);
      const span = await cell.boundingBox();
      expect(Math.abs(span!.x - expanded.table.x)).toBeLessThan(1);
      expect(Math.abs(span!.width - expanded.table.width)).toBeLessThan(1);
      await panel.getByRole("button", { name: "Close details" }).press("Enter");
      await expect(panel).toHaveCount(0);
      await scrollResultsWindow(table);
      await setHorizontalOffset();
      await expectStableColumns(table, baseline);
      await expectResultWindows(table, baseline);
    });
  }

  test(`Packages uses the whole table without Status at ${width}px`, async ({
    page,
  }) => {
    await page.setViewportSize({ width, height: 844 });
    await page.route("**/Factory/packages?*", (route) =>
      route.fulfill({
        json: packageList(
          new URL(route.request().url()).searchParams,
          layoutPackages,
        ),
      }),
    );
    let targetsAvailable = false;
    await page.route("**/results?*", (route) =>
      route.fulfill({
        json: {
          ...matrix,
          targets: targetsAvailable ? layoutTargets : [],
          rows: targetsAvailable ? layoutRows : [],
        },
      }),
    );
    await page.goto(packagesUrl);
    await expect(page.getByText("No build targets configured.")).toBeVisible();
    const table = page.getByRole("table", { name: "Packages" });
    await expect(table.getByRole("columnheader")).toHaveText([
      "Package",
      "Title",
    ]);
    await scrollResultsWindow(table);
    const baseline = await expectStableColumns(table);
    await expectResultWindows(table, baseline);

    targetsAvailable = true;
    await page.getByRole("button", { name: "Refresh", exact: true }).click();
    await expect(table.getByRole("columnheader")).toHaveText([
      "Package",
      "Title",
      "Status",
    ]);
    await scrollResultsWindow(table);
    await expectStableColumns(table);
  });
}

for (const [surface, url] of [
  ["Overview Packages", "/project/show/Factory"],
  ["Monitor", monitor],
  ["Package Build Results", "/package/show/Factory/hello"],
] as const) {
  test(`${surface} opens the selected building target log instead of details`, async ({
    page,
  }) => {
    await page.route("**/results?*", (route) =>
      route.fulfill({
        json: {
          ...matrix,
          targets: matrix.targets.slice(0, 2),
          rows: [
            {
              package: "hello",
              codes: ["building", "building"],
              details: { "0": "Building hello.spec", "1": "Building for ARM" },
            },
          ],
        } satisfies Schema["ResultMatrix"],
      }),
    );
    await page.goto(url);
    const badge = (arch: string) =>
      page.getByRole("link", {
        name:
          surface === "Overview Packages"
            ? `building standard / ${arch}: hello build log`
            : `building: hello standard ${arch} build log`,
        exact: true,
      });
    const linux = badge("x86_64");
    const arm = badge("aarch64");
    const armLog = "/package/live_build_log/Factory/hello/standard/aarch64";
    await expect(linux).toHaveAttribute("href", log);
    await expect(arm).toHaveAttribute("href", armLog);
    await checkA11y(page);
    await expect(
      page.getByRole("button", { name: /^building:.*status details/ }),
    ).toHaveCount(0);
    await arm.press("Enter");
    await expect(page).toHaveURL(armLog);
    await expect(page.getByRole("region", { name: panelName })).toHaveCount(0);
  });
}

function statusMatrix(
  code: Schema["ResultEvent"]["code"],
  details: string,
): Schema["ResultMatrix"] {
  return {
    ...matrix,
    targets: matrix.targets.slice(0, 1),
    rows: [{ package: "hello", codes: [code], details: { "0": details } }],
  };
}

for (const { surface, url, tabFrom, key } of [
  {
    surface: "Package Build Results",
    url: "/package/show/Factory/hello",
    tabFrom: "Binaries: standard x86_64",
    key: "Shift+Tab",
  },
  {
    surface: "Project Monitor",
    url: monitor,
    tabFrom: "hello",
    key: "Tab",
  },
]) {
  for (const { code, details } of [
    { code: "broken", details: "hello.spec could not be parsed" },
    { code: "blocked", details: "waiting for liburing to finish building" },
    { code: "unresolvable", details: refreshedDetails },
  ] as const) {
    test(`${surface} previews ${code} details on hover and keyboard focus`, async ({
      page,
    }) => {
      await page.route("**/results?*", (route) =>
        route.fulfill({ json: statusMatrix(code, details) }),
      );
      await page.goto(url);
      const badge = page.getByRole("button", {
        name: `${code}: hello standard x86_64 build status details`,
        exact: true,
      });
      const tooltip = page.getByRole("tooltip");
      await badge.hover();
      await expect(tooltip).toContainText(details);
      await page.mouse.move(0, 0);
      await expect(tooltip).toHaveCount(0);

      await page.getByRole("link", { name: tabFrom, exact: true }).focus();
      await page.keyboard.press(key);
      await expect(badge).toBeFocused();
      await expect(tooltip).toContainText(details);
    });
  }
}

test("Project Monitor dismisses cleared details without interrupting the package filter", async ({
  page,
}) => {
  const code = "unresolvable";
  const change = {
    package: "hello",
    repository: "standard",
    arch: "x86_64",
    code,
    details: null,
  } satisfies Schema["ResultEvent"];
  let publish!: () => void;
  const event = new Promise<void>((resolve) => {
    publish = resolve;
  });
  await page.route("**/results?*", (route) =>
    route.fulfill({ json: statusMatrix(code, refreshedDetails) }),
  );
  await page.route("**/results/events?*", async (route) => {
    await event;
    await route.fulfill({
      contentType: "text/event-stream",
      body: `id: cleared\nevent: result\ndata: ${JSON.stringify(change)}\n\n`,
    });
  });

  try {
    await page.goto(monitor);
    await page
      .getByRole("button", {
        name: `${code}: hello standard x86_64 build status details`,
        exact: true,
      })
      .click();
    const panel = page.getByRole("region", { name: "Build status details" });
    await expect(panel.getByRole("listitem")).toContainText(refreshedDetails);
    const filter = page.getByLabel("Package name");
    await filter.focus();
    await page.keyboard.type("he");
    await expect(filter).toHaveValue("he");
    await expect(filter).toBeFocused();
    await expect(panel).toBeVisible();

    publish();
    await expect(
      page.getByRole("link", {
        name: `${code}: hello standard x86_64 build log`,
        exact: true,
      }),
    ).toHaveAttribute("href", log);
    await expect(panel).toHaveCount(0);
    await expect(filter).toBeFocused();
    await page.keyboard.type("llo");
    await expect(filter).toHaveValue("hello");
  } finally {
    publish();
  }
});

for (const { surface, url, pkg } of [
  {
    surface: "project summary",
    url: "/project/show/Factory",
    pkg: null,
  },
  {
    surface: "package results",
    url: "/package/show/Factory/hello",
    pkg: "hello",
  },
  {
    surface: "filtered monitor",
    url: `${monitor}?repository=standard&arch=x86_64&package=HELLO`,
    pkg: null,
  },
]) {
  test(`refreshes ${surface} with one snapshot GET and resumes live updates`, async ({
    page,
    context,
  }) => {
    const overview = surface === "project summary";
    if (surface === "filtered monitor") {
      await page.setViewportSize({ width: 390, height: 844 });
    }
    const reads: { view: string | null; pkg: string | null }[] = [];
    let documents = 0;
    page.on("request", (request) => {
      if (request.resourceType() === "document") documents++;
    });

    let finishRefresh!: () => void;
    const refresh = new Promise<void>((resolve) => {
      finishRefresh = resolve;
    });
    let publish!: () => void;
    const event = new Promise<void>((resolve) => {
      publish = resolve;
    });
    await page.route("**/results?*", async (route) => {
      const { searchParams } = new URL(route.request().url());
      reads.push({
        view: searchParams.get("view"),
        pkg: searchParams.get("package"),
      });
      const read = reads.length;
      if (read === 2) await refresh;
      const status = read === 1 ? "building" : "unresolvable";
      await route.fulfill({
        json: {
          cursor: `snapshot-${read}`,
          targets: [matrix.targets[0]!],
          rows: [
            {
              package: "hello",
              details: {
                "0": read === 1 ? "Building hello.spec" : refreshedDetails,
              },
              codes: [status],
            },
            ...(pkg
              ? []
              : [{ package: "other", details: {}, codes: ["succeeded"] }]),
          ],
        },
      });
    });

    let sent = false;
    await page.route("**/results/events?*", async (route) => {
      const { searchParams } = new URL(route.request().url());
      let body = ": connected\n\n";
      if (
        !sent &&
        searchParams.get("since") === "snapshot-2" &&
        searchParams.get("package") === pkg
      ) {
        sent = true;
        await event;
        const change = {
          package: "hello",
          repository: "standard",
          arch: "x86_64",
          code: "unresolvable",
          details: `${liveDetails}\n${additionalDetails}`,
        } satisfies Schema["ResultEvent"];
        body = `id: after-live\nevent: result\ndata: ${JSON.stringify(change)}\n\n`;
      }
      await route.fulfill({ contentType: "text/event-stream", body });
    });

    const badge = (status: string) =>
      page.getByRole("button", {
        name: `${status}: hello standard x86_64 build status details`,
        exact: true,
      });
    async function expectStatus(status: "building" | "unresolvable") {
      if (status === "building") {
        await expect(
          page.getByRole("link", {
            name: "building: hello standard x86_64 build log",
          }),
        ).toHaveAttribute("href", log);
      } else {
        await expect(badge(status)).toBeVisible();
      }
      if (overview) {
        await expect(
          page.getByRole("link", {
            name: `${status === "building" ? "Building" : "Unresolvable"}: 1, standard / x86_64`,
          }),
        ).toBeVisible();
      }
    }
    try {
      await page.goto(url);
      const originalUrl = page.url();
      const button = page.getByRole("button", { name: "Refresh", exact: true });
      const { border } = await computedColors(page, {
        border: "--button-outline",
      });
      await expect(button).toHaveCSS("border-top-color", border);
      await expect(button).toHaveCSS("border-top-width", "1px");
      await expect(button).toHaveCSS("border-top-style", "solid");
      await expect(button).toHaveCSS("height", "36px");
      await expectStatus("building");
      await expect(badge("building")).toHaveCount(0);
      await button.click();
      await expect(button).toBeDisabled();
      await expect(
        page.getByText("Refreshing…", { exact: true }),
      ).toBeVisible();
      await expectStatus("building");
      finishRefresh();
      await expectStatus("unresolvable");
      await badge("unresolvable").click();
      const panel = page.getByRole("region", { name: "Build status details" });
      await expect(panel.getByRole("listitem")).toContainText(
        "pkgconfig(liburing)",
      );
      await expect(button).toBeEnabled();
      expect(reads).toEqual([
        { view: "matrix", pkg },
        { view: "matrix", pkg },
      ]);
      expect(documents).toBe(1);

      publish();
      await expect(panel.getByRole("listitem")).toHaveCount(2);
      await expect(panel.getByRole("listitem").nth(0)).toContainText(
        "pkgconfig(libseccomp)",
      );
      await expect(panel.getByRole("listitem").nth(1)).toContainText(
        "pkgconfig(libcap)",
      );
      await expect(panel.getByText(/pkgconfig\(liburing\)/)).toHaveCount(0);
      await expectStatus("unresolvable");
      expect(reads).toHaveLength(2);
      if (surface === "filtered monitor") {
        await context.grantPermissions(["clipboard-read", "clipboard-write"]);
        await panel
          .getByRole("button", { name: "Copy original details" })
          .click();
        await expect
          .poll(() => page.evaluate(() => navigator.clipboard.readText()))
          .toBe(`${liveDetails}\n${additionalDetails}`);
        await panel
          .getByRole("button", { name: "Close details" })
          .press("Enter");
        const status = badge("unresolvable");
        await expect(status).toBeFocused();
        await expect(page.getByRole("tooltip")).toContainText(liveDetails);
        await page.getByLabel("Package name").focus();
        await expect(page.getByRole("tooltip")).toHaveCount(0);
        await status.hover();
        await expect(page.getByRole("tooltip")).toContainText(
          additionalDetails,
        );
        await status.press("Enter");
        await expect(
          panel.getByRole("heading", { name: "Missing dependencies" }),
        ).toBeVisible();
        await checkA11y(page);
        await expect(page).toHaveURL(originalUrl);
        await expect(
          page.getByLabel("Repository", { exact: true }),
        ).toHaveValue("standard");
        await expect(page.getByLabel("Architecture")).toHaveValue("x86_64");
        await expect(page.getByLabel("Package name")).toHaveValue("HELLO");
        await expect(page.getByText("1 of 2 packages")).toBeVisible();
      }
    } finally {
      finishRefresh();
      publish();
    }
  });
}

test("virtualizes 5,000 packages and patches one build without fetching another snapshot or document", async ({
  page,
}) => {
  let documents = 0;
  let snapshots = 0;
  page.on("request", (request) => {
    if (request.resourceType() === "document") documents++;
    if (new URL(request.url()).pathname.endsWith("/results")) snapshots++;
  });
  let publish!: () => void;
  const event = new Promise<void>((resolve) => {
    publish = resolve;
  });
  const change = {
    package: "hello",
    repository: "standard",
    arch: "x86_64",
    code: "failed",
    details: "Missing file",
  } satisfies Schema["ResultEvent"];
  await page.route("**/results/events?*", async (route) => {
    await event;
    await route.fulfill({
      contentType: "text/event-stream",
      body: `id: next\nevent: result\ndata: ${JSON.stringify(change)}\n\n`,
    });
  });
  await page.goto(monitor);
  await expect(page.getByText("5000 of 5000 packages")).toBeVisible();
  const initial = page.getByRole("link", {
    name: "building: hello standard x86_64 build log",
  });
  const cell = page.getByRole("button", {
    name: /: hello standard x86_64 build status details$/,
  });
  await expect(initial).toHaveAttribute("href", log);
  expect(await page.getByRole("row").count()).toBeLessThan(200);
  const otherCells = page.getByRole("link", {
    name: /^succeeded: .* build log$/,
  });
  const before = await otherCells.allInnerTexts();
  expect(before).toContain("succeeded");
  publish();
  await expect(cell).toHaveAccessibleName(/^failed:/);
  expect(await otherCells.allInnerTexts()).toEqual(before);
  await cell.click();
  await expect(page.getByText("Missing file", { exact: true })).toBeVisible();
  expect(documents).toBe(1);
  expect(snapshots).toBe(1);
  await checkA11y(page);
});

test("filters on visible target columns and restores all filters from the URL", async ({
  page,
}) => {
  await page.goto(monitor);
  const pager = page.getByRole("navigation", {
    name: "Build results pagination",
  });
  await pager.getByRole("button", { name: "Next", exact: true }).click();
  await expect(pager.getByRole("status")).toHaveText("51–100 of 5000");
  await page.getByLabel("Repository", { exact: true }).selectOption("testing");
  await expect(pager.getByRole("status")).toHaveText("1–50 of 5000");
  await page.getByLabel("Repository", { exact: true }).selectOption("");
  await page.getByLabel("Status", { exact: true }).selectOption("building");
  await expect(page).toHaveURL(/[?&]status=building/);
  await expect(page.getByText("1 of 5000 packages")).toBeVisible();
  await expect(pager.getByRole("status")).toHaveText("1–1 of 1");
  await page.getByLabel("Repository", { exact: true }).selectOption("testing");
  await expect(
    page.getByText("No packages match these filters."),
  ).toBeVisible();
  await page.getByLabel("Status", { exact: true }).selectOption("succeeded");
  await page.getByLabel("Architecture").selectOption("aarch64");
  await page.getByLabel("Package name").fill("HELLO");
  await expect(page).toHaveURL(/[?&]package=HELLO/);
  await page.reload();
  await expect(page.getByText("1 of 5000 packages")).toBeVisible();
  await expect(page.getByLabel("Status", { exact: true })).toHaveValue(
    "succeeded",
  );
  await expect(
    page.getByRole("link", {
      name: "succeeded: hello testing aarch64 build log",
    }),
  ).toHaveAttribute(
    "href",
    "/package/live_build_log/Factory/hello/testing/aarch64",
  );
  await expect(
    page.getByRole("link", { name: "Binaries: hello testing aarch64" }),
  ).toHaveAttribute("href", "/package/binaries/Factory/hello/testing/aarch64");
  await expect(
    page.getByRole("link", { name: "Resources: hello testing aarch64" }),
  ).toHaveAttribute(
    "href",
    "/package/resources/Factory/hello?repository=testing&arch=aarch64",
  );
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page).toHaveURL(monitor);
  await expect(page.getByText("5000 of 5000 packages")).toBeVisible();
  await expect(pager.getByRole("status")).toHaveText("1–50 of 5000");
});

test("opens package and target status on a narrow project page without changing the count links", async ({
  page,
  context,
}) => {
  const details = `${refreshedDetails}\n${liveDetails}`;
  const targetDetails = "repository metadata is being republished";
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route("**/results?*", (route) =>
    route.fulfill({
      json: {
        ...matrix,
        targets: [
          { ...matrix.targets[0]!, state: "broken", details: targetDetails },
        ],
        rows: [
          {
            package: "hello",
            codes: ["unresolvable"],
            details: { "0": details },
          },
        ],
      } satisfies Schema["ResultMatrix"],
    }),
  );
  await page.goto("/project/show/Factory");
  const packages = page.getByRole("table", { name: "Packages" });
  const status = packages.getByRole("button", {
    name: "unresolvable: hello standard x86_64 build status details",
  });
  await status.hover();
  await expect(page.getByRole("tooltip")).toContainText(refreshedDetails);
  await page.mouse.move(0, 0);
  await expect(page.getByRole("tooltip")).toHaveCount(0);
  await packages.getByRole("link", { name: "hello", exact: true }).focus();
  await page.keyboard.press("Tab");
  await expect(status).toBeFocused();
  await expect(page.getByRole("tooltip")).toContainText(liveDetails);
  await page.keyboard.press("Enter");
  const panel = page.getByRole("region", { name: "Build status details" });
  const detailsRow = packages.locator("tr.build-inline-details-row");
  const columnCount = await packages.getByRole("columnheader").count();
  await expect(detailsRow.getByRole("cell")).toHaveAttribute(
    "colspan",
    String(columnCount),
  );
  expect(
    await detailsRow.evaluate(
      (row) => row.previousElementSibling?.querySelector("th")?.textContent,
    ),
  ).toBe("hello");
  await expect(
    panel.getByRole("heading", { name: "Build status details" }),
  ).toBeFocused();
  await expect(
    panel.getByRole("heading", { name: "Missing dependencies" }),
  ).toBeVisible();
  await expect(panel.getByRole("listitem").nth(0)).toContainText(
    "pkgconfig(liburing)",
  );
  await expect(panel.getByRole("listitem").nth(1)).toContainText(
    "pkgconfig(libseccomp)",
  );
  await page.getByRole("button", { name: "Copy original details" }).click();
  await expect
    .poll(() => page.evaluate(() => navigator.clipboard.readText()))
    .toBe(details);
  await expect(
    page.getByRole("link", { name: "Live Build Log" }),
  ).toHaveAttribute("href", log);
  await checkA11y(page);
  const target = page.getByRole("button", {
    name: /standard x86_64 target status details$/,
  });
  await target.click();
  await expect(status).toHaveAttribute("aria-expanded", "false");
  await expect(detailsRow).toHaveCount(0);
  await expect(target).toHaveAttribute("aria-expanded", "true");
  await expect(
    page
      .locator(".build-target")
      .filter({ has: target })
      .locator("dd.build-target-details")
      .getByRole("region", { name: panelName }),
  ).toBeVisible();
  await expect(page.getByText(targetDetails, { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Close details" }).click();
  await page
    .getByRole("link", { name: "Unresolvable: 1, standard / x86_64" })
    .click();
  await expect(page.getByLabel("Status", { exact: true })).toHaveValue(
    "unresolvable",
  );
  await expect(page.getByLabel("Repository", { exact: true })).toHaveValue(
    "standard",
  );
  await expect(page.getByLabel("Architecture")).toHaveValue("x86_64");
});

for (const reducedMotion of ["reduce", "no-preference"] as const) {
  test(`Package Build Results switches same-target diagnostics by keyboard (${reducedMotion})`, async ({
    page,
  }) => {
    await page.emulateMedia({ reducedMotion });
    const targetDetails = "Repository metadata is being republished";
    const pkgDetails = `${refreshedDetails}\n${liveDetails}\n${additionalDetails}`;
    const fixture = statusMatrix("unresolvable", pkgDetails);
    await page.route("**/results?*", (route) =>
      route.fulfill({
        json: {
          ...fixture,
          targets: [
            { ...fixture.targets[0]!, state: "broken", details: targetDetails },
          ],
        } satisfies Schema["ResultMatrix"],
      }),
    );
    await page.goto("/package/show/Factory/hello");
    const target = page.getByRole("button", {
      name: /standard x86_64 target status details$/,
    });
    const pkg = page.getByRole("button", {
      name: "unresolvable: hello standard x86_64 build status details",
      exact: true,
    });
    const wrapper = page.locator(".build-target").filter({ has: target });
    const details = wrapper.locator("dd.build-target-details");
    const panel = details.getByRole("region", { name: panelName });
    const heading = panel.getByRole("heading", { name: panelName });
    await expect(pkg).toHaveAttribute("aria-expanded", "false");
    await pkg.press("Space");
    await expect(pkg).toHaveAttribute("aria-expanded", "true");
    await expect(heading).toBeFocused();
    await expect(panel.getByRole("listitem")).toHaveCount(3);
    const panelId = await pkg.getAttribute("aria-controls");
    expect(panelId).toBeTruthy();
    await expect(panel).toHaveAttribute("id", panelId!);
    const mounted = await panel.elementHandle();
    await target.press("Enter");
    await expect(pkg).toHaveAttribute("aria-expanded", "false");
    await expect(target).toHaveAttribute("aria-expanded", "true");
    await expect(target).toHaveAttribute("aria-controls", panelId!);
    await expect(panel.getByText(targetDetails, { exact: true })).toBeVisible();
    await expect(panel.getByRole("listitem")).toHaveCount(0);
    expect(await mounted?.evaluate((element) => element.isConnected)).toBe(
      true,
    );
    await expect(heading).toBeFocused();
    await checkA11y(page);

    await page.keyboard.press("Escape");
    await expect(target).toBeFocused();
    await expect(target).toHaveAttribute("aria-expanded", "false");
    await expect(panel).toHaveCount(0);
    await expect(details).toHaveCount(0);

    await target.press("Space");
    await expect(heading).toBeFocused();
    await target.press("Space");
    await expect(target).toBeFocused();
    await expect(panel).toHaveCount(0);
    await pkg.press("Enter");
    await panel.getByRole("button", { name: "Close details" }).press("Enter");
    await expect(pkg).toBeFocused();
    await expect(panel).toHaveCount(0);
  });
}

test("anchors the newly opened Monitor row while an earlier row collapses", async ({
  page,
}) => {
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.setViewportSize({ width: 1280, height: 1050 });
  // Reuse the Monitor matrix with diagnostics around the middle of the window.
  const rows = matrix.rows
    .slice(0, 240)
    .map((row: Schema["ResultRow"], index: number) =>
      index >= 140 && index <= 142
        ? {
            ...row,
            codes: ["unresolvable", "broken"],
            details: {
              "0": `${refreshedDetails}\n${liveDetails}\n${additionalDetails}`,
              "1": `${row.package}.spec could not be parsed`,
            },
          }
        : { ...row, codes: row.codes.slice(0, 2) },
    );
  await page.route("**/results?*", (route) =>
    route.fulfill({
      json: { ...matrix, targets: matrix.targets.slice(0, 2), rows },
    }),
  );
  await page.goto(monitor);
  const pager = page.getByRole("navigation", {
    name: "Build results pagination",
  });
  await pager.getByLabel("Per page").selectOption("100");
  const table = page.getByRole("table", { name: "Build results" });
  await expect(
    table.getByRole("rowheader", { name: "hello", exact: true }),
  ).toBeVisible();
  await scrollResultsWindow(table);
  const firstPage = await expectStableColumns(table);
  await pager.getByRole("button", { name: "Next", exact: true }).click();
  await expect(pager.getByRole("status")).toHaveText("101–200 of 240");
  await scrollResultsWindow(table);
  await expectStableColumns(table, firstPage);
  await table.evaluate((element) =>
    window.scrollTo(
      0,
      element.getBoundingClientRect().top +
        scrollY +
        element.clientHeight * 0.44,
    ),
  );
  const row = (pkg: string) =>
    table.getByRole("row").filter({
      has: page.getByRole("rowheader", { name: pkg, exact: true }),
    });
  const previous = row("pkg-140");
  const next = row("pkg-141");
  const first = previous.getByRole("button", { name: /^unresolvable:/ });
  const sameRow = previous.getByRole("button", { name: /^broken:/ });
  const second = next.getByRole("button", { name: /^broken:/ });
  const last = row("pkg-142").getByRole("button", { name: /^broken:/ });
  const panel = table.getByRole("region", { name: panelName });
  const detailRows = table.locator("tr.build-inline-details-row");
  const settledHeightGap = () =>
    detailRows.evaluate((element) => {
      const animated = element.querySelector(".build-inline-details")!;
      return Math.abs(
        animated.getBoundingClientRect().height -
          animated.firstElementChild!.getBoundingClientRect().height,
      );
    });
  await first.click();
  await expect(panel.getByRole("listitem")).toHaveCount(3);
  await expect.poll(settledHeightGap).toBeLessThanOrEqual(1);
  const longHeight = await detailRows.evaluate(
    (element) => element.getBoundingClientRect().height,
  );
  await sameRow.press("Enter");
  await expect(
    panel.getByText("pkg-140.spec could not be parsed", { exact: true }),
  ).toBeVisible();
  await expect(first).toHaveAttribute("aria-expanded", "false");
  await expect(sameRow).toHaveAttribute("aria-expanded", "true");
  await expect
    .poll(() =>
      detailRows.evaluate((element) => element.getBoundingClientRect().height),
    )
    .toBeLessThan(longHeight - 20);
  await expect.poll(settledHeightGap).toBeLessThanOrEqual(1);

  // Activate two different rows in one frame. Only the last owns an
  // accessible panel, even if the earlier row is still animating out.
  const intermediate = await second.elementHandle();
  const { original, exitSamples } = await last.evaluate(
    async (trigger, other) => {
      const host = trigger.closest("tr")!;
      host.scrollIntoView({ block: "center" });
      await new Promise(requestAnimationFrame);
      const original = host.getBoundingClientRect().top;
      const exiting = document.querySelector("tr.build-inline-details-row")!;
      const initialHeight = exiting.getBoundingClientRect().height;
      (other as HTMLButtonElement).click();
      (trigger as HTMLButtonElement).click();
      const exitSamples = [];
      const deadline = performance.now() + 800;
      while (exiting.isConnected && performance.now() < deadline) {
        await new Promise(requestAnimationFrame);
        if (!exiting.isConnected) break;
        const detail = exiting.getBoundingClientRect();
        if (detail.height <= 1 || detail.height >= initialHeight - 1) continue;
        const before = exiting.previousElementSibling!.getBoundingClientRect();
        const after =
          exiting.parentElement!.nextElementSibling!.getBoundingClientRect();
        exitSamples.push(
          Math.max(
            Math.abs(detail.top - before.bottom),
            Math.abs(after.top - detail.bottom),
          ),
        );
      }
      return { original, exitSamples };
    },
    intermediate!,
  );
  expect(exitSamples.length).toBeGreaterThan(0);
  expect(Math.max(...exitSamples)).toBeLessThanOrEqual(1);
  await expect(last).toHaveAttribute("aria-expanded", "true");
  await expect(second).toHaveAttribute("aria-expanded", "false");
  await expect(panel.getByRole("heading", { name: panelName })).toBeFocused();
  await expect(
    panel.getByText("pkg-142.spec could not be parsed", { exact: true }),
  ).toBeVisible();
  await expect(detailRows).toHaveCount(1);
  const bounds = await detailRows.evaluate((element) => {
    const host = element.previousElementSibling!.getBoundingClientRect();
    const details = element.getBoundingClientRect();
    const following =
      element.parentElement!.nextElementSibling!.getBoundingClientRect();
    return {
      top: host.top,
      startGap: details.top - host.bottom,
      endGap: following.top - details.bottom,
    };
  });
  expect(Math.abs(bounds.top - original)).toBeLessThanOrEqual(4);
  expect(Math.abs(bounds.startGap)).toBeLessThanOrEqual(1);
  expect(Math.abs(bounds.endGap)).toBeLessThanOrEqual(1);

  const scrollPosition = await page.evaluate(() => scrollY);
  await page.evaluate(() => window.scrollTo(0, 0));
  await expect(last).toHaveCount(0);
  await page.evaluate(
    (position) => window.scrollTo(0, position),
    scrollPosition,
  );
  await expect(last).toHaveAttribute("aria-expanded", "true");
  await expect(
    panel.getByText("pkg-142.spec could not be parsed", { exact: true }),
  ).toBeVisible();
  await expect(
    panel.getByRole("heading", { name: panelName }),
  ).not.toBeFocused();
  await page.getByLabel("Package name").fill("hello");
  await expect(panel).toHaveCount(0);
  await expect(page.getByLabel("Package name")).toBeFocused();
  await page.getByLabel("Package name").clear();
  await expect(page.getByText("240 of 240 packages")).toBeVisible();
  await expect(pager.getByRole("status")).toHaveText("1–100 of 240");
  await pager.getByRole("button", { name: "Next", exact: true }).click();
  await page.evaluate(
    (position) => window.scrollTo(0, position),
    scrollPosition,
  );
  await expect(last).toHaveAttribute("aria-expanded", "false");
});

test("keeps future codes visible and filterable and renders null cells without links", async ({
  page,
}) => {
  // An unrecognized code can also be a name inherited from Object.prototype.
  const code = "constructor";
  const standard = {
    repository: "standard",
    arch: "x86_64",
    state: "building",
    details: null,
    dirty: false,
  } satisfies Schema["TargetEvent"];
  const testing = { ...standard, repository: "testing" };
  await page.route("**/results?*", (route) => {
    const { searchParams } = new URL(route.request().url());
    return route.fulfill({
      json:
        searchParams.get("view") === "summary"
          ? ({
              cursor: "future",
              targets: [
                { ...standard, counts: { [code]: 1, succeeded: 1 } },
                { ...testing, counts: { succeeded: 1 } },
              ],
            } satisfies Schema["ResultSummary"])
          : {
              cursor: "future",
              targets: [standard, testing],
              rows: [
                { package: "hello", codes: [code, null], details: {} },
                {
                  package: "other",
                  codes: ["succeeded", "succeeded"],
                  details: {},
                },
              ],
            },
    });
  });
  await page.goto("/project/show/Factory");
  const count = page.getByRole("link", {
    name: `${code}: 1, standard / x86_64`,
  });
  const pill = count.locator('[data-slot="badge"]');
  await expect(pill).toHaveText(code);
  await expect(count.getByText("1", { exact: true })).toBeVisible();
  await expect(pill).toHaveAttribute("data-tone", "neutral");
  await count.click();
  await expect(page).toHaveURL(new RegExp(`[?&]status=${code}`));
  await expect(page.getByText("1 of 2 packages")).toBeVisible();
  const status = page.getByLabel("Status", { exact: true });
  await expect(status).toHaveValue(code);
  const hello = page.getByRole("row").filter({
    has: page.getByRole("rowheader", { name: "hello", exact: true }),
  });
  const badge = hello.getByRole("link", {
    name: `${code}: hello standard x86_64 build log`,
  });
  const badgeChip = badge.locator(".build-status-chip");
  await expect(badgeChip).toHaveText(code);
  await expect(badgeChip).toHaveAttribute("data-tone", "neutral");
  await expect(badge).toHaveAttribute("href", log);

  await page.getByRole("button", { name: "Clear filters" }).click();
  const emptyCell = hello.getByRole("cell", { name: "No result", exact: true });
  await expect(emptyCell).toBeVisible();
  await expect(emptyCell.getByRole("link")).toHaveCount(0);
  await expect(emptyCell.getByRole("button")).toHaveCount(0);
  await status.selectOption(code);
  await expect(page.getByText("1 of 2 packages")).toBeVisible();
});

test("the narrow result matrix scrolls from the keyboard and exposes the warning status key", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 800 });
  await page.route("**/results?*", (route) =>
    route.fulfill({ json: { ...matrix, rows: matrix.rows.slice(0, 1) } }),
  );
  await page.goto(monitor);
  const results = page.getByRole("region", {
    name: "Build results",
    exact: true,
  });
  await expect(results).toHaveAttribute("tabindex", "0");
  await results.press("ArrowRight");
  await expect
    .poll(() => results.evaluate((element) => element.scrollLeft))
    .toBeGreaterThan(0);

  await page.getByText("Build status key", { exact: true }).press("Enter");
  const warning = page
    .getByRole("group")
    .filter({ hasText: "Build status key" })
    .getByText("unresolvable", { exact: true });
  await expect(warning).toBeVisible();
  await expect(warning).toHaveAttribute("data-tone", "warning");
  await expect(
    page.getByText(
      "The build cannot start because required packages are missing or ambiguous.",
    ),
  ).toBeVisible();
});

test("opens generated packages from the monitor without stripping their names", async ({
  page,
}) => {
  const generated = ["_product:demo", "_patchinfo:42"];
  await page.route(
    (url) =>
      url.pathname === "/ui-api/v1/projects/Factory/results" &&
      !url.searchParams.has("package"),
    (route) =>
      route.fulfill({
        json: {
          cursor: matrix.cursor,
          targets: matrix.targets.slice(0, 1),
          rows: generated.map((packageName) => ({
            package: packageName,
            codes: ["succeeded"],
            details: {},
          })),
        } satisfies Schema["ResultMatrix"],
      }),
  );
  for (const packageName of generated) {
    await page.goto(monitor);
    await page
      .getByRole("rowheader", { name: packageName, exact: true })
      .getByRole("link", { name: packageName, exact: true })
      .click();
    await expect(page).toHaveURL(`/package/show/Factory/${packageName}`);
    await expect(
      page.getByRole("heading", { name: packageName, level: 1 }),
    ).toBeVisible();
    await expect(
      page.getByRole("heading", { name: "Source Files" }),
    ).toBeVisible();
  }
});
