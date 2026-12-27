import type { Schema } from "../src/api/client";
import { matrix } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";
import { computedColors } from "./support/visual";

const monitor = "/project/monitor/Factory";
const log = "/package/live_build_log/Factory/hello/standard/x86_64";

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
  }) => {
    const overview = surface === "project summary";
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
      const status =
        read === 1 ? "building" : read === 2 ? "failed" : "succeeded";
      await route.fulfill({
        json: {
          cursor: `snapshot-${read}`,
          targets: [matrix.targets[0]!],
          rows: [
            { package: "hello", details: {}, codes: [status] },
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
          code: "succeeded",
          details: "Live update",
        } satisfies Schema["ResultEvent"];
        body = `id: after-live\nevent: result\ndata: ${JSON.stringify(change)}\n\n`;
      }
      await route.fulfill({ contentType: "text/event-stream", body });
    });

    const badge = (status: string) =>
      page.getByRole("link", {
        name: `${status}: hello standard x86_64 build log`,
        exact: true,
      });
    async function expectStatus(status: string) {
      await expect(badge(status)).toBeVisible();
      if (overview) {
        const count = status === "succeeded" ? 2 : 1;
        await expect(
          page.getByRole("link", {
            name: `${count} ${status}: standard x86_64`,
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
      await button.click();
      await expect(button).toBeDisabled();
      await expect(
        page.getByText("Refreshing…", { exact: true }),
      ).toBeVisible();
      await expectStatus("building");
      finishRefresh();
      await expectStatus("failed");
      await expect(button).toBeEnabled();
      expect(reads).toEqual([
        { view: "matrix", pkg },
        { view: "matrix", pkg },
      ]);
      expect(documents).toBe(1);

      publish();
      await expectStatus("succeeded");
      expect(reads).toHaveLength(2);
      if (surface === "filtered monitor") {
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
  const cell = page.locator(`a[href="${log}"]`);
  await expect(cell).toHaveAccessibleName(/^building:/);
  expect(await page.getByRole("row").count()).toBeLessThan(200);
  const otherCells = page.locator(
    `a[href*="/live_build_log/"]:not([href="${log}"])`,
  );
  const before = await otherCells.allInnerTexts();
  expect(before).toContain("succeeded");
  publish();
  await expect(cell).toHaveAccessibleName(/^failed:/);
  await expect(cell).toHaveAccessibleDescription("Missing file");
  expect(await otherCells.allInnerTexts()).toEqual(before);
  expect(documents).toBe(1);
  expect(snapshots).toBe(1);
  await checkA11y(page);
});

test("filters on visible target columns and restores all filters from the URL", async ({
  page,
}) => {
  await page.goto(monitor);
  await page.getByLabel("Status", { exact: true }).selectOption("building");
  await expect(page).toHaveURL(/[?&]status=building/);
  await expect(page.getByText("1 of 5000 packages")).toBeVisible();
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
});

test("links target counts to the monitor and package results to the matching log", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.goto("/project/show/Factory");
  const packages = page.getByRole("table", { name: "Packages" });
  const status = packages.getByRole("link", {
    name: "1 building / 4: hello build results",
  });
  await expect(status).toHaveAccessibleDescription(
    "standard / x86_64: building; standard / aarch64: succeeded; testing / x86_64: succeeded; testing / aarch64: succeeded",
  );
  await packages.getByRole("link", { name: "hello", exact: true }).focus();
  await page.keyboard.press("Tab");
  await expect(status).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(page.getByLabel("Package name")).toHaveValue("hello");
  await expect(page.getByText("1 of 5000 packages")).toBeVisible();
  await page.goBack();
  await page.getByRole("link", { name: "1 building: standard x86_64" }).click();
  await expect(page.getByText("1 of 5000 packages")).toBeVisible();
  await expect(page.getByLabel("Repository", { exact: true })).toHaveValue(
    "standard",
  );
  await expect(page.getByLabel("Architecture")).toHaveValue("x86_64");
  await page.getByRole("link", { name: "hello", exact: true }).click();
  await expect(
    page.getByRole("link", {
      name: "building: hello standard x86_64 build log",
    }),
  ).toHaveAttribute("href", log);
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
    name: `1 ${code}: standard x86_64`,
  });
  const countChip = count.locator(".build-status-chip");
  await expect(countChip).toHaveText(`1 ${code}`);
  await expect(countChip).toHaveAttribute("data-tone", "neutral");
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
