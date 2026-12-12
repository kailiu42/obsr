import type { Schema } from "../src/api/draft";
import { checkA11y, expect, test } from "./support/mockApi";

const monitor = "/project/monitor/Factory";
const log = "/package/live_build_log/Factory/hello/standard/x86_64";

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
  await page.getByRole("button", { name: "Clear filters" }).click();
  await expect(page).toHaveURL(monitor);
  await expect(page.getByText("5000 of 5000 packages")).toBeVisible();
});

test("links target counts to the monitor and package results to the matching log", async ({
  page,
}) => {
  await page.goto("/project/show/Factory");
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
