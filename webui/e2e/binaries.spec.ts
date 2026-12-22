import { readFile } from "node:fs/promises";
import type { Schema } from "../src/api/client";
import { matrix } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const packageRoute = "/package/show/Factory/hello";
const binariesRoute = "/package/binaries/Factory/hello/standard";
const binariesApi =
  "/ui-api/v1/projects/Factory/packages/hello/repositories/standard";

test("opens a build target from the package overview and saves the original RPM", async ({
  page,
}) => {
  const payload = Buffer.from([0xed, 0xab, 0xee, 0xdb, 0, 0xff, 0x80]);
  const rpm = {
    filename: "hello+debug-1.0-1.x86_64.rpm",
    size: payload.length,
    mtime: 1_700_000_000,
  } satisfies Schema["BuildBinary"];
  const x86 = `${binariesApi}/x86_64/binaries`;
  await page.route(x86, (route) => route.fulfill({ json: [rpm] }));
  await page.route(
    (url) => url.pathname === `${x86}/hello%2Bdebug-1.0-1.x86_64.rpm`,
    (route) =>
      route.fulfill({ body: payload, contentType: "application/x-rpm" }),
  );
  await page.route(`${binariesApi}/aarch64/binaries`, (route) =>
    route.fulfill({ json: [] }),
  );

  await page.goto(packageRoute);
  const binaries = page.getByRole("link", {
    name: "Binaries: standard x86_64",
  });
  await expect(
    page.getByRole("link", { name: "Resources: standard x86_64" }),
  ).toHaveAttribute(
    "href",
    "/package/resources/Factory/hello?repository=standard&arch=x86_64",
  );
  await binaries.press("Enter");
  await expect(page).toHaveURL(`${binariesRoute}/x86_64`);
  await expect(page.getByText("Repository", { exact: true })).toBeVisible();
  await expect(page.getByText("Architecture", { exact: true })).toBeVisible();
  const table = page
    .getByRole("region", { name: "Build artifacts" })
    .getByRole("table", { name: "Build artifacts" });
  await expect(
    table.getByRole("rowheader", { name: rpm.filename }),
  ).toBeVisible();
  await expect(
    table.getByRole("cell", { name: `${rpm.size}`, exact: true }),
  ).toBeVisible();
  await expect(table.locator("time")).toHaveAttribute(
    "datetime",
    "2023-11-14T22:13:20.000Z",
  );
  await checkA11y(page);

  const button = page.getByRole("button", { name: `Download ${rpm.filename}` });
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    button.press("Enter"),
  ]);
  expect(download.suggestedFilename()).toBe(rpm.filename);
  expect(await readFile(await download.path())).toEqual(payload);

  await page
    .getByRole("navigation", { name: "Package", exact: true })
    .getByRole("link", { name: "Overview" })
    .click();
  await page.getByRole("link", { name: "Binaries: standard aarch64" }).click();
  await expect(page).toHaveURL(`${binariesRoute}/aarch64`);
  await expect(
    page.getByText("No binaries are available for this build target."),
  ).toBeVisible();
  await expect(table).toHaveCount(0);
});

test("downloads a flavor-only artifact from the monitor and returns to its source package", async ({
  page,
}) => {
  const flavor = "hello:tools";
  const target =
    "/ui-api/v1/projects/Factory/packages/hello%3Atools/repositories/standard/aarch64/binaries";
  const payload = Buffer.from([0, 0xff, 0x80, 0x0a]);
  const filename = "hello-tools-1.0-1.aarch64.rpm";
  await page.route(
    (url) =>
      url.pathname === "/ui-api/v1/projects/Factory/results" &&
      !url.searchParams.has("package"),
    (route) =>
      route.fulfill({
        json: {
          cursor: matrix.cursor,
          targets: matrix.targets.slice(0, 2),
          rows: [
            {
              package: "hello",
              details: {},
              codes: ["succeeded", "succeeded"],
            },
            { package: flavor, details: {}, codes: [null, "succeeded"] },
          ],
        } satisfies Schema["ResultMatrix"],
      }),
  );
  await page.route(`${binariesApi}/aarch64/binaries`, (route) =>
    route.fulfill({ json: [] }),
  );
  await page.route(
    (url) => url.pathname === target,
    (route) =>
      route.fulfill({
        json: [{ filename, size: payload.length, mtime: 0 }],
      }),
  );
  await page.route(
    (url) => url.pathname === `${target}/${filename}`,
    (route) =>
      route.fulfill({ body: payload, contentType: "application/x-rpm" }),
  );

  await page.goto("/project/monitor/Factory");
  const row = page.getByRole("row").filter({
    has: page.getByRole("rowheader", { name: flavor, exact: true }),
  });
  await expect(
    row.getByRole("link", { name: flavor, exact: true }),
  ).toHaveAttribute("href", packageRoute);
  await expect(
    row.getByRole("link", {
      name: `succeeded: ${flavor} standard aarch64 build log`,
    }),
  ).toHaveAttribute(
    "href",
    `/package/live_build_log/Factory/${flavor}/standard/aarch64`,
  );
  await row
    .getByRole("link", { name: `Binaries: ${flavor} standard aarch64` })
    .click();
  await expect(page).toHaveURL(
    `/package/binaries/Factory/${flavor}/standard/aarch64`,
  );
  const table = page.getByRole("table", { name: "Build artifacts" });
  await expect(table.getByRole("rowheader", { name: filename })).toBeVisible();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    table.getByRole("button", { name: `Download ${filename}` }).click(),
  ]);
  expect(download.suggestedFilename()).toBe(filename);
  expect(await readFile(await download.path())).toEqual(payload);

  await expect(
    page
      .getByRole("navigation", { name: "Breadcrumb" })
      .getByRole("link", { name: "hello", exact: true }),
  ).toHaveAttribute("href", packageRoute);
  await page
    .getByRole("navigation", { name: "Package", exact: true })
    .getByRole("link", { name: "Overview" })
    .click();
  await expect(page).toHaveURL(packageRoute);
  await expect(page.getByRole("link", { name: "hello.spec" })).toBeVisible();

  await page.getByRole("link", { name: "Binaries: standard aarch64" }).click();
  await expect(
    page.getByText("No binaries are available for this build target."),
  ).toBeVisible();
});

test("lists a flavor's artifacts without saving forbidden or missing files", async ({
  page,
}) => {
  const api =
    "/ui-api/v1/projects/home%3Aalice/packages/hello%3Atools/repositories/standard/x86_64/binaries";
  const url = "/package/binaries/home:alice/hello:tools/standard/x86_64";
  const denied = "restricted+tools";
  const missing = "removed-tools.rpm";
  await page.route(
    (requestUrl) => requestUrl.pathname === api,
    (route) =>
      route.fulfill({
        json: [
          { filename: denied, size: 200, mtime: 0 },
          { filename: missing, size: 100, mtime: 0 },
        ] satisfies Schema["BuildBinary"][],
      }),
  );
  for (const [filename, status, code, title] of [
    [denied, 403, "permission_denied", "Permission denied"],
    [missing, 404, "unknown_file", "Artifact not found"],
  ] as const) {
    await page.route(
      (requestUrl) =>
        requestUrl.pathname === `${api}/${encodeURIComponent(filename)}`,
      (route) =>
        route.fulfill({
          status,
          contentType: "application/problem+json",
          json: { type: "about:blank", status, code, title },
        }),
    );
  }

  const downloads: string[] = [];
  page.on("download", (download) =>
    downloads.push(download.suggestedFilename()),
  );
  await page.goto(url);
  const table = page.getByRole("table", { name: "Build artifacts" });
  const fileRow = (filename: string) =>
    table.getByRole("row").filter({
      has: page.getByRole("rowheader", { name: filename, exact: true }),
    });
  const deniedRow = fileRow(denied);
  const missingRow = fileRow(missing);
  const deniedDownload = deniedRow.getByRole("button", {
    name: `Download ${denied}`,
  });
  await deniedDownload.click();
  const denial = "You do not have permission to download this file.";
  await expect(deniedRow.getByRole("status")).toContainText(denial);
  await expect(deniedDownload).toHaveAccessibleDescription(
    `${denied}: Could not download. ${denial}`,
  );
  await expect(missingRow.getByRole("status")).toBeEmpty();
  await missingRow.getByRole("button", { name: `Download ${missing}` }).click();
  await expect(missingRow.getByRole("status")).toContainText(
    "This file is no longer available",
  );
  await expect(deniedRow.getByRole("status")).toContainText(denial);
  await expect(page).toHaveURL(url);
  await expect(table).toBeVisible();
  expect(downloads).toEqual([]);
});
