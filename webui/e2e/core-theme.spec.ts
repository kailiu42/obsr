import { AxeBuilder } from "@axe-core/playwright";
import type { Page } from "@playwright/test";
import { log, matrix } from "../src/test/fixtures/p1";
import { expect, test } from "./support/mockApi";

const source = "/projects/Factory/packages/hello/files/hello.spec";
const logPage = "/package/live_build_log/Factory/hello/standard/x86_64";
const buildLog =
  "/ui-api/v1/projects/Factory/packages/hello/repositories/standard/x86_64/log";
const code = "Name: hello\nVersion: 1.0\nSummary: A greeting\n";
const output =
  "Building hello-1.0\nCompiling main.c\nerror: missing dependency\n";

async function scanContrast(page: Page, scope = ".core-page") {
  const { violations } = await new AxeBuilder({ page })
    .include(scope)
    .withRules(["color-contrast"])
    .analyze();
  expect(
    violations.flatMap(({ nodes }) =>
      nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
    ),
  ).toEqual([]);
}

for (const theme of ["light", "dark"] as const) {
  test.describe(theme, () => {
    test.use({ colorScheme: theme, viewport: { width: 1360, height: 900 } });

    test("core pages and build states pass text contrast", async ({
      page,
    }, info) => {
      await page.route(`${buildLog}?*`, (route) =>
        route.fulfill({
          json: {
            ...log,
            end_offset: output.length,
            text: output,
            job: { ...log.job, code: "failed" },
          },
        }),
      );
      await page.route(`/ui-api/v1${source}?*`, (route) =>
        route.fulfill({ body: code, contentType: "application/octet-stream" }),
      );
      await page.route(
        (url) =>
          url.pathname === "/ui-api/v1/projects/Factory/results" &&
          url.searchParams.get("view") !== "summary" &&
          !url.searchParams.has("package"),
        (route) =>
          route.fulfill({
            json: {
              ...matrix,
              rows: [
                {
                  ...matrix.rows[0],
                  codes: ["building", "failed", "unresolvable", "succeeded"],
                },
                ...matrix.rows.slice(1, 10),
              ],
            },
          }),
      );

      const surfaces = [
        {
          name: "dashboard",
          url: "/",
          ready: () =>
            page
              .getByRole("region", { name: "Public Projects" })
              .getByRole("link", { name: /Factory/ }),
        },
        {
          name: "projects",
          url: "/project",
          ready: () =>
            page
              .getByRole("main")
              .getByRole("link", { name: "Factory", exact: true }),
        },
        {
          name: "project",
          url: "/project/show/Factory",
          ready: () => page.getByRole("link", { name: "hello", exact: true }),
        },
        {
          name: "package",
          url: "/package/show/Factory/hello",
          ready: () =>
            page.getByRole("link", { name: "hello.spec", exact: true }),
        },
        {
          name: "editor",
          url: source,
          ready: () => page.getByRole("textbox", { name: "hello.spec" }),
        },
        {
          name: "matrix",
          url: "/project/monitor/Factory",
          ready: () =>
            page.getByRole("link", { name: /unresolvable: hello.*build log/ }),
        },
        {
          name: "log",
          url: logPage,
          ready: () => page.getByRole("log", { name: "Build output" }),
        },
      ];

      for (const { name, url, ready } of surfaces) {
        await test.step(name, async () => {
          await page.goto(url);
          if (theme === "dark")
            await expect(page.locator("html")).toHaveClass(/\bdark\b/);
          else await expect(page.locator("html")).not.toHaveClass(/\bdark\b/);
          await expect(ready().first()).toBeVisible();
          if (name === "editor") {
            await expect(ready()).toContainText("Version:");
            await page
              .getByRole("button", { name: "Edit", exact: true })
              .click();
            await expect(ready()).toBeEditable();
          }
          if (name === "log")
            await expect(ready()).toContainText("missing dependency");
          await scanContrast(page);
          if (process.env.OBSR_CORE_SCREENSHOTS) {
            await page.screenshot({
              path: info.outputPath(`${name}-${theme}.png`),
              animations: "disabled",
            });
          }
          if (name === "project") {
            await page.getByRole("button", { name: "Trigger Rebuild" }).click();
            await expect(
              page.getByRole("dialog", { name: "Trigger Rebuild" }),
            ).toBeVisible();
            await scanContrast(page, '[role="dialog"]');
          }
        });
      }
    });

    for (const { path, name } of [
      { path: "/project/new", name: "Create Project" },
      { path: "/package/new/Factory", name: "Create Package" },
    ]) {
      test(`${name} dialog passes text contrast`, async ({ page }) => {
        await page.goto(path);
        const dialog = page.getByRole("dialog", { name });
        await expect(dialog).toBeVisible();
        await expect(
          dialog.getByRole("textbox", { name: / name/i }),
        ).toBeFocused();
        await scanContrast(page, '[role="dialog"]');
      });
    }
  });
}

test("dashboard keeps its links usable on narrow screens with reduced motion", async ({
  page,
}) => {
  await page.setViewportSize({ width: 360, height: 780 });
  await page.goto("/");
  await expect(
    page.getByRole("heading", { name: "Welcome to OBSR" }),
  ).toBeVisible();
  await expect(
    page.getByRole("link", { name: "Browse Projects", exact: true }),
  ).toHaveAttribute("href", "/project");
  const projects = page.getByRole("region", { name: "Public Projects" });
  const factory = projects.getByRole("link", { name: /Factory/ });
  await expect(factory).toBeVisible();
  expect(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= window.innerWidth,
    ),
  ).toBe(true);
  await factory.focus();
  await expect(factory).toBeFocused();
  await factory.press("Enter");
  await expect(page).toHaveURL("/project/show/Factory");
});

test("dashboard distinguishes a failed project lookup from an empty result", async ({
  page,
}) => {
  let fail = true;
  await page.route(
    (url) => url.pathname === "/ui-api/v1/projects",
    (route) =>
      fail
        ? route.fulfill({ status: 503 })
        : route.fulfill({ json: { items: [], next_cursor: null } }),
  );
  await page.goto("/");
  await expect(page.getByRole("alert")).toHaveText("Could not load projects.");
  fail = false;
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await expect(
    page.getByText("No public projects are available."),
  ).toBeVisible();
});
