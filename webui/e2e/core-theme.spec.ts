import { idleServices, log, matrix } from "../src/test/fixtures/p1";
import { expectHighlight } from "./support/editor";
import { expect, test } from "./support/mockApi";
import { auditVisual, pinTheme, visualCases } from "./support/visual";

const source = "/projects/Factory/packages/hello/files/hello.spec";
const logPage = "/package/live_build_log/Factory/hello/standard/x86_64";
const buildLog =
  "/ui-api/v1/projects/Factory/packages/hello/repositories/standard/x86_64/log";
const code = "Name: hello\nVersion: 1.0\nSummary: A greeting\n";
const output =
  "Building hello-1.0\nCompiling main.c\nerror: missing dependency\n";

for (const visual of visualCases) {
  test.describe(visual.name, () => {
    test.use(visual.options);
    test.beforeEach(async ({ page }) => {
      await pinTheme(page, visual.theme);
    });

    test("homepage and theme menu", async ({ page }, info) => {
      await page.goto("/");
      await expect(
        page.getByRole("heading", { name: "Welcome to OBSR" }),
      ).toBeVisible();
      await expect(
        page
          .getByRole("region", { name: "Public Projects" })
          .getByRole("link", { name: /Factory distribution/ }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "homepage");

      await page.getByRole("button", { name: "Theme", exact: true }).click();
      const menu = page.getByRole("menu");
      await expect(menu).toBeVisible();
      await expect(
        menu.getByRole("menuitemradio", { checked: true }),
      ).toHaveAccessibleName(visual.theme === "light" ? "Light" : "Dark");
      await auditVisual(page, info, visual, "theme-menu", { fullPage: false });
    });

    test("project list", async ({ page }, info) => {
      await page.goto("/project");
      await expect(
        page.getByRole("heading", { name: "Public Projects" }),
      ).toBeVisible();
      await expect(
        page
          .getByRole("main")
          .getByRole("link", { name: "Factory", exact: true }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "project-list");
    });

    test("project overview and rebuild confirmation", async ({
      page,
    }, info) => {
      await page.goto("/project/show/Factory");
      await expect(
        page.getByRole("heading", { name: "Factory distribution" }),
      ).toBeVisible();
      await expect(
        page.getByRole("link", { name: "hello", exact: true }),
      ).toBeVisible();
      await expect(
        page.getByRole("heading", { name: "Build Results", exact: true }),
      ).toBeVisible();
      await expect(
        page.getByRole("columnheader", { name: "Status", exact: true }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "project-overview");

      await page.getByRole("button", { name: "Trigger Rebuild" }).click();
      const dialog = page.getByRole("dialog", { name: "Trigger Rebuild" });
      await expect(dialog.getByLabel("Repository")).toBeFocused();
      await expect(
        dialog.getByRole("button", { name: "Trigger Rebuild" }),
      ).toBeEnabled();
      await auditVisual(page, info, visual, "rebuild-confirmation", {
        fullPage: false,
      });
    });

    test("package overview and source services", async ({ page }, info) => {
      await page.route(
        "/ui-api/v1/projects/Factory/packages/hello/services",
        (route) =>
          route.fulfill({
            json: {
              ...idleServices,
              runId: 7,
              mark: "1".repeat(32),
              state: "succeeded",
              steps: [{ name: "verify_file", mode: null }],
              canRun: true,
              canMerge: true,
            },
          }),
      );
      await page.goto("/package/show/Factory/hello");
      await expect(
        page.getByRole("heading", { name: "Hello world" }),
      ).toBeVisible();
      await expect(
        page.getByRole("link", { name: "hello.spec", exact: true }),
      ).toBeVisible();
      await expect(
        page.getByRole("link", {
          name: "building: hello standard x86_64 build log",
        }),
      ).toBeVisible();
      await expect(
        page.getByRole("heading", { name: "Source Services" }),
      ).toBeVisible();
      await expect(
        page.getByText("Results have not been merged."),
      ).toBeVisible();
      await expect(page.getByText(/verify_file/)).toBeVisible();
      await expect(
        page.getByRole("button", { name: "Merge Results" }),
      ).toBeEnabled();
      await auditVisual(page, info, visual, "package-overview");
    });

    test("source edit", async ({ page }, info) => {
      await page.route(`/ui-api/v1${source}?*`, (route) =>
        route.fulfill({ body: code, contentType: "application/octet-stream" }),
      );
      await page.goto(source);
      const editor = page.getByRole("textbox", { name: "hello.spec" });
      await expect(editor).toContainText("Version:");
      await page.getByRole("button", { name: "Edit", exact: true }).click();
      await expect(editor).toBeEditable();
      await expectHighlight(editor, "Name:");
      await auditVisual(page, info, visual, "source-edit");
    });

    test("build results", async ({ page }, info) => {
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
      await page.goto("/project/monitor/Factory");
      const results = page.getByRole("table", { name: "Build results" });
      for (const status of [
        "building",
        "failed",
        "unresolvable",
        "succeeded",
      ]) {
        await expect(
          results.getByRole("link", {
            name: new RegExp(`^${status}: hello .* build log$`),
          }),
        ).toBeVisible();
      }
      await auditVisual(page, info, visual, "build-results");
    });

    test("build log", async ({ page }, info) => {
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
      await page.goto(logPage);
      await expect(
        page.getByRole("log", { name: "Build output" }),
      ).toContainText("missing dependency");
      await auditVisual(page, info, visual, "build-log");
    });

    test("not found", async ({ page }, info) => {
      await page.goto("/does-not-exist");
      await expect(
        page.getByRole("heading", { name: "Page Not Found" }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "not-found");
    });

    for (const [path, name, field, surface] of [
      ["/project/new", "Create Project", "Project name", "create-project"],
      [
        "/package/new/Factory",
        "Create Package",
        "Package name",
        "create-package",
      ],
    ] as const) {
      test(`${name} dialog`, async ({ page }, info) => {
        await page.goto(path);
        const dialog = page.getByRole("dialog", { name });
        await expect(dialog).toBeVisible();
        await expect(
          dialog.getByRole("textbox", { name: field }),
        ).toBeFocused();
        await auditVisual(page, info, visual, surface, { fullPage: false });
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
