import {
  idleServices,
  log,
  matrix,
  pkg,
  project,
} from "../src/test/fixtures/p1";
import { expectHighlight } from "./support/editor";
import { checkA11y, expect, test } from "./support/mockApi";
import {
  auditVisual,
  computedColors,
  contrastRatio,
  pinTheme,
  visualCases,
} from "./support/visual";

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

    for (const resource of [
      {
        name: "project",
        path: "/project/show/Factory",
        api: "/ui-api/v1/projects/Factory",
        fixture: project,
        primary: "Create Package",
        alternative: "Create Subproject",
      },
      {
        name: "package",
        path: "/package/show/Factory/hello",
        api: "/ui-api/v1/projects/Factory/packages/hello",
        fixture: pkg,
        primary: "Add File",
        alternative: null,
      },
    ] as const) {
      test(`${resource.name} overview action hierarchy`, async ({ page }) => {
        await page.route(
          (url) => url.pathname === resource.api,
          (route) =>
            route.fulfill({
              json: {
                ...resource.fixture,
                permissions: { ...resource.fixture.permissions, delete: true },
              },
            }),
        );
        await page.goto(resource.path);
        const main = page.getByRole("main");
        const primary = main.getByRole("link", {
          name: resource.primary,
          exact: true,
        });
        const rebuild = main.getByRole("button", {
          name: "Trigger Rebuild",
          exact: true,
        });
        const danger = main.getByRole("button", {
          name: `Delete ${resource.name}`,
          exact: true,
        });
        const wipe = main
          .locator(".core-toolbar")
          .filter({
            has: page.getByRole("link", {
              name: resource.primary,
              exact: true,
            }),
          })
          .getByRole("button", { name: "Wipe binaries", exact: true });
        const neutral = resource.alternative
          ? [
              main.getByRole("link", {
                name: resource.alternative,
                exact: true,
              }),
              rebuild,
            ]
          : [rebuild, wipe];
        const { width } = visual.options.viewport;
        const rows = new Set<number>();
        for (const action of [primary, ...neutral, danger]) {
          await expect(action).toBeVisible();
          const {
            x,
            y,
            height,
            width: actionWidth,
          } = (await action.boundingBox())!;
          expect(height).toBe(36);
          expect(x).toBeGreaterThanOrEqual(0);
          expect(x + actionWidth).toBeLessThanOrEqual(width);
          rows.add(Math.round(y));
        }
        if (width === 1280) expect(rows.size).toBe(1);
        else if (resource.name === "project") {
          expect(rows.size).toBeGreaterThan(1);
        }
        expect(
          await page.evaluate(
            () => document.documentElement.scrollWidth <= window.innerWidth,
          ),
        ).toBe(true);

        const colors = await computedColors(page, {
          primary: "--primary",
          primaryText: "--primary-foreground",
          neutral: "--foreground",
          border: "--button-outline",
          danger: "--destructive",
          focus: "--focus",
          surface: "--background",
        });
        await expect(primary).toHaveCSS("background-color", colors.primary);
        await expect(primary).toHaveCSS("color", colors.primaryText);
        for (const action of neutral) {
          await expect(action).toHaveCSS("color", colors.neutral);
          await expect(action).toHaveCSS("border-top-color", colors.border);
          await expect(action).toHaveCSS("border-top-width", "1px");
          await expect(action).toHaveCSS("border-top-style", "solid");
        }
        await expect(danger).toHaveCSS("background-color", "rgba(0, 0, 0, 0)");
        await expect(danger).toHaveCSS("color", colors.danger);
        await expect(danger).toHaveCSS("border-top-color", colors.danger);
        await expect(danger).toHaveCSS("border-top-width", "1px");
        await expect(danger).toHaveCSS("border-top-style", "solid");
        expect(
          await contrastRatio(
            page,
            colors.border,
            colors.surface,
            colors.surface,
          ),
        ).toBeGreaterThanOrEqual(3);
        await checkA11y(page);

        if (width === 1280) {
          await rebuild.focus();
          await page.keyboard.press("Tab");
          if (resource.name === "package") {
            await expect(wipe).toBeFocused();
            await page.keyboard.press("Tab");
          }
          await expect(danger).toBeFocused();
          expect(
            await danger.evaluate((el) => el.matches(":focus-visible")),
          ).toBe(true);
          await expect
            .poll(() => danger.evaluate((el) => getComputedStyle(el).boxShadow))
            .toContain(colors.focus);
          expect(
            await contrastRatio(
              page,
              colors.focus,
              colors.surface,
              colors.surface,
            ),
          ).toBeGreaterThanOrEqual(3);

          for (const action of [primary, ...neutral, danger]) {
            const paint = () =>
              action.evaluate((el) => {
                const style = getComputedStyle(el);
                return {
                  foreground: style.color,
                  background: style.backgroundColor,
                };
              });
            const normal = await paint();
            await action.hover();
            const hovered = await paint();
            expect(hovered.background).not.toBe(normal.background);
            expect(
              await contrastRatio(
                page,
                hovered.foreground,
                hovered.background,
                colors.surface,
              ),
            ).toBeGreaterThanOrEqual(4.5);
          }
        }
      });
    }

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
      const counts = page
        .getByRole("link", {
          name: /^(Succeeded: 4999|Building: 1), standard \/ x86_64$/,
        })
        .locator(".build-summary-count");
      await expect(counts).toHaveCount(2);
      const [first, second] = await counts.evaluateAll((cells) =>
        cells.map((cell) => cell.getBoundingClientRect().toJSON()),
      );
      expect(first.right).toBe(second.right);
      expect(first.bottom).toBeLessThanOrEqual(second.top);
      await expect(counts.first()).toHaveCSS(
        "font-variant-numeric",
        "tabular-nums",
      );
      const border = await computedColors(page, { panel: "--border" });
      for (const panel of [
        ".browse-intro",
        ".browse-packages",
        ".browse-results",
      ]) {
        const outer = page.locator(panel);
        for (const side of ["top", "right", "bottom", "left"]) {
          await expect(outer).toHaveCSS(`border-${side}-width`, "1px");
          await expect(outer).toHaveCSS(`border-${side}-color`, border.panel);
        }
        await expect(outer).toHaveCSS("box-shadow", "none");
      }
      await expect(page.locator(".build-targets")).toHaveCSS(
        "border-top-width",
        "0px",
      );
      await expect(page.locator(".build-target").nth(1)).toHaveCSS(
        "border-top-width",
        "1px",
      );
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

    test("project build summary pills stay legible and aligned", async ({
      page,
    }) => {
      const longCode = `future${"extension".repeat(16)}`;
      await page.route(
        (url) =>
          url.pathname === "/ui-api/v1/projects/Factory/results" &&
          url.searchParams.get("view") === "matrix",
        (route) =>
          route.fulfill({
            json: {
              ...matrix,
              rows: [
                ...matrix.rows,
                ...[
                  "failed",
                  "broken",
                  "blocked",
                  "unresolvable",
                  "scheduled",
                  "excluded",
                  longCode,
                ].map((code) => ({
                  package: `extra-${code}`,
                  codes: [code, null, null, null],
                  details: {},
                })),
              ],
            },
          }),
      );
      await page.goto("/project/show/Factory");
      const row = (label: string, count: number) =>
        page.getByRole("link", {
          name: `${label}: ${count}, standard / x86_64`,
          exact: true,
        });
      await expect(row(longCode, 1)).toBeVisible();
      const { surface, border, focus } = await computedColors(page, {
        surface: "--card",
        border: "--border",
        focus: "--focus",
      });
      for (const [label, count, tone] of [
        ["Succeeded", 4999, "status-success"],
        ["Building", 1, "status-active"],
        ["Scheduled", 1, "status-active"],
        ["Failed", 1, "status-failure"],
        ["Broken", 1, "status-failure"],
        ["Blocked", 1, "status-warning"],
        ["Unresolvable", 1, "status-warning"],
        ["Excluded", 1, "muted"],
        [longCode, 1, "muted"],
      ] as const) {
        const badge = row(label, count).locator('[data-slot="badge"]');
        const tokens = await computedColors(page, {
          background: `--${tone}`,
          foreground: `--${tone}-text`,
        });
        await expect(badge).toHaveText(label);
        await expect(badge).toHaveCSS("background-color", tokens.background);
        await expect(badge).toHaveCSS("color", tokens.foreground);
        await expect(badge).toHaveCSS("border-top-color", border);
        await expect(badge).toHaveCSS("border-top-width", "1px");
        await expect(badge).toHaveCSS("border-top-left-radius", "9999px");
        expect(
          await contrastRatio(
            page,
            tokens.foreground,
            tokens.background,
            surface,
          ),
        ).toBeGreaterThanOrEqual(4.5);
      }

      const longRow = row(longCode, 1);
      const longBadge = longRow.locator('[data-slot="badge"]');
      const count = longRow.getByText("1", { exact: true });
      const wideCount = row("Succeeded", 4999).getByText("4999", {
        exact: true,
      });
      await expect(count).toHaveCSS("font-variant-numeric", "tabular-nums");
      const shortBounds = await wideCount.boundingBox();
      const longBounds = await count.boundingBox();
      expect(shortBounds!.x + shortBounds!.width).toBeCloseTo(
        longBounds!.x + longBounds!.width,
      );
      expect(
        await longBadge.evaluate((badge) => {
          const text = document.createRange();
          text.selectNodeContents(badge);
          const lines = Array.from(text.getClientRects());
          const bounds = badge.getBoundingClientRect();
          return (
            lines.length > 1 &&
            lines.every(
              (line) => line.left >= bounds.left && line.right <= bounds.right,
            )
          );
        }),
      ).toBe(true);
      const badgeBounds = (await longBadge.boundingBox())!;
      expect(badgeBounds.x + badgeBounds.width).toBeLessThan(longBounds!.x);

      await longRow.hover();
      await expect(longRow).toHaveCSS("text-decoration-line", "none");
      await row("Excluded", 1).focus();
      await page.keyboard.press("Tab");
      await expect(longRow).toBeFocused();
      await expect(longRow).toHaveCSS("outline-color", focus);
      await expect(longRow).toHaveCSS("outline-style", "solid");
      await checkA11y(page);
      await longRow.press("Enter");
      await expect(page).toHaveURL(
        (url) =>
          url.pathname === "/project/monitor/Factory" &&
          url.searchParams.get("repository") === "standard" &&
          url.searchParams.get("arch") === "x86_64" &&
          url.searchParams.get("status") === longCode,
      );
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
