import type { Locator, Page } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { authenticated } from "../src/test/fixtures";
import { flagBaseline, matrix, meta, project } from "../src/test/fixtures/p1";
import { admin, configuration, workers } from "./support/adminFixtures";
import { expectHighlight } from "./support/editor";
import { expect, test } from "./support/mockApi";
import {
  mockPackageResources,
  mockResourceSizing,
  packageResourcesUrl,
  resourcePolicy,
  resourceSizingUrl,
} from "./support/resourceFixtures";
import {
  auditVisual,
  computedColors,
  pinTheme,
  visualCases,
} from "./support/visual";

const projectApi = "/ui-api/v1/projects/Factory";
const packageApi = `${projectApi}/packages/hello`;
const fingerprint = "0123456789abcdef0123456789abcdef01234567";
const artifacts = [
  { filename: "hello-1.0-1.x86_64.rpm", size: 13984, mtime: 1790000000 },
  { filename: "hello-1.0-1.x86_64.rpm.sig", size: 566, mtime: 1790000000 },
] as const satisfies readonly Schema["BuildBinary"][];

const configurationTabs = [
  ["Site identity", "configuration-identity", "Site title"],
  ["Access & projects", "configuration-access", "Allow anonymous access"],
  ["Build & cleanup", "configuration-build", "Cleanup after (days)"],
  ["Services & network", "configuration-services", "Download URL"],
  ["Account policy", "configuration-account", "Read only"],
] as const;

async function mockManagement(page: Page) {
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: admin }),
  );
  await page.route("/ui-api/v1/configuration", (route) =>
    route.fulfill({ json: configuration }),
  );
  await page.route("/ui-api/v1/workerstatus", (route) =>
    route.fulfill({ json: workers }),
  );
  await page.route(projectApi, (route) =>
    route.fulfill({
      json: {
        ...project,
        permissions: { ...project.permissions, delete: true },
      },
    }),
  );
  await page.route(`${projectApi}/prjconf`, (route) =>
    route.fulfill({
      json: {
        content:
          "# Build settings\nPrefer: hello\nMacros:\n%_target %{_arch}\n:Macros",
      },
      headers: { ETag: '"v1"' },
    }),
  );
  await page.route(`${projectApi}/meta`, (route) =>
    route.fulfill({ json: meta, headers: { ETag: project.meta_etag } }),
  );
  await page.route(`${projectApi}/flags`, (route) =>
    route.fulfill({
      json: {
        flags: [
          {
            kind: "build",
            state: "disable",
            repository: "standard",
            arch: "x86_64",
          },
        ],
      } satisfies Schema["BuildRules"],
      headers: { ETag: project.meta_etag },
    }),
  );
  await page.route(`${projectApi}/flag-baseline`, (route) =>
    route.fulfill({
      json: {
        ...flagBaseline,
        targets: flagBaseline.targets.map((target) => ({
          ...target,
          build:
            target.arch === "x86_64"
              ? {
                  state: "disable",
                  source: "project",
                  repository: target.repository,
                  arch: target.arch,
                }
              : { ...target.build, source: "default" },
        })),
      } satisfies Schema["ProjectFlagBaseline"],
    }),
  );
  await page.route(`${projectApi}/roles`, (route) =>
    route.fulfill({
      json: {
        users: [{ login: "alice", role: "maintainer" }],
        groups: [{ title: "release-team", role: "downloader" }],
      } satisfies Schema["RoleBindings"],
      headers: { ETag: '"v1"' },
    }),
  );
  await page.route(`${packageApi}/flags`, (route) =>
    route.fulfill({
      json: { flags: [] } satisfies Schema["BuildRules"],
      headers: { ETag: '"package-v1"' },
    }),
  );
  await page.route(`${projectApi}/key`, (route) =>
    route.fulfill({
      json: {
        key: {
          source: "project",
          source_project: "Factory",
          algorithm: "rsa",
          fingerprint,
          expires_at: 1893456000,
          armored: "-----BEGIN PGP PUBLIC KEY BLOCK-----",
        },
        permissions: { create: true, extend: true, delete: true },
      } satisfies Schema["ProjectKeyResponse"],
    }),
  );
  await page.route(
    `${packageApi}/repositories/standard/x86_64/binaries`,
    (route) => route.fulfill({ json: artifacts }),
  );
}

async function expectBodyLink(
  link: Locator,
  elsewhere: Locator,
  color: string,
) {
  await expect(link).toHaveCSS("color", color);
  await expect(link).toHaveCSS("text-decoration-line", "none");
  await link.hover();
  await expect(link).toHaveCSS("color", color);
  await expect(link).toHaveCSS("text-decoration-line", "underline");
  await elsewhere.hover();
  await expect(link).toHaveCSS("text-decoration-line", "none");
}

for (const visual of visualCases) {
  test.describe(visual.name, () => {
    test.use(visual.options);
    test.beforeEach(async ({ page }) => {
      await pinTheme(page, visual.theme);
      await mockManagement(page);
    });

    if (visual.options.viewport.width === 1280) {
      test("body links underline only on hover without restyling navigation or build badges", async ({
        page,
      }) => {
        await page.goto("/project/show/Factory");
        const root = page.locator("html");
        await expect(root).toHaveCSS("color-scheme", visual.theme);
        const { linkColor, foreground, active, activeText, muted } =
          await computedColors(page, {
            linkColor: "--link-foreground",
            foreground: "--foreground",
            active: "--status-active",
            activeText: "--status-active-text",
            muted: "--muted-text",
          });
        const brand = page
          .getByRole("navigation", { name: "Site" })
          .getByRole("link", { name: "OBSR", exact: true });
        await expect(brand).toHaveCSS("color", foreground);
        await expect(brand).toHaveCSS("text-decoration-line", "none");
        await expectBodyLink(
          page.getByRole("link", { name: "hello", exact: true }),
          brand,
          linkColor,
        );
        await expect(brand).toHaveCSS("text-decoration-line", "none");

        await page.route(`${projectApi}/results?*`, (route) =>
          route.fulfill({
            json: {
              ...matrix,
              rows: [
                {
                  ...matrix.rows[0]!,
                  codes: ["building", null, "succeeded", "succeeded"],
                },
              ],
            },
          }),
        );
        await page.goto("/project/monitor/Factory");
        const results = page.getByRole("table", { name: "Build results" });
        await expectBodyLink(
          results.getByRole("link", {
            name: "Binaries: hello standard x86_64",
            exact: true,
          }),
          brand,
          linkColor,
        );
        const log = results.getByRole("link", {
          name: "building: hello standard x86_64 build log",
          exact: true,
        });
        const badge = log.getByText("building", { exact: true });
        await expect(log).toHaveCSS("text-decoration-line", "none");
        await expect(badge).toHaveCSS("color", activeText);
        await expect(badge).toHaveCSS("background-color", active);
        await log.hover();
        await expect(log).toHaveCSS("text-decoration-line", "none");
        await expect(badge).toHaveCSS("text-decoration-line", "none");
        await expect(badge).toHaveCSS("color", activeText);
        await expect(badge).toHaveCSS("border-top-color", activeText);
        const unavailable = results.getByRole("cell").filter({
          hasText: "No result",
        });
        await expect(unavailable.getByRole("link")).toHaveCount(0);
        const noResult = unavailable.getByText("No result", { exact: true });
        await noResult.hover();
        await expect(noResult).toHaveCSS("color", muted);
        await expect(noResult).toHaveCSS("text-decoration-line", "none");

        await page.goto("/admin/workers");
        await expectBodyLink(
          page.getByRole("link", { name: "Factory / widgets:debug" }),
          brand,
          linkColor,
        );
      });
    }

    for (const [path, label, name, tokens] of [
      [
        "/projects/Factory/meta",
        "Project metadata",
        "project-meta",
        ["project", "name"],
      ],
      [
        "/projects/Factory/packages/hello/meta",
        "Package metadata",
        "package-meta",
        ["package", "name"],
      ],
      [
        "/projects/Factory/prjconf",
        "Project configuration",
        "project-configuration",
        ["# Build settings", "Prefer:", "%{_arch}"],
      ],
    ] as const) {
      test(label, async ({ page }, info) => {
        await page.goto(path);
        await page.getByRole("button", { name: "Edit", exact: true }).click();
        const editor = page.getByRole("textbox", { name: label });
        await expect(editor).toBeEditable();
        await expectHighlight(editor, ...tokens);
        await auditVisual(page, info, visual, name);
      });
    }

    test("project flags", async ({ page }, info) => {
      await page.goto("/repositories/Factory");
      await page.getByRole("button", { name: "Edit flags" }).click();
      await expect(
        page.getByRole("button", { name: "Save flags" }),
      ).toBeVisible();
      await expect(
        page.getByRole("combobox", {
          name: "Build for standard / x86_64",
          exact: true,
        }),
      ).toHaveValue("disable");
      await auditVisual(page, info, visual, "flags");
    });

    test("package flags", async ({ page }, info) => {
      await page.goto("/package/flags/Factory/hello");
      await expect(
        page.getByRole("heading", { name: "Package Flags", exact: true }),
      ).toBeVisible();
      const build = page
        .getByRole("row", { name: /^standard \/ x86_64/ })
        .getByRole("cell")
        .first();
      await expect(build).toContainText(
        "Effective: Disabled (Project · standard / x86_64)",
      );
      await auditVisual(page, info, visual, "package-flags");
    });

    for (const [entrance, path] of [
      ["project-overview", "/project/show/Factory"],
      ["project-config", "/projects/Factory/prjconf"],
    ] as const) {
      test(`${entrance} links to anchored Project Flags`, async ({
        page,
      }, info) => {
        await page.goto(path);
        const link = page.getByRole("link", {
          name: "Project Flags",
          exact: true,
        });
        await expect(link).toHaveAttribute(
          "href",
          "/repositories/Factory#flags",
        );
        if (entrance === "project-config") {
          await expect(
            page.getByRole("textbox", { name: "Project configuration" }),
          ).toHaveText(/Prefer: hello/);
        }
        await auditVisual(page, info, visual, `${entrance}-flags-entrance`);
        await link.press("Enter");
        await expect(page).toHaveURL("/repositories/Factory#flags");
        const heading = page.getByRole("heading", {
          name: "Project Flags",
          exact: true,
        });
        await expect(heading).toBeInViewport();
        await expect(heading).toBeFocused();
        await expect(
          page
            .getByRole("navigation", { name: "Project", exact: true })
            .getByRole("link", { name: "Repositories & Flags" }),
        ).toHaveAttribute("aria-current", "page");
      });
    }

    test("roles", async ({ page }, info) => {
      await page.goto("/project/roles/Factory");
      await page.getByRole("button", { name: "Edit roles" }).click();
      await expect(page.getByLabel("Role", { exact: true })).toBeVisible();
      await expect(
        page.getByRole("rowheader", { name: "release-team" }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "roles");
    });

    test("GPG key and delete confirmation", async ({ page }, info) => {
      await page.goto("/project/key/Factory");
      await expect(page.getByText(fingerprint, { exact: true })).toBeVisible();
      await auditVisual(page, info, visual, "gpg-key");
      await page
        .getByRole("button", { name: "Delete signing key", exact: true })
        .click();
      const dialog = page.getByRole("alertdialog", {
        name: "Delete signing key",
      });
      await expect(
        dialog.getByText(fingerprint, { exact: true }),
      ).toBeVisible();
      await expect(
        dialog.getByRole("button", { name: "Cancel" }),
      ).toBeFocused();
      await expect(
        dialog.getByRole("button", { name: "Delete signing key" }),
      ).toBeEnabled();
      await auditVisual(page, info, visual, "signing-key-confirmation", {
        fullPage: false,
      });
    });

    test("binaries", async ({ page }, info) => {
      await page.goto("/package/binaries/Factory/hello/standard/x86_64");
      for (const { filename } of artifacts) {
        await expect(
          page.getByRole("rowheader", { name: filename, exact: true }),
        ).toBeVisible();
      }
      await auditVisual(page, info, visual, "binaries");
    });

    test("delete project confirmation", async ({ page }, info) => {
      await page.goto("/project/show/Factory");
      await page
        .getByRole("button", { name: "Delete project", exact: true })
        .click();
      const dialog = page.getByRole("alertdialog", { name: "Delete project?" });
      await expect(
        dialog.getByRole("button", { name: "Cancel" }),
      ).toBeFocused();
      await auditVisual(page, info, visual, "delete-project-confirmation", {
        fullPage: false,
      });
      const confirm = dialog.getByRole("button", {
        name: "Delete project",
        exact: true,
      });
      await expect(confirm).toBeDisabled();
      await dialog.getByLabel("Type Factory to confirm").fill("Factory");
      await expect(confirm).toBeEnabled();
      const { fill, text } = await computedColors(page, {
        fill: "--destructive",
        text: "--destructive-foreground",
      });
      await expect(confirm).toHaveCSS("background-color", fill);
      await expect(confirm).toHaveCSS("color", text);
    });

    for (const [name, surface, content] of configurationTabs) {
      test(`site configuration: ${name}`, async ({ page }, info) => {
        await page.goto("/admin/configuration");
        const tab = page.getByRole("tab", { name, exact: true });
        await tab.click();
        await expect(tab).toHaveAttribute("aria-selected", "true");
        const panel = page.getByRole("tabpanel", { name, exact: true });
        await expect(panel.getByText(content)).toBeVisible();
        await auditVisual(page, info, visual, surface);
      });
    }

    for (const [trigger, surface, action] of [
      ["Admin", "site-admin-menu", "Worker Monitor"],
      [authenticated.user.login, "user-menu", "Log Out"],
    ] as const) {
      test(`expanded ${surface}`, async ({ page }, info) => {
        await page.goto("/admin/configuration");
        await expect(
          page.getByRole("textbox", { name: "Site title" }),
        ).toHaveValue(configuration.title);
        if (trigger === "Admin" && visual.options.viewport.width === 390) {
          await page
            .getByRole("navigation", { name: "Site", exact: true })
            .getByRole("button", { name: "Menu", exact: true })
            .press("Enter");
        }
        await page
          .getByRole("banner")
          .getByRole("button", { name: trigger, exact: true })
          .press("Enter");
        await expect(
          page
            .getByRole("menu")
            .getByRole("menuitem", { name: action, exact: true }),
        ).toBeVisible();
        await auditVisual(page, info, visual, surface, { fullPage: false });
      });
    }

    test("worker monitor", async ({ page }, info) => {
      await page.goto("/admin/workers");
      await expect(
        page.getByRole("heading", {
          name: `Current jobs (${workers.building_job_count})`,
        }),
      ).toBeVisible();
      await expect(
        page.getByRole("link", { name: "Factory / widgets:debug" }),
      ).toBeVisible();
      await expect(
        page.getByRole("table", {
          name: "Scheduler queues by architecture",
          exact: true,
        }),
      ).toBeVisible();
      const readiness = page
        .getByRole("region", { name: "Architecture readiness", exact: true })
        .getByRole("region", {
          name: "Readiness by architecture",
          exact: true,
        });
      await expect(
        readiness.getByText("No workers", { exact: true }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "worker-monitor");
      if (visual.options.viewport.width === 390) {
        await readiness.press("ArrowRight");
        await expect(readiness).toBeFocused();
        await expect
          .poll(() => readiness.evaluate((el) => el.scrollLeft))
          .toBeGreaterThan(0);
      }
    });

    test("package resources with an editable policy", async ({
      page,
    }, info) => {
      await mockPackageResources(page, { policy: resourcePolicy("admin") });
      await page.goto(packageResourcesUrl);
      await expect(
        page.getByText("Recommended (not applied)", { exact: true }),
      ).toBeVisible();
      await expect(
        page.getByRole("table", { name: "Recent build attempts" }),
      ).toBeVisible();
      await page.getByRole("button", { name: "Edit resource limits" }).click();
      await expect(
        page.getByRole("checkbox", { name: "high-memory", exact: true }),
      ).toBeEnabled();
      await auditVisual(page, info, visual, "package-resources");
    });

    test("administrator resource sizing", async ({ page }, info) => {
      await mockResourceSizing(page);
      await page.goto(resourceSizingUrl);
      await expect(
        page.getByRole("heading", { name: "Resource Sizing", exact: true }),
      ).toBeVisible();
      const builders = page.getByRole("region", {
        name: "Pool builders",
        exact: true,
      });
      await expect(
        builders.getByRole("table", { name: "Capacity and in-flight jobs" }),
      ).toBeVisible();
      await expect(builders.getByText(/latest observed mode/i)).toBeVisible();
      await auditVisual(page, info, visual, "resource-sizing");
    });
  });
}
