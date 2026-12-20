import type { Page } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { project } from "../src/test/fixtures/p1";
import { admin, configuration, workers } from "./support/adminFixtures";
import { expectHighlight } from "./support/editor";
import { expect, test } from "./support/mockApi";
import { auditVisual, pinTheme, visualCases } from "./support/visual";

const projectApi = "/ui-api/v1/projects/Factory";
const packageApi = `${projectApi}/packages/hello`;
const fingerprint = "0123456789abcdef0123456789abcdef01234567";
const artifacts = [
  { filename: "hello-1.0-1.x86_64.rpm", size: 13984, mtime: 1790000000 },
  { filename: "hello-1.0-1.x86_64.rpm.sig", size: 566, mtime: 1790000000 },
] as const satisfies readonly Schema["BuildBinary"][];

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
  await page.route(`${projectApi}/roles`, (route) =>
    route.fulfill({
      json: {
        users: [{ login: "alice", role: "maintainer" }],
        groups: [{ title: "release-team", role: "downloader" }],
      } satisfies Schema["RoleBindings"],
      headers: { ETag: '"v1"' },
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

for (const visual of visualCases) {
  test.describe(visual.name, () => {
    test.use(visual.options);
    test.beforeEach(async ({ page }) => {
      await pinTheme(page, visual.theme);
      await mockManagement(page);
    });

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

    test("flags", async ({ page }, info) => {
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
    });

    test("site configuration and admin menu", async ({ page }, info) => {
      await page.goto("/admin/configuration");
      await expect(
        page.getByRole("textbox", { name: "Site title" }),
      ).toHaveValue(configuration.title);
      await auditVisual(page, info, visual, "site-configuration");

      await page.getByRole("button", { name: "Site Admin" }).press("Enter");
      await expect(
        page.getByRole("menuitem", { name: "Worker Monitor", exact: true }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "site-admin-menu", {
        fullPage: false,
      });
    });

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
        page.getByRole("table", { name: "Scheduler queues by architecture" }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "worker-monitor");
    });
  });
}
