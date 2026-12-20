import { AxeBuilder } from "@axe-core/playwright";
import type { Page, TestInfo } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { project } from "../src/test/fixtures/p1";
import { admin, configuration, workers } from "./support/adminFixtures";
import { expectHighlight } from "./support/editor";
import { expect, test } from "./support/mockApi";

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

async function expectContrast(page: Page, scope: string) {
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

async function capture(page: Page, info: TestInfo, name: string) {
  const path = info.outputPath(`${name}.png`);
  await page.screenshot({ path });
  await info.attach(name, { path, contentType: "image/png" });
}

for (const theme of ["light", "dark"] as const) {
  test.describe(`${theme} management surfaces`, () => {
    test.beforeEach(async ({ page }) => {
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.emulateMedia({ colorScheme: theme });
      await mockManagement(page);
    });

    test("keeps highlighted metadata and project configuration legible", async ({
      page,
    }, info) => {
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
        await page.goto(path);
        await page.getByRole("button", { name: "Edit", exact: true }).click();
        const editor = page.getByRole("textbox", { name: label });
        await expect(editor).toBeEditable();
        await expectHighlight(editor, ...tokens);
        if (theme === "dark")
          await expect(page.locator("html")).toHaveClass(/\bdark\b/);
        else await expect(page.locator("html")).not.toHaveClass(/\bdark\b/);
        await expectContrast(page, "main");
        await capture(page, info, `${name}-${theme}`);
      }
    });

    test("keeps flag and role editors legible", async ({ page }, info) => {
      await page.goto("/repositories/Factory");
      await page.getByRole("button", { name: "Edit flags" }).click();
      await expect(
        page.getByRole("button", { name: "Save flags" }),
      ).toBeVisible();
      await expectContrast(page, "main");
      await capture(page, info, `flags-${theme}`);

      await page.goto("/project/roles/Factory");
      await page.getByRole("button", { name: "Edit roles" }).click();
      await expect(page.getByLabel("Role", { exact: true })).toBeVisible();
      await expectContrast(page, "main");
      await capture(page, info, `roles-${theme}`);
    });

    test("keeps signing keys, build files and destructive confirmations legible", async ({
      page,
    }, info) => {
      await page.goto("/project/key/Factory");
      await expect(page.getByText(fingerprint, { exact: true })).toBeVisible();
      await expectContrast(page, "main");
      await page
        .getByRole("button", { name: "Delete signing key", exact: true })
        .click();
      await expect(page.getByRole("alertdialog")).toBeVisible();
      await expectContrast(page, '[role="alertdialog"]');
      await capture(page, info, `signing-key-confirmation-${theme}`);

      await page.goto("/package/binaries/Factory/hello/standard/x86_64");
      await expect(
        page.getByRole("rowheader", { name: artifacts[1].filename }),
      ).toBeVisible();
      await expectContrast(page, "main");
      await capture(page, info, `binaries-${theme}`);

      await page.goto("/project/show/Factory");
      await page
        .getByRole("button", { name: "Delete project", exact: true })
        .click();
      const dialog = page.getByRole("alertdialog", { name: "Delete project?" });
      await expect(
        dialog.getByRole("button", { name: "Cancel" }),
      ).toBeFocused();
      await expectContrast(page, '[role="alertdialog"]');
      await capture(page, info, `delete-project-confirmation-${theme}`);
    });

    test("keeps configuration and worker queues legible", async ({
      page,
    }, info) => {
      await page.goto("/admin/configuration");
      await expect(
        page.getByRole("textbox", { name: "Site title" }),
      ).toHaveValue(configuration.title);
      await expectContrast(page, "main");
      await capture(page, info, `site-configuration-${theme}`);

      await page.goto("/admin/workers");
      await expect(
        page.getByRole("heading", {
          name: `Current jobs (${workers.building_job_count})`,
        }),
      ).toBeVisible();
      await expectContrast(page, "main");
      await capture(page, info, `worker-monitor-${theme}`);
    });
  });
}
