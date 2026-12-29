import type { Page } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { authenticated } from "../src/test/fixtures";
import { flagBaseline, pkg } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const projectApi = "/ui-api/v1/projects/Factory";
const packageApi = `${projectApi}/packages/hello`;
const packageOverview = "/package/show/Factory/hello";
const packageFlags = "/package/flags/Factory/hello";

const packageRule = { kind: "build", state: "disable" } as const;

async function mockPackageFlags(page: Page) {
  let rules: Schema["BuildRules"] = { flags: [] };
  let version = 1;
  let baseline = flagBaseline;
  let checkConflict:
    "flag_schema_outdated" | "check_writes_disabled" | undefined;
  const writes: { etag: string | undefined; body: Schema["BuildRules"] }[] = [];
  await page.route(`${projectApi}/flag-baseline`, (route) =>
    route.fulfill({ json: baseline }),
  );
  await page.route(`${packageApi}/flags`, (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      const headers = request.headers();
      expect(headers["x-csrf-token"]).toBe(authenticated.csrf_token);
      expect(headers["x-obsr-flags-schema"]).toBe("2");
      const body = request.postDataJSON() as Schema["BuildRules"];
      const etag = headers["if-match"];
      writes.push({ etag, body });
      if (checkConflict) {
        return route.fulfill({
          status: 409,
          contentType: "application/problem+json",
          json: {
            type: "about:blank",
            status: 409,
            title: "Save rejected",
            code: checkConflict,
          },
        });
      }
      if (etag !== `"package-${version}"`) {
        return route.fulfill({
          status: 412,
          contentType: "application/problem+json",
          json: {
            type: "about:blank",
            status: 412,
            title: "Precondition failed",
            code: "precondition_failed",
          },
        });
      }
      rules = body;
      version++;
    }
    return route.fulfill({
      json: rules,
      headers: { ETag: `"package-${version}"` },
    });
  });
  return {
    writes,
    changeBaseline() {
      baseline = {
        ...baseline,
        version: "baseline-v2",
        targets: baseline.targets.map((target) => ({
          ...target,
          check: {
            state: "disable",
            source: "project",
            repository: target.repository,
            arch: target.arch,
          },
        })),
      };
    },
    rejectCheck(code: NonNullable<typeof checkConflict>) {
      checkConflict = code;
    },
    replace(flags: Schema["BuildRule"][]) {
      rules = { flags };
      version++;
    },
  };
}

test("rechecks a changed project baseline before writing with the unchanged package tag", async ({
  page,
}) => {
  const state = await mockPackageFlags(page);
  await page.goto(packageFlags);
  await page.getByRole("button", { name: "Edit flags" }).click();
  const check = page.getByRole("combobox", {
    name: "Check for All",
    exact: true,
  });
  const save = page.getByRole("button", { name: "Save flags" });
  await check.selectOption("enable");
  state.changeBaseline();
  await save.click();
  const confirm = page.getByRole("button", {
    name: "Confirm updated inherited values",
  });
  await expect(confirm).toBeVisible();
  await expect(save).toBeDisabled();
  await expect(check).toHaveValue("enable");
  expect(state.writes).toEqual([]);
  await confirm.click();
  await save.click();
  await expect(page.getByText("Flags saved")).toBeVisible();
  expect(state.writes).toEqual([
    {
      etag: '"package-1"',
      body: {
        flags: [
          { kind: "check", state: "enable", repository: null, arch: null },
        ],
      },
    },
  ]);
});

for (const [code, message] of [
  ["flag_schema_outdated", /older flags schema/],
  ["check_writes_disabled", /Check changes are not enabled on this server/],
] as const) {
  test(`keeps the Check draft on ${code}`, async ({ page }) => {
    const state = await mockPackageFlags(page);
    state.rejectCheck(code);
    await page.goto(packageFlags);
    await page.getByRole("button", { name: "Edit flags" }).click();
    const check = page.getByRole("combobox", {
      name: "Check for All",
      exact: true,
    });
    await check.selectOption("disable");
    await page.getByRole("button", { name: "Save flags" }).click();
    await expect(
      page.getByRole("alert").filter({ hasText: message }),
    ).toBeVisible();
    await expect(check).toHaveValue("disable");
    expect(state.writes).toHaveLength(1);
  });
}

function buildTarget(page: Page) {
  return page
    .getByRole("row", { name: /^standard \/ x86_64/ })
    .getByRole("cell")
    .first();
}

test("uses the package tab to save wide overrides and restores project inheritance", async ({
  page,
}) => {
  const state = await mockPackageFlags(page);
  await page.goto(packageOverview);
  const tab = page
    .getByRole("navigation", { name: "Package", exact: true })
    .getByRole("link", { name: "Flags", exact: true });
  await expect(tab).toHaveAttribute("href", packageFlags);
  await tab.press("Enter");
  await expect(page).toHaveURL(packageFlags);
  await expect(
    page.getByRole("heading", { name: "Package Flags", exact: true }),
  ).toBeVisible();
  await expect(buildTarget(page)).toContainText(
    "Effective: Enabled (Project · All)",
  );
  await expect(
    page.getByText("Project inheritance version: baseline-v1"),
  ).toBeVisible();
  await expect(
    page.getByText("Effective: Enabled (Configuration)"),
  ).toBeVisible();
  await expect(
    page.getByText("Effective: Unknown (Unavailable)"),
  ).toBeVisible();

  const edit = page.getByRole("button", { name: "Edit flags" });
  const save = page.getByRole("button", { name: "Save flags" });
  const all = page.getByRole("combobox", {
    name: "Build for All",
    exact: true,
  });
  const repository = page.getByRole("combobox", {
    name: "Publish for Repository standard",
    exact: true,
  });
  const architecture = page.getByRole("combobox", {
    name: "Debuginfo for Architecture x86_64",
    exact: true,
  });
  await edit.press("Enter");
  await all.press("End");
  await expect(all).toHaveValue("disable");
  await repository.selectOption("disable");
  await architecture.selectOption("enable");
  await save.press("Enter");
  await expect(page.getByText("Flags saved")).toBeVisible();
  await expect(edit).toBeFocused();
  expect(state.writes[0]?.etag).toBe('"package-1"');
  expect(state.writes[0]?.body.flags).toHaveLength(3);
  expect(state.writes[0]?.body.flags).toEqual(
    expect.arrayContaining([
      { ...packageRule, repository: null, arch: null },
      {
        kind: "publish",
        state: "disable",
        repository: "standard",
        arch: null,
      },
      {
        kind: "debuginfo",
        state: "enable",
        repository: null,
        arch: "x86_64",
      },
    ]),
  );

  await page.reload();
  await expect(buildTarget(page)).toContainText(
    "Effective: Disabled (Package · All)",
  );
  await edit.press("Enter");
  await expect(all).toHaveValue("disable");
  await expect(repository).toHaveValue("disable");
  await expect(architecture).toHaveValue("enable");
  await all.selectOption("inherit");
  await repository.selectOption("inherit");
  await architecture.selectOption("inherit");
  await save.press("Enter");
  await expect(page.getByText("Flags saved")).toBeVisible();
  expect(state.writes[1]).toEqual({
    etag: '"package-2"',
    body: { flags: [] },
  });
  await expect(buildTarget(page)).toContainText(
    "Effective: Enabled (Project · All)",
  );
  await expect(
    page.getByText("Effective: Enabled (Configuration)"),
  ).toBeVisible();
});

test("shows effective package flags without edit controls for a read-only package", async ({
  page,
}) => {
  const state = await mockPackageFlags(page);
  await page.route(packageApi, (route) =>
    route.fulfill({
      json: { ...pkg, permissions: { ...pkg.permissions, edit_meta: false } },
    }),
  );
  await page.goto(packageFlags);
  await expect(page.getByText("Flags are read-only")).toBeVisible();
  await expect(buildTarget(page)).toContainText(
    "Effective: Enabled (Project · All)",
  );
  await expect(page.getByRole("button", { name: "Edit flags" })).toHaveCount(0);
  await expect(
    page.getByRole("combobox", { name: "Build for All" }),
  ).toHaveCount(0);
  expect(state.writes).toEqual([]);
  await checkA11y(page);
});

test("a stale package save keeps the draft until the user reloads the latest flags", async ({
  page,
}) => {
  const state = await mockPackageFlags(page);
  await page.goto(packageFlags);
  const edit = page.getByRole("button", { name: "Edit flags" });
  const save = page.getByRole("button", { name: "Save flags" });
  const draft = page.getByRole("combobox", {
    name: "Build for standard / x86_64",
    exact: true,
  });
  await edit.press("Enter");
  await draft.selectOption("enable");
  state.replace([packageRule]);
  await save.press("Enter");
  const conflict = page.getByRole("alert").filter({ hasText: "Save conflict" });
  await expect(conflict).toBeFocused();
  await expect(draft).toHaveValue("enable");
  await expect(save).toBeDisabled();
  await conflict
    .getByRole("button", { name: "Reload latest flags" })
    .press("Enter");
  await expect(buildTarget(page)).toContainText(
    "Effective: Disabled (Package · All)",
  );
  await expect(edit).toBeFocused();
  await expect(draft).toHaveCount(0);
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0]?.etag).toBe('"package-1"');
});
