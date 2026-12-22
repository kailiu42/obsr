import type { Locator, Page } from "@playwright/test";
import { anonymous, authenticated } from "../src/test/fixtures";
import { admin } from "./support/adminFixtures";
import { expect, test } from "./support/mockApi";
import {
  buildResourcesPath,
  coldResources,
  kvmFailureResources,
  mockPackageResources,
  mockResourceSizing,
  optionsPath,
  packageResourcesUrl,
  policyPath,
  poolsPath,
  resourcePolicy,
  resourceSizingUrl,
  retryReason,
  shadowReason,
  statisticsPath,
} from "./support/resourceFixtures";

const editLimits = { name: "Edit resource limits", exact: true } as const;
const saveLimits = { name: "Save resource limits", exact: true } as const;
const maxJobs = "Maximum jobs (-j)";
const noData = "No data";

function history(page: Page) {
  return page.getByRole("table", { name: "Recent build attempts" });
}

function attempt(group: Locator, number: number) {
  return group.getByRole("row").filter({
    has: group.page().getByRole("rowheader", {
      name: `Attempt ${number}`,
      exact: true,
    }),
  });
}

async function tabTo(page: Page, control: Locator) {
  for (let i = 0; i < 40; i++) {
    if (await control.evaluate((element) => element === document.activeElement))
      return;
    await page.keyboard.press("Tab");
  }
  await expect(control).toBeFocused();
}

test("distinguishes a shadow recommendation from the applied grant", async ({
  page,
}) => {
  await mockPackageResources(page);
  await page.goto(packageResourcesUrl);

  await expect(
    page.getByRole("heading", { name: "Granted", exact: true }),
  ).toBeVisible();
  await expect(
    page.getByRole("heading", {
      name: "Recommended (not applied)",
      exact: true,
    }),
  ).toBeVisible();
  await expect(page.getByText(shadowReason, { exact: true })).toBeVisible();
});

test("shows empty states instead of zero telemetry on a cold target", async ({
  page,
}) => {
  await mockPackageResources(page, { resources: coldResources });
  await page.goto(packageResourcesUrl);

  await expect(page.getByText(/no recommendation yet/i)).toBeVisible();
  await expect(page.getByText(/no profile learned yet/i)).toBeVisible();
  await expect(page.getByText(/no build attempts/i)).toBeVisible();
  await expect(history(page).getByRole("rowheader")).toHaveCount(0);
  await expect(page.getByText("Granted", { exact: true })).toHaveCount(0);
  await expect(
    page
      .getByRole("main")
      .getByText(/^0(?:[.,]0+)?(?:\s*(?:%|GiB|MiB|cores?|s|ms))?$/),
  ).toHaveCount(0);
});

test("keeps KVM failure grants when memory and disk observations are missing", async ({
  page,
}) => {
  await mockPackageResources(page, { resources: kvmFailureResources });
  await page.goto(packageResourcesUrl);

  const row = attempt(history(page), 1);
  await expect(row).toBeVisible();
  for (const grant of [8, 16])
    await expect(
      row.getByRole("cell").filter({
        hasText: new RegExp(
          `${noData}\\s*Granted\\s+${grant}(?:\\.0+)?\\s+GiB`,
        ),
      }),
    ).toBeVisible();
});

test("groups attempts by job and marks the retry with its increased grant and reason", async ({
  page,
}) => {
  await mockPackageResources(page);
  await page.goto(packageResourcesUrl);

  const job = history(page).getByRole("rowgroup", {
    name: "Job 710",
    exact: true,
  });
  const failed = attempt(job, 1);
  const retry = attempt(job, 2);
  await expect(failed).toContainText(/at least 8(?:\.0+)?\s*GiB/i);
  await expect(failed.getByText("Resource retry", { exact: true })).toHaveCount(
    0,
  );
  await expect(
    retry.getByText("Resource retry", { exact: true }),
  ).toBeVisible();
  await expect(retry).toContainText(/Granted\s+12(?:\.0+)?\s*GiB/);
  await job
    .getByLabel("Details for job 710, attempt 2", { exact: true })
    .click();
  await expect(job.getByText(retryReason, { exact: true })).toBeVisible();
});

for (const [viewer, session] of [
  ["anonymous visitor", anonymous],
  ["signed-in reader", authenticated],
] as const) {
  test(`${viewer} can see the limits but cannot edit them or reset the profile`, async ({
    page,
  }) => {
    const optionsRequests: string[] = [];
    page.on("request", (request) => {
      if (new URL(request.url()).pathname === optionsPath)
        optionsRequests.push(request.method());
    });
    await page.route("/ui-api/v1/session", (route) =>
      route.fulfill({ json: session }),
    );
    await mockPackageResources(page);
    await page.goto(packageResourcesUrl);

    await expect(
      page.getByRole("heading", { name: "Resource limits", exact: true }),
    ).toBeVisible();
    await expect(
      page.getByRole("status").filter({ hasText: /read.only/i }),
    ).toBeVisible();
    await expect(page.getByText(maxJobs, { exact: true })).toBeVisible();
    await expect(page.getByRole("button", editLimits)).toHaveCount(0);
    await expect(
      page.getByRole("button", { name: /reset profile/i }),
    ).toHaveCount(0);
    expect(optionsRequests).toEqual([]);
  });
}

test("a maintainer saves maximum jobs by keyboard at 320px without rewriting admin limits", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 740 });
  const policy = resourcePolicy("maintainer");
  const state = await mockPackageResources(page, { policy });
  await page.goto(packageResourcesUrl);

  const edit = page.getByRole("button", editLimits);
  await expect(edit).toBeVisible();
  await tabTo(page, edit);
  await page.keyboard.press("Enter");
  const fields = page.getByRole("group", editLimits);
  await expect(fields).toBeFocused();

  const isolation = fields.getByLabel("Isolation policy", { exact: true });
  const jobs = fields.getByLabel(maxJobs, { exact: true });
  for (const field of [
    "Worker pool",
    "CPU cap (cores)",
    "Memory cap (GiB)",
    "Disk cap (GiB)",
  ])
    await expect(fields.getByLabel(field, { exact: true })).toBeDisabled();
  await expect(
    fields.getByText(/only site administrators can change this/i).first(),
  ).toBeVisible();
  await expect(isolation.locator("option[value='any']")).toBeDisabled();
  await expect(
    fields.getByText(/relaxing isolation requires a site administrator/i),
  ).toBeVisible();

  await page.keyboard.press("Tab");
  await expect(isolation).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(jobs).toBeFocused();
  await expect(jobs).toHaveValue("8");
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type("6");
  await expect(jobs).toHaveValue("6");
  const save = page.getByRole("button", saveLimits);
  await tabTo(page, save);
  await page.keyboard.press("Enter");

  await expect(
    page.getByRole("status").filter({ hasText: /resource limits saved/i }),
  ).toBeVisible();
  await expect(edit).toBeFocused();
  expect(state.writes).toEqual([
    {
      ifMatch: '"policy-1"',
      csrf: authenticated.csrf_token,
      body: { ...policy.policy, max_jobs: 6 },
    },
  ]);
});

test("a conflicting resource policy retains the draft until the user reloads", async ({
  page,
}) => {
  const policy = resourcePolicy("maintainer");
  const state = await mockPackageResources(page, { policy });
  await page.goto(packageResourcesUrl);
  const edit = page.getByRole("button", editLimits);
  await edit.click();
  const jobs = page.getByLabel(maxJobs, { exact: true });
  await jobs.fill("6");
  state.replacePolicy({
    ...policy,
    policy: { ...policy.policy, max_jobs: 10 },
    effective: { ...policy.effective, max_jobs: 10 },
  });

  const save = page.getByRole("button", saveLimits);
  await save.click();
  const conflict = page.getByRole("alert").filter({ hasText: /conflict/i });
  await expect(conflict).toBeFocused();
  await expect(jobs).toHaveValue("6");
  await expect(save).toBeDisabled();
  await conflict
    .getByRole("button", { name: /reload latest resource limits/i })
    .click();
  await expect(edit).toBeFocused();
  await edit.click();
  await expect(jobs).toHaveValue("10");
  expect(state.writes).toHaveLength(1);
  expect(state.writes[0]?.ifMatch).toBe('"policy-1"');
});

test("resetting the profile requires confirmation and preserves build history", async ({
  page,
}) => {
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: admin }),
  );
  const state = await mockPackageResources(page, {
    policy: resourcePolicy("admin"),
  });
  await page.goto(packageResourcesUrl);

  const reset = { name: "Reset profile", exact: true } as const;
  const trigger = page.getByRole("button", reset);
  const dialog = page.getByRole("alertdialog", {
    name: /reset resource profile/i,
  });
  await trigger.click();
  await expect(dialog).toContainText(/history/i);
  expect(state.resets).toEqual([]);
  const cancel = dialog.getByRole("button", { name: "Cancel", exact: true });
  await expect(cancel).toBeFocused();
  await cancel.click();
  await expect(dialog).toBeHidden();
  expect(state.resets).toEqual([]);

  await trigger.click();
  await dialog.getByRole("button", reset).click();
  await expect(dialog).toBeHidden();
  await expect(page.getByText(/no profile learned yet/i)).toBeVisible();
  await expect(
    history(page).getByRole("rowgroup", { name: "Job 710", exact: true }),
  ).toBeVisible();
  expect(state.resets).toEqual([{ method: "DELETE", csrf: admin.csrf_token }]);
});

test("a non-administrator cannot load either resource sizing endpoint", async ({
  page,
}) => {
  const requests: string[] = [];
  page.on("request", (request) => {
    const { pathname } = new URL(request.url());
    if (pathname === poolsPath || pathname === statisticsPath)
      requests.push(pathname);
  });
  await page.goto(resourceSizingUrl);
  await expect(
    page.getByRole("status").filter({ hasText: /only site administrators/i }),
  ).toBeVisible();
  await expect(
    page.getByRole("region", { name: "Pools", exact: true }),
  ).toHaveCount(0);
  expect(requests).toEqual([]);
});

test("rollout statistics remain readable when worker pool capacity is unavailable", async ({
  page,
}) => {
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: admin }),
  );
  await mockResourceSizing(page, { poolsUnavailable: true });
  await page.goto(resourceSizingUrl);

  await expect(
    page.getByRole("region", { name: "Pools", exact: true }).getByRole("alert"),
  ).toBeVisible();
  const builders = page.getByRole("region", {
    name: "Pool builders",
    exact: true,
  });
  await expect(builders.getByText(/latest observed mode/i)).toBeVisible();
  await expect(
    builders.getByText("shadow", { exact: true }).first(),
  ).toBeVisible();
});

test("shows overcommit without dropping pools that have no rollout samples", async ({
  page,
}) => {
  await page.route("/ui-api/v1/session", (route) =>
    route.fulfill({ json: admin }),
  );
  await mockResourceSizing(page);
  await page.goto(resourceSizingUrl);

  const builders = page.getByRole("region", {
    name: "Pool builders",
    exact: true,
  });
  const capacity = builders.getByRole("table", {
    name: "Capacity and in-flight jobs",
  });
  await expect(capacity.getByText(/^125(?:\.00)?%$/)).toBeVisible();
  const standby = page.getByRole("region", {
    name: "Pool standby",
    exact: true,
  });
  await expect(standby.getByText(/no samples in this window/i)).toBeVisible();
  await expect(
    standby.getByRole("table", { name: "Capacity and in-flight jobs" }),
  ).toBeVisible();
});

test("flavored builds request the full flavor but read limits from the source package", async ({
  page,
}) => {
  const requests: string[] = [];
  page.on("request", (request) => {
    const path = decodeURIComponent(new URL(request.url()).pathname);
    if (path.endsWith("/resources") || path.endsWith("/resource-policy"))
      requests.push(path);
  });
  await mockPackageResources(page, { pkg: "hello:tools", arch: "aarch64" });
  await page.goto(
    "/package/resources/Factory/hello%3Atools?repository=standard&arch=aarch64",
  );

  await expect(page.getByText(shadowReason, { exact: true })).toBeVisible();
  await expect(
    page.getByRole("status").filter({ hasText: /read.only/i }),
  ).toBeVisible();
  expect(new Set(requests)).toEqual(
    new Set([buildResourcesPath("hello:tools", "aarch64"), policyPath]),
  );
});
