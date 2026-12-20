import { AxeBuilder } from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";
import type { Schema, Session } from "../src/api/client";
import { anonymous, authenticated } from "../src/test/fixtures";

const sessionPath = "/ui-api/v1/session";
const configurationPath = "/ui-api/v1/configuration";
const workersPath = "/ui-api/v1/workerstatus";
const admin: Session = {
  ...authenticated,
  user: { ...authenticated.user, is_admin: true },
};
const configuration = {
  name: "obs",
  title: "Example OBS",
  description: "Example build service",
  admin_email: "admin@example.test",
  anonymous: true,
  allow_user_to_create_home_project: false,
  cleanup_after_days: 30,
  cleanup_empty_projects: false,
  default_access_disabled: false,
  disable_publish_for_branches: false,
  disallow_group_creation: true,
  download_on_demand: true,
  enforce_project_keys: false,
  gravatar: false,
  hide_private_options: false,
  registration: "deny",
  change_password: "off",
  schedulers: ["x86_64"],
} satisfies Schema["InstanceConfiguration"];
const workers = {
  workers: { online: 3, building: 2, available: 2, down: 1, dead: 1, away: 0 },
  building_job_count: 4,
  waiting: [{ arch: "x86_64", jobs: 4 }],
  blocked: [{ arch: "aarch64", jobs: 2 }],
  schedulers: [
    {
      arch: "x86_64",
      partition: "home",
      start_time: 1_790_000_000,
      state: "running",
      queue: { high: 0, medium: 7, low: 8, next: null },
    },
  ],
  building_jobs: [
    ...["_product:demo", "_patchinfo:42"].map((name, index) => ({
      worker_id: `generated-${index}`,
      host_arch: "x86_64",
      arch: "x86_64",
      start_time: 1_790_000_000,
      target: { project: "Factory", repository: "standard", package: name },
    })),
    {
      worker_id: "builder-1",
      host_arch: "x86_64",
      arch: "x86_64",
      start_time: 1_790_000_001,
      target: {
        project: "Factory",
        repository: "standard",
        package: "widgets:debug",
      },
    },
    {
      worker_id: "builder-2",
      host_arch: "aarch64",
      arch: "aarch64",
      start_time: 1_790_000_002,
      target: null,
    },
  ],
} satisfies Schema["WorkerOverview"];

function mockSession(page: Page, session: Session) {
  return page.route(sessionPath, (route) => route.fulfill({ json: session }));
}

async function expectAccessibleMain(page: Page) {
  const { violations } = await new AxeBuilder({ page })
    .include("main")
    .analyze();
  expect(
    violations.filter(
      ({ impact }) => impact === "serious" || impact === "critical",
    ),
  ).toEqual([]);
}

for (const [visitor, session, message] of [
  ["anonymous", anonymous, "Sign in as a site administrator to continue."],
  ["ordinary", authenticated, "Only site administrators can access this page."],
] as const) {
  test(`${visitor} visitors cannot open site admin pages or load their data`, async ({
    page,
  }) => {
    const adminRequests: string[] = [];
    await mockSession(page, session);
    for (const path of [configurationPath, workersPath]) {
      await page.route(path, (route) => {
        adminRequests.push(path);
        return route.fulfill({ status: 403 });
      });
    }

    for (const path of ["/admin/configuration", "/admin/workers"]) {
      await page.goto(path);
      await expect(page.getByRole("main").getByText(message)).toBeVisible();
      await expect(
        page.getByRole("banner").getByRole("button", { name: "Site Admin" }),
      ).toHaveCount(0);
    }
    expect(adminRequests).toEqual([]);
  });
}

test("an administrator can open both admin pages from the Site Admin menu", async ({
  page,
}) => {
  await mockSession(page, admin);
  await page.route(configurationPath, (route) =>
    route.fulfill({ json: configuration }),
  );
  await page.route(workersPath, (route) => route.fulfill({ json: workers }));
  await page.goto("/");

  const adminMenu = page
    .getByRole("banner")
    .getByRole("button", { name: "Site Admin" });
  await adminMenu.press("Enter");
  await page
    .getByRole("menuitem", { name: "Site Configuration", exact: true })
    .click();
  await expect(page).toHaveURL("/admin/configuration");
  await expect(page.getByRole("textbox", { name: "Site title" })).toHaveValue(
    configuration.title,
  );
  await adminMenu.press("Enter");
  await page
    .getByRole("menuitem", { name: "Worker Monitor", exact: true })
    .click();
  await expect(page).toHaveURL("/admin/workers");
  await expect(
    page.getByRole("heading", {
      name: `Current jobs (${workers.building_job_count})`,
    }),
  ).toBeVisible();
});

test("entering an admin page rechecks a previously authorized session before fetching admin data", async ({
  page,
}) => {
  let session: Session = admin;
  let fetchedConfiguration = false;
  await page.route(sessionPath, (route) => route.fulfill({ json: session }));
  await page.route(configurationPath, (route) => {
    fetchedConfiguration = true;
    return route.fulfill({ json: configuration });
  });
  await page.goto("/");
  const toggle = page
    .getByRole("banner")
    .getByRole("button", { name: "Site Admin" });
  await expect(toggle).toBeVisible();
  session = authenticated;
  await toggle.press("Enter");
  await page
    .getByRole("menuitem", { name: "Site Configuration", exact: true })
    .click();

  await expect(
    page.getByText("Only site administrators can access this page."),
  ).toBeVisible();
  await expect(toggle).toHaveCount(0);
  expect(fetchedConfiguration).toBe(false);
});

test("configuration preserves a rejected draft and adopts the server response after a 204", async ({
  page,
}) => {
  await page.addInitScript(() => {
    const violations: string[] = [];
    window.cspViolations = violations;
    document.addEventListener("securitypolicyviolation", (event) => {
      violations.push(`${event.effectiveDirective}: ${event.blockedURI}`);
    });
  });
  await mockSession(page, admin);
  let stored = configuration;
  const updates: unknown[] = [];
  await page.route(configurationPath, (route) => {
    const request = route.request();
    if (request.method() === "GET") return route.fulfill({ json: stored });

    updates.push({
      body: request.postDataJSON(),
      token: request.headers()["x-csrf-token"],
    });
    if (updates.length === 1) {
      return route.fulfill({
        status: 400,
        contentType: "application/problem+json",
        json: {
          type: "about:blank",
          title: "Invalid configuration",
          code: "validation_failed",
          detail: "Use a different site title.",
          status: 400,
        },
      });
    }
    stored = { ...stored, title: "Canonical title" };
    return route.fulfill({ status: 204 });
  });
  const response = await page.goto("/admin/configuration");
  const csp = await response?.headerValue("Content-Security-Policy");
  expect(csp).toContain("default-src 'self'");
  expect(csp).not.toContain("'unsafe-inline'");

  const title = page.getByRole("textbox", { name: "Site title" });
  const save = page.getByRole("button", { name: "Save changes" });
  await expect(
    page.getByText(/managed by the OIDC identity provider/),
  ).toBeVisible();
  await title.fill("Rejected title");
  await save.press("Enter");

  const error = page
    .getByRole("alert")
    .filter({ hasText: "Could not save configuration" });
  await expect(error).toContainText("Use a different site title.");
  await expect(error).toBeFocused();
  await expect(title).toHaveValue("Rejected title");
  await expectAccessibleMain(page);

  await title.fill("Updated");
  await save.press("Enter");
  await expect(title).toHaveValue("Canonical title");
  await expect(page.getByText("Changes saved.")).toBeVisible();
  expect(updates).toEqual([
    { body: { title: "Rejected title" }, token: authenticated.csrf_token },
    { body: { title: "Updated" }, token: authenticated.csrf_token },
  ]);
  expect(await page.evaluate(() => window.cspViolations)).toEqual([]);
});

test("worker monitor refreshes an architecture snapshot without exposing masked targets", async ({
  page,
}) => {
  await mockSession(page, admin);
  let refreshed = false;
  await page.route(workersPath, (route) =>
    route.fulfill({
      json: refreshed
        ? { ...workers, waiting: [{ arch: "x86_64", jobs: 12 }] }
        : workers,
    }),
  );
  await page.goto("/admin/workers");
  await expect(
    page.getByText(
      "A worker with spare slots can count as both building and available.",
    ),
  ).toBeVisible();
  const queues = page.getByRole("table", { name: "Jobs by architecture" });
  const waiting = queues.getByRole("row", { name: /x86_64/ });
  await expect(waiting.getByRole("cell")).toHaveText(["4", "0"]);
  await expect(
    queues.getByRole("row", { name: /aarch64/ }).getByRole("cell"),
  ).toHaveText(["0", "2"]);
  const scheduler = page.getByRole("table", {
    name: "Scheduler queues by architecture",
  });
  await expect(scheduler.getByRole("row", { name: /x86_64/ })).toContainText(
    "running",
  );
  await expect(
    scheduler.getByRole("cell", { name: "7", exact: true }),
  ).toBeVisible();
  const current = page.getByRole("table", { name: "Current build jobs" });
  await expect(
    current.getByRole("link", { name: "Factory / widgets:debug" }),
  ).toHaveAttribute("href", "/package/show/Factory/widgets");
  for (const name of ["_product:demo", "_patchinfo:42"]) {
    await expect(
      current.getByRole("link", { name: `Factory / ${name}` }),
    ).toHaveAttribute("href", `/package/show/Factory/${name}`);
  }
  const masked = current.getByRole("row", { name: /builder-2/ });
  await expect(masked.getByRole("cell", { name: "Restricted" })).toBeVisible();
  await expect(masked.getByRole("link")).toHaveCount(0);
  await expectAccessibleMain(page);

  refreshed = true;
  await page
    .getByRole("button", { name: "Refresh", exact: true })
    .press("Enter");
  await expect(waiting.getByRole("cell")).toHaveText(["12", "0"]);
});
