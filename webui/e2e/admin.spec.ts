import { AxeBuilder } from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";
import type { Schema, Session } from "../src/api/client";
import { anonymous, authenticated } from "../src/test/fixtures";
import {
  admin,
  architecturesPath,
  configuration,
  mockArchitectures,
  workers,
} from "./support/adminFixtures";

const sessionPath = "/ui-api/v1/session";
const configurationPath = "/ui-api/v1/configuration";
const workersPath = "/ui-api/v1/workerstatus";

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

test.beforeEach(async ({ page }) => {
  await mockArchitectures(page);
});

for (const [visitor, session, message] of [
  ["anonymous", anonymous, "Sign in as a site administrator to continue."],
  ["ordinary", authenticated, "Only site administrators can access this page."],
] as const) {
  test(`${visitor} visitors cannot open site admin pages or load their data`, async ({
    page,
  }) => {
    const adminRequests: string[] = [];
    await mockSession(page, session);
    for (const path of [configurationPath, architecturesPath, workersPath]) {
      await page.route(path, (route) => {
        adminRequests.push(path);
        return route.fulfill({ status: 403 });
      });
    }

    for (const path of ["/admin/configuration", "/admin/workers"]) {
      await page.goto(path);
      await expect(page.getByRole("main").getByText(message)).toBeVisible();
      await expect(
        page
          .getByRole("banner")
          .getByRole("button", { name: "Admin", exact: true }),
      ).toHaveCount(0);
    }
    expect(adminRequests).toEqual([]);
  });
}

test("an administrator can open both admin pages from the Admin menu", async ({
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
    .getByRole("button", { name: "Admin", exact: true });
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
  let configurationRequests = 0;
  await page.route(sessionPath, (route) => route.fulfill({ json: session }));
  await page.route(configurationPath, (route) => {
    configurationRequests += 1;
    return route.fulfill({ json: configuration });
  });
  await page.goto("/");
  const toggle = page
    .getByRole("banner")
    .getByRole("button", { name: "Admin", exact: true });
  await expect(toggle).toBeVisible();
  await expect(
    page
      .getByRole("contentinfo")
      .getByText(configuration.name, { exact: true }),
  ).toBeVisible();
  const requestsBeforeRevocation = configurationRequests;
  session = authenticated;
  await toggle.press("Enter");
  await page
    .getByRole("menuitem", { name: "Site Configuration", exact: true })
    .click();

  await expect(
    page.getByText("Only site administrators can access this page."),
  ).toBeVisible();
  await expect(toggle).toHaveCount(0);
  await expect(
    page.getByRole("contentinfo").getByText("OBSR", { exact: true }),
  ).toBeVisible();
  expect(configurationRequests).toBe(requestsBeforeRevocation);
});

test("configuration keeps edits across tabs and retries a failed refresh after saving", async ({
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
  let stored: Schema["InstanceConfiguration"] = configuration;
  let failNextRead = false;
  const methods: string[] = [];
  const updates: unknown[] = [];
  await page.route(configurationPath, (route) => {
    const request = route.request();
    methods.push(request.method());
    if (request.method() === "GET") {
      if (failNextRead) {
        failNextRead = false;
        return route.fulfill({
          status: 503,
          contentType: "application/problem+json",
          json: {
            type: "about:blank",
            title: "Unavailable",
            code: "unavailable",
            status: 503,
          },
        });
      }
      return route.fulfill({ json: stored });
    }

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
    stored = { ...stored, title: "Canonical title", anonymous: false };
    failNextRead = true;
    return route.fulfill({ status: 204 });
  });
  const response = await page.goto("/admin/configuration");
  const csp = await response?.headerValue("Content-Security-Policy");
  expect(csp).toContain("default-src 'self'");
  expect(csp).not.toContain("'unsafe-inline'");

  const title = page.getByRole("textbox", { name: "Site title" });
  const save = page.getByRole("button", { name: "Save changes" });
  const identity = page.getByRole("tab", { name: "Site identity" });
  const access = page.getByRole("tab", { name: "Access & projects" });
  const anonymousAccess = page.getByRole("checkbox", {
    name: "Allow anonymous access",
  });
  await expect(identity).toHaveAttribute("aria-selected", "true");
  await title.fill("Rejected title");
  await access.click();
  await expect(title).toBeHidden();
  await expect(anonymousAccess).toBeChecked();
  await anonymousAccess.click();
  await identity.click();
  await expect(title).toHaveValue("Rejected title");
  await save.press("Enter");

  const error = page.getByRole("alert").filter({
    hasText: "Configuration was not saved.",
  });
  await expect(error).toContainText("Use a different site title.");
  await expect(error).toBeFocused();
  await expect(page.getByRole("button", { name: /^Review / })).toHaveText([
    "Review Site identity",
    "Review Access & projects",
  ]);
  await page.getByRole("button", { name: "Review Access & projects" }).click();
  await expect(access).toHaveAttribute("aria-selected", "true");
  await expect(anonymousAccess).not.toBeChecked();
  await identity.click();
  await expect(title).toHaveValue("Rejected title");
  await expectAccessibleMain(page);

  await title.fill("Updated");
  await save.press("Enter");
  await expect(
    page.getByRole("alert").filter({
      hasText: "Could not load the latest configuration",
    }),
  ).toBeVisible();
  await expect(save).toBeDisabled();
  await expect(save).toHaveCSS("text-decoration-line", "none");
  await expect(title).toHaveValue("Updated");
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(title).toHaveValue("Canonical title");
  await expect(page.getByText("Changes saved.")).toBeVisible();
  await expect(save).toBeEnabled();
  expect(methods).toEqual(["GET", "PUT", "PUT", "GET", "GET"]);
  expect(updates).toEqual([
    {
      body: { title: "Rejected title", anonymous: false },
      token: authenticated.csrf_token,
    },
    {
      body: { title: "Updated", anonymous: false },
      token: authenticated.csrf_token,
    },
  ]);
  expect(await page.evaluate(() => window.cspViolations)).toEqual([]);
});

test("scheduler architecture edits survive tab switches and backend validation", async ({
  page,
}) => {
  const missing = "sparcv9v";
  let stored = { ...configuration, schedulers: ["x86_64", missing] };
  const updates: { schedulers?: string[]; title?: string }[] = [];
  await mockSession(page, admin);
  await page.route(configurationPath, (route) => {
    const request = route.request();
    if (request.method() === "GET") return route.fulfill({ json: stored });

    expect(request.method()).toBe("PUT");
    const patch: (typeof updates)[number] = request.postDataJSON();
    updates.push(patch);
    if (patch.schedulers?.includes(missing)) {
      return route.fulfill({
        status: 400,
        contentType: "application/problem+json",
        json: {
          type: "about:blank",
          title: "Bad Request",
          code: "unknown_architecture",
          detail: "Architecture does not exist",
          status: 400,
        },
      });
    }

    stored = { ...stored, ...patch };
    return route.fulfill({ status: 204 });
  });

  await page.goto("/admin/configuration");
  const build = page.getByRole("tab", { name: "Build & cleanup" });
  const identity = page.getByRole("tab", { name: "Site identity" });
  const group = page.getByRole("group", {
    name: "Enabled scheduler architectures",
  });
  const checkbox = (name: string) =>
    group.getByRole("checkbox", { name, exact: true });
  const aarch64 = checkbox("aarch64");
  const aarch64Label = group.getByText("aarch64", { exact: true });
  const x86 = checkbox("x86_64");
  const title = page.getByRole("textbox", { name: "Site title" });
  const save = page.getByRole("button", { name: "Save changes" });
  const status = page
    .getByRole("form", { name: "Instance settings" })
    .getByRole("status");

  await build.click();
  await expect(x86).toBeChecked();
  await expect(checkbox(missing)).toBeChecked();
  await expect(checkbox("i586")).not.toBeChecked();
  await expect(aarch64).not.toBeChecked();

  await aarch64Label.click();
  await expect(aarch64).toBeChecked();
  await aarch64Label.click();
  await expect(aarch64).not.toBeChecked();
  await x86.press("Space");
  await expect(x86).not.toBeChecked();
  await x86.press("Space");
  await expect(x86).toBeChecked();
  await identity.click();
  await save.press("Enter");
  await expect(status).toHaveText("No changes to save.");
  expect(updates).toEqual([]);

  await build.click();
  await aarch64Label.click();
  await x86.press("Space");
  await identity.click();
  await expect(group).toBeHidden();
  await title.fill("Updated scheduler configuration");
  await save.press("Enter");

  const error = page.getByRole("alert").filter({
    hasText: "Configuration was not saved.",
  });
  await expect(error).toContainText("Architecture does not exist");
  await expect(error).toBeFocused();
  expect(updates).toHaveLength(1);
  expect(updates[0]?.schedulers).toHaveLength(2);
  expect(updates[0]).toEqual({
    title: "Updated scheduler configuration",
    schedulers: expect.arrayContaining(["aarch64", missing]),
  });
  await expect(title).toHaveValue("Updated scheduler configuration");
  await page.getByRole("button", { name: "Review Build & cleanup" }).click();
  await expect(aarch64).toBeChecked();
  await expect(x86).not.toBeChecked();
  await expect(checkbox(missing)).toBeChecked();

  await checkbox(missing).press("Space");
  await identity.click();
  await save.press("Enter");
  await expect(status).toHaveText("Changes saved.");
  expect(updates[1]).toEqual({
    title: "Updated scheduler configuration",
    schedulers: ["aarch64"],
  });

  await build.click();
  await aarch64Label.click();
  await identity.click();
  await save.press("Enter");
  await expect(status).toHaveText("Changes saved.");
  expect(updates[2]).toEqual({ schedulers: [] });
});

test("configuration tabs are keyboard reachable at 320px and account policy is read-only", async ({
  page,
}) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await mockSession(page, admin);
  await page.route(configurationPath, (route) =>
    route.fulfill({ json: configuration }),
  );
  await page.goto("/admin/configuration");

  const tablist = page.getByRole("tablist");
  const names = [
    "Site identity",
    "Access & projects",
    "Build & cleanup",
    "Services & network",
    "Account policy",
  ] as const;
  await expect(tablist.getByRole("tab")).toHaveText([...names]);
  await tablist.getByRole("tab", { name: names[0] }).focus();
  for (const name of names.slice(1)) {
    await page.keyboard.press("ArrowRight");
    const tab = tablist.getByRole("tab", { name, exact: true });
    await expect(tab).toBeFocused();
    await expect(tab).toBeInViewport({ ratio: 1 });
    await page.keyboard.press("Enter");
    await expect(tab).toHaveAttribute("aria-selected", "true");
    await expect(
      page.getByRole("tabpanel", { name, exact: true }),
    ).toBeVisible();
    await expect(page.getByRole("tabpanel")).toHaveCount(1);
  }
  const policy = page.getByRole("tabpanel", { name: "Account policy" });
  await expect(
    policy.getByText(/managed by the OIDC identity provider/),
  ).toBeVisible();
  await expect(policy.getByText("Read only", { exact: true })).toBeVisible();
  await expect(policy.getByRole("definition")).toHaveText(["deny", "off"]);
  await expect(policy.locator("input, select, textarea")).toHaveCount(0);
  expect(
    await page.evaluate(() => {
      const root = document.documentElement;
      return root.scrollWidth - root.clientWidth;
    }),
  ).toBeLessThanOrEqual(0);
});

test("saving from another tab opens and focuses an invalid cleanup setting without a PUT", async ({
  page,
}) => {
  await mockSession(page, admin);
  const updates: unknown[] = [];
  await page.route(configurationPath, (route) => {
    if (route.request().method() === "GET") {
      return route.fulfill({ json: configuration });
    }
    updates.push(route.request().postDataJSON());
    return route.fulfill({ status: 204 });
  });
  await page.goto("/admin/configuration");
  const identity = page.getByRole("tab", { name: "Site identity" });
  const build = page.getByRole("tab", { name: "Build & cleanup" });
  const cleanup = page.getByRole("spinbutton", {
    name: "Cleanup after (days)",
  });
  const title = page.getByRole("textbox", { name: "Site title" });
  const save = page.getByRole("button", { name: "Save changes" });
  await build.click();
  await cleanup.fill("30.5");
  await identity.click();
  await expect(cleanup).toBeHidden();
  await title.fill("Updated title");
  await save.press("Enter");

  const error = page.getByRole("alert").filter({
    hasText: "Review this setting",
  });
  await expect(error).toContainText("Build & cleanup");
  await expect(error).toContainText("Cleanup after (days)");
  await expect(build).toHaveAttribute("aria-selected", "true");
  await expect(cleanup).toBeFocused();
  await expect(cleanup).toHaveValue("30.5");
  const validationMessage = await cleanup.evaluate(
    (input) => (input as HTMLInputElement).validationMessage,
  );
  expect(validationMessage).not.toBe("");
  await expect(error).toContainText(validationMessage);
  expect(updates).toEqual([]);

  await cleanup.fill("31");
  await identity.click();
  await expect(title).toHaveValue("Updated title");
  await save.press("Enter");
  await expect(page.getByText("Changes saved.")).toBeVisible();
  expect(updates).toEqual([{ title: "Updated title", cleanup_after_days: 31 }]);
});

test("a configuration write denied by the server hides the privileged form", async ({
  page,
}) => {
  await mockSession(page, admin);
  await page.route(configurationPath, (route) =>
    route.request().method() === "GET"
      ? route.fulfill({ json: configuration })
      : route.fulfill({
          status: 403,
          contentType: "application/problem+json",
          json: {
            type: "about:blank",
            title: "Administrator access required",
            code: "admin_required",
            status: 403,
          },
        }),
  );
  await page.goto("/admin/configuration");
  await page.getByRole("textbox", { name: "Site title" }).fill("Denied");
  await page.getByRole("button", { name: "Save changes" }).press("Enter");
  await expect(page.getByRole("alert")).toHaveText(
    "Only site administrators can access this page.",
  );
  await expect(page.getByRole("tablist")).toBeHidden();
});

test("worker monitor compares architectures and refreshes without exposing masked targets", async ({
  page,
}) => {
  await mockSession(page, admin);
  let online = workers.workers.online;
  await page.route(workersPath, (route) =>
    route.fulfill({
      json:
        online !== workers.workers.online
          ? {
              ...workers,
              workers: { ...workers.workers, online, available: 12 },
              waiting: [{ arch: "x86_64", jobs: 12 }],
            }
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
  const blocked = queues.getByRole("row", { name: /aarch64/ });
  await expect(waiting.getByRole("cell")).toHaveText(["4", "0"]);
  await expect(blocked.getByRole("cell")).toHaveText(["0", "2"]);
  const fillRatio = (cell: string) =>
    queues
      .getByRole("cell", { name: cell, exact: true })
      .locator('[aria-hidden="true"] > div')
      .evaluate(
        (fill) =>
          fill.getBoundingClientRect().width /
          (fill.parentElement?.getBoundingClientRect().width ?? 0),
      );
  await expect.poll(() => fillRatio("4")).toBe(1);
  await expect.poll(() => fillRatio("2")).toBe(0.5);
  const refresh = page.getByRole("button", { name: "Refresh", exact: true });
  await refresh.press("Tab");
  await expect(
    page.getByRole("region", { name: "Jobs by architecture" }),
  ).toBeFocused();
  const scheduler = page.getByRole("table", {
    name: "Scheduler queues by architecture",
  });
  await expect(scheduler.getByRole("row", { name: /x86_64/ })).toContainText(
    "running",
  );
  await expect(
    scheduler.getByRole("cell", { name: "7", exact: true }),
  ).toBeVisible();
  await expect(
    scheduler.getByRole("cell", { name: "0", exact: true }),
  ).toBeVisible();
  await expect(
    scheduler.getByRole("cell", { name: "Not reported", exact: true }),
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
  await expect(masked.getByRole("cell").last()).toHaveText("Restricted");
  await expect(masked.getByRole("link")).toHaveCount(0);
  await expect(
    page.getByRole("status").filter({ hasText: /Last updated:/ }),
  ).toBeVisible();
  await expectAccessibleMain(page);

  await page.emulateMedia({ reducedMotion: "reduce" });
  const counts = page
    .getByRole("region", { name: "Worker counts" })
    .getByRole("listitem");
  await expect(counts).toHaveText([
    /^Online\s*3$/,
    /^Building\s*2$/,
    /^Available\s*2$/,
    /^Down\s*1$/,
    /^Dead\s*1$/,
    /^Away\s*0$/,
  ]);
  await page.emulateMedia({ reducedMotion: "no-preference" });
  online = 8;
  await refresh.press("Enter");
  await expect(waiting.getByRole("cell")).toHaveText(["12", "0"]);
  const animatedDigit = counts
    .filter({ hasText: "Online" })
    .locator('[aria-hidden="true"]')
    .getByText("8", { exact: true });
  await expect
    .poll(() =>
      animatedDigit.evaluate((digit) => {
        const glyph = digit.getBoundingClientRect();
        const slot = digit.parentElement!.getBoundingClientRect();
        return Math.abs(glyph.top - slot.top);
      }),
    )
    .toBeLessThan(1);
  await page.emulateMedia({ reducedMotion: "reduce" });
  online = 13;
  await refresh.press("Enter");
  await expect(counts).toHaveText([
    /^Online\s*13$/,
    /^Building\s*2$/,
    /^Available\s*12$/,
    /^Down\s*1$/,
    /^Dead\s*1$/,
    /^Away\s*0$/,
  ]);
  await expect.poll(() => fillRatio("12")).toBe(1);
  await expect
    .poll(async () => Math.abs((await fillRatio("2")) - 1 / 6))
    .toBeLessThan(0.005);
});
