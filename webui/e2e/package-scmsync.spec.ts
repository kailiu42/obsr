import type { Page, TestInfo } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { authenticated } from "../src/test/fixtures";
import { pkg, project } from "../src/test/fixtures/p1";
import { checkA11y, expect, test } from "./support/mockApi";

const projectApi = `/ui-api/v1/projects/${project.name}`;
const packageApi = `${projectApi}/packages/${pkg.name}`;
const projectScm = `${projectApi}/scmsync`;
const packageScm = `${packageApi}/scmsync`;
const projectOverview = `/project/show/${project.name}`;
const packageOverview = `/package/show/${project.name}/${pkg.name}`;
const packageMeta = `/projects/${project.name}/packages/${pkg.name}/meta`;
const gitSource = {
  url: "https://git.example.test/hello.git?subdir=packaging#main",
  state: "idle",
  current_commit: "a".repeat(40),
  checked_at: "2026-12-11T10:00:00Z",
  synced_at: "2026-12-11T10:00:00Z",
  last_error: null,
  sync_required_after_unlock: false,
} satisfies Schema["ScmsyncSource"];
const projectSource = {
  ...gitSource,
  url: "https://git.example.test/factory.git#main",
};

function editable(source: Schema["ScmsyncStatus"]["source"]) {
  return { source, can_edit: true, can_sync: source !== null };
}

function sourceHeading(page: Page) {
  return page.getByRole("heading", { name: "Source synchronization" });
}

function sourceStatus(page: Page) {
  return page.getByRole("status").filter({ hasText: "Sync status:" });
}

function gitUrl(page: Page) {
  return page.getByRole("textbox", { name: /Git URL/i });
}

function syncNow(page: Page) {
  return page.getByRole("button", { name: "Sync now", exact: true });
}

async function expectNoSourceActions(page: Page) {
  await expect(gitUrl(page)).toHaveCount(0);
  await expect(
    page.getByRole("button", {
      name: /^(Save Git source|Remove Git source|Sync now)$/,
    }),
  ).toHaveCount(0);
}

function observeWrites(page: Page) {
  const writes: {
    path: string;
    method: string;
    csrf: string | undefined;
    body: unknown;
  }[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (request.method() === "GET" || !path.startsWith(`${projectApi}/`))
      return;
    writes.push({
      path,
      method: request.method(),
      csrf: request.headers()["x-csrf-token"],
      body: request.postDataJSON(),
    });
  });
  return writes;
}

function packageXml(url: string) {
  return `<package name="${pkg.name}"><scmsync>${url}</scmsync></package>`;
}

const managedPackage = {
  ...pkg,
  permissions: { ...pkg.permissions, edit_sources: false, delete: false },
};

test("Package Meta saves a Git source and Overview requests and polls synchronization", async ({
  page,
}) => {
  let source: Schema["ScmsyncStatus"]["source"] = null;
  let content = `<package name="${pkg.name}"/>`;
  let etag = '"v1"';
  const updatedUrl = "https://git.example.test/hello.git#stable";
  const writes = observeWrites(page);
  await page.route(packageApi, (route) =>
    route.fulfill({ json: source ? managedPackage : pkg }),
  );
  await page.route(packageScm, (route) => {
    const method = route.request().method();
    if (method === "PUT") {
      source = {
        ...gitSource,
        current_commit: null,
        checked_at: null,
        synced_at: null,
      };
      content = packageXml(gitSource.url);
      etag = '"v2"';
    } else if (method !== "GET") return route.fulfill({ status: 405 });
    return route.fulfill({ json: editable(source) });
  });
  await page.route(`${packageScm}/sync`, (route) => {
    if (route.request().method() !== "POST")
      return route.fulfill({ status: 405 });
    source = { ...gitSource, state: "running" };
    return route.fulfill({ status: 202 });
  });
  await page.route(`${packageApi}/meta`, (route) => {
    const request = route.request();
    if (request.method() === "PUT") {
      content = request.postDataJSON().content;
      etag = '"v3"';
      source = { ...gitSource, state: "pending", url: updatedUrl };
    } else if (request.method() !== "GET") {
      return route.fulfill({ status: 405 });
    }
    return route.fulfill({ json: { content }, headers: { ETag: etag } });
  });

  await page.goto(packageMeta);
  const editor = page.getByRole("textbox", { name: "Package metadata" });
  await expect(editor).toHaveAttribute("aria-readonly", "true");
  await expect(page.getByText("No Git source configured.")).toBeVisible();
  await gitUrl(page).fill(gitSource.url);
  await page.getByRole("button", { name: "Save Git source" }).click();
  await expect(page.getByText(gitSource.url, { exact: true })).toBeVisible();
  await expect(
    page.getByRole("button", { name: "Remove Git source" }),
  ).toBeVisible();
  await expect(syncNow(page)).toHaveCount(0);
  await expect(editor).toHaveText(packageXml(gitSource.url));
  await checkA11y(page);

  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(page).toHaveURL(packageOverview);
  await expect(sourceHeading(page)).toBeVisible();
  await expect(page.getByText(gitSource.url, { exact: true })).toBeVisible();
  await expect(gitUrl(page)).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Add File" })).toHaveCount(0);
  await expect(syncNow(page)).toBeEnabled();
  await checkA11y(page);

  const accepted = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === `${packageScm}/sync` &&
      response.request().method() === "POST",
  );
  await syncNow(page).click();
  expect((await accepted).status()).toBe(202);
  await expect(sourceStatus(page)).toHaveText("Sync status: Running");
  await expect(syncNow(page)).toBeDisabled();

  const commit = "b".repeat(40);
  source = { ...gitSource, current_commit: commit };
  // Do not reload: the changed commit must arrive via the Overview poll.
  await expect(page.getByText(commit, { exact: true })).toBeVisible({
    timeout: 10_000,
  });
  await expect(sourceStatus(page)).toHaveText("Sync status: Idle");
  await expect(syncNow(page)).toBeEnabled();

  await page.getByRole("link", { name: "Meta", exact: true }).click();
  await expect(gitUrl(page)).toHaveValue(gitSource.url);
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await editor.press("ControlOrMeta+a");
  await page.keyboard.insertText(packageXml(updatedUrl));
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Changes saved")).toBeVisible();
  await expect(gitUrl(page)).toHaveValue(updatedUrl);
  expect(writes).toEqual([
    {
      path: packageScm,
      method: "PUT",
      csrf: authenticated.csrf_token,
      body: { url: gitSource.url },
    },
    {
      path: `${packageScm}/sync`,
      method: "POST",
      csrf: authenticated.csrf_token,
      body: null,
    },
    {
      path: `${packageApi}/meta`,
      method: "PUT",
      csrf: authenticated.csrf_token,
      body: { content: packageXml(updatedUrl) },
    },
  ]);
});

test("a project source takes precedence over an old package source on both package pages", async ({
  page,
}) => {
  let source: Schema["ScmsyncSource"] = projectSource;
  const writes = observeWrites(page);
  await page.route(projectScm, (route) =>
    route.request().method() === "GET"
      ? route.fulfill({ json: editable(source) })
      : route.fulfill({ status: 405 }),
  );
  await page.route(`${projectScm}/sync`, (route) => {
    if (route.request().method() !== "POST")
      return route.fulfill({ status: 405 });
    source = { ...projectSource, state: "running" };
    return route.fulfill({ status: 202 });
  });
  const packageRequests: string[] = [];
  await page.route(
    (url) =>
      url.pathname === packageScm || url.pathname === `${packageScm}/sync`,
    (route) => {
      packageRequests.push(route.request().method());
      return route.fulfill({ json: editable(gitSource) });
    },
  );

  await page.goto(packageMeta);
  for (const path of [packageMeta, packageOverview]) {
    await expect(page).toHaveURL(path);
    await expect(sourceHeading(page)).toBeVisible();
    await expect(
      page.getByText("This package is synchronized from its project."),
    ).toBeVisible();
    await expect(
      page.getByText(projectSource.url, { exact: true }),
    ).toBeVisible();
    await expect(page.getByText(gitSource.url, { exact: true })).toHaveCount(0);
    await expectNoSourceActions(page);
    await expect(
      page.getByRole("link", { name: "View project source", exact: true }),
    ).toHaveAttribute("href", projectOverview);
    await checkA11y(page);
    if (path === packageMeta)
      await page.getByRole("link", { name: "Overview", exact: true }).click();
  }
  expect(writes).toEqual([]);

  await page
    .getByRole("link", { name: "View project source", exact: true })
    .click();
  await expect(page).toHaveURL(projectOverview);
  await expect(sourceHeading(page)).toBeVisible();
  await expect(
    page.getByText(projectSource.url, { exact: true }),
  ).toBeVisible();
  await expect(
    page.getByText("This package is synchronized from its project."),
  ).toHaveCount(0);
  await syncNow(page).click();
  await expect(sourceStatus(page)).toHaveText("Sync status: Running");

  await page.getByRole("link", { name: "Meta", exact: true }).click();
  await expect(gitUrl(page)).toHaveValue(projectSource.url);
  await expect(
    page.getByRole("button", { name: "Save Git source" }),
  ).toBeEnabled();
  await expect(
    page.getByRole("button", { name: "Remove Git source" }),
  ).toBeEnabled();
  expect(packageRequests).toEqual([]);
  expect(writes).toEqual([
    {
      path: `${projectScm}/sync`,
      method: "POST",
      csrf: authenticated.csrf_token,
      body: null,
    },
  ]);
});

test("an unconfigured package has no source card on Overview", async ({
  page,
}) => {
  const response = page.waitForResponse(
    (response) =>
      new URL(response.url()).pathname === packageScm &&
      response.request().method() === "GET",
  );
  await page.goto(packageOverview);
  expect((await response).status()).toBe(200);
  await expect(
    page.getByRole("heading", { name: "Source Files" }),
  ).toBeVisible();
  await expect(sourceHeading(page)).toHaveCount(0);
  await expectNoSourceActions(page);
});

test("a read-only Git source does not take away Package Meta XML editing", async ({
  page,
}) => {
  const writes = observeWrites(page);
  await page.route(packageScm, (route) =>
    route.request().method() === "GET"
      ? route.fulfill({
          json: { source: gitSource, can_edit: false, can_sync: false },
        })
      : route.fulfill({ status: 405 }),
  );

  await page.goto(packageMeta);
  await expect(page.getByText(gitSource.url, { exact: true })).toBeVisible();
  await expectNoSourceActions(page);
  const editor = page.getByRole("textbox", { name: "Package metadata" });
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const content =
    '<package name="hello"><title>Updated title</title></package>';
  await expect(editor).toBeEditable();
  await editor.press("ControlOrMeta+a");
  await page.keyboard.insertText(content);
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByText("Changes saved")).toBeVisible();
  await expect(editor).toHaveText(content);
  await expectNoSourceActions(page);

  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(page.getByText(gitSource.url, { exact: true })).toBeVisible();
  await expectNoSourceActions(page);
  expect(writes).toEqual([
    {
      path: `${packageApi}/meta`,
      method: "PUT",
      csrf: authenticated.csrf_token,
      body: { content },
    },
  ]);
});

async function capture(page: Page, testInfo: TestInfo, filename: string) {
  const path = testInfo.outputPath(filename);
  await page.screenshot({ path, animations: "disabled", fullPage: true });
  await testInfo.attach(filename, { path, contentType: "image/png" });
}

test("capture Package Meta and Overview source synchronization screenshots", async ({
  page,
  browserName,
}, testInfo) => {
  test.skip(browserName !== "chromium", "Delivery screenshots use Chromium");
  await page.setViewportSize({ width: 1280, height: 900 });
  await page.emulateMedia({ colorScheme: "light" });
  await page.route(packageScm, (route) =>
    route.fulfill({ json: editable(gitSource) }),
  );
  await page.route(packageApi, (route) =>
    route.fulfill({ json: managedPackage }),
  );
  await page.route(`${packageApi}/meta`, (route) =>
    route.fulfill({
      json: { content: packageXml(gitSource.url) },
      headers: { ETag: '"v1"' },
    }),
  );

  await page.goto(packageMeta);
  await expect(gitUrl(page)).toHaveValue(gitSource.url);
  await capture(page, testInfo, "package-scmsync-meta.png");

  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(syncNow(page)).toBeEnabled();
  await capture(page, testInfo, "package-scmsync-overview.png");

  await page.route(projectScm, (route) =>
    route.fulfill({ json: editable(projectSource) }),
  );
  await page.goto(packageMeta);
  const projectLink = page.getByRole("link", { name: "View project source" });
  await expect(projectLink).toBeVisible();
  await capture(page, testInfo, "package-scmsync-inherited-meta.png");

  await page.getByRole("link", { name: "Overview", exact: true }).click();
  await expect(page).toHaveURL(packageOverview);
  await expect(
    page.getByRole("heading", { name: "Source Files" }),
  ).toBeVisible();
  await expect(projectLink).toBeVisible();
  await capture(page, testInfo, "package-scmsync-inherited-overview.png");
});
