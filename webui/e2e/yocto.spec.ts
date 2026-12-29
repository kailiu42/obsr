import type { Page } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { expectHighlight } from "./support/editor";
import { expect, test } from "./support/mockApi";
import { auditVisual, pinTheme, visualCases } from "./support/visual";

const rolePath = "/ui-api/v1/projects/Factory/yocto";
const configPath = `${rolePath}/config`;
const revisionsPath = `${configPath}/revisions`;
const configPage = "/projects/Factory/yocto";
const title = "Yocto configuration";
const kirkstone = [
  "version: 1",
  "release: kirkstone",
  "bitbake: { project: Tool }",
  "distro: poky",
  "repositories: { standard: { machine: qemux86 } }",
  "targets: [core-image-minimal]",
].join("\n");
const scarthgap = kirkstone.replace("kirkstone", "scarthgap");
const digest = "a".repeat(64);
const revision = {
  rev: 2,
  time: Date.parse("2026-12-10T10:00:00Z") / 1000,
  user: "<strong>maintainer</strong>",
  comment: "<img src=x> update release",
  sha256: digest,
} satisfies Schema["YoctoConfigRevisionItem"];

function problem(status: number, code: string, title: string) {
  return {
    status,
    contentType: "application/problem+json",
    json: { type: "about:blank", status, code, title },
  };
}

async function mockComposition(page: Page) {
  await page.route(rolePath, (route) =>
    route.fulfill({ json: { role: "composition" } }),
  );
}

function document(content: string, rev: number) {
  return {
    headers: { ETag: `"config-${rev}"` },
    json: { content, rev, sha256: digest },
  };
}

function editor(page: Page) {
  return page.getByRole("textbox", { name: title, exact: true });
}

function waitForSave(page: Page) {
  return page.waitForRequest(
    (request) =>
      new URL(request.url()).pathname === configPath &&
      request.method() === "PUT",
  );
}

async function edit(page: Page, content: string) {
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  await editor(page).press("ControlOrMeta+a");
  await page.keyboard.insertText(content);
}

test("first save uses the quoted zero ETag, preserves YAML, and updates the overview advisory", async ({
  page,
}) => {
  await mockComposition(page);
  let saved: ReturnType<typeof document> | undefined;
  await page.route(
    (url) => url.pathname === configPath,
    (route) => {
      const request = route.request();
      if (request.method() === "PUT") {
        const { content } = request.postDataJSON() as Schema["YoctoConfigEdit"];
        saved = document(content, saved ? 2 : 1);
        return route.fulfill(saved);
      }
      return route.fulfill(
        saved ??
          problem(404, "unknown_yocto_config", "Configuration not found"),
      );
    },
  );
  await page.goto(configPage);
  await expect(page.getByText("This project has no saved")).toBeVisible();
  await expect(editor(page)).toBeEmpty();
  await edit(page, kirkstone);
  await expectHighlight(editor(page), "release");
  await page
    .getByLabel("Commit comment (optional)")
    .fill("Install composition");
  const first = waitForSave(page);
  await page.getByRole("button", { name: "Save", exact: true }).click();
  const request = await first;
  expect(request.headers()["if-match"]).toBe('"0"');
  expect(request.headers()["x-csrf-token"]).toBeTruthy();
  expect(request.postDataJSON()).toEqual({
    content: kirkstone,
    comment: "Install composition",
  });
  await expect(page.getByText("Changes saved")).toBeVisible();
  await expect(editor(page)).toHaveText(kirkstone, { useInnerText: true });
  await expect(editor(page)).toHaveAttribute("aria-readonly", "true");
  const hint = page.getByText(
    "The Yocto Project no longer maintains kirkstone.",
  );
  await expect(hint).toBeVisible();
  const overview = page.getByRole("link", { name: "Overview", exact: true });
  await overview.click();
  await expect(hint).toBeVisible();

  await page.goto(configPage);
  await edit(page, scarthgap);
  const second = waitForSave(page);
  await page.getByRole("button", { name: "Save", exact: true }).click();
  const update = await second;
  expect(update.headers()["if-match"]).toBe('"config-1"');
  expect(update.postDataJSON()).toEqual({ content: scarthgap });
  await expect(page.getByText("Changes saved")).toBeVisible();
  await overview.click();
  await expect(page).toHaveURL(/\/project\/show\/Factory$/u);
  await expect(hint).toHaveCount(0);
});

test("a stale ETag preserves the YAML and its comment until an explicit reload", async ({
  page,
}) => {
  await mockComposition(page);
  let current = document(kirkstone, 1);
  await page.route(
    (url) => url.pathname === configPath,
    (route) => {
      if (route.request().method() === "PUT") {
        current = document(scarthgap, 2);
        return route.fulfill(
          problem(412, "precondition_failed", "Configuration has changed"),
        );
      }
      return route.fulfill(current);
    },
  );
  await page.goto(configPage);
  const draft = `# My local draft\n${kirkstone}`;
  await edit(page, draft);
  const comment = page.getByLabel("Commit comment (optional)");
  await comment.fill("Keep this comment");
  const save = page.getByRole("button", { name: "Save", exact: true });
  await save.click();
  await expect(page.getByRole("alert")).toContainText("Save conflict");
  await expect(editor(page)).toHaveText(draft, { useInnerText: true });
  await expect(comment).toHaveValue("Keep this comment");
  await expect(save).toBeDisabled();
  await page.getByRole("button", { name: "Reload latest" }).click();
  await expect(editor(page)).toHaveAttribute("aria-readonly", "true");
  await expect(editor(page)).toHaveText(scarthgap, { useInnerText: true });
  await expect(comment).toHaveCount(0);
});

test("a forbidden read is not treated as an empty configuration", async ({
  page,
}) => {
  await mockComposition(page);
  await page.route(
    (url) => url.pathname === configPath,
    (route) =>
      route.fulfill(
        problem(403, "source_access_denied", "Source is restricted"),
      ),
  );
  await page.goto(configPage);
  await expect(
    page.getByRole("heading", { name: "Access denied" }),
  ).toBeVisible();
  await expect(editor(page)).toHaveCount(0);
});

test("a forbidden write reports the denial and keeps the draft editable", async ({
  page,
}) => {
  await mockComposition(page);
  await page.route(
    (url) => url.pathname === configPath,
    (route) =>
      route.fulfill(
        route.request().method() === "PUT"
          ? problem(403, "permission_denied", "Maintainer permission required")
          : document(kirkstone, 1),
      ),
  );
  await page.goto(configPage);
  await edit(page, scarthgap);
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await expect(page.getByRole("alert")).toContainText(
    "Maintainer permission required",
  );
  await expect(editor(page)).toBeEditable();
  await expect(editor(page)).toHaveText(scarthgap, { useInnerText: true });
});

async function mockHistory(page: Page) {
  await mockComposition(page);
  await page.route(
    (url) => url.pathname === revisionsPath,
    (route) => {
      const before = new URL(route.request().url()).searchParams.get("before");
      return route.fulfill({
        json:
          before === "2"
            ? {
                items: [
                  { ...revision, rev: 1, comment: "Initial composition" },
                ],
                next_before: null,
              }
            : { items: [revision], next_before: 2 },
      });
    },
  );
  await page.route(
    (url) => url.pathname === configPath,
    (route) => {
      const rev = new URL(route.request().url()).searchParams.get("rev");
      return route.fulfill(
        rev === "1" ? document(kirkstone, 1) : document(scarthgap, 2),
      );
    },
  );
}

test("revision history paginates, shows comments as text, and opens historical YAML read-only", async ({
  page,
}) => {
  await mockHistory(page);
  await page.goto(configPage);
  await page.getByRole("link", { name: "Revision history" }).click();
  await expect(page.getByText(revision.comment)).toBeVisible();
  await expect(page.getByText(revision.user)).toBeVisible();
  await page
    .getByRole("navigation", { name: "Revisions pagination" })
    .getByRole("button", { name: "Next", exact: true })
    .click();
  await page.getByRole("link", { name: "Revision 1", exact: true }).click();
  await expect(page).toHaveURL(/\/yocto\?rev=1$/u);
  await expect(editor(page)).toHaveText(kirkstone, { useInnerText: true });
  await expect(editor(page)).toHaveAttribute("aria-readonly", "true");
  await expect(
    page.getByRole("button", { name: "Edit", exact: true }),
  ).toHaveCount(0);
  await page.getByRole("link", { name: "Current configuration" }).click();
  await expect(editor(page)).toHaveText(scarthgap, { useInnerText: true });
});

test("invisible controls display a labeled marker without changing the YAML", async ({
  page,
}) => {
  await mockComposition(page);
  const content = `${kirkstone}\n# direction control \u202e`;
  await page.route(
    (url) => url.pathname === configPath,
    (route) =>
      route.fulfill(
        document(content, route.request().method() === "PUT" ? 2 : 1),
      ),
  );
  await page.goto(configPage);
  const control = editor(page).getByRole("img", {
    name: /^Control character /u,
  });
  await expect(control).toBeVisible();
  await expect(control).not.toHaveText("\u202e");
  await page.getByRole("button", { name: "Edit", exact: true }).click();
  const saving = waitForSave(page);
  await page.getByRole("button", { name: "Save", exact: true }).click();
  expect((await saving).postDataJSON()).toEqual({ content });
});

for (const visual of visualCases) {
  test.describe(visual.name, () => {
    test.use(visual.options);
    test("Yocto editor and revision history", async ({ page }, info) => {
      await pinTheme(page, visual.theme);
      await mockHistory(page);
      await page.goto(configPage);
      await page.getByRole("button", { name: "Edit", exact: true }).click();
      await expect(editor(page)).toBeEditable();
      await auditVisual(page, info, visual, "yocto-editor");
      await page.getByRole("link", { name: "Revision history" }).click();
      await expect(
        page.getByRole("link", { name: "Revision 2" }),
      ).toBeVisible();
      await auditVisual(page, info, visual, "yocto-history");
    });
  });
}
