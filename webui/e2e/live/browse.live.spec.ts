import { expect, test } from "@playwright/test";
import type { APIRequestContext } from "@playwright/test";
import type { Schema } from "../../src/api/draft";

test.skip(!process.env.OBSR_LIVE_URL, "等待 OBSR-28：需要真实 obsr-api");
test.use({ baseURL: process.env.OBSR_LIVE_URL });

async function projectWithCompletedBuild(request: APIRequestContext) {
  let cursor: string | null = null;
  do {
    const response = await request.get("/ui-api/v1/projects", {
      params: cursor ? { cursor } : {},
    });
    expect(response.ok()).toBe(true);
    const page: Schema["ProjectList"] = await response.json();
    for (const { name } of page.items) {
      const summary = await request.get(
        `/ui-api/v1/projects/${encodeURIComponent(name)}/results?view=summary`,
      );
      expect(summary.ok()).toBe(true);
      const { targets }: Schema["Results"] = await summary.json();
      if (targets.some(({ counts }) => counts?.succeeded || counts?.failed))
        return name;
    }
    cursor = page.next_cursor;
  } while (cursor);
  throw new Error("No public project has a succeeded or failed build");
}

test("an anonymous visitor can follow a completed build to its archived log", async ({
  page,
}) => {
  await page.goto("/project");
  await expect(
    page.getByRole("heading", { name: "Public Projects" }),
  ).toBeVisible();
  const project = await projectWithCompletedBuild(page.request);
  const search = page.getByRole("searchbox", { name: "Search projects" });
  await search.fill(project);
  await search.press("Enter");
  await page.getByRole("link", { name: project, exact: true }).click();
  await page
    .getByRole("link", { name: /^\d+ (succeeded|failed):/ })
    .first()
    .click();
  await expect(
    page.getByRole("heading", { name: "Project Monitor" }),
  ).toBeVisible();
  await page
    .getByRole("link", { name: /^(succeeded|failed): .* build log$/ })
    .first()
    .click();
  await expect(
    page.getByRole("status").filter({ hasText: /Build (succeeded|failed)/ }),
  ).toBeVisible();
  await expect(page.getByRole("log")).toContainText(/\S/);
});
