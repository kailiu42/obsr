import { expect, test } from "@playwright/test";
import type { APIRequestContext } from "@playwright/test";
import type { Schema } from "../../src/api/client";

test.use({ baseURL: process.env.OBSR_LIVE_URL });

async function projectWithCompletedBuild(request: APIRequestContext) {
  let cursor: string | null = null;
  do {
    const response = await request.get("/ui-api/v1/projects", {
      params: cursor ? { cursor } : {},
    });
    expect(response.ok()).toBe(true);
    const page: Schema["ProjectPage"] = await response.json();
    for (const { name } of page.items) {
      const summary = await request.get(
        `/ui-api/v1/projects/${encodeURIComponent(name)}/results?view=summary`,
      );
      expect(summary.ok()).toBe(true);
      const { targets }: Schema["ResultSummary"] = await summary.json();
      if (
        targets.some(
          ({ counts }) => counts.succeeded || counts.failed || counts.finished,
        )
      )
        return name;
    }
    cursor = page.next_cursor;
  } while (cursor);
  throw new Error("No public project has a completed build");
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
  const subscription = page.waitForResponse((response) => {
    const url = new URL(response.url());
    return (
      url.pathname.endsWith("/results/events") &&
      !!url.searchParams.get("since")
    );
  });
  await page
    .getByRole("link", { name: /^\d+ (succeeded|failed|finished):/ })
    .first()
    .click();
  await expect(
    page.getByRole("heading", { name: "Project Monitor" }),
  ).toBeVisible();
  const stream = await subscription;
  expect(stream.status()).toBe(200);
  expect(await stream.headerValue("content-type")).toMatch(
    /^text\/event-stream\b/,
  );
  const tail = page.waitForResponse((response) =>
    new URL(response.url()).pathname.endsWith("/log"),
  );
  await page
    .getByRole("link", { name: /^(succeeded|failed|finished): .* build log$/ })
    .first()
    .click();
  const snapshot: Schema["BuildLog"] = await (await tail).json();
  expect(snapshot.state).toBe("archived");
  await expect(
    page
      .getByRole("status")
      .filter({ hasText: /Build (succeeded|failed|finished)/ }),
  ).toBeVisible();
  await expect(page.getByRole("log")).toContainText(/\S/);
});
