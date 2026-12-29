import type { Schema } from "../src/api/client";
import { liveLog } from "../src/test/fixtures/logs";
import { checkA11y, expect, test } from "./support/mockApi";

const target = { project: "Factory", repository: "standard", arch: "x86_64" };
const item = {
  target,
  package: "hello",
  base_package: "hello",
  flavor: null,
  job_id: 41,
  attempt: 0,
  versrel: "1.2-3",
  bcnt: 4,
  rev: "7",
  srcmd5: "d41d8cd98f00b204e9800998ecf8427e",
  started_at: "2026-12-28T09:00:00Z",
  finished_at: "2026-12-28T09:02:00Z",
  duration_seconds: 120,
  code: "failed",
  worker: "worker-17",
  reason: "Dependency changed",
  failure_reason: "Compiler exited with code 1",
  log: { ...target, package: "hello", job_id: 41, attempt: 0 },
} satisfies Schema["BuildHistoryItem"];

test("carries monitor scope, restores a cursor page, and scrolls history locally", async ({
  page,
}) => {
  await page.setViewportSize({ width: 390, height: 844 });
  await page.route(/\/Factory\/job-history(?:\?|$)/, (route) => {
    const params = new URL(route.request().url()).searchParams;
    expect(Object.fromEntries(params)).toMatchObject({
      repository: target.repository,
      arch: target.arch,
      package: item.package,
    });
    const next = params.get("cursor");
    return route.fulfill({
      json: next
        ? {
            items: [{ ...item, job_id: 40, worker: "worker-13", log: null }],
            next_cursor: null,
          }
        : { items: [item], next_cursor: "older-page" },
    });
  });
  await page.goto(
    "/project/monitor/Factory?repository=standard&arch=x86_64&package=hello",
  );
  await page.getByRole("link", { name: "View job history" }).click();
  const table = page.getByRole("table");
  await expect(table.getByText("worker-17")).toBeVisible();
  await expect(table.getByText("Compiler exited with code 1")).toBeVisible();
  const scroller = page.locator('[role="region"][tabindex="0"]').filter({
    has: table,
  });
  await scroller.focus();
  await expect(scroller).toBeFocused();
  await expect
    .poll(() =>
      scroller.evaluate((node) => node.scrollWidth > node.clientWidth),
    )
    .toBe(true);
  await expect
    .poll(() =>
      page.evaluate(
        () =>
          document.documentElement.scrollWidth <=
          document.documentElement.clientWidth,
      ),
    )
    .toBe(true);
  await checkA11y(page);

  const pagination = page.getByRole("navigation", {
    name: "History pagination",
  });
  await pagination.getByRole("button", { name: "Next" }).click();
  await expect(page).toHaveURL(/cursor=older-page/);
  await expect(table.getByText("worker-13")).toBeVisible();
  await page.goBack();
  await expect(page).not.toHaveURL(/cursor=/);
  await expect(table.getByText("worker-17")).toBeVisible();
  await page.goForward();
  await expect(table.getByText("worker-13")).toBeVisible();
  await pagination.getByRole("button", { name: "Previous" }).click();
  await expect(table.getByText("worker-17")).toBeVisible();
  await pagination.getByRole("button", { name: "Next" }).click();
  await expect(page).toHaveURL(/cursor=older-page/);
  await pagination.getByLabel("Per page").selectOption("25");
  await expect(page).not.toHaveURL(/cursor=|pageSize=/);
  await expect(table.getByText("worker-17")).toBeVisible();
});

test("opens the exact source revision and archive, never the current log implicitly", async ({
  page,
}) => {
  await page.route(
    /\/Factory\/packages\/hello\/build-history(?:\?|$)/,
    (route) =>
      route.fulfill({
        json: { items: [{ ...item, code: "succeeded" }], next_cursor: null },
      }),
  );
  const archivedText = "Output from the first attempt only\n";
  const current = /\/hello\/repositories\/standard\/x86_64\/log(?:[/?]|$)/;
  const exact = /\/jobs\/41\/attempts\/0\/log(?:\?|$)/;
  const currentRequests: string[] = [];
  page.on("request", (request) => {
    if (current.test(request.url())) currentRequests.push(request.url());
  });
  let expired = false;
  await page.route(exact, (route) =>
    expired
      ? route.fulfill({ status: 404 })
      : route.fulfill({
          json: {
            ...liveLog,
            attempt: 0,
            state: "archived",
            text: archivedText,
            start_offset: 0,
            end_offset: archivedText.length,
            truncated_before: false,
            job: {
              code: null,
              details: null,
              worker: null,
              started_at: null,
            },
          },
        }),
  );
  await page.goto("/package/build_history/Factory/hello");
  const table = page.getByRole("table");
  await Promise.all([
    page.waitForRequest((request) => {
      const url = new URL(request.url());
      return (
        url.pathname.endsWith("/packages/hello/files") &&
        url.searchParams.get("rev") === "7"
      );
    }),
    table.getByRole("link", { name: "hello (revision 7)" }).click(),
  ]);
  await expect(page).toHaveURL(
    (url) =>
      url.pathname === "/package/show/Factory/hello" &&
      url.searchParams.get("rev") === '"7"',
  );
  await page.goBack();
  const archive = table.getByRole("link", { name: "View archived log" });
  await archive.click();
  await expect(
    page.getByText(archivedText.trim(), { exact: true }),
  ).toBeVisible();
  expect(currentRequests).toEqual([]);

  expired = true;
  await page.goBack();
  await archive.click();
  await expect(page.getByText(/may have expired/i)).toBeVisible();
  await expect(
    page.getByText(archivedText.trim(), { exact: true }),
  ).toHaveCount(0);
  expect(currentRequests).toEqual([]);
});

test("a late history response cannot replace a newer filter", async ({
  page,
}) => {
  let releaseSlow!: () => void;
  const slow = new Promise<void>((resolve) => {
    releaseSlow = resolve;
  });
  await page.route(/\/Factory\/job-history(?:\?|$)/, async (route) => {
    const worker = new URL(route.request().url()).searchParams.get("worker");
    if (worker === "older") await slow;
    await route.fulfill({
      json: { items: [{ ...item, worker }], next_cursor: null },
    });
  });
  await page.goto("/project/job_history/Factory?worker=initial");
  const table = page.getByRole("table");
  await expect(table.getByText("initial", { exact: true })).toBeVisible();
  const worker = page.getByLabel("Worker ID");
  const apply = page.getByRole("button", { name: "Apply filters" });
  const started = page.waitForRequest((request) => {
    const { pathname, searchParams } = new URL(request.url());
    return (
      pathname.endsWith("/job-history") &&
      searchParams.get("worker") === "older" &&
      searchParams.get("limit") === "50"
    );
  });
  await worker.fill("older");
  await apply.click();
  await started;
  try {
    await worker.fill("newer");
    await apply.click();
    await expect(table.getByText("newer", { exact: true })).toBeVisible();
  } finally {
    releaseSlow();
  }
  await expect(table.getByText("older", { exact: true })).toHaveCount(0);
});
