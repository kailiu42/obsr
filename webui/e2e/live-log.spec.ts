import type { Route } from "@playwright/test";
import type { Schema } from "../src/api/draft";
import { liveLog } from "../src/test/fixtures/logs";
import { checkA11y, expect, test } from "./support/mockApi";

const logPage = "/package/live_build_log/Factory/hello/standard/x86_64";
const logPath =
  "/ui-api/v1/projects/Factory/packages/hello/repositories/standard/x86_64/log";
const succeeded = { code: "succeeded", details: "" } satisfies Schema["Job"];

test("follows streamed batches, pauses on scroll, resumes by event ID and reports completion", async ({
  page,
}) => {
  const requests: Route[] = [];
  await page.route(
    (url) => url.pathname === logPath && url.searchParams.has("tail_bytes"),
    (route) => route.fulfill({ json: liveLog }),
  );
  await page.route(
    (url) => url.pathname === `${logPath}/events`,
    (route) => {
      requests.push(route);
    },
  );
  async function batch(index: number, events: string) {
    await expect.poll(() => requests.length).toBe(index + 1);
    const route = requests[index]!;
    const request = route.request();
    if (!index) {
      expect(new URL(request.url()).searchParams.get("offset")).toBe(
        String(liveLog.end_offset),
      );
    } else {
      expect(await request.headerValue("last-event-id")).toBe(`batch-${index}`);
    }
    await route.fulfill({
      contentType: "text/event-stream",
      body: `retry: 50\nid: batch-${index + 1}\n${events}\n\n`,
    });
  }
  let offset = liveLog.end_offset;
  function chunk(text: string) {
    const data = {
      attempt: liveLog.attempt,
      offset,
      text,
    } satisfies Schema["Chunk"];
    offset += text.length;
    return `event: chunk\ndata: ${JSON.stringify(data)}`;
  }

  await page.goto(logPage);
  const log = page.getByRole("log");
  const distanceToEnd = () =>
    log.evaluate((el) => el.scrollHeight - el.clientHeight - el.scrollTop);
  await expect(log).toContainText("Compiling file 199");
  await expect(log).not.toContainText("Compiling file 0");
  await expect.poll(distanceToEnd).toBeLessThanOrEqual(2);
  await expect(page.getByRole("link", { name: "Raw log" })).toHaveAttribute(
    "href",
    `${logPath}/download?which=last`,
  );
  await expect(
    page.getByRole("link", { name: "Download full log" }),
  ).toHaveAttribute("download", /hello/);
  await checkA11y(page);

  await batch(0, chunk("Test passed\n".repeat(100) + "Linking\n"));
  await expect(log).toContainText("Linking");
  await expect.poll(distanceToEnd).toBeLessThanOrEqual(2);
  await log.press("Home");
  const follow = page.getByRole("button", { name: "Follow", exact: true });
  await expect(follow).toBeVisible();
  await expect.poll(() => log.evaluate((el) => el.scrollTop)).toBe(0);
  const before = await distanceToEnd();
  await batch(1, chunk("Installing\n".repeat(50) + "<b>Installed</b>\n"));
  await expect.poll(distanceToEnd).toBeGreaterThan(before);
  await expect(log).toContainText("Compiling file 0");
  await follow.click();
  await expect(log).toContainText("<b>Installed</b>");
  await expect.poll(distanceToEnd).toBeLessThanOrEqual(2);
  await batch(
    2,
    `event: status\ndata: ${JSON.stringify(succeeded)}\n\nevent: end\ndata: {}`,
  );
  await expect(
    page.getByRole("status").filter({ hasText: "Build succeeded" }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Pause" })).toHaveCount(0);
});

test("after three 503s, polls from the tail and resets on a new attempt", async ({
  page,
}) => {
  let failures = 0;
  const offsets: string[] = [];
  await page.route(
    (url) => url.pathname === `${logPath}/events`,
    async (route) => {
      failures++;
      await route.fulfill({ status: 503 });
    },
  );
  await page.route(
    (url) => url.pathname === logPath,
    async (route) => {
      const offset = new URL(route.request().url()).searchParams.get("offset");
      if (offset === null) return route.fulfill({ json: liveLog });
      offsets.push(offset);
      const first = offsets.length === 1;
      const text = first ? "Restarted\n" : "Complete\n";
      const start = first ? 0 : "Restarted\n".length;
      await route.fulfill({
        json: {
          attempt: "attempt-2",
          state: first ? "live" : "archived",
          job: first ? liveLog.job : succeeded,
          text,
          start_offset: start,
          end_offset: start + text.length,
          truncated_before: false,
        } satisfies Schema["Log"],
      });
    },
  );
  await page.goto(logPage);
  await expect(page.getByText("Polling every 2 seconds")).toBeVisible({
    timeout: 12_000,
  });
  const log = page.getByRole("log");
  await expect(log).toContainText("Complete", { timeout: 8_000 });
  await expect(log).toContainText("Restarted");
  await expect(log).not.toContainText("Compiling");
  await expect(page.getByText("Build succeeded")).toBeVisible();
  expect(failures).toBe(3);
  expect(offsets).toEqual([
    String(liveLog.end_offset),
    String("Restarted\n".length),
  ]);
});
