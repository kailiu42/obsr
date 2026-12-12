import type { Route } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { liveLog } from "../src/test/fixtures/logs";
import { checkA11y, expect, test } from "./support/mockApi";

const logPage = "/package/live_build_log/Factory/hello/standard/x86_64";
const logPath =
  "/ui-api/v1/projects/Factory/packages/hello/repositories/standard/x86_64/log";
const noStatus = {
  code: null,
  details: null,
  worker: null,
  started_at: null,
} satisfies Schema["LogStatus"];
const succeeded = {
  ...noStatus,
  code: "succeeded",
} satisfies Schema["LogStatus"];

function sse(name: string, data: unknown, id?: string) {
  return `${id ? `id: ${id}\n` : ""}event: ${name}\ndata: ${JSON.stringify(data)}\n\n`;
}

function bytes(text: string) {
  return new TextEncoder().encode(text).length;
}

test("follows streamed batches, pauses on scroll, resumes by event ID and reports completion", async ({
  page,
}) => {
  const requests: Route[] = [];
  const archiveOffsets: number[] = [];
  // An archive page can stop a few bytes short of 64 KiB at a UTF-8 boundary.
  const archivePage = "Archive page\n".padEnd(64 * 1024 - 2, ".");
  const archiveTail = "雪\nArchive complete\n";
  let offset = liveLog.end_offset;
  let lastId: string | null = null;
  const cursor = () => `42:${liveLog.attempt}:${offset}`;
  await page.route(
    (url) => url.pathname === logPath,
    (route) => {
      const query = new URL(route.request().url()).searchParams;
      if (query.has("tail_bytes")) return route.fulfill({ json: liveLog });
      const start = Number(query.get("offset"));
      const nextPage = offset + bytes(archivePage);
      const end = nextPage + bytes(archiveTail);
      archiveOffsets.push(start);
      const text =
        start === offset ? archivePage : start === nextPage ? archiveTail : "";
      expect([offset, nextPage, end]).toContain(start);
      return route.fulfill({
        json: {
          attempt: null,
          state: "archived",
          job: succeeded,
          text,
          start_offset: start,
          end_offset: start + bytes(text),
          truncated_before: start !== 0,
        } satisfies Schema["BuildLog"],
      });
    },
  );
  await page.route(
    (url) => url.pathname === `${logPath}/events`,
    (route) => {
      requests.push(route);
    },
  );
  async function batch(index: number, events: string, id: string) {
    await expect.poll(() => requests.length).toBe(index + 1);
    const route = requests[index]!;
    const request = route.request();
    if (!index) {
      expect(new URL(request.url()).searchParams.get("offset")).toBe(
        String(liveLog.end_offset),
      );
    }
    expect(await request.headerValue("last-event-id")).toBe(lastId);
    lastId = id;
    await route.fulfill({
      contentType: "text/event-stream",
      body: `retry: 50\n${events}`,
    });
  }
  function chunk(text: string) {
    const data = {
      attempt: liveLog.attempt,
      offset,
      text,
    } satisfies Schema["LogChunk"];
    offset += bytes(text);
    return sse("chunk", data, cursor());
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

  await batch(0, chunk("Test passed\n".repeat(100) + "Linking\n"), cursor());
  await expect(log).toContainText("Linking");
  await expect.poll(distanceToEnd).toBeLessThanOrEqual(2);
  await log.press("Home");
  const follow = page.getByRole("button", { name: "Follow", exact: true });
  await expect(follow).toBeVisible();
  await expect.poll(() => log.evaluate((el) => el.scrollTop)).toBe(0);
  const before = await distanceToEnd();
  await batch(
    1,
    chunk("Installing\n".repeat(50) + "<b>Installed</b>\n"),
    cursor(),
  );
  await expect.poll(distanceToEnd).toBeGreaterThan(before);
  await expect(log).toContainText("Compiling file 0");
  await follow.click();
  await expect(log).toContainText("<b>Installed</b>");
  await expect.poll(distanceToEnd).toBeLessThanOrEqual(2);
  await batch(
    2,
    sse("status", succeeded, cursor()) +
      sse(
        "end",
        { attempt: liveLog.attempt, offset } satisfies Schema["LogEnd"],
        cursor(),
      ),
    cursor(),
  );
  await expect(log).toContainText("Archive complete");
  await expect(log).toContainText("<b>Installed</b>");
  await expect(
    page.getByRole("status").filter({ hasText: "Build succeeded" }),
  ).toBeVisible();
  await expect(page.getByRole("button", { name: "Pause" })).toHaveCount(0);
  expect(archiveOffsets).toEqual([
    offset,
    offset + bytes(archivePage),
    offset + bytes(archivePage) + bytes(archiveTail),
  ]);
});

test("after three 503s, polls from the source byte cursor and reads the new attempt from zero", async ({
  page,
}) => {
  let failures = 0;
  const offsets: number[] = [];
  const afterLossyChunk = liveLog.end_offset + 1;
  const newText =
    "Restarted\n".padEnd(afterLossyChunk, ".") + "Still building\n";
  const complete = "Complete\n";
  const id = `42:${liveLog.attempt}:${afterLossyChunk}`;
  await page.route(
    (url) => url.pathname === `${logPath}/events`,
    async (route) => {
      const resume = await route.request().headerValue("last-event-id");
      if (resume === null) {
        return route.fulfill({
          contentType: "text/event-stream",
          body:
            "retry: 50\n" +
            sse(
              "chunk",
              {
                attempt: liveLog.attempt,
                offset: liveLog.end_offset,
                text: "�",
              } satisfies Schema["LogChunk"],
              id,
            ),
        });
      }
      expect(resume).toBe(id);
      failures++;
      return route.fulfill({ status: 503 });
    },
  );
  await page.route(
    (url) => url.pathname === logPath,
    async (route) => {
      const query = new URL(route.request().url()).searchParams;
      if (query.has("tail_bytes")) return route.fulfill({ json: liveLog });
      const start = Number(query.get("offset"));
      offsets.push(start);
      const active = start < newText.length;
      const text = active
        ? newText.slice(start)
        : start === newText.length
          ? complete
          : "";
      await route.fulfill({
        json: {
          attempt: active ? 2 : null,
          state: active ? "live" : "archived",
          job: active ? liveLog.job : succeeded,
          text,
          start_offset: start,
          end_offset: start + text.length,
          truncated_before: start !== 0,
        } satisfies Schema["BuildLog"],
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
  await expect(page.getByRole("button", { name: "Pause" })).toHaveCount(0);
  expect(failures).toBe(3);
  expect(offsets).toEqual([
    afterLossyChunk,
    0,
    newText.length,
    newText.length + complete.length,
  ]);
});

test("discards output on an SSE restart even when the new job reuses the attempt number", async ({
  page,
}) => {
  const requests: Route[] = [];
  const resumedText = "Old job output\n";
  const resumedId = `42:${liveLog.attempt}:${liveLog.end_offset + resumedText.length}`;
  const restartedId = `43:${liveLog.attempt}:0`;
  const newText = "New job output\n";
  const newId = `43:${liveLog.attempt}:${newText.length}`;
  await page.route(
    (url) => url.pathname === logPath,
    (route) => route.fulfill({ json: liveLog }),
  );
  await page.route(
    (url) => url.pathname === `${logPath}/events`,
    (route) => {
      requests.push(route);
    },
  );
  await page.goto(logPage);
  const log = page.getByRole("log");
  await expect.poll(() => requests.length).toBe(1);
  await requests[0]!.fulfill({
    contentType: "text/event-stream",
    body:
      "retry: 50\n" +
      sse(
        "chunk",
        {
          attempt: liveLog.attempt,
          offset: liveLog.end_offset,
          text: resumedText,
        } satisfies Schema["LogChunk"],
        resumedId,
      ),
  });
  await expect(log).toContainText("Old job output");
  await expect.poll(() => requests.length).toBe(2);
  expect(await requests[1]!.request().headerValue("last-event-id")).toBe(
    resumedId,
  );
  await requests[1]!.fulfill({
    contentType: "text/event-stream",
    body:
      sse(
        "restart",
        { attempt: liveLog.attempt } satisfies Schema["LogRestart"],
        restartedId,
      ) +
      sse(
        "chunk",
        {
          attempt: liveLog.attempt,
          offset: 0,
          text: newText,
        } satisfies Schema["LogChunk"],
        newId,
      ),
  });
  await expect(log).toContainText("New job output");
  await expect(log).not.toContainText("Old job output");
  await expect(
    page.getByText("Earlier output is hidden", { exact: false }),
  ).toHaveCount(0);
  await expect.poll(() => requests.length).toBe(3);
  expect(await requests[2]!.request().headerValue("last-event-id")).toBe(newId);
});

test("shows a missing log without a worker, result code, or archive links", async ({
  page,
}) => {
  await page.route(
    (url) => url.pathname === logPath,
    (route) =>
      route.fulfill({
        json: {
          attempt: null,
          state: "none",
          job: noStatus,
          text: "",
          start_offset: 0,
          end_offset: 0,
          truncated_before: false,
        } satisfies Schema["BuildLog"],
      }),
  );
  await page.goto(logPage);
  await expect(
    page.getByText("No build log is available for this target."),
  ).toBeVisible();
  await expect(
    page.getByRole("status").filter({ hasText: "Build status unavailable" }),
  ).toBeVisible();
  await expect(page.getByText("Worker:", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("link", { name: "Raw log" })).toHaveCount(0);
});

test("catches up from an end without an active attempt and retries a temporary archive error", async ({
  page,
}) => {
  const tail = "Archived while connecting\n";
  const end = liveLog.end_offset + tail.length;
  let archiveReads = 0;
  await page.route(
    (url) => url.pathname === logPath,
    (route) => {
      const query = new URL(route.request().url()).searchParams;
      if (query.has("tail_bytes")) return route.fulfill({ json: liveLog });
      const offset = Number(query.get("offset"));
      if (archiveReads++ === 0) {
        expect(offset).toBe(liveLog.end_offset);
        return route.fulfill({
          status: 503,
          contentType: "application/problem+json",
          body: JSON.stringify({
            type: "about:blank",
            status: 503,
            title: "Service unavailable",
            code: "unavailable",
          }),
        });
      }
      const text = offset === liveLog.end_offset ? tail : "";
      expect(offset).toBe(archiveReads === 2 ? liveLog.end_offset : end);
      return route.fulfill({
        json: {
          attempt: null,
          state: "archived",
          job: succeeded,
          text,
          start_offset: offset,
          end_offset: end,
          truncated_before: true,
        } satisfies Schema["BuildLog"],
      });
    },
  );
  await page.route(
    (url) => url.pathname === `${logPath}/events`,
    (route) =>
      route.fulfill({
        contentType: "text/event-stream",
        body: sse("end", {
          attempt: null,
          offset: liveLog.end_offset,
        } satisfies Schema["LogEnd"]),
      }),
  );
  await page.goto(logPage);
  const log = page.getByRole("log");
  await expect(log).toContainText("Archived while connecting");
  await expect(log).toContainText("Compiling file 199");
  await expect(page.getByRole("button", { name: "Pause" })).toHaveCount(0);
});
