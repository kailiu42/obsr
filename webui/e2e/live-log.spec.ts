import { readFile } from "node:fs/promises";
import { createServer, request } from "node:http";
import type { Page, Route } from "@playwright/test";
import type { Schema } from "../src/api/client";
import { anonymous, authenticated } from "../src/test/fixtures";
import { liveLog } from "../src/test/fixtures/logs";
import { checkA11y, expect, test } from "./support/mockApi";
import { computedColors } from "./support/visual";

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
const failed = { ...noStatus, code: "failed" } satisfies Schema["LogStatus"];

function sse(name: string, data: unknown, id?: string) {
  return `${id ? `id: ${id}\n` : ""}event: ${name}\ndata: ${JSON.stringify(data)}\n\n`;
}

function bytes(text: string) {
  return new TextEncoder().encode(text).length;
}

const target = { repository: "standard", arch: "x86_64" };
const flavor = "hello:debug";
const flavorPage = logPage.replace(
  "/hello/",
  `/${encodeURIComponent(flavor)}/`,
);
const flavorLogPath = logPath.replace("/hello/", `/${flavor}/`);
const flavorLog = (url: URL) =>
  decodeURIComponent(url.pathname) === flavorLogPath;

test("restarts the exact flavor and replaces stale log lines with the new attempt", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  writes.seedBuild("Factory", flavor, target, "building");
  const oldText = "Previous worker output\n";
  const newText = "Replacement worker output\n";
  let readReplacement = false;
  const endpoint = `/ui-api/v1/projects/Factory/packages/${flavor}/restartbuild`;
  await page.route(
    (url) => decodeURIComponent(url.pathname) === endpoint,
    async (route) => {
      readReplacement = true;
      await route.fallback();
    },
  );
  await page.route(flavorLog, (route) => {
    const text = readReplacement ? newText : oldText;
    return route.fulfill({
      json: {
        ...liveLog,
        attempt: readReplacement ? 2 : 1,
        text,
        start_offset: 0,
        end_offset: bytes(text),
        truncated_before: false,
      } satisfies Schema["BuildLog"],
    });
  });
  await page.route(
    (url) => decodeURIComponent(url.pathname) === `${flavorLogPath}/events`,
    (route) =>
      route.fulfill({
        contentType: "text/event-stream",
        body: ": connected\n\n",
      }),
  );
  await page.goto(flavorPage);
  await expect(page.getByText(oldText.trim(), { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Restart build" }).click();
  const dialog = page.getByRole("dialog", { name: "Restart build" });
  await expect(dialog).toContainText(
    "hello:debug in Factory for standard / x86_64",
  );
  await dialog.getByRole("button", { name: "Restart build" }).click();
  await expect(
    page.getByText("Request accepted. The operation may still be in progress."),
  ).toBeVisible();
  await expect(page.getByText(newText.trim(), { exact: true })).toBeVisible();
  await expect(page.getByText(oldText.trim(), { exact: true })).toHaveCount(0);
  expect(writes.buildRequests).toEqual([
    {
      project: "Factory",
      packageName: flavor,
      action: "restartbuild",
      body: target,
      csrf: authenticated.csrf_token,
    },
  ]);
});

test("a live status change blocks an already open abort confirmation", async ({
  page,
  writes,
}) => {
  writes.seedFactory();
  writes.seedBuild("Factory", "hello", target, "building");
  await page.route(
    (url) => url.pathname === logPath,
    (route) => route.fulfill({ json: liveLog }),
  );
  let stream: Route | undefined;
  await page.route(
    (url) => url.pathname === `${logPath}/events`,
    (route) => {
      stream = route;
    },
  );
  await page.goto(logPage);
  await page.getByRole("button", { name: "Abort build" }).click();
  const dialog = page.getByRole("dialog", { name: "Abort build" });
  await expect.poll(() => stream !== undefined).toBe(true);
  await stream!.fulfill({
    contentType: "text/event-stream",
    body: sse("status", succeeded),
  });
  await expect(dialog.getByRole("alert")).toContainText(
    "no longer reported as running",
  );
  await expect(
    dialog.getByRole("button", { name: "Abort build" }),
  ).toBeDisabled();
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(page.getByRole("button", { name: "Abort build" })).toHaveCount(
    0,
  );
  await expect(page.getByRole("button", { name: "Restart build" })).toHaveCount(
    0,
  );
  await expect(page.getByRole("button", { name: "Wipe binaries" })).toHaveCount(
    0,
  );
  expect(writes.buildRequests).toEqual([]);
});

for (const visitor of ["anonymous", "read-only"] as const) {
  test(`${visitor} visitors can read a running log without build controls`, async ({
    page,
    writes,
  }) => {
    // In the anonymous case the package response would otherwise permit writes.
    writes.seedFactory();
    if (visitor === "anonymous") {
      await page.route("/ui-api/v1/session", (route) =>
        route.fulfill({ json: anonymous }),
      );
    } else {
      writes.revokeBuildPermission("Factory", "hello");
    }
    await page.route(
      (url) => url.pathname === logPath,
      (route) => route.fulfill({ json: liveLog }),
    );
    await page.goto(logPage);
    await expect(
      page.getByRole("heading", { name: "Build Log" }),
    ).toBeVisible();
    await expect(page.getByText("builder-1")).toBeVisible();
    for (const name of ["Abort build", "Restart build", "Wipe binaries"]) {
      await expect(page.getByRole("button", { name, exact: true })).toHaveCount(
        0,
      );
    }
    expect(writes.buildRequests).toEqual([]);
  });
}

for (const status of [403, 503] as const) {
  test(`a ${status} on live abort reports the failure without claiming success`, async ({
    page,
    writes,
  }) => {
    writes.seedFactory();
    writes.seedBuild("Factory", flavor, target, "building");
    writes.failBuildControl(status);
    await page.route(flavorLog, (route) => route.fulfill({ json: liveLog }));
    await page.route(
      (url) => decodeURIComponent(url.pathname) === `${flavorLogPath}/events`,
      (route) =>
        route.fulfill({
          contentType: "text/event-stream",
          body: ": connected\n\n",
        }),
    );
    const endpoint = `/ui-api/v1/projects/Factory/packages/${flavor}/abortbuild`;
    await page.route(
      (url) => decodeURIComponent(url.pathname) === endpoint,
      (route) => {
        if (status === 403) writes.revokeBuildPermission("Factory", "hello");
        return route.fallback();
      },
    );
    await page.goto(flavorPage);
    const abort = page.getByRole("button", { name: "Abort build" });
    await abort.click();
    const dialog = page.getByRole("dialog", { name: "Abort build" });
    const confirm = dialog.getByRole("button", { name: "Abort build" });
    await confirm.click();
    await expect(dialog.getByRole("alert")).toContainText(
      status === 403
        ? "You do not have permission to perform this action."
        : "The service is temporarily unavailable.",
    );
    if (status === 403) await expect(confirm).toBeDisabled();
    else await expect(confirm).toBeEnabled();
    await dialog.getByRole("button", { name: "Cancel" }).click();
    await expect(dialog).toBeHidden();
    if (status === 403) await expect(abort).toHaveCount(0);
    else await expect(abort).toBeVisible();
    await expect(
      page.getByText("Request accepted.", { exact: false }),
    ).toHaveCount(0);
    expect(writes.buildRequests).toEqual([
      {
        project: "Factory",
        packageName: flavor,
        action: "abortbuild",
        body: target,
        csrf: authenticated.csrf_token,
      },
    ]);
  });
}

const logDownloadTest = test.extend<{
  logDownloads: {
    url: string;
    current?: string;
    last?: string;
  };
}>({
  logDownloads: async ({ baseURL }, use) => {
    const logs: { current?: string; last?: string } = {};
    // Native Chromium downloads may bypass Playwright route interception.
    // Serve the endpoint over HTTP and forward the app to the preview server.
    const server = createServer((incoming, response) => {
      const url = new URL(incoming.url!, baseURL);
      if (url.pathname === `${logPath}/download`) {
        const which = url.searchParams.get("which");
        const body =
          which === "current" || which === "last" ? logs[which] : undefined;
        response.writeHead(body === undefined ? 404 : 200, {
          "Content-Type": "text/plain; charset=utf-8",
        });
        response.end(body);
        return;
      }
      const upstream = request(new URL(url.pathname + url.search, baseURL), {
        method: incoming.method,
      });
      upstream.on("response", (result) => {
        response.writeHead(result.statusCode!, result.headers);
        result.pipe(response);
      });
      upstream.on("error", () => response.destroy());
      incoming.pipe(upstream);
    });
    try {
      await new Promise<void>((resolve, reject) => {
        server.once("error", reject);
        server.listen(0, "127.0.0.1", resolve);
      });
      const address = server.address();
      if (!address || typeof address === "string")
        throw new Error("Expected a TCP address for log downloads");
      await use(
        Object.assign(logs, { url: `http://127.0.0.1:${address.port}` }),
      );
    } finally {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      });
    }
  },
});

async function expectLogDownloads(page: Page, text: string) {
  const [popup] = await Promise.all([
    page.waitForEvent("popup"),
    page.getByRole("link", { name: "Raw log" }).click(),
  ]);
  await expect(popup.locator("body")).toHaveJSProperty("textContent", text);
  await popup.close();
  const [download] = await Promise.all([
    page.waitForEvent("download"),
    page.getByRole("link", { name: "Download full log" }).click(),
  ]);
  expect(download.suggestedFilename()).toBe("hello-standard-x86_64.log");
  const file = await readFile(await download.path());
  expect(file.equals(Buffer.from(text)), "downloaded log bytes").toBe(true);
}

logDownloadTest(
  "follows streamed batches, pauses on scroll, resumes by event ID and reports completion",
  async ({ page, logDownloads }) => {
    const requests: Route[] = [];
    const archiveOffsets: number[] = [];
    // An archive page can stop a few bytes short of 64 KiB at a UTF-8 boundary.
    const archivePage = "Archive page\n".padEnd(64 * 1024 - 2, ".");
    const archiveTail = "雪\nArchive complete\n";
    const head = "First build line\n".padEnd(256 * 1024, ".") + "\n";
    const snapshot = {
      ...liveLog,
      start_offset: bytes(head),
      end_offset: bytes(head) + bytes(liveLog.text),
    };
    const current = head + snapshot.text;
    const last =
      current +
      "Test passed\n".repeat(100) +
      "Linking\n" +
      "Installing\n".repeat(50) +
      "<b>Installed</b>\n" +
      archivePage +
      archiveTail;
    logDownloads.current = current;
    let offset = snapshot.end_offset;
    let lastId: string | null = null;
    const cursor = () => `42:${liveLog.attempt}:${offset}`;
    await page.route(
      (url) => url.pathname === logPath,
      (route) => {
        const query = new URL(route.request().url()).searchParams;
        if (query.has("tail_bytes")) return route.fulfill({ json: snapshot });
        const start = Number(query.get("offset"));
        const nextPage = offset + bytes(archivePage);
        const end = nextPage + bytes(archiveTail);
        archiveOffsets.push(start);
        const text =
          start === offset
            ? archivePage
            : start === nextPage
              ? archiveTail
              : "";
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
          String(snapshot.end_offset),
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

    await page.goto(logDownloads.url + logPage);
    const log = page.getByRole("log", { name: "Build output" });
    await expect(log).toHaveAttribute("aria-live", "off");
    const distanceToEnd = () =>
      log.evaluate((el) => el.scrollHeight - el.clientHeight - el.scrollTop);
    await expect(log).toContainText("Compiling file 199");
    await expect(log).not.toContainText("Compiling file 0");
    await expect.poll(distanceToEnd).toBeLessThanOrEqual(2);
    const pause = page.getByRole("button", { name: "Pause", exact: true });
    const { border } = await computedColors(page, {
      border: "--button-outline",
    });
    await expect(pause).toHaveCSS("border-top-color", border);
    await expect(pause).toHaveCSS("border-top-width", "1px");
    await expect(pause).toHaveCSS("border-top-style", "solid");
    await expect(pause).toHaveCSS("height", "36px");
    await expectLogDownloads(page, current);
    await checkA11y(page);

    await batch(0, chunk("Test passed\n".repeat(100) + "Linking\n"), cursor());
    await expect(log).toContainText("Linking");
    await expect.poll(distanceToEnd).toBeLessThanOrEqual(2);
    await log.press("Home");
    const follow = page.getByRole("button", { name: "Follow", exact: true });
    await expect(follow).toBeVisible();
    await expect(follow).toHaveCSS("border-top-color", border);
    await expect(follow).toHaveCSS("height", "36px");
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
    logDownloads.last = last;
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
    await expectLogDownloads(page, last);
  },
);

logDownloadTest(
  "after three 503s, polls from the source byte cursor and reads the new attempt from zero",
  async ({ page, logDownloads }) => {
    let failures = 0;
    const offsets: number[] = [];
    const afterLossyChunk = liveLog.end_offset + 1;
    const newText =
      "Restarted\n".padEnd(afterLossyChunk, ".") + "Still building\n";
    const complete = "Complete\n";
    let allowArchive!: () => void;
    const archiveReady = new Promise<void>((resolve) => {
      allowArchive = resolve;
    });
    logDownloads.current = newText;
    logDownloads.last = "Previous build\n";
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
        if (!active) await archiveReady;
        const text = active
          ? newText.slice(start)
          : start === newText.length
            ? complete
            : "";
        await route.fulfill({
          json: {
            attempt: active ? 2 : null,
            state: active ? "live" : "archived",
            job: active ? liveLog.job : failed,
            text,
            start_offset: start,
            end_offset: start + text.length,
            truncated_before: start !== 0,
          } satisfies Schema["BuildLog"],
        });
      },
    );
    await page.goto(logDownloads.url + logPage);
    await expect(page.getByText("Polling every 2 seconds")).toBeVisible({
      timeout: 12_000,
    });
    const log = page.getByRole("log");
    await expect(log).toContainText("Still building");
    try {
      await expectLogDownloads(page, newText);
    } finally {
      logDownloads.last = newText + complete;
      allowArchive();
    }
    await expect(log).toContainText("Complete", { timeout: 8_000 });
    await expect(log).toContainText("Restarted");
    await expect(log).not.toContainText("Compiling");
    await expect(page.getByText("Build failed")).toBeVisible();
    await expect(page.getByRole("button", { name: "Pause" })).toHaveCount(0);
    expect(failures).toBe(3);
    expect(offsets).toEqual([
      afterLossyChunk,
      0,
      newText.length,
      newText.length + complete.length,
    ]);
    await expectLogDownloads(page, newText + complete);
  },
);

test("highlights virtual rows and jumps among retained errors without following new output", async ({
  page,
}) => {
  const previous = "[    2s] fatal error: earlier retained diagnostic\n";
  const latest = "[   90s] \x1b[31merror: <em>later diagnostic</em>\x1b[0m\n";
  const oversized = "[   91s] + Long command " + "é".repeat(2_049) + "\n";
  const text =
    "error: outside retained scrollback\n" +
    "Early output\n".repeat(63) +
    previous +
    "Compiling source\n".repeat(99_931) +
    "Processing files: hello\n" +
    "Warning: unused flag\n" +
    latest +
    oversized;
  const initialEnd = bytes(text);
  let offset = initialEnd;
  const requests: Route[] = [];
  await page.route(
    (url) => url.pathname === logPath,
    (route) => {
      const query = new URL(route.request().url()).searchParams;
      return route.fulfill({
        json: query.has("tail_bytes")
          ? {
              ...liveLog,
              start_offset: 0,
              end_offset: initialEnd,
              text,
              truncated_before: false,
            }
          : {
              ...liveLog,
              attempt: null,
              state: "archived",
              job: succeeded,
              start_offset: offset,
              end_offset: offset,
              text: "",
              truncated_before: true,
            },
      });
    },
  );
  await page.route(
    (url) => url.pathname === `${logPath}/events`,
    (route) => {
      requests.push(route);
    },
  );
  const id = () => `42:${liveLog.attempt}:${offset}`;
  async function send(event: string) {
    await expect.poll(() => requests.length).toBe(1);
    await requests.shift()!.fulfill({
      contentType: "text/event-stream",
      body: `retry: 50\n${event}`,
    });
  }
  function chunk(text: string) {
    const data = { attempt: liveLog.attempt, offset, text };
    offset += bytes(text);
    return sse("chunk", data, id());
  }

  await page.goto(logPage);
  const log = page.getByRole("log");
  const rows = log.locator(".log-line");
  const highlight = page.getByRole("checkbox", { name: "Highlight log" });
  const previousError = page.getByRole("button", { name: "Previous error" });
  const nextError = page.getByRole("button", { name: "Next error" });
  const selected = log.locator("[data-error-selected]");
  const distanceFromCenter = () =>
    log.evaluate((element) => {
      const row = element.querySelector("[data-error-selected]");
      if (!row) return Number.MAX_SAFE_INTEGER;
      const { top, height } = row.getBoundingClientRect();
      const viewport = element.getBoundingClientRect();
      const center = viewport.top + viewport.height / 2;
      return Math.abs(top + height / 2 - center);
    });
  const rowLimit =
    Math.ceil((await log.evaluate((el) => el.clientHeight)) / 22) + 18;

  await expect(highlight).toBeChecked();
  await expect(log.locator(".log-token-ansi-red")).toHaveText(
    "error: <em>later diagnostic</em>",
  );
  await expect(log.locator("em")).toHaveCount(0);
  await expect(log.locator(".log-token-warning")).toHaveText(
    "Warning: unused flag",
  );
  await expect(log.locator(".log-token-processing")).toHaveText(
    "Processing files: hello",
  );
  const longRow = rows.filter({ hasText: "Long command" });
  await expect(longRow).toHaveText(oversized.trimEnd());
  await expect(longRow.locator("span")).toHaveCount(0);
  expect(await rows.count()).toBeLessThanOrEqual(rowLimit);

  await send(chunk("First streamed update\n"));
  await expect(log).toContainText("First streamed update");
  await expect(
    page.getByText("Earlier output is hidden", { exact: false }),
  ).toBeVisible();
  await highlight.uncheck();
  await expect(log.locator(".log-token-ansi-red")).toHaveCount(0);
  await previousError.click();
  await expect(selected).toContainText("later diagnostic");
  await expect(
    page.getByRole("button", { name: "Follow", exact: true }),
  ).toBeVisible();
  await expect(page.getByText("Error 2 of 2", { exact: true })).toBeVisible();
  await expect(nextError).toBeDisabled();

  await previousError.click();
  await expect(selected).toContainText("earlier retained diagnostic");
  await expect(previousError).toBeDisabled();
  await expect(previousError).toBeFocused();
  await expect.poll(distanceFromCenter).toBeLessThan(2);
  expect(await rows.count()).toBeLessThanOrEqual(rowLimit);

  await send(
    chunk("Additional output\n".repeat(7) + "error: newly streamed\n"),
  );
  await expect(page.getByText("Error 1 of 3", { exact: true })).toBeVisible();
  await expect.poll(distanceFromCenter).toBeLessThan(2);
  await nextError.click();
  await expect(selected).toContainText("later diagnostic");
  await expect(page.getByText("Error 2 of 3", { exact: true })).toBeVisible();

  await send(sse("end", { attempt: liveLog.attempt, offset }, id()));
  await expect(page.getByText("Build succeeded")).toBeVisible();
  await expect(selected).toContainText("later diagnostic");
});

test("discards output on an SSE restart even when the new job reuses the attempt number", async ({
  page,
}) => {
  const requests: Route[] = [];
  const oldText = "error: Old job\n";
  const oldLog = {
    ...liveLog,
    text: oldText,
    start_offset: 0,
    end_offset: bytes(oldText),
    truncated_before: false,
  };
  const resumedText = "Old job output\n";
  const resumedId = `42:${liveLog.attempt}:${oldLog.end_offset + resumedText.length}`;
  const restartedId = `43:${liveLog.attempt}:0`;
  const newText = "error: New job output\n";
  const newId = `43:${liveLog.attempt}:${newText.length}`;
  await page.route(
    (url) => url.pathname === logPath,
    (route) => route.fulfill({ json: oldLog }),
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
          offset: oldLog.end_offset,
          text: resumedText,
        } satisfies Schema["LogChunk"],
        resumedId,
      ),
  });
  await expect(log).toContainText("Old job output");
  await page.getByRole("button", { name: "Previous error" }).click();
  await expect(log.locator("[data-error-selected]")).toContainText("Old job");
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
  await expect(log.locator("[data-error-selected]")).toHaveCount(0);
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
