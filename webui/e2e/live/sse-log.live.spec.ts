import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { setTimeout as delay } from "node:timers/promises";
import { expect, test, type Page, type Response } from "@playwright/test";
import { createParser, type EventSourceMessage } from "eventsource-parser";
import type { Schema } from "../../src/api/client";

const build = process.env.OBSR_LIVE_BUILD ?? "";

type Frame = EventSourceMessage & { atMs: number };
type Stream = {
  atMs: number;
  offset: string | null;
  lastEventId: string | null;
  cursor?: string;
  response?: {
    atMs: number;
    status: number;
    protocol?: string;
    mimeType: string;
  };
  failure?: { atMs: number; error: string };
  captureError?: string;
  frames: Frame[];
  feed?: (data: string) => void;
};

async function observeStreams(page: Page, path: string, elapsed: () => number) {
  const cdp = await page.context().newCDPSession(page);
  const streams = new Map<string, Stream>();
  cdp.on("Network.requestWillBeSent", ({ requestId, request }) => {
    const url = new URL(request.url);
    if (url.pathname !== path) return;
    const header = Object.entries(request.headers).find(
      ([name]) => name.toLowerCase() === "last-event-id",
    )?.[1];
    streams.set(requestId, {
      atMs: elapsed(),
      offset: url.searchParams.get("offset"),
      lastEventId: typeof header === "string" ? header : null,
      frames: [],
    });
  });
  cdp.on("Network.responseReceived", ({ requestId, response }) => {
    const stream = streams.get(requestId);
    if (!stream) return;
    const { status, protocol, mimeType } = response;
    stream.response = { atMs: elapsed(), status, protocol, mimeType };
    if (status !== 200 || mimeType !== "text/event-stream") return;

    // Observe the UI's fetch without routing it or starting another subscription.
    const decoder = new TextDecoder("utf-8", { fatal: true });
    const parser = createParser({
      onId: (id) => {
        stream.cursor = id;
      },
      onEvent: (frame) => stream.frames.push({ ...frame, atMs: elapsed() }),
    });
    const consume = (data: string) =>
      parser.feed(
        decoder.decode(Buffer.from(data, "base64"), { stream: true }),
      );
    const pending: string[] = [];
    stream.feed = (data) => pending.push(data);
    // Bytes emitted while the command is in flight follow its buffered prefix.
    void cdp
      .send("Network.streamResourceContent", { requestId })
      .then(({ bufferedData }) => {
        consume(bufferedData);
        for (const data of pending) consume(data);
        stream.feed = consume;
      })
      .catch((error: unknown) => {
        stream.captureError = String(error);
      });
  });
  cdp.on("Network.dataReceived", ({ requestId, data }) => {
    const stream = streams.get(requestId);
    if (!stream?.feed || !data) return;
    try {
      stream.feed(data);
    } catch (error) {
      stream.captureError = String(error);
    }
  });
  cdp.on("Network.loadingFailed", ({ requestId, errorText }) => {
    const stream = streams.get(requestId);
    if (stream) stream.failure = { atMs: elapsed(), error: errorText };
  });
  await cdp.send("Network.enable");
  return { cdp, streams };
}

test("G6: a running build log resumes across an outage without changing bytes", async ({
  page,
  context,
}, testInfo) => {
  test.skip(
    !build,
    "Set OBSR_LIVE_BUILD=prj/pkg/repo/arch for a running build",
  );
  test.setTimeout(10 * 60_000);
  const target = build.split("/");
  expect(target, "OBSR_LIVE_BUILD must be prj/pkg/repo/arch").toHaveLength(4);
  expect(target.every(Boolean), "Build target segments must not be empty").toBe(
    true,
  );
  const [project, pkg, repo, arch] = target.map(encodeURIComponent);
  const logPath = `/ui-api/v1/projects/${project}/packages/${pkg}/repositories/${repo}/${arch}/log`;
  const started = performance.now();
  const elapsed = () => Math.round(performance.now() - started);
  const { cdp, streams } = await observeStreams(
    page,
    `${logPath}/events`,
    elapsed,
  );
  const logPages: Response[] = [];
  page.on("response", (response) => {
    const url = new URL(response.url());
    if (url.pathname === logPath && url.searchParams.has("offset")) {
      logPages.push(response);
    }
  });
  const spans: { source: string; start: number; end: number }[] = [];
  let archive: { bytes: number; sha256: string } | undefined;
  let verifiedBytes = 0;
  let offlineAtMs: number | undefined;
  let restoreAtMs: number | undefined;
  const screenshot = async (name: string) =>
    testInfo.attach(name, {
      body: await page.screenshot(),
      contentType: "image/png",
    });

  try {
    const [snapshotResponse] = await Promise.all([
      page.waitForResponse((response) => {
        const url = new URL(response.url());
        return url.pathname === logPath && url.searchParams.has("tail_bytes");
      }),
      page.goto(`/package/live_build_log/${project}/${pkg}/${repo}/${arch}`),
    ]);
    expect(snapshotResponse.status()).toBe(200);
    const snapshot: Schema["BuildLog"] = await snapshotResponse.json();
    expect(snapshot.state, "Start the test while the build is running").toBe(
      "live",
    );
    expect(
      snapshot.start_offset,
      "Start before the UI drops the log head",
    ).toBe(0);
    const pause = page.getByRole("button", { name: "Pause", exact: true });
    await expect(pause).toBeVisible();
    await expect(page.getByRole("log", { name: "Build output" })).toBeVisible();
    await expect
      .poll(() => streams.values().next().value, {
        message: "The log view opens its own SSE subscription",
      })
      .toBeDefined();
    const initial = streams.values().next().value!;
    expect(initial.offset).toBe(String(snapshot.end_offset));
    expect(initial.lastEventId).toBeNull();
    await expect
      .poll(
        () =>
          initial.captureError ??
          initial.frames.some(({ event }) => event === "chunk"),
        {
          timeout: 30_000,
          message: "Receive a live chunk before going offline",
        },
      )
      .toBe(true);
    await screenshot("g6-live-log");

    const currentDownloadPath = `${logPath}/download?which=current`;
    const rawLink = page.getByRole("link", { name: "Raw log", exact: true });
    const downloadLink = page.getByRole("link", { name: "Download full log" });
    await expect(rawLink).toHaveAttribute("href", currentDownloadPath);
    await expect(downloadLink).toHaveAttribute("href", currentDownloadPath);
    // The popup's initial response can arrive before Playwright emits "popup".
    const [rawResponse, rawPopup] = await Promise.all([
      context.waitForEvent("response", (response) => {
        const url = new URL(response.url());
        return (
          response.request().isNavigationRequest() &&
          `${url.pathname}${url.search}` === currentDownloadPath
        );
      }),
      page.waitForEvent("popup"),
      rawLink.click(),
    ]);
    expect(rawResponse.status()).toBe(200);
    expect(rawResponse.headers()["content-type"]).toMatch(/^text\/plain\b/i);
    await rawPopup.waitForURL(rawResponse.url());
    const liveRaw = await rawResponse.body();
    await rawPopup.close();

    const [liveDownload] = await Promise.all([
      page.waitForEvent("download"),
      downloadLink.click(),
    ]);
    expect(new URL(liveDownload.url()).searchParams.get("which")).toBe(
      "current",
    );
    expect(liveDownload.suggestedFilename()).toBe(
      `${target.slice(1).join("-")}.log`,
    );
    const liveDownloadedBytes = await readFile(await liveDownload.path());

    offlineAtMs = elapsed();
    await context.setOffline(true);
    try {
      // Chromium's offline emulation can leave an established fetch open.
      // Stop the browser's pending fetches so the app sees the interruption.
      await Promise.all([cdp.send("Page.stopLoading"), delay(5_000)]);
    } finally {
      restoreAtMs = elapsed();
      await context.setOffline(false);
    }
    expect(
      initial.failure?.error,
      "The outage must interrupt the live fetch",
    ).toMatch(/^net::ERR_(ABORTED|INTERNET_DISCONNECTED)$/);
    expect(initial.failure!.atMs).toBeGreaterThanOrEqual(offlineAtMs);
    expect(initial.failure!.atMs).toBeLessThanOrEqual(restoreAtMs);
    expect(initial.cursor).toBeTruthy();
    expect(
      [...streams.values()].some(
        (stream) =>
          stream !== initial &&
          stream.atMs >= offlineAtMs! &&
          stream.failure?.error === "net::ERR_INTERNET_DISCONNECTED" &&
          stream.failure.atMs <= restoreAtMs!,
      ),
      "An attempted reconnect must fail while the context is offline",
    ).toBe(true);
    const recovered = () =>
      [...streams.values()].find(
        (stream) =>
          stream.atMs >= restoreAtMs! && stream.response?.status === 200,
      );
    await expect
      .poll(recovered, {
        timeout: 20_000,
        message: "Reopen SSE after the outage",
      })
      .toBeDefined();
    const resumed = recovered()!;
    expect(resumed.lastEventId).toBe(initial.cursor);
    const frames = () =>
      [...streams.values()].flatMap((stream) => stream.frames);
    await expect
      .poll(
        () =>
          [...streams.values()].find(({ captureError }) => captureError)
            ?.captureError ?? frames().some(({ event }) => event === "end"),
        { timeout: 8 * 60_000, message: "Follow the live log to its archive" },
      )
      .toBe(true);
    expect(
      resumed.frames.some(({ event }) => event === "chunk"),
      "Receive live bytes after resuming, before the build finishes",
    ).toBe(true);
    await expect(pause).toHaveCount(0);
    await expect(page.getByRole("log")).toContainText(/\S/);
    await screenshot("g6-archived-log");

    await expect(downloadLink).toHaveAttribute(
      "href",
      `${logPath}/download?which=last`,
    );
    const [download] = await Promise.all([
      page.waitForEvent("download"),
      downloadLink.click(),
    ]);
    const raw = await readFile(await download.path());
    archive = {
      bytes: raw.length,
      sha256: createHash("sha256").update(raw).digest("hex"),
    };
    // Each click captures its own snapshot of the growing log.
    for (const [source, bytes] of [
      ["Raw log popup", liveRaw],
      ["Download full log", liveDownloadedBytes],
    ] as const) {
      expect(bytes.length, `${source} must contain live bytes`).toBeGreaterThan(
        0,
      );
      expect(
        bytes.equals(raw.subarray(0, bytes.length)),
        `${source} must be a byte-for-byte prefix of the archive`,
      ).toBe(true);
    }
    // Compare the concatenation to the raw download without making a second
    // copy of the entire log or decoding away differences in the source bytes.
    function append(source: string, start: number, end: number, text: string) {
      spans.push({ source, start, end });
      const bytes = Buffer.from(text, "utf8");
      expect(start, `${source} offset`).toBe(verifiedBytes);
      expect(bytes.length, `${source} byte count`).toBe(end - start);
      expect(bytes.equals(raw.subarray(start, end)), `${source} bytes`).toBe(
        true,
      );
      verifiedBytes = end;
    }

    append(
      "snapshot",
      snapshot.start_offset,
      snapshot.end_offset,
      snapshot.text,
    );
    let ended = false;
    for (const { event, data, id } of frames()) {
      expect(
        event,
        "The same build attempt must run across the outage",
      ).not.toBe("restart");
      if (event === "chunk") {
        expect(ended, "A chunk must not follow the archive transition").toBe(
          false,
        );
        const chunk: Schema["LogChunk"] = JSON.parse(data);
        expect(chunk.attempt).toBe(snapshot.attempt);
        // The suffix of the SSE cursor is the exclusive source-byte end.
        const end = id?.match(/:(\d+)$/)?.[1];
        expect(end, "The chunk cursor encodes a byte end").toBeDefined();
        append(`chunk ${id}`, chunk.offset, Number(end), chunk.text);
      } else if (event === "end") {
        const end: Schema["LogEnd"] = JSON.parse(data);
        expect(end.attempt).toBe(snapshot.attempt);
        expect(end.offset).toBe(verifiedBytes);
        ended = true;
      }
    }

    // The UI may need to read the final bytes from the archive after SSE end.
    expect(logPages.length).toBeGreaterThan(0);
    for (const response of logPages) {
      expect(response.status()).toBe(200);
      const entry: Schema["BuildLog"] = await response.json();
      expect(entry.state).toBe("archived");
      expect(new URL(response.url()).searchParams.get("offset")).toBe(
        String(verifiedBytes),
      );
      append("archive page", entry.start_offset, entry.end_offset, entry.text);
    }
    expect(verifiedBytes).toBe(raw.length);
  } finally {
    await testInfo.attach("g6-resume-evidence", {
      body: JSON.stringify(
        {
          build,
          offlineAtMs,
          restoreAtMs,
          streams: [...streams.values()].map(({ frames, ...stream }) => ({
            ...stream,
            frames: frames.map(({ event, id, atMs }) => ({ event, id, atMs })),
          })),
          spans,
          archive,
          verifiedBytes,
        },
        null,
        2,
      ),
      contentType: "application/json",
    });
  }
});
