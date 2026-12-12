import { setTimeout as delay } from "node:timers/promises";
import { expect, test } from "@playwright/test";
import type { Page, TestInfo } from "@playwright/test";
import type { Schema } from "../../src/api/client";

const projectsPath = "/ui-api/v1/projects";
const invalidSince = "obsr-gateway-test-unknown-cursor";
const h2Stream = { status: 200, protocol: "h2" };

interface Connection {
  id: string;
  sentMs: number;
  observedAtMs: number;
  response?: {
    atMs: number;
    status: number;
    protocol?: string;
    connectionId: number;
    contentType?: string;
    cacheControl?: string;
  };
  end?: { atMs: number; error?: string };
}

interface MonitorNetwork {
  streams: Connection[];
  snapshotsMs: number[];
}

async function watchMonitor(
  page: Page,
  resultsPath: string,
): Promise<MonitorNetwork> {
  const client = await page.context().newCDPSession(page);
  const streams: Connection[] = [];
  const snapshotsMs: number[] = [];
  client.on(
    "Network.requestWillBeSent",
    ({ requestId, request, timestamp }) => {
      const { pathname } = new URL(request.url);
      const sentMs = timestamp * 1_000;
      if (pathname === `${resultsPath}/events`) {
        streams.push({
          id: requestId,
          sentMs,
          observedAtMs: performance.now(),
        });
      } else if (pathname === resultsPath) {
        snapshotsMs.push(sentMs);
      }
    },
  );
  client.on(
    "Network.responseReceived",
    ({ requestId, response, timestamp }) => {
      const stream = streams.find(({ id }) => id === requestId);
      if (!stream) return;
      let contentType: string | undefined;
      let cacheControl: string | undefined;
      for (const name in response.headers) {
        const value = response.headers[name];
        if (typeof value !== "string") continue;
        switch (name.toLowerCase()) {
          case "content-type":
            contentType = value;
            break;
          case "cache-control":
            cacheControl = value;
            break;
        }
      }
      stream.response = {
        atMs: timestamp * 1_000,
        status: response.status,
        protocol: response.protocol,
        connectionId: response.connectionId,
        contentType,
        cacheControl,
      };
    },
  );
  client.on("Network.loadingFinished", ({ requestId, timestamp }) => {
    const stream = streams.find(({ id }) => id === requestId);
    if (stream) stream.end = { atMs: timestamp * 1_000 };
  });
  client.on("Network.loadingFailed", ({ requestId, timestamp, errorText }) => {
    const stream = streams.find(({ id }) => id === requestId);
    if (stream) stream.end = { atMs: timestamp * 1_000, error: errorText };
  });
  await client.send("Network.enable");
  return { streams, snapshotsMs };
}

async function openMonitor(
  page: Page,
  monitorPath: string,
  network: MonitorNetwork,
) {
  await page.goto(monitorPath, { waitUntil: "domcontentloaded" });
  await expect(
    page.getByRole("heading", { name: "Project Monitor" }),
  ).toBeVisible();
  await expect
    .poll(() => network.streams[0]?.response, { timeout: 20_000 })
    .toBeDefined();
}

interface StreamRead {
  status: number;
  headersMs: number;
  chunksMs: number[];
  pingsMs: number[];
  resetsMs: number[];
}

type RecorderWindow = typeof window & { obsrStreamReads: StreamRead[] };

function installReader(eventsPath: string) {
  const reads: StreamRead[] = [];
  (window as RecorderWindow).obsrStreamReads = reads;
  const fetch = window.fetch.bind(window);
  window.fetch = async (...args) => {
    const response = await fetch(...args);
    if (!response.url || new URL(response.url).pathname !== eventsPath)
      return response;

    const read: StreamRead = {
      status: response.status,
      headersMs: performance.now(),
      chunksMs: [],
      pingsMs: [],
      resetsMs: [],
    };
    reads.push(read);
    if (!response.ok || !response.body) return response;
    const decoder = new TextDecoder();
    let pending = "";
    let event = "";
    let hasData = false;
    // Observe the bytes consumed by the actual reader without teeing the stream
    // (a second branch could keep it alive after the application cancels).
    Object.defineProperty(response, "body", {
      value: response.body.pipeThrough(
        new TransformStream<Uint8Array, Uint8Array>({
          transform(bytes, controller) {
            const ms = performance.now() - read.headersMs;
            read.chunksMs.push(ms);
            pending += decoder.decode(bytes, { stream: true });
            let start = 0;
            let end: number;
            while ((end = pending.indexOf("\n", start)) !== -1) {
              const line = pending.slice(start, end).replace(/\r$/, "");
              start = end + 1;
              if (/^: ?ping$/.test(line)) read.pingsMs.push(ms);
              else if (line.startsWith("event:"))
                event = line.slice(6).replace(/^ /, "");
              else if (line === "data" || line.startsWith("data:"))
                hasData = true;
              else if (!line) {
                if (event === "reset" && hasData) read.resetsMs.push(ms);
                event = "";
                hasData = false;
              }
            }
            pending = pending.slice(start);
            controller.enqueue(bytes);
          },
        }),
      ),
    });
    return response;
  };
}

async function probe(
  page: Page,
  url: string,
  windowMs: number,
  stopOn?: "reset" | "three pings",
  lastEventId?: string,
) {
  return page.evaluate(
    async ({ url, windowMs, stopOn, lastEventId }) => {
      const reads = (window as RecorderWindow).obsrStreamReads;
      const index = reads.length;
      const controller = new AbortController();
      let windowElapsed = false;
      let timer = window.setTimeout(() => controller.abort(), 20_000);
      try {
        const headers = new Headers({ Accept: "text/event-stream" });
        if (lastEventId) headers.set("Last-Event-ID", lastEventId);
        const response = await fetch(url, {
          headers,
          cache: "no-store",
          signal: controller.signal,
        });
        window.clearTimeout(timer);
        timer = window.setTimeout(() => {
          windowElapsed = true;
          controller.abort();
        }, windowMs);
        if (response.ok && response.body) {
          const reader = response.body.getReader();
          try {
            const read = reads[index]!;
            while (!(await reader.read()).done) {
              if (stopOn === "reset" && read.resetsMs.length) break;
              if (stopOn === "three pings" && read.pingsMs.length >= 3) break;
            }
          } finally {
            reader.releaseLock();
          }
        }
      } catch (error) {
        if (!controller.signal.aborted) throw error;
      } finally {
        window.clearTimeout(timer);
        controller.abort();
      }
      return { windowElapsed, read: reads[index] };
    },
    { url, windowMs, stopOn, lastEventId },
  );
}

function pingGaps(pingsMs: number[]) {
  return pingsMs.slice(1).map((ms, index) => ms - pingsMs[index]!);
}

function attachJson(info: TestInfo, name: string, evidence: unknown) {
  return info.attach(name, {
    body: JSON.stringify(evidence, null, 2),
    contentType: "application/json",
  });
}

test.describe("Gateway results SSE", () => {
  test.describe.configure({ mode: "serial", timeout: 50_000 });
  let resultsPath: string;
  let eventsPath: string;
  let monitorPath: string;

  test.beforeAll(async ({ request }) => {
    let project = process.env.OBSR_LIVE_PROJECT;
    if (!project) {
      const response = await request.get(projectsPath, {
        params: { all: true, limit: 1 },
      });
      expect(response.ok()).toBe(true);
      const { items }: Schema["ProjectPage"] = await response.json();
      project = items[0]?.name;
    }
    if (!project)
      throw new Error("Create a public project or set OBSR_LIVE_PROJECT");
    const encoded = encodeURIComponent(project);
    resultsPath = `${projectsPath}/${encoded}/results`;
    eventsPath = `${resultsPath}/events`;
    monitorPath = `/project/monitor/${encoded}`;
  });

  test("G1: the monitor uses uncached HTTP/2 SSE", async ({ page }, info) => {
    const network = await watchMonitor(page, resultsPath);
    try {
      await openMonitor(page, monitorPath, network);
      await info.attach("project-monitor", {
        body: await page.screenshot(),
        contentType: "image/png",
      });
      const response = network.streams[0]?.response;
      expect(response).toMatchObject(h2Stream);
      expect(response?.contentType).toMatch(/^text\/event-stream(?:\s*;|$)/i);
      expect(response?.cacheControl).toMatch(/(?:^|,)\s*no-store\s*(?:,|$)/i);
    } finally {
      await attachJson(info, "monitor-network", network);
    }
  });

  test("G2: resets and pings are not buffered", async ({ page }, info) => {
    test.setTimeout(80_000);
    await page.addInitScript(installReader, eventsPath);
    await page.goto("/project");
    const observation = await probe(
      page,
      `${eventsPath}?since=${invalidSince}`,
      50_000,
      "three pings",
    );
    await attachJson(info, "reset-and-ping-timings", observation);
    expect(observation.read?.status).toBe(200);
    expect(observation.read?.resetsMs[0]).toBeLessThanOrEqual(1_000);
    const pings = observation.read?.pingsMs ?? [];
    expect(pings.length).toBeGreaterThanOrEqual(3);
    for (const gap of pingGaps(pings)) {
      expect(gap).toBeGreaterThanOrEqual(14_000);
      expect(gap).toBeLessThanOrEqual(16_000);
    }
  });

  test("G3: Last-Event-ID overrides since", async ({ page }, info) => {
    await page.addInitScript(installReader, eventsPath);
    await page.goto("/project");
    const snapshot = await page.request.get(resultsPath, {
      params: { view: "matrix" },
    });
    expect(snapshot.ok()).toBe(true);
    const { cursor }: Schema["ResultMatrix"] = await snapshot.json();
    expect(cursor).toBeTruthy();
    const url = `${eventsPath}?since=${invalidSince}`;
    const resumed = await probe(page, url, 5_000, undefined, cursor);
    await attachJson(info, "with-last-event-id", resumed);
    const control = await probe(page, url, 2_000, "reset");
    await attachJson(info, "without-last-event-id", control);
    expect(control.read?.status).toBe(200);
    expect(control.read?.resetsMs[0]).toBeLessThanOrEqual(1_000);
    expect(resumed.read?.status).toBe(200);
    expect(
      resumed.windowElapsed,
      "the resumed stream stayed open for five seconds",
    ).toBe(true);
    expect(resumed.read?.resetsMs).toEqual([]);
  });

  test("G4: seven tabs share one connection", async ({ page }, info) => {
    const context = page.context();
    const first = await watchMonitor(page, resultsPath);
    const monitors = [first];
    const browse: { status?: number; apiMs?: number; listMs?: number } = {};
    try {
      // Establish the session first so parallel tab navigations reuse it.
      await openMonitor(page, monitorPath, first);
      await Promise.all(
        Array.from({ length: 6 }, async () => {
          const tab = await context.newPage();
          const network = await watchMonitor(tab, resultsPath);
          monitors.push(network);
          await openMonitor(tab, monitorPath, network);
        }),
      );
      const tab = await context.newPage();
      const start = performance.now();
      const api = tab.waitForResponse(
        (response) => new URL(response.url()).pathname === projectsPath,
        { timeout: 2_000 },
      );
      await Promise.all([
        api.then(async (response) => {
          browse.status = response.status();
          const error = await response.finished();
          if (error) throw error;
          browse.apiMs = performance.now() - start;
        }),
        tab
          .getByRole("status")
          .filter({
            hasText: /^(?:\d+ projects? loaded|No public projects\.)$/,
          })
          .waitFor({ timeout: 2_000 })
          .then(() => {
            browse.listMs = performance.now() - start;
          }),
        tab.goto("/project", { waitUntil: "commit", timeout: 2_000 }),
      ]);

      const connectionId = first.streams[0]?.response?.connectionId;
      expect(connectionId).toBeGreaterThan(0);
      for (const { streams } of monitors) {
        expect(streams).toHaveLength(1);
        expect(streams[0]?.response).toMatchObject({
          ...h2Stream,
          connectionId,
        });
        expect(streams[0]?.end).toBeUndefined();
      }
      expect(browse.status).toBe(200);
      expect(browse.apiMs).toBeLessThanOrEqual(2_000);
      expect(browse.listMs).toBeLessThanOrEqual(2_000);
      await info.attach("public-projects-eighth-tab", {
        body: await tab.screenshot(),
        contentType: "image/png",
      });
    } finally {
      await attachJson(info, "multiplexed-tabs", { monitors, browse });
    }
  });

  test("G5: idle SSE resumes without refetch", async ({ page }, info) => {
    test.skip(process.env.OBSR_LIVE_SOAK !== "1", "Set OBSR_LIVE_SOAK=1");
    test.setTimeout(700_000);
    await page.addInitScript(installReader, eventsPath);
    const network = await watchMonitor(page, resultsPath);
    const timings: { lifetimeMs?: number; reconnectMs?: number } = {};
    try {
      await openMonitor(page, monitorPath, network);
      const first = network.streams[0]!;
      expect(first.response).toMatchObject(h2Stream);
      await expect
        .poll(() => first.end, { timeout: 606_000, intervals: [1_000] })
        .toBeDefined();
      expect(first.end?.error).toBeUndefined();
      const closedMs = first.end!.atMs;
      timings.lifetimeMs = closedMs - first.sentMs;
      expect(timings.lifetimeMs).toBeGreaterThanOrEqual(540_000);
      expect(timings.lifetimeMs).toBeLessThanOrEqual(600_000);

      await expect
        .poll(() => network.streams[1]?.response)
        .toMatchObject(h2Stream);
      timings.reconnectMs = network.streams[1]!.response!.atMs - closedMs;
      expect(timings.reconnectMs).toBeGreaterThanOrEqual(0);
      expect(timings.reconnectMs).toBeLessThanOrEqual(5_000);

      // Deliberately observe the reconnected monitor through the 11-minute mark.
      await delay(660_000 - (performance.now() - first.observedAtMs));
      expect(network.snapshotsMs).toHaveLength(1);
      expect(network.streams).toHaveLength(2);
      expect(network.streams[1]?.end).toBeUndefined();
      const reads = await page.evaluate(
        () => (window as RecorderWindow).obsrStreamReads,
      );
      expect(reads).toHaveLength(2);
      // A new connection starts its own keepalive timer; check gaps within each.
      for (const { pingsMs } of reads) {
        expect(pingsMs.length).toBeGreaterThanOrEqual(2);
        for (const gap of pingGaps(pingsMs))
          expect(gap).toBeLessThanOrEqual(20_000);
      }
    } finally {
      await attachJson(info, "soak-network", { network, timings });
      await attachJson(
        info,
        "soak-read-timings",
        await page.evaluate(
          () => (window as RecorderWindow).obsrStreamReads ?? [],
        ),
      );
    }
  });
});
