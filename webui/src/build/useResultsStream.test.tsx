import { QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import type { ReactNode } from "react";
import { afterEach, expect, it, vi } from "vitest";
import { queryClient, type Schema } from "../api/client";
import { resultsOptions } from "../api/queries/results";
import * as sse from "../api/sse";
import { matrix, summary } from "../test/fixtures/p1";
import { server } from "../test/server";
import { useProjectResultsStream, useResultsStream } from "./useResultsStream";

const path = "/ui-api/v1/projects/Factory/results";
const target = { repository: "testing", arch: "aarch64" };
const change = {
  ...target,
  package: "hello",
  code: "failed",
  details: null,
} satisfies Schema["ResultEvent"];
const snapshot = { ...matrix, rows: matrix.rows.slice(0, 2) };

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function asMatrix(
  results: ReturnType<typeof useResultsStream>["data"] | undefined,
) {
  if (!results || !("rows" in results)) throw new Error("Expected a matrix");
  return results;
}

function gate() {
  let open!: () => void;
  const ready = new Promise<void>((resolve) => {
    open = resolve;
  });
  return { open, ready };
}

function params(url: string) {
  return new URL(url, location.origin).searchParams;
}

function wrapper({ children }: { children: ReactNode }) {
  return (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
}

async function start(view: "matrix" | "summary" = "matrix", pkg?: string) {
  const stream = vi.spyOn(sse, "subscribe").mockImplementation(() => vi.fn());
  const options = resultsOptions("Factory", pkg, view);
  const initial = await queryClient.fetchQuery(options);
  const { result, unmount } = renderHook(
    () => useResultsStream("Factory", pkg, view),
    { wrapper },
  );
  const [url, callbacks] = stream.mock.calls[0]!;
  expect(params(url).get("since")).toBe(initial.cursor);
  return {
    stream,
    callbacks,
    result,
    initial,
    unmount,
    queryKey: options.queryKey,
  };
}

it("patches a non-first cell and its counts without mutating rows or double-counting replays", async () => {
  server.use(http.get(path, () => HttpResponse.json(snapshot)));
  const { initial, callbacks, queryKey, result } = await start();
  const before = asMatrix(initial);
  expect(before.targetCounts).toEqual([
    { building: 1, succeeded: 1 },
    { succeeded: 2 },
    { succeeded: 2 },
    { succeeded: 2 },
  ]);
  const event = {
    event: "result",
    data: JSON.stringify({ ...change, details: "Build failed" }),
  };
  act(() => {
    callbacks.onEvent(event);
  });
  await waitFor(() =>
    expect(asMatrix(result.current.data).rows[0]?.details).toEqual({
      3: "Build failed",
    }),
  );
  const after = asMatrix(result.current.data);
  expect(after.rows[0]?.codes).toEqual([
    "building",
    "succeeded",
    "succeeded",
    "failed",
  ]);
  expect(after.rows[1]).toBe(before.rows[1]);
  expect(after.targets).toBe(before.targets);
  expect(before.rows[0]?.codes[3]).toBe("succeeded");
  expect(after.targetCounts[3]).toEqual({ succeeded: 1, failed: 1 });
  expect(after.targetCounts[0]).toBe(before.targetCounts[0]);
  expect(before.targetCounts[3]).toEqual({ succeeded: 2 });

  act(() => callbacks.onEvent({ ...event, id: "replayed" }));
  expect(queryClient.getQueryData(queryKey)).toBe(after);

  act(() => {
    callbacks.onEvent({ event: "result", data: JSON.stringify(change) });
  });
  await waitFor(() =>
    expect(asMatrix(result.current.data).rows[0]?.details[3]).toBeUndefined(),
  );
  expect(asMatrix(result.current.data).targetCounts).toBe(after.targetCounts);

  act(() => {
    callbacks.onEvent({
      event: "result",
      data: JSON.stringify({
        ...change,
        code: null,
      } satisfies Schema["ResultEvent"]),
    });
  });
  await waitFor(() =>
    expect(asMatrix(result.current.data).rows[0]?.codes[3]).toBeNull(),
  );
  expect(asMatrix(result.current.data).targetCounts[3]).toEqual({
    succeeded: 1,
  });
});

it("counts codes that match Object.prototype keys in snapshots and events", async () => {
  const row = snapshot.rows[0]!;
  server.use(
    http.get(path, () =>
      HttpResponse.json({
        ...snapshot,
        rows: [
          {
            ...row,
            codes: row.codes.map((code, index) =>
              index === 3 ? "constructor" : code,
            ),
          },
          ...snapshot.rows.slice(1),
        ],
      }),
    ),
  );
  const { initial, callbacks, result } = await start();
  expect(asMatrix(initial).targetCounts[3]).toEqual({
    constructor: 1,
    succeeded: 1,
  });
  act(() => {
    callbacks.onEvent({
      event: "result",
      data: JSON.stringify({ ...change, code: "__proto__" }),
    });
  });
  await waitFor(() =>
    expect(asMatrix(result.current.data).targetCounts[3]).toEqual({
      ["__proto__"]: 1,
      succeeded: 1,
    }),
  );
});

it("patches target details and dirty state even when its status is unchanged", async () => {
  server.use(http.get(path, () => HttpResponse.json(snapshot)));
  const { callbacks, initial, result } = await start();
  const change = {
    ...target,
    state: snapshot.targets[3]!.state,
    dirty: true,
    details: "Rebuilding metadata",
  } satisfies Schema["TargetEvent"];
  act(() => {
    callbacks.onEvent({ event: "target", data: JSON.stringify(change) });
  });
  await waitFor(() => expect(result.current.data.targets[3]).toEqual(change));
  expect(result.current.data.targets[0]).toBe(initial.targets[0]);
  expect(asMatrix(result.current.data).rows).toBe(asMatrix(initial).rows);

  act(() => {
    callbacks.onEvent({
      event: "target",
      data: JSON.stringify({
        ...change,
        state: "published",
        dirty: false,
        details: null,
      } satisfies Schema["TargetEvent"]),
    });
  });
  await waitFor(() =>
    expect(result.current.data.targets[3]).toMatchObject({
      state: "published",
      dirty: false,
      details: null,
    }),
  );
});

it.each(["unknown package", "reset", "fallback"])(
  "replaces the snapshot after %s and resumes from the new cursor",
  async (reason) => {
    let reads = 0;
    server.use(
      http.get(path, () => {
        reads++;
        return HttpResponse.json({
          ...snapshot,
          cursor: `watermark+${reads}`,
          rows: reads === 1 ? snapshot.rows : snapshot.rows.slice(1),
        });
      }),
    );
    const { stream, callbacks, result } = await start();
    act(() => {
      if (reason === "fallback") callbacks.onFallback();
      else if (reason === "reset")
        callbacks.onEvent({ event: "reset", data: "" });
      else
        callbacks.onEvent({
          event: "result",
          data: JSON.stringify({ ...change, package: "new" }),
        });
    });
    await waitFor(() => expect(result.current.data.cursor).toBe("watermark+2"));
    expect(asMatrix(result.current.data).targetCounts[3]).toEqual({
      succeeded: 1,
    });
    expect(params(stream.mock.calls[1]![0]).get("since")).toBe("watermark+2");
    expect(stream.mock.results[0]?.value).toHaveBeenCalledOnce();
  },
);

it.each([503, 429])(
  "waits for a fresh snapshot after reset and HTTP %i before subscribing again",
  async (status) => {
    let reads = 0;
    server.use(
      http.get(path, () => {
        reads++;
        if (reads === 1) return HttpResponse.json(snapshot);
        if (reads === 2) return new HttpResponse(null, { status });
        return HttpResponse.json({ ...snapshot, cursor: "recovered" });
      }),
    );
    const { callbacks, stream, result, initial } = await start();
    act(() => callbacks.onEvent({ event: "reset", data: "" }));
    await waitFor(() => expect(result.current.refreshFailed).toBe(true));
    expect(result.current.isRefreshing).toBe(false);
    expect(result.current.data).toBe(initial);
    expect(stream.mock.results[0]?.value).toHaveBeenCalledOnce();
    expect(stream).toHaveBeenCalledOnce();
    expect(reads).toBe(2);

    act(() => result.current.refresh());
    await waitFor(() => expect(result.current.data.cursor).toBe("recovered"));
    expect(result.current.refreshFailed).toBe(false);
    expect(reads).toBe(3);
    expect(stream).toHaveBeenCalledTimes(2);
    expect(params(stream.mock.calls[1]![0]).get("since")).toBe("recovered");
  },
);

it("rejects an old event even before cleanup when a fresh snapshot has the same cursor", async () => {
  server.use(http.get(path, () => HttpResponse.json(snapshot)));
  const { callbacks, initial, queryKey } = await start();
  await act(async () => {
    await queryClient.invalidateQueries({ queryKey });
    callbacks.onEvent({ event: "result", data: JSON.stringify(change) });
  });
  const next = queryClient.getQueryData(queryKey);
  expect(next).not.toBe(initial);
  expect(asMatrix(next).rows[0]?.codes[3]).toBe("succeeded");
});

it("refreshes summary counts only after two quiet seconds across target and result events", async () => {
  let reads = 0;
  server.use(
    http.get(path, () => {
      reads++;
      return HttpResponse.json({
        ...summary,
        targets: [
          {
            ...target,
            state: "building",
            dirty: false,
            details: null,
            counts: { failed: reads },
          },
        ],
      } satisfies Schema["ResultSummary"]);
    }),
  );
  const { callbacks, result } = await start("summary");
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  const refresh = vi.spyOn(queryClient, "fetchQuery");
  await act(async () => {
    callbacks.onEvent({ event: "result", data: JSON.stringify(change) });
    await vi.advanceTimersByTimeAsync(1_000);
    callbacks.onEvent({
      event: "target",
      data: JSON.stringify({
        ...target,
        state: "published",
        dirty: false,
        details: null,
      } satisfies Schema["TargetEvent"]),
    });
    await vi.advanceTimersByTimeAsync(1_999);
    expect(refresh).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(refresh).toHaveBeenCalledOnce();
    await refresh.mock.results[0]?.value;
    await vi.advanceTimersByTimeAsync(1);
  });
  vi.useRealTimers();
  await waitFor(() =>
    expect(result.current.data.targets[0]).toMatchObject({
      counts: { failed: 2 },
    }),
  );
});

it.each(["manual", "reset"])(
  "coalesces manual refresh, the summary timer and stream callbacks when %s starts the fetch",
  async (first) => {
    let reads = 0;
    const release = gate();
    server.use(
      http.get(path, async () => {
        const read = ++reads;
        if (read === 2) await release.ready;
        return HttpResponse.json({ ...summary, cursor: `summary-${read}` });
      }),
    );
    const { callbacks, stream, result, initial } = await start("summary");
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    await act(async () => {
      callbacks.onEvent({ event: "result", data: JSON.stringify(change) });
      if (first === "reset") callbacks.onEvent({ event: "reset", data: "" });
      result.current.refresh();
      result.current.refresh();
      callbacks.onFallback();
      callbacks.onEvent({ event: "reset", data: "" });
      await vi.advanceTimersByTimeAsync(2_000);
    });
    expect(result.current.isRefreshing).toBe(true);
    expect(result.current.data).toBe(initial);
    expect(stream.mock.results[0]?.value).toHaveBeenCalledOnce();
    expect(stream).toHaveBeenCalledOnce();
    vi.useRealTimers();

    await waitFor(() => expect(reads).toBe(2));
    release.open();
    await waitFor(() => expect(result.current.isRefreshing).toBe(false));
    expect(result.current.data.cursor).toBe("summary-2");
    expect(params(stream.mock.calls[1]![0]).get("since")).toBe("summary-2");
    expect(reads).toBe(2);
  },
);

it("keeps a failed package refresh retryable while resuming live updates at the last applied cursor", async () => {
  const reads: [string | null, string | null][] = [];
  server.use(
    http.get(path, ({ request }) => {
      const search = params(request.url);
      reads.push([search.get("view"), search.get("package")]);
      if (reads.length === 2) return new HttpResponse(null, { status: 503 });
      return HttpResponse.json({
        ...snapshot,
        cursor: reads.length === 3 ? "retried" : snapshot.cursor,
      });
    }),
  );
  const { stream, callbacks, result } = await start("matrix", "hello");
  act(() => {
    callbacks.onEvent({
      event: "result",
      id: "applied+batch",
      data: JSON.stringify(change),
    });
  });
  await waitFor(() =>
    expect(asMatrix(result.current.data).rows[0]?.codes[3]).toBe("failed"),
  );
  act(() => {
    result.current.refresh();
  });
  await waitFor(() => expect(result.current.refreshFailed).toBe(true));
  expect(result.current.isRefreshing).toBe(false);
  expect(asMatrix(result.current.data).rows[0]?.codes[3]).toBe("failed");
  const [resumedUrl, resumed] = stream.mock.calls[1]!;
  expect(params(resumedUrl).get("since")).toBe("applied+batch");
  expect(params(resumedUrl).get("package")).toBe("hello");
  act(() => {
    callbacks.onFallback();
    resumed.onEvent({
      event: "result",
      data: JSON.stringify({ ...change, code: "succeeded" }),
    });
  });
  await waitFor(() =>
    expect(asMatrix(result.current.data).rows[0]?.codes[3]).toBe("succeeded"),
  );
  expect(result.current.refreshFailed).toBe(true);
  expect(reads).toHaveLength(2);

  act(() => {
    result.current.refresh();
  });
  await waitFor(() => expect(result.current.data.cursor).toBe("retried"));
  expect(result.current.refreshFailed).toBe(false);
  expect(params(stream.mock.calls[2]![0]).get("since")).toBe("retried");
  expect(reads).toEqual(Array.from({ length: 3 }, () => ["matrix", "hello"]));
});

it("does not reconnect or start another refresh after unmounting during a fetch", async () => {
  server.use(http.get(path, () => HttpResponse.json(snapshot)));
  const { callbacks, stream, result, unmount, initial } = await start();
  const request = gate();
  const release = gate();
  server.use(
    http.get(path, async () => {
      request.open();
      await release.ready;
      return new HttpResponse(null, { status: 503 });
    }),
  );
  const fetch = vi.spyOn(queryClient, "fetchQuery");
  act(() => {
    result.current.refresh();
  });
  await request.ready;
  unmount();
  release.open();
  // Cancelling the last observer's fetch restores the cached snapshot.
  await expect(fetch.mock.results[0]?.value).resolves.toBe(initial);
  callbacks.onFallback();
  result.current.refresh();
  expect(fetch).toHaveBeenCalledOnce();
  expect(stream).toHaveBeenCalledOnce();
  expect(stream.mock.results[0]?.value).toHaveBeenCalledOnce();
});

it("waits for the first project matrix and retries a failed snapshot without throwing", async () => {
  const stream = vi.spyOn(sse, "subscribe").mockImplementation(() => vi.fn());
  const first = gate();
  const reads: [string | null, string | null][] = [];
  server.use(
    http.get(path, async ({ request }) => {
      const search = params(request.url);
      reads.push([search.get("view"), search.get("package")]);
      if (reads.length === 1) {
        await first.ready;
        return new HttpResponse(null, { status: 404 });
      }
      return HttpResponse.json(snapshot);
    }),
  );
  const { result } = renderHook(
    () => useProjectResultsStream("Factory", true),
    {
      wrapper,
    },
  );

  await waitFor(() => expect(reads).toHaveLength(1));
  expect(result.current.isRefreshing).toBe(true);
  expect(result.current.data).toBeUndefined();
  expect(stream).not.toHaveBeenCalled();
  first.open();
  await waitFor(() => expect(result.current.refreshFailed).toBe(true));
  expect(result.current.isRefreshing).toBe(false);
  expect(result.current.data).toBeUndefined();
  expect(stream).not.toHaveBeenCalled();

  act(() => result.current.refresh());
  await waitFor(() =>
    expect(result.current.data?.targetCounts[3]).toEqual({ succeeded: 2 }),
  );
  const { queryKey } = resultsOptions("Factory", undefined, "matrix");
  expect(result.current.data).toBe(queryClient.getQueryData(queryKey));
  expect(result.current.refreshFailed).toBe(false);
  expect(reads).toEqual([
    ["matrix", null],
    ["matrix", null],
  ]);
  expect(stream).toHaveBeenCalledOnce();
  const [url] = stream.mock.calls[0]!;
  expect(params(url).get("since")).toBe(snapshot.cursor);
  expect(params(url).has("package")).toBe(false);
});

it("disconnects disabled and switched projects without leaking events", async () => {
  const stream = vi.spyOn(sse, "subscribe").mockImplementation(() => vi.fn());
  const next = gate();
  server.use(
    http.get(path, () => HttpResponse.json(snapshot)),
    http.get("/ui-api/v1/projects/Next/results", async () => {
      await next.ready;
      return HttpResponse.json({ ...snapshot, cursor: "next" });
    }),
  );
  const { result, rerender } = renderHook(
    ({ project, enabled }) => useProjectResultsStream(project, enabled),
    { initialProps: { project: "Factory", enabled: false }, wrapper },
  );
  expect(result.current.isRefreshing).toBe(false);
  expect(result.current.data).toBeUndefined();
  expect(stream).not.toHaveBeenCalled();

  rerender({ project: "Factory", enabled: true });
  await waitFor(() =>
    expect(result.current.data?.cursor).toBe(snapshot.cursor),
  );
  const [, callbacks] = stream.mock.calls[0]!;
  rerender({ project: "Factory", enabled: false });
  expect(stream.mock.results[0]?.value).toHaveBeenCalledOnce();
  act(() =>
    callbacks.onEvent({ event: "result", data: JSON.stringify(change) }),
  );
  expect(result.current.data?.targetCounts[3]).toEqual({ succeeded: 2 });

  rerender({ project: "Factory", enabled: true });
  const [, active] = stream.mock.calls[1]!;
  rerender({ project: "Next", enabled: true });
  expect(result.current.data).toBeUndefined();
  expect(stream.mock.results[1]?.value).toHaveBeenCalledOnce();
  act(() => active.onEvent({ event: "result", data: JSON.stringify(change) }));
  const { queryKey } = resultsOptions("Factory", undefined, "matrix");
  expect(asMatrix(queryClient.getQueryData(queryKey)).targetCounts[3]).toEqual({
    succeeded: 2,
  });
  expect(stream).toHaveBeenCalledTimes(2);

  next.open();
  await waitFor(() => expect(result.current.data?.cursor).toBe("next"));
  expect(stream).toHaveBeenCalledTimes(3);
  expect(stream.mock.calls[2]?.[0]).toBe(
    "/ui-api/v1/projects/Next/results/events?since=next",
  );
});
