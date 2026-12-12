import { QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { afterEach, expect, it, vi } from "vitest";
import { queryClient } from "../api/client";
import type { Schema } from "../api/draft";
import { resultsOptions } from "../api/queries/results";
import * as sse from "../api/sse";
import { matrix, summary } from "../test/fixtures/p1";
import { server } from "../test/server";
import { useResultsStream } from "./useResultsStream";

const path = "/ui-api/v1/projects/Factory/results";
const target = { repository: "testing", arch: "aarch64" };
const change = {
  ...target,
  package: "hello",
  code: "failed",
} satisfies Schema["ResultEvent"];
const snapshot = { ...matrix, rows: matrix.rows.slice(0, 2) };

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

async function start(view: "matrix" | "summary" = "matrix") {
  const stream = vi.spyOn(sse, "subscribe").mockImplementation(() => vi.fn());
  const options = resultsOptions("Factory", undefined, view);
  const initial = await queryClient.fetchQuery(options);
  const { result } = renderHook(
    () => useResultsStream("Factory", undefined, view),
    {
      wrapper: ({ children }) => (
        <QueryClientProvider client={queryClient}>
          {children}
        </QueryClientProvider>
      ),
    },
  );
  const [url, callbacks] = stream.mock.calls[0]!;
  expect(new URL(url, location.origin).searchParams.get("since")).toBe(
    initial.cursor,
  );
  return { stream, callbacks, result, initial, queryKey: options.queryKey };
}

it("patches a non-first cell and its details without replacing other rows or targets", async () => {
  server.use(http.get(path, () => HttpResponse.json(snapshot)));
  const { initial, callbacks, result } = await start();
  act(() => {
    callbacks.onEvent({
      event: "result",
      data: JSON.stringify({ ...change, details: "Build failed" }),
    });
  });
  await waitFor(() =>
    expect(result.current.rows[0]?.details).toEqual({ 3: "Build failed" }),
  );
  expect(result.current.rows[0]?.codes).toEqual([
    "building",
    "succeeded",
    "succeeded",
    "failed",
  ]);
  expect(result.current.rows[1]).toBe(initial.rows[1]);
  expect(result.current.targets).toBe(initial.targets);
  expect(initial.rows[0]?.codes[3]).toBe("succeeded");

  act(() => {
    callbacks.onEvent({
      event: "result",
      data: JSON.stringify({ ...change, code: "building" }),
    });
    callbacks.onEvent({
      event: "target",
      data: JSON.stringify({ ...target, state: "publishing" }),
    });
  });
  await waitFor(() =>
    expect(result.current.targets[3]?.state).toBe("publishing"),
  );
  expect(result.current.targets[0]).toBe(initial.targets[0]);
  expect(result.current.rows[0]?.codes[3]).toBe("building");
  expect(result.current.rows[0]?.details?.[3]).toBeUndefined();
});

it.each(["unknown package", "reset", "fallback"])(
  "replaces the snapshot after %s and resumes from the new cursor",
  async (reason) => {
    let reads = 0;
    server.use(
      http.get(path, () =>
        HttpResponse.json({ ...snapshot, cursor: `watermark+${++reads}` }),
      ),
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
    await waitFor(() => expect(result.current.cursor).toBe("watermark+2"));
    const url = new URL(stream.mock.calls[1]![0], location.origin);
    expect(url.searchParams.get("since")).toBe("watermark+2");
    expect(stream.mock.results[0]?.value).toHaveBeenCalledOnce();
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
  expect(next?.rows[0]?.codes[3]).toBe("succeeded");
});

it("refreshes summary counts only after two quiet seconds across target and result events", async () => {
  let reads = 0;
  server.use(
    http.get(path, () => {
      reads++;
      return HttpResponse.json({
        ...summary,
        targets: [{ ...target, state: "building", counts: { failed: reads } }],
      } satisfies Schema["Results"]);
    }),
  );
  const { callbacks, result } = await start("summary");
  vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
  const invalidate = vi.spyOn(queryClient, "invalidateQueries");
  await act(async () => {
    callbacks.onEvent({ event: "result", data: JSON.stringify(change) });
    await vi.advanceTimersByTimeAsync(1_000);
    callbacks.onEvent({
      event: "target",
      data: JSON.stringify({ ...target, state: "published" }),
    });
    await vi.advanceTimersByTimeAsync(1_999);
    expect(invalidate).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(invalidate).toHaveBeenCalledOnce();
    await invalidate.mock.results[0]?.value;
    await vi.advanceTimersByTimeAsync(1);
  });
  vi.useRealTimers();
  await waitFor(() =>
    expect(result.current.targets[0]?.counts?.failed).toBe(2),
  );
});
