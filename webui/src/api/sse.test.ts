import { http, HttpResponse } from "msw";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import { queryClient, sessionExpiredOptions } from "./client";
import { server } from "../test/server";
import { eventStream } from "../test/sse";
import { subscribe } from "./sse";

const path = "/ui-api/v1/events";
const handlers = { onEvent: vi.fn(), onStop: vi.fn(), onFallback: vi.fn() };
let stop: () => void;
beforeEach(() => {
  vi.useFakeTimers();
  vi.clearAllMocks();
});
afterEach(() => {
  stop();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

test("suspends reconnects after a minute hidden and resumes on visibility", async () => {
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(true);
  let requests = 0;
  server.use(
    http.get(path, () => {
      requests++;
      return eventStream(
        new TextEncoder().encode("retry: 40000\ndata: tick\n\n"),
      );
    }),
  );
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(90_000);
  expect(requests).toBe(2);
  hidden.mockReturnValue(false);
  document.dispatchEvent(new Event("visibilitychange"));
  await vi.advanceTimersByTimeAsync(1);
  expect(requests).toBe(3);
});

test("decodes split UTF-8 and resumes from the last event after the requested delay", async () => {
  const ids: (string | null)[] = [];
  const bytes = new TextEncoder().encode(
    "retry: 500\nid: mark\nevent: chunk\ndata: 雪\n\n",
  );
  server.use(
    http.get(path, ({ request }) => {
      ids.push(request.headers.get("Last-Event-ID"));
      return eventStream(bytes.slice(0, -4), bytes.slice(-4));
    }),
  );
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(499);
  expect(handlers.onEvent).toHaveBeenCalledWith({
    id: "mark",
    event: "chunk",
    data: "雪",
  });
  expect(ids).toEqual([null]);
  await vi.advanceTimersByTimeAsync(1);
  expect(ids).toEqual([null, "mark"]);
});

test.each([401, 403, 404])("stops on HTTP %i", async (status) => {
  server.use(http.get(path, () => new HttpResponse(null, { status })));
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(10000);
  expect(handlers.onStop).toHaveBeenCalledExactlyOnceWith(status);
  expect(handlers.onFallback).not.toHaveBeenCalled();
  expect(!!queryClient.getQueryData(sessionExpiredOptions.queryKey)).toBe(
    status === 401,
  );
});

test("falls back once after three failed attempts", async () => {
  let calls = 0;
  server.use(
    http.get(path, () => {
      calls++;
      return new HttpResponse(null, { status: 503 });
    }),
  );
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(10000);
  expect(calls).toBe(3);
  expect(handlers.onFallback).toHaveBeenCalledTimes(1);
});

test("aborts the open request on unsubscribe", async () => {
  const aborted = vi.fn();
  server.use(
    http.get(path, ({ request }) => {
      request.signal.addEventListener("abort", aborted);
      return new HttpResponse(new ReadableStream({}), {
        headers: { "Content-Type": "text/event-stream" },
      });
    }),
  );
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(1);
  stop();
  await vi.advanceTimersByTimeAsync(10000);
  expect(aborted).toHaveBeenCalledTimes(1);
  expect(handlers.onStop).not.toHaveBeenCalled();
});
