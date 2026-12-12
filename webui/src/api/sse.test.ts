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

test("reconnects with the last event ID after three keepalive-only streams close", async () => {
  vi.spyOn(Math, "random").mockReturnValue(0);
  const ids: (string | null)[] = [];
  const encoder = new TextEncoder();
  const event = encoder.encode("id: mark\ndata: tick\n\n");
  const ping = encoder.encode(": ping\n\n");
  server.use(
    http.get(path, ({ request }) => {
      ids.push(request.headers.get("Last-Event-ID"));
      return eventStream(ids.length === 1 ? event : ping);
    }),
  );
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(4_000);
  expect(ids).toEqual([null, "mark", "mark", "mark", "mark"]);
  expect(handlers.onEvent).toHaveBeenCalledExactlyOnceWith({
    event: "message",
    data: "tick",
    id: "mark",
  });
  expect(handlers.onFallback).not.toHaveBeenCalled();
  expect(handlers.onStop).not.toHaveBeenCalled();
});

test("a comment resets the failure count after empty streams", async () => {
  vi.spyOn(Math, "random").mockReturnValue(0);
  let calls = 0;
  const comment = new TextEncoder().encode(":\n\n");
  server.use(
    http.get(path, () =>
      ++calls === 3 ? eventStream(comment) : eventStream(),
    ),
  );
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(6_999);
  expect(calls).toBe(5);
  expect(handlers.onFallback).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1);
  expect(calls).toBe(6);
  expect(handlers.onFallback).toHaveBeenCalledTimes(1);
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

test.each([
  { label: "empty streams", response: () => eventStream() },
  {
    label: "HTTP 429 responses",
    response: () => new HttpResponse(null, { status: 429 }),
  },
  {
    label: "HTTP 503 responses",
    response: () => new HttpResponse(null, { status: 503 }),
  },
])("falls back once after three $label", async ({ response }) => {
  let calls = 0;
  server.use(
    http.get(path, () => {
      calls++;
      return response();
    }),
  );
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(10000);
  expect(calls).toBe(3);
  expect(handlers.onFallback).toHaveBeenCalledTimes(1);
  expect(handlers.onStop).not.toHaveBeenCalled();
});

test.each([
  { status: 429, header: "3", delay: 3_000 },
  { status: 503, header: "3", delay: 3_000 },
  { status: 429, header: "120", delay: 30_000 },
  { status: 503, header: "1", delay: 1_125 },
  { status: 503, header: "3.5", delay: 1_125 },
  { status: 500, header: "3", delay: 1_125 },
])(
  "waits $delay ms after HTTP $status with Retry-After: $header",
  async ({ status, header, delay }) => {
    vi.spyOn(Math, "random").mockReturnValue(0.625);
    let calls = 0;
    server.use(
      http.get(path, () => {
        const headers = ++calls === 1 ? { "Retry-After": header } : undefined;
        return new HttpResponse(null, { status, headers });
      }),
    );
    stop = subscribe(path, handlers);
    await vi.advanceTimersByTimeAsync(delay - 1);
    expect(calls).toBe(1);
    expect(handlers.onStop).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(calls).toBe(2);

    // The first response's Retry-After does not replace the backoff.
    await vi.advanceTimersByTimeAsync(2_249);
    expect(calls).toBe(2);
    expect(handlers.onFallback).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(calls).toBe(3);
    expect(handlers.onFallback).toHaveBeenCalledTimes(1);
  },
);

test("respects the final Retry-After before fallback can resubscribe", async () => {
  server.use(
    http.get(
      path,
      () =>
        new HttpResponse(null, {
          status: 503,
          headers: { "Retry-After": "3" },
        }),
    ),
  );
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(8_999);
  expect(handlers.onFallback).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(1);
  expect(handlers.onFallback).toHaveBeenCalledTimes(1);
});

test("does not shorten the SSE retry interval for a smaller Retry-After", async () => {
  let calls = 0;
  const stream = new TextEncoder().encode("retry: 4000\n: ping\n\n");
  server.use(
    http.get(path, () =>
      ++calls === 2
        ? new HttpResponse(null, {
            status: 503,
            headers: { "Retry-After": "3" },
          })
        : eventStream(stream),
    ),
  );
  stop = subscribe(path, handlers);
  await vi.advanceTimersByTimeAsync(7_999);
  expect(calls).toBe(2);
  await vi.advanceTimersByTimeAsync(1);
  expect(calls).toBe(3);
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
