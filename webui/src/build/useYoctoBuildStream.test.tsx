import { act, renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import type { Schema } from "../api/client";
import * as sse from "../api/sse";
import { useYoctoBuildStream } from "./useYoctoBuildStream";

const target = { project: "Factory", repository: "testing", arch: "x86_64" };
const snapshot = {
  plan_id: 7,
  generation: 11,
  dispatched: true,
  cache: { hits: 6, queries: 8, ratio: 0.75 },
  jobs: [
    {
      job_id: 2,
      attempt: 1,
      state: "building",
      cancel_requested: false,
      progress: { unit: "recipe", sequence: 2, completed: 2, total: 4 },
    },
  ],
} satisfies Schema["YoctoBuildSnapshot"];
const settled = { ...snapshot, cache: null, jobs: [] };

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

async function start() {
  vi.useFakeTimers();
  const fetch = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () => Response.json(snapshot));
  const stop = vi.fn();
  const subscribe = vi.spyOn(sse, "subscribe").mockReturnValue(stop);
  const invalidate = vi.fn();
  const hook = renderHook(
    ({ selection, session }) =>
      useYoctoBuildStream(selection, session, invalidate),
    {
      initialProps: {
        selection: { ...target, plan: 7 },
        session: "session-one",
      },
    },
  );
  await act(async () => {});
  const [url, callbacks] = subscribe.mock.calls[0]!;
  return {
    ...hook,
    fetch,
    stop,
    subscribe,
    callbacks,
    url,
    invalidate,
    emit(next: Schema["YoctoBuildSnapshot"]) {
      act(() =>
        callbacks.onEvent({ event: "snapshot", data: JSON.stringify(next) }),
      );
    },
  };
}

it("loads the selected plan and fully replaces its jobs and cache from SSE", async () => {
  const { result, fetch, url, emit, invalidate } = await start();
  const request = fetch.mock.calls[0]?.[0] as Request;
  expect(new URL(request.url).searchParams.get("plan")).toBe("7");
  expect(new URL(url, location.origin).searchParams.get("plan")).toBe("7");
  expect(result.current.snapshot).toEqual(snapshot);
  emit(snapshot);
  invalidate.mockClear();
  emit(settled);
  expect(result.current.snapshot).toEqual(settled);
  expect(result.current.status).toBe("live");
  expect(invalidate).toHaveBeenCalledOnce();
});

it("does not refetch dependent resources for counter-only updates", async () => {
  const { result, emit, invalidate } = await start();
  emit(snapshot);
  invalidate.mockClear();
  const job = snapshot.jobs[0]!;
  const next = {
    ...snapshot,
    jobs: [
      { ...job, progress: { ...job.progress, sequence: 3, completed: 3 } },
    ],
  };
  emit(next);
  expect(result.current.snapshot).toEqual(next);
  expect(invalidate).not.toHaveBeenCalled();
});

function deferredResponse() {
  let resolve!: (response: Response) => void;
  const promise = new Promise<Response>((done) => {
    resolve = done;
  });
  return { promise, resolve };
}

it("polls one request at a time after a cut and discards a late poll after recovery", async () => {
  const { result, fetch, callbacks, emit, invalidate } = await start();
  emit(snapshot);
  const pending = deferredResponse();
  fetch.mockImplementationOnce(() => pending.promise);
  invalidate.mockClear();
  await act(async () => callbacks.onDisconnect?.());
  expect(result.current.status).toBe("polling");
  const poll = fetch.mock.calls[1]?.[0] as Request;
  await act(() => vi.advanceTimersByTimeAsync(10_000));
  expect(fetch).toHaveBeenCalledTimes(2);

  // Even an identical first frame after a gap reconciles dependent queries.
  emit(snapshot);
  expect(poll.signal.aborted).toBe(true);
  expect(invalidate).toHaveBeenCalledOnce();
  await act(async () => {
    pending.resolve(Response.json(settled));
    await vi.advanceTimersByTimeAsync(10_000);
  });
  expect(result.current.status).toBe("live");
  expect(result.current.snapshot).toEqual(snapshot);
  expect(fetch).toHaveBeenCalledTimes(2);
});

it("continues polling through SSE fallback then re-subscribes", async () => {
  const { result, fetch, callbacks, subscribe } = await start();
  fetch.mockImplementation(async () => Response.json(settled));
  await act(async () => callbacks.onFallback());
  expect(result.current.snapshot).toEqual(settled);
  expect(result.current.status).toBe("polling");
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(subscribe).toHaveBeenCalledTimes(2);
  expect(fetch).toHaveBeenCalledTimes(3);
});

it.each([403, 404])(
  "drops stale state and stops retrying after HTTP %i",
  async (code) => {
    const { result, fetch, callbacks, emit, invalidate, subscribe, stop } =
      await start();
    emit(snapshot);
    invalidate.mockClear();
    if (code === 403) {
      act(() => callbacks.onStop(code));
    } else {
      fetch.mockResolvedValueOnce(new Response(null, { status: code }));
      await act(async () => callbacks.onDisconnect?.());
    }
    expect(result.current.snapshot).toBeUndefined();
    expect(result.current.status).toBe("unavailable");
    expect(result.current.error).toMatchObject({ status: code });
    expect(invalidate).toHaveBeenCalledOnce();
    expect(stop).toHaveBeenCalledOnce();
    const requests = fetch.mock.calls.length;
    await act(() => vi.advanceTimersByTimeAsync(20_000));
    expect(fetch).toHaveBeenCalledTimes(requests);
    expect(subscribe).toHaveBeenCalledOnce();
  },
);

it.each([
  {
    selection: { ...target, repository: "other", plan: 7 },
    session: "session-one",
  },
  { selection: { ...target, plan: 9 }, session: "session-one" },
  { selection: { ...target, plan: 7 }, session: "session-two" },
])("cancels the old stream and request on a change to %j", async (props) => {
  const { result, fetch, callbacks, emit, rerender, stop, unmount } =
    await start();
  const old = deferredResponse();
  const next = deferredResponse();
  fetch.mockImplementationOnce(() => old.promise);
  fetch.mockImplementationOnce(() => next.promise);
  await act(async () => callbacks.onDisconnect?.());
  const oldRequest = fetch.mock.calls[1]?.[0] as Request;
  await act(async () => rerender(props));
  expect(stop).toHaveBeenCalledOnce();
  expect(oldRequest.signal.aborted).toBe(true);
  expect(result.current.snapshot).toBeUndefined();
  emit(snapshot);
  await act(async () => old.resolve(Response.json(snapshot)));
  expect(result.current.snapshot).toBeUndefined();

  const nextRequest = fetch.mock.calls[2]?.[0] as Request;
  unmount();
  expect(nextRequest.signal.aborted).toBe(true);
  await act(async () => next.resolve(Response.json(snapshot)));
});
