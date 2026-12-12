import { EventSourceParserStream } from "eventsource-parser/stream";
import { recordSessionExpired } from "./client";

interface Subscription {
  onEvent(event: { event: string; data: string; id?: string }): void;
  onFallback(): void;
  onStop(status: number): void;
}

export function subscribe(
  url: string,
  { onEvent, onFallback, onStop }: Subscription,
) {
  let lastId = "";
  let failures = 0;
  let retry: number | undefined;
  let reconnect: number | undefined;
  let hideTimer: number | undefined;
  let active: AbortController | undefined;
  let paused = false;
  let stopped = false;

  function disconnect() {
    window.clearTimeout(reconnect);
    active?.abort();
    active = undefined;
  }
  function stop() {
    stopped = true;
    disconnect();
    window.clearTimeout(hideTimer);
    document.removeEventListener("visibilitychange", visibility);
  }
  function visibility() {
    window.clearTimeout(hideTimer);
    if (document.hidden) {
      hideTimer = window.setTimeout(() => {
        paused = true;
        disconnect();
      }, 60_000);
    } else if (paused) {
      paused = false;
      void connect();
    }
  }
  async function connect() {
    const controller = new AbortController();
    active = controller;
    const { signal } = controller;
    let received = false;
    try {
      const headers = new Headers({ Accept: "text/event-stream" });
      if (lastId) headers.set("Last-Event-ID", lastId);
      const response = await fetch(new URL(url, window.location.origin), {
        signal,
        headers,
        mode: "same-origin",
        credentials: "same-origin",
        redirect: "error",
        cache: "no-store",
      });
      if (signal.aborted) return;
      if (
        response.status === 204 ||
        (response.status >= 400 && response.status < 500)
      ) {
        stop();
        if (response.status === 401) recordSessionExpired(true);
        onStop(response.status);
        return;
      }
      if (
        response.ok &&
        response.body &&
        response.headers.get("content-type")?.split(";")[0]?.trim() ===
          "text/event-stream"
      ) {
        const stream = response.body
          .pipeThrough(new TextDecoderStream())
          .pipeThrough(
            new EventSourceParserStream({
              onRetry(ms) {
                retry = ms;
              },
              onId(id) {
                lastId = id;
              },
            }),
          );
        const reader = stream.getReader();
        try {
          while (!signal.aborted) {
            const { done, value } = await reader.read();
            if (done || signal.aborted) break;
            onEvent({
              event: value.event ?? "message",
              data: value.data,
              id: value.id,
            });
            received = true;
            failures = 0;
          }
        } finally {
          reader.releaseLock();
        }
      }
    } catch (error) {
      if (signal.aborted) return;
      // Fetch and stream readers reject with TypeError on a broken connection.
      if (!(error instanceof TypeError)) {
        stop();
        onFallback();
        return;
      }
    }
    if (signal.aborted || stopped) return;
    controller.abort();
    if (!received && ++failures >= 3) {
      stop();
      onFallback();
      return;
    }
    const backoff = 1000 * 2 ** Math.max(0, failures - 1);
    reconnect = window.setTimeout(
      connect,
      retry ?? Math.min(30_000, backoff * (1 + Math.random() * 0.2)),
    );
  }
  document.addEventListener("visibilitychange", visibility);
  visibility();
  void connect();
  return stop;
}
