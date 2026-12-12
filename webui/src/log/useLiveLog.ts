import { useEffect, useMemo, useState } from "react";
import type { Schema } from "../api/draft";
import { ProblemError } from "../api/problem";
import { logUrl, readLog, type LogTarget } from "../api/queries/logs";
import { subscribe } from "../api/sse";
import {
  appendChunk,
  appendSnapshot,
  restartLog,
  type LogBuffer,
} from "./logBuffer";

type LiveLog = {
  buffer: LogBuffer;
  job: Schema["Job"];
  mode: Schema["Log"]["state"] | "polling" | "stopped";
  error?: string;
};

export function useLiveLog(
  { project, package: pkg, repository, arch }: LogTarget,
  snapshot: Schema["Log"],
) {
  const initial = useMemo<LiveLog>(
    () => ({
      buffer: appendSnapshot(restartLog(snapshot.attempt), snapshot),
      job: snapshot.job,
      mode: snapshot.state,
    }),
    [snapshot],
  );
  const [log, setLog] = useState(initial);

  useEffect(() => {
    if (initial.mode !== "live") return;
    const target = { project, package: pkg, repository, arch };
    const controller = new AbortController();
    let timer: number | undefined;
    // Keep the latest cursor synchronously: multiple events and fallback can
    // arrive before React commits the next render.
    let current = initial;
    function update(change: Partial<LiveLog>) {
      current = { ...current, ...change };
      setLog(current);
    }

    function stop(status: number) {
      update({
        mode: "stopped",
        error: `Log updates stopped (HTTP ${status}). Reload to try again.`,
      });
    }

    async function poll() {
      try {
        const next = await readLog(
          target,
          { offset: current.buffer.offset },
          controller.signal,
        );
        if (controller.signal.aborted) return;
        update({
          buffer: appendSnapshot(current.buffer, next),
          job: next.job,
          mode: next.state === "live" ? "polling" : next.state,
          error: undefined,
        });
      } catch (error) {
        if (controller.signal.aborted) return;
        if (error instanceof ProblemError && error.status < 500) {
          stop(error.status);
          return;
        }
        update({ error: "Could not update the log. Retrying in 2 seconds." });
      }
      if (current.mode === "polling") timer = window.setTimeout(poll, 2_000);
    }

    const unsubscribe = subscribe(
      `${logUrl(target)}/events?offset=${initial.buffer.offset}`,
      {
        onEvent({ event, data }) {
          if (controller.signal.aborted || current.mode !== "live") return;
          switch (event) {
            case "chunk":
              update({
                buffer: appendChunk(
                  current.buffer,
                  JSON.parse(data) as Schema["Chunk"],
                ),
              });
              break;
            case "restart":
              update({
                buffer: restartLog(
                  (JSON.parse(data) as { attempt: string }).attempt,
                ),
                job: { code: "building", details: "" },
              });
              break;
            case "status":
              update({ job: JSON.parse(data) as Schema["Job"] });
              break;
            case "end":
              unsubscribe();
              update({ mode: "archived" });
              break;
          }
        },
        onFallback() {
          unsubscribe();
          update({ mode: "polling" });
          timer = window.setTimeout(poll, 2_000);
        },
        onStop: stop,
      },
    );
    return () => {
      unsubscribe();
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [initial, project, pkg, repository, arch]);

  return log;
}
