import { useEffect, useMemo, useState } from "react";
import type { Schema } from "../api/client";
import { ProblemError } from "../api/problem";
import { logUrl, readLog, type LogTarget } from "../api/queries/logs";
import { subscribe } from "../api/sse";
import {
  appendChunk,
  appendSnapshot,
  restartLog,
  type LogBuffer,
} from "./logBuffer";

export type LiveLog = {
  buffer: LogBuffer;
  job: Schema["LogStatus"];
  mode: Schema["LogState"] | "polling" | "catching-up" | "stopped";
  error?: string;
};

export function useLiveLog(
  { project, package: pkg, repository, arch }: LogTarget,
  snapshot: Schema["BuildLog"],
) {
  const initial = useMemo<LiveLog>(
    () => ({
      buffer: appendSnapshot(restartLog(snapshot.attempt), snapshot),
      job: snapshot.job,
      mode: snapshot.state,
    }),
    [snapshot],
  );
  const [stream, setStream] = useState({ initial, log: initial });
  // Drop the previous stream immediately when the snapshot changes.
  if (stream.initial !== initial) setStream({ initial, log: initial });

  useEffect(() => {
    if (initial.mode !== "live") return;
    const target = { project, package: pkg, repository, arch };
    const controller = new AbortController();
    const { signal } = controller;
    let timer: number | undefined;
    let unsubscribe: () => void;
    // Keep the latest cursor synchronously: multiple events and fallback can
    // arrive before React commits the next render.
    let current = initial;
    function update(change: Partial<LiveLog>) {
      current = { ...current, ...change };
      setStream({ initial, log: current });
    }

    function stop(status: number) {
      update({
        mode: "stopped",
        error: `Log updates stopped (HTTP ${status}). Reload to try again.`,
      });
    }

    async function poll(offset: number) {
      try {
        for (;;) {
          const next = await readLog(target, { offset }, signal);
          if (signal.aborted) return;
          const catchingUp = current.mode === "catching-up";
          const newLiveLog =
            next.state === "live" &&
            (catchingUp || next.attempt !== current.buffer.attempt);
          if (newLiveLog && offset !== 0 && next.start_offset !== 0) {
            // The old cursor can land inside the new attempt. Re-read its head.
            update({ buffer: restartLog(next.attempt), job: next.job });
            offset = 0;
            continue;
          }
          const buffer = appendSnapshot(
            catchingUp && next.state === "live"
              ? restartLog(next.attempt)
              : current.buffer,
            next,
            offset,
          );
          const archiveHasMore =
            next.state === "archived" && next.end_offset > next.start_offset;
          update({
            buffer,
            job: next.job,
            mode:
              next.state === "live"
                ? catchingUp
                  ? "live"
                  : "polling"
                : archiveHasMore
                  ? "catching-up"
                  : next.state,
            error: undefined,
          });
          if (next.state === "live") {
            if (catchingUp) follow();
            else timer = window.setTimeout(poll, 2_000, buffer.offset);
            return;
          }
          if (!archiveHasMore) return;
          offset = next.end_offset;
        }
      } catch (error) {
        if (signal.aborted) return;
        if (error instanceof ProblemError && error.status < 500) {
          stop(error.status);
          return;
        }
        update({ error: "Could not update the log. Retrying in 2 seconds." });
        timer = window.setTimeout(poll, 2_000, offset);
      }
    }

    function follow() {
      const search = new URLSearchParams({
        offset: String(current.buffer.offset),
      });
      unsubscribe = subscribe(`${logUrl(target)}/events?${search}`, {
        onEvent({ event, data, id }) {
          if (signal.aborted || current.mode !== "live") return;
          switch (event) {
            case "chunk": {
              const chunk = JSON.parse(data) as Schema["LogChunk"];
              if (
                chunk.attempt !== current.buffer.attempt &&
                chunk.offset !== 0
              ) {
                // An attempt can change between the snapshot and first stream.
                unsubscribe();
                update({ buffer: restartLog(chunk.attempt) });
                follow();
                break;
              }
              // The ID is job:attempt:end. Lossy UTF-8 can change the size of
              // the displayed string, so its encoded length is not a cursor.
              if (!id) throw new Error("Missing build log chunk cursor");
              const end = Number(id.slice(id.lastIndexOf(":") + 1));
              update({
                buffer: appendChunk(current.buffer, chunk, end),
              });
              break;
            }
            case "restart":
              update({
                buffer: restartLog(
                  (JSON.parse(data) as Schema["LogRestart"]).attempt,
                ),
              });
              break;
            case "status":
              update({ job: JSON.parse(data) as Schema["LogStatus"] });
              break;
            case "end": {
              const { offset } = JSON.parse(data) as Schema["LogEnd"];
              unsubscribe();
              update({ mode: "catching-up" });
              void poll(offset);
              break;
            }
          }
        },
        onFallback() {
          update({ mode: "polling" });
          timer = window.setTimeout(poll, 2_000, current.buffer.offset);
        },
        onStop: stop,
      });
    }
    follow();
    return () => {
      unsubscribe();
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [initial, project, pkg, repository, arch]);

  return stream.initial === initial ? stream.log : initial;
}
