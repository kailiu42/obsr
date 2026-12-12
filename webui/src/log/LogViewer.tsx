import { useVirtualizer } from "@tanstack/react-virtual";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { Schema } from "../api/client";
import { logUrl, type LogTarget } from "../api/queries/logs";
import { logLine } from "./logBuffer";
import { useLiveLog } from "./useLiveLog";

const lineHeight = 22;

export function LogViewer({
  target,
  snapshot,
}: {
  target: LogTarget;
  snapshot: Schema["BuildLog"];
}) {
  const { buffer, job, mode, error } = useLiveLog(target, snapshot);
  const updating =
    mode === "live" || mode === "polling" || mode === "catching-up";
  const [following, setFollowing] = useState(true);
  const viewport = useRef<HTMLDivElement>(null);
  const { firstLine } = buffer;
  const rowKey = useCallback((index: number) => firstLine + index, [firstLine]);
  const rows = useVirtualizer({
    count: buffer.count,
    getScrollElement: () => viewport.current,
    estimateSize: () => lineHeight,
    getItemKey: rowKey,
    anchorTo: "end",
    followOnAppend: following,
    scrollEndThreshold: 2,
    overscan: 8,
    onChange(instance, scrolling) {
      if (
        scrolling &&
        instance.scrollDirection === "backward" &&
        !instance.isAtEnd()
      ) {
        setFollowing(false);
      }
    },
  });

  useLayoutEffect(() => {
    if (following) rows.scrollToEnd();
  }, [rows, following, buffer.attempt]);

  const download = `${logUrl(target)}/download?which=last`;
  const status =
    job.code === "building"
      ? mode === "archived"
        ? "Build finished"
        : "Building"
      : job.code
        ? `Build ${job.code}`
        : "Build status unavailable";

  return (
    <div className="live-build-log">
      <div className="page-actions">
        <span>
          <strong>Repository:</strong> {target.repository}
        </span>
        <span>
          <strong>Architecture:</strong> {target.arch}
        </span>
        {job.worker && (
          <span>
            <strong>Worker:</strong> {job.worker}
          </span>
        )}
      </div>
      {mode !== "none" && (
        <div className="page-actions log-actions">
          {updating && (
            <button
              type="button"
              className="btn btn-sm btn-secondary"
              onClick={() => setFollowing(!following)}
            >
              {following ? "Pause" : "Follow"}
            </button>
          )}
          <a href={download} target="_blank" rel="noreferrer">
            Raw log
          </a>
          <a
            href={download}
            download={`${target.package}-${target.repository}-${target.arch}.log`}
          >
            Download full log
          </a>
        </div>
      )}
      {buffer.truncated && (
        <p>Earlier output is hidden. Download the full log to see it.</p>
      )}
      <div
        className="log-status"
        role="status"
        data-code={job.code ?? undefined}
      >
        <strong>{status}</strong>
        {job.details && <span>{job.details}</span>}
        {updating && !following && <span>Following paused</span>}
        {mode === "polling" && <span>Polling every 2 seconds</span>}
        {mode === "catching-up" && <span>Reading archived output</span>}
        {error && <span>{error}</span>}
      </div>
      {mode === "none" ? (
        <p>No build log is available for this target.</p>
      ) : (
        <div
          className="log-viewport"
          role="log"
          aria-label="Build output"
          aria-live="off"
          tabIndex={0}
          ref={viewport}
        >
          <div className="log-lines" style={{ height: rows.getTotalSize() }}>
            {rows.getVirtualItems().map((row) => (
              <div
                key={row.key}
                className="log-line"
                style={{
                  transform: `translateY(${row.start}px)`,
                  lineHeight: `${row.size}px`,
                }}
              >
                {logLine(buffer, row.index)}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
