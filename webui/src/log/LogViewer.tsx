import { useVirtualizer } from "@tanstack/react-virtual";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { Schema } from "../api/client";
import { logUrl, type LogTarget } from "../api/queries/logs";
import { logLine, maxLogErrors, type LogBuffer } from "./logBuffer";
import { highlightLogLine } from "./logHighlight";
import { useLiveLog } from "./useLiveLog";

const lineHeight = 22;
type ErrorSelection = { generation: LogBuffer["generation"]; line: number };

function renderLine(line: string, highlight: boolean) {
  const output = highlight ? highlightLogLine(line) : line;
  if (typeof output === "string") return output;
  return output.map(({ text, tone, bold }, index) =>
    tone || bold ? (
      <span
        key={index}
        className={`${tone ? `log-token-${tone}` : ""}${bold ? " log-token-bold" : ""}`}
      >
        {text}
      </span>
    ) : (
      text
    ),
  );
}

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
  const [highlight, setHighlight] = useState(true);
  const [selection, setSelection] = useState<ErrorSelection | null>(null);
  const jumpPending = useRef(false);
  const viewport = useRef<HTMLDivElement>(null);
  const { firstLine, generation, errorLines, tailError } = buffer;
  const errors = useMemo(
    () =>
      tailError === null
        ? errorLines
        : [
            ...errorLines.slice(errorLines.length === maxLogErrors ? 1 : 0),
            tailError,
          ],
    [errorLines, tailError],
  );
  const selected =
    selection?.generation === generation ? errors.indexOf(selection.line) : -1;
  if (selection && selected === -1) setSelection(null);
  const selectedLine = errors[selected];
  const previousError = selected === -1 ? errors.at(-1) : errors[selected - 1];
  const nextError = errors[selected + 1];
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
  }, [rows, following, generation]);

  useLayoutEffect(() => {
    if (!jumpPending.current) return;
    jumpPending.current = false;
    if (!following && selectedLine !== undefined) {
      rows.scrollToIndex(selectedLine - firstLine, { align: "center" });
    }
  }, [rows, following, selection, selectedLine, firstLine]);

  function jumpToError(line: number | undefined) {
    if (line === undefined) return;
    jumpPending.current = true;
    // Let the virtualizer commit followOnAppend=false before starting the jump.
    setFollowing(false);
    setSelection({ generation, line });
  }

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
              onClick={() => {
                if (!following) setSelection(null);
                setFollowing(!following);
              }}
            >
              {following ? "Pause" : "Follow"}
            </button>
          )}
          <label className="log-highlight-toggle">
            <input
              className="form-check-input m-0"
              type="checkbox"
              checked={highlight}
              onChange={(event) => setHighlight(event.currentTarget.checked)}
            />
            Highlight log
          </label>
          <div
            className="log-error-actions"
            role="group"
            aria-label="Jump to a build error"
          >
            <button
              type="button"
              className={`btn btn-sm btn-outline-secondary${previousError === undefined ? " disabled" : ""}`}
              aria-disabled={previousError === undefined}
              onClick={() => jumpToError(previousError)}
            >
              Previous error
            </button>
            <button
              type="button"
              className={`btn btn-sm btn-outline-secondary${nextError === undefined ? " disabled" : ""}`}
              aria-disabled={nextError === undefined}
              onClick={() => jumpToError(nextError)}
            >
              Next error
            </button>
          </div>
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
        {selected !== -1 && (
          <span>
            Error {selected + 1} of {errors.length}
          </span>
        )}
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
                data-error-selected={
                  firstLine + row.index === selectedLine || undefined
                }
                style={{
                  transform: `translateY(${row.start}px)`,
                  lineHeight: `${row.size}px`,
                }}
              >
                {renderLine(logLine(buffer, row.index), highlight)}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
