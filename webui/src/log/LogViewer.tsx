import { elementScroll, useVirtualizer } from "@tanstack/react-virtual";
import {
  ChevronDown,
  ChevronUp,
  Download,
  ExternalLink,
  Pause,
  Play,
} from "lucide-react";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import { logUrl, type LogTarget } from "../api/queries/logs";
import { getBuildStatus } from "../build/status";
import { Button } from "../components/ui/button";
import { logLine, maxLogErrors, type LogBuffer } from "./logBuffer";
import { highlightLogLine } from "./logHighlight";
import type { LiveLog } from "./useLiveLog";
import "../build/build-workflow.css";

const lineHeight = 22;
const scrollEndThreshold = 2;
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
  log: { buffer, job, mode, error },
  exactArchive = false,
}: {
  target: LogTarget;
  log: LiveLog;
  exactArchive?: boolean;
}) {
  const updating =
    mode === "live" || mode === "polling" || mode === "catching-up";
  const [following, setFollowing] = useState(!exactArchive);
  const [highlight, setHighlight] = useState(true);
  const [selection, setSelection] = useState<ErrorSelection | null>(null);
  const jumpPending = useRef(false);
  const viewport = useRef<HTMLDivElement>(null);
  const recoveryFrame = useRef<number | null>(null);
  const writtenScrollTop = useRef<number | null>(null);
  const { count, offset, firstLine, generation, errorLines, tailError } =
    buffer;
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
  const cancelRecovery = useCallback(() => {
    if (recoveryFrame.current === null) return;
    window.cancelAnimationFrame(recoveryFrame.current);
    recoveryFrame.current = null;
  }, []);

  function pauseFollowing() {
    cancelRecovery();
    setFollowing(false);
  }

  const rows = useVirtualizer({
    count,
    getScrollElement: () => viewport.current,
    estimateSize: () => lineHeight,
    getItemKey: rowKey,
    anchorTo: "end",
    followOnAppend: following,
    scrollEndThreshold,
    overscan: 8,
    scrollToFn(top, options, instance) {
      const element = instance.scrollElement;
      const before = element?.scrollTop;
      elementScroll(top, options, instance);
      const after = element?.scrollTop;
      if (after !== undefined && after !== before) {
        writtenScrollTop.current = after;
      }
    },
    onChange(instance, scrolling) {
      if (!scrolling) return;
      // Ignore only the read-back of our last write, not other scrolls
      // delivered in the same frame.
      const ownScroll =
        writtenScrollTop.current === instance.scrollElement?.scrollTop;
      writtenScrollTop.current = null;
      if (
        following &&
        !document.hidden &&
        !ownScroll &&
        instance.scrollDirection === "backward" &&
        !instance.isAtEnd()
      ) {
        pauseFollowing();
      }
    },
  });

  useLayoutEffect(() => {
    if (following && !document.hidden) rows.scrollToEnd();
  }, [rows, following, generation]);

  useLayoutEffect(() => {
    // An append can miss the virtualizer's end anchor if the viewport
    // is already behind. Check the committed geometry, not its last scroll event.
    const element = viewport.current;
    if (
      following &&
      !document.hidden &&
      element &&
      element.scrollHeight - element.clientHeight - element.scrollTop >
        scrollEndThreshold
    ) {
      rows.scrollToEnd();
    }
  }, [rows, following, count, offset]);

  useLayoutEffect(() => {
    if (!following) return;

    function recover() {
      if (document.hidden) {
        cancelRecovery();
      } else if (recoveryFrame.current === null) {
        recoveryFrame.current = window.requestAnimationFrame(() => {
          recoveryFrame.current = null;
          if (!document.hidden) rows.scrollToEnd();
        });
      }
    }

    document.addEventListener("visibilitychange", recover);
    window.addEventListener("focus", recover);
    return () => {
      document.removeEventListener("visibilitychange", recover);
      window.removeEventListener("focus", recover);
      cancelRecovery();
    };
  }, [rows, following, cancelRecovery]);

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
    pauseFollowing();
    setSelection({ generation, line });
  }

  const which = mode === "archived" ? "last" : "current";
  const download = `${logUrl(target)}/download?which=${which}`;
  const status = exactArchive
    ? "Archived output"
    : job.code === "building"
      ? mode === "archived"
        ? "Build finished"
        : "Building"
      : job.code
        ? `Build ${job.code}`
        : "Build status unavailable";
  return (
    <div className="log-viewer">
      <dl className="core-toolbar log-target">
        <div>
          <dt>Repository:</dt>
          <dd>{target.repository}</dd>
        </div>
        <div>
          <dt>Architecture:</dt>
          <dd>{target.arch}</dd>
        </div>
        {job.worker && (
          <div>
            <dt>Worker:</dt>
            <dd>{job.worker}</dd>
          </div>
        )}
      </dl>
      {mode !== "none" && (
        <div className="core-toolbar log-actions">
          {updating && (
            <Button
              type="button"
              variant="outline"
              onClick={() => {
                if (following) {
                  pauseFollowing();
                } else {
                  setSelection(null);
                  setFollowing(true);
                }
              }}
            >
              {following ? (
                <Pause aria-hidden="true" />
              ) : (
                <Play aria-hidden="true" />
              )}
              {following ? "Pause" : "Follow"}
            </Button>
          )}
          <label className="log-highlight-toggle">
            <input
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
            <Button
              type="button"
              variant="outline"
              disabled={previousError === undefined}
              focusableWhenDisabled
              onClick={() => jumpToError(previousError)}
            >
              <ChevronUp aria-hidden="true" />
              Previous error
            </Button>
            <Button
              type="button"
              variant="outline"
              disabled={nextError === undefined}
              focusableWhenDisabled
              onClick={() => jumpToError(nextError)}
            >
              <ChevronDown aria-hidden="true" />
              Next error
            </Button>
          </div>
          {!exactArchive && (
            <>
              <a
                className="body-link log-file-link"
                href={download}
                target="_blank"
                rel="noreferrer"
              >
                <ExternalLink aria-hidden="true" />
                Raw log
              </a>
              <a
                className="body-link log-file-link"
                href={download}
                download={`${target.package}-${target.repository}-${target.arch}.log`}
              >
                <Download aria-hidden="true" />
                Download full log
              </a>
            </>
          )}
        </div>
      )}
      {buffer.truncated && !exactArchive && (
        <p className="core-muted">
          Earlier output is hidden. Download the full log to see it.
        </p>
      )}
      <div
        className="log-status build-status-tone"
        role="status"
        data-code={job.code ?? undefined}
        data-tone={getBuildStatus(job.code ?? "").tone}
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
        {error && <span className="log-stream-error">{error}</span>}
      </div>
      {mode === "none" ? (
        <p className="core-muted">No build log is available for this target.</p>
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
