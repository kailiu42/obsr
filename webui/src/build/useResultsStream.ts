import {
  isCancelledError,
  useQueryClient,
  useSuspenseQuery,
} from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { Schema } from "../api/client";
import { ProblemError } from "../api/problem";
import { resultsOptions } from "../api/queries/results";
import { subscribe } from "../api/sse";

function snapshotOf(
  data: Schema["ResultSummary"] | { rowIndex: ReadonlyMap<string, number> },
) {
  // Summary snapshots are replaced wholesale. Matrix patches preserve the index.
  return "rowIndex" in data ? data.rowIndex : data;
}

function isTemporary(error: unknown) {
  return (
    error instanceof TypeError ||
    (error instanceof ProblemError &&
      (error.status === 408 || error.status === 429 || error.status >= 500))
  );
}

export function useResultsStream(
  project: string,
  pkg?: string,
  view: "summary" | "matrix" = pkg ? "matrix" : "summary",
) {
  const client = useQueryClient();
  const { data, error, isFetching, isPaused } = useSuspenseQuery(
    resultsOptions(project, pkg, view),
  );
  const { cursor } = data;
  const snapshot = snapshotOf(data);
  const controls = useRef<{ snapshot: typeof snapshot; refresh: () => void }>(
    null,
  );
  const [failedSnapshot, setFailedSnapshot] = useState<typeof snapshot>();
  if (failedSnapshot && failedSnapshot !== snapshot)
    setFailedSnapshot(undefined);

  useEffect(() => {
    const options = resultsOptions(project, pkg, view);
    const { queryKey } = options;
    const path = `/ui-api/v1/projects/${encodeURIComponent(project)}/results/events`;
    let since = cursor;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let disconnect: (() => void) | undefined;
    let disposed = false;
    let refreshing = false;
    let canResume = true;

    function closeStream() {
      clearTimeout(timer);
      disconnect?.();
      disconnect = undefined;
    }

    function currentSnapshot() {
      const current = client.getQueryData(queryKey);
      if (current && snapshotOf(current) === snapshot) return current;
    }

    async function fetchSnapshot() {
      if (disposed || refreshing || !currentSnapshot()) return;
      refreshing = true;
      closeStream();
      try {
        // Force a GET for this key, joining any request already in progress.
        void client.invalidateQueries({
          queryKey,
          exact: true,
          refetchType: "none",
        });
        await client.fetchQuery(options);
      } catch (error) {
        if (disposed || !currentSnapshot()) return;
        if (isTemporary(error)) {
          // Applying an SSE patch clears the query error, but isn't a refresh.
          setFailedSnapshot(snapshot);
        } else if (!isCancelledError(error)) {
          return;
        }
        if (canResume) connect();
      } finally {
        refreshing = false;
      }
    }

    function refresh() {
      void fetchSnapshot();
    }

    function reset() {
      // Replaying this cursor would request another reset. Only a successful
      // snapshot (and its new effect) can resume, even after manual retries.
      canResume = false;
      refresh();
    }

    function connect() {
      const search = new URLSearchParams({ since });
      if (pkg) search.set("package", pkg);
      let closed = false;
      const unsubscribe = subscribe(`${path}?${search}`, {
        onFallback() {
          if (!closed) refresh();
        },
        onStop(status) {
          if (closed || !currentSnapshot()) return;
          if (
            status === 204 ||
            status === 401 ||
            status === 403 ||
            status === 404
          ) {
            canResume = false;
            closeStream();
          } else {
            refresh();
          }
        },
        onEvent({ event, data, id }) {
          if (closed) return;
          if (event === "reset") return reset();
          if (event !== "result" && event !== "target") return;
          const current = currentSnapshot();
          if (!current) return;
          if (!("rowIndex" in current)) {
            clearTimeout(timer);
            timer = setTimeout(refresh, 2_000);
            return;
          }

          const change: Schema["ResultEvent"] | Schema["TargetEvent"] =
            JSON.parse(data);
          const column = current.targets.findIndex(
            ({ repository, arch }) =>
              repository === change.repository && arch === change.arch,
          );
          const target = current.targets[column];
          if (!target) return reset();
          if ("state" in change) {
            if (id) since = id;
            if (
              target.state !== change.state ||
              target.dirty !== change.dirty ||
              target.details !== change.details
            ) {
              client.setQueryData(queryKey, {
                ...current,
                targets: current.targets.with(column, change),
              });
            }
            return;
          }

          const index = current.rowIndex.get(change.package);
          if (index === undefined) return reset();
          // The server attaches an ID only at the end of a batch.
          if (id) since = id;
          const row = current.rows[index]!;
          const sameCode = row.codes[column] === change.code;
          const sameDetails = (row.details[column] ?? null) === change.details;
          if (sameCode && sameDetails) return;
          let details = row.details;
          if (!sameDetails) {
            details = { ...details };
            if (change.details === null) delete details[column];
            else details[column] = change.details;
          }
          client.setQueryData(queryKey, {
            ...current,
            rows: current.rows.with(index, {
              ...row,
              codes: sameCode ? row.codes : row.codes.with(column, change.code),
              details,
            }),
          });
        },
      });
      disconnect = () => {
        closed = true;
        unsubscribe();
      };
    }

    controls.current = { snapshot, refresh };
    connect();
    return () => {
      disposed = true;
      controls.current = null;
      closeStream();
    };
  }, [client, cursor, pkg, project, snapshot, view]);

  const isRefreshing = isFetching || isPaused;
  if (error && !isRefreshing && !isTemporary(error)) throw error;
  return {
    data,
    refresh() {
      if (controls.current?.snapshot === snapshot) controls.current.refresh();
    },
    isRefreshing,
    refreshFailed: failedSnapshot === snapshot || Boolean(error),
  };
}
