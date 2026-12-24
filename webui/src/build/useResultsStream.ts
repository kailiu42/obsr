import {
  isCancelledError,
  useQuery,
  useQueryClient,
  useSuspenseQuery,
} from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import type { Schema } from "../api/client";
import { ProblemError } from "../api/problem";
import { resultsOptions, type ResultsSnapshot } from "../api/queries/results";
import { subscribe } from "../api/sse";

function snapshotOf(data: ResultsSnapshot) {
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
  const { data, error, isFetching, isPaused } = useSuspenseQuery(
    resultsOptions(project, pkg, view),
  );
  const stream = useResultsSubscription(project, pkg, view, data);
  const isRefreshing = isFetching || isPaused;
  if (error && !isRefreshing && !isTemporary(error)) throw error;
  return {
    data,
    refresh: stream.refresh,
    isRefreshing,
    refreshFailed: stream.refreshFailed || Boolean(error),
  };
}

export function useProjectResultsStream(project: string, enabled: boolean) {
  const query = useQuery({
    ...resultsOptions(project, undefined, "matrix"),
    enabled,
    throwOnError: false,
  });
  const data = query.data && "rowIndex" in query.data ? query.data : undefined;
  const stream = useResultsSubscription(
    project,
    undefined,
    "matrix",
    data,
    enabled,
  );
  return {
    data,
    refresh() {
      if (!enabled) return;
      if (data) stream.refresh();
      else void query.refetch({ cancelRefetch: false });
    },
    isRefreshing: query.isFetching || query.isPaused,
    refreshFailed: stream.refreshFailed || Boolean(query.error),
  };
}

function useResultsSubscription(
  project: string,
  pkg: string | undefined,
  view: "summary" | "matrix",
  data: ResultsSnapshot | undefined,
  enabled = true,
) {
  const client = useQueryClient();
  const cursor = data?.cursor;
  const snapshot = data && snapshotOf(data);
  const controls = useRef<{
    snapshot: NonNullable<typeof snapshot>;
    refresh: () => void;
  }>(null);
  const [failedSnapshot, setFailedSnapshot] = useState<typeof snapshot>();
  const resetSnapshot = useRef<NonNullable<typeof snapshot>>(null);
  if (failedSnapshot && failedSnapshot !== snapshot)
    setFailedSnapshot(undefined);

  useEffect(() => {
    if (!enabled || !snapshot || cursor === undefined) return;
    const identity = snapshot;
    const options = resultsOptions(project, pkg, view);
    const { queryKey } = options;
    const path = `/ui-api/v1/projects/${encodeURIComponent(project)}/results/events`;
    let since = cursor;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let disconnect: (() => void) | undefined;
    let disposed = false;
    let refreshing = false;
    let canResume = resetSnapshot.current !== identity;
    if (canResume) resetSnapshot.current = null;

    function closeStream() {
      clearTimeout(timer);
      disconnect?.();
      disconnect = undefined;
    }

    function currentSnapshot() {
      const current = client.getQueryData(queryKey);
      if (current && snapshotOf(current) === identity) return current;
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
          setFailedSnapshot(identity);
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
      resetSnapshot.current = identity;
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
          const previousCode = row.codes[column];
          const sameCode = previousCode === change.code;
          const sameDetails = (row.details[column] ?? null) === change.details;
          if (sameCode && sameDetails) return;
          let details = row.details;
          if (!sameDetails) {
            details = { ...details };
            if (change.details === null) delete details[column];
            else details[column] = change.details;
          }
          let targetCounts = current.targetCounts;
          if (!sameCode) {
            const counts = Object.assign(
              Object.create(null) as Record<string, number>,
              targetCounts[column],
            );
            if (previousCode) {
              const remaining = counts[previousCode]! - 1;
              if (remaining === 0) delete counts[previousCode];
              else counts[previousCode] = remaining;
            }
            if (change.code)
              counts[change.code] = (counts[change.code] ?? 0) + 1;
            targetCounts = targetCounts.with(column, counts);
          }
          client.setQueryData(queryKey, {
            ...current,
            targetCounts,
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

    controls.current = { snapshot: identity, refresh };
    if (canResume) connect();
    return () => {
      disposed = true;
      controls.current = null;
      closeStream();
    };
  }, [client, cursor, enabled, pkg, project, snapshot, view]);

  return {
    refresh() {
      const active = controls.current;
      if (enabled && active && active.snapshot === snapshot) active.refresh();
    },
    refreshFailed: Boolean(failedSnapshot && failedSnapshot === snapshot),
  };
}
