import { useQueryClient, useSuspenseQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import type { Schema } from "../api/draft";
import { resultsOptions } from "../api/queries/results";
import { subscribe } from "../api/sse";

export function useResultsStream(
  project: string,
  pkg?: string,
  view: "summary" | "matrix" = pkg ? "matrix" : "summary",
) {
  const client = useQueryClient();
  const { data, error, isFetching } = useSuspenseQuery(
    resultsOptions(project, pkg, view),
  );
  const { cursor, rowIndex } = data;

  useEffect(() => {
    const { queryKey } = resultsOptions(project, pkg, view);
    const search = new URLSearchParams({ since: cursor });
    if (pkg) search.set("package", pkg);
    const url = `/ui-api/v1/projects/${encodeURIComponent(project)}/results/events?${search}`;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let closed = false;

    function close() {
      if (closed) return;
      closed = true;
      clearTimeout(timer);
      unsubscribe();
    }

    function refresh() {
      if (closed || client.getQueryData(queryKey)?.rowIndex !== rowIndex)
        return;
      close();
      void client.invalidateQueries({ queryKey, exact: true });
    }

    const unsubscribe = subscribe(url, {
      onFallback: refresh,
      onStop(status) {
        if (
          status === 204 ||
          status === 401 ||
          status === 403 ||
          status === 404
        )
          close();
        else refresh();
      },
      onEvent({ event, data }) {
        if (closed) return;
        if (event === "reset") return refresh();
        if (event !== "result" && event !== "target") return;
        const current = client.getQueryData(queryKey);
        if (current?.rowIndex !== rowIndex) return;
        if (view === "summary") {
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
        if (!target) return refresh();
        if ("state" in change) {
          if (target.state !== change.state) {
            client.setQueryData(queryKey, {
              ...current,
              targets: current.targets.with(column, {
                ...target,
                state: change.state,
              }),
            });
          }
          return;
        }

        const index = rowIndex.get(change.package);
        if (index === undefined) return refresh();
        const row = current.rows[index]!;
        if (
          row.codes[column] === change.code &&
          row.details?.[column] === change.details
        )
          return;
        let details = row.details;
        if (details?.[column] !== change.details) {
          details = { ...details };
          if (change.details === undefined) delete details[column];
          else details[column] = change.details;
        }
        client.setQueryData(queryKey, {
          ...current,
          rows: current.rows.with(index, {
            ...row,
            codes: row.codes.with(column, change.code),
            details,
          }),
        });
      },
    });
    return close;
  }, [client, cursor, pkg, project, rowIndex, view]);

  if (error && !isFetching) throw error;
  return data;
}
