import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "../client";
import { keys } from "../keys";

export function resultsOptions(
  project: string,
  pkg?: string,
  view: "summary" | "matrix" = pkg ? "matrix" : "summary",
) {
  return queryOptions({
    queryKey: [...keys.results(project), view, pkg] as const,
    async queryFn({ signal }) {
      const snapshot = unwrap(
        await api.GET("/ui-api/v1/projects/{project}/results", {
          params: { path: { project }, query: { view, package: pkg } },
          signal,
        }),
      );
      if (!("rows" in snapshot)) return snapshot;
      // The index belongs to this snapshot, even if its cursor hasn't changed.
      const rowIndex = new Map<string, number>();
      snapshot.rows.forEach((row, i) => rowIndex.set(row.package, i));
      return { ...snapshot, rowIndex };
    },
    staleTime: 30_000,
    retry: false,
    // Stream patches already share unchanged rows; don't walk the full matrix.
    structuralSharing: false,
  });
}
