import { queryOptions } from "@tanstack/react-query";
import { api, type Schema, unwrap } from "../client";
import { keys } from "../keys";

export type ResultsSnapshot =
  | Schema["ResultSummary"]
  | (Schema["ResultMatrix"] & {
      rowIndex: Map<string, number>;
      targetCounts: Record<string, number>[];
    });

export function resultsOptions(
  project: string,
  pkg?: string,
  view: "summary" | "matrix" = pkg ? "matrix" : "summary",
) {
  return queryOptions({
    queryKey: [...keys.results(project), view, pkg] as const,
    async queryFn({ signal }): Promise<ResultsSnapshot> {
      const snapshot = unwrap(
        await api.GET("/ui-api/v1/projects/{project}/results", {
          params: { path: { project }, query: { view, package: pkg } },
          signal,
        }),
      );
      if (!("rows" in snapshot)) return snapshot;
      // The index belongs to this snapshot, even if its cursor hasn't changed.
      const rowIndex = new Map<string, number>();
      // Unknown codes can have the same names as properties on Object.prototype.
      const targetCounts = snapshot.targets.map(
        () => Object.create(null) as Record<string, number>,
      );
      snapshot.rows.forEach(({ package: pkg, codes }, i) => {
        rowIndex.set(pkg, i);
        for (let column = 0; column < codes.length; column++) {
          const code = codes[column];
          if (!code) continue;
          const counts = targetCounts[column]!;
          counts[code] = (counts[code] ?? 0) + 1;
        }
      });
      return { ...snapshot, rowIndex, targetCounts };
    },
    staleTime: 30_000,
    retry: false,
    // Stream patches already share unchanged rows; don't walk the full matrix.
    structuralSharing: false,
  });
}
