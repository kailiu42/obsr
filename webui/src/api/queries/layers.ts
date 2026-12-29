import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import { api, type Schema, unwrap } from "../client";

const layerPath = "/ui-api/v1/projects/{project}/layer";
const snapshotsPath = `${layerPath}/snapshots` as const;
const filePath = `${snapshotsPath}/{id}/file` as const;
// Snapshots are immutable, but access to them can change.
const staleTime = 30_000;

type CurrentSource = {
  commit: string;
  subdir: string | null;
};

export function layerCurrentSource(
  source: Schema["ScmsyncSource"] | null | undefined,
): CurrentSource | null {
  if (!source?.current_commit) return null;
  // SCM URLs also support scp-style addresses; only the query is relevant.
  const address = source.url.split("#", 1)[0]!;
  const query = address.indexOf("?");
  const subdir =
    query === -1
      ? null
      : new URLSearchParams(address.slice(query + 1)).get("subdir");
  return { commit: source.current_commit, subdir };
}

export function isCurrentLayerSnapshot(
  snapshot: Schema["Snapshot"],
  source: CurrentSource | null,
) {
  return (
    source !== null &&
    snapshot.commit_sha === source.commit &&
    snapshot.subdir === source.subdir
  );
}

async function fetchSnapshots(
  project: string,
  before: number | undefined,
  signal: AbortSignal,
  limit: number,
) {
  return unwrap(
    await api.GET(snapshotsPath, {
      params: { path: { project }, query: { before, limit } },
      signal,
    }),
  );
}

export function layerSnapshotsOptions(project: string) {
  return infiniteQueryOptions({
    queryKey: ["layer", project, "snapshots"],
    initialPageParam: undefined as number | undefined,
    queryFn: ({ pageParam, signal }) =>
      fetchSnapshots(project, pageParam, signal, 100),
    getNextPageParam: (page) => page.next_before,
    staleTime,
    retry: false,
  });
}

export function layerSnapshotsPageOptions(
  project: string,
  limit: number,
  before?: number,
) {
  return queryOptions({
    queryKey: ["layer", project, "snapshots", limit, before],
    queryFn: ({ signal }) => fetchSnapshots(project, before, signal, limit),
    staleTime,
    retry: false,
  });
}

export function selectLayerSnapshot(
  pages: readonly Schema["SnapshotPage"][],
  source: CurrentSource | null,
) {
  if (source) {
    for (const page of pages) {
      const current = page.items.find((item) =>
        isCurrentLayerSnapshot(item, source),
      );
      if (current) return { snapshot: current, current: true };
    }
  }
  return { snapshot: pages[0]?.items[0], current: false };
}

export function layerTreeOptions(
  project: string,
  snapshot: number,
  path?: string,
) {
  return queryOptions({
    queryKey: ["layer", project, "tree", snapshot, path],
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(`${snapshotsPath}/{id}/tree`, {
          params: { path: { project, id: snapshot }, query: { path } },
          signal,
        }),
      );
    },
    staleTime,
    retry: false,
  });
}

export function layerFileOptions(
  project: string,
  snapshot: number,
  path: string,
) {
  return queryOptions({
    queryKey: ["layer", project, "file", snapshot, path],
    async queryFn({ signal }) {
      const result = await api.GET(filePath, {
        params: { path: { project, id: snapshot }, query: { path } },
        parseAs: "arrayBuffer",
        signal,
      });
      // openapi-fetch does not parse success responses with a zero-length body.
      if (result.response.headers.get("Content-Length") === "0")
        return new ArrayBuffer(0);
      return unwrap(result);
    },
    staleTime,
    retry: false,
  });
}

export function layerDownloadHref(
  project: string,
  snapshot: number,
  path: string,
) {
  return `${filePath.replace("{project}", () => encodeURIComponent(project)).replace("{id}", String(snapshot))}?${new URLSearchParams({ path })}`;
}

export function layerDiffOptions(
  project: string,
  from: number,
  to: number,
  path?: string,
) {
  return queryOptions({
    queryKey: ["layer", project, "diff", from, to, path],
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(`${layerPath}/diff`, {
          params: { path: { project }, query: { from, to, path } },
          signal,
        }),
      );
    },
    staleTime,
    retry: false,
  });
}
