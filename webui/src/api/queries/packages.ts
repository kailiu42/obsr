import {
  infiniteQueryOptions,
  queryOptions,
  type QueryClient,
} from "@tanstack/react-query";
import { api, unwrap } from "../client";
import { keys } from "../keys";

export function invalidateLatestSources(
  client: QueryClient,
  project: string,
  pkg: string,
) {
  return Promise.all([
    client.invalidateQueries({ queryKey: keys.package(project, pkg) }),
    client.invalidateQueries({
      queryKey: keys.files(project, pkg, "latest"),
      exact: true,
    }),
    client.invalidateQueries({ queryKey: keys.revisions(project, pkg) }),
    client.invalidateQueries({ queryKey: keys.results(project) }),
  ]);
}

export function packageOptions(project: string, pkg: string) {
  return queryOptions({
    queryKey: keys.package(project, pkg),
    async queryFn({ signal }) {
      return unwrap(
        await api.GET("/ui-api/v1/projects/{project}/packages/{package}", {
          params: { path: { project, package: pkg } },
          signal,
        }),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}

// Without a selector, the API prefers a staged upload to the committed head.
export function filesOptions(project: string, pkg: string, rev = "latest") {
  return queryOptions({
    queryKey: keys.files(project, pkg, rev),
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(
          "/ui-api/v1/projects/{project}/packages/{package}/files",
          {
            params: { path: { project, package: pkg }, query: { rev } },
            signal,
          },
        ),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function revisionsOptions(project: string, pkg: string) {
  return infiniteQueryOptions({
    queryKey: keys.revisions(project, pkg),
    initialPageParam: undefined as number | undefined,
    async queryFn({ pageParam: before, signal }) {
      return unwrap(
        await api.GET(
          "/ui-api/v1/projects/{project}/packages/{package}/revisions",
          {
            params: {
              path: { project, package: pkg },
              query: { before, limit: 25 },
            },
            signal,
          },
        ),
      );
    },
    getNextPageParam: (page) => page.next_before,
    staleTime: 30_000,
    retry: false,
  });
}

export function packageDiffOptions(
  project: string,
  packageName: string,
  mode: "diff" | "linkdiff",
  rev: number,
  orev?: number,
) {
  return queryOptions({
    queryKey: keys.packageDiff(
      project,
      packageName,
      mode,
      rev,
      mode === "diff" ? orev : undefined,
    ),
    async queryFn({ signal }) {
      const path = { project, package: packageName };
      return unwrap(
        mode === "diff"
          ? await api.GET(
              "/ui-api/v1/projects/{project}/packages/{package}/diff",
              { params: { path, query: { rev, orev } }, signal },
            )
          : await api.GET(
              "/ui-api/v1/projects/{project}/packages/{package}/linkdiff",
              {
                params: { path, query: { rev } },
                signal,
                cache: "no-store",
              },
            ),
      );
    },
    // A committed link can still point at a moving upstream revision.
    staleTime: mode === "linkdiff" ? 0 : 30_000,
    retry: false,
  });
}
