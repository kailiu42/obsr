import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "../client";
import { keys } from "../keys";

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
