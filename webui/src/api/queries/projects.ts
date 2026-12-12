import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import { draftApi, unwrap } from "../draft";
import { keys } from "../keys";

export function projectsOptions(q = "", all = false) {
  return infiniteQueryOptions({
    queryKey: keys.projects(q, all),
    initialPageParam: undefined as string | undefined,
    async queryFn({ pageParam: cursor, signal }) {
      return unwrap(
        await draftApi.GET("/ui-api/v1/projects", {
          params: { query: { q, all, cursor, limit: 100 } },
          signal,
        }),
      );
    },
    getNextPageParam: (page) => page.next_cursor,
    staleTime: 30_000,
    retry: false,
  });
}

export function projectOptions(project: string) {
  return queryOptions({
    queryKey: keys.project(project),
    async queryFn({ signal }) {
      return unwrap(
        await draftApi.GET("/ui-api/v1/projects/{project}", {
          params: { path: { project } },
          signal,
        }),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function packagesOptions(project: string) {
  return queryOptions({
    queryKey: keys.packages(project),
    async queryFn({ signal }) {
      return unwrap(
        await draftApi.GET("/ui-api/v1/projects/{project}/packages", {
          params: { path: { project } },
          signal,
        }),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}
