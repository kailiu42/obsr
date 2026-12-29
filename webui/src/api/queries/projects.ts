import { infiniteQueryOptions, queryOptions } from "@tanstack/react-query";
import type { PackageListRequest } from "../../pages/project/packageListSearch";
import { api, unwrap } from "../client";
import { keys } from "../keys";

function fetchProjects(
  q: string,
  all: boolean,
  limit: number,
  cursor: string | undefined,
  signal: AbortSignal,
) {
  return api
    .GET("/ui-api/v1/projects", {
      params: { query: { q, all, cursor, limit } },
      signal,
    })
    .then(unwrap);
}

export function projectPageOptions(
  q: string,
  all: boolean,
  limit: number,
  cursor?: string,
) {
  return queryOptions({
    queryKey: [...keys.projects(q, all), limit, cursor],
    queryFn: ({ signal }) => fetchProjects(q, all, limit, cursor, signal),
    staleTime: 30_000,
    retry: false,
  });
}

export function projectsOptions(q = "", all = false) {
  return infiniteQueryOptions({
    queryKey: keys.projects(q, all),
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam: cursor, signal }) =>
      fetchProjects(q, all, 100, cursor, signal),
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
        await api.GET("/ui-api/v1/projects/{project}", {
          params: { path: { project } },
          signal,
        }),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function packagesOptions(
  project: string,
  { q, page, pageSize }: PackageListRequest,
) {
  return queryOptions({
    queryKey: keys.packagePage(project, q, page, pageSize),
    async queryFn({ signal }) {
      const { items, total, project_total } = unwrap(
        await api.GET("/ui-api/v1/projects/{project}/packages", {
          params: {
            path: { project },
            query: {
              limit: pageSize,
              offset: (page - 1) * pageSize,
              q: q || undefined,
            },
          },
          signal,
        }),
      );
      if (total === undefined || project_total === undefined) {
        throw new Error("Package list response is missing pagination totals.");
      }
      return { items, total, projectTotal: project_total };
    },
    staleTime: 30_000,
    retry: false,
  });
}
