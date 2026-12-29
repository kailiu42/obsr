import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "../client";
import { keys } from "../keys";
import type { paths } from "../schema.gen";

const jobsPath = "/ui-api/v1/projects/{project}/job-history";
const buildsPath =
  "/ui-api/v1/projects/{project}/packages/{package}/build-history";

export type HistorySearch = Omit<
  NonNullable<paths[typeof jobsPath]["get"]["parameters"]["query"]>,
  "limit"
> & { mode?: "jobs" };

function text(value: unknown) {
  return typeof value === "string" && value.trim() ? value.trim() : undefined;
}

function duration(value: unknown) {
  if (value === undefined) return;
  const number =
    typeof value === "string" && /^\d+$/.test(value) ? Number(value) : value;
  if (typeof number !== "number" || !Number.isSafeInteger(number) || number < 0)
    throw new Error("Invalid build duration filter.");
  return number;
}

function timestamp(value: unknown) {
  if (value === undefined) return;
  if (
    typeof value !== "string" ||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/.test(
      value,
    ) ||
    !Number.isFinite(Date.parse(value))
  ) {
    throw new Error("Invalid build completion time filter.");
  }
  return value;
}

export function historySearch(search: Record<string, unknown>): HistorySearch {
  return {
    package: text(search.package),
    repository: text(search.repository),
    arch: text(search.arch),
    since: timestamp(search.since),
    before: timestamp(search.before),
    code: text(search.code),
    min_duration: duration(search.min_duration),
    max_duration: duration(search.max_duration),
    worker: text(search.worker),
    reason: text(search.reason),
    cursor: text(search.cursor),
    mode: search.mode === "jobs" ? "jobs" : undefined,
  };
}

export function historyQuery(
  project: string,
  packageName: string | undefined,
  { mode, package: packageFilter, ...query }: HistorySearch,
  limit: number,
  login?: string,
) {
  const pkg = packageName ?? packageFilter;
  const builds = packageName !== undefined && mode !== "jobs";
  const page = { ...query, limit };
  return queryOptions({
    queryKey: keys.history(project, pkg, builds, page, login),
    queryFn: async ({ signal }) =>
      unwrap(
        builds
          ? await api.GET(buildsPath, {
              params: { path: { project, package: packageName }, query: page },
              signal,
            })
          : await api.GET(jobsPath, {
              params: { path: { project }, query: { ...page, package: pkg } },
              signal,
            }),
      ),
    retry: false,
  });
}
