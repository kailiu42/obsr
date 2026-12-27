import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "../client";
import { ProblemError } from "../problem";

type Target = { project: string; repository: string; arch: string };
const plans = "/ui-api/v1/projects/{project}/yocto/plans";
const plan = `${plans}/{repo}/{arch}` as const;
const units = `${plan}/units` as const;

export function yoctoPlansOptions(project: string, sessionKey: string) {
  return queryOptions({
    queryKey: ["yocto-plans", sessionKey, project],
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(plans, { params: { path: { project } }, signal }),
      );
    },
    retry: false,
  });
}

export function yoctoPlanOptions(
  { project, repository, arch }: Target,
  sessionKey: string,
  id: number,
) {
  return queryOptions({
    queryKey: [
      ...yoctoPlansOptions(project, sessionKey).queryKey,
      repository,
      arch,
      id,
      "plan",
    ],
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(plan, {
          params: {
            path: { project, repo: repository, arch },
            query: { plan: id },
          },
          signal,
        }),
      );
    },
    retry: false,
  });
}

export function yoctoUnitsOptions(
  { project, repository, arch }: Target,
  sessionKey: string,
  id: number,
  cursor: string | undefined,
) {
  return queryOptions({
    queryKey: [
      ...yoctoPlansOptions(project, sessionKey).queryKey,
      repository,
      arch,
      id,
      "units",
      cursor,
    ],
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(units, {
          params: {
            path: { project, repo: repository, arch },
            query: { cursor, limit: 50 },
          },
          signal,
        }),
      );
    },
    retry: false,
  });
}

export function isYoctoAccessError(error: unknown) {
  return (
    error instanceof ProblemError && [401, 403, 404].includes(error.status)
  );
}
