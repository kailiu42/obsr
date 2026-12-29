import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "../client";
import { ProblemError } from "../problem";

type Target = { project: string; repository: string; arch: string };
const plans = "/ui-api/v1/projects/{project}/yocto/plans";
const plan = `${plans}/{repo}/{arch}` as const;
const units = `${plan}/units` as const;

async function readPlans(project: string, signal: AbortSignal) {
  return unwrap(
    await api.GET(plans, {
      params: { path: { project } },
      cache: "no-store",
      signal,
    }),
  );
}

export function yoctoPlansOptions(project: string, sessionKey: string) {
  return queryOptions({
    queryKey: ["yocto-plans", sessionKey, project],
    queryFn({ signal }) {
      return readPlans(project, signal);
    },
    gcTime: 0,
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
    gcTime: 0,
    retry: false,
  });
}

export function yoctoUnitsOptions(
  { project, repository, arch }: Target,
  sessionKey: string,
  id: number,
  cursor: string | undefined,
  limit: number,
) {
  const listKey = yoctoPlansOptions(project, sessionKey).queryKey;
  return queryOptions({
    queryKey: [...listKey, repository, arch, id, "units", cursor, limit],
    async queryFn({ client, signal }) {
      const page = unwrap(
        await api.GET(units, {
          params: {
            path: { project, repo: repository, arch },
            query: { cursor, limit },
          },
          signal,
        }),
      );

      // Units are not pinned by plan ID. Verify the installed ID after the
      // page arrives, using a fresh read rather than an in-flight list fetch.
      signal.throwIfAborted();
      const before = client.getQueryState(listKey);
      const current = await readPlans(project, signal);
      signal.throwIfAborted();
      const installedId = (rows: typeof current | undefined) =>
        rows?.find((row) => row.repository === repository && row.arch === arch)
          ?.installed?.id;
      if (installedId(current) === id) return page;

      const filter = { queryKey: listKey, exact: true };
      const unchanged = () => {
        const state = client.getQueryState(listKey);
        return (
          !state?.error &&
          state?.data === before?.data &&
          state?.dataUpdateCount === before?.dataUpdateCount
        );
      };
      if (unchanged()) {
        await client.cancelQueries(filter);
        signal.throwIfAborted();
        if (unchanged()) client.setQueryData(listKey, current);
      }
      const cached = client.getQueryState(listKey);
      if (!cached?.error && installedId(cached?.data) === id) {
        void client.invalidateQueries(filter);
      }
      throw new Error("The installed plan changed while loading units.");
    },
    gcTime: 0,
    retry: false,
  });
}

export function isYoctoAccessError(error: unknown) {
  return (
    error instanceof ProblemError && [401, 403, 404].includes(error.status)
  );
}
