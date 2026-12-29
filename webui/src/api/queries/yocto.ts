import { queryOptions } from "@tanstack/react-query";
import { api, type Schema, unwrap } from "../client";

const rolePath = "/ui-api/v1/projects/{project}/yocto";
const configPath = `${rolePath}/config` as const;
const revisionsPath = `${configPath}/revisions` as const;

export function yoctoRoleOptions(project: string) {
  return queryOptions({
    queryKey: ["yocto", project, "role"] as const,
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(rolePath, { params: { path: { project } }, signal }),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}

export async function setYoctoRole(
  project: string,
  role: Schema["YoctoRoleName"],
  csrfToken: string,
) {
  return unwrap(
    await api.PUT(rolePath, {
      params: { path: { project }, header: { "X-CSRF-Token": csrfToken } },
      body: { role },
    }),
  );
}

export function readYoctoConfig(
  project: string,
  revision: string | undefined,
  signal: AbortSignal,
) {
  let rev: number | undefined;
  if (revision !== undefined) {
    rev = Number(revision);
    if (!/^[1-9]\d*$/u.test(revision) || !Number.isSafeInteger(rev))
      throw new Error("Choose a valid Yocto configuration revision.");
  }
  return api.GET(configPath, {
    params: { path: { project }, query: { rev } },
    signal,
  });
}

export function writeYoctoConfig(
  project: string,
  header: { "If-Match": string; "X-CSRF-Token": string },
  body: Schema["YoctoConfigEdit"],
) {
  return api.PUT(configPath, { params: { path: { project }, header }, body });
}

export function yoctoRevisionsOptions(
  project: string,
  limit: number,
  before?: number,
) {
  return queryOptions({
    queryKey: [...yoctoRevisionsKey(project), limit, before],
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(revisionsPath, {
          params: {
            path: { project },
            query: { before, limit },
          },
          signal,
        }),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function yoctoRevisionsKey(project: string) {
  return ["yocto", project, "revisions"] as const;
}
