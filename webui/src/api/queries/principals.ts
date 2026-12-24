import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "../client";
import { keys } from "../keys";
import type { operations } from "../schema.gen";

export type RolePrincipalKind =
  operations["getProjectRolePrincipals"]["parameters"]["query"]["kind"];

const projectPath = "/ui-api/v1/projects/{project}/roles/principals";
const packagePath =
  "/ui-api/v1/projects/{project}/packages/{package}/roles/principals";

export function rolePrincipalsOptions(
  project: string,
  pkg: string | undefined,
  kind: RolePrincipalKind,
  q: string,
  login: string | null,
) {
  return queryOptions({
    queryKey: keys.rolePrincipals(project, pkg, kind, q, login),
    enabled: login !== null && q !== "",
    gcTime: 0,
    retry: false,
    async queryFn({ signal }) {
      const query = { kind, q, limit: 10 };
      const result =
        pkg === undefined
          ? await api.GET(projectPath, {
              params: { path: { project }, query },
              cache: "no-store",
              signal,
            })
          : await api.GET(packagePath, {
              params: { path: { project, package: pkg }, query },
              cache: "no-store",
              signal,
            });
      return unwrap(result).items;
    },
  });
}
