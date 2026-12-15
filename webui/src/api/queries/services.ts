import {
  queryOptions,
  useMutation,
  type QueryClient,
} from "@tanstack/react-query";
import { api, sessionOptions, type Schema, unwrap } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";
import { invalidateLatestSources } from "./packages";

const path = "/ui-api/v1/projects/{project}/packages/{package}/services";

export function serviceEventsHref(project: string, pkg: string) {
  return `${path
    .replace("{project}", () => encodeURIComponent(project))
    .replace("{package}", () => encodeURIComponent(pkg))}/events`;
}

export function serviceStatusOptions(
  project: string,
  pkg: string,
  login: string | null,
) {
  return queryOptions({
    queryKey: keys.services(project, pkg, login),
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(path, {
          params: { path: { project, package: pkg } },
          cache: "no-store",
          signal,
        }),
      );
    },
    // Keep private run state only while this identity is viewing the package.
    gcTime: 0,
    retry: false,
  });
}

export function isServiceAccessLoss(status: number) {
  return status === 401 || status === 403 || status === 404;
}

export function recheckServiceAccess(
  client: QueryClient,
  project: string,
  pkg: string,
) {
  void client.invalidateQueries({
    queryKey: sessionOptions.queryKey,
    exact: true,
  });
  void client.invalidateQueries({ queryKey: keys.package(project, pkg) });
}

type Action =
  { kind: "run" } | ({ kind: "merge" } & Schema["SourceServiceMerge"]);
type Result =
  { kind: "run" } | ({ kind: "merge" } & Schema["SourceServiceMerged"]);

export function useServiceAction(
  project: string,
  pkg: string,
  login: string | null,
) {
  return useMutation({
    retry: false,
    async mutationFn(action: Action, { client }): Promise<Result> {
      const session = await client.ensureQueryData(sessionOptions);
      if (!login || session.user?.login !== login || !session.csrf_token) {
        throw new ProblemError({
          type: "about:blank",
          status: 401,
          code: "authentication_required",
          title: "Sign in again to manage source services.",
        });
      }
      const params = {
        path: { project, package: pkg },
        header: { "X-CSRF-Token": session.csrf_token },
      };
      if (action.kind === "run") {
        // A 202 has no body or run ID. Only a subsequent GET can show a run.
        await api.POST(`${path}/runs`, { params });
        return { kind: "run" };
      }
      const { expectedRev, expectedMark } = action;
      const merged = unwrap(
        await api.POST(`${path}/merge`, {
          params,
          body: { expectedRev, expectedMark },
        }),
      );
      return { kind: "merge", ...merged };
    },
    onError(error, _action, _result, { client }) {
      if (error instanceof ProblemError && isServiceAccessLoss(error.status))
        recheckServiceAccess(client, project, pkg);
    },
    onSuccess(result, _action, _context, { client }) {
      if (result.kind === "merge")
        void invalidateLatestSources(client, project, pkg);
    },
  });
}
