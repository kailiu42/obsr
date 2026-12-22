import { queryOptions, useMutation } from "@tanstack/react-query";
import { sourcePackageName } from "../../build/sourcePackage";
import { api, type Schema, sessionOptions, unwrap } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";
import { invalidatePermissions } from "../problemMessage";
import {
  type AssignmentWrite,
  readAssignment,
  strongEtag,
} from "./assignments";
import { snapshotOptions } from "./instance";

export type ResourceTarget = {
  project: string;
  package: string;
  repository: string;
  arch: string;
};

const resourcesPath =
  "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/resources";
const policyPath =
  "/ui-api/v1/projects/{project}/packages/{package}/resource-policy";

export function buildResourcesOptions(
  target: ResourceTarget,
  login: string | null,
) {
  return queryOptions({
    queryKey: keys.buildResources(
      target.project,
      sourcePackageName(target.package),
      target.package,
      target.repository,
      target.arch,
      login,
    ),
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(resourcesPath, { params: { path: target }, signal }),
      );
    },
  });
}

export function resourcePolicyOptions(
  project: string,
  pkg: string,
  login: string | null,
) {
  return queryOptions({
    queryKey: keys.resourcePolicy(project, pkg, login),
    async queryFn({ signal }) {
      return readAssignment(
        await api.GET(policyPath, {
          params: { path: { project, package: pkg } },
          signal,
        }),
      );
    },
  });
}

export function resourceOptions(login: string | null, enabled: boolean) {
  return queryOptions({
    queryKey: keys.resourceOptions(login),
    enabled: login !== null && enabled,
    async queryFn({ signal }) {
      return unwrap(await api.GET("/ui-api/v1/resource-options", { signal }));
    },
  });
}

function csrfToken(session: Schema["Session"], login: string | null) {
  if (!session.user || session.user.login !== login || !session.csrf_token)
    throw new Error("Sign in again before saving.");
  return session.csrf_token;
}

export function useReplaceResourcePolicy<
  T extends Schema["ResourcePolicyDocument"],
>(
  project: string,
  pkg: string,
  login: string | null,
  serialize: (draft: T) => Schema["ResourcePolicyFields"],
  toDraft: (document: Schema["ResourcePolicyDocument"]) => T,
) {
  const queryKey = keys.resourcePolicy(project, pkg, login);
  return useMutation({
    async mutationFn({ etag, body }: AssignmentWrite<T>, { client }) {
      if (!strongEtag(etag))
        throw new Error("Reload the latest version before saving.");
      const policy = serialize(body);
      const session = await client.ensureQueryData(sessionOptions);
      const saved = readAssignment(
        await api.PUT(policyPath, {
          body: policy,
          params: {
            path: { project, package: pkg },
            header: {
              "If-Match": etag,
              "X-CSRF-Token": csrfToken(session, login),
            },
          },
        }),
      );
      return { ...saved, body: toDraft(saved.body) };
    },
    async onError(error, _next, _previous, { client }) {
      if (error instanceof ProblemError && error.status === 403) {
        await client.invalidateQueries({ queryKey, exact: true });
      }
    },
    async onSuccess(saved, _next, _previous, { client }) {
      await client.cancelQueries({ queryKey, exact: true });
      client.setQueryData(queryKey, saved);
    },
  });
}

export function useResetResourceProfile(
  target: ResourceTarget,
  login: string | null,
) {
  return useMutation({
    async mutationFn(_body: void, { client }) {
      const session = await client.ensureQueryData(sessionOptions);
      if (session.user?.is_admin !== true)
        throw new Error(
          "Only site administrators can reset resource profiles.",
        );
      const result = await api.DELETE(`${resourcesPath}/profile`, {
        params: {
          path: target,
          header: { "X-CSRF-Token": csrfToken(session, login) },
        },
      });
      if (result.response.status !== 204)
        throw new Error("The server did not confirm the profile reset.");
    },
    onError(error) {
      invalidatePermissions(error);
    },
    async onSuccess(_saved, _next, _previous, { client }) {
      await client.invalidateQueries({
        queryKey: buildResourcesOptions(target, login).queryKey,
        exact: true,
      });
    },
  });
}

async function readAdminSnapshot<T>(read: Promise<{ data?: T }>) {
  try {
    return { snapshot: unwrap(await read) };
  } catch (error) {
    invalidatePermissions(error);
    // A permission error must replace any previously accessible snapshot.
    if (
      error instanceof ProblemError &&
      (error.status === 401 || error.status === 403)
    )
      return { denied: error };
    throw error;
  }
}

export function resourcePoolsOptions(login: string) {
  return queryOptions({
    ...snapshotOptions,
    queryKey: keys.resourcePools(login),
    queryFn: ({ signal }) =>
      readAdminSnapshot(api.GET("/ui-api/v1/resource-pools", { signal })),
  });
}

export function resourceStatisticsOptions(login: string, days: number) {
  return queryOptions({
    ...snapshotOptions,
    queryKey: keys.resourceStatistics(login, days),
    queryFn: ({ signal }) =>
      readAdminSnapshot(
        api.GET("/ui-api/v1/resource-statistics", {
          params: { query: { days } },
          signal,
        }),
      ),
  });
}
