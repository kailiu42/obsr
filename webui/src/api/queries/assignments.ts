import {
  type QueryClient,
  queryOptions,
  useMutation,
} from "@tanstack/react-query";
import { api, sessionOptions, type Schema, unwrap } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";

type BuildRules = Schema["BuildRules"];
type RoleBindings = Schema["RoleBindings"];

export type AssignmentSnapshot<T> = { body: T; etag: string | null };
export type AssignmentWrite<T> = { body: T; etag: string };
type WriteHeaders = { "If-Match": string; "X-CSRF-Token": string };

const flagsPath = "/ui-api/v1/projects/{project}/flags";
const projectRolesPath = "/ui-api/v1/projects/{project}/roles";
const packageRolesPath =
  "/ui-api/v1/projects/{project}/packages/{package}/roles";

function strongEtag(etag: string | null): etag is string {
  return etag !== null && /^"[^"\s]*"$/.test(etag);
}

function readAssignment<T>(result: {
  data?: T;
  response: Response;
}): AssignmentSnapshot<T> {
  const body = unwrap(result);
  const etag = result.response.headers.get("ETag");
  return { body, etag: strongEtag(etag) ? etag : null };
}

export function flagsOptions(project: string) {
  return queryOptions({
    queryKey: keys.flags(project),
    async queryFn({ signal }) {
      return readAssignment<BuildRules>(
        await api.GET(flagsPath, { params: { path: { project } }, signal }),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function rolesOptions(project: string, pkg?: string) {
  return queryOptions({
    queryKey: keys.roles(project, pkg),
    async queryFn({ signal }) {
      return readAssignment<RoleBindings>(
        pkg === undefined
          ? await api.GET(projectRolesPath, {
              params: { path: { project } },
              signal,
            })
          : await api.GET(packageRolesPath, {
              params: { path: { project, package: pkg } },
              signal,
            }),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}

// META, flags, and roles are projections of the same versioned metadata.
export async function invalidateAssignments(
  client: QueryClient,
  project: string,
  pkg: string | undefined,
  except?: "flags" | "roles",
) {
  await Promise.all([
    except !== "roles" &&
      client.invalidateQueries({ queryKey: keys.roles(project, pkg) }),
    except !== "flags" &&
      pkg === undefined &&
      client.invalidateQueries({ queryKey: keys.flags(project) }),
  ]);
}

function useReplaceAssignment<T>(
  project: string,
  pkg: string | undefined,
  section: "flags" | "roles",
  queryKey: readonly unknown[],
  write: (body: T, header: WriteHeaders) => Promise<AssignmentSnapshot<T>>,
) {
  const overview =
    pkg === undefined ? keys.project(project) : keys.package(project, pkg);
  return useMutation({
    async mutationFn({ body, etag }: AssignmentWrite<T>, { client }) {
      if (!strongEtag(etag))
        throw new Error("Reload the latest version before saving.");
      const { user, csrf_token } = await client.ensureQueryData(sessionOptions);
      if (!user || !csrf_token) throw new Error("Sign in again before saving.");
      return write(body, { "If-Match": etag, "X-CSRF-Token": csrf_token });
    },
    async onError(error, _next, _previous, { client }) {
      if (!(error instanceof ProblemError)) return;
      if (error.status === 403) {
        await client.invalidateQueries({ queryKey: overview });
      } else if (error.status === 401) {
        await client.invalidateQueries(
          { queryKey: sessionOptions.queryKey },
          { cancelRefetch: false },
        );
      }
    },
    async onSuccess(saved, _next, _previous, { client }) {
      // Don't let a read started before the write overwrite the new snapshot.
      await client.cancelQueries({ queryKey });
      client.setQueryData(queryKey, saved);
      await Promise.all([
        client.invalidateQueries({ queryKey: overview }),
        client.invalidateQueries({
          queryKey: keys.document(project, pkg, "meta"),
        }),
        invalidateAssignments(client, project, pkg, section),
        section === "flags"
          ? client.invalidateQueries({ queryKey: keys.results(project) })
          : undefined,
      ]);
    },
  });
}

export function useReplaceFlags(project: string) {
  return useReplaceAssignment<BuildRules>(
    project,
    undefined,
    "flags",
    keys.flags(project),
    async (body, header) =>
      readAssignment(
        await api.PUT(flagsPath, {
          params: { path: { project }, header },
          body,
        }),
      ),
  );
}

export function useReplaceRoles(project: string, pkg?: string) {
  return useReplaceAssignment<RoleBindings>(
    project,
    pkg,
    "roles",
    keys.roles(project, pkg),
    async (body, header) =>
      readAssignment(
        pkg === undefined
          ? await api.PUT(projectRolesPath, {
              params: { path: { project }, header },
              body,
            })
          : await api.PUT(packageRolesPath, {
              params: { path: { project, package: pkg }, header },
              body,
            }),
      ),
  );
}
