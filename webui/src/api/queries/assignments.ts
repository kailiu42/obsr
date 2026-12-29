import {
  type QueryClient,
  queryOptions,
  useMutation,
} from "@tanstack/react-query";
import { api, sessionOptions, type Schema, unwrap } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";

type RoleBindings = Schema["RoleBindings"];

export type PackageFlags = Schema["BuildRules"];
type CompositionCheck = PackageFlags & { unmatched: boolean };
export type ProjectFlags = Schema["BuildRules"] & {
  maintenanceRelease: boolean;
  targets: { repository: string; arch: string }[];
};
export type AssignmentSnapshot<T> = { body: T; etag: string | null };
export type AssignmentWrite<T> = { body: T; etag: string };
type WriteHeaders = { "If-Match": string; "X-CSRF-Token": string };

const flagsPath = "/ui-api/v1/projects/{project}/flags";
const flagBaselinePath = "/ui-api/v1/projects/{project}/flag-baseline";
const packageFlagsPath =
  "/ui-api/v1/projects/{project}/packages/{package}/flags";
const compositionCheckPath =
  "/ui-api/v1/projects/{project}/yocto/packages/{package}/flags";
const flagsSchema = { "X-OBSR-Flags-Schema": "2" } as const;
const projectMetaPath = "/ui-api/v1/projects/{project}/meta";
const projectRolesPath = "/ui-api/v1/projects/{project}/roles";
const packageRolesPath =
  "/ui-api/v1/projects/{project}/packages/{package}/roles";

export function strongEtag(etag: string | null): etag is string {
  return etag !== null && /^"[^"\s]*"$/.test(etag);
}

export function readAssignment<T>(result: {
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
    async queryFn({ signal }): Promise<AssignmentSnapshot<ProjectFlags>> {
      const options = { params: { path: { project } }, signal };
      const [flagsResult, metaResult] = await Promise.all([
        api.GET(flagsPath, options),
        api.GET(projectMetaPath, options),
      ]);
      const { body, etag } = readAssignment(flagsResult);
      const { content } = unwrap(metaResult);
      // Kind and targets must come from the same XML revision as the flags.
      // Do not use the Meta editor's cache, which can hold optimistic edits.
      if (!etag || metaResult.response.headers.get("ETag") !== etag)
        throw new Error(
          "Could not load flags and project metadata from the same version.",
        );

      const { documentElement: root } = new DOMParser().parseFromString(
        content,
        "application/xml",
      );
      if (root.tagName !== "project")
        throw new Error("Could not read the project metadata for build flags.");
      const targets: ProjectFlags["targets"] = [];
      for (
        let repo = root.firstElementChild;
        repo;
        repo = repo.nextElementSibling
      ) {
        if (repo.tagName !== "repository") continue;
        const repository = repo.getAttribute("name")!;
        for (
          let arch = repo.firstElementChild;
          arch;
          arch = arch.nextElementSibling
        ) {
          if (arch.tagName === "arch")
            targets.push({ repository, arch: arch.textContent! });
        }
      }
      return {
        etag,
        body: {
          ...body,
          maintenanceRelease:
            root.getAttribute("kind") === "maintenance_release",
          targets,
        },
      };
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function flagBaselineOptions(project: string) {
  return queryOptions({
    queryKey: keys.flagBaseline(project),
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(flagBaselinePath, {
          params: { path: { project } },
          signal,
        }),
      );
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function packageFlagsOptions(project: string, packageName: string) {
  return queryOptions({
    queryKey: keys.packageFlags(project, packageName),
    async queryFn({ signal }) {
      return readAssignment<PackageFlags>(
        await api.GET(packageFlagsPath, {
          params: { path: { project, package: packageName } },
          signal,
        }),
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

function readCompositionCheck(result: {
  data?: PackageFlags;
  error?: unknown;
  response: Response;
}): AssignmentSnapshot<CompositionCheck> {
  const { body, etag } = readAssignment<PackageFlags>(result);
  return {
    etag,
    body: {
      ...body,
      unmatched:
        result.response.headers.get("X-OBSR-Check-Unmatched") === "true",
    },
  };
}

export function compositionCheckOptions(project: string, packageName: string) {
  return queryOptions({
    queryKey: keys.compositionCheck(project, packageName),
    async queryFn({ signal }) {
      return readCompositionCheck(
        await api.GET(compositionCheckPath, {
          params: { path: { project, package: packageName } },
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
      client.invalidateQueries({
        queryKey:
          pkg === undefined
            ? keys.flags(project)
            : keys.packageFlags(project, pkg),
      }),
    (except === "flags" || (pkg === undefined && except !== "roles")) &&
      client.invalidateQueries({ queryKey: keys.flagBaseline(project) }),
  ]);
}

function useReplaceAssignment<T>(
  project: string,
  pkg: string | undefined,
  section: "flags" | "roles" | "compositionCheck",
  queryKey: readonly unknown[],
  write: (body: T, header: WriteHeaders) => Promise<AssignmentSnapshot<T>>,
) {
  const overview =
    pkg === undefined || section === "compositionCheck"
      ? keys.project(project)
      : keys.package(project, pkg);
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
      if (section === "compositionCheck") {
        await Promise.all([
          client.invalidateQueries({ queryKey: overview }),
          client.invalidateQueries({ queryKey: keys.results(project) }),
        ]);
        return;
      }
      await Promise.all([
        client.invalidateQueries({ queryKey: overview }),
        client.invalidateQueries({
          queryKey: keys.document(project, pkg, "meta"),
        }),
        invalidateAssignments(client, project, pkg, section),
        section === "flags"
          ? client.invalidateQueries({
              queryKey: keys.results(project),
              predicate: ({ queryKey: [, , , , resultPackage] }) =>
                pkg === undefined ||
                resultPackage === undefined ||
                resultPackage === pkg,
            })
          : undefined,
      ]);
    },
  });
}

export function useReplaceFlags(project: string) {
  return useReplaceAssignment<ProjectFlags>(
    project,
    undefined,
    "flags",
    keys.flags(project),
    async (body, header) => {
      const saved = readAssignment(
        await api.PUT(flagsPath, {
          params: { path: { project }, header: { ...header, ...flagsSchema } },
          body: { flags: body.flags },
        }),
      );
      // The conditional write updates only flags, so kind and targets are
      // unchanged in the version identified by the write response.
      return { etag: saved.etag, body: { ...body, ...saved.body } };
    },
  );
}

export function useReplacePackageFlags(project: string, packageName: string) {
  return useReplaceAssignment<PackageFlags>(
    project,
    packageName,
    "flags",
    keys.packageFlags(project, packageName),
    async (body, header) =>
      readAssignment(
        await api.PUT(packageFlagsPath, {
          params: {
            path: { project, package: packageName },
            header: { ...header, ...flagsSchema },
          },
          body,
        }),
      ),
  );
}

export function useReplaceCompositionCheck(
  project: string,
  packageName: string,
) {
  return useReplaceAssignment<CompositionCheck>(
    project,
    packageName,
    "compositionCheck",
    keys.compositionCheck(project, packageName),
    async ({ flags, unmatched }, header) => {
      const saved = readCompositionCheck(
        await api.PUT(compositionCheckPath, {
          params: { path: { project, package: packageName }, header },
          headers: flagsSchema,
          body: { flags: flags.filter(({ kind }) => kind === "check") },
        }),
      );
      // An empty replacement drops the unmatched header, not proof that
      // this name has returned to the composition. Only a GET can confirm it.
      if (unmatched && saved.body.flags.length === 0)
        saved.body.unmatched = true;
      return saved;
    },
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
