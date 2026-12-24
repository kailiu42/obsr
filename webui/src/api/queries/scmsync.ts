import {
  queryOptions,
  useMutation,
  type QueryClient,
} from "@tanstack/react-query";
import { api, sessionOptions, unwrap, type Schema } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";
import { invalidatePermissions } from "../problemMessage";
import { yoctoRoleOptions } from "./yocto";

const sourcePath = "/ui-api/v1/projects/{project}/scmsync";
const packageSourcePath =
  "/ui-api/v1/projects/{project}/packages/{package}/scmsync";
// Share the backoff window between observers without putting it in the API data.
const polling = new WeakMap<object, { url: string; since: number }>();
type Status = Schema["ScmsyncStatus"];
type StatusRead =
  | (Status & { denied?: never })
  | {
      denied: ProblemError;
      source?: never;
      can_edit?: never;
      can_sync?: never;
    };

function isDenied(error: unknown): error is ProblemError {
  return (
    error instanceof ProblemError &&
    (error.status === 401 || error.status === 403)
  );
}

function refreshSyncedSources(
  client: QueryClient,
  project: string,
  pkg: string | undefined,
  previous: StatusRead | undefined,
  next: Status,
) {
  if (!previous || previous.denied) return;
  if (
    (previous.source?.current_commit ?? null) ===
      (next.source?.current_commit ?? null) &&
    (previous.source?.synced_at ?? null) === (next.source?.synced_at ?? null)
  ) {
    // Registering or removing a source changes Package write permissions
    // immediately, even before there is a synchronized revision.
    if ((previous.source === null) !== (next.source === null)) {
      void client.invalidateQueries(
        pkg === undefined
          ? {
              queryKey: ["project", project, "package"],
              predicate: ({ queryKey }) => queryKey[4] === "overview",
            }
          : { queryKey: keys.package(project, pkg), exact: true },
      );
    }
    return;
  }

  void client.invalidateQueries({
    queryKey:
      pkg === undefined
        ? ["project", project]
        : ["project", project, "package", pkg],
    predicate: ({ queryKey: [, , scope, , view] }) => {
      if (scope === "package")
        return (
          view === "overview" ||
          view === "files" ||
          view === "content" ||
          view === "revisions"
        );
      return scope === "overview" || scope === "packages";
    },
  });
  if (pkg === undefined) {
    void client.invalidateQueries({ queryKey: ["projects"] });
    void client.invalidateQueries({ queryKey: ["layer", project] });
  }
}

export function projectScmsyncOptions(project: string) {
  return scmsyncOptions(project);
}

export function packageScmsyncOptions(project: string, pkg: string) {
  return scmsyncOptions(project, pkg);
}

function scmsyncOptions(project: string, pkg?: string) {
  return queryOptions({
    queryKey: keys.scmsync(project, pkg),
    async queryFn({ client, queryKey, signal }): Promise<StatusRead> {
      try {
        const next = unwrap(
          pkg === undefined
            ? await api.GET(sourcePath, {
                params: { path: { project } },
                signal,
              })
            : await api.GET(packageSourcePath, {
                params: { path: { project, package: pkg } },
                signal,
              }),
        );
        if (!signal.aborted)
          refreshSyncedSources(
            client,
            project,
            pkg,
            client.getQueryData<StatusRead>(queryKey),
            next,
          );
        return next;
      } catch (error) {
        if (!isDenied(error)) throw error;
        if (!signal.aborted) {
          invalidatePermissions(error, project, pkg);
          if (
            pkg !== undefined &&
            !client.getQueryData<StatusRead>(queryKey)?.denied
          )
            void refreshOwnership(client, project);
        }
        // A refetch error retains prior data. Replace it on access denial.
        return { denied: error };
      }
    },
    refetchInterval(query) {
      const source = query.state.data?.source;
      if (source?.state !== "pending" && source?.state !== "running") {
        polling.delete(query);
        return false;
      }
      const now = Date.now();
      const period = polling.get(query);
      if (!period || period.url !== source.url) {
        polling.set(query, { url: source.url, since: now });
        return 3_000;
      }
      return now - period.since < 60_000 ? 3_000 : 15_000;
    },
    refetchIntervalInBackground: false,
    staleTime: 3_000,
    retry: false,
  });
}

type SourceAction = { kind: "save"; url: string | null } | { kind: "sync" };

function refreshOwnership(client: QueryClient, project: string) {
  return Promise.all([
    client.invalidateQueries({ queryKey: keys.scmsync(project), exact: true }),
    client.invalidateQueries({
      queryKey: yoctoRoleOptions(project).queryKey,
      exact: true,
    }),
  ]);
}

export function useScmsyncAction(project: string, pkg?: string) {
  const queryKey = keys.scmsync(project, pkg);
  const filter = { queryKey, exact: true };
  return useMutation({
    async mutationFn(action: SourceAction, { client }) {
      const { csrf_token } = await client.ensureQueryData(sessionOptions);
      if (!csrf_token)
        throw new Error("Sign in again to manage the Git source.");
      const path = { project };
      const header = { "X-CSRF-Token": csrf_token };
      if (action.kind === "sync") {
        if (pkg === undefined)
          await api.POST(`${sourcePath}/sync`, { params: { path, header } });
        else
          await api.POST(`${packageSourcePath}/sync`, {
            params: { path: { project, package: pkg }, header },
          });
        return;
      }
      const body = { url: action.url };
      return unwrap(
        pkg === undefined
          ? await api.PUT(sourcePath, { params: { path, header }, body })
          : await api.PUT(packageSourcePath, {
              params: { path: { project, package: pkg }, header },
              body,
            }),
      );
    },
    async onSuccess(status, _action, _previous, { client }) {
      if (!status) {
        // The sync endpoint returns 202 with no body. Read the queued state
        // rather than simulating a pending status.
        await client.invalidateQueries(filter);
        return;
      }
      // An older poll must not replace the state returned by the write.
      await client.cancelQueries(filter);
      const previous = client.getQueryData<StatusRead>(queryKey);
      if (
        previous?.denied ||
        (pkg !== undefined && previous?.can_edit === false)
      ) {
        // A write begun before access was denied may still return successfully.
        // Only a fresh read can replace the denial.
        void client.invalidateQueries(filter);
      } else {
        client.setQueryData(queryKey, status);
        refreshSyncedSources(client, project, pkg, previous, status);
      }
      void client.invalidateQueries({
        queryKey: keys.document(project, pkg, "meta"),
        exact: true,
      });
    },
    async onError(error, _action, _previous, { client }) {
      if (!isDenied(error)) {
        // The Package may have lost its direct source since the last read.
        if (
          pkg !== undefined &&
          error instanceof ProblemError &&
          error.code === "no_scm_source"
        )
          await Promise.all([
            refreshOwnership(client, project),
            client.invalidateQueries(filter),
          ]);
        return;
      }
      invalidatePermissions(error, project, pkg);
      if (pkg === undefined) {
        void client.invalidateQueries(filter);
        return;
      }
      await client.cancelQueries(filter);
      client.setQueryData<StatusRead>(queryKey, { denied: error });
      await Promise.all([
        refreshOwnership(client, project),
        client.invalidateQueries(filter),
      ]);
    },
  });
}
