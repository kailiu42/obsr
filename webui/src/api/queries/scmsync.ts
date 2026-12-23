import {
  queryOptions,
  useMutation,
  type QueryClient,
} from "@tanstack/react-query";
import { api, sessionOptions, unwrap, type Schema } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";
import { invalidatePermissions } from "../problemMessage";

const sourcePath = "/ui-api/v1/projects/{project}/scmsync";
const syncPath = "/ui-api/v1/projects/{project}/scmsync/sync";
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

function scmsyncKey(project: string) {
  return ["project", project, "scmsync"] as const;
}

function refreshSyncedSources(
  client: QueryClient,
  project: string,
  previous: StatusRead | undefined,
  next: Status,
) {
  if (
    !previous ||
    previous.denied ||
    ((previous.source?.current_commit ?? null) ===
      (next.source?.current_commit ?? null) &&
      (previous.source?.synced_at ?? null) === (next.source?.synced_at ?? null))
  )
    return;

  void client.invalidateQueries({ queryKey: ["projects"] });
  void client.invalidateQueries({
    queryKey: ["project", project],
    predicate: ({ queryKey: [, , scope, , view] }) =>
      scope === "overview" ||
      scope === "packages" ||
      (scope === "package" &&
        (view === "overview" ||
          view === "files" ||
          view === "content" ||
          view === "revisions")),
  });
  void client.invalidateQueries({ queryKey: ["layer", project] });
}

export function projectScmsyncOptions(project: string) {
  return queryOptions({
    queryKey: scmsyncKey(project),
    async queryFn({ client, queryKey, signal }): Promise<StatusRead> {
      try {
        const next = unwrap(
          await api.GET(sourcePath, { params: { path: { project } }, signal }),
        );
        if (!signal.aborted)
          refreshSyncedSources(
            client,
            project,
            client.getQueryData<StatusRead>(queryKey),
            next,
          );
        return next;
      } catch (error) {
        if (!isDenied(error)) throw error;
        invalidatePermissions(error, project);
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
      if (period?.url !== source.url) {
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

export function useProjectScmsyncAction(project: string) {
  const queryKey = scmsyncKey(project);
  return useMutation({
    async mutationFn(action: SourceAction, { client }) {
      const { csrf_token } = await client.ensureQueryData(sessionOptions);
      if (!csrf_token)
        throw new Error("Sign in again to manage the Git source.");
      const params = {
        path: { project },
        header: { "X-CSRF-Token": csrf_token },
      };
      if (action.kind === "sync") {
        await api.POST(syncPath, { params });
        return;
      }
      return unwrap(
        await api.PUT(sourcePath, { params, body: { url: action.url } }),
      );
    },
    async onSuccess(status, _action, _previous, { client }) {
      if (!status) {
        // The sync endpoint returns 202 with no body. Read the queued state
        // rather than simulating a pending status.
        await client.invalidateQueries({ queryKey, exact: true });
        return;
      }
      // An older poll must not replace the state returned by the write.
      const filter = { queryKey, exact: true };
      await client.cancelQueries(filter);
      const previous = client.getQueryData<StatusRead>(queryKey);
      if (previous?.denied) {
        // A write begun before access was denied may still return successfully.
        // Only a fresh read can replace the denial.
        void client.invalidateQueries(filter);
      } else {
        client.setQueryData(queryKey, status);
        refreshSyncedSources(client, project, previous, status);
      }
      void client.invalidateQueries({
        queryKey: keys.document(project, undefined, "meta"),
        exact: true,
      });
    },
    onError(error, _action, _previous, { client }) {
      invalidatePermissions(error, project);
      if (isDenied(error))
        void client.invalidateQueries({ queryKey, exact: true });
    },
  });
}
