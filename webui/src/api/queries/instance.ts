import { queryOptions, useMutation } from "@tanstack/react-query";
import { api, type Schema, sessionOptions, unwrap } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";
import { invalidatePermissions } from "../problemMessage";

export const configurationPath = "/ui-api/v1/configuration";
const workerStatusPath = "/ui-api/v1/workerstatus";

export const snapshotOptions = {
  gcTime: 0,
  refetchOnReconnect: false,
  refetchOnWindowFocus: false,
  retry: false,
} as const;

let componentSnapshot = 0;

export function componentsOptions() {
  return queryOptions({
    ...snapshotOptions,
    queryKey: keys.components(),
    async queryFn({ signal }) {
      const snapshot = unwrap(
        await api.GET("/ui-api/v1/components", { signal }),
      );
      // Worker IDs are only meaningful within one successful response.
      return { snapshot, revision: ++componentSnapshot };
    },
  });
}

export function configurationOptions() {
  return queryOptions({
    ...snapshotOptions,
    queryKey: keys.configuration(),
    async queryFn({ signal }) {
      try {
        return unwrap(await api.GET(configurationPath, { signal }));
      } catch (error) {
        invalidatePermissions(error);
        throw error;
      }
    },
  });
}

export function workerStatusOptions() {
  return queryOptions({
    ...snapshotOptions,
    queryKey: keys.workerStatus(),
    async queryFn({ signal }) {
      try {
        return {
          snapshot: unwrap(await api.GET(workerStatusPath, { signal })),
        };
      } catch (error) {
        invalidatePermissions(error);
        // Refetch errors retain cached data. Replace the snapshot on denial
        // so subsequent service failures cannot expose it again.
        if (
          error instanceof ProblemError &&
          (error.status === 401 || error.status === 403)
        )
          return { denied: error };
        throw error;
      }
    },
  });
}

export function useSaveConfiguration() {
  return useMutation({
    async mutationFn(body: Schema["ConfigurationEdit"], { client }) {
      const session = await client.ensureQueryData(sessionOptions);
      if (session.user?.is_admin !== true) {
        throw new ProblemError({
          type: "about:blank",
          status: 403,
          title: "Administrator access required",
          code: "admin_required",
        });
      }
      if (!session.csrf_token) throw new Error("Sign in again before saving.");
      await api.PUT(configurationPath, {
        params: { header: { "X-CSRF-Token": session.csrf_token } },
        body,
      });
    },
    onError(error) {
      invalidatePermissions(error);
    },
    async onSuccess(_result, edit, _previous, { client }) {
      if (edit.schedulers) {
        void client.invalidateQueries({
          queryKey: keys.architectures(),
          exact: true,
        });
      }
      await client.invalidateQueries({
        queryKey: keys.configuration(),
        exact: true,
      });
    },
  });
}
