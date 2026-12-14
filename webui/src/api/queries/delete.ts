import { useMutation, type QueryFilters } from "@tanstack/react-query";
import { sourcePackageName } from "../../build/sourcePackage";
import { api, sessionOptions } from "../client";
import { ProblemError } from "../problem";
import { invalidatePermissions } from "../problemMessage";

export function useDeleteResource(project: string, pkg?: string) {
  return useMutation({
    async mutationFn(
      { comment }: { comment?: string; onDeleted?: () => Promise<void> },
      { client },
    ) {
      const { user, csrf_token } = await client.ensureQueryData(sessionOptions);
      if (!user || !csrf_token)
        throw new Error("Sign in again before deleting this resource.");

      const header = { "X-CSRF-Token": csrf_token };
      const query = { comment: comment?.trim() || undefined };
      const result =
        pkg === undefined
          ? await api.DELETE("/ui-api/v1/projects/{project}", {
              params: { path: { project }, query, header },
            })
          : await api.DELETE(
              "/ui-api/v1/projects/{project}/packages/{package}",
              {
                params: { path: { project, package: pkg }, query, header },
              },
            );
      if (result.response.status !== 204)
        throw new Error("The server did not confirm deletion.");
    },
    onError(error, _variables, _result, { client }) {
      if (
        error instanceof ProblemError &&
        error.status === 401 &&
        error.code !== "session_expired" &&
        error.code !== "authentication_required"
      ) {
        void client.invalidateQueries({ queryKey: sessionOptions.queryKey });
      }
      invalidatePermissions(error, project, pkg);
    },
    async onSuccess(_data, { onDeleted }, _result, { client }) {
      const projectScope = ["project", project] as const;
      const belongsToPackage = (name: unknown) =>
        typeof name === "string" && sourcePackageName(name) === pkg;
      const deleted: QueryFilters =
        pkg === undefined
          ? { queryKey: projectScope }
          : {
              queryKey: projectScope,
              predicate: ({ queryKey: [, , scope, name, resultPackage] }) =>
                scope === "results"
                  ? belongsToPackage(resultPackage)
                  : (scope === "package" ||
                      scope === "document" ||
                      scope === "log") &&
                    belongsToPackage(name),
            };
      const refresh: QueryFilters =
        pkg === undefined
          ? { queryKey: ["projects"] }
          : {
              queryKey: projectScope,
              predicate: ({ queryKey: [, , scope, , resultPackage] }) =>
                scope === "overview" ||
                scope === "packages" ||
                (scope === "results" && !belongsToPackage(resultPackage)),
            };

      await Promise.all([
        client.cancelQueries(deleted),
        client.cancelQueries(refresh),
      ]);
      void client.invalidateQueries(refresh);
      try {
        // Let the old view unmount before evicting its data, so it cannot
        // create a fresh query for the deleted resource while leaving.
        await onDeleted?.();
      } finally {
        client.removeQueries(deleted);
      }
    },
  });
}
