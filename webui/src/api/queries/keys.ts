import { queryOptions, useMutation } from "@tanstack/react-query";
import { api, sessionOptions, unwrap, type Schema } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";

const projectKeyPath = "/ui-api/v1/projects/{project}/key";
type KeyChange = Schema["ProjectKeyEdit"] | { action: "delete" };

export function projectKeyOptions(project: string) {
  return queryOptions({
    queryKey: keys.projectKey(project),
    async queryFn({ signal }) {
      return unwrap(
        await api.GET(projectKeyPath, {
          params: { path: { project } },
          signal,
        }),
      );
    },
    retry: false,
  });
}

export function useChangeProjectKey(project: string) {
  const filter = { queryKey: keys.projectKey(project) };
  return useMutation({
    async mutationFn(change: KeyChange, { client }) {
      const session = await client.ensureQueryData(sessionOptions);
      if (!session.user || !session.csrf_token)
        throw new Error("Sign in again before changing the signing key.");
      const params = {
        path: { project },
        header: { "X-CSRF-Token": session.csrf_token },
      };
      if (change.action === "delete") {
        await api.DELETE(projectKeyPath, { params });
      } else {
        await api.POST(projectKeyPath, { params, body: change });
      }
    },
    onSuccess(_data, _change, _result, { client }) {
      return client.invalidateQueries(filter);
    },
    onError(error, _change, _result, { client }) {
      if (
        error instanceof ProblemError &&
        (error.status === 401 || error.status === 403 || error.status === 409)
      )
        return client.invalidateQueries(filter);
    },
  });
}
