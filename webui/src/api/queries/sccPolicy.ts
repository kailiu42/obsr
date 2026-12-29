import { queryOptions, useMutation } from "@tanstack/react-query";
import { api, sessionOptions, type Schema, unwrap } from "../client";
import { keys } from "../keys";

const path = "/ui-api/v1/projects/{project}/scc-policy";
export type SccPolicy = Schema["SccPolicyDocument"] & { etag: string | null };

function readPolicy(result: {
  data?: Schema["SccPolicyDocument"];
  response: Response;
}): SccPolicy {
  const etag = result.response.headers.get("ETag");
  return {
    ...unwrap(result),
    etag: etag && /^"[^"]*"$/.test(etag) ? etag : null,
  };
}

export function sccPolicyOptions(project: string, login: string | null) {
  return queryOptions({
    queryKey: keys.sccPolicy(project, login),
    queryFn: async ({ signal }) =>
      readPolicy(
        await api.GET(path, { params: { path: { project } }, signal }),
      ),
    retry: false,
  });
}

export function useSaveSccPolicy(project: string, login: string | null) {
  const queryKey = keys.sccPolicy(project, login);
  return useMutation({
    async mutationFn(
      { body, etag }: { body: Schema["SccPolicyOptions"]; etag: string },
      { client },
    ) {
      const session = await client.ensureQueryData(sessionOptions);
      if (!login || session.user?.login !== login || !session.csrf_token)
        throw new Error("Sign in again before saving.");
      return readPolicy(
        await api.PUT(path, {
          params: {
            path: { project },
            header: { "If-Match": etag, "X-CSRF-Token": session.csrf_token },
          },
          body,
        }),
      );
    },
    async onSuccess(saved, _variables, _result, { client }) {
      await client.cancelQueries({ queryKey, exact: true });
      client.setQueryData(queryKey, saved);
    },
  });
}
