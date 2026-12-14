import { queryOptions, useMutation } from "@tanstack/react-query";
import { api, sessionOptions, type Schema, unwrap } from "../client";
import { keys } from "../keys";
import { invalidateAssignments } from "./assignments";

type Kind = "meta" | "prjconf";
export type SourceDocument = Schema["MetaDocument"] & { etag: string };

function readDocument(result: {
  data?: Schema["MetaDocument"];
  response: Response;
}): SourceDocument {
  const etag = result.response.headers.get("ETag");
  if (!etag)
    throw new Error("Missing document version. Reload before editing.");
  return { ...unwrap(result), etag };
}

export function documentOptions(
  project: string,
  pkg: string | undefined,
  kind: Kind,
) {
  return queryOptions({
    queryKey: keys.document(project, pkg, kind),
    async queryFn({ signal }) {
      const result =
        pkg === undefined
          ? await api.GET(`/ui-api/v1/projects/{project}/${kind}`, {
              params: { path: { project } },
              signal,
            })
          : await api.GET(
              "/ui-api/v1/projects/{project}/packages/{package}/meta",
              {
                params: { path: { project, package: pkg } },
                signal,
              },
            );
      return readDocument(result);
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function useSaveDocument(
  project: string,
  pkg: string | undefined,
  kind: Kind,
) {
  const { queryKey } = documentOptions(project, pkg, kind);
  return useMutation({
    async mutationFn({ content, etag }: SourceDocument, { client }) {
      const session = await client.ensureQueryData(sessionOptions);
      if (!session.csrf_token) throw new Error("Sign in again before saving.");
      const header = { "If-Match": etag, "X-CSRF-Token": session.csrf_token };
      const body = { content };
      const result =
        pkg === undefined
          ? await api.PUT(`/ui-api/v1/projects/{project}/${kind}`, {
              params: { path: { project }, header },
              body,
            })
          : await api.PUT(
              "/ui-api/v1/projects/{project}/packages/{package}/meta",
              {
                params: { path: { project, package: pkg }, header },
                body,
              },
            );
      return readDocument(result);
    },
    async onMutate(next, { client }) {
      await client.cancelQueries({ queryKey });
      const previous = client.getQueryData(queryKey);
      client.setQueryData(queryKey, next);
      return previous;
    },
    onError(_error, _next, previous, { client }) {
      client.setQueryData(queryKey, previous);
    },
    async onSuccess(saved, _next, _previous, { client }) {
      client.setQueryData(queryKey, saved);
      if (pkg !== undefined) {
        await Promise.all([
          client.invalidateQueries({ queryKey: keys.package(project, pkg) }),
          invalidateAssignments(client, project, pkg),
        ]);
        return;
      }
      const refresh = client.invalidateQueries({ queryKey });
      if (kind === "prjconf") return refresh;
      // The project overview also supplies the repositories tab.
      await Promise.all([
        refresh,
        client.invalidateQueries({ queryKey: keys.project(project) }),
        invalidateAssignments(client, project, undefined),
        client.invalidateQueries({
          queryKey: keys.results(project),
          refetchType: "all",
        }),
      ]);
    },
  });
}
