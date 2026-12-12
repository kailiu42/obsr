import { queryOptions, useMutation } from "@tanstack/react-query";
import { draftApi, type Schema, unwrap } from "../draft";
import { keys } from "../keys";

type Kind = "meta" | "prjconf";
export type SourceDocument = Schema["Document"] & { etag: string | null };

function readDocument(result: {
  data?: Schema["Document"];
  response: Response;
}): SourceDocument {
  return { ...unwrap(result), etag: result.response.headers.get("ETag") };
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
          ? await draftApi.GET(`/ui-api/v1/projects/{project}/${kind}`, {
              params: { path: { project } },
              signal,
            })
          : await draftApi.GET(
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
    async mutationFn({ content, etag }: SourceDocument) {
      const header = etag === null ? undefined : { "If-Match": etag };
      const body = { content };
      const result =
        pkg === undefined
          ? await draftApi.PUT(`/ui-api/v1/projects/{project}/${kind}`, {
              params: { path: { project }, header },
              body,
            })
          : await draftApi.PUT(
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
        await client.invalidateQueries({
          queryKey: keys.package(project, pkg),
        });
        return;
      }
      const refresh = client.invalidateQueries({ queryKey });
      if (kind === "prjconf") return refresh;
      // The project overview also supplies the repositories tab.
      await Promise.all([
        refresh,
        client.invalidateQueries({ queryKey: keys.project(project) }),
        client.invalidateQueries({
          queryKey: keys.results(project),
          refetchType: "all",
        }),
      ]);
    },
  });
}
