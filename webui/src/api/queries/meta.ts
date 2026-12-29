import { queryOptions, useMutation } from "@tanstack/react-query";
import { api, sessionOptions, type Schema, unwrap } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";
import { invalidateAssignments } from "./assignments";
import { readYoctoConfig, writeYoctoConfig, yoctoRevisionsKey } from "./yocto";

type Kind = "meta" | "prjconf" | "yocto";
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
  rev?: string,
) {
  const key = keys.document(project, pkg, kind);
  return queryOptions({
    queryKey: rev === undefined ? key : ([...key, rev] as const),
    async queryFn({ signal }) {
      if (kind === "yocto") {
        try {
          return readDocument(await readYoctoConfig(project, rev, signal));
        } catch (error) {
          if (
            rev === undefined &&
            error instanceof ProblemError &&
            error.status === 404 &&
            error.code === "unknown_yocto_config"
          )
            return { content: "", etag: '"0"' };
          throw error;
        }
      }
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
    async mutationFn(
      { content, etag, comment }: SourceDocument & { comment?: string },
      { client },
    ) {
      const session = await client.ensureQueryData(sessionOptions);
      if (!session.csrf_token) throw new Error("Sign in again before saving.");
      const header = { "If-Match": etag, "X-CSRF-Token": session.csrf_token };
      const body = { content };
      if (kind === "yocto")
        return readDocument(
          await writeYoctoConfig(project, header, { content, comment }),
        );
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
    async onMutate({ content, etag }, { client }) {
      if (kind === "yocto") return;
      await client.cancelQueries({ queryKey });
      const previous = client.getQueryData(queryKey);
      client.setQueryData(queryKey, { content, etag });
      return previous;
    },
    onError(_error, _next, previous, { client }) {
      if (kind !== "yocto") client.setQueryData(queryKey, previous);
    },
    async onSuccess(saved, _next, _previous, { client }) {
      if (kind === "yocto") {
        await client.cancelQueries({ queryKey, exact: true });
        client.setQueryData(queryKey, saved);
        await client.invalidateQueries({
          queryKey: yoctoRevisionsKey(project),
        });
        return;
      }
      client.setQueryData(queryKey, saved);
      if (pkg !== undefined) {
        await Promise.all([
          client.invalidateQueries({ queryKey: keys.package(project, pkg) }),
          client.invalidateQueries({
            queryKey: keys.scmsync(project, pkg),
            exact: true,
          }),
          invalidateAssignments(client, project, pkg),
        ]);
        return;
      }
      const refresh = client.invalidateQueries({ queryKey });
      if (kind === "prjconf") {
        await Promise.all([
          refresh,
          client.invalidateQueries({ queryKey: keys.flagBaseline(project) }),
        ]);
        return;
      }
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
