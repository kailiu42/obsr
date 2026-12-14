import { queryOptions, useMutation } from "@tanstack/react-query";
import {
  api,
  queryClient,
  sessionOptions,
  type Schema,
  unwrap,
} from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";
import { invalidatePermissions } from "../problemMessage";
import { packageOptions } from "./packages";

const filePath =
  "/ui-api/v1/projects/{project}/packages/{package}/files/{file}";
const blobPath =
  "/ui-api/v1/projects/{project}/packages/{package}/blobs/{file}";
const commitPath = "/ui-api/v1/projects/{project}/packages/{package}/commits";

export function fileContentOptions(
  project: string,
  pkg: string,
  name: string,
  rev: number,
) {
  return queryOptions({
    queryKey: keys.fileContent(project, pkg, name, rev),
    async queryFn({ signal }) {
      try {
        const result = await api.GET(filePath, {
          params: {
            path: { project, package: pkg, file: name },
            query: { rev: String(rev), expand: false },
          },
          parseAs: "arrayBuffer",
          signal,
        });
        // openapi-fetch skips parsing successful responses with zero length.
        if (
          result.response.status === 200 &&
          result.response.headers.get("Content-Length") === "0"
        )
          return new ArrayBuffer(0);
        return unwrap(result);
      } catch (error) {
        invalidatePermissions(error, project, pkg);
        throw error;
      }
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function sourceDownloadHref(
  project: string,
  pkg: string,
  name: string,
  rev: number,
) {
  return `${filePath
    .replace("{project}", () => encodeURIComponent(project))
    .replace("{package}", () => encodeURIComponent(pkg))
    .replace("{file}", () =>
      encodeURIComponent(name),
    )}?rev=${rev}&expand=false`;
}

export function isWritableSourceFile(name: string) {
  return name !== "_attribute" && !name.startsWith("_service:");
}

export function isStaleSourceRevision(error: unknown) {
  return (
    error instanceof ProblemError &&
    error.status === 409 &&
    error.code === "stale_revision"
  );
}

export async function reloadSourceHead(project: string, pkg: string) {
  try {
    const data = await queryClient.fetchQuery({
      ...packageOptions(project, pkg),
      staleTime: 0,
    });
    await queryClient.invalidateQueries(
      { queryKey: keys.files(project, pkg, "latest"), exact: true },
      { throwOnError: true },
    );
    return data.current?.rev ?? 0;
  } catch (error) {
    invalidatePermissions(error, project, pkg);
    throw error;
  }
}

type Upload = {
  name: string;
  content: Blob | ArrayBuffer;
};

type SourceChanges = Pick<Schema["SourceCommit"], "base_rev" | "delete"> & {
  comment: string;
  uploads: Upload[];
  onProgress?: (uploaded: number) => void;
};

type CsrfHeader = { "X-CSRF-Token": string };

async function uploadBlob(
  project: string,
  pkg: string,
  upload: Upload,
  header: CsrfHeader,
) {
  return unwrap(
    await api.PUT(blobPath, {
      params: {
        path: { project, package: pkg, file: upload.name },
        header,
      },
      headers: { "Content-Type": "application/octet-stream" },
      body: upload.content,
      bodySerializer: (body) => body,
    }),
  );
}

async function uploadBatch(
  project: string,
  pkg: string,
  { uploads, onProgress }: SourceChanges,
  header: CsrfHeader,
) {
  const upsert = new Array<Schema["SourceUpsert"]>(uploads.length);
  let next = 0;
  let uploaded = 0;
  let stopped = false;
  let failure: unknown;

  async function uploadNext() {
    while (!stopped && next < uploads.length) {
      const index = next++;
      const upload = uploads[index]!;
      try {
        const { md5 } = await uploadBlob(project, pkg, upload, header);
        upsert[index] = { name: upload.name, md5 };
        onProgress?.(++uploaded);
      } catch (error) {
        if (!stopped) {
          stopped = true;
          failure = error;
        }
      }
    }
  }

  // Drain in-flight requests after a failure without starting more uploads.
  await Promise.all(
    Array.from({ length: Math.min(3, uploads.length) }, uploadNext),
  );
  if (stopped) throw failure;
  return upsert;
}

export function useCommitSources(project: string, pkg: string) {
  return useMutation({
    retry: false,
    async mutationFn(changes: SourceChanges, { client }) {
      const session = await client.ensureQueryData(sessionOptions);
      if (!session.csrf_token)
        throw new Error("Sign in again before committing changes.");
      const header = { "X-CSRF-Token": session.csrf_token };
      const upsert = await uploadBatch(project, pkg, changes, header);
      return unwrap(
        await api.POST(commitPath, {
          params: {
            path: { project, package: pkg },
            header,
          },
          body: {
            base_rev: changes.base_rev,
            comment: changes.comment,
            delete: changes.delete,
            upsert,
          },
        }),
      );
    },
    onError(error) {
      invalidatePermissions(error, project, pkg);
    },
    async onSuccess(_data, _changes, _result, { client }) {
      await Promise.all([
        client.invalidateQueries({ queryKey: keys.package(project, pkg) }),
        client.invalidateQueries({
          queryKey: keys.files(project, pkg, "latest"),
          exact: true,
        }),
        client.invalidateQueries({ queryKey: keys.revisions(project, pkg) }),
        client.invalidateQueries({ queryKey: keys.results(project) }),
      ]);
    },
  });
}
