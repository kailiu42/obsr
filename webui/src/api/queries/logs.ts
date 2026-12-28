import { queryOptions } from "@tanstack/react-query";
import { api, unwrap, type Schema } from "../client";
import { keys } from "../keys";

export type LogTarget = {
  project: string;
  package: string;
  repository: string;
  arch: string;
};

const logPath =
  "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/log";
const attemptLogPath =
  "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/jobs/{job_id}/attempts/{attempt}/log";

export function attemptLogOptions(
  target: LogTarget,
  jobId: number,
  attempt: number,
  offset: number,
  login: string | undefined,
) {
  const path = { ...target, job_id: jobId, attempt };
  return queryOptions({
    queryKey: keys.attemptLog(path, offset, login),
    queryFn: async ({ signal }) => {
      // Offset selects the API's bounded page. Advance by its byte cursor,
      // which can differ from both the page limit and the decoded text length.
      const page = unwrap(
        await api.GET(attemptLogPath, {
          params: { path, query: { offset } },
          signal,
        }),
      );
      if (
        page.state !== "archived" ||
        page.attempt !== attempt ||
        page.start_offset !== offset ||
        !Number.isSafeInteger(page.end_offset) ||
        page.end_offset < offset ||
        (page.end_offset === offset && page.text !== "")
      ) {
        throw new Error("Unexpected archived log page");
      }
      return page;
    },
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    retry: false,
  });
}

export function logUrl(target: LogTarget) {
  return logPath.replace(/\{(\w+)\}/g, (_, key: keyof LogTarget) =>
    encodeURIComponent(target[key]),
  );
}

export async function readLog(
  path: LogTarget,
  query: { tail_bytes: number } | { offset: number },
  signal: AbortSignal,
): Promise<Schema["BuildLog"]> {
  return unwrap(await api.GET(logPath, { params: { path, query }, signal }));
}

export function logOptions(target: LogTarget) {
  return queryOptions({
    queryKey: keys.log(
      target.project,
      target.package,
      target.repository,
      target.arch,
    ),
    queryFn: ({ signal }) =>
      readLog(target, { tail_bytes: 256 * 1024 }, signal),
    // An explicit refresh starts a new stream from the fetched snapshot,
    // even if the build has not applied the accepted command yet.
    structuralSharing: false,
    // The stream owns updates while mounted; a background tail fetch would
    // replace the scrollback with just the last few KiB.
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
    staleTime: 1_000,
    gcTime: 1_000,
    retry: false,
  });
}
