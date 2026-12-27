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

export function logUrl(target: LogTarget) {
  return logPath.replace(/\{(\w+)\}/g, (_, key: keyof LogTarget) =>
    encodeURIComponent(target[key]),
  );
}

export function logDownloadUrl(target: LogTarget, which: "current" | "last") {
  return `${logUrl(target)}/download?which=${which}`;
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
