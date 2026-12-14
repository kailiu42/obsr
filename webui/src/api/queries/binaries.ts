import { queryOptions } from "@tanstack/react-query";
import { api, unwrap } from "../client";
import { keys } from "../keys";
import type { operations } from "../schema.gen";

type BinaryTarget = operations["listBuildBinaries"]["parameters"]["path"];

const binariesPath =
  "/ui-api/v1/projects/{project}/packages/{package}/repositories/{repository}/{arch}/binaries";

export function binariesOptions(path: BinaryTarget) {
  return queryOptions({
    queryKey: keys.binaries(
      path.project,
      path.package,
      path.repository,
      path.arch,
    ),
    async queryFn({ signal }) {
      return unwrap(await api.GET(binariesPath, { params: { path }, signal }));
    },
    staleTime: 30_000,
    retry: false,
  });
}

export async function fetchBinary(path: BinaryTarget, filename: string) {
  const { data, response } = await api.GET(`${binariesPath}/{filename}`, {
    params: { path: { ...path, filename } },
    parseAs: "blob",
  });
  // Successful zero-byte responses bypass the client's parser.
  return data ?? (await response.blob());
}
