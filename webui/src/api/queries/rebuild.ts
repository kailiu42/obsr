import { useMutation } from "@tanstack/react-query";
import { api, sessionOptions, type Schema } from "../client";
import { keys } from "../keys";
import { invalidatePermissions } from "../problemMessage";

type RebuildSelection = Pick<
  Schema["RebuildRequest"],
  "repository" | "arch"
> & {
  pkg?: string;
};

export function useRebuild(project: string) {
  return useMutation({
    async mutationFn({ pkg, repository, arch }: RebuildSelection, { client }) {
      const session = await client.ensureQueryData(sessionOptions);
      if (!session.csrf_token)
        throw new Error("Sign in again before triggering a rebuild.");

      // An accepted rebuild has no response body.
      await api.POST("/ui-api/v1/projects/{project}/rebuild", {
        params: {
          path: { project },
          header: { "X-CSRF-Token": session.csrf_token },
        },
        body: {
          packages: pkg === undefined ? undefined : [pkg],
          repository,
          arch,
        },
      });
    },
    onError(error, { pkg }) {
      invalidatePermissions(error, project, pkg);
    },
    onSuccess(_data, _selection, _result, { client }) {
      void client.invalidateQueries({ queryKey: keys.results(project) });
    },
  });
}
