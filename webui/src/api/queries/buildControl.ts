import { useMutation } from "@tanstack/react-query";
import { sourcePackageName } from "../../build/sourcePackage";
import { api, sessionOptions } from "../client";
import { keys } from "../keys";
import { invalidatePermissions } from "../problemMessage";

type Target = { repository: string; arch: string };

type Selection = { project: string; packageName: string } & (
  | { action: "abortbuild" | "restartbuild"; target: Target }
  | { action: "wipebinaries"; target?: Target }
);

export function useBuildControl(project: string, packageName: string) {
  return useMutation({
    mutationKey: ["build-control", project, packageName],
    retry: false,
    async mutationFn(selection: Selection, { client }) {
      const session = await client.ensureQueryData(sessionOptions);
      if (!session.csrf_token)
        throw new Error("Sign in again before changing a build.");

      const options = {
        params: {
          path: { project: selection.project, package: selection.packageName },
          header: { "X-CSRF-Token": session.csrf_token },
        },
        body: selection.target ?? {},
      };
      switch (selection.action) {
        case "abortbuild":
          await api.POST(
            "/ui-api/v1/projects/{project}/packages/{package}/abortbuild",
            options,
          );
          break;
        case "restartbuild":
          await api.POST(
            "/ui-api/v1/projects/{project}/packages/{package}/restartbuild",
            options,
          );
          break;
        case "wipebinaries":
          await api.POST(
            "/ui-api/v1/projects/{project}/packages/{package}/wipebinaries",
            options,
          );
          break;
      }
    },
    onError(error, selection) {
      invalidatePermissions(
        error,
        selection.project,
        sourcePackageName(selection.packageName),
      );
    },
    onSuccess(_data, { project, packageName, action, target }, _result, ctx) {
      void ctx.client.invalidateQueries({ queryKey: keys.results(project) });
      if (action === "wipebinaries") {
        void ctx.client.invalidateQueries({
          queryKey: target
            ? keys.binaries(
                project,
                packageName,
                target.repository,
                target.arch,
              )
            : keys.packageBinaries(project, packageName),
        });
      } else {
        void ctx.client.invalidateQueries({
          queryKey: keys.log(
            project,
            packageName,
            target.repository,
            target.arch,
          ),
        });
      }
    },
  });
}
