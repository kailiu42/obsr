import { queryOptions, useMutation } from "@tanstack/react-query";
import { api, sessionOptions, type Schema, unwrap } from "../client";
import { keys } from "../keys";
import { invalidatePermissions } from "../problemMessage";
import { invalidateAssignments } from "./assignments";

export function architecturesOptions() {
  return queryOptions({
    queryKey: keys.architectures(),
    async queryFn({ signal }) {
      return unwrap(await api.GET("/ui-api/v1/architectures", { signal }));
    },
    staleTime: 30_000,
    retry: false,
  });
}

export function useCreateProject(namespace?: string) {
  return useMutation({
    async mutationFn(body: Schema["CreateProject"], { client }) {
      const { csrf_token } = await client.ensureQueryData(sessionOptions);
      if (!csrf_token)
        throw new Error("Sign in again before creating a project.");
      return unwrap(
        await api.POST("/ui-api/v1/projects", {
          params: { header: { "X-CSRF-Token": csrf_token } },
          body,
        }),
      );
    },
    onError(error) {
      invalidatePermissions(error, namespace);
    },
    async onSuccess(saved, _body, _previous, { client }) {
      const project = saved.name;
      client.setQueryData(keys.project(project), saved);
      await Promise.all([
        client.invalidateQueries({ queryKey: ["projects"] }),
        invalidateAssignments(client, project, undefined),
        client.invalidateQueries({ queryKey: keys.projectKey(project) }),
        client.invalidateQueries({ queryKey: keys.packages(project) }),
        client.invalidateQueries({ queryKey: keys.results(project) }),
        client.invalidateQueries({
          queryKey: keys.document(project, undefined, "meta"),
        }),
      ]);
    },
  });
}

export function useCreatePackage(project: string) {
  return useMutation({
    async mutationFn(body: Schema["CreatePackage"], { client }) {
      const { csrf_token } = await client.ensureQueryData(sessionOptions);
      if (!csrf_token)
        throw new Error("Sign in again before creating a package.");
      return unwrap(
        await api.POST("/ui-api/v1/projects/{project}/packages", {
          params: {
            path: { project },
            header: { "X-CSRF-Token": csrf_token },
          },
          body,
        }),
      );
    },
    onError(error) {
      invalidatePermissions(error, project);
    },
    async onSuccess(saved, _body, _previous, { client }) {
      client.setQueryData(keys.package(project, saved.name), saved);
      await Promise.all([
        invalidateAssignments(client, project, saved.name),
        client.invalidateQueries({ queryKey: keys.packages(project) }),
        client.invalidateQueries({ queryKey: keys.project(project) }),
        client.invalidateQueries({ queryKey: keys.results(project) }),
        client.invalidateQueries({
          queryKey: keys.document(project, saved.name, "meta"),
        }),
      ]);
    },
  });
}

export function useReplaceRepositories(project: string) {
  return useMutation({
    async mutationFn(
      {
        etag,
        repositories,
      }: { etag: string; repositories: Schema["RepositoryInput"][] },
      { client },
    ) {
      const { csrf_token } = await client.ensureQueryData(sessionOptions);
      if (!csrf_token) throw new Error("Sign in again before saving.");
      return unwrap(
        await api.PUT("/ui-api/v1/projects/{project}/repositories", {
          params: {
            path: { project },
            header: { "If-Match": etag, "X-CSRF-Token": csrf_token },
          },
          body: { repositories },
        }),
      );
    },
    onError(error) {
      invalidatePermissions(error, project);
    },
    async onSuccess(saved, _body, _previous, { client }) {
      client.setQueryData(keys.project(project), saved);
      await Promise.all([
        invalidateAssignments(client, project, undefined),
        client.invalidateQueries({ queryKey: keys.results(project) }),
        client.invalidateQueries({
          queryKey: keys.document(project, undefined, "meta"),
        }),
      ]);
    },
  });
}
