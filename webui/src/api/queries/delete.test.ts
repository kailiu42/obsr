import { QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { createElement, type ReactNode } from "react";
import { expect, test, vi } from "vitest";
import { authenticated } from "../../test/fixtures";
import { problemResponse, server } from "../../test/server";
import { queryClient, sessionOptions } from "../client";
import { keys } from "../keys";
import { ProblemError } from "../problem";
import { useDeleteResource } from "./delete";
import { resultsOptions } from "./results";

const project = "Factory";
const pkg = "hello";
const projectPath = `/ui-api/v1/projects/${project}`;
const packagePath = `${projectPath}/packages/${pkg}`;

function deletion(packageName?: string) {
  queryClient.setQueryData(sessionOptions.queryKey, authenticated);
  const { result } = renderHook(() => useDeleteResource(project, packageName), {
    wrapper: ({ children }: { children: ReactNode }) =>
      createElement(QueryClientProvider, { client: queryClient }, children),
  });
  return result.current.mutateAsync;
}

test.each([
  { scope: "project", packageName: undefined, path: projectPath },
  { scope: "package", packageName: pkg, path: packagePath },
])(
  "$scope deletion cancels old reads and removes only its resource entries",
  async ({ packageName, path }) => {
    const packageKeys = [
      keys.package(project, pkg),
      keys.files(project, pkg),
      keys.files(project, pkg, "2"),
      keys.revisions(project, pkg),
      keys.fileContent(project, pkg, "hello.spec", 2),
      keys.binaries(project, pkg, "standard", "x86_64"),
      keys.binaries(project, `${pkg}:debug`, "standard", "x86_64"),
      keys.log(project, `${pkg}:debug`, "testing", "aarch64"),
      resultsOptions(project, `${pkg}:debug`).queryKey,
      keys.roles(project, pkg),
      keys.document(project, pkg, "meta"),
      keys.log(project, pkg, "standard", "x86_64"),
      resultsOptions(project, pkg).queryKey,
    ];
    const projectOnlyKeys = [
      keys.projectKey(project),
      keys.document(project, undefined, "prjconf"),
      keys.document(project, "another", "meta"),
      keys.log(project, "another", "standard", "x86_64"),
      keys.binaries(project, "hello-tools:debug", "standard", "x86_64"),
      keys.binaries(project, "_product:hello", "standard", "x86_64"),
    ];
    const projectSummaryKeys = [
      keys.project(project),
      keys.packages(project),
      resultsOptions(project).queryKey,
      resultsOptions(project, undefined, "matrix").queryKey,
    ];
    const listKeys = [keys.projects("", false), keys.projects("Factory", true)];
    const otherProjectKey = keys.project(`${project}:Staging`);
    for (const key of [
      ...packageKeys,
      ...projectOnlyKeys,
      ...projectSummaryKeys,
      ...listKeys,
      otherProjectKey,
    ]) {
      queryClient.setQueryData(key, "cached");
    }

    let oldSignal: AbortSignal | undefined;
    const oldRead = queryClient
      .fetchQuery({
        queryKey: keys.log(project, pkg, "testing", "aarch64"),
        queryFn({ signal }) {
          oldSignal = signal;
          return new Promise<never>((_resolve, reject) => {
            signal.addEventListener("abort", () => reject(signal.reason), {
              once: true,
            });
          });
        },
      })
      .catch(() => undefined);
    const requests: { csrf: string | null; search: [string, string][] }[] = [];
    server.use(
      http.delete(path, ({ request }) => {
        requests.push({
          csrf: request.headers.get("X-CSRF-Token"),
          search: [...new URL(request.url).searchParams.entries()],
        });
        return new HttpResponse(null, { status: 204 });
      }),
    );

    const mutate = deletion(packageName);
    await act(async () => {
      await mutate({ comment: " Retire & archive " });
      await oldRead;
    });

    expect(requests).toEqual([
      {
        csrf: authenticated.csrf_token,
        search: [["comment", "Retire & archive"]],
      },
    ]);
    expect(oldSignal?.aborted).toBe(true);
    expect(
      queryClient.getQueryState(keys.log(project, pkg, "testing", "aarch64")),
    ).toBeUndefined();
    const projectDeletion = packageName === undefined;
    for (const key of [
      ...packageKeys,
      ...(projectDeletion ? [...projectOnlyKeys, ...projectSummaryKeys] : []),
    ]) {
      expect(queryClient.getQueryState(key)).toBeUndefined();
    }

    for (const key of projectDeletion ? listKeys : projectSummaryKeys) {
      expect(queryClient.getQueryState(key)?.isInvalidated).toBe(true);
    }
    for (const key of [
      otherProjectKey,
      ...(projectDeletion ? [] : [...projectOnlyKeys, ...listKeys]),
    ]) {
      expect(queryClient.getQueryData(key)).toBe("cached");
      expect(queryClient.getQueryState(key)?.isInvalidated).toBe(false);
    }
  },
);

test.each(["_product", "_patchinfo"])(
  "deleting %s does not evict generated packages",
  async (base) => {
    const own = keys.binaries(project, base, "standard", "x86_64");
    const generated = keys.binaries(
      project,
      `${base}:demo`,
      "standard",
      "x86_64",
    );
    queryClient.setQueryData(own, "base");
    queryClient.setQueryData(generated, "generated");
    server.use(
      http.delete(
        `${projectPath}/packages/${base}`,
        () => new HttpResponse(null, { status: 204 }),
      ),
    );
    const mutate = deletion(base);
    await act(async () => {
      await mutate({});
    });
    expect(queryClient.getQueryState(own)).toBeUndefined();
    expect(queryClient.getQueryData(generated)).toBe("generated");
  },
);

test.each([
  {
    case: "blocking references",
    response: () =>
      problemResponse({
        type: "about:blank",
        code: "delete_error",
        title: "another package depends on this development source",
        status: 400,
      }),
    error: ProblemError,
  },
  {
    case: "an unexpected success response",
    response: () => HttpResponse.json({}),
    error: Error,
  },
])("keeps the resource on $case", async ({ response, error }) => {
  const key = keys.package(project, pkg);
  queryClient.setQueryData(key, "cached");
  server.use(http.delete(packagePath, response));
  const mutate = deletion(pkg);
  const onDeleted = vi.fn(() => Promise.resolve());
  await act(async () => {
    await expect(mutate({ onDeleted })).rejects.toBeInstanceOf(error);
  });
  expect(onDeleted).not.toHaveBeenCalled();
  expect(queryClient.getQueryData(key)).toBe("cached");
});
