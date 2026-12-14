import { QueryClientProvider, useQuery } from "@tanstack/react-query";
import { act, renderHook, waitFor } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { createElement, type ReactNode } from "react";
import { expect, test } from "vitest";
import { authenticated } from "../../test/fixtures";
import { problemResponse, server } from "../../test/server";
import { queryClient, sessionOptions, type Schema } from "../client";
import { projectKeyOptions, useChangeProjectKey } from "./keys";

const project = "Parent:Child";
const path = "/ui-api/v1/projects/:project/key";
const own = {
  key: {
    source: "project",
    source_project: project,
    fingerprint: "0123456789abcdef0123456789abcdef01234567",
    algorithm: "rsa",
    expires_at: 1893456000,
    armored: "-----BEGIN PGP PUBLIC KEY BLOCK-----",
  },
  permissions: { create: true, extend: true, delete: true },
} satisfies Schema["ProjectKeyResponse"];

function observeKey() {
  queryClient.setQueryData(sessionOptions.queryKey, authenticated);
  return renderHook(
    () => ({
      key: useQuery(projectKeyOptions(project)),
      change: useChangeProjectKey(project),
    }),
    {
      wrapper: ({ children }: { children: ReactNode }) =>
        createElement(QueryClientProvider, { client: queryClient }, children),
    },
  );
}

test.each([undefined, 0])(
  "extends with %s days, then reads back the key after the empty response",
  async (days) => {
    const extended = {
      ...own,
      key: { ...own.key, expires_at: 1924992000 },
      permissions: { create: false, extend: false, delete: true },
    };
    let response: Schema["ProjectKeyResponse"] = own;
    let submitted: unknown;
    server.use(
      http.get(path, ({ params }) => {
        expect(params.project).toBe(project);
        return HttpResponse.json(response);
      }),
      http.post(path, async ({ params, request }) => {
        expect(params.project).toBe(project);
        expect(request.headers.get("X-CSRF-Token")).toBe(
          authenticated.csrf_token,
        );
        submitted = await request.json();
        response = extended;
        return new HttpResponse(null, { status: 204 });
      }),
    );
    const { result } = observeKey();
    await waitFor(() => expect(result.current.key.data).toEqual(own));
    await act(async () => {
      await result.current.change.mutateAsync({ action: "extend", days });
    });
    await waitFor(() => expect(result.current.key.data).toEqual(extended));
    expect(submitted).toEqual(
      days === undefined ? { action: "extend" } : { action: "extend", days: 0 },
    );
  },
);

test("a signing conflict refreshes the effective key instead of replaying the write", async () => {
  const inherited = {
    key: { ...own.key, source: "ancestor", source_project: "Parent" },
    permissions: { create: true, extend: false, delete: false },
  } satisfies Schema["ProjectKeyResponse"];
  let response: Schema["ProjectKeyResponse"] = own;
  let deletes = 0;
  server.use(
    http.get(path, () => HttpResponse.json(response)),
    http.delete(path, () => {
      deletes++;
      response = inherited;
      return problemResponse({
        type: "about:blank",
        title: "Signing key conflict",
        status: 409,
        code: "signing_key_conflict",
      });
    }),
  );
  const { result } = observeKey();
  await waitFor(() => expect(result.current.key.data).toEqual(own));
  await act(async () => {
    await expect(
      result.current.change.mutateAsync({ action: "delete" }),
    ).rejects.toMatchObject({ status: 409 });
  });
  await waitFor(() => expect(result.current.key.data).toEqual(inherited));
  expect(deletes).toBe(1);
});
