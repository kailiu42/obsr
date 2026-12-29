import { QueryClientProvider } from "@tanstack/react-query";
import { act, renderHook } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { createElement, type ReactNode } from "react";
import { expect, test } from "vitest";
import { authenticated } from "../../test/fixtures";
import { files, pkg } from "../../test/fixtures/p1";
import { problemResponse, server } from "../../test/server";
import { queryClient, sessionOptions, type Schema } from "../client";
import { keys } from "../keys";
import { problemMessage } from "../problemMessage";
import {
  fileContentOptions,
  isStaleSourceRevision,
  useCommitSources,
} from "./sources";

const project = "Factory";
const packageName = "hello";
const path = `/ui-api/v1/projects/${project}/packages/${packageName}`;
const blobPath = `${path}/blobs/:name`;
const commitPath = `${path}/commits`;
const committed = {
  revision: { ...pkg.current, rev: 3 },
  files: files.files,
} satisfies Schema["CommittedSources"];
const uploadedBlob = (name: string, size: number) =>
  ({
    md5: `${name}-md5`,
    sha256: `${name}-sha256`,
    size,
  }) satisfies Schema["SourceBlob"];

function sourceMutation() {
  queryClient.setQueryData(sessionOptions.queryKey, authenticated);
  const { result } = renderHook(() => useCommitSources(project, packageName), {
    wrapper: ({ children }: { children: ReactNode }) =>
      createElement(QueryClientProvider, { client: queryClient }, children),
  });
  return result.current.mutateAsync;
}

test("one commit uses the fixed base and server digests only after all raw uploads complete", async () => {
  const bytes = [0, 255, 128, 13, 10];
  const requests: {
    name: string;
    media: string | null;
    csrf: string | null;
    bytes: number[];
  }[] = [];
  let changes: unknown;
  const events: string[] = [];
  const snapshots = [
    keys.package(project, packageName),
    keys.files(project, packageName, "latest"),
    keys.revisions(project, packageName),
    [...keys.results(project), "matrix", packageName],
    keys.services(project, packageName, authenticated.user.login),
  ];
  snapshots.forEach((key) => queryClient.setQueryData(key, files));
  const historic = keys.files(project, packageName, "1");
  queryClient.setQueryData(historic, files);
  server.use(
    http.put(blobPath, async ({ params, request }) => {
      const name = String(params.name);
      const body = Array.from(new Uint8Array(await request.arrayBuffer()));
      requests.push({
        name,
        media: request.headers.get("Content-Type"),
        csrf: request.headers.get("X-CSRF-Token"),
        bytes: body,
      });
      events.push(`uploaded ${name}`);
      return HttpResponse.json(uploadedBlob(name, body.length));
    }),
    http.post(commitPath, async ({ request }) => {
      events.push("committed");
      changes = await request.json();
      return HttpResponse.json(committed);
    }),
  );
  const mutate = sourceMutation();
  await act(async () => {
    await mutate({
      base_rev: 0,
      comment: "Initial sources",
      delete: [],
      uploads: [
        { name: "binary data", content: Uint8Array.from(bytes).buffer },
        { name: "empty", content: new ArrayBuffer(0) },
      ],
    });
  });
  expect(requests).toEqual(
    expect.arrayContaining([
      {
        name: "binary data",
        media: "application/octet-stream",
        csrf: authenticated.csrf_token,
        bytes,
      },
      {
        name: "empty",
        media: "application/octet-stream",
        csrf: authenticated.csrf_token,
        bytes: [],
      },
    ]),
  );
  expect(events.slice(0, -1).sort()).toEqual([
    "uploaded binary data",
    "uploaded empty",
  ]);
  expect(events.at(-1)).toBe("committed");
  expect(changes).toEqual({
    base_rev: 0,
    comment: "Initial sources",
    upsert: [
      { name: "binary data", md5: "binary data-md5" },
      { name: "empty", md5: "empty-md5" },
    ],
    delete: [],
  } satisfies Schema["SourceCommit"]);
  for (const key of snapshots) {
    expect(queryClient.getQueryState(key)?.isInvalidated).toBe(true);
    expect(queryClient.getQueryData(key)).toBe(files);
  }
  expect(queryClient.getQueryState(historic)?.isInvalidated).toBe(false);
});

test("a partial upload failure preserves the 413 and never attempts to commit", async () => {
  const successful: string[] = [];
  let commits = 0;
  server.use(
    http.put(blobPath, async ({ params, request }) => {
      const name = String(params.name);
      const body = await request.arrayBuffer();
      if (name === "too-big") {
        return problemResponse({
          type: "about:blank",
          title: "Rejected",
          status: 413,
          code: "payload_too_large",
        });
      }
      successful.push(name);
      return HttpResponse.json(uploadedBlob(name, body.byteLength));
    }),
    http.post(commitPath, () => {
      commits++;
      return HttpResponse.json(committed);
    }),
  );
  const mutate = sourceMutation();
  await act(async () => {
    const result = mutate({
      base_rev: 7,
      comment: "Update sources",
      delete: [],
      uploads: ["valid", "too-big"].map((name) => ({
        name,
        content: new ArrayBuffer(0),
      })),
    });
    await expect(result).rejects.toMatchObject({ status: 413 });
    await result.catch((error: unknown) => {
      expect(problemMessage(error)).toMatch(/too large/i);
    });
  });
  expect(successful).toEqual(["valid"]);
  expect(commits).toBe(0);
});

test.each([
  { code: "stale_revision", message: /newer revision/i, reloadable: true },
  {
    code: "upload_pending",
    message: /commit or discard.*OBSR Rust CLI \(osc\).*try again/i,
    reloadable: false,
  },
])(
  "delete keeps its numbered base and handles $code without replaying",
  async ({ code, message, reloadable }) => {
    const requests: unknown[] = [];
    let uploads = 0;
    server.use(
      http.put(blobPath, () => {
        uploads++;
        return HttpResponse.json(uploadedBlob("unused", 0));
      }),
      http.post(commitPath, async ({ request }) => {
        requests.push(await request.json());
        return problemResponse({
          type: "about:blank",
          title: "Rejected",
          status: 409,
          code,
        });
      }),
    );
    const mutate = sourceMutation();
    await act(async () => {
      const result = mutate({
        base_rev: 2,
        comment: "Remove old source",
        delete: ["old.c"],
        uploads: [],
      });
      await expect(result).rejects.toMatchObject({ status: 409, code });
      await result.catch((error: unknown) => {
        expect(isStaleSourceRevision(error)).toBe(reloadable);
        expect(problemMessage(error)).toMatch(message);
      });
    });
    expect(uploads).toBe(0);
    expect(requests).toEqual([
      {
        base_rev: 2,
        comment: "Remove old source",
        upsert: [],
        delete: ["old.c"],
      } satisfies Schema["SourceCommit"],
    ]);
  },
);

test.each([200, 206])(
  "reads a numbered, unexpanded revision as untouched bytes on %i",
  async (status) => {
    const bytes = [0, 255, 128];
    server.use(
      http.get(`${path}/files/:name`, ({ request, params }) => {
        expect(params.name).toBe("_link");
        const query = new URL(request.url).searchParams;
        expect(query.get("rev")).toBe("7");
        expect(query.get("expand")).toBe("false");
        return new HttpResponse(Uint8Array.from(bytes).buffer, {
          status,
          headers: { "Content-Type": "application/octet-stream" },
        });
      }),
    );
    const data = await queryClient.fetchQuery(
      fileContentOptions(project, packageName, "_link", 7),
    );
    expect(Array.from(new Uint8Array(data))).toEqual(bytes);
  },
);

test("a zero-length source is still a downloadable and editable byte buffer", async () => {
  server.use(
    http.get(
      `${path}/files/empty`,
      () =>
        new HttpResponse(null, {
          headers: {
            "Content-Type": "application/octet-stream",
            "Content-Length": "0",
          },
        }),
    ),
  );
  const data = await queryClient.fetchQuery(
    fileContentOptions(project, packageName, "empty", 7),
  );
  expect(data).toEqual(new ArrayBuffer(0));
});
