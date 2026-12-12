import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { files } from "../../test/fixtures/p1";
import { server } from "../../test/server";
import { queryClient } from "../client";
import type { Schema } from "../draft";
import { filesOptions } from "./packages";
import { projectsOptions } from "./projects";

test("historical files never replace the package's latest source in the cache", async () => {
  server.use(
    http.get(
      "/ui-api/v1/projects/Factory/packages/hello/files",
      ({ request }) => {
        const rev = new URL(request.url).searchParams.get("rev");
        return HttpResponse.json(
          rev === "1"
            ? ({ ...files, rev, files: [] } satisfies Schema["Files"])
            : files,
        );
      },
    ),
  );
  const latest = filesOptions("Factory", "hello");
  await queryClient.ensureQueryData(latest);
  const previous = await queryClient.ensureQueryData(
    filesOptions("Factory", "hello", "1"),
  );
  expect(previous.files).toEqual([]);
  expect((await queryClient.ensureQueryData(latest)).files).toEqual(
    files.files,
  );
});

test("a project cursor is opaque and scoped to the current query and visibility", async () => {
  server.use(
    http.get("/ui-api/v1/projects", ({ request }) => {
      const params = new URL(request.url).searchParams;
      const q = params.get("q");
      const all = params.get("all") === "true";
      const next = params.get("cursor") === "home:alice+/=";
      const name = next ? "home:bob" : "home:alice";
      return HttpResponse.json({
        items: all && q === "home:" ? [{ name, title: "" }] : [],
        next_cursor: !next && all ? "home:alice+/=" : null,
      } satisfies Schema["ProjectList"]);
    }),
  );
  const limited = await queryClient.ensureInfiniteQueryData(
    projectsOptions("home:"),
  );
  expect(limited.pages[0]?.items).toEqual([]);
  const all = await queryClient.fetchInfiniteQuery({
    ...projectsOptions("home:", true),
    pages: 2,
  });
  expect(
    all.pages.flatMap((page) => page.items.map((item) => item.name)),
  ).toEqual(["home:alice", "home:bob"]);
  const other = await queryClient.ensureInfiniteQueryData(
    projectsOptions("base", true),
  );
  expect(other.pages[0]?.items).toEqual([]);
});
