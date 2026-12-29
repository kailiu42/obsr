import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { files } from "../../test/fixtures/p1";
import { server } from "../../test/server";
import { queryClient, type Schema } from "../client";
import { filesOptions } from "./packages";
import { projectPageOptions } from "./projects";

test("historical files never replace the package's latest committed source in the cache", async () => {
  server.use(
    http.get(
      "/ui-api/v1/projects/Factory/packages/hello/files",
      ({ request }) => {
        const rev = new URL(request.url).searchParams.get("rev");
        if (rev === "latest") return HttpResponse.json(files);
        return HttpResponse.json({
          ...files,
          rev: rev ?? "upload",
          files: [],
        } satisfies Schema["SourceFiles"]);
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

test("project pages preserve opaque cursors and cache visibility, search and page size separately", async () => {
  server.use(
    http.get("/ui-api/v1/projects", ({ request }) => {
      const params = new URL(request.url).searchParams;
      const q = params.get("q");
      const all = params.get("all") === "true";
      const next = params.get("cursor") === "home:alice+tools";
      const name = next
        ? `home:bob-${params.get("limit")}`
        : "home:alice+tools";
      return HttpResponse.json({
        items: all && q === "home:" ? [{ name, title: "" }] : [],
        next_cursor: all && q === "home:" && !next ? name : null,
      } satisfies Schema["ProjectPage"]);
    }),
  );
  const limited = await queryClient.ensureQueryData(
    projectPageOptions("home:", false, 25),
  );
  expect(limited.items).toEqual([]);
  const first = await queryClient.ensureQueryData(
    projectPageOptions("home:", true, 25),
  );
  expect(first.items.map(({ name }) => name)).toEqual(["home:alice+tools"]);
  for (const limit of [25, 50]) {
    const next = await queryClient.ensureQueryData(
      projectPageOptions("home:", true, limit, first.next_cursor!),
    );
    expect(next.items.map(({ name }) => name)).toEqual([`home:bob-${limit}`]);
  }
  const other = await queryClient.ensureQueryData(
    projectPageOptions("base", true, 25),
  );
  expect(other.items).toEqual([]);
});
