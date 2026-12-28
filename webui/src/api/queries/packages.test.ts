import { QueryClient } from "@tanstack/react-query";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { server } from "../../test/server";
import { type Schema } from "../client";
import { packageDiffOptions } from "./packages";

test("keeps an explicit empty baseline separate and revalidates a moving link", async () => {
  const client = new QueryClient();
  const project = "Factory";
  const pkg = "hello";
  const path = `/ui-api/v1/projects/${project}/packages/${pkg}`;
  const side = (rev: string) => ({
    project,
    package: pkg,
    rev,
    srcmd5: `digest-${rev}`,
  });
  const response = (baseline: string) =>
    HttpResponse.json({
      old: side(baseline),
      new: side("3"),
      files: [],
    } satisfies Schema["PackageDiff"]);
  let upstream = "4";

  server.use(
    http.get(`${path}/diff`, ({ request }) => {
      const query = new URL(request.url).searchParams;
      expect(query.get("rev")).toBe("3");
      return response(query.get("orev") ?? "2");
    }),
    http.get(`${path}/linkdiff`, ({ request }) => {
      expect(new URL(request.url).search).toBe("?rev=3");
      return response(upstream);
    }),
  );

  try {
    const previous = packageDiffOptions(project, pkg, "diff", 3);
    const empty = packageDiffOptions(project, pkg, "diff", 3, 0);
    const link = packageDiffOptions(project, pkg, "linkdiff", 3);

    expect((await client.fetchQuery(previous)).old.rev).toBe("2");
    expect((await client.fetchQuery(empty)).old.rev).toBe("0");
    expect((await client.fetchQuery(link)).old.rev).toBe("4");
    upstream = "5";
    expect((await client.fetchQuery(link)).old.rev).toBe("5");
  } finally {
    client.clear();
  }
});
