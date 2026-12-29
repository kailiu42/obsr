import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  RouterProvider,
} from "@tanstack/react-router";
import { act, render, screen } from "@testing-library/react";
import { delay, http, HttpResponse } from "msw";
import { useState } from "react";
import { expect, test } from "vitest";
import type { Schema } from "../../api/client";
import { problemResponse, server } from "../../test/server";
import { PackageRevisionDiff } from "./PackageRevisionDiff";

const path = "/ui-api/v1/projects/Factory/packages/hello";
const side = { project: "Factory", package: "hello", rev: "1", srcmd5: "abc" };
const file = {
  state: "renamed",
  oldName: "old.txt",
  newName: "new.txt",
  diff: "-  old\n+  <img src=x>\n",
  lines: 4,
  shown: 2,
  binary: false,
  truncated: true,
} satisfies Schema["PackageDiff"]["files"][number];

function view() {
  const client = new QueryClient();
  type Comparison = { rev: number; orev?: number; mode: "diff" | "linkdiff" };
  let update!: (comparison: Comparison) => void;
  const root = createRootRoute();
  const route = createRoute({
    getParentRoute: () => root,
    path: "/",
    component: function ComparisonView() {
      const [comparison, setComparison] = useState<Comparison>({
        rev: 1,
        mode: "diff",
      });
      update = setComparison;
      return (
        <PackageRevisionDiff
          project="Factory"
          packageName="hello"
          {...comparison}
        />
      );
    },
  });
  const router = createRouter({
    history: createMemoryHistory(),
    routeTree: root.addChildren([route]),
  });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return (rev: number, orev?: number, mode: Comparison["mode"] = "diff") =>
    act(() => update({ rev, orev, mode }));
}

test("shows the resolved empty-tree baseline and preserves literal diff content", async () => {
  server.use(
    http.get(`${path}/diff`, () =>
      HttpResponse.json({
        old: { ...side, rev: "0" },
        new: side,
        files: [
          file,
          {
            ...file,
            state: "added",
            oldName: null,
            newName: "blob",
            diff: null,
            binary: true,
            truncated: false,
          },
          {
            ...file,
            state: "deleted",
            oldName: "empty",
            newName: null,
            diff: null,
            truncated: false,
          },
        ],
      } satisfies Schema["PackageDiff"]),
    ),
  );
  view();
  expect(await screen.findByText(/Empty tree \(revision 0\)/)).toBeVisible();
  expect(
    screen.getByRole("link", { name: "old.txt → new.txt" }),
  ).toHaveAttribute("href", "/#diff-file-1");
  const text = screen.getByRole("region", {
    name: "Renamed: old.txt → new.txt",
  });
  expect(text.textContent).toBe(file.diff);
  expect(text.querySelector("img")).toBeNull();
  expect(text).toHaveAttribute("tabindex", "0");
  expect(
    screen.getByText("Diff truncated (2 of 4 lines shown)."),
  ).toBeVisible();
  expect(screen.getByText("Binary file; no text diff.")).toBeVisible();
  expect(screen.getByText("No text diff available.")).toBeVisible();
  expect(screen.queryByText("No file differences.")).toBeNull();
});

test("does not display an abandoned comparison after switching to a same-version baseline", async () => {
  let firstFinished!: () => void;
  const finished = new Promise<void>((resolve) => {
    firstFinished = resolve;
  });
  server.use(
    http.get(`${path}/diff`, async ({ request }) => {
      const query = new URL(request.url).searchParams;
      if (!query.has("orev")) {
        await delay(100);
        firstFinished();
        return HttpResponse.json({ old: side, new: side, files: [file] });
      }
      return HttpResponse.json({ old: side, new: side, files: [] });
    }),
  );
  const switchTo = view();
  expect(await screen.findByText("Loading comparison…")).toBeVisible();
  switchTo(1, 1);
  expect(await screen.findByText("No file differences.")).toBeVisible();
  await finished;
  expect(screen.queryByText("old.txt → new.txt")).toBeNull();
});

test.each([
  [400, "not_link", "This revision is not a source link."],
  [
    403,
    "source_access_no_permission",
    "Access to this source comparison is restricted.",
  ],
  [404, "revision_not_found", "A source revision could not be found."],
  [413, "diff_limit", "This comparison exceeds the diff size limit."],
])(
  "distinguishes %i %s without showing the old diff",
  async (status, code, message) => {
    server.use(
      http.get(`${path}/diff`, () =>
        HttpResponse.json({ old: side, new: side, files: [file] }),
      ),
      http.get(`${path}/linkdiff`, () =>
        problemResponse({ type: "about:blank", status, code, title: code }),
      ),
    );
    const switchTo = view();
    await screen.findByRole("link", { name: "old.txt → new.txt" });
    switchTo(1, undefined, "linkdiff");
    expect(await screen.findByRole("alert")).toHaveTextContent(message);
    expect(
      screen.queryByRole("navigation", { name: "Changed files" }),
    ).toBeNull();
  },
);
