import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider, createMemoryHistory } from "@tanstack/react-router";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test } from "vitest";
import { queryClient } from "../api/client";
import type { Schema } from "../api/draft";
import { createAppRouter } from "../router";
import { pkg, project, revisions } from "../test/fixtures/p1";
import { problemResponse, server } from "../test/server";

function browse(url: string) {
  const router = createAppRouter(
    createMemoryHistory({ initialEntries: [url] }),
  );
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
}

const projectPath = "/ui-api/v1/projects/Factory";
const packagePath = `${projectPath}/packages/hello`;

test("filters the project's packages by title locally, including mixed case", async () => {
  const user = userEvent.setup();
  let reads = 0;
  server.use(
    http.get(`${projectPath}/packages`, () => {
      reads++;
      return HttpResponse.json({
        items: [
          { name: "hello", title: "Hello world" },
          { name: "tools", title: "Utilities" },
        ],
      } satisfies Schema["PackageList"]);
    }),
  );
  browse("/project/show/Factory");
  await screen.findByRole("heading", { name: project.title });
  expect(screen.getByText(project.description)).toBeVisible();
  const filter = screen.getByRole("searchbox", { name: "Filter packages" });
  await user.type(filter, "WoRlD");
  expect(screen.getByText("1 of 2")).toBeVisible();
  await user.type(filter, "s");
  expect(screen.getByText("No matching packages.")).toBeVisible();
  await user.clear(filter);
  expect(screen.getByText("2 of 2")).toBeVisible();
  expect(reads).toBe(1);
});

test("shows package metadata, source details and a broken source link", async () => {
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({
        ...pkg,
        linkinfo: {
          project: "Base",
          package: "hello",
          error: "Missing target",
        },
      } satisfies Schema["Package"]),
    ),
  );
  browse("/package/show/Factory/hello");
  await screen.findByRole("heading", { name: pkg.title });
  expect(screen.getByText(pkg.description)).toBeVisible();
  expect(screen.getByText(/Current revision:/)).toHaveTextContent(
    "Current revision: 2",
  );
  expect(screen.getByRole("link", { name: "Base/hello" })).toHaveAttribute(
    "href",
    "/package/show/Base/hello",
  );
  expect(screen.getByText(/Missing target/)).toBeVisible();
  const files = within(
    screen.getByRole("table", { name: "Source files at revision 2" }),
  );
  expect(files.getByRole("rowheader", { name: "hello.spec" })).toBeVisible();
  expect(files.getByText(pkg.current.srcmd5)).toBeVisible();
});

test("an empty package does not depend on a files endpoint for the latest revision", async () => {
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({ ...pkg, current: null } satisfies Schema["Package"]),
    ),
    http.get(
      `${packagePath}/files`,
      () => new HttpResponse(null, { status: 404 }),
    ),
  );
  browse("/package/show/Factory/hello");
  expect(
    await screen.findByText("This package has no revisions."),
  ).toBeVisible();
});

test("loads older revisions with the returned before token, preserving newest first", async () => {
  const user = userEvent.setup();
  server.use(
    http.get(`${packagePath}/revisions`, ({ request }) => {
      const older =
        new URL(request.url).searchParams.get("before") === "previous+page";
      return HttpResponse.json({
        items: older ? revisions.items.slice(1) : revisions.items.slice(0, 1),
        next_before: older ? null : "previous+page",
      } satisfies Schema["Revisions"]);
    }),
  );
  browse("/package/revisions/Factory/hello");
  await screen.findByText("Update hello");
  expect(screen.queryByText("Initial package")).toBeNull();
  await user.click(screen.getByRole("button", { name: "Load more" }));
  await screen.findByText("Initial package");
  expect(
    screen
      .getAllByRole("link", { name: /^Revision \d+$/ })
      .map((link) => link.textContent),
  ).toEqual(["Revision 2", "Revision 1"]);
  expect(screen.queryByRole("button", { name: "Load more" })).toBeNull();
});

test.each([
  {
    status: 403,
    heading: "Access denied",
    path: projectPath,
    url: "/project/show/Factory",
  },
  {
    status: 404,
    heading: "Page Not Found",
    path: packagePath,
    url: "/package/show/Factory/hello",
  },
])(
  "shows $heading for a $status while browsing",
  async ({ status, heading, path, url }) => {
    server.use(
      http.get(path, () =>
        problemResponse({
          status,
          title: "Unavailable",
          type: "about:blank",
          code: "unavailable",
        }),
      ),
    );
    browse(url);
    expect(await screen.findByRole("heading", { name: heading })).toBeVisible();
  },
);
