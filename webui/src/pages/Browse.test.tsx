import { QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider, createMemoryHistory } from "@tanstack/react-router";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { expect, test, vi } from "vitest";
import { queryClient, type Schema } from "../api/client";
import { createAppRouter } from "../router";
import { authenticated } from "../test/fixtures";
import { files, pkg, project, revisions } from "../test/fixtures/p1";
import { problemResponse, server } from "../test/server";

function browse(url: string, ...previous: string[]) {
  const history = createMemoryHistory({ initialEntries: [...previous, url] });
  const router = createAppRouter(history);
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return history;
}

const projectPath = "/ui-api/v1/projects/Factory";
const packagePath = `${projectPath}/packages/hello`;

test("can show all projects when browser storage is blocked", async () => {
  server.use(
    http.get("/ui-api/v1/projects", ({ request }) => {
      const all = new URL(request.url).searchParams.get("all") === "true";
      return HttpResponse.json({
        items: [{ name: all ? "home:alice" : "Factory", title: "" }],
        next_cursor: null,
      } satisfies Schema["ProjectPage"]);
    }),
  );
  const storage = vi
    .spyOn(window, "localStorage", "get")
    .mockImplementation(() => {
      throw new DOMException("Storage is blocked", "SecurityError");
    });
  try {
    browse("/project");
    const toggle = await screen.findByRole("checkbox", {
      name: "Show all projects",
    });
    expect(toggle).not.toBeChecked();
    await screen.findByRole("link", { name: "Factory" });
    await userEvent.click(toggle);
    expect(toggle).toBeChecked();
    await screen.findByRole("link", { name: "home:alice" });
  } finally {
    storage.mockRestore();
  }
});

test("restores the explicit project visibility when navigating the same route's history", async () => {
  const history = browse("/project?all=0", "/project?all=1");
  const findToggle = () =>
    screen.getByRole("checkbox", { name: "Show all projects" });
  expect(
    await screen.findByRole("checkbox", { name: "Show all projects" }),
  ).not.toBeChecked();
  await act(async () => history.back());
  await waitFor(() => expect(findToggle()).toBeChecked());
  await act(async () => history.forward());
  await waitFor(() => expect(findToggle()).not.toBeChecked());
});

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
        current: { ...pkg.current, time: 1_700_000_000 },
        linkinfo: {
          project: "Base",
          package: "hello",
          rev: null,
          error: "Missing target",
        },
      } satisfies Schema["PackageDetail"]),
    ),
    http.get(`${packagePath}/files`, () =>
      HttpResponse.json({
        ...files,
        files: files.files.map((file) => ({ ...file, mtime: 0 })),
      } satisfies Schema["SourceFiles"]),
    ),
  );
  browse("/package/show/Factory/hello");
  await screen.findByRole("heading", { name: pkg.title });
  expect(screen.getByText(pkg.description)).toBeVisible();
  const current = screen.getByText(/Current revision:/);
  expect(current).toHaveTextContent("Current revision: 2");
  expect(current.querySelector("time")).toHaveAttribute(
    "datetime",
    "2023-11-14T22:13:20.000Z",
  );
  expect(screen.getByRole("link", { name: "Base/hello" })).toHaveAttribute(
    "href",
    "/package/show/Base/hello",
  );
  expect(screen.getByText(/Missing target/)).toBeVisible();
  const table = screen.getByRole("table", {
    name: "Source files at revision 2",
  });
  expect(
    within(table).getByRole("rowheader", { name: "hello.spec" }),
  ).toBeVisible();
  expect(within(table).getByText(pkg.current.srcmd5)).toBeVisible();
  expect(table.querySelector("time")).toHaveAttribute(
    "datetime",
    "1970-01-01T00:00:00.000Z",
  );
});

test("links a file named new to its resolved historical revision, not the upload form", async () => {
  server.use(
    http.get("/ui-api/v1/session", () => HttpResponse.json(authenticated)),
    http.get(`${packagePath}/files`, () =>
      HttpResponse.json({
        ...files,
        files: files.files.map((file) => ({ ...file, name: "new" })),
      }),
    ),
  );
  browse(`/package/show/Factory/hello?rev=${files.srcmd5}`);
  expect(await screen.findByRole("link", { name: "new" })).toHaveAttribute(
    "href",
    "/projects/Factory/packages/hello/files/show/new?rev=2",
  );
  expect(screen.queryByRole("link", { name: "Add File" })).toBeNull();
  expect(screen.queryByRole("button", { name: /delete/i })).toBeNull();
});

test("service-generated files are readable but cannot be deleted", async () => {
  server.use(
    http.get("/ui-api/v1/session", () => HttpResponse.json(authenticated)),
    http.get(`${packagePath}/files`, () =>
      HttpResponse.json({
        ...files,
        files: files.files.map((file) => ({
          ...file,
          name: "_service:generated",
        })),
      }),
    ),
  );
  browse("/package/show/Factory/hello");
  await screen.findByRole("link", { name: "Add File" });
  expect(
    await screen.findByRole("link", { name: "_service:generated" }),
  ).toBeVisible();
  expect(screen.queryByRole("button", { name: /delete/i })).toBeNull();
});

test("shows source link errors without inventing a missing target", async () => {
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({
        ...pkg,
        linkinfo: { project: null, error: "Invalid _link" },
      } satisfies Schema["PackageDetail"]),
    ),
  );
  browse("/package/show/Factory/hello");
  const warning = await screen.findByText("Source link: Invalid _link");
  expect(warning).toBeVisible();
  expect(within(warning).queryByRole("link")).toBeNull();
});

test("an empty package does not depend on a files endpoint for the latest revision", async () => {
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({
        ...pkg,
        current: null,
      } satisfies Schema["PackageDetail"]),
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

test("reopens revision zero when the files response has no resolved revision", async () => {
  server.use(
    http.get(`${packagePath}/files`, ({ request }) =>
      new URL(request.url).searchParams.get("rev") === "0"
        ? HttpResponse.json({
            rev: null,
            vrev: null,
            srcmd5: "d41d8cd98f00b204e9800998ecf8427e",
            files: [],
          } satisfies Schema["SourceFiles"])
        : HttpResponse.json(files),
    ),
  );
  browse("/package/show/Factory/hello?rev=0");
  expect(await screen.findByText("No files in this revision.")).toBeVisible();
  expect(screen.getByText(/Showing revision 0/)).toBeVisible();
});

test.each([
  "/package/show/Factory/hello?rev=1",
  "/package/revisions/Factory/hello",
])("shows restricted source without requesting it at %s", async (url) => {
  let sourceReads = 0;
  const denied = () => {
    sourceReads++;
    return problemResponse({
      status: 403,
      title: "Source access denied",
      type: "about:blank",
      code: "source_access_no_permission",
    });
  };
  server.use(
    http.get(packagePath, () =>
      HttpResponse.json({
        ...pkg,
        current: null,
        linkinfo: null,
        permissions: { ...pkg.permissions, source_access: false },
      } satisfies Schema["PackageDetail"]),
    ),
    http.get(`${packagePath}/files`, denied),
    http.get(`${packagePath}/revisions`, denied),
  );
  browse(url);
  expect(
    await screen.findByText("Access to this package's source is restricted."),
  ).toBeVisible();
  expect(screen.queryByText("This package has no revisions.")).toBeNull();
  expect(sourceReads).toBe(0);
});

test("loads older revisions with the numeric before cursor, preserving newest first", async () => {
  const user = userEvent.setup();
  server.use(
    http.get(`${packagePath}/revisions`, ({ request }) => {
      const older = new URL(request.url).searchParams.get("before") === "2";
      return HttpResponse.json({
        items: older
          ? revisions.items.slice(1)
          : [{ ...pkg.current, time: -1 }],
        next_before: older ? null : 2,
      } satisfies Schema["RevisionPage"]);
    }),
  );
  browse("/package/revisions/Factory/hello");
  await screen.findByText("Update hello");
  const newest = screen.getByRole("link", { name: "Revision 2" });
  expect(newest).toHaveAttribute("href", "/package/show/Factory/hello?rev=2");
  expect(newest.closest("li")?.querySelector("time")).toHaveAttribute(
    "datetime",
    "1969-12-31T23:59:59.000Z",
  );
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
